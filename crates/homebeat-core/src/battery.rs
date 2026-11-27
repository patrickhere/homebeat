use serde_json::{json, Value};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::process::Command;

/// on laptops, how healthy the battery is. macs read it from system_profiler,
/// linux straight out of /sys, windows from powercfg's battery report.
pub fn collect() -> Value {
    #[cfg(target_os = "macos")]
    return mac();
    #[cfg(target_os = "linux")]
    return sysfs();
    #[cfg(target_os = "windows")]
    return windows();
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    Value::Null
}

#[cfg(target_os = "macos")]
fn mac() -> Value {
    let out = Command::new("system_profiler").args(["SPPowerDataType", "-json"]).output();
    let data: Value = match out {
        Ok(o) if o.status.success() => match serde_json::from_slice(&o.stdout) {
            Ok(v) => v,
            Err(_) => return json!({ "present": false }),
        },
        _ => return json!({ "present": false }),
    };
    for p in data["SPPowerDataType"].as_array().into_iter().flatten() {
        let h = &p["sppower_battery_health_info"];
        if h.is_null() {
            continue;
        }
        return parse_health(
            h["sppower_battery_health_maximum_capacity"].as_str(),
            h["sppower_battery_cycle_count"].as_str(),
            h["sppower_battery_health"].as_str());
    }
    json!({ "present": false })
}

/// testable core: the three health strings a battery reports
#[cfg(target_os = "macos")]
fn parse_health(max_capacity: Option<&str>, cycles: Option<&str>, condition: Option<&str>) -> Value {
    json!({
        "present": true,
        "health_pct": max_capacity.and_then(|s| s.trim().parse::<f64>().ok()),
        "cycle_count": cycles.and_then(|s| s.trim().parse::<u64>().ok()),
        "condition": condition.map(str::trim).filter(|c| !c.is_empty()).map(String::from),
    })
}

#[cfg(target_os = "linux")]
fn sysfs() -> Value {
    // /sys/class/power_supply/BAT0 (or BAT1, BATC...): present when the dir exists
    let base = std::path::Path::new("/sys/class/power_supply");
    let Some(dir) = std::fs::read_dir(base).ok().and_then(|mut d| {
        d.by_ref().find(|e| e.as_ref().is_ok_and(|entry|
                entry.file_name().to_string_lossy().starts_with("BAT")))
            .and_then(Result::ok).map(|e| e.path())
    }) else {
        return json!({ "present": false });
    };
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).ok()
        .map(|s| s.trim().to_string());
    // kernels report microamp-hours (charge_*) or microwatt-hours (energy_*)
    let full = read("charge_full").or_else(|| read("energy_full"))
        .and_then(|s| s.parse::<f64>().ok());
    let design = read("charge_full_design").or_else(|| read("energy_full_design"))
        .and_then(|s| s.parse::<f64>().ok());
    let health = match (full, design) {
        (Some(f), Some(d)) if d > 0.0 => Some(100.0 * f / d),
        _ => None,
    };
    json!({
        "present": true,
        "health_pct": health,
        "cycle_count": read("cycle_count").and_then(|s| s.parse::<u64>().ok()),
        "condition": Value::Null,
    })
}

/// testable core over powercfg's battery report xml: the three numbers a
/// windows battery discloses, as raw tag text
#[cfg(target_os = "windows")]
fn parse_report(xml: &str) -> Value {
    // the report is a BatteryReport/Batteries/Battery tree; string finds
    // are enough because the tag names are unique inside it
    let tag = |name: &str| -> Option<f64> {
        let open = format!("<{name}>");
        let close = format!("</{name}>");
        let start = xml.find(&open)? + open.len();
        let end = xml[start..].find(&close)? + start;
        xml[start..end].trim().parse().ok()
    };
    let design = tag("DesignCapacity");
    let full = tag("FullChargeCapacity");
    let cycles = tag("CycleCount");
    let health = match (full, design) {
        (Some(f), Some(d)) if d > 0.0 => Some(100.0 * f / d),
        _ => None,
    };
    if full.is_none() && design.is_none() && cycles.is_none() {
        return json!({ "present": false });
    }
    json!({
        "present": true,
        "health_pct": health,
        "cycle_count": cycles.map(|c| c as u64),
        "condition": Value::Null,
    })
}

#[cfg(target_os = "windows")]
fn windows() -> Value {
    // a battery in the machine is what powercfg needs to write a report
    let has_battery = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command",
        "[bool](Get-CimInstance Win32_Battery)"]).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "True")
        .unwrap_or(false);
    if !has_battery {
        return json!({ "present": false });
    }
    let tmp = std::env::temp_dir().join(format!("homebeat-battery-{}.xml", std::process::id()));
    let path = tmp.to_string_lossy().to_string();
    let _ = std::fs::remove_file(&tmp);
    let ran = Command::new("powercfg").args(["/batteryreport", "/xml", "/output", &path]).output()
        .map(|o| o.status.success()).unwrap_or(false);
    let xml = std::fs::read_to_string(&tmp).unwrap_or_default();
    let _ = std::fs::remove_file(&tmp);
    if !ran {
        return json!({ "present": true });
    }
    parse_report(&xml)
}

#[cfg(all(test, target_os = "windows"))]
mod windows_tests {
    use super::*;

    // a real powercfg report excerpt shape
    const REPORT: &str = r#"<BatteryReport><ReportInformation></ReportInformation>
<Batteries><Battery><Id>Surface</Id><Manufacturer>MICROSOFT</Manufacturer>
<DesignCapacity>47740</DesignCapacity><FullChargeCapacity>42538</FullChargeCapacity>
<CycleCount>418</CycleCount></Battery></Batteries></BatteryReport>"#;

    #[test]
    fn a_tired_surface_battery_parses() {
        let v = parse_report(REPORT);
        assert_eq!(v["present"], true);
        let health = v["health_pct"].as_f64().unwrap();
        assert!((health - 89.1).abs() < 0.1, "got {health}"); // 42538/47740
        assert_eq!(v["cycle_count"], 418);
    }

    #[test]
    fn an_empty_report_means_no_battery() {
        assert_eq!(parse_report("<BatteryReport></BatteryReport>")["present"], false);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn healthy_and_tired_batteries_parse() {
        let good = parse_health(Some("100"), Some("27"), Some("Normal"));
        assert_eq!(good["present"], true);
        assert_eq!(good["health_pct"], 100.0);
        assert_eq!(good["cycle_count"], 27);
        assert_eq!(good["condition"], "Normal");
        // a real fixture shape: 3 years of a family laptop
        let tired = parse_health(Some("87"), Some("412"), Some("Service Recommended"));
        assert_eq!(tired["health_pct"], 87.0);
        assert_eq!(tired["cycle_count"], 412);
    }

    #[test]
    fn missing_numbers_stay_null() {
        let sparse = parse_health(None, None, Some(""));
        assert_eq!(sparse["present"], true);
        assert_eq!(sparse["health_pct"], Value::Null);
        assert_eq!(sparse["cycle_count"], Value::Null);
        assert_eq!(sparse["condition"], Value::Null);
    }
}
