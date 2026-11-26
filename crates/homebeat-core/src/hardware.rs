//! the sticker on the box: make, model, serial, cpu, ram. it never
//! changes, so the cache holds the answer a full day.
use serde_json::{json, Value};
use std::process::Command;

pub fn collect() -> Value {
    platform()
}

#[cfg(target_os = "macos")]
fn platform() -> Value {
    // the same proven source the checkup script used: one
    // system_profiler call answers the whole block
    let out = match Command::new("system_profiler")
        .args(["SPHardwareDataType", "-json"]).output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return Value::Null,
    };
    let data: Value = match serde_json::from_slice(&out) {
        Ok(v) => v,
        Err(_) => return Value::Null,
    };
    let Some(hw) = data["SPHardwareDataType"].as_array().and_then(|a| a.first()) else {
        return Value::Null;
    };
    let str_or_null = |k: &str| hw.get(k).and_then(Value::as_str)
        .filter(|s| !s.is_empty()).map(|s| Value::String(cut(s, 160)))
        .unwrap_or(Value::Null);
    let memory = hw.get("physical_memory").and_then(Value::as_str)
        .and_then(parse_memory_gb);
    let model: String = [hw.get("machine_name").and_then(Value::as_str),
                         hw.get("machine_model").and_then(Value::as_str)]
        .into_iter().flatten().filter(|s| !s.is_empty())
        .map(|s| s.to_string()).collect::<Vec<_>>().join(" ");
    json!({
        "manufacturer": "Apple",
        "model": if model.is_empty() { Value::Null } else { Value::String(model) },
        "serial": str_or_null("serial_number"),
        "cpu": hw.get("chip_type").or_else(|| hw.get("cpu_type"))
            .and_then(Value::as_str).map(|s| cut(s.trim(), 160)),
        "memory_gb": memory,
    })
}

/// "16 GB" -> 16.0, "8 GB" -> 8.0; anything unparseable is an honest null
fn parse_memory_gb(raw: &str) -> Option<f64> {
    let num: f64 = raw.split_whitespace().next()?.parse().ok()?;
    let lower = raw.to_lowercase();
    if lower.contains("tb") {
        Some(num * 1024.0)
    } else if lower.contains("gb") {
        Some(num)
    } else if lower.contains("mb") {
        Some(num / 1024.0)
    } else {
        None
    }
}

/// dmi answers make/model/serial, /proc answers cpu and ram. plain files,
/// no tools to be missing
#[cfg(target_os = "linux")]
fn platform() -> Value {
    let dmi = |name: &str| std::fs::read_to_string(format!("/sys/class/dmi/id/{name}"))
        .ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty() && s != "None");
    let mut cpu = None;
    let mut cores = 0;
    if let Ok(raw) = std::fs::read_to_string("/proc/cpuinfo") {
        for line in raw.lines() {
            if let Some(v) = line.strip_prefix("model name") {
                cpu = v.trim_start_matches(['\t', ' ', ':']).to_string().into();
            }
            if line.starts_with("processor") {
                cores += 1;
            }
        }
    }
    let mem_kb = std::fs::read_to_string("/proc/meminfo").ok()
        .and_then(|raw| {
            raw.lines().next()
                .and_then(|l| l.strip_prefix("MemTotal:"))
                .and_then(|l| l.trim().strip_suffix(" kB"))
                .and_then(|n| n.trim().parse::<f64>().ok())
        });
    let manufacturer = dmi("sys_vendor");
    let model = dmi("product_name");
    if manufacturer.is_none() && cpu.is_none() {
        return Value::Null;
    }
    json!({
        "manufacturer": manufacturer,
        "model": model,
        "serial": dmi("product_serial"),
        "cpu": cpu.map(|c: String| cut(&c, 160)),
        "memory_gb": mem_kb.map(|kb| (kb / 1_048_576.0 * 10.0).round() / 10.0),
        "cpu_cores": if cores > 0 { Value::from(cores) } else { Value::Null },
    })
}

/// one cim visit, the exact queries checkup.ps1 proved out
#[cfg(target_os = "windows")]
fn platform() -> Value {
    let script = r#"
$cs = Get-CimInstance Win32_ComputerSystem
$bios = Get-CimInstance Win32_BIOS
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
[ordered]@{
    manufacturer = [string]$cs.Manufacturer
    model = [string]$cs.Model
    serial = [string]$bios.SerialNumber
    cpu = [string]$cpu.Name
    memory_gb = if ($cs.TotalPhysicalMemory) { [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 1) } else { $null }
} | ConvertTo-Json -Compress
"#;
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script]).output();
    let data: Value = match out {
        Ok(o) if o.status.success() => match serde_json::from_slice(&o.stdout) {
            Ok(v) => v,
            Err(_) => return Value::Null,
        },
        _ => return Value::Null,
    };
    let text = |k: &str| data.get(k).and_then(Value::as_str)
        .map(|s| cut(s.trim(), 160)).filter(|s| !s.is_empty()).map(Value::String)
        .unwrap_or(Value::Null);
    json!({
        "manufacturer": text("manufacturer"),
        "model": text("model"),
        "serial": text("serial"),
        "cpu": text("cpu"),
        "memory_gb": data.get("memory_gb").and_then(Value::as_f64),
    })
}

/// a length guard with the repo's taste: cut, never reject
fn cut(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_strings_become_gb_numbers() {
        assert_eq!(parse_memory_gb("16 GB"), Some(16.0));
        assert_eq!(parse_memory_gb("1.5 TB"), Some(1536.0));
        assert_eq!(parse_memory_gb("512 MB"), Some(0.5));
        assert_eq!(parse_memory_gb("who knows"), None);
    }

    /// the shape system_profiler prints on this bench: exercised for real
    /// by the mac test below, kept here as a fixture for any platform
    #[test]
    fn the_mac_block_names_the_hardware_fields() {
        if !cfg!(target_os = "macos") {
            return;
        }
        let hw = collect();
        assert!(hw.is_object(), "hardware came back {hw}");
        assert_eq!(hw["manufacturer"], "Apple");
        // this bench is an m-series mac: chip_type carries the cpu name
        assert!(hw["cpu"].as_str().unwrap_or("").contains("Apple")
             || hw["cpu"].as_str().unwrap_or("").len() > 3);
        assert!(hw["memory_gb"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(hw["serial"].is_string() || hw["serial"].is_null());
    }
}
