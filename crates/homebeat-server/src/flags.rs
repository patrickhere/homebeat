use serde_json::Value;

/// one traffic-light finding: red means act now, amber means keep an eye on it
pub struct Flag {
    pub level: &'static str,
    pub text: String,
}

pub fn compute_flags(data: &Value, now: f64) -> Vec<Flag> {
    let mut out = Vec::new();

    for d in data.get("disks").and_then(Value::as_array).into_iter().flatten() {
        let size = d.get("size_gb").and_then(Value::as_f64);
        let free = d.get("free_gb").and_then(Value::as_f64);
        let name = d.get("name").and_then(Value::as_str).filter(|s| !s.is_empty())
            .unwrap_or("a disk").to_string();
        if let (Some(size), Some(free)) = (size, free) {
            if size > 0.0 {
                let used = 100.0 * (size - free) / size;
                if used > 90.0 {
                    out.push(Flag { level: "red", text: format!("{name} is {:.0}% full", used) });
                }
            }
        }
        let health = d.get("health").and_then(Value::as_str)
            .map(str::trim).filter(|h| !h.is_empty());
        // sqlite's smart strings, "verified"/"ok": anything else is a complaint
        if let Some(h) = health {
            let h = h.to_lowercase();
            if !matches!(h.as_str(), "verified" | "passed" | "ok" | "true" | "healthy" | "good") {
                out.push(Flag { level: "red", text: format!("{name} health: {h}") });
            }
        }
    }

    if data.pointer("/security/av_enabled") == Some(&Value::Bool(false)) {
        out.push(Flag { level: "red", text: "antivirus is off".into() });
    }

    if data.pointer("/os/pending_reboot") == Some(&Value::Bool(true)) {
        out.push(Flag { level: "amber", text: "waiting for a restart".into() });
    }

    for p in data.get("printers").and_then(Value::as_array).into_iter().flatten() {
        if p.get("status").and_then(Value::as_str) == Some("offline") {
            let name = p.get("name").and_then(Value::as_str).filter(|s| !s.is_empty())
                .unwrap_or("printer").to_string();
            out.push(Flag { level: "amber", text: format!("printer {name} is offline") });
        }
    }

    if data.pointer("/os/platform").and_then(Value::as_str) == Some("windows") {
        if let Some(build) = windows_build(data) {
            if build < 22000 {
                out.push(Flag { level: "red", text: "windows 10 (end of life, no more security fixes)".into() });
            }
        }
    }

    if let Some(last) = iso_to_epoch(data.pointer("/updates/last_installed").and_then(Value::as_str)) {
        if now - last > 60.0 * 86400.0 {
            out.push(Flag { level: "amber",
                text: format!("no updates in {} days", ((now - last) / 86400.0) as i64) });
        }
    }

    let batt = data.get("battery");
    if batt.map(|b| b.get("present") != Some(&Value::Bool(false))).unwrap_or(false) {
        if let Some(pct) = batt.and_then(|b| b.get("health_pct")).and_then(Value::as_f64) {
            if pct < 70.0 {
                out.push(Flag { level: "amber", text: format!("battery health {:.0}%", pct) });
            }
        }
    }

    match data.pointer("/backup/kind").and_then(Value::as_str) {
        Some("none") => out.push(Flag { level: "amber", text: "no backup set up".into() }),
        Some(_) => {
            if let Some(b_last) = iso_to_epoch(data.pointer("/backup/last").and_then(Value::as_str)) {
                if now - b_last > 30.0 * 86400.0 {
                    out.push(Flag { level: "amber",
                        text: format!("last backup {} days ago", ((now - b_last) / 86400.0) as i64) });
                }
            }
        }
        None => {}
    }
    out
}

/// the windows build number hides in version or build, "10.0.26100.2454".
/// a 5-digit group is the build; win10 tops out under 22000.
fn windows_build(data: &Value) -> Option<i64> {
    for key in ["version", "build"] {
        if let Some(s) = data.pointer(&format!("/os/{key}")).and_then(Value::as_str) {
            for part in s.split(|c: char| !c.is_ascii_digit()) {
                if let Ok(n) = part.parse::<i64>() {
                    if (10_000..70_000).contains(&n) {
                        return Some(n);
                    }
                }
            }
        }
    }
    None
}

/// utc iso 8601 -> epoch. only the server's own agents send these, so a
/// strict-but-simple parse: yyyy-mm-ddThh:mm:ss, optionally with a fraction
/// or trailing Z/+hh:mm, which we ignore (checks are day-granularity anyway).
fn iso_to_epoch(s: Option<&str>) -> Option<f64> {
    let s = s?;
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { std::str::from_utf8(&b[r]).ok()?.parse().ok() };
    // days from civil, howard hinnant's algorithm
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86400 + hh * 3600 + mm * 60 + ss) as f64)
}

pub fn light_of(flags: &[Flag]) -> &'static str {
    if flags.iter().any(|f| f.level == "red") { "red" }
    else if flags.iter().any(|f| f.level == "amber") { "amber" }
    else { "green" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn disk_over_90_is_red_and_health_complaints_are_red() {
        let data = json!({"disks": [
            {"name": "Macintosh HD", "size_gb": 250.0, "free_gb": 12.0, "health": "verified"},
            {"name": "SATA", "health": "PASSED"},
            {"name": "Backup", "size_gb": 100.0, "free_gb": 50.0, "health": "failing"},
        ]});
        let flags = compute_flags(&data, 0.0);
        let texts: Vec<&str> = flags.iter().map(|f| f.text.as_str()).collect();
        assert_eq!(light_of(&flags), "red");
        assert!(texts.contains(&"Macintosh HD is 95% full"));
        assert!(texts.contains(&"Backup health: failing"));
        assert_eq!(texts.len(), 2);
    }

    #[test]
    fn stale_updates_battery_and_backup_are_amber() {
        let data = json!({
            "os": {"platform": "mac"},
            "updates": {"last_installed": "2026-09-01T00:00:00Z"},
            "battery": {"present": true, "health_pct": 55},
            "backup": {"kind": "time machine", "last": "2026-09-01T00:00:00Z"},
        });
        let flags = compute_flags(&data, 1_794_000_000.0); // ~2026-11-11
        assert_eq!(light_of(&flags), "amber");
        assert_eq!(flags.len(), 3);
    }

    #[test]
    fn windows_10_is_flagged_windows_11_is_not() {
        let old = json!({"os": {"platform": "windows", "version": "10.0.19045.3803"}});
        let new = json!({"os": {"platform": "windows", "version": "10.0.26100.2454"}});
        assert!(compute_flags(&old, 0.0).iter().any(|f| f.level == "red"));
        assert!(compute_flags(&new, 0.0).iter().all(|f| f.level != "red"));
    }

    #[test]
    fn iso_dates_parse_day_granular() {
        assert_eq!(iso_to_epoch(Some("2026-11-25T04:05:06Z")), Some(1_795_579_506.0));
        assert_eq!(iso_to_epoch(Some("1970-01-01T00:00:00Z")), Some(0.0));
        assert_eq!(iso_to_epoch(Some("not a date")), None);
    }

    #[test]
    fn an_offline_printer_is_amber_and_a_ready_one_is_nothing() {
        let body = json!({ "printers": [
            { "name": "OfficeJet", "status": "offline" },
            { "name": "Laser", "status": "ready" }] });
        let flags = compute_flags(&body, 0.0);
        let texts: Vec<&str> = flags.iter().map(|f| f.text.as_str()).collect();
        assert_eq!(texts, vec!["printer OfficeJet is offline"]);
    }
}
