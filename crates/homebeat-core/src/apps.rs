//! installed apps: name, version, who made them. the full scan is the
//! slowest thing the agent does (system_profiler walks every bundle), so
//! it runs once a day, not per check-in.
use serde_json::{json, Value};
use std::process::Command;

/// the cap the checkup scripts used: enough for any real machine, a hard
/// stop for anything pathological
pub const MAX_APPS: usize = 4000;

pub fn collect() -> Value {
    platform()
}

/// names only, sorted: a family dashboard asks "what is installed", not
/// "every package file". shared by the linux package managers
#[cfg(target_os = "linux")]
fn package_list(rows: &[(String, String)]) -> Value {
    let mut apps: Vec<Value> = rows.iter().take(MAX_APPS).map(|(name, version)| {
        json!({ "name": cut(name, 300), "version": if version.is_empty() { Value::Null } else { Value::String(cut(version, 120)) } })
    }).collect();
    apps.sort_by(|a, b| a["name"].as_str().unwrap_or("").cmp(b["name"].as_str().unwrap_or("")));
    if apps.is_empty() { Value::Null } else { Value::Array(apps) }
}

#[cfg(target_os = "linux")]
fn platform() -> Value {
    // whichever package manager this distro ships; a hit is a full list
    // in one shot. no manager found is a null, not a guess
    if let Some(rows) = dpkg_list() {
        return package_list(&rows);
    }
    if let Some(rows) = rpm_list() {
        return package_list(&rows);
    }
    if let Some(rows) = pacman_list() {
        return package_list(&rows);
    }
    Value::Null
}

#[cfg(target_os = "linux")]
fn dpkg_list() -> Option<Vec<(String, String)>> {
    let out = Command::new("dpkg-query").args(["-W", "-f=${Package}\t${Version}\n"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(n, v)| (n.to_string(), v.to_string())).collect())
}

#[cfg(target_os = "linux")]
fn rpm_list() -> Option<Vec<(String, String)>> {
    let out = Command::new("rpm").args(["-qa", "--qf", "%{NAME}\t%{VERSION}\n"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(n, v)| (n.to_string(), v.to_string())).collect())
}

#[cfg(target_os = "linux")]
fn pacman_list() -> Option<Vec<(String, String)>> {
    let out = Command::new("pacman").args(["-Q"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(n, v)| (n.to_string(), v.to_string())).collect())
}

#[cfg(target_os = "macos")]
fn platform() -> Value {
    let out = match Command::new("system_profiler")
        .args(["SPApplicationsDataType", "-json"]).output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return Value::Null,
    };
    let data: Value = match serde_json::from_slice(&out) {
        Ok(v) => v,
        Err(_) => return Value::Null,
    };
    let mut apps: Vec<Value> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for a in data["SPApplicationsDataType"].as_array().into_iter().flatten() {
        let Some(name) = a.get("_name").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            continue;
        };
        let version = a.get("version").and_then(Value::as_str).unwrap_or_default();
        // the same name+version can appear twice (universal + native
        // slices); one row per app, like the checkup script
        let key = format!("{}|{}", name.to_lowercase(), version.to_lowercase());
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        apps.push(json!({
            "name": cut(name, 300),
            "version": if version.is_empty() { Value::Null } else { Value::String(cut(version, 120)) },
            "publisher": publisher(a),
        }));
        if apps.len() >= MAX_APPS {
            break;
        }
    }
    apps.sort_by(|a, b| a["name"].as_str().unwrap_or("").cmp(b["name"].as_str().unwrap_or("")));
    if apps.is_empty() { Value::Null } else { Value::Array(apps) }
}

/// who signed it, the same ladder the checkup script climbed: developer
/// id name first, then apple / app store / the obtained-from field
#[cfg(target_os = "macos")]
fn publisher(a: &Value) -> Value {
    if let Some(sb) = a.get("signed_by").and_then(Value::as_array)
        .and_then(|s| s.first()).and_then(Value::as_str) {
        if let Some(rest) = sb.strip_prefix("Developer ID Application: ") {
            // "Developer ID Application: ACME Inc (ABCDE12345)" -> the name
            let name = rest.rsplit_once(" (").map(|(n, _)| n).unwrap_or(rest);
            let name = name.trim();
            if !name.is_empty() {
                return Value::String(cut(name, 300));
            }
        }
    }
    match a.get("obtained_from").and_then(Value::as_str) {
        Some("apple") => Value::String("Apple".into()),
        Some("mac_app_store") => Value::String("app store".into()),
        Some(other) if !other.is_empty() => Value::String(cut(&other.replace('_', " "), 300)),
        _ => Value::Null,
    }
}

/// the uninstall registry keys, exactly the three roots checkup.ps1
/// walked: installed software, 32-bit leftovers, and the current user's
#[cfg(target_os = "windows")]
fn platform() -> Value {
    let script = concat!(include_str!("windows_profiles.ps1"), r#"
$apps = @()
$roots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($person in $profiles) {
    $roots += "Registry::HKEY_USERS\$($person.SID)\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
}
foreach ($root in $roots) {
    foreach ($a in Get-ItemProperty $root -ErrorAction SilentlyContinue) {
        if ($a.DisplayName) {
            $apps += [ordered]@{
                name = [string]$a.DisplayName
                version = [string]$a.DisplayVersion
                publisher = [string]$a.Publisher
            }
        }
    }
}
$apps = $apps | Sort-Object name | Select-Object -First 4000
if ($apps) { ConvertTo-Json -Compress -InputObject $apps } else { '[]' }
"#);
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script]).output();
    let data: Value = match out {
        Ok(o) if o.status.success() => match serde_json::from_slice(&o.stdout) {
            Ok(v) => v,
            Err(_) => return Value::Null,
        },
        _ => return Value::Null,
    };
    let entries: Vec<&Value> = match &data {
        Value::Array(a) => a.iter().collect(),
        Value::Object(_) => vec![&data],
        _ => return Value::Null,
    };
    let mut apps = Vec::new();
    for a in entries.into_iter().take(MAX_APPS) {
        let name = a.get("name").and_then(Value::as_str).unwrap_or_default().trim();
        if name.is_empty() {
            continue;
        }
        let str_field = |k: &str| a.get(k).and_then(Value::as_str)
            .map(|s| cut(s.trim(), 300)).filter(|s| !s.is_empty()).map(Value::String)
            .unwrap_or(Value::Null);
        apps.push(json!({
            "name": cut(name, 300),
            "version": str_field("version"),
            "publisher": str_field("publisher"),
        }));
    }
    if apps.is_empty() { Value::Null } else { Value::Array(apps) }
}

fn cut(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn package_rows_sort_and_cap() {
        let rows: Vec<(String, String)> = vec![
            ("zebra".into(), "2.0".into()),
            ("alpha".into(), "1.0".into()),
            ("empty".into(), String::new()),
        ];
        let v = package_list(&rows);
        let names: Vec<&str> = v.as_array().unwrap().iter()
            .map(|a| a["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["alpha", "empty", "zebra"]);
        // sorted: "empty" is the middle row, and it is the one with no version
        assert_eq!(v[1]["version"], Value::Null);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_publisher_ladder_matches_the_checkup_script() {
        assert_eq!(publisher(&json!({"signed_by": ["Developer ID Application: ACME Inc (ABCDE1)"]})), "ACME Inc");
        assert_eq!(publisher(&json!({"obtained_from": "apple"})), "Apple");
        assert_eq!(publisher(&json!({"obtained_from": "mac_app_store"})), "app store");
        assert_eq!(publisher(&json!({"obtained_from": "identified_developer"})), "identified developer");
        assert_eq!(publisher(&json!({})), Value::Null);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_real_scan_finds_the_agent_and_the_bench_apps() {
        let apps = collect();
        let arr = apps.as_array().expect("this bench has apps installed");
        assert!(!arr.is_empty());
        // every row is name + maybe version + maybe publisher, no blanks
        for a in arr.iter().take(50) {
            assert!(!a["name"].as_str().unwrap_or("").is_empty());
        }
    }
}
