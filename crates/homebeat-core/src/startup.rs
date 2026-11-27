//! what runs by itself at boot or login: names only, never paths or
//! commands, the same privacy line the checkup scripts drew. a new
//! startup item on a family machine is the classic malware tell, so the
//! list is worth having even though nothing flags on it yet.
use serde_json::{json, Value};
use std::process::Command;

pub const MAX_ITEMS: usize = 500;

pub fn collect() -> Value {
    platform()
}

#[cfg(target_os = "macos")]
fn dir_names(path: &str) -> Vec<String> {
    match std::fs::read_dir(path) {
        Ok(entries) => entries.filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(".plist"))
            .map(|n| n.trim_end_matches(".plist").to_string())
            .take(MAX_ITEMS)
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(target_os = "macos")]
fn platform() -> Value {
    // the console user's own agents: the daemon runs as root, so the
    // folder is spelled out under /Users rather than ~
    let console_user = Command::new("stat").args(["-f", "%Su", "/dev/console"]).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && s != "root");
    let mut items = Vec::new();
    for (dir, location) in [
        (format!("/Users/{}/Library/LaunchAgents", console_user.unwrap_or_default()), "login item"),
        ("/Library/LaunchAgents".into(), "launch agent (everyone)"),
        ("/Library/LaunchDaemons".into(), "background service"),
    ] {
        for name in dir_names(&dir) {
            items.push(json!({ "name": name, "location": location }));
        }
    }
    if items.is_empty() { Value::Null } else { Value::Array(items) }
}

/// enabled services, the answer "what starts itself here" on systemd
#[cfg(target_os = "linux")]
fn platform() -> Value {
    let out = match Command::new("systemctl").args([
        "list-unit-files", "--type=service", "--state=enabled",
        "--no-legend", "--no-pager"]).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        _ => return Value::Null,
    };
    from_unit_files(&out)
}

/// testable: `systemctl list-unit-files` lines -> service names
#[cfg(any(target_os = "linux", test))]
fn from_unit_files(out: &str) -> Value {
    let mut items = Vec::new();
    for line in out.lines() {
        let Some(name) = line.split_whitespace().next() else { continue };
        let Some(name) = name.strip_suffix(".service") else { continue };
        if name.is_empty() {
            continue;
        }
        items.push(json!({ "name": name.chars().take(300).collect::<String>(), "location": "service" }));
        if items.len() >= MAX_ITEMS {
            break;
        }
    }
    if items.is_empty() { Value::Null } else { Value::Array(items) }
}

/// the registry Run keys plus the two startup folders, names only, the
/// exact walk checkup.ps1 proved out
#[cfg(target_os = "windows")]
fn platform() -> Value {
    let script = concat!(include_str!("windows_profiles.ps1"), r#"
$startup = @()
$locations = @(@{Root='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion'; Who='everyone';
                 Folder=[Environment]::GetFolderPath('CommonStartup')})
foreach ($person in $profiles) {
    $locations += @{Root="Registry::HKEY_USERS\$($person.SID)\Software\Microsoft\Windows\CurrentVersion"; Who='you';
                    Folder=(Join-Path $person.LocalPath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')}
}
foreach ($location in $locations) {
    foreach ($key in 'Run','RunOnce') {
        $item = Get-Item -LiteralPath ($location.Root + '\' + $key) -ErrorAction SilentlyContinue
        if (!$item) { continue }
        $label = if ($key -eq 'Run') { 'startup item' } else { 'runs once' }
        foreach ($name in $item.GetValueNames()) {
            if ($name) { $startup += @{name=$name; location="$label ($($location.Who))"} }
        }
    }
    if ([string]::IsNullOrWhiteSpace($location.Folder)) { continue }
    foreach ($f in Get-ChildItem -File -LiteralPath $location.Folder -ErrorAction SilentlyContinue) {
        if ($f.Name -ne 'desktop.ini') {
            $startup += @{name=$f.BaseName; location="startup folder ($($location.Who))"}
        }
    }
}
$startup = $startup | Select-Object -First 500
if ($startup) { ConvertTo-Json -Compress -InputObject $startup } else { '[]' }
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
    let mut items = Vec::new();
    for e in entries.into_iter().take(MAX_ITEMS) {
        let name = e.get("name").and_then(Value::as_str).unwrap_or_default().trim();
        if name.is_empty() {
            continue;
        }
        items.push(json!({
            "name": name.chars().take(300).collect::<String>(),
            "location": e.get("location").and_then(Value::as_str).unwrap_or(""),
        }));
    }
    if items.is_empty() { Value::Null } else { Value::Array(items) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn the_launchd_dirs_list_names_without_the_plist_suffix() {
        let items = collect();
        let arr = items.as_array().expect("this bench has launchd entries");
        assert!(!arr.is_empty());
        for it in arr {
            assert!(!it["name"].as_str().unwrap_or("").ends_with(".plist"));
            assert!(!it["name"].as_str().unwrap_or("").is_empty());
            assert!(it["location"].as_str().is_some_and(|l| !l.is_empty()));
        }
        // locations are the closed set from the table above
        let locations: Vec<&str> = arr.iter()
            .map(|it| it["location"].as_str().unwrap()).collect();
        for l in &locations {
            assert!(["login item", "launch agent (everyone)", "background service"].contains(l));
        }
    }

    #[test]
    fn enabled_services_strip_the_suffix() {
        let out = "sshd.service                                enabled  enabled\n\
                   cups.socket                                 enabled  enabled\n\
                   NetworkManager.service                      enabled  enabled\n";
        let v = from_unit_files(out);
        let names: Vec<&str> = v.as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["sshd", "NetworkManager"]);
        assert_eq!(v[0]["location"], "service");
        assert_eq!(from_unit_files(""), Value::Null);
    }
}
