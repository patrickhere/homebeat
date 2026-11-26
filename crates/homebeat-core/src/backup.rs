use serde_json::{json, Value};
use std::process::Command;

/// whether backups are set up and when the last one ran. macs read time
/// machine; windows spots onedrive redirection or file history with plain
/// env + file checks; linux reads timeshift's snapshot folder, the one
/// answer common enough to be worth a probe. no probe hits -> null, not
/// "none": some other tool may exist that this collector cannot see.
pub fn collect() -> Value {
    #[cfg(target_os = "macos")]
    return mac();
    #[cfg(target_os = "windows")]
    return windows();
    #[cfg(target_os = "linux")]
    return linux();
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    Value::Null
}

/// timeshift names its snapshot folders by the moment they were taken,
/// so the newest name is the last backup's timestamp with no tool run
#[cfg(target_os = "linux")]
fn linux() -> Value {
    let mut bases = vec![std::path::PathBuf::from("/timeshift/snapshots"),
                         "/timeshift-btrfs/snapshots".into(), "/run/timeshift/snapshots".into()];
    if let Ok(entries) = std::fs::read_dir("/run/timeshift") {
        for entry in entries.flatten() {
            for kind in ["timeshift", "timeshift-btrfs"] {
                bases.push(entry.path().join("backup").join(kind).join("snapshots"));
            }
        }
    }
    let mut newest = None;
    for base in bases {
        let Ok(entries) = std::fs::read_dir(base) else { continue };

        for e in entries.filter_map(|e| e.ok()).filter_map(|e| e.file_name().into_string().ok()) {
            if let Some(iso) = timeshift_iso(&e) {
                if newest.as_deref().map(|n| iso.as_str() > n).unwrap_or(true) {
                    newest = Some(iso);
                }
            }
        }
    }
    if newest.is_none() && std::path::Path::new("/etc/timeshift/timeshift.json").is_file() {
        let output = Command::new("timeout").args(["45", "timeshift", "--scripted", "--list"])
            .env("LC_ALL", "C").output();
        if let Ok(out) = output {
            if out.status.success() {
                newest = String::from_utf8_lossy(&out.stdout).split_whitespace().filter_map(timeshift_iso).max();
            }
        }
    }
    newest.map(|last| json!({ "kind": "timeshift", "last": crate::collect::linux_local_utc(&last) })).unwrap_or(Value::Null)
}

/// timeshift uses local time in its snapshot names.
#[cfg(target_os = "linux")]
fn timeshift_iso(name: &str) -> Option<String> {
    if name.len() != 19 || !name.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 | 13 | 16 => b == b'-',
        10 => b == b'_',
        _ => b.is_ascii_digit(),
    }) {
        return None;
    }
    Some(format!("{} {}", &name[..10], name[11..].replace('-', ":")))
}

/// testable: onedrive shows up in the documents path, file history in its
/// config file. the one-shot script proved both tells out.
#[cfg(target_os = "windows")]
fn windows_from(folders_contain_onedrive: bool, file_history_exists: bool) -> Value {
    if folders_contain_onedrive {
        json!({ "kind": "onedrive", "last": Value::Null })
    } else if file_history_exists {
        json!({ "kind": "file history", "last": Value::Null })
    } else {
        json!({ "kind": "none", "last": Value::Null })
    }
}

#[cfg(target_os = "windows")]
fn windows() -> Value {
    let script = concat!(include_str!("windows_profiles.ps1"), r#"
if (!$profiles.Count) { return }
$oneDrive = $false
$history = $false
foreach ($person in $profiles) {
    $folders = "Registry::HKEY_USERS\$($person.SID)\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    $docs = (Get-ItemProperty -LiteralPath $folders -Name Personal -ErrorAction SilentlyContinue).Personal
    if ($docs -match '(?i)(?:^|\\|%)OneDrive(?:\\|%| - )') { $oneDrive = $true }
    $config = Join-Path $person.LocalPath 'AppData\Local\Microsoft\Windows\FileHistory\Configuration\Config1.xml'
    if (Test-Path -LiteralPath $config -PathType Leaf) { $history = $true }
}
@{onedrive=$oneDrive; history=$history} | ConvertTo-Json -Compress
"#);
    let Ok(output) = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script]).output() else { return Value::Null };
    let Ok(result) = serde_json::from_slice::<Value>(&output.stdout) else { return Value::Null };
    windows_from(result["onedrive"] == true, result["history"] == true)
}

#[cfg(target_os = "macos")]
fn mac() -> Value {
    let run = |args: &[&str]| Command::new("tmutil").args(args).output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    // without full disk access these both fail; that's the unknown case, not "none"
    parse(&run(&["destinationinfo"]), &run(&["latestbackup"]))
}

/// testable core over `tmutil destinationinfo` and `tmutil latestbackup`
#[cfg(target_os = "macos")]
fn parse(dest: &str, latest: &str) -> Value {
    // a backup dir name like 2026-11-24-041527 is the last run, to the second
    let stamp = latest.split(&['/', ' ', '\t'][..])
        .find(|s| is_stamp(s));
    if let Some(s) = stamp {
        return json!({
            "kind": "time machine",
            "last": format!("{}-{}-{}T{}:{}:{}Z", &s[0..4], &s[5..7], &s[8..10], &s[11..13], &s[13..15], &s[15..17]),
        });
    }
    if dest.contains("No destinations configured") {
        return json!({ "kind": "none", "last": Value::Null });
    }
    if dest.lines().any(|l| l.starts_with("Name") && l.contains(':')) {
        return json!({ "kind": "time machine", "last": Value::Null });
    }
    json!({ "kind": "unknown", "last": Value::Null })
}

/// "2026-11-24-041527": dashes in the usual places, digits everywhere else
#[cfg(target_os = "macos")]
fn is_stamp(s: &str) -> bool {
    let b = s.as_bytes();
    s.len() == 17 && b[4] == b'-' && b[7] == b'-' && b[10] == b'-'
        && b.iter().enumerate().all(|(i, c)| c.is_ascii_digit() || i == 4 || i == 7 || i == 10)
}

#[cfg(all(test, target_os = "windows"))]
mod windows_tests {
    use super::*;

    #[test]
    fn onedrive_wins_over_file_history_over_none() {
        assert_eq!(windows_from(true, true)["kind"], "onedrive");
        assert_eq!(windows_from(false, true)["kind"], "file history");
        assert_eq!(windows_from(false, false)["kind"], "none");
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn a_recent_backup_dates_itself() {
        let v = parse(
            "Name: Family Time Capsule\nKind: Network\n",
            "/Volumes/Backups/2026-11-24-041527/MacBook\n");
        assert_eq!(v["kind"], "time machine");
        assert_eq!(v["last"], "2026-11-24T04:15:27Z");
    }

    #[test]
    fn configured_but_never_ran_is_time_machine() {
        let v = parse("Name: Family Time Capsule\nKind: Network\nURL: ...\n", "");
        assert_eq!(v["kind"], "time machine");
        assert_eq!(v["last"], Value::Null);
    }

    #[test]
    fn no_destinations_is_none_not_unknown() {
        let v = parse("tmutil: No destinations configured.", "");
        assert_eq!(v["kind"], "none");
    }

    #[test]
    fn tmutil_failures_are_unknown() {
        let v = parse("", "");
        assert_eq!(v["kind"], "unknown");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[test]
    fn timeshift_folder_names_become_dates() {
        assert_eq!(timeshift_iso("2026-11-20_04-00-01").as_deref(),
                   Some("2026-11-20 04:00:01"));
        assert_eq!(timeshift_iso("ondemand"), None);
        assert_eq!(timeshift_iso("scripts"), None);
        // string compare orders the dates, so a newer snapshot wins
        assert!(timeshift_iso("2026-11-20_04-00-01").unwrap()
              > timeshift_iso("2026-11-19_04-00-01").unwrap());
    }
}
