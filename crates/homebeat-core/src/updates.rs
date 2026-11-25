use serde_json::{json, Value};
use std::process::Command;

/// which system updates are waiting and when the last one landed. mac asks
/// apple, windows asks the windows update session itself; linux stays null
/// until the family box has a distro to prove against. note the cost: both
/// talks can take 30s+, so per-category scheduling (the daemon's cache) is
/// what makes this cheap.
pub fn collect() -> Value {
    #[cfg(target_os = "macos")]
    return mac();
    #[cfg(target_os = "windows")]
    return windows();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    Value::Null
}

#[cfg(target_os = "windows")]
fn windows() -> Value {
    // the one-shot script's proven query: pending update titles plus the
    // newest successful install, defender definitions excluded. the WU
    // search can run long, so it gets the same cap as apple's.
    let script = r#"
$out = @{ pending = @(); last_installed = $null }
try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    try {
        $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        foreach ($u in $result.Updates) { $out.pending += [string]$u.Title }
    } catch { }
    try {
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            $newest = $null
            foreach ($h in $searcher.QueryHistory(0, [math]::Min($count, 200))) {
                if ($h.ResultCode -eq 2 -and $h.Operation -eq 1 -and $h.Title -notmatch 'Security Intelligence|Definition Update|Defender Antivirus') {
                    if ($null -eq $newest -or $h.Date -gt $newest) { $newest = $h.Date }
                }
            }
            if ($newest) {
                # WU history dates arrive already in utc; ToUniversalTime()
                # would shift them again (caught by the lab: a future date)
                $out.last_installed = $newest.ToString('yyyy-MM-ddTHH:mm:ssZ')
            }

        }
    } catch { }
} catch { }
$out | ConvertTo-Json -Compress
"#;
    let out = run_capped("powershell", &["-NoProfile", "-NonInteractive", "-Command", script], 60);
    let data: Value = match out {
        Ok(s) if !s.is_empty() => match serde_json::from_str(&s) {
            Ok(v) => v,
            Err(_) => return Value::Null,
        },
        _ => return Value::Null,
    };
    let pending: Vec<String> = data["pending"].as_array().into_iter().flatten()
        .filter_map(Value::as_str).filter(|t| !t.is_empty())
        .map(|t| t.chars().take(300).collect())
        .take(200).collect();
    json!({
        "pending": pending,
        "last_installed": data["last_installed"].as_str()
            .map(|s| s.chars().take(40).collect::<String>()),
    })
}

#[cfg(target_os = "macos")]
fn mac() -> Value {
    // softwareupdate talks to apple and can stall: capped at 45s, the same
    // ceiling the one-shot checkup script proved out
    let swu = run_capped("softwareupdate", &["-l"], 45);
    let hist = run_capped("system_profiler", &["SPInstallHistoryDataType", "-json"], 40);
    let history = serde_json::from_str::<Value>(&hist).ok();
    parse(&swu, history.as_ref())
}

/// run a command and kill it after `secs`: a hung collector never hangs the agent
#[cfg(any(target_os = "macos", target_os = "windows"))]
fn run_capped(cmd: &str, args: &[&str], secs: u64) -> String {
    use std::io::Read;
    use std::time::Duration;
    use wait_timeout::ChildExt;
    let Ok(mut child) = Command::new(cmd).args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn() else { return String::new() };
    match child.wait_timeout(Duration::from_secs(secs)) {
        Ok(Some(status)) if status.success() => {
            let mut out = String::new();
            let _ = child.stdout.take().map(|mut s| s.read_to_string(&mut out));
            out
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            String::new()
        }
    }
}

/// testable core: raw `softwareupdate -l` text and the install-history json
#[cfg(target_os = "macos")]
fn parse(swu: &str, history: Option<&Value>) -> Value {
    // "* Label: macOS Tahoe 27.1.2-xxxx" pairs with a "Title:" line after it
    let mut pending: Vec<Value> = Vec::new();
    let lines: Vec<&str> = swu.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let Some(label) = line.trim_start().strip_prefix("* Label:") else { continue };
        let mut title = label.trim().to_string();
        if let Some(next) = lines.get(i + 1) {
            // "Title: macOS Tahoe, Version: 27.1.2, Size: ..."
            let t = next.trim();
            if let Some(rest) = t.strip_prefix("Title:") {
                let mut parts = rest.split(',');
                let name = parts.next().unwrap_or("").trim();
                let version = parts.find_map(|p| p.trim().strip_prefix("Version:"))
                    .map(str::trim);
                if !name.is_empty() {
                    // some titles already carry the version; don't say it twice
                    title = match version {
                        Some(v) if !name.ends_with(v) => format!("{name} {v}"),
                        Some(_) => name.to_string(),
                        None => name.to_string(),
                    };
                }
            }
        }
        if title.len() <= 300 && pending.len() < 200 {
            pending.push(title.into());
        }
    }
    // last_installed: the newest macOS / security-response install
    let mut last: Option<&str> = None;
    for h in history.and_then(|v| v["SPInstallHistoryDataType"].as_array()).into_iter().flatten() {
        let name = h["_name"].as_str().unwrap_or("");
        let interesting = ["macOS", "Security Response", "Background Security", "Safari"]
            .iter().any(|p| name.starts_with(p));
        let Some(date) = h["install_date"].as_str() else { continue };
        if interesting && last.map(|l| date > l).unwrap_or(true) {
            last = Some(date);
        }
    }
    // install dates from apple are already iso ("2026-01-31T16:52:16Z");
    // older tools emit "2026-01-31 16:52:16 +0000", which gets reshaped
    let last_iso = last.map(|d| {
        let d = d.trim();
        if d.contains('T') {
            d.to_string()
        } else {
            let (date, time) = d.split_once(' ').unwrap_or((d, ""));
            format!("{}T{}Z", date, time.split_whitespace().next().unwrap_or(""))
        }
    });
    json!({
        "pending": pending,
        "last_installed": last_iso,
    })
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn waiting_updates_list_with_versions() {
        let swu = "\nSoftware Update found the following new or updated software:\n\
 * Label: macOS Tahoe 27.1.2-123456\n\t Title: macOS Tahoe, Version: 27.1.2, Size: 2141616K\n\
 * Label: SafariHistoryRemoval-1.0\n\t Title: Safari History Removal, Version: 1.0, Size: 12K\n";
        let v = parse(swu, None);
        let pending = v["pending"].as_array().unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0], "macOS Tahoe 27.1.2");
        assert_eq!(pending[1], "Safari History Removal 1.0");
    }

    #[test]
    fn no_updates_is_an_empty_list() {
        let v = parse("No new software available.\n", None);
        assert_eq!(v["pending"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn the_newest_system_install_wins() {
        let history = serde_json::json!({"SPInstallHistoryDataType": [
            {"_name": "macOS 15.7.2", "install_date": "2026-01-31T16:52:16Z"},
            {"_name": "Xcode", "install_date": "2026-11-01T10:00:00Z"},
            {"_name": "Security Response", "install_date": "2026-11-20T09:41:22Z"},
            {"_name": "Safari", "install_date": "2026-10-02T08:00:00Z"},
        ]});
        let v = parse("No new software available.\n", Some(&history));
        assert_eq!(v["last_installed"], "2026-11-20T09:41:22Z");
    }

    #[test]
    fn a_space_separated_install_date_is_reshaped() {
        let history = serde_json::json!({"SPInstallHistoryDataType": [
            {"_name": "macOS", "install_date": "2026-11-20 09:41:22 +0000"},
        ]});
        let v = parse("No new software available.\n", Some(&history));
        assert_eq!(v["last_installed"], "2026-11-20T09:41:22Z");
    }

    #[test]
    fn a_title_that_already_has_the_version_is_not_doubled() {
        let swu = "* Label: Command Line Tools for Xcode 27.2-27.2\n\t \
                   Title: Command Line Tools for Xcode 27.2, Version: 27.2, Size: 123K\n";
        let v = parse(swu, None);
        assert_eq!(v["pending"][0], "Command Line Tools for Xcode 27.2");
    }

    #[test]
    fn a_missing_history_leaves_the_date_null() {
        let v = parse("No new software available.\n", None);
        assert_eq!(v["last_installed"], Value::Null);
    }
}
