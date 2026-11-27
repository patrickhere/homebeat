use serde_json::{json, Value};
use std::process::Command;

/// which system updates are waiting and when the last one landed. mac asks
/// apple, windows asks the windows update session itself, linux asks its
/// package manager. note the cost: both talks can take 30s+, so
/// per-category scheduling (the daemon's cache) is what makes this cheap.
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

/// whichever package manager this distro ships answers "what is
/// waiting"; none found is a null, not a guess
#[cfg(target_os = "linux")]
fn linux() -> Value {
    if let Some(pending) = apt_pending() {
        return json!({ "pending": pending, "last_installed": dpkg_last() });
    }
    if let Some(pending) = dnf_pending() {
        return json!({ "pending": pending, "last_installed": rpm_last() });
    }
    if let Some(pending) = pacman_pending() {
        return json!({ "pending": pending, "last_installed": pacman_last() });
    }
    Value::Null
}

#[cfg(target_os = "linux")]
fn apt_pending() -> Option<Vec<String>> {
    let out = Command::new("apt").env("LC_ALL", "C").args(["list", "--upgradable"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(apt_from(&String::from_utf8_lossy(&out.stdout)))
}

/// testable: "pkg/stable 1.2 all [upgradable from: 1.0]" -> "pkg"
#[cfg(target_os = "linux")]
fn apt_from(text: &str) -> Vec<String> {
    let mut names: Vec<String> = text.lines()
        .filter(|l| l.contains("[upgradable"))
        .filter_map(|l| l.split('/').next())
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .take(200)
        .collect();
    names.sort();
    names
}

/// dnf's quiet check: exit 100 means updates are waiting, and the lines
/// with a leading package name are the packages
#[cfg(target_os = "linux")]
fn dnf_pending() -> Option<Vec<String>> {
    let out = Command::new("dnf").args(["-q", "check-update"]).output().ok()?;
    match out.status.code() {
        Some(0) => Some(Vec::new()),
        Some(100) => Some(dnf_from(&String::from_utf8_lossy(&out.stdout))),
        _ => return None,
    }
}

/// testable: three-column lines with a non-space lead are packages;
/// dnf's own status lines are indented or prose
#[cfg(target_os = "linux")]
fn dnf_from(text: &str) -> Vec<String> {
    let mut names: Vec<String> = text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let package = fields.next()?;
            (package.contains('.') && fields.next().is_some() && fields.next().is_some())
                .then_some(package)
        })
        .map(|n| n.to_string())
        .take(200)
        .collect();
    names.sort();
    names
}

#[cfg(target_os = "linux")]
fn pacman_pending() -> Option<Vec<String>> {
    let out = match Command::new("checkupdates").output() {
        Ok(out) if out.status.code() == Some(2) => return Some(Vec::new()),
        Ok(out) if out.status.success() => out,
        // missing, or broken: pacman-contrib doesn't pull in fakeroot, and
        // without it checkupdates exits 1. pacman's own view may be a sync
        // behind, which beats no answer
        _ => {
            let out = Command::new("pacman").arg("-Qu").output().ok()?;
            if !out.status.success() && out.status.code() != Some(1) {
                return None;
            }
            out
        }
    };
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout).lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(|n| n.to_string())
        .take(200)
        .collect();
    names.sort();
    Some(names)
}

/// dpkg rewrites a package's file list in /var/lib/dpkg/info on every
/// install and upgrade, so the newest list is the last update on the
/// debian family. its mtime is a real instant: dpkg.log has no offset,
/// and logrotate empties it every month
#[cfg(target_os = "linux")]
fn dpkg_last() -> Value {
    newest_list(std::path::Path::new("/var/lib/dpkg/info"))
}

#[cfg(target_os = "linux")]
fn newest_list(dir: &std::path::Path) -> Value {
    std::fs::read_dir(dir).into_iter().flatten().flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "list"))
        .filter_map(|e| e.metadata().ok()?.modified().ok())
        .max()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| Value::String(crate::collect::iso_from_epoch(d.as_secs())))
        .unwrap_or(Value::Null)
}

/// pacman logs every transaction, e.g.
/// "[2026-11-24T10:00:00+0100] [ALPM] upgraded curl (8.4.0-1 -> 8.5.0-1)"
#[cfg(target_os = "linux")]
fn pacman_last() -> Value {
    match std::fs::read_to_string("/var/log/pacman.log") {
        Ok(raw) => pacman_last_from(&raw),
        Err(_) => Value::Null,
    }
}

/// testable: the newest upgraded or installed line, its bracketed stamp
#[cfg(target_os = "linux")]
fn pacman_last_from(raw: &str) -> Value {
    raw.lines().rev()
        .find(|l| l.contains("[ALPM] upgraded ") || l.contains("[ALPM] installed "))
        .and_then(|l| l.strip_prefix('[')?.split(']').next())
        .and_then(crate::collect::linux_local_utc)
        .map(Value::String)
        .unwrap_or(Value::Null)
}

/// rpm keeps each package's install time in epoch seconds, so the newest
/// one is the last update on fedora
#[cfg(target_os = "linux")]
fn rpm_last() -> Value {
    match Command::new("rpm").args(["-qa", "--qf", "%{INSTALLTIME}\n"]).output() {
        Ok(out) if out.status.success() => rpm_last_from(&String::from_utf8_lossy(&out.stdout)),
        _ => Value::Null,
    }
}

#[cfg(target_os = "linux")]
fn rpm_last_from(text: &str) -> Value {
    text.lines().filter_map(|l| l.trim().parse::<u64>().ok()).max()
        .map(|epoch| Value::String(crate::collect::iso_from_epoch(epoch)))
        .unwrap_or(Value::Null)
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
    let data: Value = match serde_json::from_str(&out) {
        Ok(v) => v,
        Err(_) => return Value::Null,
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
    let mut stdout = child.stdout.take().expect("collector stdout is piped");
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        stdout.read_to_string(&mut text).ok().map(|_| text)
    });
    match child.wait_timeout(Duration::from_secs(secs)) {
        Ok(Some(status)) if status.success() => {
            reader.join().ok().flatten().unwrap_or_default()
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
#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[test]
    fn apt_lines_yield_package_names() {
        let text = "Listing...\ncurl/stable 8.5.0 all [upgradable from: 8.4.0]\n\
                    git/stable 1:2.43 all [upgradable from: 1:2.42]\nnoise\n";
        assert_eq!(apt_from(text), vec!["curl".to_string(), "git".to_string()]);
    }

    #[test]
    fn dnf_lines_yield_packages_and_skip_prose() {
        let text = "Last metadata expiration check: 1:00:00 ago\nUpgrades\n\
                    curl.x86_64            8.5.0-1  updates\n\
                    Security update";
        assert_eq!(dnf_from(text), vec!["curl.x86_64".to_string()]);
    }

    #[test]
    fn the_newest_dpkg_file_list_dates_the_last_install() {
        let dir = std::env::temp_dir().join(format!("homebeat-dpkg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(newest_list(&dir), Value::Null);
        let at = |secs| std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        for (name, secs) in [("curl:amd64.list", 1795579506), ("git.list", 1700000000), ("newer.md5sums", 1800000000)] {
            std::fs::File::create(dir.join(name)).unwrap().set_modified(at(secs)).unwrap();
        }
        assert_eq!(newest_list(&dir), "2026-11-25T04:05:06Z");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_pacman_log_dates_the_last_upgrade() {
        let raw = "[2026-11-20T08:00:00+0000] [ALPM] installed git (2.47.0-1)\n\
                   [2026-11-24T10:00:00+0100] [ALPM] upgraded curl (8.4.0-1 -> 8.5.0-1)\n\
                   [2026-11-24T10:00:05+0100] [ALPM] running '30-systemd-update.hook'...\n";
        assert_eq!(pacman_last_from(raw), "2026-11-24T09:00:00Z");
        assert_eq!(pacman_last_from("[2026-11-24T10:00:00+0100] [PACMAN] synchronizing"), Value::Null);
    }

    #[test]
    fn the_newest_rpm_install_time_wins() {
        assert_eq!(rpm_last_from("1795579506\n1700000000\n(none)\n"), "2026-11-25T04:05:06Z");
        assert_eq!(rpm_last_from(""), Value::Null);
    }
}
