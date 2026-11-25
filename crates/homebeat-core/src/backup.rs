use serde_json::{json, Value};
use std::process::Command;

/// whether backups are set up and when the last one ran. macs read time
/// machine; linux has no universal answer, so it reports null rather than
/// pretending "none" is the same as "unknown".
pub fn collect() -> Value {
    #[cfg(target_os = "macos")]
    return mac();
    #[cfg(not(target_os = "macos"))]
    Value::Null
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
