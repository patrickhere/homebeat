use serde_json::{json, Value};
use std::process::Command;

/// who is logged in and whether they can administer the machine. the agent
/// runs as a system service, so "who am i" would answer root on unix; the
/// family member is whoever owns the console (mac: /dev/console, linux:
/// `who`). windows reports the session user and the admin sid.
pub fn collect() -> Value {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let user = console_user().unwrap_or_default();
        let groups = capture(|| Command::new("id").args(["-Gn", &user]).output());
        parse(&user, &groups)
    }
    #[cfg(target_os = "windows")]
    {
        let user = std::env::var("USERNAME").unwrap_or_default();
        let groups = capture(|| Command::new("whoami").args(["/groups", "/fo", "csv"]).output());
        // the administrators sid in the group list: a uac-filtered token
        // still lists it, exactly like the one-shot script proved
        let is_admin = groups.contains("S-1-5-32-544");
        parse(&user, &if is_admin { "admin".into() } else { String::new() })
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    Value::Null
}

/// the person sitting at the machine, or none if nobody is logged in
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn console_user() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        let name = capture(|| Command::new("stat").args(["-f", "%Su", "/dev/console"]).output());
        valid_name(name)
    }
    #[cfg(target_os = "linux")]
    {
        let who = capture(|| Command::new("who").output());
        console_from_who(&who)
    }
}

#[cfg(target_os = "macos")]
fn valid_name(name: String) -> Option<String> {
    if name.is_empty() || name == "root" { None } else { Some(name) }
}

/// testable: the `who` lines a linux box prints. the graphical session is
/// the one on :0 (or the console); headless boxes answer none and the
/// collector reports no account rather than the service's root.
#[cfg(target_os = "linux")]
fn console_from_who(who: &str) -> Option<String> {
    for line in who.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 && (cols[1] == ":0" || cols[1] == "console" || cols[1].starts_with(":0")) {
            let name = cols[0];
            if !name.is_empty() && name != "root" {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// testable core: a user name and a space-separated group list
pub fn parse(user: &str, groups: &str) -> Value {
    // admin answers "yes" on mac, "wheel"/"sudo" on linux; root's wheel
    // membership counts too, and it should
    let is_admin = groups.split_whitespace().any(|g| matches!(g, "admin" | "wheel" | "sudo"));
    json!({
        "username": cut(user),
        "is_admin": is_admin,
    })
}

fn cut(s: &str) -> Value {
    let t = s.trim();
    if t.is_empty() || t.len() > 120 { Value::Null } else { Value::String(t.into()) }
}

fn capture(f: impl FnOnce() -> std::io::Result<std::process::Output>) -> String {
    match f() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_user_and_standard_user_differ() {
        let a = parse("patrick", "staff com.apple.sharepoint.group admin _appserverusr");
        assert_eq!(a["username"], "patrick");
        assert_eq!(a["is_admin"], true);
        let b = parse("grandma", "grandma");
        assert_eq!(b["username"], "grandma");
        assert_eq!(b["is_admin"], false);
        let c = parse("", "");
        assert_eq!(c["username"], Value::Null);
        assert_eq!(c["is_admin"], false);
    }

    #[test]
    fn linux_admin_groups_count() {
        assert_eq!(parse("pat", "pat wheel sudo")["is_admin"], true);
        assert_eq!(parse("pat", "pat dialout")["is_admin"], false);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn root_console_means_nobody_is_logged_in() {
        assert_eq!(valid_name("root".into()), None);
        assert_eq!(valid_name("".into()), None);
        assert_eq!(valid_name("patrick".into()), Some("patrick".into()));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[test]
    fn the_graphical_session_user_wins() {
        let who = "patrick :0           2026-11-25 07:00 (:0)\n\
                   sshd    ?             2026-11-25 06:58\n";
        assert_eq!(console_from_who(who), Some("patrick".into()));
    }

    #[test]
    fn headless_boxes_answer_none() {
        assert_eq!(console_from_who("sshd ? 2026-11-25 06:58"), None);
        assert_eq!(console_from_who(""), None);
    }

    #[test]
    fn root_at_the_console_is_not_the_answer() {
        assert_eq!(console_from_who("root console 2026-11-25 06:00"), None);
    }
}
