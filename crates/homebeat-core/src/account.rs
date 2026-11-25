use serde_json::{json, Value};
use std::process::Command;

/// who is logged in and whether they can administer the machine.
/// `id` behaves the same on mac and linux, so one collector serves both;
/// windows has no `id`, so it reports nothing rather than empty strings.
pub fn collect() -> Value {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let user = capture(|| Command::new("id").arg("-un").output());
        let groups = capture(|| Command::new("id").args(["-Gn"]).output());
        parse(&user, &groups)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    Value::Null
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
}
