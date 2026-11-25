use serde_json::{json, Value};
use std::process::Command;

/// the built-in safety switches: antivirus, firewall, disk encryption.
/// mac reads its four system commands; linux checks ufw when it exists and
/// leaves the rest honest nulls - there is no universal linux answer yet.
pub fn collect() -> Value {
    #[cfg(target_os = "macos")]
    return mac();
    #[cfg(target_os = "linux")]
    return linux();
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    Value::Null
}

#[cfg(target_os = "macos")]
fn mac() -> Value {
    let run = |cmd: &str, args: &[&str]| Command::new(cmd).args(args).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    let fde = run("fdesetup", &["status"]);
    let fw = run("/usr/libexec/ApplicationFirewall/socketfilterfw", &["--getglobalstate"]);
    let gk = run("spctl", &["--status"]);
    let sip = run("csrutil", &["status"]);
    let xprotect = run("defaults", &[
        "read", "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
        "CFBundleShortVersionString"]);
    parse(&fde, &fw, &gk, &sip, xprotect.trim())
}

/// testable core over the four command outputs
#[cfg(target_os = "macos")]
fn parse(fde: &str, firewall: &str, gatekeeper: &str, sip: &str, xprotect: &str) -> Value {
    let said = |hay: &str, yes: &str, no: &str| -> Value {
        if hay.to_lowercase().contains(yes) { Value::Bool(true) }
        else if hay.to_lowercase().contains(no) { Value::Bool(false) }
        else { Value::Null }
    };
    let xprotect = xprotect.trim();
    json!({
        // xprotect is the mac's built-in antivirus; it is always on, so the
        // flag is null rather than a constant yes
        "av_name": "xprotect",
        "av_enabled": Value::Null,
        "av_uptodate": Value::Null,
        "firewall_on": said(firewall, "enabled", "disabled"),
        "disk_encryption": if fde.contains("FileVault is On") { Value::from("on") }
            else if fde.contains("FileVault is Off") { Value::from("off") } else { Value::Null },
        "gatekeeper": said(gatekeeper, "assessments enabled", "assessments disabled"),
        "sip": said(sip, "status: enabled", "status: disabled"),
        "xprotect_version": if xprotect.is_empty() || xprotect.len() > 60 { Value::Null } else { xprotect.into() },
        "tpm_version": Value::Null,
        "secure_boot": Value::Null,
    })
}

#[cfg(target_os = "linux")]
fn linux() -> Value {
    // ufw exists on most family-friendly distros; its absence is a null, not a "no"
    let ufw = Command::new("ufw").arg("status").output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
    let firewall_on = match ufw.as_deref() {
        Some(s) if s.contains("Status: active") => Value::Bool(true),
        Some(s) if s.contains("Status: inactive") => Value::Bool(false),
        _ => Value::Null,
    };
    json!({
        "av_name": Value::Null,
        "av_enabled": Value::Null,
        "av_uptodate": Value::Null,
        "firewall_on": firewall_on,
        "disk_encryption": Value::Null,
        "gatekeeper": Value::Null,
        "sip": Value::Null,
        "xprotect_version": Value::Null,
        "tpm_version": Value::Null,
        "secure_boot": Value::Null,
    })
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn the_default_hardened_mac_parses() {
        let v = parse(
            "FileVault is On.\n",
            "Firewall is enabled. (State = 1)\n",
            "assessments enabled\n",
            "System Integrity Protection status: enabled.\n",
            "2190");
        assert_eq!(v["disk_encryption"], "on");
        assert_eq!(v["firewall_on"], true);
        assert_eq!(v["gatekeeper"], true);
        assert_eq!(v["sip"], true);
        assert_eq!(v["xprotect_version"], "2190");
        assert_eq!(v["av_name"], "xprotect");
    }

    #[test]
    fn everything_off_is_reported_off_not_null() {
        let v = parse(
            "FileVault is Off.\n",
            "Firewall is disabled. (State = 0)\n",
            "assessments disabled\n",
            "System Integrity Protection status: disabled.\n",
            "");
        assert_eq!(v["disk_encryption"], "off");
        assert_eq!(v["firewall_on"], false);
        assert_eq!(v["gatekeeper"], false);
        assert_eq!(v["sip"], false);
        assert_eq!(v["xprotect_version"], Value::Null);
    }

    #[test]
    fn command_failures_stay_null() {
        let v = parse("", "", "", "", "");
        assert_eq!(v["disk_encryption"], Value::Null);
        assert_eq!(v["firewall_on"], Value::Null);
        assert_eq!(v["gatekeeper"], Value::Null);
        assert_eq!(v["sip"], Value::Null);
    }
}
