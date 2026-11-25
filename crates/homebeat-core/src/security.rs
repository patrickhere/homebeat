use serde_json::{json, Value};
use std::process::Command;

/// the built-in safety switches: antivirus, firewall, disk encryption.
/// mac reads its four system commands; windows asks one powershell for
/// everything and decodes it here; linux checks ufw when it exists and
/// leaves the rest honest nulls.
pub fn collect() -> Value {
    #[cfg(target_os = "macos")]
    return mac();
    #[cfg(target_os = "linux")]
    return linux();
    #[cfg(target_os = "windows")]
    return windows();
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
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
    // ufw covers the debian/ubuntu world, firewalld the fedora/rhel one;
    // whichever exists answers, and a box with neither reports null,
    // which is honest - not "no firewall"
    let says = |cmd: &str, on: &str, off: &str| -> Option<bool> {
        let out = Command::new(cmd).arg("status").output().ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string());
        match out.as_deref() {
            Some(s) if s.contains(on) => Some(true),
            Some(s) if s.contains(off) => Some(false),
            _ => None,
        }
    };
    let ufw = says("ufw", "Status: active", "Status: inactive");
    let firewalld = {
        let out = Command::new("firewall-cmd").arg("--state").output().ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        match out.as_deref() {
            Some("running") => Some(true),
            Some("not running") => Some(false),
            _ => None,
        }
    };
    // nixos and friends run plain nftables with no helper cli: the
    // service's own state is the best cheap answer
    let nft = {
        let out = Command::new("systemctl").args(["is-active", "nftables"]).output().ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        match out.as_deref() {
            Some("active") => Some(true),
            Some("inactive") | Some("failed") => Some(false),
            _ => None,
        }
    };
    let firewall_on = ufw.or(firewalld).or(nft);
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

#[cfg(target_os = "windows")]
fn windows() -> Value {
    // one powershell visit for all of it: av products, defender, firewall
    // profiles, bitlocker (the shell trick, no admin needed), secure boot,
    // tpm. the one-shot script proved every one of these reads out.
    let script = r#"
$avs = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue) |
    ForEach-Object { @{ name = [string]$_.displayName; state = [int]$_.productState } }
$mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
$fw = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue) | ForEach-Object { @{ profile = [string]$_.Name; enabled = [bool]$_.Enabled } }
$bl = $null
# Get-BitLockerVolume is the real answer and works from SYSTEM; the shell
# property below needs a user session but asks nothing of the admin token
try {
    $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction SilentlyContinue
    if ($v) {
        if ($v.ProtectionStatus -eq 1) { $bl = 6 } elseif ($v.ProtectionStatus -eq 0) { $bl = 2 }
    }
} catch { }
if ($null -eq $bl) {
    try { $bl = (New-Object -ComObject Shell.Application).NameSpace("$($env:SystemDrive)\").Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch { }
}
$sb = $null
try { $sb = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue).UEFISecureBootEnabled } catch { }
$tpm = $null
try { $tpm = (tpmtool getdeviceinformation | Out-String) } catch { }
[ordered]@{
    avs = $avs
    defender = if ($mp) { @{ enabled = [bool]$mp.AntivirusEnabled; realtime = [bool]$mp.RealTimeProtectionEnabled; sig_days = [math]::Round(((Get-Date) - $mp.AntivirusSignatureLastUpdated).TotalDays, 1) } } else { $null }
    firewall = $fw
    bitlocker = $bl
    secure_boot = $sb
    tpm = $tpm
} | ConvertTo-Json -Compress -Depth 4
"#;
    let out = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", script]).output();
    let data: Value = match out {
        Ok(o) if o.status.success() => match serde_json::from_slice(&o.stdout) {
            Ok(v) => v,
            Err(_) => return Value::Null,
        },
        _ => return Value::Null,
    };
    parse(&data)
}

/// testable core over the powershell json
#[cfg(target_os = "windows")]
fn parse(data: &Value) -> Value {
    // av products report a packed productState int; the hex middle byte
    // says on/off, the last byte says up to date
    let mut names: Vec<String> = Vec::new();
    let mut enabled: Option<bool> = None;
    let mut uptodate: Option<bool> = None;
    for av in data["avs"].as_array().into_iter().flatten() {
        let name = av["name"].as_str().unwrap_or_default().to_string();
        if name.is_empty() {
            continue;
        }
        names.push(name);
        let Some(state) = av["state"].as_i64() else { continue };
        let hex = format!("{state:06x}");
        if hex.len() >= 6 {
            let on = matches!(&hex[2..4], "10" | "11");
            let current = &hex[4..6] == "00";
            if on {
                enabled = Some(true);
                uptodate = uptodate.or(Some(current));
            } else if enabled.is_none() {
                enabled = Some(false);
            }
        }
    }
    let defender = &data["defender"];
    if defender.is_object() {
        if names.is_empty() {
            names.push("Microsoft Defender".into());
        }
        if enabled.is_none() {
            enabled = defender["enabled"].as_bool()
                .and_then(|e| if e { defender["realtime"].as_bool() } else { Some(false) });
        }
        if uptodate.is_none() {
            uptodate = defender["sig_days"].as_f64().map(|d| d < 7.0);
        }
    }
    let firewall_on = data["firewall"].as_array()
        .filter(|a| !a.is_empty())
        .map(|a| a.iter().all(|p| p["enabled"] == Value::Bool(true)));
    // bitlocker's shell property: 0/2/4 are off states, 1/6 on, 3 encrypting,
    // 5 suspended
    let enc = match data["bitlocker"].as_i64() {
        Some(1) | Some(6) => Some("on"),
        Some(3) => Some("on (encrypting)"),
        Some(5) => Some("suspended"),
        Some(2) => Some("off"),
        Some(4) => Some("off (decrypting)"),
        Some(0) => Some("not available"),
        _ => None,
    };
    // tpmtool's report: every line is dash-prefixed table dressing, so
    // "-TPM Present: True/False" and "-TPM Version: 2.0"
    let tpm = match data["tpm"].as_str() {
        Some(t) if t.contains("TPM Present: False") => Some("none".to_string()),
        Some(t) => t.lines().find_map(|l| {
                let l = l.trim().trim_start_matches('-').trim();
                l.strip_prefix("TPM Version:").map(|v| v.trim().to_string())
            }).filter(|v| !v.is_empty()),
        None => None,
    };
    json!({
        "av_name": names.join(", "),
        "av_enabled": enabled,
        "av_uptodate": uptodate,
        "firewall_on": firewall_on,
        "disk_encryption": enc,
        "gatekeeper": Value::Null,
        "sip": Value::Null,
        "xprotect_version": Value::Null,
        "tpm_version": tpm,
        "secure_boot": data["secure_boot"].as_i64().map(|v| v == 1),
    })
}

#[cfg(all(test, target_os = "windows"))]
mod windows_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defender_on_and_current_with_firewall_parsers() {
        // productState 397568 hex 061010 00: on, current - a real defender shape
        let data = json!({
            "avs": [{"name": "Windows Defender", "state": 397568}],
            "defender": {"enabled": true, "realtime": true, "sig_days": 0.4},
            "firewall": [{"profile": "Domain", "enabled": true}, {"profile": "Public", "enabled": true}],
            "bitlocker": 6,
            "secure_boot": 1,
            "tpm": "TPM Present: True\r\n-TPM Version: 2.0\r\n",
        });
        let v = parse(&data);
        assert_eq!(v["av_name"], "Windows Defender");
        assert_eq!(v["av_enabled"], true);
        assert_eq!(v["av_uptodate"], true);
        assert_eq!(v["firewall_on"], true);
        assert_eq!(v["disk_encryption"], "on");
        assert_eq!(v["secure_boot"], true);
        assert_eq!(v["tpm_version"], "2.0");
    }

    #[test]
    fn a_disabled_av_and_one_open_firewall_profile_report_off() {
        let data = json!({
            "avs": [{"name": "Third-party AV", "state": 262144}], // hex 040000: off
            "defender": null,
            "firewall": [{"profile": "Domain", "enabled": true}, {"profile": "Public", "enabled": false}],
            "bitlocker": 2,
            "secure_boot": 0,
        });
        let v = parse(&data);
        assert_eq!(v["av_enabled"], false);
        assert_eq!(v["firewall_on"], false);
        assert_eq!(v["disk_encryption"], "off");
        assert_eq!(v["secure_boot"], false);
    }

    #[test]
    fn nothing_answered_is_nulls_not_guesses() {
        let v = parse(&json!({}));
        assert_eq!(v["av_enabled"], Value::Null);
        assert_eq!(v["firewall_on"], Value::Null);
        assert_eq!(v["disk_encryption"], Value::Null);
        assert_eq!(v["secure_boot"], Value::Null);
    }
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
