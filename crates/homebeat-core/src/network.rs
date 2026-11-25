//! the network interfaces: name, kind, is it up, its local addresses.
//! never the wifi network's name and never anything beyond the lan: the
//! privacy line the checkup scripts drew.
use serde_json::{json, Value};
use std::process::Command;

pub fn collect() -> Value {
    platform()
}

#[cfg(target_os = "macos")]
fn platform() -> Value {
    // ifconfig names the interfaces and their state; inet lines carry
    // the lan addresses. lo0 is the machine talking to itself, not a
    // network
    let list = match Command::new("ifconfig").arg("-l").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        _ => return Value::Null,
    };
    let mut rows = Vec::new();
    // en*, bridge*, vlan* are the adapters a family plugs things into;
    // gif0/stf0/XHC* are kernel plumbing, and listing them as "networks"
    // would be noise
    for name in list.split_whitespace().filter(|n| {
        (n.starts_with("en") || n.starts_with("bridge") || n.starts_with("vlan"))
            && *n != "lo0"
    }) {
        let details = match Command::new("ifconfig").arg(name).output() {
            Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
            _ => continue,
        };
        let up = details.lines().any(|l| l.contains("status: active")
            || (l.contains("flags=") && l.contains("UP") && details.contains("inet ")));
        let addresses: Vec<&str> = details.lines()
            .filter_map(|l| l.trim().strip_prefix("inet "))
            .filter_map(|l| l.split_whitespace().next())
            .filter(|a| *a != "127.0.0.1")
            .collect();
        rows.push(json!({
            "name": name,
            // ifconfig does not say wifi vs ethernet on its own; a guess
            // here would be a lie, so kind stays null until something
            // honest names the adapter type
            "kind": Value::Null,
            "up": up,
            "addresses": addresses,
        }));
    }
    if rows.is_empty() { Value::Null } else { Value::Array(rows) }
}

/// /sys/class/net needs nothing installed: name and operstate per
/// interface; `ip -j` adds the addresses where it exists
#[cfg(target_os = "linux")]
fn platform() -> Value {
    let entries = match std::fs::read_dir("/sys/class/net") {
        Ok(e) => e.filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n != "lo")
            .collect::<Vec<_>>(),
        Err(_) => return Value::Null,
    };
    if entries.is_empty() {
        return Value::Null;
    }
    let ip_json = Command::new("ip").args(["-j", "addr"]).output().ok()
        .filter(|o| o.status.success())
        .map(|o| serde_json::from_slice::<Value>(&o.stdout).ok())
        .flatten();
    let mut rows = Vec::new();
    for name in entries {
        let state = std::fs::read_to_string(format!("/sys/class/net/{name}/operstate"))
            .unwrap_or_default().trim().to_string();
        let mut addresses: Vec<String> = Vec::new();
        if let Some(list) = ip_json.as_ref().and_then(Value::as_array) {
            for i in list {
                if i.get("ifname").and_then(Value::as_str) != Some(name.as_str()) {
                    continue;
                }
                for a in i.get("addr_info").and_then(Value::as_array).into_iter().flatten() {
                    if a.get("family").and_then(Value::as_str) == Some("inet") {
                        if let Some(ip) = a.get("local").and_then(Value::as_str) {
                            addresses.push(ip.to_string());
                        }
                    }
                }
            }
        }
        rows.push(json!({
            "name": name,
            "kind": net_kind(&name),
            "up": state == "up",
            "addresses": addresses,
        }));
    }
    Value::Array(rows)
}

#[cfg(target_os = "linux")]
fn net_kind(name: &str) -> Option<&'static str> {
    if name.starts_with("en") || name.starts_with("eth") {
        Some("ethernet")
    } else if name.starts_with("wl") {
        Some("wifi")
    } else {
        None
    }
}

/// Get-NetAdapter: the admin's adapter list, names and state, no ssids
#[cfg(target_os = "windows")]
fn platform() -> Value {
    let script = r#"
$a = Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, MacAddress
if ($a) { ConvertTo-Json -Compress -InputObject $a } else { '[]' }
"#;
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
    let mut rows = Vec::new();
    for e in entries.into_iter().take(64) {
        let name = e.get("Name").and_then(Value::as_str).unwrap_or_default().trim();
        if name.is_empty() {
            continue;
        }
        let status = e.get("Status").and_then(Value::as_str).unwrap_or_default();
        let desc = e.get("InterfaceDescription").and_then(Value::as_str).unwrap_or_default();
        let kind = if desc.contains("Wireless") || desc.contains("Wi-Fi") {
            "wifi"
        } else if desc.contains("Ethernet") {
            "ethernet"
        } else {
            ""
        };
        rows.push(json!({
            "name": name.chars().take(120).collect::<String>(),
            "kind": if kind.is_empty() { Value::Null } else { Value::String(kind.into()) },
            "up": status == "Up",
            "addresses": [],
        }));
    }
    if rows.is_empty() { Value::Null } else { Value::Array(rows) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn the_interface_list_names_real_adapters() {
        let v = collect();
        let arr = v.as_array().expect("this bench has network interfaces");
        assert!(!arr.is_empty());
        // the loopback never counts
        for i in arr {
            assert_ne!(i["name"].as_str().unwrap_or(""), "lo0");
            assert!(i["up"].is_boolean());
        }
        // a bench online for the family dashboard has at least one up iface
        assert!(arr.iter().any(|i| i["up"] == Value::Bool(true)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn interface_kinds_follow_the_name_prefixes() {
        assert!(matches!(net_kind("enp3s0"), Some("ethernet")));
        assert!(matches!(net_kind("wlan0"), Some("wifi")));
        assert!(net_kind("tun0").is_none());
    }
}

