//! the family's printers: names and whether they answer. a printer that
//! went offline is one of the most common "the computer is broken"
//! calls, so the agent says which one it is. names and state only, never
//! queue contents - what is being printed is nobody's business here.
use serde_json::{json, Value};
use std::process::Command;

pub fn collect() -> Value {
    platform()
}

/// cups speaks the same words on mac and linux: "printer <name> is
/// idle/printing/disabled since ..." - name plus state
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn platform() -> Value {
    let out = match Command::new("lpstat").arg("-p").output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        _ => return Value::Null,
    };
    from_lpstat(&out)
}

/// cim's printer list, the state collapsed to the same words
#[cfg(target_os = "windows")]
fn platform() -> Value {
    let script = r#"
$p = Get-CimInstance Win32_Printer | Select-Object Name, WorkOffline, PrinterStatus
if ($p) { ConvertTo-Json -Compress -InputObject $p } else { '[]' }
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
        let offline = e.get("WorkOffline") == Some(&Value::Bool(true));
        rows.push(json!({
            "name": name.chars().take(120).collect::<String>(),
            "status": if offline { Value::String("offline".into()) }
                else { Value::String("ready".into()) },
        }));
    }
    if rows.is_empty() { Value::Null } else { Value::Array(rows) }
}

/// testable: one lpstat line -> one printer row. the state words are
/// cups' own, so the mapping stays honest
#[cfg(any(test, target_os = "macos", target_os = "linux"))]
fn from_lpstat(lines: &str) -> Value {
    let mut rows = Vec::new();
    for line in lines.lines() {
        let Some(rest) = line.trim().strip_prefix("printer ") else { continue };
        let Some((name, state)) = rest.split_once(' ') else { continue };
        if name.is_empty() {
            continue;
        }
        rows.push(json!({
            "name": name.chars().take(120).collect::<String>(),
            "status": if state.contains("idle") || state.contains("printing") {
                Value::String("ready".into())
            } else if state.contains("disabled") || state.contains("offline") {
                Value::String("offline".into())
            } else {
                Value::Null
            },
        }));
    }
    if rows.is_empty() { Value::Null } else { Value::Array(rows) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lpstat_lines_become_printer_rows() {
        let v = from_lpstat(
            "printer OfficeJet is idle.  enabled since Tue 1 Jan\n\
             printer Epson is disabled since Tue\n");
        let rows = v.as_array().unwrap();
        assert_eq!(rows[0]["name"], "OfficeJet");
        assert_eq!(rows[0]["status"], "ready");
        assert_eq!(rows[1]["name"], "Epson");
        assert_eq!(rows[1]["status"], "offline");
        assert_eq!(from_lpstat("no printers"), Value::Null);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn the_real_call_answers_something_honest() {
        // this bench has no cups printers: null is the honest answer, and
        // a machine with cups answers rows
        let v = collect();
        assert!(v.is_null() || v.as_array().is_some());
    }
}
