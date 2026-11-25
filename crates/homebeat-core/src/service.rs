//! the os service that keeps the agent running: launchd on mac, systemd on
//! linux. the config text is pure so it can be tested anywhere; the install
//! steps that write files and call launchctl/systemd are platform-gated in
//! the binary.
use std::process::Command;

pub const LABEL: &str = "dev.homebeat.agent";
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub const BIN: &str = "/usr/local/bin/homebeat";
#[cfg(target_os = "windows")]
pub const BIN: &str = r"C:\ProgramData\homebeat\homebeat.exe";
#[cfg(target_os = "windows")]
pub const TASK_NAME: &str = "homebeat";

#[cfg(target_os = "macos")]
pub const PLIST_PATH: &str = "/Library/LaunchDaemons/dev.homebeat.agent.plist";
#[cfg(target_os = "linux")]
pub const UNIT_PATH: &str = "/etc/systemd/system/homebeat.service";

/// the launchd daemon: starts at boot, restarts if it dies, logs beside the
/// state files
#[cfg(target_os = "macos")]
pub fn plist(log_path: &str) -> String {
    format!(
r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{BIN}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log_path}</string>
    <key>StandardErrorPath</key>
    <string>{log_path}</string>
</dict>
</plist>
"#)
}

/// the systemd unit: starts at boot, restarts if it dies
#[cfg(target_os = "linux")]
pub fn unit() -> String {
    format!(
r#"[Unit]
Description=homebeat agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart={BIN} daemon
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target
"#)
}

/// root/admin check without a libc dependency. unix asks `id -u`; windows
/// asks `net session`, which only an elevated shell can answer.
pub fn is_root() -> bool {
    #[cfg(windows)]
    {
        Command::new("net").args(["session"]).output().ok()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        Command::new("id").arg("-u").output().ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
            .unwrap_or(false)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn the_plist_is_a_real_launchd_config() {
        let p = plist("/tmp/hb.log");
        assert!(p.contains("<string>dev.homebeat.agent</string>"));
        assert!(p.contains("<string>/usr/local/bin/homebeat</string>"));
        assert!(p.contains("<string>daemon</string>"));
        assert!(p.contains("<true/>")); // RunAtLoad and KeepAlive
        assert!(p.contains("/tmp/hb.log"));
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn the_unit_is_a_real_systemd_config() {
        let u = unit();
        assert!(u.contains("ExecStart=/usr/local/bin/homebeat daemon"));
        assert!(u.contains("Restart=always"));
        assert!(u.contains("WantedBy=multi-user.target"));
        assert!(u.contains("After=network-online.target"));
    }
}
