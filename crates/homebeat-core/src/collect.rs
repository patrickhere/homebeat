use serde_json::{json, Value};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// how long each category's facts stay fresh. the cheap trio (os, uptime,
/// account) is always collected; anything that spawns system_profiler,
/// tmutil or softwareupdate keeps its last answer for its window so a
/// 15-minute check-in stays cheap. the updates window is a day because
/// `softwareupdate -l` talks to apple and can take 30s+.
pub const DISKS_EVERY: Duration = Duration::from_secs(6 * 3600);
pub const BATTERY_EVERY: Duration = Duration::from_secs(3600);
pub const SECURITY_EVERY: Duration = Duration::from_secs(6 * 3600);
pub const UPDATES_EVERY: Duration = Duration::from_secs(24 * 3600);
pub const BACKUP_EVERY: Duration = Duration::from_secs(3600);
/// the apps scan is the slowest thing the agent does (mac: every
/// bundle on the disk), so it is the one thing the plan cadenced to
/// once a day
pub const APPS_EVERY: Duration = Duration::from_secs(24 * 3600);
/// the sticker facts never change, but re-reading them is nearly free
pub const HARDWARE_EVERY: Duration = Duration::from_secs(24 * 3600);
pub const STARTUP_EVERY: Duration = Duration::from_secs(6 * 3600);
pub const NETWORK_EVERY: Duration = Duration::from_secs(6 * 3600);
pub const PENDING_REBOOT_EVERY: Duration = Duration::from_secs(6 * 3600);
pub const PRINTERS_EVERY: Duration = Duration::from_secs(6 * 3600);
/// name, version, build and last boot only change with a reboot, and a
/// reboot restarts the daemon. windows pays a powershell start to read them
pub const OS_EVERY: Duration = Duration::from_secs(6 * 3600);

/// last-known values per category, reused until their window expires.
/// lives in the daemon process: a restart collects everything once, which
/// is exactly what a restarted machine should do anyway.
#[derive(Default)]
pub struct Cache {
    os: Option<(Instant, Value)>,
    disks: Option<(Instant, Value)>,
    battery: Option<(Instant, Value)>,
    security: Option<(Instant, Value)>,
    updates: Option<(Instant, Value)>,
    backup: Option<(Instant, Value)>,
    hardware: Option<(Instant, Value)>,
    apps: Option<(Instant, Value)>,
    apps_delivered: Option<Instant>,
    startup: Option<(Instant, Value)>,
    network: Option<(Instant, Value)>,
    pending_reboot: Option<(Instant, Value)>,
    printers: Option<(Instant, Value)>,
}

impl Cache {
    pub fn acknowledge_checkin(&mut self) {
        self.apps_delivered = self.apps.as_ref().map(|(at, _)| *at);
    }

    fn apps_snapshot(&mut self) -> Value {
        if let Some((at, _)) = &self.apps {
            if at.elapsed() < APPS_EVERY && self.apps_delivered == Some(*at) {
                return Value::Null;
            }
        }
        slot(&mut self.apps, APPS_EVERY, crate::apps::collect)
    }
}

fn slot(slot: &mut Option<(Instant, Value)>, every: Duration, collect: impl FnOnce() -> Value) -> Value {
    if let Some((at, v)) = slot {
        if at.elapsed() < every {
            return v.clone();
        }
    }
    let v = collect();
    *slot = Some((Instant::now(), v.clone()));
    v
}

/// the full check-in body. a fresh cache (or none) collects everything,
/// which is what `homebeat check` and a just-started daemon do.
pub fn checkin_body() -> Value {
    checkin_body_with(&mut Cache::default())
}

/// the check-in body over a long-lived cache: fresh cheap facts, cached
/// expensive ones.
pub fn checkin_body_with(cache: &mut Cache) -> Value {
    // pending reboot is an os field by plan, but its probes are not
    // free on every platform, so it runs on its own window
    #[cfg(windows)]
    let update_scan = cache.updates.as_ref()
        .is_none_or(|(at, _)| at.elapsed() >= UPDATES_EVERY)
        .then(|| std::thread::spawn(crate::updates::collect));
    // a read with no last boot (windows' no-powershell fallback) is tried
    // again at the next check-in, not kept for the window
    let mut os = match &cache.os {
        Some((at, v)) if at.elapsed() < OS_EVERY => v.clone(),
        _ => {
            let v = os();
            cache.os = (!v["last_boot"].is_null()).then(|| (Instant::now(), v.clone()));
            v
        }
    };
    let uptime = uptime(&os);
    os["pending_reboot"] = slot(&mut cache.pending_reboot, PENDING_REBOOT_EVERY, pending_reboot);
    let mut body = json!({
        "schema": 1,
        "collected_at": iso_now(),
        "agent_version": crate::VERSION,
        "hostname": hostname(),
        "account": crate::account::collect(),
        "uptime_seconds": uptime,
        "os": os,
        "hardware": slot(&mut cache.hardware, HARDWARE_EVERY, crate::hardware::collect),
        "disks": slot(&mut cache.disks, DISKS_EVERY, disks),
        "battery": slot(&mut cache.battery, BATTERY_EVERY, crate::battery::collect),
        "security": slot(&mut cache.security, SECURITY_EVERY, crate::security::collect),
        "backup": slot(&mut cache.backup, BACKUP_EVERY, crate::backup::collect),
        "apps": cache.apps_snapshot(),
        "startup": slot(&mut cache.startup, STARTUP_EVERY, crate::startup::collect),
        "network": slot(&mut cache.network, NETWORK_EVERY, crate::network::collect),
        "printers": slot(&mut cache.printers, PRINTERS_EVERY, crate::printers::collect),
        "agent": agent_self(),
    });
    #[cfg(windows)]
    if let Some(scan) = update_scan {
        // a scan that ran out of time (a cold boot is slow) is retried at
        // the next check-in instead of kept for a day
        let v = scan.join().unwrap_or(Value::Null);
        cache.updates = (!v.is_null()).then(|| (Instant::now(), v.clone()));
        body["updates"] = v;
        return body;
    }
    body["updates"] = slot(&mut cache.updates, UPDATES_EVERY, crate::updates::collect);
    body
}

/// what the agent knows about itself: the running version, when this
/// machine joined, when it last took an update. read from the state
/// files, so it is honest even under a fresh binary
fn agent_self() -> Value {
    let dir = crate::state_dir().ok();
    let read = |name: &str| dir.as_ref().and_then(|d| {
        std::fs::read_to_string(d.join(name)).ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    });
    json!({
        "version": crate::VERSION,
        "last_update": last_update(read("update.json"), crate::VERSION),
        "enrolled_at": read("config.json").and_then(|c| c.get("enrolled_at").cloned())
            .filter(|v| v.is_string()).unwrap_or(Value::Null),
    })
}

/// an update record for another version (a hand downgrade, a reinstall)
/// says nothing about what runs now
fn last_update(record: Option<Value>, running: &str) -> Value {
    record.filter(|u| u.get("version").and_then(Value::as_str) == Some(running))
        .and_then(|u| u.get("at").cloned())
        .unwrap_or(Value::Null)
}

/// what enroll says about the machine before it has an id.
pub fn enroll_body() -> Value {
    let os = os();
    json!({
        "hostname": hostname(),
        "platform": os.get("platform").cloned().unwrap_or(Value::Null),
        "os": os_name(&os),
        "agent_version": crate::VERSION,
    })
}

#[cfg(not(windows))]
fn run(cmd: &str) -> Option<String> {
    Command::new(cmd).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(not(windows))]
fn hostname() -> Value {
    // arch and friends ship no `hostname` binary; uname -n is everywhere
    // posix, and /proc is the no-tools floor on linux
    let candidates = vec![
        run("hostname"),
        run_arg("uname", "-n"),
        #[cfg(target_os = "linux")]
        std::fs::read_to_string("/proc/sys/kernel/hostname").ok()
            .map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
    ];
    if let Some(n) = candidates.into_iter().flatten().next() {
        Value::String(n)
    } else {
        Value::Null
    }
}

/// the name hostname.exe prints, without starting it
#[cfg(windows)]
fn hostname() -> Value {
    use windows_sys::Win32::System::SystemInformation::{ComputerNameDnsHostname, GetComputerNameExW};
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // len is the buffer's size in u16s going in and the name's length coming out
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) };
    if ok == 0 || len == 0 {
        return Value::Null;
    }
    Value::String(String::from_utf16_lossy(&buf[..len as usize]))
}

#[cfg(not(windows))]
fn run_arg(cmd: &str, arg: &str) -> Option<String> {
    Command::new(cmd).arg(arg).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "macos")]
fn os() -> Value {
    let sw = Command::new("sw_vers").output();
    let (mut name, mut version) = (None, None);
    if let Ok(out) = sw {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some((k, v)) = line.split_once(':') {
                match k.trim() {
                    "ProductName" => name = Some(v.trim().to_string()),
                    "ProductVersion" => version = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }
    }
    let build = run("uname").filter(|u| !u.contains('-'));
    json!({
        "platform": "mac",
        "name": name.unwrap_or_else(|| "macOS".into()),
        "version": version,
        "build": build,
        "arch": std::env::consts::ARCH,
        "last_boot": last_boot(),
    })
}

#[cfg(target_os = "linux")]
fn os() -> Value {
    // /etc/os-release: NAME= and VERSION_ID=, the two fields every distro ships
    let mut name = None;
    let mut version = None;
    if let Ok(raw) = std::fs::read_to_string("/etc/os-release") {
        let mut build_id = None;
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once('=') {
                let v = v.trim_matches('"');
                match k {
                    "NAME" => name = Some(v.to_string()),
                    "VERSION_ID" => version = Some(v.to_string()),
                    // arch has no VERSION_ID; its answer to "which version"
                    // is honestly "rolling"
                    "BUILD_ID" => build_id = Some(v.to_string()),
                    _ => {}
                }
            }
        }
        if version.is_none() {
            version = build_id;
        }
    }
    let build = Command::new("uname").arg("-r").output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    json!({
        "platform": "linux",
        "name": name,
        "version": version,
        "build": build,
        "arch": std::env::consts::ARCH,
        "last_boot": last_boot(),
    })
}

/// windows ships none of the posix tools the other collectors lean on.
/// one CIM visit answers the real os block: product name, display
/// version, build with its update revision, and the last boot.
#[cfg(target_os = "windows")]
fn os() -> Value {
    let script = r#"
$os = Get-CimInstance Win32_OperatingSystem
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$build = $null
if ($cv -and $cv.CurrentBuild) {
    $build = [string]$cv.CurrentBuild
    if ($cv.UBR) { $build = "$build.$($cv.UBR)" }
}
[ordered]@{
    name = [string]$os.Caption
    version = if ($cv) { [string]$cv.DisplayVersion } else { $null }
    build = $build
    arch = $env:PROCESSOR_ARCHITECTURE
    last_boot = if ($os.LastBootUpTime) { $os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { $null }
} | ConvertTo-Json -Compress
"#;
    let out = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", script]).output();
    let data: Value = match out {
        Ok(o) if o.status.success() => match serde_json::from_slice(&o.stdout) {
            Ok(v) => v,
            Err(_) => return os_fallback(),
        },
        _ => return os_fallback(),
    };
    let mut name = data["name"].as_str().unwrap_or("Windows").to_string();
    // "Microsoft Windows 11 Pro" -> "Windows 11 Pro"
    if let Some(stripped) = name.strip_prefix("Microsoft ") {
        name = stripped.to_string();
    }
    json!({
        "platform": "windows",
        "name": name.chars().take(120).collect::<String>(),
        "version": data["version"].as_str(),
        "build": data["build"].as_str(),
        "arch": data["arch"].as_str().unwrap_or(std::env::consts::ARCH),
        "last_boot": data["last_boot"].as_str(),
    })
}

/// the no-powershell floor: `ver` still names the build, so an os block
/// beats a null one
#[cfg(target_os = "windows")]
fn os_fallback() -> Value {
    let version = Command::new("cmd").args(["/C", "ver"]).output().ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .and_then(|s| s.split_once("Version ").map(|(_, v)| v.trim_end_matches(']').to_string()));
    json!({
        "platform": "windows",
        "name": "Windows",
        "version": version,
        "build": Value::Null,
        "arch": std::env::consts::ARCH,
        "last_boot": Value::Null,
    })
}

#[cfg(target_os = "windows")]
fn disks() -> Value {
    let out = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command",
        "Get-Volume | Where-Object {$_.DriveLetter -and $_.DriveType -eq 'Fixed'} | \
         Select-Object DriveLetter,Size,SizeRemaining,HealthStatus | ConvertTo-Json -Compress"])
        .output();
    let data: Value = match out {
        Ok(o) if o.status.success() => match serde_json::from_slice(&o.stdout) {
            Ok(v) => v,
            Err(_) => return Value::Null,
        },
        _ => return Value::Null,
    };
    // ConvertTo-Json gives one object for a single volume, an array for many
    let volumes: Vec<&Value> = match &data {
        Value::Array(a) => a.iter().collect(),
        Value::Object(_) => vec![&data],
        _ => return Value::Null,
    };
    let mut rows = Vec::new();
    for v in volumes {
        let letter = v["DriveLetter"].as_str().unwrap_or_default().to_string();
        if letter.is_empty() {
            continue;
        }
        rows.push(json!({
            "name": format!("{letter}:"),
            "kind": "volume",
            "size_gb": v["Size"].as_f64().map(|b| b / 1_073_741_824.0),
            "free_gb": v["SizeRemaining"].as_f64().map(|b| b / 1_073_741_824.0),
            "health": v["HealthStatus"].as_str(),
        }));
    }
    if rows.is_empty() { Value::Null } else { Value::Array(rows) }
}

fn os_name(os: &Value) -> Value {
    let joined = [os.get("name"), os.get("version")]
        .into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(" ");
    if joined.is_empty() { Value::Null } else { Value::String(joined) }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn uptime(_os: &Value) -> Value {
    uptime_seconds().map(Value::from).unwrap_or(Value::Null)
}

/// the os block's last boot, already read: no second powershell start
#[cfg(target_os = "windows")]
fn uptime(os: &Value) -> Value {
    os["last_boot"].as_str().and_then(epoch_from_iso)
        .map(|boot| Value::from(now_epoch().saturating_sub(boot)))
        .unwrap_or(Value::Null)
}

#[cfg(target_os = "macos")]
fn uptime_seconds() -> Option<u64> {
    // kern.boottime: { sec = 1737000000, usec = 0 } ...
    let sysctl = Command::new("sysctl").args(["-n", "kern.boottime"]).output().ok()?;
    let text = String::from_utf8_lossy(&sysctl.stdout);
    let sec = text.split("sec = ").nth(1)?.split(',').next()?.trim().to_string();
    let boot = sec.parse::<u64>().ok()?;
    Some(now_epoch().saturating_sub(boot))
}

#[cfg(target_os = "linux")]
fn uptime_seconds() -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/uptime").ok()?;
    raw.split_whitespace().next()?.split('.').next()?.parse().ok()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn last_boot() -> Value {
    uptime_seconds()
        .map(|u| iso_from_epoch(now_epoch().saturating_sub(u)))
        .map(Value::String)
        .unwrap_or(Value::Null)
}

/// "this machine is waiting for you to restart it". macos has no
/// standard signal, so it stays null there rather than guessed
#[cfg(target_os = "macos")]
fn pending_reboot() -> Value {
    Value::Null
}

/// debian and ubuntu raise a flag file; fedora and rhel answer through
/// dnf's exit code (1 = reboot wanted)
#[cfg(target_os = "linux")]
fn pending_reboot() -> Value {
    if std::path::Path::new("/run/reboot-required").exists() {
        return Value::Bool(true);
    }
    if std::path::Path::new("/etc/debian_version").exists() {
        return Value::Bool(false);
    }
    if std::path::Path::new("/etc/arch-release").exists() {
        let Ok(kernel) = std::fs::read_to_string("/proc/sys/kernel/osrelease") else { return Value::Null };
        if std::path::Path::new("/usr/lib/modules").is_dir() {
            return Value::Bool(!std::path::Path::new("/usr/lib/modules").join(kernel.trim()).is_dir());
        }
    }
    // the answer needs only the installed packages and the boot time. with
    // the repos on, an expired cache made dnf refresh every repo first:
    // 15 s and 687M on a fresh fedora 45, against 0.3 s and 56M
    if let Ok(o) = Command::new("dnf").args(["needs-restarting", "-r", "--disablerepo=*"]).output() {
        return match o.status.code() {
            Some(0) => Value::Bool(false),
            Some(1) => Value::Bool(true),
            _ => Value::Null,
        };
    }
    Value::Null
}

/// the two reboot keys windows update and the component store raise,
/// plus the pending file renames
#[cfg(target_os = "windows")]
fn pending_reboot() -> Value {
    let script = r#"
$pending = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
) | Where-Object { Test-Path $_ }
if (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue) { $pending += 'files' }
ConvertTo-Json -Compress -InputObject ([bool]$pending)
"#;
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script]).output();
    match out {
        Ok(o) if o.status.success() => serde_json::from_slice(&o.stdout).unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

/// real mounts only, in gb. the checkup script proved both sources out:
/// system_profiler on mac (physical volumes + smart, no df noise),
/// /proc/mounts on linux (real filesystem types, one row per device).
#[cfg(target_os = "macos")]
fn disks() -> Value {
    let out = match Command::new("system_profiler").args(["SPStorageDataType", "-json"]).output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return Value::Null,
    };
    let data: Value = match serde_json::from_slice(&out) {
        Ok(v) => v,
        Err(_) => return Value::Null,
    };
    let mut rows = Vec::new();
    let mut seen_drives: Vec<String> = Vec::new();
    for s in data["SPStorageDataType"].as_array().into_iter().flatten() {
        // internal disks only: mounted installer images and simulator runtimes
        // show up here too and are noise, not "the computer's disk". external
        // drives get their own look when their collector lands.
        if s["physical_drive"]["is_internal_disk"].as_str() != Some("yes") {
            continue;
        }
        // apfs volumes share one physical drive and one pool of space: the
        // same drive reports once, not once per volume
        let drive = s["physical_drive"]["device_name"].as_str()
            .or_else(|| s["physical_drive"]["model"].as_str())
            .or_else(|| s["mount_point"].as_str())
            .unwrap_or("").to_string();
        if seen_drives.contains(&drive) {
            continue;
        }
        seen_drives.push(drive);
        let pd = &s["physical_drive"];
        rows.push(json!({
            "name": s["_name"].as_str().or(s["mount_point"].as_str()),
            "kind": pd["medium_type"].as_str(),
            "size_gb": s["size_in_bytes"].as_f64().map(|b| b / 1_073_741_824.0),
            "free_gb": s["free_space_in_bytes"].as_f64().map(|b| b / 1_073_741_824.0),
            "health": pd["smart_status"].as_str(),
        }));
    }
    if rows.is_empty() { Value::Null } else { Value::Array(rows) }
}

#[cfg(target_os = "linux")]
fn disks() -> Value {
    // /proc/mounts knows the filesystem type and the device, so it picks
    // real disks properly: no devtmpfs, no tmpfs, and btrfs subvolumes
    // (/home, /var on fedora) collapse into their one underlying device.
    // df then sizes only what survived.
    let mounts = match std::fs::read_to_string("/proc/mounts") {
        Ok(m) => m,
        Err(_) => return Value::Null,
    };
    let selected = real_mounts(&mounts);
    if selected.is_empty() {
        return Value::Null;
    }
    let out = match Command::new("df").args(["-k", "-P"]).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        _ => return Value::Null,
    };
    let mut rows = Vec::new();
    for line in out.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let Some((_, fstype)) = selected.iter().find(|(m, _)| *m == cols[5]) else { continue };
        let (size, free) = (cols[1].parse::<f64>().ok(), cols[3].parse::<f64>().ok());
        if let (Some(size), Some(free)) = (size, free) {
            rows.push(json!({
                "name": cols[5],
                "kind": fstype,
                "size_gb": size / 1_048_576.0,
                "free_gb": free / 1_048_576.0,
                // smartctl's own word where smartmontools is installed;
                // absent is null, an honest unknown, never "fine"
                "health": smart_health(cols[0]),
            }));
        }
    }
    if rows.is_empty() { Value::Null } else { Value::Array(rows) }
}

/// testable: /proc/mounts lines "device mount fstype options". only real
/// filesystems count, and one device reports once (first mount wins, so
/// / beats its own subvolumes).
#[cfg(target_os = "linux")]
fn real_mounts(mounts: &str) -> Vec<(String, &str)> {
    const REAL: [&str; 10] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "ntfs", "ntfs3", "exfat"];
    let mut seen: Vec<String> = Vec::new();
    let mut out = Vec::new();
    for line in mounts.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let (device, mount, fstype) = (cols[0], cols[1], cols[2]);
        if !REAL.contains(&fstype) || !mount.starts_with('/') {
            continue;
        }
        // btrfs lists every subvolume with the same device: one row
        let key = device.to_string();
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push((mount.to_string(), fstype));
    }
    out
}

/// smartctl's verdict, if the drive can speak for itself. exit codes are
/// messy in smartctl (bit flags), so the text is the source of truth
#[cfg(target_os = "linux")]
fn smart_health(dev: &str) -> Value {
    let out = Command::new("smartctl").args(["-H", dev]).output();
    let text = match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return Value::Null,
    };
    match smart_health_from(&text) {
        Some(h) => Value::String(h),
        None => Value::Null,
    }
}

/// testable: the two shapes smartctl prints - nvme's "SMART Health
/// Status: OK" and the classic "result: PASSED"
#[cfg(target_os = "linux")]
fn smart_health_from(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(v) = line.trim().strip_prefix("SMART Health Status:") {
            let v = v.trim();
            if !v.is_empty() {
                return Some(v.chars().take(60).collect());
            }
        }
        if line.contains("overall-health self-assessment") {
            if let Some((_, v)) = line.rsplit_once(": ") {
                let v = v.trim();
                if !v.is_empty() {
                    return Some(v.chars().take(60).collect());
                }
            }
        }
    }
    None
}

fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_local_utc(stamp: &str) -> Option<String> {
    let out = Command::new("date").args(["-d", stamp, "+%s"]).output().ok()?;
    if !out.status.success() { return None; }
    let epoch = std::str::from_utf8(&out.stdout).ok()?.trim().parse().ok()?;
    Some(iso_from_epoch(epoch))
}

/// utc iso 8601 without a date crate: civil-from-days, howard hinnant's algorithm.
pub(crate) fn iso_from_epoch(epoch: u64) -> String {
    let days = (epoch / 86400) as i64;
    let secs = epoch % 86400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

/// the inverse for the one shape iso_from_epoch writes, days-from-civil
#[cfg(any(target_os = "windows", test))]
fn epoch_from_iso(s: &str) -> Option<u64> {
    let (date, time) = s.strip_suffix('Z')?.split_once('T')?;
    let mut d = date.splitn(3, '-').map(|p| p.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let mut t = time.splitn(3, ':').map(|p| p.parse::<i64>().ok());
    let (hh, mm, ss) = (t.next()??, t.next()??, t.next()??);
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86400 + hh * 3600 + mm * 60 + ss).ok()
}

pub fn iso_now() -> String {
    iso_from_epoch(now_epoch())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_dates_are_real_dates() {
        assert_eq!(iso_from_epoch(0), "1970-01-01T00:00:00Z");
        // 2026-11-25 04:05:06 utc
        assert_eq!(iso_from_epoch(1_795_579_506), "2026-11-25T04:05:06Z");
        // a leap day: 2024-02-29
        assert_eq!(iso_from_epoch(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn iso_dates_read_back() {
        for epoch in [0, 1_709_164_800, 1_795_579_506, 4_102_444_799] {
            assert_eq!(epoch_from_iso(&iso_from_epoch(epoch)), Some(epoch));
        }
        assert_eq!(epoch_from_iso("2026-11-29 17:20:26"), None);
        assert_eq!(epoch_from_iso("garbage"), None);
    }

    #[test]
    fn last_update_belongs_to_the_running_version() {
        let record = json!({ "version": "0.2.2", "at": "2026-11-27T03:34:03Z" });
        assert_eq!(last_update(Some(record.clone()), "0.2.2"), "2026-11-27T03:34:03Z");
        // downgraded by hand to 0.2.1: the 0.2.2 record is not this binary's
        assert_eq!(last_update(Some(record), "0.2.1"), Value::Null);
        assert_eq!(last_update(None, "0.2.1"), Value::Null);
    }

    #[test]
    fn checkin_body_is_schema_shaped() {
        let body = checkin_body();
        assert_eq!(body["schema"], 1);
        assert_eq!(body["os"]["platform"],
            if cfg!(target_os = "macos") { "mac" }
            else if cfg!(target_os = "linux") { "linux" }
            else { "windows" });
        // collected_at parses back as a date-looking string
        assert!(body["collected_at"].as_str().unwrap().ends_with('Z'));
        // account and battery come from every platform, the mac extras
        // from mac
        assert!(body["account"].is_object());
        assert!(body["account"]["is_admin"].is_boolean());
        assert!(body["battery"].get("present").is_some());
        if cfg!(target_os = "macos") {
            assert_eq!(body["security"]["av_name"], "xprotect");
            assert!(body["updates"]["pending"].is_array());
            assert!(body["backup"].get("kind").is_some());
        }
    }

    #[test]
    fn a_fresh_slot_collects_once_within_its_window() {
        let mut s = None;
        let mut calls = 0;
        let v = slot(&mut s, Duration::MAX, || { calls += 1; json!({"n": calls}) });
        assert_eq!(v["n"], 1);
        let v2 = slot(&mut s, Duration::MAX, || { calls += 1; json!({"n": calls}) });
        assert_eq!(v2["n"], 1); // the cached value, no second collection
        let v3 = slot(&mut s, Duration::ZERO, || { calls += 1; json!({"n": calls}) });
        assert_eq!(v3["n"], 2); // window expired (or zero): recollect
    }

    #[test]
    fn app_inventory_is_retried_until_the_server_accepts_it() {
        let mut cache = Cache::default();
        let snapshot = json!([{"name":"example"}]);
        cache.apps = Some((Instant::now(), snapshot.clone()));
        assert_eq!(cache.apps_snapshot(), snapshot);
        assert_eq!(cache.apps_snapshot(), snapshot);
        cache.acknowledge_checkin();
        assert!(cache.apps_snapshot().is_null());
        cache.apps = Some((Instant::now() + Duration::from_millis(1), snapshot.clone()));
        assert_eq!(cache.apps_snapshot(), snapshot);
    }

    #[test]
    fn a_brand_new_cache_collects_everything() {
        let mut cache = Cache::default();
        let body = checkin_body_with(&mut cache);
        assert_eq!(body["schema"], 1);
        if cfg!(any(target_os = "macos", target_os = "linux")) {
            assert!(body["account"].is_object());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn smartctl_verdicts_come_out_of_both_shapes() {
        assert_eq!(smart_health_from("SMART Health Status: OK").as_deref(), Some("OK"));
        assert_eq!(smart_health_from("SMART overall-health self-assessment test result: PASSED").as_deref(),
                   Some("PASSED"));
        assert_eq!(smart_health_from("nothing useful"), None);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_mount_tests {
    use super::*;

    #[test]
    fn pseudo_mounts_and_subvolumes_sort_themselves_out() {
        // real shapes: debian's devtmpfs /dev and tmpfs /tmp (excluded
        // by filesystem type), fedora's btrfs where /, /home and /var are
        // subvolumes of one device (the first mount wins: /)
        let mounts = "/dev/sda2 / btrfs rw,subvol=root 0 0\n\
                      devtmpfs /dev devtmpfs rw 0 0\n\
                      tmpfs /tmp tmpfs rw 0 0\n\
                      /dev/sda2 /home btrfs rw,subvol=/home 0 0\n\
                      /dev/sda2 /var btrfs rw,subvol=/var 0 0\n\
                      proc /proc proc rw 0 0\n\
                      /dev/sdb1 /mnt/backup ext4 rw 0 0\n";
        let m = real_mounts(mounts);
        let names: Vec<&str> = m.iter().map(|(x, _)| x.as_str()).collect();
        assert_eq!(names, vec!["/", "/mnt/backup"]); // one btrfs device, one backup disk
        assert_eq!(m[0].1, "btrfs");
    }

    #[test]
    fn a_second_real_disk_still_reports() {
        // a plain ext4 root and a separate ext4 data disk
        let m = real_mounts("/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /data ext4 rw 0 0\n");
        let names: Vec<&str> = m.iter().map(|(x, _)| x.as_str()).collect();
        assert_eq!(names, vec!["/", "/data"]);
    }
}
