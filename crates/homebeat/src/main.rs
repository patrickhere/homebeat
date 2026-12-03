use std::env;
use std::process::ExitCode;

const USAGE: &str = "\
homebeat - a small agent that looks after a family's computers

usage: homebeat <command>

commands:
  daemon     run the agent service (the os starts this, not you)
  enroll     register this machine with a homebeat server
  check      collect now, send, exit
  update     look for a signed update (the os timer starts this)
  status     show version, state dir and service state
  install    install the service for this platform (admin)
  uninstall  remove the service and state (admin)
  version    print the version";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    // rust ignores sigpipe, so `homebeat status | grep -q` panicked once
    // grep had its line and closed the pipe. the commands a person runs end
    // quietly instead, like any other unix tool. the daemon keeps rust's
    // default: its stdout is a log, not something that closes early
    #[cfg(unix)]
    if args.first().map(String::as_str) != Some("daemon") {
        // SAFETY: nothing else runs yet, and SIG_DFL is a valid handler
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    match args.first().map(String::as_str) {
        None | Some("help") | Some("-h") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("version") | Some("--version") => {
            println!("homebeat {}", homebeat_core::VERSION);
            ExitCode::SUCCESS
        }
        Some("status") => status(),
        Some("enroll") => enroll(&args[1..]),
        Some("check") => check(),
        Some("daemon") => daemon(),
        Some("install") => install(),
        Some("uninstall") => uninstall(),
        Some("update") => update(),
        Some(other) => {
            eprintln!("unknown command: {other}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// homebeat enroll <server_url> <token>
fn enroll(args: &[String]) -> ExitCode {
    let (url, token) = match args {
        [url, token] => (url.trim_end_matches('/'), token.as_str()),
        _ => {
            eprintln!("usage: homebeat enroll <server_url> <token>");
            return ExitCode::from(2);
        }
    };
    let dir = match homebeat_core::state_dir() {
        Ok(dir) => dir,
        Err(e) => return fail(e),
    };
    // the server spends the token the moment it answers: prove the state
    // dir is writable BEFORE the network call, or a non-root enroll burns
    // the token and saves nothing
    if let Err(e) = probe_writable(&dir) {
        return fail(format!("{e}. a refused enroll does not spend its token, so nothing was \
                             sent. run: sudo homebeat enroll {url} <token>"));
    }
    match homebeat_core::client::enroll(url, token, homebeat_core::collect::enroll_body()) {
        Ok(out) => {
            let identity = homebeat_core::identity::Identity {
                device_id: out["device_id"].as_str().unwrap_or_default().to_string(),
                device_secret: out["device_secret"].as_str().unwrap_or_default().to_string(),
            };
            if identity.device_id.is_empty() || identity.device_secret.is_empty() {
                return fail("the server's answer was missing its id or secret".into());
            }
            let config = homebeat_core::identity::Config {
                server_url: url.to_string(),
                enrolled_at: Some(homebeat_core::collect::iso_now()),
            };
            if let Err(e) = config.save(&dir).and_then(|_| identity.save(&dir)) {
                return fail(format!("enrolled, but could not save state: {e}"));
            }
            println!("enrolled as {}", identity.device_id);
            println!("checking in to {url}");
            if !service_installed() {
                println!();
                println!("next: {}", install_step());
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn check() -> ExitCode {
    let dir = match homebeat_core::state_dir() {
        Ok(dir) => dir,
        Err(e) => return fail(e),
    };
    let config = match homebeat_core::identity::Config::load(&dir) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let identity = match homebeat_core::identity::Identity::load(&dir) {
        Ok(i) => i,
        Err(e) => return fail(e),
    };
    match homebeat_core::client::checkin(&config.server_url, &identity.device_id,
                                         &identity.device_secret,
                                         homebeat_core::collect::checkin_body()) {
        Ok(out) => {
            let interval = out["checkin_interval"].as_u64().unwrap_or(0);
            println!("checked in. next check-in in {}", pretty_duration(interval));
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn fail(e: String) -> ExitCode {
    eprintln!("homebeat: {e}");
    ExitCode::FAILURE
}

/// create the state dir and prove it takes a write, before anything
/// irreversible happens
fn probe_writable(dir: &std::path::Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let probe = dir.join(".write-probe");
    std::fs::write(&probe, b"").map_err(|e| format!("cannot write in {}: {e}", dir.display()))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// the resident loop: collect, check in, sleep, repeat. the server tunes the
/// interval; a failed check-in is logged and retried on the same schedule -
/// offline periods are harmless, the server converges when the machine comes
/// back.
fn daemon() -> ExitCode {
    let dir = match homebeat_core::state_dir() {
        Ok(dir) => dir,
        Err(e) => return fail(e),
    };
    #[cfg(windows)]
    let installed = std::env::current_exe().ok().is_some_and(|p| p == std::path::Path::new(homebeat_core::service::BIN));
    #[cfg(windows)]
    if installed {
        if let Err(e) = homebeat_core::service::log_to_file(&dir) {
            eprintln!("{e}");
        }
    }
    let config = match homebeat_core::identity::Config::load(&dir) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let identity = match homebeat_core::identity::Identity::load(&dir) {
        Ok(i) => i,
        Err(e) if e == "not enrolled yet" => return fail("not enrolled. run: homebeat enroll <server_url> <token>".into()),
        Err(e) => return fail(format!("could not read this machine's identity: {e}")),
    };
    #[cfg(windows)]
    if installed {
        if let Err(e) = set_task_power_settings(homebeat_core::service::TASK_NAME) {
            eprintln!("{e}");
        }
    }
    // dev/tests only: pins the interval and ignores what the server says
    let pinned = env::var("HOMEBEAT_CHECKIN_INTERVAL").ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|v| v.clamp(2, 86400));
    let mut interval = pinned.unwrap_or(900);
    let mut cache = homebeat_core::collect::Cache::default();
    homebeat_core::update::settle_staged(&dir, homebeat_core::VERSION);
    // check after the first successful check-in, then once a day by the wall
    // clock, so a laptop that sleeps still checks daily. a failed check
    // tries again in an hour.
    // a build without the release key (a dev build, a nix package) can
    // never verify an update: say so once instead of failing every hour
    let mut next_update_check = if homebeat_core::update::pinned_pubkey().is_some() { 0 } else {
        eprintln!("{}", homebeat_core::update::NO_RELEASE_KEY);
        u64::MAX
    };
    let mut said_no_gate = false;
    eprintln!("homebeat daemon: checking in to {}", config.server_url);
    loop {
        let body = homebeat_core::collect::checkin_body_with(&mut cache);
        let reply = homebeat_core::client::checkin(&config.server_url, &identity.device_id,
                                                   &identity.device_secret, body);
        match &reply {
            Ok(out) => {
                if pinned.is_none() {
                    if let Some(i) = out["checkin_interval"].as_u64() {
                        interval = i.clamp(300, 86400);
                    }
                }
                cache.acknowledge_checkin();
            }
            Err(e) => eprintln!("check-in failed: {e}"),
        }
        let due = unix_now() >= next_update_check;
        let gate = match reply.as_ref().ok().filter(|_| due).map(homebeat_core::client::gate_from) {
            Some(Ok(gate)) => Some(gate),
            Some(Err(_)) => {
                if !said_no_gate {
                    eprintln!("server sent no release gate; updates are off until it does");
                    said_no_gate = true;
                }
                None
            }
            None => None,
        };
        if let Some(gate) = gate {
            next_update_check = unix_now() + UPDATE_EVERY;
            let url = env::var("HOMEBEAT_MANIFEST_URL")
                .unwrap_or_else(|_| homebeat_core::update::manifest_url(&config.server_url));
            match homebeat_core::update::check(&url, homebeat_core::VERSION) {
                Err(e) => {
                    eprintln!("update check failed: {e}. trying again in an hour");
                    next_update_check = unix_now() + UPDATE_RETRY;
                }
                Ok(homebeat_core::update::Update::None { .. }) => {}
                Ok(homebeat_core::update::Update::Available { version, url: artifact, sha256 }) => {
                    // the channel's ceiling decides before anything downloads:
                    // a held-back machine costs nothing and says so once a day
                    let held = match gate.as_deref() {
                        Some(gate) if !homebeat_core::update::version_at_most(&version, gate) => {
                            eprintln!("update to {version} is held back: this machine's channel is gated at {gate}");
                            true
                        }
                        _ => false,
                    };
                    let staged = homebeat_core::update::staged_version(&dir).as_deref() == Some(version.as_str());
                    if staged {
                        eprintln!("update {version} is already in place and runs after the next restart");
                    }
                    if !held && !staged {
                        let installed = homebeat_core::update::download(&artifact, &sha256)
                            .and_then(|bytes| homebeat_core::update::install(&bytes));
                        match installed {
                            Ok(path) => {
                                // the new version records the update when it starts
                                homebeat_core::update::record_staged(&dir, &version);
                                #[cfg(unix)]
                                {
                                    use std::os::unix::process::CommandExt;
                                    eprintln!("installed {version}, restarting into it");
                                    let err = std::process::Command::new(path).arg("daemon").exec();
                                    eprintln!("could not restart into {version}: {err}");
                                }
                                #[cfg(windows)]
                                eprintln!("update {version} is staged for the next reboot of {path}");
                            }
                            Err(e) => {
                                eprintln!("update to {version} failed: {e}. trying again in an hour");
                                next_update_check = unix_now() + UPDATE_RETRY;
                            }
                        }
                    }
                }
            }
        }
        #[cfg(windows)]
        if installed && homebeat_core::service::log_full(&dir) {
            if let Err(e) = homebeat_core::service::log_to_file(&dir) {
                eprintln!("{e}");
            }
        }
        // a little jitter so a family of machines doesn't thunder at once
        let spread = interval / 5;
        let wobble = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        // sleep in slices against the wall clock: a laptop that slept
        // through its slot checks in within a minute of waking, instead
        // of finishing a countdown the whole world moved past. boot is
        // covered too - the service starts and the loop checks in at
        // once, before any slot
        let wake_at = unix_now() + interval + (wobble as u64) % spread.max(1);
        while unix_now() < wake_at {
            let left = wake_at - unix_now();
            std::thread::sleep(std::time::Duration::from_secs(left.min(60)));
        }
    }
}

const UPDATE_EVERY: u64 = 24 * 3600;
const UPDATE_RETRY: u64 = 3600;

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0)
}

/// look for a signed update, verify it, put it in place. run by hand; the
/// daemon does the same once a day. the restart does the actual swap-in,
/// and the daemon records the update once it runs the new version.
fn update() -> ExitCode {
    if homebeat_core::update::pinned_pubkey().is_none() {
        return fail(homebeat_core::update::NO_RELEASE_KEY.into());
    }
    let dir = match homebeat_core::state_dir() {
        Ok(dir) => dir,
        Err(e) => return fail(e),
    };
    let (config, id) = match homebeat_core::identity::Config::load(&dir)
        .and_then(|c| homebeat_core::identity::Identity::load(&dir).map(|i| (c, i))) {
        Ok(both) => both,
        Err(e) => return fail(e),
    };
    // the gate first: it decides whether anything downloads
    let gate = match homebeat_core::client::update_gate(&config.server_url, &id.device_id, &id.device_secret) {
        Ok(gate) => gate,
        Err(e) => return fail(format!("could not get this machine's release gate from {}: {e}",
                                      config.server_url)),
    };
    let url = env::var("HOMEBEAT_MANIFEST_URL")
        .unwrap_or_else(|_| homebeat_core::update::manifest_url(&config.server_url));
    match homebeat_core::update::check(&url, homebeat_core::VERSION) {
        Ok(homebeat_core::update::Update::None { latest }) => {
            println!("up to date. latest available: {latest}");
            ExitCode::SUCCESS
        }
        Ok(homebeat_core::update::Update::Available { version, url: artifact, sha256 }) => {
            if let Some(gate) = gate {
                if !homebeat_core::update::version_at_most(&version, &gate) {
                    println!("update to {version} is held back at {gate}");
                    return ExitCode::SUCCESS;
                }
            }
            let bytes = match homebeat_core::update::download(&artifact, &sha256) {
                Ok(b) => b,
                Err(e) => return fail(format!("update to {version} failed: {e}")),
            };
            match homebeat_core::update::install(&bytes) {
                Ok(path) => {
                    homebeat_core::update::record_staged(&dir, &version);
                    #[cfg(unix)]
                    println!("installed {version} at {path}. restart the agent to run it");
                    #[cfg(windows)]
                    println!("update {version} will replace {path} at the next reboot");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("update to {version} failed: {e}")),
            }
        }
        Err(e) => fail(e),
    }
}

/// copy the running binary into place and start the os service
fn install() -> ExitCode {
    if !homebeat_core::service::is_root() {
        #[cfg(windows)]
        return fail("install needs an elevated shell. right-click your terminal, run as administrator".into());
        #[cfg(not(windows))]
        return fail("install needs root. run: sudo homebeat install".into());
    }
    // an installed agent without an identity just fails on every check-in:
    // refuse before anything is copied, the same way enroll refuses before
    // it spends its token
    let dir = match homebeat_core::state_dir() {
        Ok(dir) => dir,
        Err(e) => return fail(e),
    };
    if homebeat_core::identity::Identity::load(&dir).is_err() {
        eprintln!("this machine is not enrolled yet, so there is nothing to install. \
                   run: sudo homebeat enroll <server-url> <token>");
        return ExitCode::from(2);
    }
    let exe = match env::current_exe() {
        Ok(e) => e,
        Err(e) => return fail(format!("could not find my own binary: {e}")),
    };
    let bin = homebeat_core::service::BIN;
    // nixos manages /etc/systemd/system from the store: writing a unit
    // there is impossible and shouldn't be tried. a nixos module is the
    // way; refuse with the pointer instead of failing halfway.
    #[cfg(target_os = "linux")]
    {
        let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
        if os_release.contains("ID=nixos") {
            eprintln!("nixos manages services from the nix store, so homebeat install does not \
                       work here. declare the unit in your nixos configuration instead (see \
                       docs/DEPLOY.md), or run the daemon by hand.");
            return ExitCode::from(2);
        }
    }
    // some distros ship without /usr/local/bin: make it, then say
    // which step failed if the copy still refuses
    if let Some(parent) = std::path::Path::new(bin).parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            return fail(format!("cannot create {}: {e}", parent.display()));
        }
    }
    // install run from the installed binary itself (the one-line installer
    // puts it there first): copying a file onto itself would empty it
    let same = std::fs::canonicalize(&exe).ok()
        .is_some_and(|a| std::fs::canonicalize(bin).ok() == Some(a));
    // windows copies the read-only attribute too (a download from a
    // read-only share, a zip), and a read-only destination refuses the
    // copy with "access is denied". cleared on both sides of the copy
    #[cfg(windows)]
    if !same {
        if let Err(e) = clear_readonly(bin) {
            return fail(e);
        }
    }
    // unix copies beside the old binary and renames over it: a new file,
    // never the old one rewritten. macos kills a signed binary changed in
    // place, a running agent's binary can't be written (text file busy),
    // and the new file takes its folder's selinux label. the mode is set
    // here too: a download that lost its exec bit still installs runnable.
    // and it is root's: macos clones a copy with the source's owner, so a
    // download would stay its user's to swap for anything, run as root
    #[cfg(unix)]
    let copied = if same { std::os::unix::fs::chown(bin, Some(0), Some(0)) } else {
        use std::os::unix::fs::PermissionsExt;
        let staged = format!("{bin}.new");
        let result = std::fs::copy(&exe, &staged)
            .and_then(|_| std::os::unix::fs::chown(&staged, Some(0), Some(0)))
            .and_then(|_| std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755)))
            .and_then(|_| std::fs::rename(&staged, bin));
        if result.is_err() {
            let _ = std::fs::remove_file(&staged);
        }
        result
    };
    #[cfg(windows)]
    let copied = if same { Ok(()) } else { std::fs::copy(&exe, bin).map(|_| ()) };
    if let Err(e) = copied {
        // a sharing violation on windows: the agent being replaced is running,
        // as a scheduled task there, not a service
        #[cfg(windows)]
        let hint = if e.raw_os_error() == Some(32) {
            format!(". the installed agent is running: end its task first (schtasks /End /TN {}), \
                     or use homebeat update", homebeat_core::service::TASK_NAME)
        } else {
            String::new()
        };
        #[cfg(unix)]
        let hint = "";
        return fail(format!("copying {} to {bin} failed: {e}{hint}", exe.display()));
    }
    #[cfg(windows)]
    if let Err(e) = clear_readonly(bin) {
        return fail(e);
    }

    #[cfg(target_os = "macos")]
    {
        let log = dir.join("daemon.log");
        let plist = homebeat_core::service::plist(&log.to_string_lossy());
        // a failed first install must not leave a binary that uninstall will
        // then swear is not there. a failed reinstall keeps both files: the
        // plist loads them at the next boot, and the machine keeps its agent
        let reinstall = std::path::Path::new(homebeat_core::service::PLIST_PATH).exists();
        let undo = || if !reinstall {
            let _ = std::fs::remove_file(homebeat_core::service::PLIST_PATH);
            let _ = std::fs::remove_file(bin);
        };
        if let Err(e) = std::fs::write(homebeat_core::service::PLIST_PATH, plist) {
            undo();
            return fail(format!("could not write the launchd plist: {e}"));
        }
        // bootstrap refuses a loaded service, and the old process would keep
        // the old binary. bootout returns before launchd is done with it, so
        // wait until the label is gone, then give bootstrap a few tries
        let target = format!("system/{}", homebeat_core::service::LABEL);
        let _ = std::process::Command::new("launchctl").args(["bootout", &target]).output();
        let loaded = || std::process::Command::new("launchctl").args(["print", &target]).output()
            .is_ok_and(|o| o.status.success());
        for _ in 0..20 {
            if !loaded() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        let mut said = None;
        for attempt in 0..3 {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            said = match std::process::Command::new("launchctl")
                .args(["bootstrap", "system", homebeat_core::service::PLIST_PATH]).output() {
                Ok(o) if o.status.success() => None,
                Ok(o) => Some(process_said(&o)),
                Err(e) => Some(format!("launchctl would not run: {e}")),
            };
            if said.is_none() {
                break;
            }
        }
        if let Some(said) = said {
            undo();
            let after = if reinstall { ". the agent loads at the next boot, or run sudo homebeat install again" } else { "" };
            return fail(format!("launchctl said no: {said}{after}"));
        }
        println!("installed");
        println!("the agent runs at boot as {}", homebeat_core::service::LABEL);
        println!("logs: {}", log.display());
    }
    #[cfg(target_os = "linux")]
    {
        let unit = homebeat_core::service::unit();
        // the same rule as on mac: undo a failed first install, keep the
        // files of a failed reinstall so the machine keeps its agent
        let reinstall = std::path::Path::new(homebeat_core::service::UNIT_PATH).exists();
        let undo = || if !reinstall {
            let _ = std::fs::remove_file(homebeat_core::service::UNIT_PATH);
            let _ = std::fs::remove_file(bin);
        };
        if let Err(e) = std::fs::write(homebeat_core::service::UNIT_PATH, unit) {
            undo();
            return fail(format!("could not write the systemd unit: {e}"));
        }
        for args in [&["daemon-reload"][..], &["enable", "homebeat"]] {
            let said = match std::process::Command::new("systemctl").args(args).output() {
                Ok(o) if o.status.success() => continue,
                Ok(o) => process_said(&o),
                Err(e) => format!("could not run systemctl: {e}"),
            };
            undo();
            let after = if reinstall { ". the running agent was left as it was" } else { "" };
            return fail(format!("systemctl {} said no: {said}{after}", args.join(" ")));
        }
        // restart, not start: a reinstall over a running agent would leave
        // the old process up, and the check below would pass on it. a
        // failed restart is caught by that check
        let _ = std::process::Command::new("systemctl").args(["restart", "homebeat"]).output();
        // a unit whose binary can't run still "starts": the exec fails a
        // moment later and systemd waits RestartSec to try again
        std::thread::sleep(std::time::Duration::from_secs(2));
        let active = std::process::Command::new("systemctl").args(["is-active", "--quiet", "homebeat"])
            .status().is_ok_and(|s| s.success());
        if !active {
            return fail("the homebeat service did not stay up. see: journalctl -u homebeat".into());
        }
        println!("installed");
        println!("the agent runs at boot as the homebeat service");
    }
    #[cfg(target_os = "windows")]
    {
        // schtasks starts the staged binary at boot as SYSTEM
        let quoted = format!("\"{}\" daemon", homebeat_core::service::BIN);
        let out = std::process::Command::new("schtasks").args([
            "/Create", "/F", "/TN", homebeat_core::service::TASK_NAME,
            "/TR", &quoted, "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST"]).output();
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => return fail(format!("schtasks said no: {}",
                String::from_utf8_lossy(&o.stdout))),
            Err(e) => return fail(format!("schtasks would not run: {e}")),
        }
        if let Err(e) = set_task_power_settings(homebeat_core::service::TASK_NAME) {
            return fail(e);
        }
        match std::process::Command::new("schtasks").args(["/Run", "/TN", homebeat_core::service::TASK_NAME]).output() {
            Ok(o) if o.status.success() => {}
            Ok(o) => return fail(format!("could not start the homebeat task: {}", String::from_utf8_lossy(&o.stderr))),
            Err(e) => return fail(format!("could not start the homebeat task: {e}")),
        }
        println!("installed");
        println!("the agent starts at boot as the homebeat task");
    }
    // two copies floating around means the next person runs the stale one
    if !same {
        println!("the agent now runs from {bin}. {} was only the installer and can be deleted",
                 exe.display());
    }
    ExitCode::SUCCESS
}

/// what a failed command said: its stderr, else its stdout, else its exit
#[cfg(unix)]
fn process_said(out: &std::process::Output) -> String {
    [&out.stderr, &out.stdout].into_iter()
        .map(|b| String::from_utf8_lossy(b).trim().to_string())
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| out.status.to_string())
}

#[cfg(windows)]
fn clear_readonly(path: &str) -> Result<(), String> {
    let mut permissions = match std::fs::metadata(path) {
        Ok(m) => m.permissions(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("could not read {path}: {e}")),
    };
    if !permissions.readonly() {
        return Ok(());
    }
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions)
        .map_err(|e| format!("could not clear the read-only flag on {path}: {e}"))
}

#[cfg(windows)]
fn set_task_power_settings(name: &str) -> Result<(), String> {
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", include_str!("task-settings.ps1")])
        .env("HOMEBEAT_TASK_NAME", name).output()
        .map_err(|e| format!("could not read the homebeat task: {e}"))?;
    if !out.status.success() {
        return Err(format!("could not set the homebeat task power settings: {}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(())
}

/// stop the service and remove it - but only if it was ever here. identity
/// and collected history stay in the state dir; removing those is a
/// person's choice, not a command's.
fn uninstall() -> ExitCode {
    if !service_installed() {
        println!("nothing installed here");
        return ExitCode::SUCCESS;
    }
    if !homebeat_core::service::is_root() {
        #[cfg(windows)]
        return fail("uninstall needs an elevated shell. right-click your terminal, run as administrator".into());
        #[cfg(not(windows))]
        return fail("uninstall needs root. run: sudo homebeat uninstall".into());
    }
    let mut removed = true;
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("launchctl")
            .args(["bootout", "system", homebeat_core::service::PLIST_PATH]).output();
        if remove_installed(homebeat_core::service::PLIST_PATH) {
            println!("service stopped and removed");
        } else {
            removed = false;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("systemctl")
            .args(["disable", "--now", "homebeat"]).output();
        removed &= remove_installed(homebeat_core::service::UNIT_PATH);
        let _ = std::process::Command::new("systemctl").args(["daemon-reload"]).output();
        if removed {
            println!("service stopped and removed");
        }
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("schtasks").args(["/End", "/TN",
            homebeat_core::service::TASK_NAME]).output();
        let _ = std::process::Command::new("schtasks").args(["/Delete", "/F", "/TN",
            homebeat_core::service::TASK_NAME]).output();
        // a staged update would put homebeat.exe back at the next boot.
        // with its file gone, the queued swap has nothing to move
        if let Ok(folder) = homebeat_core::update::staging_folder() {
            for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
                if entry.path().extension().is_some_and(|e| e == "tmp") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
            let _ = std::fs::remove_dir(&folder);
        }
        if let Ok(dir) = homebeat_core::state_dir() {
            let _ = std::fs::remove_file(dir.join("staged.json"));
        }
        println!("task stopped and removed");
    }
    removed &= remove_installed(homebeat_core::service::BIN);
    if let Ok(dir) = homebeat_core::state_dir() {
        println!("the agent's identity files are still in {} - remove that folder to forget this machine",
                 dir.display());
    }
    if removed { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// remove a file install put in place. already gone is fine, anything else
/// is said out loud. windows can't delete the exe that's running this
/// uninstall, so that one goes at the next boot.
fn remove_installed(path: &str) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            // a running exe can still be renamed: moved aside, its path is
            // free at once, and a reinstall before the reboot is not then
            // deleted by the queued removal
            #[cfg(windows)]
            {
                let aside = format!("{path}.removed-{}", std::process::id());
                if std::fs::rename(path, &aside).is_ok() {
                    match homebeat_core::update::delete_on_reboot(std::path::Path::new(&aside)) {
                        Ok(()) => println!("{path} is running, so it is removed at the next reboot"),
                        Err(e) => println!("{path} is running, so it moved to {aside}. \
                                            delete that after a reboot ({e})"),
                    }
                    return true;
                }
            }
            eprintln!("could not remove {path}: {e}");
            false
        }
    }
}

fn status() -> ExitCode {
    println!("homebeat {}", homebeat_core::VERSION);
    match homebeat_core::state_dir() {
        Ok(dir) => {
            println!("state dir: {}", dir.display());
            // identity is a 0600 root file: unreadable is not the same as
            // missing, and "not enrolled" would be a lie
            use homebeat_core::identity::{Config, Identity, NO_ACCESS};
            match Identity::load(&dir) {
                Ok(id) => {
                    print!("enrolled as {}", id.device_id);
                    if let Ok(c) = Config::load(&dir) {
                        println!(", checking in to {}", c.server_url);
                    } else {
                        println!();
                    }
                }
                Err(e) if e == "not enrolled yet" => println!("not enrolled"),
                Err(e) if e == NO_ACCESS => match Identity::exists(&dir) {
                    Some(true) => println!("enrolled. {} shows the device id and server", status_as_admin()),
                    _ => println!("enrolled: can't tell without admin rights. run {}", status_as_admin()),
                },
                Err(e) => println!("enrolled: unknown ({e})"),
            }
        }
        Err(e) => println!("state dir: unknown ({e})"),
    }
    println!("service: {}", if service_installed() { "installed" } else { "not installed" });
    ExitCode::SUCCESS
}

/// is a homebeat service already on this machine? uninstall and status
/// both ask; enroll asks to decide whether to print its next-step hint
fn service_installed() -> bool {
    #[cfg(target_os = "macos")]
    return std::path::Path::new(homebeat_core::service::PLIST_PATH).exists();
    #[cfg(target_os = "linux")]
    return std::path::Path::new(homebeat_core::service::UNIT_PATH).exists();
    #[cfg(windows)]
    return std::process::Command::new("schtasks")
        .args(["/Query", "/TN", homebeat_core::service::TASK_NAME]).output()
        .map(|o| o.status.success()).unwrap_or(false);
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    false
}

/// what finish-the-setup looks like here, printed by enroll when the
/// service is not in place yet
#[cfg(not(windows))]
fn install_step() -> &'static str {
    "sudo homebeat install"
}

#[cfg(windows)]
fn install_step() -> &'static str {
    "homebeat install from an elevated shell"
}

#[cfg(not(windows))]
fn status_as_admin() -> &'static str {
    "sudo homebeat status"
}

#[cfg(windows)]
fn status_as_admin() -> &'static str {
    "homebeat status from an elevated shell"
}

/// 900 -> "15 min", 5400 -> "1 h 30 min", 45 -> "45 s": what a person
/// reads, not what a timer wants
fn pretty_duration(secs: u64) -> String {
    if secs < 60 {
        return format!("{secs} s");
    }
    let (h, m) = (secs / 3600, (secs % 3600) / 60);
    match (h, m) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_silent_failure_still_says_something() {
        let run = |script: &str| std::process::Command::new("sh").args(["-c", script]).output().unwrap();
        assert_eq!(process_said(&run("echo nope >&2; exit 1")), "nope");
        assert_eq!(process_said(&run("echo only stdout; exit 1")), "only stdout");
        let silent = run("exit 5");
        assert!(!silent.status.success());
        assert!(process_said(&silent).contains('5'), "{}", process_said(&silent));
    }

    #[cfg(windows)]
    #[test]
    fn an_existing_task_keeps_running_on_battery_without_a_time_limit() {
        // no trigger: the test reads the scheduler's stored settings without starting a task.
        let script = concat!(r#"
$ErrorActionPreference = 'Stop'
$name = 'homebeat-settings-test-' + [guid]::NewGuid()
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\whoami.exe"
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 72)
Register-ScheduledTask -TaskName $name -Action $action -Settings $settings | Out-Null
try {
    $env:HOMEBEAT_TASK_NAME = $name
    & {
"#, include_str!("task-settings.ps1"), r#"
    }
    $saved = Get-ScheduledTask -TaskName $name -TaskPath '\'
    if ($saved.Settings.DisallowStartIfOnBatteries -or $saved.Settings.StopIfGoingOnBatteries) { throw 'battery' }
    if ([Xml.XmlConvert]::ToTimeSpan($saved.Settings.ExecutionTimeLimit) -ne [timespan]::Zero) { throw 'runtime' }
    if ($saved.Actions.Execute -ne $action.Execute) { throw 'action changed' }
} finally {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false
}
"#);
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script]).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    }

    #[test]
    fn durations_read_like_a_person() {
        assert_eq!(pretty_duration(0), "0 s");
        assert_eq!(pretty_duration(59), "59 s");
        assert_eq!(pretty_duration(60), "1 min");
        assert_eq!(pretty_duration(900), "15 min");
        assert_eq!(pretty_duration(3600), "1 h");
        assert_eq!(pretty_duration(5400), "1 h 30 min");
    }
}
