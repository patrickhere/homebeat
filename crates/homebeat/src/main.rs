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
            let config = homebeat_core::identity::Config { server_url: url.to_string() };
            if let Err(e) = config.save(&dir).and_then(|_| identity.save(&dir)) {
                return fail(format!("enrolled, but could not save state: {e}"));
            }
            println!("enrolled as {}. checking in to {url}", identity.device_id);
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
            println!("checked in. next in {interval}s");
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
    let config = match homebeat_core::identity::Config::load(&dir) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let identity = match homebeat_core::identity::Identity::load(&dir) {
        Ok(i) => i,
        Err(_) => return fail("not enrolled. run: homebeat enroll <server_url> <token>".into()),
    };
    // dev/tests only: pins the interval and ignores what the server says
    let pinned = env::var("HOMEBEAT_CHECKIN_INTERVAL").ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|v| v.clamp(2, 86400));
    let mut interval = pinned.unwrap_or(900);
    let mut cache = homebeat_core::collect::Cache::default();
    // self-update: checked once a day, never blocking a check-in for long
    let mut last_update_check = std::time::Instant::now();
    eprintln!("homebeat daemon: checking in to {}", config.server_url);
    loop {
        let body = homebeat_core::collect::checkin_body_with(&mut cache);
        match homebeat_core::client::checkin(&config.server_url, &identity.device_id,
                                             &identity.device_secret, body) {
            Ok(out) => {
                if pinned.is_none() {
                    if let Some(i) = out["checkin_interval"].as_u64() {
                        interval = i.clamp(300, 86400);
                    }
                }
            }
            Err(e) => eprintln!("check-in failed: {e}"),
        }
        if last_update_check.elapsed() >= std::time::Duration::from_secs(24 * 3600) {
            last_update_check = std::time::Instant::now();
            let url = env::var("HOMEBEAT_MANIFEST_URL")
                .unwrap_or_else(|_| homebeat_core::update::MANIFEST_URL.into());
            if let Ok(homebeat_core::update::Update::Available { version, url: artifact, sha256 }) =
                   homebeat_core::update::check(&url, homebeat_core::VERSION) {
                if let Ok(bytes) = homebeat_core::update::download(&artifact, &sha256) {
                    if homebeat_core::update::install(&bytes).is_ok() {
                        eprintln!("updated to {version}; restarting into it");
                        // keepalive services restart us into the new binary
                        return ExitCode::SUCCESS;
                    }
                }
            }
        }
        // a little jitter so a family of machines doesn't thunder at once
        let spread = interval / 5;
        let wobble = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        std::thread::sleep(std::time::Duration::from_secs(interval + (wobble as u64) % spread.max(1)));
    }
}

/// look for a signed update, verify it, put it in place. run by hand or by
/// the daemon once a day; the service restart does the actual swap-in.
fn update() -> ExitCode {
    let url = env::var("HOMEBEAT_MANIFEST_URL")
        .unwrap_or_else(|_| homebeat_core::update::MANIFEST_URL.into());
    let current = homebeat_core::VERSION;
    match homebeat_core::update::check(&url, current) {
        Ok(homebeat_core::update::Update::None { latest }) => {
            println!("up to date. latest available: {latest}");
            ExitCode::SUCCESS
        }
        Ok(homebeat_core::update::Update::Available { version, url: artifact, sha256 }) => {
            let bytes = match homebeat_core::update::download(&artifact, &sha256) {
                Ok(b) => b,
                Err(e) => return fail(format!("update to {version} failed: {e}")),
            };
            match homebeat_core::update::install(&bytes) {
                Ok(path) => {
                    println!("updated to {version}. the new binary sits at {path}; \
                              a restart (or the service doing it for you) runs it");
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
    if let Err(e) = std::fs::copy(&exe, bin) {
        return fail(format!("copying {} to {bin} failed: {e}", exe.display()));
    }

    #[cfg(target_os = "macos")]
    {
        let state = homebeat_core::state_dir().unwrap_or_default();
        let log = state.join("daemon.log");
        if let Some(parent) = log.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let plist = homebeat_core::service::plist(&log.to_string_lossy());
        if let Err(e) = std::fs::write(homebeat_core::service::PLIST_PATH, plist) {
            // a failed install must not leave a binary that uninstall
            // will then swear is not there
            let _ = std::fs::remove_file(bin);
            return fail(format!("could not write the launchd plist: {e}"));
        }
        let out = std::process::Command::new("launchctl")
            .args(["bootstrap", "system", homebeat_core::service::PLIST_PATH]).output();
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let _ = std::fs::remove_file(homebeat_core::service::PLIST_PATH);
                let _ = std::fs::remove_file(bin);
                return fail(format!("launchctl said no: {}",
                    String::from_utf8_lossy(&o.stderr)));
            }
            Err(e) => {
                let _ = std::fs::remove_file(bin);
                return fail(format!("launchctl would not run: {e}"));
            }
        }
        println!("installed. the agent runs at boot as {} and logs to {}",
                 homebeat_core::service::LABEL, log.display());
    }
    #[cfg(target_os = "linux")]
    {
        let unit = homebeat_core::service::unit();
        if let Err(e) = std::fs::write(homebeat_core::service::UNIT_PATH, unit) {
            // a failed install must not leave a binary that uninstall
            // will then swear is not there
            let _ = std::fs::remove_file(bin);
            return fail(format!("could not write the systemd unit: {e}"));
        }
        let out = std::process::Command::new("systemctl")
            .args(["daemon-reload"]).output();
        match out {
            Ok(o) if o.status.success() => {}
            _ => {
                let _ = std::fs::remove_file(homebeat_core::service::UNIT_PATH);
                let _ = std::fs::remove_file(bin);
                return fail("systemctl daemon-reload said no".into());
            }
        }
        let out = std::process::Command::new("systemctl")
            .args(["enable", "--now", "homebeat"]).output();
        match out {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let _ = std::fs::remove_file(homebeat_core::service::UNIT_PATH);
                let _ = std::fs::remove_file(bin);
                return fail(format!("systemctl said no: {}",
                    String::from_utf8_lossy(&o.stderr)));
            }
            Err(e) => {
                let _ = std::fs::remove_file(bin);
                return fail(format!("systemctl would not run: {e}"));
            }
        }
        println!("installed. the agent runs at boot as the homebeat service");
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
        let _ = std::process::Command::new("schtasks").args(["/Run", "/TN",
            homebeat_core::service::TASK_NAME]).output();
        println!("installed. the agent starts at boot as the homebeat task");
    }
    ExitCode::SUCCESS
}

/// stop the service and remove it - but only if it was ever here. identity
/// and collected history stay in the state dir; removing those is a
/// person's choice, not a command's.
fn uninstall() -> ExitCode {
    #[cfg(target_os = "macos")]
    let installed = std::path::Path::new(homebeat_core::service::PLIST_PATH).exists();
    #[cfg(target_os = "linux")]
    let installed = std::path::Path::new(homebeat_core::service::UNIT_PATH).exists();
    #[cfg(target_os = "windows")]
    let installed = std::process::Command::new("schtasks")
        .args(["/Query", "/TN", homebeat_core::service::TASK_NAME]).output()
        .map(|o| o.status.success()).unwrap_or(false);
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let installed = false;
    if !installed {
        println!("nothing installed here");
        return ExitCode::SUCCESS;
    }
    if !homebeat_core::service::is_root() {
        #[cfg(windows)]
        return fail("uninstall needs an elevated shell. right-click your terminal, run as administrator".into());
        #[cfg(not(windows))]
        return fail("uninstall needs root. run: sudo homebeat uninstall".into());
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("launchctl")
            .args(["bootout", "system", homebeat_core::service::PLIST_PATH]).output();
        let _ = std::fs::remove_file(homebeat_core::service::PLIST_PATH);
        println!("service stopped and removed");
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("systemctl")
            .args(["disable", "--now", "homebeat"]).output();
        let _ = std::fs::remove_file(homebeat_core::service::UNIT_PATH);
        let _ = std::process::Command::new("systemctl").args(["daemon-reload"]).output();
        println!("service stopped and removed");
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("schtasks").args(["/End", "/TN",
            homebeat_core::service::TASK_NAME]).output();
        let _ = std::process::Command::new("schtasks").args(["/Delete", "/F", "/TN",
            homebeat_core::service::TASK_NAME]).output();
        println!("task stopped and removed");
    }
    let _ = std::fs::remove_file(homebeat_core::service::BIN);
    if let Ok(dir) = homebeat_core::state_dir() {
        println!("the agent's identity files are still in {} - remove that folder to forget this machine",
                 dir.display());
    }
    ExitCode::SUCCESS
}

fn status() -> ExitCode {
    println!("homebeat {}", homebeat_core::VERSION);
    match homebeat_core::state_dir() {
        Ok(dir) => println!("state dir: {}", dir.display()),
        Err(e) => println!("state dir: unknown ({e})"),
    }
    #[cfg(target_os = "macos")]
    let installed = std::path::Path::new(homebeat_core::service::PLIST_PATH).exists();
    #[cfg(target_os = "linux")]
    let installed = std::path::Path::new(homebeat_core::service::UNIT_PATH).exists();
    #[cfg(target_os = "windows")]
    let installed = std::process::Command::new("schtasks")
        .args(["/Query", "/TN", homebeat_core::service::TASK_NAME]).output()
        .map(|o| o.status.success()).unwrap_or(false);
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let installed = false;
    println!("service: {}", if installed { "installed" } else { "not installed" });
    ExitCode::SUCCESS
}
