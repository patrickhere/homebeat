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
        Some(cmd @ ("daemon" | "update" | "install" | "uninstall")) => {
            eprintln!("homebeat {cmd}: not implemented yet");
            ExitCode::from(2)
        }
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

fn status() -> ExitCode {
    println!("homebeat {}", homebeat_core::VERSION);
    match homebeat_core::state_dir() {
        Ok(dir) => println!("state dir: {}", dir.display()),
        Err(e) => println!("state dir: unknown ({e})"),
    }
    println!("service: not installed (stub check)");
    ExitCode::SUCCESS
}
