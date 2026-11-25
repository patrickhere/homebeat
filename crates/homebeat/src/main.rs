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
        Some(cmd @ ("daemon" | "enroll" | "check" | "update" | "install" | "uninstall")) => {
            eprintln!("homebeat {cmd}: not implemented yet");
            ExitCode::from(2)
        }
        Some(other) => {
            eprintln!("unknown command: {other}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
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
