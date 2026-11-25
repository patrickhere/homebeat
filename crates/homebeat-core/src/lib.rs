//! homebeat-core: the parts the binary and future tools share.
//! version + state dir for now; collectors, the sqlite store and the
//! server client land here as the build proceeds.

pub mod account;
pub mod apps;
pub mod backup;
pub mod battery;
pub mod client;
pub mod collect;
pub mod hardware;
pub mod identity;
pub mod network;
pub mod printers;
pub mod security;
pub mod service;
pub mod startup;
pub mod update;
pub mod updates;

use std::ffi::OsString;
use std::path::PathBuf;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where the agent keeps its config, sqlite db and device id. Root-owned
/// on every platform; the env override exists for dev and tests.
pub fn state_dir() -> Result<PathBuf, String> {
    state_dir_from(std::env::var_os("HOMEBEAT_STATE_DIR"))
}

pub fn state_dir_from(env_var: Option<OsString>) -> Result<PathBuf, String> {
    if let Some(dir) = env_var {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    platform_state_dir()
}

fn platform_state_dir() -> Result<PathBuf, String> {
    #[cfg(target_os = "macos")]
    return Ok(PathBuf::from("/Library/Application Support/homebeat"));
    #[cfg(target_os = "linux")]
    return Ok(PathBuf::from("/var/lib/homebeat"));
    #[cfg(windows)]
    return Ok(PathBuf::from(r"C:\ProgramData\homebeat"));
    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    return Err("unsupported platform".into());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_override_wins_when_set() {
        let dir = state_dir_from(Some(OsString::from("/tmp/hb-override")));
        assert_eq!(dir.unwrap(), PathBuf::from("/tmp/hb-override"));
    }

    #[test]
    fn empty_override_falls_back_to_platform() {
        // a set-but-empty var is treated as unset
        let dir = state_dir_from(Some(OsString::new())).unwrap();
        let platform = state_dir_from(None).unwrap();
        assert_eq!(dir, platform);
    }

    #[test]
    fn platform_default_is_root_owned_location() {
        let dir = state_dir_from(None).unwrap();
        #[cfg(target_os = "macos")]
        assert!(dir.ends_with("Application Support/homebeat"));
        #[cfg(target_os = "linux")]
        assert!(dir.ends_with("var/lib/homebeat"));
        #[cfg(windows)]
        assert!(dir.ends_with("homebeat"));
    }
}
