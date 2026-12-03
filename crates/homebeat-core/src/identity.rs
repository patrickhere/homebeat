use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;

/// who this machine is to the server: the id + secret /api/enroll handed back.
/// kept in one 0600 file next to the config; the server stores only the hash.
#[derive(Serialize, Deserialize, Debug)]
pub struct Identity {
    pub device_id: String,
    pub device_secret: String,
}

const FILE: &str = "identity.json";

impl Identity {
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        save_private(dir, FILE, serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?)
    }

    pub fn load(dir: &Path) -> Result<Identity, String> {
        let raw = read_state(dir, FILE, "not enrolled yet")?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }

    /// whether this machine has an identity file, for someone who may not
    /// be allowed to read it. None when even that can't be seen
    pub fn exists(dir: &Path) -> Option<bool> {
        dir.join(FILE).try_exists().ok()
    }
}

/// what a state file read says when the caller isn't root: the files are
/// root-only on purpose, so this is a hint, not a fault
#[cfg(not(windows))]
pub const NO_ACCESS: &str = "only root can read homebeat's state. run it with sudo";
#[cfg(windows)]
pub const NO_ACCESS: &str = "only an administrator can read homebeat's state. run it from an elevated shell";

fn read_state(dir: &Path, name: &str, missing: &str) -> Result<Vec<u8>, String> {
    fs::read(dir.join(name)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => missing.to_string(),
        io::ErrorKind::PermissionDenied => NO_ACCESS.to_string(),
        _ => e.to_string(),
    })
}

/// a small root-only file: 0600 on unix (windows relies on the directory acl).
/// written beside its name and renamed into place, so a reader (the nixos
/// path unit starts the daemon when identity.json appears) never sees half
/// of it, and the secret is never readable at a wider mode
pub fn save_private(dir: &Path, name: &str, bytes: Vec<u8>) -> Result<(), String> {
    use std::io::Write;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = dir.join(name);
    let staged = dir.join(format!("{name}.new"));
    let written = fs::File::create(&staged).and_then(|mut f| {
        // 0600 before the secret goes in, also over a copy an older run left
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(&bytes)?;
        f.sync_all()
    }).and_then(|_| fs::rename(&staged, &path));
    if let Err(e) = written {
        let _ = fs::remove_file(&staged);
        return Err(e.to_string());
    }
    Ok(())
}

/// where the agent finds its server. written once by enroll, so
/// `enrolled_at` rides along as the machine's join date.
#[derive(Serialize, Deserialize)]
pub struct Config {
    pub server_url: String,
    /// when this machine enrolled; absent in config files from before
    /// the field existed, which is exactly what null means here
    #[serde(default)]
    pub enrolled_at: Option<String>,
}

const CONFIG_FILE: &str = "config.json";

impl Config {
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        save_private(dir, CONFIG_FILE, serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?)
    }

    pub fn load(dir: &Path) -> Result<Config, String> {
        let raw = read_state(dir, CONFIG_FILE, "no config: run enroll first")?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_round_trips_through_a_private_file() {
        let dir = std::env::temp_dir().join("hb-identity-test");
        let _ = std::fs::remove_dir_all(&dir);
        let id = Identity { device_id: "abc123".into(), device_secret: "s3cret".into() };
        id.save(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(Identity::load(&dir).unwrap().device_id, "abc123");
        assert!(!dir.join("identity.json.new").exists());
    }

    #[test]
    fn missing_identity_says_so() {
        let dir = std::env::temp_dir().join("hb-nothing-here");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(Identity::load(&dir).unwrap_err(), "not enrolled yet");
        assert_eq!(Identity::exists(&dir), Some(false));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_state_says_to_use_sudo() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("hb-root-only-{}", std::process::id()));
        Identity { device_id: "abc123".into(), device_secret: "s3cret".into() }.save(&dir).unwrap();
        Config { server_url: "https://example.test".into(), enrolled_at: None }.save(&dir).unwrap();
        for f in [FILE, CONFIG_FILE] {
            std::fs::set_permissions(dir.join(f), std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        // root reads a 0000 file anyway, so this only checks as a normal user
        let as_root = std::fs::read(dir.join(FILE)).is_ok();
        let seen = (Identity::load(&dir).err(), Config::load(&dir).err(), Identity::exists(&dir));
        std::fs::remove_dir_all(&dir).unwrap();
        if !as_root {
            assert_eq!(seen, (Some(NO_ACCESS.into()), Some(NO_ACCESS.into()), Some(true)));
        }
    }
}
