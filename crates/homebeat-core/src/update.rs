use ed25519_dalek::Signature;
pub use ed25519_dalek::VerifyingKey;
use ed25519_dalek::ed25519::signature::Verifier;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// signed self-updates. the manifest travels with each release, signature
/// gated rather than secret: anyone can host or read it, and only the
/// release key's signature makes the agent act on it.
pub fn manifest_url(server: &str) -> String {
    format!("{}/api/releases/manifest.json", server.trim_end_matches('/'))
}

pub const NO_RELEASE_KEY: &str = "this build has no release key pinned, so it cannot self-update. \
                    reinstall from a release to get updatable builds";

/// the release public key, baked in at build time from the environment.
/// release builds pass HOMEBEAT_UPDATE_PUBKEY=<hex>; without it the binary
/// is honest about not self-updating rather than pretending.
pub fn pinned_pubkey() -> Option<VerifyingKey> {
    let hex = option_env!("HOMEBEAT_UPDATE_PUBKEY").filter(|k| !k.is_empty())?;
    let bytes = hex_to_bytes(hex)?;
    let arr: [u8; 32] = match bytes.try_into() {
        Ok(a) => a,
        Err(_) => return None,
    };
    VerifyingKey::from_bytes(&arr).ok()
}

// a typo in the baked key fails the build instead of shipping agents that
// say they have no release key. empty means unset (dev builds).
const _: () = if let Some(key) = option_env!("HOMEBEAT_UPDATE_PUBKEY") {
    assert!(key.is_empty() || is_hex64(key), "HOMEBEAT_UPDATE_PUBKEY must be 64 hex characters");
};

const fn is_hex64(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 64 {
        return false;
    }
    let mut i = 0;
    while i < 64 {
        if !b[i].is_ascii_hexdigit() {
            return false;
        }
        i += 1;
    }
    true
}

/// the targets every release carries, and the one place their artifact
/// names come from: the signer, the server's feed and the agent all use it
pub const TARGETS: [&str; 4] = [
    "x86_64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
];

pub fn artifact_name(target: &str) -> String {
    if target.contains("windows") {
        format!("homebeat-{target}.exe")
    } else {
        format!("homebeat-{target}")
    }
}

/// this binary's target triple, the way releases name their artifacts
pub fn target_triple() -> &'static str {
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    return "aarch64-apple-darwin";
    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    return "x86_64-apple-darwin";
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    return "x86_64-unknown-linux-musl";
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    return "x86_64-pc-windows-msvc";
    #[cfg(not(any(
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "x86_64", target_os = "windows"),
    )))]
    return "unknown";
}

/// is `other` a newer dotted version than `mine`? simple numeric compare;
/// anything unparseable is not newer.
pub fn is_newer(mine: &str, other: &str) -> bool {
    compare_versions(mine, other) == Some(std::cmp::Ordering::Less)
}

/// the gate check: an unreadable version or gate holds the update back
pub fn version_at_most(v: &str, gate: &str) -> bool {
    compare_versions(v, gate).is_some_and(|o| o.is_le())
}

/// numerically per dot, missing parts are zero ("0.2" == "0.2.0"), None
/// when either side isn't a version
fn compare_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let parts = |v: &str| -> Option<Vec<u64>> {
        let v = v.trim();
        v.strip_prefix('v').unwrap_or(v).split('.').map(|p| p.parse().ok()).collect()
    };
    let (a, b) = (parts(a)?, parts(b)?);
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    Some((0..a.len().max(b.len())).map(|i| at(&a, i).cmp(&at(&b, i)))
        .find(|o| o.is_ne()).unwrap_or(std::cmp::Ordering::Equal))
}

/// what the agent does about an update
pub enum Update {
    None { latest: String },
    Available { version: String, url: String, sha256: String },
}

/// fetch + verify the manifest. no download yet: the decision comes back
/// and the caller (person or daemon) chooses.
pub fn check(manifest_url: &str, current: &str) -> Result<Update, String> {
    let Some(key) = pinned_pubkey() else {
        return Err(NO_RELEASE_KEY.into());
    };
    let body = http_get(manifest_url, 30, 1024 * 1024)
        .map_err(|e| format!("could not read the update feed at {manifest_url}: {e}"))?;
    let text = String::from_utf8_lossy(&body).to_string();
    match verify_manifest(&text, &key, current)? {
        Update::Available { version, url, sha256 } => {
            let url = url::Url::parse(manifest_url).and_then(|base| base.join(&url))
                .map_err(|e| format!("invalid release url: {e}"))?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err("the artifact needs an http or https url".into());
            }
            Ok(Update::Available { version, url: url.into(), sha256 })
        }
        current => Ok(current),
    }
}

/// testable core: a manifest text -> a decision. a bad signature, a bad
/// shape or a missing key all refuse rather than act.
pub fn verify_manifest(text: &str, key: &VerifyingKey, current: &str) -> Result<Update, String> {
    let data = verified(text, key)?;
    let version = data.get("version").and_then(Value::as_str)
        .ok_or("manifest has no version")?.to_string();
    if !is_newer(current, &version) {
        return Ok(Update::None { latest: version });
    }
    let triple = target_triple();
    let artifact = data.get("artifacts").and_then(Value::as_array)
        .and_then(|a| a.iter().find(|x| x.get("target").and_then(Value::as_str) == Some(triple)))
        .ok_or(format!("no artifact for {triple} in the manifest"))?;
    Ok(Update::Available {
        version,
        url: artifact.get("url").and_then(Value::as_str)
            .ok_or("artifact has no url")?.to_string(),
        sha256: artifact.get("sha256").and_then(Value::as_str)
            .ok_or("artifact has no sha256")?.to_string(),
    })
}

/// one release as a mirror needs it: every target's artifact, all under
/// the signature
pub struct Release {
    pub version: String,
    /// (target, url, sha256), in TARGETS order
    pub artifacts: Vec<(String, String, String)>,
}

/// a signed manifest that carries every target, or a refusal
pub fn verify_release(text: &str, key: &VerifyingKey) -> Result<Release, String> {
    let data = verified(text, key)?;
    let version = data.get("version").and_then(Value::as_str)
        .ok_or("manifest has no version")?.to_string();
    let listed = data.get("artifacts").and_then(Value::as_array).ok_or("manifest has no artifacts")?;
    let artifacts = TARGETS.iter().map(|target| {
        let a = listed.iter().find(|x| x.get("target").and_then(Value::as_str) == Some(target))
            .ok_or(format!("no artifact for {target} in the manifest"))?;
        let field = |name: &str| a.get(name).and_then(Value::as_str).map(str::to_string)
            .ok_or(format!("the {target} artifact has no {name}"));
        Ok((target.to_string(), field("url")?, field("sha256")?))
    }).collect::<Result<_, String>>()?;
    Ok(Release { version, artifacts })
}

/// the manifest's fields once its signature checks out
fn verified(text: &str, key: &VerifyingKey) -> Result<Value, String> {
    let mut data: Value = serde_json::from_str(text)
        .map_err(|e| format!("manifest is not json: {e}"))?;
    let sig_hex = data.get("sig").and_then(Value::as_str)
        .filter(|s| !s.is_empty()).ok_or("manifest has no signature")?
        .to_string();
    let sig_bytes = hex_to_bytes(&sig_hex).ok_or("signature is not hex")?;
    let arr: [u8; 64] = sig_bytes.try_into().map_err(|_| "signature is the wrong length")?;
    let sig = Signature::from_bytes(&arr);
    // the signature covers the manifest minus the sig field itself; serde's
    // alphabetical key order makes the round trip canonical
    data.as_object_mut().ok_or("manifest is not an object")?.remove("sig");
    let canonical = data.to_string();
    key.verify(canonical.as_bytes(), &sig).map_err(|_| "bad signature".to_string())?;
    Ok(data)
}

/// download the update and verify its hash before anything touches disk
pub fn download(url: &str, want_sha256: &str) -> Result<Vec<u8>, String> {
    let bytes = http_get(url, 120, 256 * 1024 * 1024)?;
    if !sha256_str(&bytes).eq_ignore_ascii_case(want_sha256) {
        return Err("the download did not match the manifest's checksum".into());
    }
    Ok(bytes)
}

/// remember what now runs here, so the agent self-report can answer
/// "when did this machine last take an update"
fn record_update(dir: &Path, version: &str) {
    write_state(dir, "update.json", serde_json::json!({
        "version": version,
        "at": crate::collect::iso_now(),
    }));
}

/// an installed update runs only after a restart (unix) or the next boot
/// (windows), so what was put in place is noted here. the same version is
/// not installed again, and the first start on that version records the
/// update.
pub fn record_staged(dir: &Path, version: &str) {
    write_state(dir, "staged.json", serde_json::json!({
        "version": version,
        "at": unix_now(),
    }));
}

/// a lost staged.json means staging the same update again every day, so a
/// failed write is said out loud
fn write_state(dir: &Path, name: &str, value: Value) {
    let path = dir.join(name);
    if let Err(e) = std::fs::write(&path, value.to_string()) {
        eprintln!("could not write {}: {e}", path.display());
    }
}

/// a stage that never applied (a failed swap at boot) expires after a week,
/// so the machine stages it again instead of skipping it forever
const STAGE_KEEPS: u64 = 7 * 24 * 3600;

pub fn staged_version(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("staged.json")).ok()?;
    let v: Value = serde_json::from_str(&text).ok()?;
    let at = v.get("at").and_then(Value::as_u64)?;
    if unix_now().saturating_sub(at) >= STAGE_KEEPS {
        return None;
    }
    v.get("version").and_then(Value::as_str).map(str::to_string)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0)
}

/// run at daemon start. a stage that matches the running version took
/// effect, so it becomes the last update.
pub fn settle_staged(dir: &Path, running: &str) {
    if staged_version(dir).as_deref() == Some(running) {
        record_update(dir, running);
        let _ = std::fs::remove_file(dir.join("staged.json"));
    }
    // the boot-time swap moves the staged file out and leaves its folder.
    // remove_dir only removes an empty one, so a pending stage stays put
    #[cfg(windows)]
    if let Ok(folder) = staging_folder() {
        let _ = std::fs::remove_dir(folder);
    }
}

/// linux reports a replaced binary as "<path> (deleted)". the live file is
/// at the plain path, and writing to the reported one leaves a stray copy.
fn live_path(exe: PathBuf) -> PathBuf {
    match exe.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
        Some(live) => PathBuf::from(live),
        None => exe,
    }
}

/// put the verified binary where this one lives. unix renames over the
/// running file. windows queues the replacement for the next reboot.
pub fn install(new_bytes: &[u8]) -> Result<String, String> {
    let exe = live_path(std::env::current_exe().map_err(|e| format!("could not find my own path: {e}"))?);
    use std::fs::OpenOptions;
    use std::io::Write;
    #[cfg(unix)]
    let staging_dir = exe.parent().ok_or("the running binary has no parent folder")?.to_owned();
    #[cfg(windows)]
    let staging_dir = {
        // session manager applies the verified file at boot. keep it in
        // an admin-owned folder until then.
        let dir = staging_folder()?;
        std::fs::create_dir_all(&dir).map_err(|e| format!("could not open the update folder: {e}"))?;
        dir
    };
    let nonce = getrandom::u64().map_err(|e| format!("could not name the update: {e}"))?;
    let staged = staging_dir.join(format!(".homebeat-{nonce:016x}.tmp"));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&staged)
        .map_err(|e| format!("could not stage the update: {e}"))?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(new_bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
        }
        file.sync_all()?;
        drop(file);
        #[cfg(unix)]
        return std::fs::rename(&staged, &exe);
        #[cfg(windows)]
        return replace_on_reboot(&staged, &exe);
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&staged);
        return Err(format!("could not install the update: {e}"));
    }
    Ok(exe.to_string_lossy().into_owned())
}

#[cfg(windows)]
pub fn staging_folder() -> Result<PathBuf, String> {
    let program_files = std::env::var_os("ProgramFiles").ok_or("ProgramFiles is missing")?;
    Ok(PathBuf::from(program_files).join("homebeat updates"))
}

#[cfg(windows)]
fn replace_on_reboot(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT, MOVEFILE_REPLACE_EXISTING};
    let from: Vec<_> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<_> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    // both buffers are nul-terminated and live through the synchronous call.
    let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING) };
    if ok == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

/// windows won't delete a running exe, so uninstall from the installed
/// copy queues its removal for the next boot
#[cfg(windows)]
pub fn delete_on_reboot(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
    let path: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // nul-terminated, alive through the call; a null target means delete
    let ok = unsafe { MoveFileExW(path.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    if ok == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

pub fn http_get(url: &str, seconds: u64, limit: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let agent = ureq::Agent::new_with_config(ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(seconds))).build());
    let mut resp = agent.get(url).call().map_err(|e| match e {
        ureq::Error::StatusCode(404) => "the server has no file there (404)".to_string(),
        e => format!("release request failed: {e}"),
    })?;
    let mut bytes = Vec::new();
    resp.body_mut().as_reader().take(limit + 1).read_to_end(&mut bytes)
        .map_err(|e| format!("could not read release data: {e}"))?;
    if bytes.len() as u64 > limit {
        return Err("release file is too large".into());
    }
    Ok(bytes)
}

pub fn sha256_str(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_str(&h.finalize())
}

fn hex_str(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::ed25519::signature::Signer;
    use serde_json::json;

    #[test]
    fn stalled_response_body_respects_the_download_deadline() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let peer = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            let _ = conn.read(&mut request).unwrap();
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nx").unwrap();
            hold.recv_timeout(std::time::Duration::from_secs(6)).ok();
        });
        let start = std::time::Instant::now();
        assert!(http_get(&url, 1, 1024).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        drop(release);
        peer.join().unwrap();
    }

    fn fresh_key() -> SigningKey {
        SigningKey::generate(&mut getrandom::rand_core::UnwrapErr(getrandom::SysRng))
    }

    fn signed_manifest(version: &str, triple: &str, key: &SigningKey) -> String {
        let mut manifest = json!({
            "version": version,
            "artifacts": [{
                "target": triple,
                "url": format!("https://example.com/homebeat-{triple}"),
                "sha256": "aa".repeat(32),
            }],
        });
        let sig = key.sign(manifest.to_string().as_bytes());
        manifest["sig"] = Value::String(hex_str(&sig.to_bytes()));
        manifest.to_string()
    }

    #[test]
    fn a_signed_newer_version_is_available() {
        let key = fresh_key();
        let manifest = signed_manifest("99.0.0", target_triple(), &key);
        match verify_manifest(&manifest, &key.verifying_key(), "0.1.0").unwrap() {
            Update::Available { version, url, sha256 } => {
                assert_eq!(version, "99.0.0");
                assert!(url.contains(target_triple()));
                assert_eq!(sha256.len(), 64);
            }
            _ => panic!("expected an available update"),
        }
    }

    #[test]
    fn the_same_version_means_none() {
        let key = fresh_key();
        let manifest = signed_manifest("0.1.0", target_triple(), &key);
        match verify_manifest(&manifest, &key.verifying_key(), "0.1.0").unwrap() {
            Update::None { latest } => assert_eq!(latest, "0.1.0"),
            _ => panic!("expected none"),
        }
    }

    #[test]
    fn a_forged_or_tampered_manifest_is_refused() {
        let key = fresh_key();
        // forged: a different key signed it
        let other = fresh_key();
        let forged = signed_manifest("99.0.0", target_triple(), &other);
        assert!(verify_manifest(&forged, &key.verifying_key(), "0.1.0").is_err());
        // tampered: the body changed after signing
        let mut data: Value = serde_json::from_str(
            &signed_manifest("99.0.0", target_triple(), &key)).unwrap();
        data["version"] = Value::String("99.9.9".into());
        assert!(verify_manifest(&data.to_string(), &key.verifying_key(), "0.1.0").is_err());
        // unsigned: no sig at all
        let bare = json!({"version": "99.0.0", "artifacts": []}).to_string();
        assert!(verify_manifest(&bare, &key.verifying_key(), "0.1.0").is_err());
    }

    #[test]
    fn versions_compare_numerically() {
        assert!(is_newer("0.1.0", "0.2.0"));
        assert!(is_newer("0.9.0", "0.10.0"));
        assert!(is_newer("0.1.0", "v1.0.0"));
        assert!(!is_newer("0.2.0", "0.1.9"));
        assert!(!is_newer("0.1.0", "not-a-version"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.2", "0.2.0"));
        assert!(!is_newer("0.2.0", "0.2"));
        assert!(is_newer("0.2", "0.2.1"));
    }

    // runs with the release key in local release builds: 64 hex characters
    // that are not a real ed25519 key would otherwise ship silently
    #[test]
    fn a_baked_release_key_is_a_real_key() {
        if option_env!("HOMEBEAT_UPDATE_PUBKEY").is_some_and(|k| !k.is_empty()) {
            assert!(pinned_pubkey().is_some());
        }
    }

    #[test]
    fn the_gate_compares_the_same_way_and_holds_on_nonsense() {
        assert!(version_at_most("0.2.0", "0.2.0"));
        assert!(version_at_most("0.2.0", "0.2"));
        assert!(version_at_most("0.2.0", "0.10.0"));
        assert!(!version_at_most("0.10.0", "0.2.0"));
        assert!(version_at_most("0.2", "0.2.1"));
        assert!(!version_at_most("1.0.0", "0.9.9"));
        assert!(!version_at_most("1.0.0", "banana"));
        assert!(!version_at_most("0.1.0", "9x"));
    }

    #[test]
    fn checksums_are_real_sha256() {
        // sha256 of "abc", the classic test vector
        assert_eq!(sha256_str(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn a_replaced_binary_installs_at_its_live_path() {
        assert_eq!(live_path("/usr/local/bin/homebeat (deleted)".into()),
                   PathBuf::from("/usr/local/bin/homebeat"));
        assert_eq!(live_path("/usr/local/bin/homebeat".into()),
                   PathBuf::from("/usr/local/bin/homebeat"));
    }

    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("homebeat-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_stage_becomes_the_last_update_once_that_version_runs() {
        let dir = scratch_dir("stage");
        record_staged(&dir, "0.2.1");
        assert_eq!(staged_version(&dir).as_deref(), Some("0.2.1"));

        // still the old binary: the stage waits for the reboot
        settle_staged(&dir, "0.2.0");
        assert!(!dir.join("update.json").exists());
        assert_eq!(staged_version(&dir).as_deref(), Some("0.2.1"));

        settle_staged(&dir, "0.2.1");
        let record: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("update.json")).unwrap()).unwrap();
        assert_eq!(record["version"], "0.2.1");
        assert!(record["at"].is_string());
        assert_eq!(staged_version(&dir), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stage_that_never_applied_expires_after_a_week() {
        let dir = scratch_dir("stale");
        let week_ago = unix_now() - STAGE_KEEPS;
        std::fs::write(dir.join("staged.json"), json!({ "version": "0.2.1", "at": week_ago }).to_string()).unwrap();
        assert_eq!(staged_version(&dir), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
