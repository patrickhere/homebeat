use ed25519_dalek::ed25519::signature::Signer;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const USAGE: &str = "\
homebeat-release - keygen and manifest signing for homebeat releases

usage:
  homebeat-release keygen [--out <key-file>]      once; prints the public key hex
  homebeat-release pubkey [--key <key-file>]      prints the key's public half
  homebeat-release sign <version> <artifact-dir> [--key <key-file>] [--base <artifact-url>]
      writes manifest.json next to the artifacts

the private key file never leaves this machine and never enters the repo.
the printed public key is baked into agent builds via
HOMEBEAT_UPDATE_PUBKEY and is safe to commit and put in ci.";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("keygen") => keygen(flag(&args, "--out").as_deref().unwrap_or("homebeat-release.key")),
        Some("sign") => sign(&args[1..]),
        Some("pubkey") => match read_key(flag(&args, "--key").as_deref().unwrap_or("homebeat-release.key")) {
            Ok(key) => {
                println!("{}", hex(&key.verifying_key().to_bytes()));
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    std::process::exit(code);
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

/// the 4 targets ci builds, in the shape the manifest expects
const TARGETS: [&str; 4] = [
    "x86_64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
    "x86_64-pc-windows-msvc",
];

fn keygen(out: &str) -> i32 {
    if PathBuf::from(out).exists() {
        eprintln!("{out} already exists; not overwriting a release key");
        return 1;
    }
    let key = SigningKey::generate(&mut getrandom::rand_core::UnwrapErr(getrandom::SysRng));
    std::fs::write(out, hex(&key.to_bytes())).expect("could not write the key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600));
    }
    println!("private key: {out} (0600). keep it; losing it means re-releasing every install.");
    println!("public key hex (commit this, bake it via HOMEBEAT_UPDATE_PUBKEY):");
    println!("{}", hex(&key.verifying_key().to_bytes()));
    0
}

fn sign(args: &[String]) -> i32 {
    let mut positional = args.iter().filter(|a| !a.starts_with("--")).collect::<Vec<_>>();
    let key_file = flag(args, "--key").unwrap_or_else(|| "homebeat-release.key".into());
    let Some(version) = positional.first().map(|s| s.to_string()) else {
        eprintln!("{USAGE}");
        return 2;
    };
    positional.remove(0);
    let Some(dir) = positional.first().map(|s| PathBuf::from(s.to_string())) else {
        eprintln!("{USAGE}");
        return 2;
    };
    if !dir.is_dir() {
        eprintln!("{} is not a directory", dir.display());
        return 2;
    }
    let key = match read_key(&key_file) {
        Ok(key) => key,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    let tag = format!("v{version}");
    let base = flag(args, "--base").or_else(|| flag(args, "--repo")
        .map(|repo| format!("https://github.com/{repo}/releases/download/{tag}")))
        .unwrap_or_else(|| tag.clone());

    let mut artifacts = Vec::new();
    for target in TARGETS {
        let name = artifact_name(target);
        let path = dir.join(&name);
        let Ok(bytes) = std::fs::read(&path) else {
            eprintln!("missing artifact: {}", path.display());
            return 1;
        };
        let mut h = Sha256::new();
        h.update(&bytes);
        artifacts.push(json!({
            "target": target,
            "url": format!("{base}/{name}"),
            "sha256": hex(&h.finalize()),
        }));
    }
    let mut manifest = json!({ "version": version, "artifacts": artifacts });
    let sig = key.sign(manifest.to_string().as_bytes());
    manifest["sig"] = Value::String(hex(&sig.to_bytes()));
    let out = dir.join("manifest.json");
    std::fs::write(&out, manifest.to_string()).expect("could not write manifest.json");
    println!("signed {version} for {} targets. {} -> attach to the {tag} release",
             TARGETS.len(), out.display());
    println!("verify with: cargo test -p homebeat-core update::");
    0
}

fn read_key(key_file: &str) -> Result<SigningKey, String> {
    let key_hex = std::fs::read_to_string(key_file)
        .map_err(|e| format!("could not read {key_file}: {e}"))?;
    let key_hex = key_hex.trim();
    if key_hex.len() != 64 || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{key_file} is not a 64-character hex key"));
    }
    Ok(SigningKey::from_bytes(&hex_to_arr::<32>(key_hex)))
}

/// the artifact naming ci uses, kept in one place both sides agree on
fn artifact_name(target: &str) -> String {
    if target.contains("windows") {
        format!("homebeat-{target}.exe")
    } else {
        format!("homebeat-{target}")
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hex_to_arr<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    out
}
