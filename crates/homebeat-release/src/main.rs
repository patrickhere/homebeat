use ed25519_dalek::ed25519::signature::Signer;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use homebeat_core::update::{artifact_name, TARGETS};
use std::path::PathBuf;

const USAGE: &str = "\
homebeat-release - keygen and manifest signing for homebeat releases

usage:
  homebeat-release keygen [--out <key-file>]      once; prints the public key hex
  homebeat-release pubkey [--key <key-file>]      prints the key's public half
  homebeat-release sign <version> <artifact-dir> [--key <key-file>] [--base <artifact-url> | --repo <owner/name>]
      writes manifest.json next to the artifacts. --base is where agents
      download from, --repo points at that repo's github release, and
      without either the urls are relative to the manifest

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

fn keygen(out: &str) -> i32 {
    if PathBuf::from(out).exists() {
        eprintln!("{out} already exists; not overwriting a release key");
        return 1;
    }
    let key = SigningKey::generate(&mut getrandom::rand_core::UnwrapErr(getrandom::SysRng));
    // 0600 from the first byte: the key is never readable by others, not
    // even between the write and a chmod
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(out)
        .and_then(|mut f| std::io::Write::write_all(&mut f, hex(&key.to_bytes()).as_bytes()));
    if let Err(e) = written {
        eprintln!("could not write {out}: {e}");
        return 1;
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
    println!("signed {version} for {} targets: {}. it goes last into the server's \
              release directory, next to {tag}/ with the agents", TARGETS.len(), out.display());
    0
}

fn read_key(key_file: &str) -> Result<SigningKey, String> {
    let key_hex = std::fs::read_to_string(key_file)
        .map_err(|e| format!("could not read {key_file}: {e}"))?;
    let key_hex = key_hex.trim();
    if key_hex.len() != 64 || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{key_file} is not a 64-character hex key"));
    }
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&key_hex[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("{key_file} is not a 64-character hex key: {e}"))?;
    }
    Ok(SigningKey::from_bytes(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use homebeat_core::update::{verify_manifest, Update};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("homebeat-release-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn key_file(dir: &std::path::Path, key: &SigningKey) -> String {
        let path = dir.join("release.key");
        std::fs::write(&path, format!("{}\n", hex(&key.to_bytes()))).unwrap();
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn the_docker_build_bakes_the_same_release_key_as_the_release_workflow() {
        let key_in = |text: &str| text.lines()
            .find_map(|l| l.split_once("HOMEBEAT_UPDATE_PUBKEY").map(|(_, rest)| rest.trim_start_matches([':', '=', ' ']).trim().to_string()))
            .unwrap_or_default();
        let workflow = key_in(include_str!("../../../.github/workflows/release.yml"));
        let docker = key_in(include_str!("../../../Dockerfile")
            .lines().filter(|l| l.starts_with("ARG")).collect::<Vec<_>>().join("\n").as_str());
        assert_eq!(workflow.len(), 64);
        assert_eq!(docker, workflow, "Dockerfile and release.yml disagree on the release key");
    }

    #[test]
    fn a_key_file_gives_its_own_public_half() {
        let dir = scratch("pubkey");
        let secret = SigningKey::from_bytes(&[7; 32]);
        let key = read_key(&key_file(&dir, &secret)).unwrap();
        assert_eq!(hex(&key.verifying_key().to_bytes()), hex(&secret.verifying_key().to_bytes()));
    }

    #[test]
    fn malformed_key_files_are_refused() {
        let dir = scratch("badkey");
        let path = dir.join("release.key");
        for bad in ["abc".to_string(), "a".repeat(63), "g".repeat(64), "a".repeat(65)] {
            std::fs::write(&path, &bad).unwrap();
            assert!(read_key(&path.to_string_lossy()).is_err(), "accepted {bad:?}");
        }
        assert!(read_key(&dir.join("missing.key").to_string_lossy()).is_err());
    }

    #[test]
    fn a_signed_manifest_verifies_under_its_key_and_no_other() {
        let dir = scratch("sign");
        for target in TARGETS {
            std::fs::write(dir.join(artifact_name(target)), target.as_bytes()).unwrap();
        }
        let secret = SigningKey::from_bytes(&[7; 32]);
        let base = "https://beat.example/api/releases/v9.9.9";
        let args: Vec<String> = ["9.9.9", &dir.to_string_lossy(), "--key", &key_file(&dir, &secret), "--base", base]
            .iter().map(|s| s.to_string()).collect();
        assert_eq!(sign(&args), 0);
        let text = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
        // checked as an agent already on 9.9.9, so the signature is verified
        // without needing an artifact for the host running the tests
        match verify_manifest(&text, &secret.verifying_key(), "9.9.9") {
            Ok(Update::None { latest }) => assert_eq!(latest, "9.9.9"),
            Ok(_) => panic!("the same version was offered as an update"),
            Err(e) => panic!("refused its own signature: {e}"),
        }
        let manifest: serde_json::Value = serde_json::from_str(&text).unwrap();
        let urls: Vec<&str> = manifest["artifacts"].as_array().unwrap().iter()
            .map(|a| a["url"].as_str().unwrap()).collect();
        assert_eq!(urls.len(), TARGETS.len());
        assert!(urls.iter().all(|u| u.starts_with(&format!("{base}/"))), "{urls:?}");
        let other = SigningKey::from_bytes(&[8; 32]);
        assert!(verify_manifest(&text, &other.verifying_key(), "9.9.9").is_err());
    }
}
