//! the release mirror. a server with a release directory fills its own
//! update feed from the project's published releases, so its agents update
//! from it and not from anyone else's server. nothing is trusted on the way
//! in: the manifest must carry the release key's signature and every agent
//! its signed sha256, and the manifest goes in last, so agents never see a
//! release whose files are not all there.

use homebeat_core::update::{self, artifact_name, VerifyingKey};
use std::path::Path;

/// where releases are published. github serves the newest release's files
/// under latest/download/ and every release's under download/<tag>/
pub const DEFAULT_SOURCE: &str = "https://github.com/patrickhere/homebeat/releases";

/// one pass: Some(version) when a new release landed in the feed, None when
/// the feed already has the newest one
pub fn sync(dir: &Path, source: &str, key: &VerifyingKey) -> Result<Option<String>, String> {
    let source = source.trim_end_matches('/');
    let text = update::http_get(&format!("{source}/latest/download/manifest.json"), 30, 1024 * 1024)
        .map_err(|e| format!("could not read the newest release: {e}"))?;
    let text = String::from_utf8(text).map_err(|_| "the newest release's manifest is not text")?;
    let release = update::verify_release(&text, key)?;
    if !release.version.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
        return Err(format!("{:?} is not a release version", release.version));
    }
    // the feed may hold a newer or the same release already, put there by
    // hand or by an earlier pass. either way there is nothing to do
    let current = std::fs::read_to_string(dir.join("manifest.json")).ok()
        .and_then(|t| update::verify_release(&t, key).ok());
    if current.is_some_and(|c| !update::is_newer(&c.version, &release.version)) {
        return Ok(None);
    }
    let tag = format!("v{}", release.version);
    // the links are signed, so they can't be rewritten here: a release signed
    // with one server's address would send these agents to that server
    for (target, url, _) in &release.artifacts {
        if *url != format!("{tag}/{}", artifact_name(target)) {
            return Err(format!("{tag} was signed with links to one server ({url}), so it is not mirrored. \
                                the next release is"));
        }
    }
    let folder = dir.join(&tag);
    std::fs::create_dir_all(&folder).map_err(|e| format!("could not make {}: {e}", folder.display()))?;
    for (target, _, sha256) in &release.artifacts {
        let name = artifact_name(target);
        let bytes = update::download(&format!("{source}/download/{tag}/{name}"), sha256)
            .map_err(|e| format!("{tag} {name}: {e}"))?;
        write_whole(&folder.join(&name), &bytes)?;
    }
    write_whole(&dir.join("manifest.json"), text.as_bytes())?;
    Ok(Some(release.version))
}

/// a reader sees the old file or the new one, never half of it
fn write_whole(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    std::fs::write(&tmp, bytes)
        .and_then(|_| std::fs::rename(&tmp, path))
        .map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("could not write {}: {e}", path.display())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::ed25519::signature::Signer;
    use ed25519_dalek::SigningKey;
    use homebeat_core::update::TARGETS;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hb-mirror-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// a published release laid out the way github serves one
    fn publish(site: &Path, version: &str, key: &SigningKey, base: Option<&str>) {
        let tag = format!("v{version}");
        let files = site.join("download").join(&tag);
        std::fs::create_dir_all(&files).unwrap();
        let artifacts: Vec<Value> = TARGETS.iter().map(|t| {
            let name = artifact_name(t);
            let bytes = format!("{name} {version}");
            std::fs::write(files.join(&name), &bytes).unwrap();
            let url = match base {
                Some(base) => format!("{base}/{name}"),
                None => format!("{tag}/{name}"),
            };
            json!({ "target": t, "url": url, "sha256": format!("{:x}", Sha256::digest(bytes.as_bytes())) })
        }).collect();
        let mut manifest = json!({ "version": version, "artifacts": artifacts });
        let sig = key.sign(manifest.to_string().as_bytes());
        manifest["sig"] = Value::String(sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect());
        let latest = site.join("latest").join("download");
        std::fs::create_dir_all(&latest).unwrap();
        std::fs::write(latest.join("manifest.json"), manifest.to_string()).unwrap();
    }

    async fn serve(site: PathBuf) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback_service(tower_http::services::ServeDir::new(site));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    async fn run(feed: &Path, source: &str, key: &VerifyingKey) -> Result<Option<String>, String> {
        let (feed, source, key) = (feed.to_owned(), source.to_string(), *key);
        tokio::task::spawn_blocking(move || sync(&feed, &source, &key)).await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_signed_release_lands_whole_and_only_once() {
        let (site, feed) = (scratch("site-ok"), scratch("feed-ok"));
        let key = SigningKey::from_bytes(&[7; 32]);
        publish(&site, "9.9.9", &key, None);
        let source = serve(site.clone()).await;

        assert_eq!(run(&feed, &source, &key.verifying_key()).await, Ok(Some("9.9.9".into())));
        for t in TARGETS {
            let name = artifact_name(t);
            assert_eq!(std::fs::read(feed.join("v9.9.9").join(&name)).unwrap(),
                       std::fs::read(site.join("download/v9.9.9").join(&name)).unwrap());
        }
        assert_eq!(std::fs::read(feed.join("manifest.json")).unwrap(),
                   std::fs::read(site.join("latest/download/manifest.json")).unwrap());
        assert_eq!(run(&feed, &source, &key.verifying_key()).await, Ok(None));

        // the next release replaces the manifest and keeps the old files
        // for downloads still in flight
        publish(&site, "9.9.10", &key, None);
        assert_eq!(run(&feed, &source, &key.verifying_key()).await, Ok(Some("9.9.10".into())));
        assert!(feed.join("v9.9.9").join(artifact_name(TARGETS[0])).exists());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn anything_untrusted_leaves_the_feed_alone() {
        let key = SigningKey::from_bytes(&[7; 32]);

        let (site, feed) = (scratch("site-key"), scratch("feed-key"));
        publish(&site, "9.9.9", &SigningKey::from_bytes(&[8; 32]), None);
        let source = serve(site).await;
        assert!(run(&feed, &source, &key.verifying_key()).await.is_err());
        assert!(!feed.join("manifest.json").exists());

        let (site, feed) = (scratch("site-abs"), scratch("feed-abs"));
        publish(&site, "9.9.9", &key, Some("https://beat.example.com/api/releases/v9.9.9"));
        let source = serve(site).await;
        let refused = run(&feed, &source, &key.verifying_key()).await.unwrap_err();
        assert!(refused.contains("one server"), "{refused}");
        assert!(!feed.join("manifest.json").exists());

        let (site, feed) = (scratch("site-sha"), scratch("feed-sha"));
        publish(&site, "9.9.9", &key, None);
        std::fs::write(site.join("download/v9.9.9").join(artifact_name(TARGETS[2])), "swapped").unwrap();
        let source = serve(site).await;
        let refused = run(&feed, &source, &key.verifying_key()).await.unwrap_err();
        assert!(refused.contains("checksum"), "{refused}");
        assert!(!feed.join("manifest.json").exists());
    }
}
