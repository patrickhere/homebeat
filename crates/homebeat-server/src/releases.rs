use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{routing::get, Router};
use std::path::PathBuf;
use tower::ServiceExt;
use tower_http::services::ServeFile;

pub fn routes(root: PathBuf) -> Router {
    Router::new()
        .route_service("/api/releases/manifest.json", ServeFile::new(root.join("manifest.json")))
        .route("/api/releases/{version}/{name}", get(move |Path((version, name)): Path<(String, String)>, req: Request| {
            let root = root.clone();
            async move {
                let numeric = version.strip_prefix('v').is_some_and(|v|
                    v.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())));
                let known = homebeat_core::update::TARGETS.iter()
                    .any(|t| homebeat_core::update::artifact_name(t) == name);
                if !numeric || !known {
                    return StatusCode::NOT_FOUND.into_response();
                }
                let response = ServeFile::new(root.join(version).join(name)).oneshot(req).await;
                match response {
                    Ok(file) => file.into_response(),
                    Err(never) => match never {},
                }
            }
        }))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    #[tokio::test]
    async fn the_feed_serves_agent_artifacts_and_nothing_else() {
        let root = std::env::temp_dir().join(format!("hb-feed-{}", std::process::id()));
        std::fs::create_dir_all(root.join("v0.2.0")).unwrap();
        for name in ["homebeat-x86_64-unknown-linux-musl", "homebeat-x86_64-pc-windows-msvc.exe",
                     "homebeat-server-x86_64-unknown-linux-musl"] {
            std::fs::write(root.join("v0.2.0").join(name), b"bin").unwrap();
        }
        let get = |uri: &str| Request::builder().uri(uri).body(Body::empty()).unwrap();
        let status = |uri: &'static str| {
            let router = super::routes(root.clone());
            async move { router.oneshot(get(uri)).await.unwrap().status() }
        };
        assert_eq!(status("/api/releases/v0.2.0/homebeat-x86_64-unknown-linux-musl").await, StatusCode::OK);
        assert_eq!(status("/api/releases/v0.2.0/homebeat-x86_64-pc-windows-msvc.exe").await, StatusCode::OK);
        assert_eq!(status("/api/releases/v0.2.0/homebeat-server-x86_64-unknown-linux-musl").await, StatusCode::NOT_FOUND);
        assert_eq!(status("/api/releases/latest/homebeat-x86_64-unknown-linux-musl").await, StatusCode::NOT_FOUND);
        let _ = std::fs::remove_dir_all(&root);
    }
}
