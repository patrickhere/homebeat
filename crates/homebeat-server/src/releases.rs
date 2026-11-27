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
                if !numeric || !matches!(name.as_str(),
                    "homebeat-aarch64-apple-darwin" | "homebeat-x86_64-apple-darwin" |
                    "homebeat-x86_64-unknown-linux-musl" | "homebeat-x86_64-pc-windows-msvc.exe") {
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
