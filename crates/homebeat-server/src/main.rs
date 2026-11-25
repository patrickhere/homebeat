mod api;
mod flags;
mod ratelimit;
mod store;
mod web;

use axum::routing::{get, post};
use axum::Router;
use std::sync::Arc;

#[derive(Clone)]
struct App {
    store: Arc<store::Store>,
    rl: Arc<ratelimit::RateLimits>,
    admin_password: String,
    ntfy_url: Option<String>,
    /// declared, not assumed: only with this does the server trust
    /// x-forwarded-for for rate limiting
    trust_proxy: bool,
}

impl App {
    /// state-change ping: fire and forget, a dead ntfy never blocks a check-in
    fn notify(&self, title: &str, message: &str) {
        let Some(url) = &self.ntfy_url else { return };
        let body = serde_json::json!({ "title": title, "message": message, "tags": ["computer"] });
        let url = url.clone();
        std::thread::spawn(move || {
            let agent = ureq::Agent::new_with_config(
                ureq::Agent::config_builder().http_status_as_error(true).build());
            if let Err(e) = agent.post(&url).send_json(&body) {
                eprintln!("ntfy ping failed: {e}");
            }
        });
    }
}

fn main() {
    let listen = std::env::var("HOMEBEAT_LISTEN").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let db_path = std::env::var("HOMEBEAT_DB").unwrap_or_else(|_| "homebeat.db".into());
    let ntfy_url = std::env::var("HOMEBEAT_NTFY").ok().filter(|s| !s.is_empty());
    let trust_proxy = std::env::var("HOMEBEAT_TRUST_PROXY").map(|v| v == "1").unwrap_or(false);
    // no password configured: mint one at startup so self-host isn't locked out
    let admin_password = match std::env::var("HOMEBEAT_ADMIN_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            let p = store::random_hex(8);
            eprintln!("no HOMEBEAT_ADMIN_PASSWORD set, generated one: {p}");
            p
        }
    };
    let app = App {
        store: Arc::new(store::Store::open(&db_path)
                        .unwrap_or_else(|e| { eprintln!("cannot open {db_path}: {e}"); std::process::exit(1); })),
        rl: Arc::new(ratelimit::RateLimits::default()),
        admin_password,
        ntfy_url,
        trust_proxy,
    };
    let router = Router::new()
        .route("/", get(web::index))
        .route("/tokens", get(web::tokens).post(web::mint_token))
        .route("/tokens/{hash}/revoke", post(web::revoke_token))
        .route("/devices/{id}/group", post(web::set_device_group))
        .route("/devices/resume", post(web::resume_new_devices))
        .route("/devices/cap", post(web::set_new_devices_cap))
        .route("/api/enroll", post(api::enroll))
        .route("/api/checkin", post(api::checkin))
        .with_state(app);
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async move {
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .unwrap_or_else(|e| { eprintln!("cannot listen on {listen}: {e}"); std::process::exit(1); });
            println!("homebeat-server listening on http://{listen} (db: {db_path})");
            axum::serve(listener, router).await.expect("server");
        });
}
