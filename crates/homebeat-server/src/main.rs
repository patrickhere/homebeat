mod mirror;
mod releases;
mod api;
mod auth;
mod flags;
mod notify;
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
    /// the oidc login for the admin panel, when the env configured one
    auth: Arc<auth::Auth>,
    /// declared, not assumed: only with this does the server trust
    /// x-forwarded-for for rate limiting
    trust_proxy: bool,
}

/// a machine this silent is "quiet": off, asleep, or broken
const QUIET_AFTER: f64 = 24.0 * 3600.0;

impl App {
    /// state-change ping: fire and forget, a dead channel never blocks
    /// a check-in. the db channels come first; the env var stays as a
    /// bootstrap so a fresh server pings before the admin has configured
    /// anything in the dashboard
    fn notify(&self, title: &str, message: &str) {
        let mut targets: Vec<(String, String)> = self.store.list_channels().into_iter()
            .map(|c| (c.kind, c.config))
            .collect();
        if let Some(url) = &self.ntfy_url {
            targets.push(("ntfy".into(),
                serde_json::json!({ "url": url }).to_string()));
        }
        if targets.is_empty() {
            return;
        }
        for (kind, config) in targets {
            let title = title.to_string();
            let message = message.to_string();
            std::thread::spawn(move || {
                if let Err(e) = notify::send(&kind, &config, &title, &message) {
                    eprintln!("channel {kind} ping failed: {e}");
                }
            });
        }
    }
}

fn main() {
    let listen = std::env::var("HOMEBEAT_LISTEN").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let db_path = std::env::var("HOMEBEAT_DB").unwrap_or_else(|_| "homebeat.db".into());
    let ntfy_url = std::env::var("HOMEBEAT_NTFY").ok().filter(|s| !s.is_empty());
    let trust_proxy = std::env::var("HOMEBEAT_TRUST_PROXY").map(|v| v == "1").unwrap_or(false);
    // the admin panel's single sign-on: any oidc provider (pocket id,
    // google, anything). all four vars or none - a half-configured
    // provider is ignored with a note rather than half-working
    let oidc_env = (
        std::env::var("HOMEBEAT_OIDC_ISSUER").ok().filter(|s| !s.is_empty()),
        std::env::var("HOMEBEAT_OIDC_CLIENT_ID").ok().filter(|s| !s.is_empty()),
        std::env::var("HOMEBEAT_OIDC_CLIENT_SECRET").ok().filter(|s| !s.is_empty()),
        std::env::var("HOMEBEAT_BASE_URL").ok().filter(|s| !s.is_empty()),
    );
    let allowed = std::env::var("HOMEBEAT_OIDC_ALLOWED").unwrap_or_default()
        .split(',').map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty()).collect::<Vec<_>>();
    let oidc = match oidc_env {
        (Some(_), Some(_), Some(_), Some(_)) if allowed.is_empty() => {
            eprintln!("single sign-on disabled: set HOMEBEAT_OIDC_ALLOWED to the admin email addresses");
            None
        }
        (Some(issuer), Some(client_id), Some(client_secret), Some(base)) => Some(auth::Oidc {
            issuer,
            client_id,
            client_secret,
            redirect_url: format!("{}/callback", base.trim_end_matches('/')),
            allowed,
        }),
        (None, None, None, None) => None,
        _ => {
            eprintln!("oidc is half configured (needs issuer, client id, client secret and base url together), ignoring it");
            None
        }
    };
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
        auth: Arc::new(auth::Auth::new(oidc)),
        trust_proxy,
    };
    let router = Router::new()
        .route("/", get(web::index))
        .route("/login", get(web::login))
        .route("/callback", get(web::callback))
        .route("/logout", get(web::logout))
        .route("/tokens", get(web::tokens).post(web::mint_token))
        .route("/tokens/{hash}/revoke", post(web::revoke_token))
        .route("/devices/{id}", get(web::device))
        .route("/devices/{id}/group", post(web::set_device_group))
        .route("/devices/{id}/person", post(web::set_device_person))
        .route("/devices/{id}/channel", post(web::set_device_channel))
        .route("/people", get(web::people).post(web::add_person))
        .route("/people/{id}/delete", post(web::delete_person))
        .route("/rollout", post(web::set_rollout_version))
        .route("/devices/resume", post(web::resume_new_devices))
        .route("/devices/cap", post(web::set_new_devices_cap))
        .route("/notifications", get(web::notifications).post(web::add_notification))
        .route("/notifications/{id}/delete", post(web::delete_notification))
        .route("/notifications/{id}/test", post(web::test_notification))
        .route("/api/enroll", post(api::enroll))
        .route("/api/update-gate", post(api::update_gate))
        .route("/api/checkin", post(api::checkin))
        .with_state(app.clone());
    let release_dir = std::env::var_os("HOMEBEAT_RELEASE_DIR").filter(|dir| !dir.is_empty())
        .map(std::path::PathBuf::from);
    if let Some(dir) = &release_dir {
        start_mirror(dir.clone());
    }
    let router = match release_dir {
        Some(dir) => router.merge(releases::routes(dir)),
        None => router,
    };
    // the quiet watcher: a machine that vanishes is the one thing the
    // dashboard cannot show on its own, because it stopped reporting.
    // one ping when it goes quiet, its check-ins clear the flag so the
    // next silence pings again. the scan cadence is an env knob so a
    // lab can watch it happen in seconds instead of ten-minute waits
    let scan_every: u64 = std::env::var("HOMEBEAT_QUIET_SCAN")
        .ok().and_then(|v| v.parse().ok()).unwrap_or(600).clamp(5, 3600);
    let watcher = app.clone();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async move {
            let listener = tokio::net::TcpListener::bind(&listen)
                .await
                .unwrap_or_else(|e| { eprintln!("cannot listen on {listen}: {e}"); std::process::exit(1); });
            println!("homebeat-server listening on http://{listen} (db: {db_path})");
            // the quiet watcher on its own os thread: it only reads the
            // db and fires notifications, never touches the handlers
            let watcher_state = watcher;
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(scan_every));
                watch_quiet(&watcher_state);
            });
            axum::serve(listener, router).await.expect("server");
        });
}

/// keeps the release directory's feed on the newest published release:
/// at start, then every six hours. HOMEBEAT_RELEASE_MIRROR=off keeps the
/// feed by hand, any other value is another place releases are published
fn start_mirror(dir: std::path::PathBuf) {
    let source = std::env::var("HOMEBEAT_RELEASE_MIRROR").ok().filter(|s| !s.is_empty())
        .unwrap_or_else(|| mirror::DEFAULT_SOURCE.to_string());
    if source == "off" {
        return;
    }
    let Some(key) = homebeat_core::update::pinned_pubkey() else {
        eprintln!("this server build has no release key, so it does not mirror releases. \
                   fill {} by hand, or run a release build", dir.display());
        return;
    };
    std::thread::spawn(move || {
        let mut said = String::new();
        loop {
            match mirror::sync(&dir, &source, &key) {
                Ok(Some(version)) => println!("release {version} is in the update feed"),
                Ok(None) => {}
                // the same refusal every six hours says nothing new
                Err(e) if e == said => {}
                Err(e) => {
                    eprintln!("release mirror: {e}");
                    said = e;
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(6 * 3600));
        }
    });
}

/// a machine more than a day silent gets exactly one ping; its next
/// check-in clears the flag so a following silence pings again. a
/// brand-new machine that has never checked in does not count as quiet
/// - enroll just happened, give it time
fn watch_quiet(app: &App) {
    let now = api::now_epoch();
    for d in app.store.list_devices() {
        if d.quiet_alerted {
            continue;
        }
        let Some(last) = d.last_checkin else { continue };
        if now - last > QUIET_AFTER {
            app.store.mark_quiet_alerted(&d.id);
            let who = if d.hostname.is_empty() { &d.id } else { &d.hostname };
            app.notify(&format!("quiet: {who}"),
                "no check-in for more than a day. off, asleep, or something is wrong?");
        }
    }
}
