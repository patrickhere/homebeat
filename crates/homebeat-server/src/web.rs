use crate::{api, store, App};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use base64::Engine;
use serde_json::json;

/// GET / - the one page a family admin needs: every computer and its
/// light. it names the family's machines, so it sits behind the admin
/// password like everything else; the api stays token-gated and open.
pub async fn index(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let now = api::now_epoch();
    let mut rows = String::new();
    for d in app.store.list_devices() {
        let live = match d.last_checkin {
            None => "new".to_string(),
            Some(t) if now - t > 7.0 * 86400.0 => "offline".into(),
            Some(t) if now - t > 24.0 * 3600.0 => "quiet".into(),
            Some(_) => "online".into(),
        };
        let ago = match d.last_checkin {
            Some(t) => age(now - t),
            None => "never".into(),
        };
        let mut flag_text = String::new();
        if let Ok(list) = serde_json::from_str::<serde_json::Value>(&d.flags) {
            for f in list.as_array().into_iter().flatten() {
                flag_text.push_str(&format!(r#"<li class="{}">{}</li>"#,
                    esc(&f.get("level").and_then(|x| x.as_str()).unwrap_or("")),
                    esc(f.get("text").and_then(|x| x.as_str()).unwrap_or(""))));
            }
        }
        rows.push_str(&format!(
            r#"<tr><td><span class="dot {}"></span> {}</td><td>{}</td><td>{}</td><td>{}</td><td>{} · {}</td><td><ul class="flags">{}</ul></td></tr>"#,
            esc(&d.light), esc(&if d.hostname.is_empty() { &d.id } else { &d.hostname }),
            esc(&d.platform), esc(&d.os_name), esc(&d.agent_version), live, ago, flag_text));
    }
    page("computers", &format!(r#"
        <table><thead><tr><th>computer</th><th>platform</th><th>os</th><th>agent</th><th>last check-in</th><th>flags</th></tr></thead>
        <tbody>{rows}</tbody></table>
        <p><a href="/tokens">enroll tokens</a></p>"#)).into_response()
}

/// GET /tokens - mint and revoke the one-time enroll tokens
pub async fn tokens(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    tokens_page(&app, None, "")
}

/// POST /tokens - mint; the raw token is shown exactly once. a browser
/// gets the page; anything asking for json (a script, the round-2 lab run)
/// gets the token alone.
pub async fn mint_token(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw = app.store.mint_enroll_token(api::now_epoch(), "");
    let wants_json = headers.get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"));
    if wants_json {
        return (StatusCode::OK, Json(json!({ "token": raw }))).into_response();
    }
    tokens_page(&app, Some(&raw), "")
}

/// POST /tokens/{hash}/revoke
pub async fn revoke_token(State(app): State<App>, headers: HeaderMap, Path(hash): Path<String>) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    app.store.revoke_enroll_token(&hash);
    Redirect::to("/tokens").into_response()
}

fn tokens_page(app: &App, fresh: Option<&str>, _error: &str) -> Response {
    let fresh_html = fresh.map(|t| format!(
        r#"<p class="fresh">new token (shown once, copy it now):<br><code>{}</code></p>"#, esc(t)))
        .unwrap_or_default();
    let mut rows = String::new();
    for (hash, created, revoked, note) in app.store.list_enroll_tokens() {
        let status = if revoked { "revoked" } else { "active" };
        let revoke = if revoked { String::new() } else { format!(
            r#"<form method="post" action="/tokens/{}/revoke"><button>revoke</button></form>"#, esc(&hash)) };
        rows.push_str(&format!(
            r#"<tr><td><code>{}...</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
            esc(&hash[..hash.len().min(12)]), age(api::now_epoch() - created), status, esc(&note), revoke));
    }
    page("enroll tokens", &format!(r#"
        {fresh_html}
        <form method="post" action="/tokens"><button>mint a new token</button></form>
        <table><thead><tr><th>token</th><th>created</th><th>status</th><th>note</th><th></th></tr></thead>
        <tbody>{rows}</tbody></table>
        <p><a href="/">back to computers</a></p>"#)).into_response()
}

/// basic auth against the configured password; none set means admin is closed
fn require_admin(app: &App, headers: &HeaderMap) -> Option<Response> {
    let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Some(admin_challenge());
    };
    let encoded = auth.strip_prefix("Basic ")?;
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return Some(admin_challenge());
    };
    let Ok(userpass) = String::from_utf8(decoded) else {
        return Some(admin_challenge());
    };
    let Some((_user, pass)) = userpass.split_once(':') else {
        return Some(admin_challenge());
    };
    if store::ct_eq(pass.as_bytes(), app.admin_password.as_bytes()) {
        None
    } else {
        Some(admin_challenge())
    }
}

fn admin_challenge() -> Response {
    (StatusCode::UNAUTHORIZED,
     [("WWW-Authenticate", r#"Basic realm="homebeat admin""#)],
     "password required").into_response()
}

fn age(secs: f64) -> String {
    let s = secs.max(0.0) as i64;
    if s < 60 { format!("{s}s") }
    else if s < 3600 { format!("{}m", s / 60) }
    else if s < 86400 { format!("{}h", s / 3600) }
    else { format!("{}d", s / 86400) }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}

fn page(title: &str, body: &str) -> Html<String> {
    Html(format!(r#"<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>homebeat - {title}</title><style>
body {{ font: 15px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 56rem; padding: 0 1rem; color: #222; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ text-align: left; padding: .5rem .75rem; border-bottom: 1px solid #e5e5e5; vertical-align: top; }}
th {{ color: #666; font-weight: 500; }}
.dot {{ display: inline-block; width: .8em; height: .8em; border-radius: 50%; margin-right: .4em; }}
.dot.green {{ background: #2e9e44; }} .dot.amber {{ background: #d9a300; }} .dot.red {{ background: #cc3b3b; }}
.flags {{ list-style: none; margin: 0; padding: 0; font-size: .9em; }}
.flags li.red {{ color: #cc3b3b; }} .flags li.amber {{ color: #a37800; }}
form {{ display: inline; }} button {{ cursor: pointer; }}
.fresh {{ background: #eef7ee; border: 1px solid #cde5cd; padding: .75rem 1rem; border-radius: 6px; }}
code {{ font-size: .9em; word-break: break-all; }}
a {{ color: #0a6b2d; }}
</style></head><body><h1>homebeat</h1>{body}</body></html>"#))
}
