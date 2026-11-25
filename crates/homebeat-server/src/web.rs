use crate::{api, store, App};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use base64::Engine;
use serde_json::json;

/// GET / - the one page a family admin needs: every computer and its
/// light, sorted into admin-chosen groups. it names the family's
/// machines, so it sits behind the admin password like everything else;
/// the api stays token-gated and open.
pub async fn index(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let now = api::now_epoch();
    let mut body = String::new();
    let mut table_open = false;
    let mut current: Option<String> = None;
    for d in app.store.list_devices() {
        // the store lists ungrouped first, then groups in name order, so a
        // change in group_name is a section break. ungrouped has no heading:
        // a fresh machine is obvious at the top and asks to be sorted
        if current.as_deref() != Some(d.group_name.as_str()) {
            if table_open {
                body.push_str("</tbody></table>");
            }
            if !d.group_name.is_empty() {
                body.push_str(&format!("<h2>{}</h2>", esc(&d.group_name)));
            }
            body.push_str(TABLE_OPEN);
            table_open = true;
            current = Some(d.group_name.clone());
        }
        body.push_str(&row_html(&d, now));
    }
    if table_open {
        body.push_str("</tbody></table>");
    }
    page("computers", &format!(
        "{body}<p><a href=\"/tokens\">enroll tokens</a></p>")).into_response()
}

const TABLE_OPEN: &str = "<table><thead><tr><th>computer</th><th>platform</th><th>os</th>\
    <th>agent</th><th>last check-in</th><th>flags</th><th>group</th></tr></thead><tbody>";

fn row_html(d: &store::Device, now: f64) -> String {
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
    format!(
        r#"<tr><td><span class="dot {}"></span> {}</td><td>{}</td><td>{}</td><td>{}</td><td>{} · {}</td><td><ul class="flags">{}</ul></td><td><form method="post" action="/devices/{}/group"><input name="group" value="{}" maxlength="40" placeholder="group"><button>set</button></form></td></tr>"#,
        esc(&d.light), esc(&if d.hostname.is_empty() { &d.id } else { &d.hostname }),
        esc(&d.platform), esc(&d.os_name), esc(&d.agent_version), live, ago, flag_text,
        esc(&d.id), esc(&d.group_name))
}

/// POST /devices/{id}/group - set or clear a device's group label. an
/// empty value clears it; the store trims and caps the length. an
/// unknown id just bounces back to the page, same as a no-op
pub async fn set_device_group(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw = String::from_utf8_lossy(&body).to_string();
    app.store.set_device_group(&id, &form_value(&raw, "group"));
    Redirect::to("/").into_response()
}

/// one field out of a form-encoded body ("group=family"). %xx and +
/// decode to bytes first so utf-8 labels survive the round trip
fn form_value(body: &str, key: &str) -> String {
    let prefix = format!("{key}=");
    for part in body.split('&') {
        let Some(v) = part.strip_prefix(&prefix) else { continue };
        let b = v.as_bytes();
        let mut bytes = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'%' if i + 2 < b.len() => match u8::from_str_radix(&v[i + 1..i + 3], 16) {
                    Ok(x) => { bytes.push(x); i += 3; }
                    Err(_) => { bytes.push(b'%'); i += 1; }
                },
                b'+' => { bytes.push(b' '); i += 1; }
                c => { bytes.push(c); i += 1; }
            }
        }
        return String::from_utf8_lossy(&bytes).to_string();
    }
    String::new()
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
/// gets the token alone. the optional `machines` field is the admin's own
/// budget for this mint - a bare post keeps the built-in default
pub async fn mint_token(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw_body = String::from_utf8_lossy(&body).to_string();
    let budget = form_value(&raw_body, "machines").parse::<i64>().unwrap_or(store::TOKEN_BUDGET);
    let raw = app.store.mint_enroll_token(api::now_epoch(), "", budget);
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
    let now = api::now_epoch();
    // the daily tripwire: the admin's own number, with a one-click lift
    // when it has tripped
    let cap = app.store.daily_new_devices_cap();
    let today = app.store.new_devices_today(now);
    let cap_form = format!(
        r#"<form method="post" action="/devices/cap"><input name="cap" value="{cap}" type="number" min="0" max="1000"><button>set</button></form>"#);
    let window = if app.store.new_devices_paused(now) {
        format!(
            r#"<p class="fresh">new computers are paused today: {today} in the last day and the limit is {cap}.
               <form method="post" action="/devices/resume"><button>let new computers in</button></form></p>
               <p>daily limit for new computers: {cap_form}</p>"#)
    } else {
        format!(r#"<p>new computers in the last day: {today}. daily limit: {cap_form}</p>"#)
    };
    let mut rows = String::new();
    for t in app.store.list_enroll_tokens() {
        let status = if t.revoked { "revoked".into() }
            else if t.used_count >= t.budget { "spent".into() }
            else if t.used_count == 0 { "active".into() }
            else { format!("active ({}/{})", t.used_count, t.budget) };
        let revoke = if t.revoked { String::new() } else { format!(
            r#"<form method="post" action="/tokens/{}/revoke"><button>revoke</button></form>"#, esc(&t.hash)) };
        rows.push_str(&format!(
            r#"<tr><td><code>{}...</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>"#,
            esc(&t.hash[..t.hash.len().min(12)]), age(now - t.created), status, esc(&t.note), revoke));
    }
    page("enroll tokens", &format!(r#"
        {fresh_html}
        <form method="post" action="/tokens"><input name="machines" value="{}" type="number" min="1" max="1000"> machines allowed <button>mint a new token</button></form>
        {window}
        <table><thead><tr><th>token</th><th>created</th><th>status</th><th>note</th><th></th></tr></thead>
        <tbody>{rows}</tbody></table>
        <p><a href="/">back to computers</a></p>"#, store::TOKEN_BUDGET)).into_response()
}

/// POST /devices/resume - the admin's lift for a tripped daily cap: the
/// same move as a manual resume, new devices count from now
pub async fn resume_new_devices(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    app.store.resume_new_devices(api::now_epoch());
    Redirect::to("/tokens").into_response()
}

/// POST /devices/cap - set the daily new-computer limit. zero locks new
/// machines out entirely; the store clamps the rest
pub async fn set_new_devices_cap(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw = String::from_utf8_lossy(&body).to_string();
    if let Some(cap) = form_value(&raw, "cap").parse::<i64>().ok() {
        app.store.set_new_devices_cap(cap);
    }
    Redirect::to("/tokens").into_response()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ratelimit::RateLimits;
    use crate::store::Store;
    use axum::body::Body;
    use axum::http::Request;
    use axum::routing::{get, post};
    use axum::Router;
    use tower::ServiceExt;

    fn web() -> (std::sync::Arc<Store>, Router) {
        let store = std::sync::Arc::new(Store::open(":memory:").unwrap());
        let app = App {
            store: store.clone(),
            rl: std::sync::Arc::new(RateLimits::default()),
            admin_password: "test".into(),
            ntfy_url: None,
            trust_proxy: false,
        };
        let router = Router::new()
            .route("/", get(index))
            .route("/devices/{id}/group", post(set_device_group))
            .with_state(app);
        (store, router)
    }

    /// "test" as both basic-auth user and password
    const AUTH: &str = "Basic dGVzdDp0ZXN0";

    fn req(method: &str, uri: &str, authed: bool, body: &str) -> Request<Body> {
        let mut r = Request::builder().method(method).uri(uri);
        if authed {
            r = r.header("authorization", AUTH);
        }
        r.body(Body::from(body.to_string())).unwrap()
    }

    async fn text(r: Response) -> String {
        String::from_utf8_lossy(&axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap()).to_string()
    }

    #[tokio::test]
    async fn the_group_form_sits_behind_the_admin_password() {
        let (store, router) = web();
        store.register_agent_device(0.0, "mom-laptop", "mac", "macOS 15", "0.1").unwrap();
        let no_auth = router.clone().oneshot(req("GET", "/", false, "")).await.unwrap();
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
        let ok = router.clone().oneshot(req("GET", "/", true, "")).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let page = text(ok).await;
        // a machine with no group: listed at the top, no section heading
        assert!(page.contains("mom-laptop"));
        assert!(!page.contains("<h2>"));
        // and no way to label it without the password
        let id = store.list_devices()[0].id.clone();
        let anon = router.clone().oneshot(req("POST", &format!("/devices/{id}/group"),
            false, "group=family")).await.unwrap();
        assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(store.list_devices()[0].group_name, "");
    }

    #[tokio::test]
    async fn a_device_can_be_grouped_regrouped_and_cleared() {
        let (store, router) = web();
        let (id, _) = store.register_agent_device(0.0, "mom-laptop", "mac", "macOS 15", "0.1").unwrap();
        // set
        let set = router.clone().oneshot(req("POST", &format!("/devices/{id}/group"),
            true, "group=family")).await.unwrap();
        assert_eq!(set.status(), StatusCode::SEE_OTHER);
        let page = text(router.clone().oneshot(req("GET", "/", true, "")).await.unwrap()).await;
        assert!(page.contains("<h2>family</h2>"));
        // the label rides back in the row's input, ready to be changed
        assert!(page.contains("value=\"family\""));
        // spaces and accents survive the form round trip
        router.clone().oneshot(req("POST", &format!("/devices/{id}/group"),
            true, "group=la+café")).await.unwrap();
        let page = text(router.clone().oneshot(req("GET", "/", true, "")).await.unwrap()).await;
        assert!(page.contains("<h2>la café</h2>"));
        // an empty value clears it: back to no heading
        router.clone().oneshot(req("POST", &format!("/devices/{id}/group"),
            true, "group=")).await.unwrap();
        let page = text(router.clone().oneshot(req("GET", "/", true, "")).await.unwrap()).await;
        assert!(!page.contains("<h2>"));
        assert_eq!(store.list_devices()[0].group_name, "");
    }

    #[test]
    fn form_fields_decode() {
        assert_eq!(form_value("group=family", "group"), "family");
        assert_eq!(form_value("group=la+famille", "group"), "la famille");
        assert_eq!(form_value("group=caf%C3%A9", "group"), "café");
        assert_eq!(form_value("other=x", "group"), "");
        assert_eq!(form_value("group=100%25", "group"), "100%");
    }
}
