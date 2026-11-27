use crate::{api, notify, store, App};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Json, Redirect, Response};
use base64::Engine;
use serde_json::{json, Value};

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
        "{body}<p><a href=\"/tokens\">enroll tokens</a> · <a href=\"/notifications\">notifications</a> · <a href=\"/people\">people</a></p>")).into_response()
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
        r#"<tr><td><span class="dot {}"></span> <a href="/devices/{}">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{} · {}</td><td><ul class="flags">{}</ul></td><td><form method="post" action="/devices/{}/group"><input name="group" value="{}" maxlength="40" placeholder="group"><button>set</button></form></td></tr>"#,
        esc(&d.light), esc(&d.id), esc(&if d.hostname.is_empty() { &d.id } else { &d.hostname }),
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
    tokens_page(&app, None)
}

/// POST /tokens - mint; the raw token is shown exactly once. a browser
/// gets the page; anything asking for json (a script) gets the token
/// alone. the optional `machines` field is the admin's own
/// budget for this mint - a bare post keeps the built-in default
pub async fn mint_token(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw_body = String::from_utf8_lossy(&body).to_string();
    let budget = form_value(&raw_body, "machines").parse::<i64>().unwrap_or(store::TOKEN_BUDGET);
    let raw = match app.store.mint_enroll_token(api::now_epoch(), "", budget) {
        Ok(raw) => raw,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("could not save the token: {e}")).into_response(),
    };
    let wants_json = headers.get(axum::http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"));
    if wants_json {
        return (StatusCode::OK, Json(json!({ "token": raw }))).into_response();
    }
    tokens_page(&app, Some(&raw))
}

/// POST /tokens/{hash}/revoke
pub async fn revoke_token(State(app): State<App>, headers: HeaderMap, Path(hash): Path<String>) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    app.store.revoke_enroll_token(&hash);
    Redirect::to("/tokens").into_response()
}

fn tokens_page(app: &App, fresh: Option<&str>) -> Response {
    let fresh_html = fresh.map(|t| format!(
        r#"<p class="fresh">new token (shown once, copy it now):<br><code>{}</code></p>"#, esc(t)))
        .unwrap_or_default();
    let now = api::now_epoch();
    // the staged rollout gates: which version each channel may take.
    // empty means no ceiling
    let (stable, canary) = app.store.rollout_versions();
    let set_field = |name: &str, v: &Option<String>| format!(
        r#"<form method="post" action="/rollout"><input type="hidden" name="channel" value="{name}">
           <input name="version" value="{}" placeholder="no ceiling" maxlength="20"> {name} <button>set</button></form>"#,
        esc(v.as_deref().unwrap_or("")));
    let rollout = format!(r#"<p>release gates: {} {}</p>"#,
        set_field("stable", &stable), set_field("canary", &canary));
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
        let status = token_status(&t, now);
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
        {rollout}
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

/// the admin gate. a live session cookie counts first, then the basic
/// password: a provider outage can never lock the admin out of their
/// own server. a header that is present but wrong gets its 401 (a
/// script deserves a real answer, not a redirect); only a request with
/// nothing offered goes to the provider's login
fn require_admin(app: &App, headers: &HeaderMap) -> Option<Response> {
    if let Some(cookie) = session_cookie(headers) {
        if app.auth.session_ok(&cookie) {
            return None;
        }
    }
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        // present but not a valid basic login: refuse. any other scheme
        // ("Bearer x") is a refusal too, never a pass
        let ok = auth.strip_prefix("Basic ")
            .and_then(|encoded| base64::engine::general_purpose::STANDARD.decode(encoded).ok())
            .and_then(|decoded| String::from_utf8(decoded).ok())
            .and_then(|userpass| userpass.split_once(':').map(|(_, pass)| pass.to_string()))
            .is_some_and(|pass| store::ct_eq(pass.as_bytes(), app.admin_password.as_bytes()));
        return if ok { None } else { Some(admin_challenge()) };
    }
    if app.auth.oidc.is_some() {
        Some(Redirect::to("/login").into_response())
    } else {
        Some(admin_challenge())
    }
}

/// the session cookie out of a Cookie header, if it is there
fn session_cookie(headers: &HeaderMap) -> Option<String> {
    headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|s| s.split(';'))
        .filter_map(|part| part.trim().strip_prefix("hb_session="))
        .filter(|v| !v.is_empty())
        .next().map(|v| v.to_string())
}

/// GET /login - start the oidc flow: mint a state + pkce pair, then off
/// to the provider. public on purpose: it is the door, it cannot be
/// behind itself
pub async fn login(State(app): State<App>) -> Response {
    if app.auth.oidc.is_none() {
        return admin_challenge();
    }
    let auth = app.auth.clone();
    match tokio::task::spawn_blocking(move || auth.login_redirect()).await {
        Ok(Ok(url)) => Redirect::to(&url).into_response(),
        _ => (StatusCode::BAD_GATEWAY,
              "could not reach the login provider. the basic password still works").into_response(),
    }
}

/// GET /callback - the provider's answer. the state must match a login
/// this server started, then the code is spent and the session cookie
/// is set. SameSite=Lax is the csrf guard for the form posts this
/// session will be allowed to make
pub async fn callback(State(app): State<App>, uri: axum::http::Uri) -> Response {
    let Some(query) = uri.query() else {
        return (StatusCode::BAD_REQUEST, "the login provider sent no answer").into_response();
    };
    let code = form_value(query, "code");
    let state = form_value(query, "state");
    if code.is_empty() || state.is_empty() {
        return (StatusCode::BAD_REQUEST, "the login provider's answer was missing its code").into_response();
    }
    let auth = app.auth.clone();
    let finished = tokio::task::spawn_blocking(move || auth.complete(&code, &state)).await
        .unwrap_or_else(|_| Err("the login died mid-flight, start again".into()));
    match finished {
        Ok(session) => {
            // Secure rides along whenever the panel is reached over
            // https, which the declared base url decides
            let secure = secure_cookie(&app);
            let mut r = Redirect::to("/").into_response();
            r.headers_mut().insert(header::SET_COOKIE,
                session_cookie_header(&session, secure).parse().unwrap());
            r
        }
        Err(e) => (StatusCode::BAD_GATEWAY, e).into_response(),
    }
}

/// the admin session cookie, built. Lax is the csrf guard for the form
/// posts this session will be allowed to make
fn secure_cookie(app: &App) -> bool {
    app.auth.oidc.as_ref().and_then(|o| o.redirect_url.split_once("://"))
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
}

fn session_cookie_header(session: &str, secure: bool) -> String {
    format!("hb_session={session}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
            if session.is_empty() { 0 } else { 7 * 24 * 3600 }, if secure { "; Secure" } else { "" })
}

/// GET /logout - drop the session, back to the door
pub async fn logout(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Some(cookie) = session_cookie(&headers) {
        app.auth.end_session(&cookie);
    }
    let mut r = Redirect::to("/").into_response();
    r.headers_mut().insert(header::SET_COOKIE,
        session_cookie_header("", secure_cookie(&app)).parse().unwrap());
    r
}

fn admin_challenge() -> Response {
    (StatusCode::UNAUTHORIZED,
     [("WWW-Authenticate", r#"Basic realm="homebeat admin""#)],
     "password required").into_response()
}

/// GET /notifications - where the state-change pings go. channels live in
/// the db, so wiring a phone is a dashboard form, not a server env edit
pub async fn notifications(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    notifications_page(&app, "")
}

/// POST /notifications - add one channel. the kind decides which fields
/// matter; a missing field is named at send time, and the test button
/// proves the wiring before a real event needs it
pub async fn add_notification(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw = String::from_utf8_lossy(&body).to_string();
    let kind = form_value(&raw, "kind");
    if !notify::KINDS.contains(&kind.as_str()) {
        return notifications_page(&app, "unknown channel kind. pick one from the list");
    }
    // keep only the fields this kind will read, so the stored config is
    // exactly what the admin filled in
    let mut cfg = serde_json::Map::new();
    for key in ["url", "token", "user"] {
        let v = form_value(&raw, key);
        if !v.is_empty() {
            cfg.insert(key.into(), serde_json::Value::String(v));
        }
    }
    let config = serde_json::Value::Object(cfg).to_string();
    let note = form_value(&raw, "note");
    match app.store.add_channel(api::now_epoch(), &kind, &note, &config) {
        Ok(_) => Redirect::to("/notifications").into_response(),
        Err(e) => notifications_page(&app, &format!("could not save the channel: {e}")),
    }
}

/// POST /notifications/{id}/delete
pub async fn delete_notification(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let _ = app.store.delete_channel(id.parse::<i64>().unwrap_or(0));
    Redirect::to("/notifications").into_response()
}

/// POST /notifications/{id}/test - synchronous on purpose: the admin
/// sees whether the ping arrived, or exactly why it did not
pub async fn test_notification(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let Some(c) = app.store.channel(id.parse::<i64>().unwrap_or(0)) else {
        return notifications_page(&app, "that channel is already gone");
    };
    let (kind, config) = (c.kind.clone(), c.config.clone());
    let result = tokio::task::spawn_blocking(move || {
        notify::send(&kind, &config, "homebeat test ping", "if you can read this, the channel works")
    }).await.unwrap_or_else(|_| Err("the ping died mid-flight".into()));
    let flash = match result {
        Ok(()) => format!(r#"<p class="fresh">test ping through {} ok.</p>"#, esc(&c.kind)),
        Err(e) => format!(r#"<p class="fresh">test ping failed: {}</p>"#, esc(&e)),
    };
    notifications_page(&app, &flash)
}

fn notifications_page(app: &App, flash: &str) -> Response {
    let now = api::now_epoch();
    let flash_html = if flash.is_empty() { String::new() } else { format!(r#"<p class="fresh">{flash}</p>"#) };
    let mut rows = String::new();
    for c in app.store.list_channels() {
        rows.push_str(&format!(
            r#"<tr><td>{}</td><td>{}</td><td>{} old</td><td><form method="post" action="/notifications/{}/test"><button>send a test ping</button></form></td><td><form method="post" action="/notifications/{}/delete"><button>remove</button></form></td></tr>"#,
            esc(&c.kind), esc(&c.note), age(now - c.created), c.id, c.id));
    }
    let kinds: String = notify::KINDS.iter()
        .map(|k| format!(r#"<option value="{k}">{k}</option>"#)).collect();
    let helps: String = notify::KINDS.iter()
        .map(|k| format!("<li><strong>{}</strong>: {}</li>", k, notify::help(k))).collect();
    page("notifications", &format!(r#"
        {flash_html}
        <table><thead><tr><th>kind</th><th>note</th><th>added</th><th></th><th></th></tr></thead>
        <tbody>{rows}</tbody></table>
        <form method="post" action="/notifications">
          <select name="kind">{kinds}</select>
          <input name="url" placeholder="url" maxlength="300">
          <input name="token" placeholder="token / api key" maxlength="300">
          <input name="user" placeholder="user / chat id" maxlength="300">
          <input name="note" placeholder="a note for yourself" maxlength="60">
          <button>add channel</button>
        </form>
        <ul>{helps}</ul>
        <p><a href="/">back to computers</a></p>"#)).into_response()
}

/// GET /devices/{id} - one machine's page: the latest report in full, the
/// heavy snapshots, the daily rollups, and the incident list
pub async fn device(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let Some(d) = app.store.device(&id) else {
        return (StatusCode::NOT_FOUND, "no such computer").into_response();
    };
    let now = api::now_epoch();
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
    let report = app.store.latest_checkin(&id)
        .and_then(|(ts, data, _)| serde_json::from_str::<serde_json::Value>(&data).ok().map(|v| (ts, v)));
    let snapshots: std::collections::HashMap<String, String> = app.store.snapshots(&id)
        .into_iter().map(|(kind, data, _)| (kind, data)).collect();
    let apps: Option<Vec<Value>> = snapshots.get("apps")
        .and_then(|s| serde_json::from_str(s).ok());
    let startup: Option<Vec<Value>> = snapshots.get("startup")
        .and_then(|s| serde_json::from_str(s).ok());
    let mut header = format!(
        r#"<p><span class="dot {}"></span>{} · {} · {} · last check-in {}"#,
        esc(&d.light), esc(&if d.hostname.is_empty() { &d.id } else { &d.hostname }),
        esc(&d.platform), live, ago);
    if let Some(person) = &d.person_name {
        header.push_str(&format!(" · {}'s", esc(person)));
    }
    header.push_str(r#" · <a href="/">all computers</a></p>"#);
    let mut body = header;
    // the incident list first: it is why the page gets opened
    let flagged = app.store.flagged_recent(&id, 12);
    if !flagged.is_empty() {
        let mut rows = String::new();
        for (ts, flags) in flagged {
            let texts: Vec<String> = serde_json::from_str::<Value>(&flags).ok()
                .and_then(|v| v.as_array().cloned()).unwrap_or_default()
                .into_iter().filter_map(|f| f.get("text").and_then(Value::as_str).map(String::from))
                .collect();
            rows.push_str(&format!("<tr><td>{}</td><td>{}</td></tr>",
                esc(&age(now - ts)), esc(&texts.join("; "))));
        }
        body.push_str(&format!(
            "<h2>recent flags</h2><table><tbody>{rows}</tbody></table>"));
    }
    // the daily rollups: one line per day the machine has reported
    let daily = app.store.daily_rollups(&id);
    if !daily.is_empty() {
        let mut rows = String::new();
        for (day, count, worst) in daily.iter().take(90) {
            let date = iso_day(*day);
            rows.push_str(&format!(
                r#"<tr><td>{}</td><td>{}</td><td><span class="dot {}"></span>{}</td></tr>"#,
                esc(&date), count, esc(worst), esc(worst)));
        }
        body.push_str(&format!(
            "<h2>daily check-ins</h2><table><thead><tr><th>day</th><th>check-ins</th><th>worst light</th></tr></thead><tbody>{rows}</tbody></table>"));
    }
    if let Some((_, v)) = &report {
        body.push_str("<h2>the latest report</h2>");
        body.push_str(&section(&v, "os", "the system", &[
            ("platform", "platform"), ("name", "os"), ("version", "version"),
            ("build", "build"), ("arch", "arch"), ("pending_reboot", "waiting for a restart"),
            ("last_boot", "last boot")]));
        body.push_str(&section(&v, "hardware", "the computer", &[
            ("manufacturer", "made by"), ("model", "model"), ("serial", "serial"),
            ("cpu", "processor"), ("cpu_cores", "cores"), ("memory_gb", "memory (gb)")]));
        body.push_str(&section(&v, "agent", "the check-in program", &[
            ("version", "version"), ("last_update", "last updated itself"),
            ("enrolled_at", "joined")]));
        body.push_str(&section(&v, "battery", "battery", &[
            ("present", "present"), ("health_pct", "health (%)"), ("cycle_count", "cycles"),
            ("condition", "condition")]));
        body.push_str(&section(&v, "backup", "backups", &[
            ("kind", "kind"), ("last", "last backup")]));
        body.push_str(&updates_html(v));
        body.push_str(&section(&v, "security", "security", &[
            ("firewall_on", "firewall"), ("disk_encryption", "disk encryption"),
            ("gatekeeper", "gatekeeper"), ("sip", "sip"), ("av_name", "antivirus"),
            ("av_enabled", "antivirus on"), ("xprotect_version", "xprotect")]));
        body.push_str(&disks_html(v));
        body.push_str(&network_html(v));
    }
    if let Some(apps) = &apps {
        let total = apps.len();
        let names: Vec<String> = apps.iter().take(100)
            .filter_map(|a| a.get("name").and_then(Value::as_str).map(String::from)).collect();
        let extra = total.saturating_sub(100);
        let suffix = if extra > 0 { format!("<li>and {extra} more</li>") } else { String::new() };
        let list = names.iter().map(|n| format!("<li>{}</li>", esc(n))).collect::<String>();
        body.push_str(&format!(
            "<h2>installed apps ({total})</h2><ul class=\"cols\">{list}{suffix}</ul>"));
    }
    if let Some(items) = &startup {
        let list = items.iter()
            .filter_map(|i| i.get("name").and_then(Value::as_str).map(|n| {
                let loc = i.get("location").and_then(Value::as_str).unwrap_or("");
                format!("<li>{} <span class=\"loc\">{}</span></li>", esc(n), esc(loc))
            })).collect::<String>();
        body.push_str(&format!(
            "<h2>starts on its own ({})</h2><ul class=\"cols\">{list}</ul>", items.len()));
    }
    body.push_str(&printers_html(report.as_ref().map(|(_, v)| v)));
    // whose machine: a pick from the people page
    let people = app.store.list_people();
    if !people.is_empty() || d.person_name.is_some() {
        let options = people.iter().map(|(_, name, _)| format!(
            r#"<option value="{}">{}</option>"#, esc(name), esc(name))).collect::<String>();
        let current = d.person_name.as_deref().unwrap_or("");
        body.push_str(&format!(
            r#"<h2>whose computer</h2><form method="post" action="/devices/{}/person">
               <input name="person" value="{}" list="people" placeholder="person"><datalist id="people">{options}</datalist>
               <button>set</button></form>"#, esc(&d.id), esc(current)));
    }
    // the release channel: canary takes the new version first
    body.push_str(&format!(
        r#"<h2>release channel</h2><form method="post" action="/devices/{}/channel">
           <input name="channel" value="{}" placeholder="stable or canary" maxlength="10">
           <button>set</button></form><p class="loc">a canary takes a new release first, when its gate opens</p>"#,
        esc(&d.id), esc(&d.update_channel)));
    page(&d.hostname, &body).into_response()
}

fn printers_html(report: Option<&Value>) -> String {
    let Some(v) = report else { return String::new() };
    let Some(printers) = v.get("printers").and_then(Value::as_array) else { return String::new() };
    if printers.is_empty() { return String::new() }
    let mut rows = String::new();
    for p in printers {
        let name = p.get("name").and_then(Value::as_str).unwrap_or("printer");
        let status = p.get("status").and_then(Value::as_str).unwrap_or("unknown");
        rows.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", esc(name), esc(status)));
    }
    format!("<h3>printers</h3><table><tbody>{rows}</tbody></table>")
}

/// one small facts table out of the latest report
fn section(v: &Value, key: &str, title: &str, fields: &[(&str, &str)]) -> String {
    let Some(block) = v.get(key) else { return String::new() };
    if !block.is_object() {
        return String::new();
    }
    let mut rows = String::new();
    for (k, label) in fields {
        if let Some(val) = block.get(*k) {
            let text = match val {
                Value::Null => continue,
                Value::Bool(b) => if *b { "yes".into() } else { "no".into() },
                Value::Number(n) => n.to_string(),
                Value::String(s) => s.chars().take(80).collect(),
                _ => continue,
            };
            if text.is_empty() {
                continue;
            }
            rows.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", label, esc(&text)));
        }
    }
    if rows.is_empty() { String::new() } else {
        format!("<h3>{title}</h3><table><tbody>{rows}</tbody></table>")
    }
}

fn updates_html(v: &Value) -> String {
    let Some(u) = v.get("updates") else { return String::new() };
    let pending = u.get("pending").and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|p| p.as_str()).collect::<Vec<_>>())
        .unwrap_or_default();
    let last = u.get("last_installed").and_then(Value::as_str).unwrap_or("");
    if pending.is_empty() && last.is_empty() {
        return String::new();
    }
    let mut rows = String::new();
    if !last.is_empty() {
        rows.push_str(&format!("<tr><th>last installed</th><td>{}</td></tr>", esc(last)));
    }
    if !pending.is_empty() {
        let shown: Vec<&str> = pending.iter().take(15).map(|s| *s).collect();
        let extra = pending.len().min(15);
        let more = if pending.len() > extra { format!(" and {} more", pending.len() - extra) } else { String::new() };
        rows.push_str(&format!("<tr><th>waiting ({})</th><td>{}{more}</td></tr>",
            pending.len(), esc(&shown.join(", "))));
    }
    format!("<h3>updates</h3><table><tbody>{rows}</tbody></table>")
}

fn disks_html(v: &Value) -> String {
    let Some(disks) = v.get("disks").and_then(Value::as_array) else { return String::new() };
    if disks.is_empty() { return String::new() }
    let mut rows = String::new();
    for d in disks {
        let pct = match (d.get("size_gb").and_then(Value::as_f64),
                         d.get("free_gb").and_then(Value::as_f64)) {
            (Some(size), Some(free)) if size > 0.0 => format!("{:.0}% used", 100.0 * (size - free) / size),
            _ => String::new(),
        };
        let health = d.get("health").and_then(Value::as_str).unwrap_or("");
        rows.push_str(&format!("<tr><th>{}</th><td>{} · {}</td></tr>",
            esc(d.get("name").and_then(Value::as_str).unwrap_or("disk")), esc(&pct), esc(health)));
    }
    format!("<h3>disks</h3><table><tbody>{rows}</tbody></table>")
}

fn network_html(v: &Value) -> String {
    let Some(ifaces) = v.get("network").and_then(Value::as_array) else { return String::new() };
    if ifaces.is_empty() { return String::new() }
    let mut rows = String::new();
    for i in ifaces {
        let name = i.get("name").and_then(Value::as_str).unwrap_or("");
        let up = i.get("up") == Some(&Value::Bool(true));
        let addrs: Vec<&str> = i.get("addresses").and_then(Value::as_array).into_iter().flatten()
            .filter_map(Value::as_str).collect();
        rows.push_str(&format!("<tr><th>{}</th><td>{} · {}</td></tr>",
            esc(name), if up { "up" } else { "not connected" }, esc(&addrs.join(", "))));
    }
    format!("<h3>network</h3><table><tbody>{rows}</tbody></table>")
}

/// an epoch day back to its date, without a date crate
fn iso_day(day: i64) -> String {
    let days = day + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// GET /people - the family: each person with their machines and those
/// machines' printers. the support site's people page, for homebeat
pub async fn people(State(app): State<App>, headers: HeaderMap) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let devices = app.store.list_devices();
    let mut body = String::new();
    for (id, name, note) in app.store.list_people() {
        let mut machines = String::new();
        for d in devices.iter().filter(|d| d.person_name.as_deref() == Some(name.as_str())) {
            let who = if d.hostname.is_empty() { &d.id } else { &d.hostname };
            let printers: Vec<String> = app.store.latest_checkin(&d.id)
                .and_then(|(_, data, _)| serde_json::from_str::<Value>(&data).ok())
                .and_then(|v| v.get("printers").and_then(Value::as_array).cloned())
                .unwrap_or_default()
                .into_iter()
                .filter_map(|p| p.get("name").and_then(Value::as_str).map(|n| {
                    let status = p.get("status").and_then(Value::as_str).unwrap_or("unknown");
                    format!("{} ({})", esc(n), esc(status))
                })).collect();
            let printer_line = if printers.is_empty() { String::new() }
                else { format!("<br>printers: {}", printers.join(", ")) };
            machines.push_str(&format!(
                r#"<li><a href="/devices/{}">{}</a>{}</li>"#, esc(&d.id), esc(who), printer_line));
        }
        if machines.is_empty() {
            machines = "<li class=\"loc\">no machines yet</li>".into();
        }
        body.push_str(&format!(
            r#"<h2>{}</h2><p>{} <form method="post" action="/people/{id}/delete"><button>remove</button></form></p><ul>{machines}</ul>"#,
            esc(&name), esc(&note)));
    }
    body.push_str(&format!(
        r#"<form method="post" action="/people"><input name="name" placeholder="name" maxlength="60">
           <input name="note" placeholder="a note (isp, router, anything)" maxlength="120">
           <button>add a person</button></form><p><a href="/">back to computers</a></p>"#));
    page("people", &body).into_response()
}

/// POST /people - add one. the name is the key everything else hangs off
pub async fn add_person(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw = String::from_utf8_lossy(&body).to_string();
    let _ = app.store.add_person(api::now_epoch(),
        &form_value(&raw, "name"), &form_value(&raw, "note"));
    Redirect::to("/people").into_response()
}

/// POST /people/{id}/delete - the person goes, their machines stay
/// (person_id clears itself through ON DELETE SET NULL)
pub async fn delete_person(State(app): State<App>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let _ = app.store.delete_person(id.parse::<i64>().unwrap_or(0));
    Redirect::to("/people").into_response()
}

/// POST /devices/{id}/person - whose machine. an unknown name is a
/// no-op bounce back, same deal as the group form
pub async fn set_device_person(State(app): State<App>, headers: HeaderMap,
                               Path(id): Path<String>, body: Bytes) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw = String::from_utf8_lossy(&body).to_string();
    let person = form_value(&raw, "person");
    if person.trim().is_empty() {
        app.store.clear_device_person(&id);
    } else {
        app.store.set_device_person(&id, &person);
    }
    Redirect::to(&format!("/devices/{id}")).into_response()
}

/// POST /rollout - set or clear one channel's gate. the field's own
/// channel decides which: stable or canary
pub async fn set_rollout_version(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw = String::from_utf8_lossy(&body).to_string();
    if !app.store.set_rollout_version(&form_value(&raw, "channel"), &form_value(&raw, "version")) {
        return (StatusCode::BAD_REQUEST, "unknown channel: use stable or canary").into_response();
    }
    Redirect::to("/tokens").into_response()
}

/// POST /devices/{id}/channel - stable or canary. anything else bounces
pub async fn set_device_channel(State(app): State<App>, headers: HeaderMap,
                                Path(id): Path<String>, body: Bytes) -> Response {
    if let Some(r) = require_admin(&app, &headers) {
        return r;
    }
    let raw = String::from_utf8_lossy(&body).to_string();
    app.store.set_device_channel(&id, &form_value(&raw, "channel"));
    Redirect::to(&format!("/devices/{id}")).into_response()
}

/// what the tokens page says about one mint: whether it still enrolls,
/// how much of its budget is used, and when it last let a machine in
fn token_status(t: &store::EnrollToken, now: f64) -> String {
    let state = if t.revoked { "revoked".to_string() }
        else if t.used_count >= t.budget { "spent".to_string() }
        else if t.used_count == 0 { "active".to_string() }
        else { format!("active ({}/{})", t.used_count, t.budget) };
    match t.used_at {
        Some(at) => format!("{state}, last used {} ago", age(now - at)),
        None => state,
    }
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
ul.cols {{ columns: 3; margin: .5rem 0; padding-left: 1.2rem; font-size: .9em; }}
ul.cols li {{ break-inside: avoid; }}
.loc {{ color: #999; font-size: .85em; }}
</style></head><body><h1>homebeat</h1>{body}</body></html>"#))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_says_when_it_last_let_a_machine_in() {
        let token = |used_count, used_at| store::EnrollToken {
            hash: "h".into(), created: 0.0, revoked: false, note: String::new(),
            used_at, used_count, budget: 5,
        };
        assert_eq!(token_status(&token(0, None), 7200.0), "active");
        assert_eq!(token_status(&token(2, Some(0.0)), 7200.0), "active (2/5), last used 2h ago");
        assert_eq!(token_status(&token(5, Some(3600.0)), 7200.0), "spent, last used 1h ago");
    }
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
            auth: std::sync::Arc::new(crate::auth::Auth::new(None)),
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

    /// the full router, with the auth and notifications routes
    fn app_with(oidc: Option<crate::auth::Oidc>)
            -> (std::sync::Arc<Store>, std::sync::Arc<crate::auth::Auth>, Router) {
        let store = std::sync::Arc::new(Store::open(":memory:").unwrap());
        let auth = std::sync::Arc::new(crate::auth::Auth::new(oidc));
        let app = App {
            store: store.clone(),
            rl: std::sync::Arc::new(RateLimits::default()),
            admin_password: "test".into(),
            ntfy_url: None,
            auth: auth.clone(),
            trust_proxy: false,
        };
        let router = Router::new()
            .route("/", get(index))
            .route("/login", get(login))
            .route("/callback", get(callback))
            .route("/logout", get(logout))
            .route("/notifications", get(notifications).post(add_notification))
            .route("/notifications/{id}/delete", post(delete_notification))
            .route("/notifications/{id}/test", post(test_notification))
            .with_state(app);
        (store, auth, router)
    }

    #[test]
    fn the_session_cookie_is_secure_only_over_https() {
        assert!(session_cookie_header("abc", true).contains("; Secure"));
        assert!(!session_cookie_header("abc", false).contains("Secure"));
        assert!(session_cookie_header("abc", false).contains("HttpOnly"));
    }

    fn bare(method: &str, uri: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut r = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r.body(Body::empty()).unwrap()
    }

    /// the v0.1.0 bug, pinned: an authorization header that is not basic
    /// is a refusal, never a free pass
    #[tokio::test]
    async fn a_non_basic_authorization_header_is_not_admin() {
        let (_, _, router) = app_with(None);
        for scheme in ["Bearer x", "Token y", "Basic"] {
            let r = router.clone().oneshot(bare("GET", "/", &[("authorization", scheme)])).await.unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "scheme {scheme:?} slipped in");
        }
    }

    #[tokio::test]
    async fn with_oidc_a_browser_with_no_credentials_is_sent_to_the_login_page() {
        let (_, _, router) = app_with(Some(crate::auth::Oidc {
            issuer: "https://id.example".into(),
            client_id: "homebeat".into(),
            client_secret: "s".into(),
            redirect_url: "https://beat.example/callback".into(),
            allowed: vec![],
        }));
        let r = router.clone().oneshot(bare("GET", "/", &[])).await.unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(r.headers().get("location").unwrap(), "/login");
        // but a wrong basic password still gets its plain 401: scripts
        // deserve a real answer, not a redirect
        let r = router.clone().oneshot(bare("GET", "/",
            &[("authorization", "Basic dGVzdDpub3Bl")])).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_session_cookie_opens_the_admin_pages_and_logout_kills_it() {
        let (_, auth, router) = app_with(None);
        auth.plant_session("sess42");
        let r = router.clone().oneshot(bare("GET", "/",
            &[("cookie", "hb_session=sess42")])).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        // logout drops it and clears the cookie
        let r = router.clone().oneshot(bare("GET", "/logout",
            &[("cookie", "hb_session=sess42")])).await.unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert!(r.headers().get("set-cookie").unwrap().to_str().unwrap().contains("Max-Age=0"));
        let r = router.clone().oneshot(bare("GET", "/",
            &[("cookie", "hb_session=sess42")])).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_callback_rejects_an_answer_nobody_started() {
        let (_, _, router) = app_with(Some(crate::auth::Oidc {
            issuer: "https://id.example".into(),
            client_id: "homebeat".into(),
            client_secret: "s".into(),
            redirect_url: "https://beat.example/callback".into(),
            allowed: vec![],
        }));
        let r = router.clone().oneshot(bare("GET", "/callback?code=x&state=never-started", &[])).await.unwrap();
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
        let page = text(r).await;
        assert!(page.contains("start again"), "page said: {page}");
        // and no code at all is a 400
        let r = router.clone().oneshot(bare("GET", "/callback?state=x", &[])).await.unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn channels_are_added_listed_and_removed_from_the_page() {
        let (store, _, router) = app_with(None);
        // gated like every admin page
        let r = router.clone().oneshot(bare("GET", "/notifications", &[])).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // add one, the way the dashboard form posts
        let add = router.clone().oneshot(
            Request::builder().method("POST").uri("/notifications")
                .header("authorization", AUTH)
                .body(Body::from("kind=ntfy&url=https://ntfy.sh/topic7&note=mom+phone"))
                .unwrap()).await.unwrap();
        assert_eq!(add.status(), StatusCode::SEE_OTHER);
        let chans = store.list_channels();
        assert_eq!(chans.len(), 1);
        assert_eq!((chans[0].kind.as_str(), chans[0].note.as_str()), ("ntfy", "mom phone"));
        assert_eq!(chans[0].config, r#"{"url":"https://ntfy.sh/topic7"}"#);
        // the page shows it with a test button
        let page = text(router.clone().oneshot(bare("GET", "/notifications",
            &[("authorization", AUTH)])).await.unwrap()).await;
        assert!(page.contains("mom phone"));
        assert!(page.contains("/test"));
        // an unknown kind is refused with the reason on the page
        let bad = router.clone().oneshot(
            Request::builder().method("POST").uri("/notifications")
                .header("authorization", AUTH)
                .body(Body::from("kind=sms&url=x")).unwrap()).await.unwrap();
        let bad_page = text(bad).await;
        assert!(bad_page.contains("unknown channel kind"), "page said: {bad_page}");
        // remove it
        let del = router.clone().oneshot(bare("POST", "/notifications/1/delete",
            &[("authorization", AUTH)])).await.unwrap();
        assert_eq!(del.status(), StatusCode::SEE_OTHER);
        assert!(store.list_channels().is_empty());
    }

    #[tokio::test]
    async fn a_missing_channel_answers_politely_on_the_test_button() {
        let (_, _, router) = app_with(None);
        let r = router.clone().oneshot(bare("POST", "/notifications/9/test",
            &[("authorization", AUTH)])).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert!(text(r).await.contains("already gone"));
    }

    #[tokio::test]
    async fn the_device_page_shows_the_report_the_history_and_the_apps() {
        let (store, _, _) = app_with(None);
        let router = Router::new()
            .route("/", get(index))
            .route("/devices/{id}", get(device))
            .route("/devices/{id}/group", post(set_device_group))
            .with_state(App {
                store: store.clone(),
                rl: std::sync::Arc::new(RateLimits::default()),
                admin_password: "test".into(),
                ntfy_url: None,
                auth: std::sync::Arc::new(crate::auth::Auth::new(None)),
                trust_proxy: false,
            });
        let (id, _) = store.register_agent_device(0.0, "mom-laptop", "mac", "macOS 15", "0.1").unwrap();
        let body = r#"{"schema":1,"hostname":"mom-laptop","os":{"platform":"mac","name":"macOS","version":"15"},
            "hardware":{"manufacturer":"Apple","model":"MacBook Air","memory_gb":8.0},
            "updates":{"pending":["Safari 18"],"last_installed":null}}"#;
        store.add_checkin(&id, body, r#"[{"level":"amber","text":"no backup set up"}]"#, "amber", 100.0);
        store.set_snapshot(&id, "apps", r#"[{"name":"Safari","version":"18.0"}]"#, 100.0).unwrap();
        store.set_snapshot(&id, "startup", r#"[{"name":"com.example.agent","location":"login item"}]"#, 100.0).unwrap();
        // gated like every admin page
        let r = router.clone().oneshot(bare("GET", &format!("/devices/{id}"), &[])).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // unknown id is a 404, not an error page
        let r = router.clone().oneshot(bare("GET", "/devices/nope",
            &[("authorization", AUTH)])).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        // the real page
        let page = text(router.clone().oneshot(bare("GET", &format!("/devices/{id}"),
            &[("authorization", AUTH)])).await.unwrap()).await;
        for needle in ["mom-laptop", "the latest report", "no backup set up",
                       "MacBook Air", "Safari 18", "installed apps (1)",
                       "starts on its own (1)", "com.example.agent"] {
            assert!(page.contains(needle), "page is missing {needle:?}");
        }
        // the index row links to it
        let index = text(router.clone().oneshot(req("GET", "/", true, "")).await.unwrap()).await;
        assert!(index.contains(&format!(r#"href="/devices/{id}""#)));
    }

    #[test]
    fn epoch_days_render_as_dates() {
        assert_eq!(iso_day(0), "1970-01-01");
        // 2026-11-25
        assert_eq!(iso_day(20_782), "2026-11-25");
    }

    #[tokio::test]
    async fn a_person_owns_machines_and_the_page_shows_their_printers() {
        let (store, _, _) = app_with(None);
        let router = Router::new()
            .route("/people", get(people).post(add_person))
            .route("/people/{id}/delete", post(delete_person))
            .route("/devices/{id}/person", post(set_device_person))
            .route("/devices/{id}", get(device))
            .with_state(App {
                store: store.clone(),
                rl: std::sync::Arc::new(RateLimits::default()),
                admin_password: "test".into(),
                ntfy_url: None,
                auth: std::sync::Arc::new(crate::auth::Auth::new(None)),
                trust_proxy: false,
            });
        // gated
        let r = router.clone().oneshot(bare("GET", "/people", &[])).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // add mom, the way the form posts
        let add = router.clone().oneshot(
            Request::builder().method("POST").uri("/people")
                .header("authorization", AUTH)
                .body(Body::from("name=mom&note=isp is comcast")).unwrap()).await.unwrap();
        assert_eq!(add.status(), StatusCode::SEE_OTHER);
        let (id, _) = store.register_agent_device(0.0, "mom-laptop", "mac", "macOS 15", "0.1").unwrap();
        store.add_checkin(&id,
            r#"{"hostname":"mom-laptop","os":{"platform":"mac"},"printers":[{"name":"OfficeJet","status":"offline"}]}"#,
            "[]", "amber", 100.0);
        // assign the laptop to mom
        let set = router.clone().oneshot(
            Request::builder().method("POST").uri(format!("/devices/{id}/person"))
                .header("authorization", AUTH)
                .body(Body::from("person=mom")).unwrap()).await.unwrap();
        assert_eq!(set.status(), StatusCode::SEE_OTHER);
        assert_eq!(store.device(&id).unwrap().person_name.as_deref(), Some("mom"));
        // the people page names her machine and its printer state
        let page = text(router.clone().oneshot(bare("GET", "/people",
            &[("authorization", AUTH)])).await.unwrap()).await;
        for needle in ["mom", "isp is comcast", "mom-laptop", "OfficeJet (offline)"] {
            assert!(page.contains(needle), "people page missing {needle:?}");
        }
        // an unknown name is a no-op, an empty one clears
        router.clone().oneshot(
            Request::builder().method("POST").uri(format!("/devices/{id}/person"))
                .header("authorization", AUTH)
                .body(Body::from("person=nobody")).unwrap()).await.unwrap();
        assert_eq!(store.device(&id).unwrap().person_name.as_deref(), Some("mom"));
        router.clone().oneshot(
            Request::builder().method("POST").uri(format!("/devices/{id}/person"))
                .header("authorization", AUTH)
                .body(Body::from("person=")).unwrap()).await.unwrap();
        assert_eq!(store.device(&id).unwrap().person_name, None);
        // removing the person leaves the machine
        router.clone().oneshot(bare("POST", "/people/1/delete",
            &[("authorization", AUTH)])).await.unwrap();
        assert!(store.list_people().is_empty());
        assert!(store.device(&id).is_some());
    }
}
