use crate::{flags, store, App};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use serde_json::{json, Value};

/// POST /api/enroll - the agent's way in, gated by a token minted in admin
pub async fn enroll(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let ip = ip_of(&headers, app.trust_proxy);
    let token = headers.get("x-enroll-token").and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
    if !app.store.enroll_token_ok(&token) {
        if app.rl.over(&format!("enroll-bad:{ip}"), 10) {
            return err(StatusCode::TOO_MANY_REQUESTS, "slow down");
        }
        return err(StatusCode::UNAUTHORIZED, "bad enroll token");
    }
    if app.rl.over(&format!("enroll-ok:{ip}"), 20) {
        return err(StatusCode::TOO_MANY_REQUESTS, "too many new computers from here today");
    }
    let Ok(fields) = serde_json::from_slice::<Value>(&body) else {
        return err(StatusCode::BAD_REQUEST, "not json");
    };
    // the agent sends four strings, nothing else, none of them long
    let allowed = [("hostname", 120), ("platform", 30), ("os", 160), ("agent_version", 20)];
    for (key, max) in allowed {
        match fields.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if s.len() <= max => {}
            _ => return err(StatusCode::BAD_REQUEST, "unexpected enroll fields"),
        }
    }
    if fields.as_object().map(|o| o.len()).unwrap_or(0) > allowed.len() {
        return err(StatusCode::BAD_REQUEST, "unexpected enroll fields");
    }
    let get = |k: &str| fields.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let now = now_epoch();
    match app.store.register_agent_device(now, &get("hostname"), &get("platform"), &get("os"), &get("agent_version")) {
        Ok((device_id, secret)) => {
            // a mint carries a budget: the spend is the same one statement
            // that enforces it, and a refused enroll never reaches here
            let _ = app.store.use_enroll_token(&token, now);
            let who = if get("hostname").is_empty() { device_id.clone() } else { get("hostname") };
            let os = if get("os").is_empty() { "unknown os".to_string() } else { get("os") };
            app.notify("agent enrolled", &format!("{who} ({os}) agent {}", get("agent_version")));
            (StatusCode::CREATED, Json(json!({
                "ok": true, "device_id": device_id, "device_secret": secret,
                "checkin_interval": store::DEFAULT_INTERVAL,
            }))).into_response()
        }
        Err(()) => {
            app.notify("homebeat: new devices paused",
                       "more new computers checked in within a day than expected, so new ones are refused for a day");
            err(StatusCode::TOO_MANY_REQUESTS, "new computers are paused today")
        }
    }
}

fn device_credentials(app: &App, headers: &HeaderMap) -> Result<(String, i64), Box<Response>> {
    let ip = ip_of(headers, app.trust_proxy);
    let device_id = headers.get("x-device-id").and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
    let secret = headers.get("x-device-secret").and_then(|v| v.to_str().ok()).unwrap_or("").trim().to_string();
    // no credentials at all is a lost agent, not a stolen id: its own
    // message, so a family machine's logs say the right thing
    if device_id.is_empty() || secret.is_empty() {
        return Err(Box::new(err(StatusCode::UNAUTHORIZED, "no device credentials sent")));
    }
    let Some(interval) = app.store.auth_device(&device_id, &secret) else {
        if app.rl.over(&format!("checkin-bad:{ip}"), 20) {
            return Err(Box::new(err(StatusCode::TOO_MANY_REQUESTS, "too many bad check-ins, try again in an hour")));
        }
        return Err(Box::new(err(StatusCode::FORBIDDEN, "this device id belongs to another computer")));
    };
    if app.rl.over(&format!("checkin:{device_id}"), 120) {
        return Err(Box::new(err(StatusCode::TOO_MANY_REQUESTS, "too many check-ins, try again in an hour")));
    }
    Ok((device_id, interval))
}

pub async fn update_gate(State(app): State<App>, headers: HeaderMap) -> Response {
    let (id, _) = match device_credentials(&app, &headers) {
        Ok(device) => device,
        Err(response) => return *response,
    };
    match app.store.update_gate(&id) {
        Ok(gate) => Json(json!({"update_gate": gate})).into_response(),
        Err(_) => err(StatusCode::SERVICE_UNAVAILABLE, "release gate unavailable"),
    }
}

/// POST /api/checkin - the heartbeat, device auth, flags computed server-side
pub async fn checkin(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let (device_id, interval) = match device_credentials(&app, &headers) {
        Ok(device) => device,
        Err(response) => return *response,
    };
    let gate = match app.store.update_gate(&device_id) {
        Ok(gate) => gate,
        Err(_) => return err(StatusCode::SERVICE_UNAVAILABLE, "release gate unavailable"),
    };
    // apps and startup are snapshots, not per-checkin history: the full
    // apps list is hundreds of kb, and storing it in every check-in row
    // would balloon the db. the device carries the latest copy (shown on
    // its page); the 7-day raw history keeps everything else
    if body.len() > 1024 * 1024 {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "too big");
    }
    let mut data: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return err(StatusCode::BAD_REQUEST, "not json"),
    };
    if data.get("schema") != Some(&json!(1)) {
        return err(StatusCode::BAD_REQUEST, "schema: expected 1");
    }
    if data.get("os").and_then(|o| o.get("platform")).and_then(Value::as_str).is_none() {
        return err(StatusCode::BAD_REQUEST, "schema: os.platform is required");
    }
    let now = now_epoch();
    let found = flags::compute_flags(&data, now);
    let light = flags::light_of(&found);
    let flags_json = serde_json::to_string(&found.iter()
        .map(|f| json!({"level": f.level, "text": f.text})).collect::<Vec<_>>()).unwrap_or_else(|_| "[]".into());

    // the heavy categories leave the per-checkin history and land in the
    // device's snapshot slots instead
    let mut snapshots: Vec<(&str, Value)> = Vec::new();
    for kind in ["apps", "startup"] {
        if let Some(v) = data.as_object_mut().and_then(|o| o.remove(kind)) {
            if v.is_array() {
                snapshots.push((kind, v));
            }
        }
    }

    // a state change worth pinging: a worse light, or back after a week away
    let (was_offline, got_worse) = match app.store.device_snapshot(&device_id) {
        Some((Some(last_checkin), last_light)) => {
            let rank = |l: &str| match l { "red" => 2, "amber" => 1, _ => 0 };
            (now - last_checkin > 7.0 * 86400.0,
             rank(light) > rank(&last_light) && !last_light.is_empty())
        }
        _ => (false, false),
    };
    let stripped = serde_json::to_string(&data).unwrap_or_else(|_| String::from_utf8_lossy(&body).to_string());
    for (kind, v) in snapshots {
        if app.store.set_snapshot(&device_id, kind, &v.to_string(), now).is_err() {
            return err(StatusCode::SERVICE_UNAVAILABLE, "could not save the inventory");
        }
    }
    app.store.add_checkin(&device_id, &stripped, &flags_json, light, now);
    app.store.prune(now);
    if got_worse || was_offline {
        let who = data.get("hostname").and_then(Value::as_str).filter(|s| !s.is_empty())
            .unwrap_or(&device_id).to_string();
        let summary = found.iter().map(|f| f.text.as_str()).collect::<Vec<_>>().join("; ");
        let title = if was_offline && !got_worse { format!("agent back: {who}") } else { format!("agent: {who}") };
        app.notify(&title, if summary.is_empty() { "all green again" } else { &summary });
    }
    (StatusCode::OK, Json(json!({
        "ok": true,
        "checkin_interval": interval.clamp(store::CHECKIN_MIN, store::CHECKIN_MAX),
        // the staged rollout gate: the newest version this machine's
        // channel may run. null means no ceiling; without the field an
        // agent turns its updates off
        "update_gate": gate,
    }))).into_response()
}

fn err(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// the client ip for rate limits. behind a reverse proxy, x-forwarded-for
/// carries the real client - but a directly exposed server must not trust
/// a header any caller can forge, so the proxy is declared, not assumed.
fn ip_of(headers: &HeaderMap, trust_proxy: bool) -> String {
    if trust_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                return first.trim().to_string();
            }
        }
        if let Some(real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            return real.trim().to_string();
        }
    }
    "local".to_string()
}

pub fn now_epoch() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ratelimit::RateLimits;
    use crate::store::Store;
    use axum::body::Body;
    use axum::http::Request;
    use axum::Router;
    use tower::ServiceExt;

    async fn api() -> (App, Router) {
        let app = App {
            store: std::sync::Arc::new(Store::open(":memory:").unwrap()),
            rl: std::sync::Arc::new(RateLimits::default()),
            admin_password: "test".into(),
            ntfy_url: None,
            auth: std::sync::Arc::new(crate::auth::Auth::new(None)),
            trust_proxy: false,
        };
        let router = Router::new()
            .route("/api/update-gate", axum::routing::post(update_gate))
            .route("/api/enroll", axum::routing::post(enroll))
            .route("/api/checkin", axum::routing::post(checkin))
            .with_state(app.clone());
        (app, router)
    }

    fn req(method: &str, uri: &str, headers: &[(&str, &str)], body: &str) -> Request<Body> {
        let mut r = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        r.body(Body::from(body.to_string())).unwrap()
    }

    #[tokio::test]
    async fn the_whole_agent_conversation() {
        let (app, router) = api().await;
        // bad token refused
        let bad = router.clone().oneshot(req("POST", "/api/enroll",
            &[("x-enroll-token", "wrong")], r#"{"hostname":"h"}"#)).await.unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
        // minted token accepted
        let token = app.store.mint_enroll_token(0.0, "test", store::TOKEN_BUDGET).unwrap();
        let ok = router.clone().oneshot(req("POST", "/api/enroll",
            &[("x-enroll-token", &token)], r#"{"hostname":"mom-laptop","platform":"mac","os":"macOS 15","agent_version":"0.1"}"#)).await.unwrap();
        assert_eq!(ok.status(), StatusCode::CREATED);
        let enrolled: Value = serde_json::from_slice(&axum::body::to_bytes(ok.into_body(), 65536).await.unwrap()).unwrap();
        let id = enrolled["device_id"].as_str().unwrap().to_string();
        let secret = enrolled["device_secret"].as_str().unwrap().to_string();
        assert_eq!(enrolled["checkin_interval"], 900);
        // the mint carries a five-machine budget: a second enroll on the
        // same token is fine (the store test proves the sixth is refused)
        let again = router.clone().oneshot(req("POST", "/api/enroll",
            &[("x-enroll-token", &token)], r#"{"hostname":"copycat","platform":"mac","os":"macOS 15","agent_version":"0.1"}"#)).await.unwrap();
        assert_eq!(again.status(), StatusCode::CREATED);
        // check-in with device auth, a full disk turns the light red
        let body = r#"{"schema":1,"collected_at":"2026-11-25T04:00:00Z","agent_version":"0.1",
            "hostname":"mom-laptop","os":{"platform":"mac","name":"macOS","version":"15"},
            "disks":[{"name":"Macintosh HD","size_gb":250,"free_gb":5,"health":"verified"}]}"#;
        let check = router.clone().oneshot(req("POST", "/api/checkin",
            &[("x-device-id", &id), ("x-device-secret", &secret)], body)).await.unwrap();
        assert_eq!(check.status(), StatusCode::OK);
        let back: Value = serde_json::from_slice(&axum::body::to_bytes(check.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(back["checkin_interval"], 900);
        let mom = app.store.list_devices().into_iter()
            .find(|d| d.hostname == "mom-laptop").unwrap();
        assert_eq!(mom.light, "red");
        // wrong secret refused
        let wrong = router.clone().oneshot(req("POST", "/api/checkin",
            &[("x-device-id", &id), ("x-device-secret", "nope")], body)).await.unwrap();
        assert_eq!(wrong.status(), StatusCode::FORBIDDEN);
        // bad schema refused
        let old = router.clone().oneshot(req("POST", "/api/checkin",
            &[("x-device-id", &id), ("x-device-secret", &secret)], r#"{"schema":9}"#)).await.unwrap();
        assert_eq!(old.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_checkin_answer_carries_the_rollout_gate() {
        let (app, router) = api().await;
        let (id, secret) = app.store.register_agent_device(0.0, "gated", "linux", "Debian", "0.1").unwrap();
        let denied = router.clone().oneshot(req("POST", "/api/update-gate", &[], "")).await.unwrap();
        assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        // no gate set: the answer has no ceiling
        let back = router.clone().oneshot(req("POST", "/api/checkin",
            &[("x-device-id", &id), ("x-device-secret", &secret)],
            r#"{"schema":1,"os":{"platform":"linux"}}"#)).await.unwrap();
        let v: Value = serde_json::from_slice(&axum::body::to_bytes(back.into_body(), 65536).await.unwrap()).unwrap();
        assert!(v.get("update_gate").is_some());
        assert_eq!(v["update_gate"], Value::Null);
        // a gate set: the machine learns its ceiling with the interval
        app.store.set_rollout_version("stable", "0.2.0");
        let back = router.clone().oneshot(req("POST", "/api/checkin",
            &[("x-device-id", &id), ("x-device-secret", &secret)],
            r#"{"schema":1,"os":{"platform":"linux"}}"#)).await.unwrap();
        let v: Value = serde_json::from_slice(&axum::body::to_bytes(back.into_body(), 65536).await.unwrap()).unwrap();
        assert_eq!(v["update_gate"], "0.2.0");
        let back = router.clone().oneshot(req("POST", "/api/update-gate",
            &[("x-device-id", &id), ("x-device-secret", &secret)], "")).await.unwrap();
        assert_eq!(back.status(), StatusCode::OK);
        let body = axum::body::to_bytes(back.into_body(), 4096).await.unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["update_gate"], "0.2.0");
    }
}
