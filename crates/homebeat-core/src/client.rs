use serde_json::Value;

/// the server conversation: enroll once, then check in forever.
/// errors are strings so the binary can print them plainly.
pub fn enroll(server_url: &str, token: &str, body: Value) -> Result<Value, String> {
    post(server_url, "/api/enroll", &[("X-Enroll-Token", token)], body)
}

pub fn checkin(server_url: &str, device_id: &str, secret: &str, body: Value) -> Result<Value, String> {
    post(server_url, "/api/checkin",
         &[("X-Device-Id", device_id), ("X-Device-Secret", secret)], body)
}

fn post(server_url: &str, path: &str, headers: &[(&str, &str)], body: Value) -> Result<Value, String> {
    // every status comes back as a response: the server's own error text
    // ("bad enroll token") beats a bare "http 401"
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build());
    let url = format!("{}{path}", server_url.trim_end_matches('/'));
    let mut req = agent.post(&url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let mut resp = req.send_json(&body).map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let out: Value = resp.body_mut().read_json().map_err(|e| e.to_string())?;
    if let Some(error) = out.pointer("/error").and_then(Value::as_str) {
        return Err(error.to_string());
    }
    if !(200..300).contains(&status) {
        return Err(format!("http {status}"));
    }
    Ok(out)
}
