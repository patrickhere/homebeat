//! oidc login for the admin panel. the provider comes from env
//! (HOMEBEAT_OIDC_ISSUER, HOMEBEAT_OIDC_CLIENT_ID, HOMEBEAT_OIDC_CLIENT_SECRET,
//! HOMEBEAT_BASE_URL) and the flow is plain code + PKCE + state, so any
//! issuer works: pocket id, tinyauth's upstream, google, anything.
//!
//! the id_token's signature is deliberately NOT verified locally: the
//! token never transits the browser, it comes straight from the issuer's
//! token endpoint over tls, and a stolen code is worthless without the
//! verifier. local verification would drag an rsa/jwks stack into a
//! server whose whole selling point is four small binaries.
//!
//! a session never replaces the basic password: require_admin accepts
//! either, so scripts keep working and no provider outage can lock the
//! admin out of their own server.
use crate::api::now_epoch;
use crate::store::random_hex;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

pub struct Oidc {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// where the issuer sends the browser back: {base}/callback
    pub redirect_url: String,
    /// who may log in (emails or usernames, from HOMEBEAT_OIDC_ALLOWED).
    /// empty means the provider's own restriction is the only gate - fine
    /// behind a pocket id group rule, not fine at a public flip
    pub allowed: Vec<String>,
}

const SESSION_DAYS: f64 = 7.0;
const LOGIN_WINDOW: f64 = 600.0;

pub struct Auth {
    pub oidc: Option<Oidc>,
    /// live admin sessions: cookie value -> expiry
    sessions: Mutex<HashMap<String, f64>>,
    /// logins in flight: state -> (verifier, expiry)
    pending: Mutex<HashMap<String, (String, f64)>>,
}

struct Endpoints {
    authorization: String,
    token: String,
}

impl Auth {
    pub fn new(oidc: Option<Oidc>) -> Self {
        Auth {
            oidc,
            sessions: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// the url the browser is sent to. blocking (one discovery fetch),
    /// so async callers wrap it in spawn_blocking
    pub fn login_redirect(&self) -> Result<String, String> {
        let oidc = self.oidc.as_ref()
            .ok_or_else(|| "no oidc provider configured".to_string())?;
        let end = discover(&oidc.issuer)?;
        let state = random_hex(16);
        let verifier = random_hex(48);
        let challenge = code_challenge(&verifier);
        let mut pending = self.pending.lock().unwrap();
        // a login older than ten minutes is dead; drop it with the same
        // sweep so the map never grows
        let now = now_epoch();
        pending.retain(|_, (_, exp)| *exp > now);
        pending.insert(state.clone(), (verifier, now + LOGIN_WINDOW));
        Ok(format!(
            "{}?client_id={}&redirect_uri={}&response_type=code&scope=openid&state={}&code_challenge={}&code_challenge_method=S256",
            end.authorization,
            urlencode(&oidc.client_id),
            urlencode(&oidc.redirect_url),
            state,
            challenge))
    }

    /// finish a login: check the state, spend the code, mint a session
    /// cookie value. blocking, same as login_redirect
    pub fn complete(&self, code: &str, state: &str) -> Result<String, String> {
        // the state goes first: a stale or forged link dies here, before
        // any network call, and its entry is spent either way
        let (verifier, exp) = self.pending.lock().unwrap()
            .remove(state)
            .ok_or("this login link has expired or was never started, start again")?;
        if now_epoch() > exp {
            return Err("this login link has expired, start again".into());
        }
        let oidc = self.oidc.as_ref()
            .ok_or_else(|| "no oidc provider configured".to_string())?;
        let end = discover(&oidc.issuer)?;
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(true)
                .timeout_global(Some(std::time::Duration::from_secs(10)))
                .build());
        let form: Vec<(&str, String)> = vec![
            ("grant_type", "authorization_code".into()),
            ("code", code.into()),
            ("client_id", oidc.client_id.clone()),
            ("client_secret", oidc.client_secret.clone()),
            ("redirect_uri", oidc.redirect_url.clone()),
            ("code_verifier", verifier),
        ];
        // ureq wants borrowed pairs; the strings above live long enough
        let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let resp: serde_json::Value = agent.post(&end.token).send_form(form)
            .map_err(|e| format!("the login provider said no: {e}"))?
            .body_mut().read_json::<serde_json::Value>()
            .map_err(|e| format!("the login provider's answer was not json: {e}"))?;
        // the allow-list is the server's own gate: fail closed, so an
        // issuer that authenticates the whole world (google) cannot make
        // every account an admin. the claims are decoded, not
        // signature-verified - see the module note
        if !oidc.allowed.is_empty() {
            let claims = resp.get("id_token").and_then(|t| t.as_str())
                .and_then(id_token_claims)
                .unwrap_or(serde_json::Value::Null);
            if !allowed_by(&oidc.allowed, &claims) {
                return Err("this account is not on homebeat's admin list".into());
            }
        }
        let session = random_hex(32);
        self.sessions.lock().unwrap()
            .insert(session.clone(), now_epoch() + SESSION_DAYS * 86400.0);
        Ok(session)
    }

    /// does this cookie open the admin pages? prunes expired sessions
    /// while it is here, so the map never grows
    pub fn session_ok(&self, cookie: &str) -> bool {
        let mut sessions = self.sessions.lock().unwrap();
        let now = now_epoch();
        sessions.retain(|_, exp| *exp > now);
        sessions.contains_key(cookie)
    }

    /// drop one session (logout) - unknown cookies are a no-op
    pub fn end_session(&self, cookie: &str) {
        self.sessions.lock().unwrap().remove(cookie);
    }

    #[cfg(test)]
    pub(crate) fn plant_session(&self, cookie: &str) {
        self.sessions.lock().unwrap().insert(cookie.into(), now_epoch() + 100.0);
    }

    #[cfg(test)]
    fn force_expire(&self, cookie: &str) {
        self.sessions.lock().unwrap().insert(cookie.into(), 0.0);
    }
}

/// {issuer}/.well-known/openid-configuration -> the two endpoints the
/// flow needs
fn discover(issuer: &str) -> Result<Endpoints, String> {
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(true)
            .timeout_global(Some(std::time::Duration::from_secs(10)))
            .build());
    let url = format!("{}/.well-known/openid-configuration",
                      issuer.trim_end_matches('/'));
    let doc: serde_json::Value = agent.get(&url).call()
        .map_err(|e| format!("could not reach the login provider: {e}"))?
        .body_mut().read_json()
        .map_err(|e| format!("the login provider's answer was not json: {e}"))?;
    let pick = |k: &str| doc.get(k).and_then(|v| v.as_str())
        .filter(|s| s.starts_with("http"))
        .map(|s| s.to_string())
        .ok_or_else(|| format!("the login provider's config has no {k}"));
    Ok(Endpoints { authorization: pick("authorization_endpoint")?,
                   token: pick("token_endpoint")? })
}

/// rfc 7636: the challenge is the url-safe, unpadded sha256 of the
/// verifier
fn code_challenge(verifier: &str) -> String {
    let d = Sha256::digest(verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d)
}

/// the id_token's payload claims, decoded but NOT signature-verified -
/// see the module note
fn id_token_claims(token: &str) -> Option<serde_json::Value> {
    let payload = token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('=')).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// does one of the admin's names match the claims? sub, username or
/// email all count, so the list can hold whichever the admin knows
fn allowed_by(allowed: &[String], claims: &serde_json::Value) -> bool {
    ["sub", "preferred_username", "email"].iter().any(|key| {
        claims.get(key).and_then(|x| x.as_str())
            .is_some_and(|v| allowed.iter().any(|a| a.eq_ignore_ascii_case(v)))
    })
}

/// the one escape both flow urls need: client id and redirect url can
/// contain reserved characters and must not break the query string
fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b':' | b'/' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pkce_challenge_matches_the_rfc_7636_vector() {
        assert_eq!(code_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
                   "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn sessions_live_and_die() {
        let auth = Auth::new(None);
        let c = random_hex(32);
        assert!(!auth.session_ok(&c));
        // plant one the way complete() would
        auth.sessions.lock().unwrap().insert(c.clone(), now_epoch() + 100.0);
        assert!(auth.session_ok(&c));
        auth.force_expire(&c);
        assert!(!auth.session_ok(&c));
    }

    #[test]
    fn a_used_or_unknown_state_never_completes() {
        let auth = Auth::new(None);
        assert_eq!(auth.complete("x", "no-such-state").unwrap_err(),
                   "this login link has expired or was never started, start again");
    }

    #[test]
    fn reserved_characters_in_urls_do_not_break_the_query() {
        assert_eq!(urlencode("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(urlencode("https://beat.hartforge.dev/callback"),
                   "https://beat.hartforge.dev/callback");
    }

    #[test]
    fn the_allow_list_matches_email_username_or_sub() {
        let claims: serde_json::Value = serde_json::json!({
            "sub": "8b27", "preferred_username": "patrick", "email": "p@hartforge.dev"
        });
        let list = vec!["p@hartforge.dev".to_string()];
        assert!(allowed_by(&list, &claims));
        let list = vec!["Patrick".to_string()];
        assert!(allowed_by(&list, &claims), "username match should be case-insensitive");
        let list = vec!["8b27".to_string()];
        assert!(allowed_by(&list, &claims));
        let list = vec!["someone-else".to_string()];
        assert!(!allowed_by(&list, &claims));
        // no claims at all: nobody is on the list
        assert!(!allowed_by(&list, &serde_json::Value::Null));
    }

    #[test]
    fn the_claims_come_off_the_id_token_payload() {
        // {"sub":"8b27","email":"p@hartforge.dev"}, jwt-shaped
        let t = format!("e30.{}.sig", base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"sub":"8b27","email":"p@hartforge.dev"}"#));
        let claims = id_token_claims(&t).unwrap();
        assert_eq!(claims["email"], "p@hartforge.dev");
        assert!(id_token_claims("garbage").is_none());
    }
}
