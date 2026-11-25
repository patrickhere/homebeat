//! where state-change pings go. a channel is one row in the db with a
//! kind and a small config, set on the notifications page - not a server
//! env file - so adding a phone or a second admin never means a redeploy.
//! the env var HOMEBEAT_NTFY stays as a bootstrap: it fires when the db
//! has no channels yet.
use serde_json::json;
use std::time::Duration;

pub const KINDS: &[&str] = &["ntfy", "gotify", "pushover", "telegram", "discord", "webhook"];

/// one line per kind, shown on the notifications page so the admin knows
/// which fields that kind reads
pub fn help(kind: &str) -> &'static str {
    match kind {
        "ntfy" => "url = the topic's full address, e.g. https://ntfy.sh/mytopic",
        "gotify" => "url = your gotify server, token = an app token",
        "pushover" => "token = your app's api token, user = your user key",
        "telegram" => "token = the bot token, user = the chat id",
        "discord" => "url = the channel's webhook url",
        "webhook" => "url = any endpoint that accepts {title, message} as json",
        _ => "unknown kind",
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .http_status_as_error(true)
            .timeout_global(Some(Duration::from_secs(10)))
            .build())
}

/// send one ping through one channel. blocking: callers run it on its
/// own thread (notify spawns one per channel, the test button waits)
pub fn send(kind: &str, config: &str, title: &str, message: &str) -> Result<(), String> {
    let cfg: serde_json::Value = serde_json::from_str(config)
        .map_err(|e| format!("bad channel config: {e}"))?;
    let url = || cfg.get("url").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let token = || cfg.get("token").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let user = || cfg.get("user").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let a = agent();
    let r = match kind {
        "ntfy" => {
            let Some(u) = url() else { return Err("ntfy channel: no url set".into()) };
            a.post(u).send_json(&json!({ "title": title, "message": message, "tags": ["computer"] }))
        }
        "gotify" => {
            let (Some(u), Some(t)) = (url(), token())
                else { return Err("gotify channel: needs url and token".into()) };
            a.post(&format!("{}/message?token={t}", u.trim_end_matches('/')))
                .send_json(&json!({ "title": title, "message": message }))
        }
        "pushover" => {
            let (Some(t), Some(us)) = (token(), user())
                else { return Err("pushover channel: needs token and user".into()) };
            a.post("https://api.pushover.net/1/messages.json")
                .send_json(&json!({ "token": t, "user": us, "title": title, "message": message }))
        }
        "telegram" => {
            let (Some(t), Some(c)) = (token(), user())
                else { return Err("telegram channel: needs a bot token and a chat id".into()) };
            a.post(&format!("https://api.telegram.org/bot{t}/sendMessage"))
                .send_json(&json!({ "chat_id": c, "text": format!("{title}: {message}") }))
        }
        "discord" => {
            let Some(u) = url() else { return Err("discord channel: no webhook url set".into()) };
            a.post(u).send_json(&json!({ "content": format!("**{title}**\n{message}") }))
        }
        "webhook" => {
            let Some(u) = url() else { return Err("webhook channel: no url set".into()) };
            a.post(u).send_json(&json!({ "title": title, "message": message }))
        }
        _ => return Err(format!("unknown channel kind: {kind}")),
    };
    r.map(|_| ()).map_err(|e| format!("{kind} said no: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_kind_is_named_not_crashed() {
        assert_eq!(send("sms", "{}", "t", "m").unwrap_err(), "unknown channel kind: sms");
    }

    #[test]
    fn a_missing_field_says_which_channel_and_which_field() {
        let e = send("ntfy", "{}", "t", "m").unwrap_err();
        assert_eq!(e, "ntfy channel: no url set");
        let e = send("gotify", r#"{"url":"https://g"}"#, "t", "m").unwrap_err();
        assert_eq!(e, "gotify channel: needs url and token");
    }

    #[test]
    fn every_kind_advertised_on_the_page_has_help_text() {
        for k in KINDS {
            assert_ne!(help(k), "unknown kind", "no help written for {k}");
        }
    }
}
