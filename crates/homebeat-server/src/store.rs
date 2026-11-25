use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::sync::Mutex;

pub struct Store {
    pub db: Mutex<Connection>,
}

/// constant-time compare so token/secret checks don't leak by timing
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn hash(secret: &str) -> String {
    let mut h = Sha256::new();
    h.update(secret.as_bytes());
    hex(&h.finalize())
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn random_hex(n_bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; n_bytes];
    rand::rng().fill_bytes(&mut buf);
    hex(&buf)
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  secret_hash TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT '',
  platform TEXT NOT NULL DEFAULT '',
  os_name TEXT NOT NULL DEFAULT '',
  agent_version TEXT NOT NULL DEFAULT '',
  flags TEXT NOT NULL DEFAULT '[]',
  last_light TEXT NOT NULL DEFAULT 'green',
  group_name TEXT NOT NULL DEFAULT '',
  checkin_interval INTEGER NOT NULL DEFAULT 900,
  first_seen REAL NOT NULL,
  last_seen REAL NOT NULL,
  last_checkin REAL,
  quiet_alerted INTEGER NOT NULL DEFAULT 0,
  update_channel TEXT NOT NULL DEFAULT 'stable'
);
CREATE INDEX IF NOT EXISTS devices_first_seen ON devices(first_seen);
CREATE TABLE IF NOT EXISTS checkins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  ts REAL NOT NULL,
  data TEXT NOT NULL,
  flags TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS checkins_device_ts ON checkins(device_id, ts);
CREATE TABLE IF NOT EXISTS enroll_tokens (
  hash TEXT PRIMARY KEY,
  created REAL NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  used_at REAL,
  used_count INTEGER NOT NULL DEFAULT 0,
  budget INTEGER NOT NULL DEFAULT 5
);
CREATE TABLE IF NOT EXISTS checkin_daily (
  device_id TEXT NOT NULL,
  day INTEGER NOT NULL,
  count INTEGER NOT NULL,
  worst TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (device_id, day)
);
CREATE TABLE IF NOT EXISTS people (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS channels (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '',
  config TEXT NOT NULL DEFAULT '{}',
  created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  data TEXT NOT NULL,
  updated REAL NOT NULL,
  PRIMARY KEY (device_id, kind)
);
";

/// the built-in daily cap; the admin can set their own on the tokens page
pub const NEW_DEVICES_PER_DAY: i64 = 5;
/// the built-in per-token budget; a mint can carry its own number
pub const TOKEN_BUDGET: i64 = 5;
pub const CHECKIN_MIN: i64 = 300;
pub const CHECKIN_MAX: i64 = 86400;
pub const DEFAULT_INTERVAL: i64 = 900;

impl Store {
    pub fn open(path: &str) -> Result<Self, String> {
        let db = Connection::open(path).map_err(|e| e.to_string())?;
        db.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        // a db from before groups and token budgets: add the columns,
        // ignore "already there". separate calls so one failure never
        // blocks the other
        let _ = db.execute("ALTER TABLE devices ADD COLUMN group_name TEXT NOT NULL DEFAULT ''", []);
        let _ = db.execute("ALTER TABLE enroll_tokens ADD COLUMN used_at REAL", []);
        let _ = db.execute("ALTER TABLE enroll_tokens ADD COLUMN used_count INTEGER NOT NULL DEFAULT 0", []);
        let _ = db.execute("ALTER TABLE enroll_tokens ADD COLUMN budget INTEGER NOT NULL DEFAULT 5", []);
        let _ = db.execute("ALTER TABLE devices ADD COLUMN quiet_alerted INTEGER NOT NULL DEFAULT 0", []);
        let _ = db.execute("ALTER TABLE devices ADD COLUMN person_id INTEGER REFERENCES people(id) ON DELETE SET NULL", []);
        let _ = db.execute("ALTER TABLE devices ADD COLUMN update_channel TEXT NOT NULL DEFAULT 'stable'", []);
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")
            .map_err(|e| e.to_string())?;
        Ok(Store { db: Mutex::new(db) })
    }

    fn meta(&self, db: &Connection, key: &str) -> Option<String> {
        db.query_row("SELECT v FROM meta WHERE k = ?1", [key], |r| r.get(0)).ok()
    }

    fn set_meta(&self, db: &Connection, key: &str, value: Option<f64>) {
        let _ = match value {
            Some(v) => db.execute("INSERT INTO meta(k, v) VALUES(?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v", rusqlite::params![key, v.to_string()]),
            None => db.execute("INSERT INTO meta(k, v) VALUES(?1, NULL) ON CONFLICT(k) DO UPDATE SET v = NULL", rusqlite::params![key]),
        };
    }

    /// the admin's own daily cap, or the built-in default. zero locks new
    /// devices out entirely
    fn new_devices_cap(&self, db: &Connection) -> i64 {
        self.meta(db, "new_devices_per_day")
            .and_then(|v| v.parse::<f64>().ok())
            .map(|v| v as i64)
            .filter(|v| *v >= 0)
            .unwrap_or(NEW_DEVICES_PER_DAY)
    }

    pub fn daily_new_devices_cap(&self) -> i64 {
        let db = self.db.lock().unwrap();
        self.new_devices_cap(&db)
    }

    pub fn set_new_devices_cap(&self, cap: i64) {
        let db = self.db.lock().unwrap();
        self.set_meta(&db, "new_devices_per_day", Some(cap.clamp(0, 1000) as f64));
    }

    pub fn enroll_token_ok(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        let db = self.db.lock().unwrap();
        let Ok(mut rows) = db.prepare("SELECT hash, revoked, used_count, budget FROM enroll_tokens") else { return false };
        let Ok(iter) = rows.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?))
        }) else { return false };
        let given = hash(token);
        for row in iter.flatten() {
            let (h, revoked, used, budget) = row;
            // a mint carries its own budget: a spent-out or revoked token
            // is as dead as each other. the spend itself re-checks the
            // budget, this is just the early answer
            if revoked == 0 && used < budget && ct_eq(h.as_bytes(), given.as_bytes()) {
                return true;
            }
        }
        false
    }

    /// raw token shown once; only its hash is kept. `budget` is the
    /// admin's own machine count for this mint, at least one
    pub fn mint_enroll_token(&self, now: f64, note: &str, budget: i64) -> String {
        let token = random_hex(32);
        let db = self.db.lock().unwrap();
        let note: String = note.chars().take(200).collect();
        let _ = db.execute("INSERT INTO enroll_tokens(hash, created, note, budget) VALUES(?1, ?2, ?3, ?4)",
                           rusqlite::params![hash(&token), now, note, budget.clamp(1, 1000)]);
        token
    }

    /// a successful enroll spends one unit of its token's budget, in one
    /// statement so a budget edge holds even under concurrent enrolls.
    /// a refused enroll never spends anything
    pub fn use_enroll_token(&self, token: &str, now: f64) -> bool {
        let db = self.db.lock().unwrap();
        db.execute(
            "UPDATE enroll_tokens SET used_count = used_count + 1, used_at = ?1 \
             WHERE hash = ?2 AND revoked = 0 AND used_count < budget",
            rusqlite::params![now, hash(token)])
            .map(|n| n > 0).unwrap_or(false)
    }

    pub fn revoke_enroll_token(&self, token_hash: &str) -> bool {
        let db = self.db.lock().unwrap();
        db.execute("UPDATE enroll_tokens SET revoked = 1 WHERE hash = ?1", [token_hash])
            .map(|n| n > 0).unwrap_or(false)
    }

    pub fn list_enroll_tokens(&self) -> Vec<EnrollToken> {
        let db = self.db.lock().unwrap();
        let Ok(mut rows) = db.prepare("SELECT hash, created, revoked, note, used_at, used_count, budget FROM enroll_tokens ORDER BY created DESC") else { return vec![] };
        let Ok(iter) = rows.query_map([], |r| {
            Ok(EnrollToken {
                hash: r.get(0)?, created: r.get(1)?, revoked: r.get::<_, i64>(2)? != 0,
                note: r.get(3)?, used_at: r.get(4)?, used_count: r.get(5)?, budget: r.get(6)?,
            })
        }) else { return vec![] };
        iter.flatten().collect()
    }

    /// the admin lift: the same move as a manual resume - new devices
    /// count from now and any pause is cleared
    pub fn resume_new_devices(&self, now: f64) {
        let db = self.db.lock().unwrap();
        self.set_meta(&db, "new_devices_resumed_at", Some(now));
        self.set_meta(&db, "new_devices_paused_at", None);
    }

    /// tripped and still inside its day: the tokens page says so and
    /// shows the lift button
    pub fn new_devices_paused(&self, now: f64) -> bool {
        let db = self.db.lock().unwrap();
        match self.meta(&db, "new_devices_paused_at") {
            Some(v) => now - v.parse::<f64>().unwrap_or(0.0) < 86400.0,
            None => false,
        }
    }

    /// how many new devices the current window has taken, for the page
    pub fn new_devices_today(&self, now: f64) -> i64 {
        let db = self.db.lock().unwrap();
        let resumed = self.meta(&db, "new_devices_resumed_at")
            .and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
        let since = (now - 86400.0).max(resumed);
        db.query_row("SELECT COUNT(*) FROM devices WHERE first_seen > ?1", [since], |r| r.get(0))
            .unwrap_or(0)
    }

    /// ('ok', id, secret) | ('tripped', -, -) when the daily cap is hit.
    /// the cap is the admin's own number; going over it pauses
    /// new-device creation until lifted or the day rolls over
    pub fn register_agent_device(&self, now: f64, hostname: &str, platform: &str,
                                 os_name: &str, agent_version: &str) -> Result<(String, String), ()> {
        let db = self.db.lock().unwrap();
        if let Some(paused) = self.meta(&db, "new_devices_paused_at") {
            if now - paused.parse::<f64>().unwrap_or(0.0) < 86400.0 {
                return Err(());
            }
        }
        self.set_meta(&db, "new_devices_paused_at", None); // an expired pause: a new trip alerts again
        let resumed = self.meta(&db, "new_devices_resumed_at")
            .and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
        let since = (now - 86400.0).max(resumed);
        let count: i64 = db.query_row("SELECT COUNT(*) FROM devices WHERE first_seen > ?1", [since], |r| r.get(0))
            .unwrap_or(0);
        if count >= self.new_devices_cap(&db) {
            self.set_meta(&db, "new_devices_paused_at", Some(now));
            return Err(());
        }
        let device_id = random_hex(8);
        let secret = random_hex(32);
        db.execute(
            "INSERT INTO devices(id, secret_hash, hostname, platform, os_name, agent_version, first_seen, last_seen) \
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![device_id, hash(&secret), hostname, platform, os_name, agent_version, now, now])
            .map_err(|_| ())?;
        Ok((device_id, secret))
    }

    /// device auth: (id, secret) -> the stored interval, or None
    pub fn auth_device(&self, device_id: &str, secret: &str) -> Option<i64> {
        let db = self.db.lock().unwrap();
        let row: Option<(String, i64)> = db.query_row(
            "SELECT secret_hash, checkin_interval FROM devices WHERE id = ?1", [device_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).ok();
        let (stored, interval) = row?;
        if !ct_eq(stored.as_bytes(), hash(secret).as_bytes()) {
            return None;
        }
        Some(interval)
    }

    /// (last_checkin, last_light) for state-change detection
    pub fn device_snapshot(&self, device_id: &str) -> Option<(Option<f64>, String)> {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT last_checkin, last_light FROM devices WHERE id = ?1", [device_id],
                     |r| Ok((r.get::<_, Option<f64>>(0)?, r.get::<_, String>(1)?))).ok()
    }

    /// one check-in row + the device's live columns
    pub fn add_checkin(&self, device_id: &str, data: &str, flags: &str, light: &str, now: f64) {
        let db = self.db.lock().unwrap();
        let v: serde_json::Value = serde_json::from_str(data).unwrap_or(serde_json::Value::Null);
        let hostname = v.pointer("/hostname").and_then(|x| x.as_str()).unwrap_or("");
        let platform = v.pointer("/os/platform").and_then(|x| x.as_str()).unwrap_or("");
        let name = v.pointer("/os/name").and_then(|x| x.as_str());
        let version = v.pointer("/os/version").and_then(|x| x.as_str());
        let os_name: String = [name, version].into_iter().flatten()
            .map(|s| s.to_string()).collect::<Vec<_>>().join(" ");
        let agent_version = v.pointer("/agent_version").and_then(|x| x.as_str()).unwrap_or("");
        let _ = db.execute(
            "INSERT INTO checkins(device_id, ts, data, flags) VALUES(?1, ?2, ?3, ?4)",
            rusqlite::params![device_id, now, data, flags]);
        if let Err(e) = db.execute(
            "UPDATE devices SET hostname = ?1, platform = ?2, os_name = ?3, agent_version = ?4, \
             flags = ?5, last_checkin = ?6, last_seen = ?7, last_light = ?8, quiet_alerted = 0 \
             WHERE id = ?9",
            rusqlite::params![hostname, platform, os_name, agent_version, flags, now, now, light, device_id]) {
            eprintln!("checkin device update failed: {e}");
        }
    }

    /// one ping's worth of memory: this quiet machine has already been
    /// alerted about, until its next check-in clears it
    pub fn mark_quiet_alerted(&self, device_id: &str) {
        let db = self.db.lock().unwrap();
        let _ = db.execute("UPDATE devices SET quiet_alerted = 1 WHERE id = ?1", [device_id]);
    }

    /// raw check-ins live a week, then collapse into one row per device per
    /// day (count + worst light), kept 90 days.
    pub fn prune(&self, now: f64) {
        let db = self.db.lock().unwrap();
        let cutoff = now - 7.0 * 86400.0;
        let Ok(mut rows) = db.prepare(
            "SELECT device_id, CAST(ts / 86400 AS INTEGER) AS day, COUNT(*) AS n, flags \
             FROM checkins WHERE ts < ?1 GROUP BY device_id, day") else { return };
        let Ok(iter) = rows.query_map([cutoff], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))
        }) else { return };
        let grouped: Vec<_> = iter.flatten().collect();
        let rank = |l: &str| match l { "red" => 2, "amber" => 1, _ => 0 };
        for (device_id, day, n, flags) in grouped {
            let mut worst = "";
            let Ok(list) = serde_json::from_str::<serde_json::Value>(&flags) else { continue };
            for f in list.as_array().into_iter().flatten() {
                let level = f.get("level").and_then(|x| x.as_str()).unwrap_or("");
                if rank(level) > rank(worst) {
                    worst = level;
                }
            }
            let _ = db.execute(
                "INSERT INTO checkin_daily(device_id, day, count, worst) VALUES(?1, ?2, ?3, ?4) \
                 ON CONFLICT(device_id, day) DO UPDATE SET count = excluded.count, worst = excluded.worst",
                rusqlite::params![device_id, day, n, worst]);
        }
        let _ = db.execute("DELETE FROM checkins WHERE ts < ?1", [cutoff]);
        let _ = db.execute("DELETE FROM checkin_daily WHERE day * 86400 < ?1", [now - 90.0 * 86400.0]);
    }

    /// a group label the admin sets on the dashboard ("family", "friends");
    /// empty means ungrouped, which lists first
    pub fn set_device_group(&self, device_id: &str, group: &str) -> bool {
        let group: String = group.trim().chars().take(40).collect();
        let db = self.db.lock().unwrap();
        db.execute("UPDATE devices SET group_name = ?1 WHERE id = ?2",
                   rusqlite::params![group, device_id])
            .map(|n| n > 0).unwrap_or(false)
    }

    pub fn list_devices(&self) -> Vec<Device> {
        let db = self.db.lock().unwrap();
        let Ok(mut rows) = db.prepare(
            "SELECT d.id, d.hostname, d.platform, d.os_name, d.agent_version, d.flags, d.last_light, \
             d.last_checkin, d.group_name, d.quiet_alerted, p.name, d.update_channel \
             FROM devices d LEFT JOIN people p ON p.id = d.person_id \
             ORDER BY (d.group_name = '') DESC, d.group_name, d.last_seen DESC") else { return vec![] };
        let Ok(iter) = rows.query_map([], |r| {
            Ok(Device {
                id: r.get(0)?, hostname: r.get(1)?, platform: r.get(2)?, os_name: r.get(3)?,
                agent_version: r.get(4)?, flags: r.get(5)?, light: r.get(6)?,
                last_checkin: r.get(7)?, group_name: r.get(8)?, quiet_alerted: r.get::<_, i64>(9)? != 0,
                person_name: r.get(10)?, update_channel: r.get(11)?,
            })
        }) else { return vec![] };
        iter.flatten().collect()
    }

    /// one device, the same shape the list reads
    pub fn device(&self, id: &str) -> Option<Device> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT d.id, d.hostname, d.platform, d.os_name, d.agent_version, d.flags, d.last_light, \
             d.last_checkin, d.group_name, d.quiet_alerted, p.name, d.update_channel \
             FROM devices d LEFT JOIN people p ON p.id = d.person_id WHERE d.id = ?1", [id], |r| {
            Ok(Device {
                id: r.get(0)?, hostname: r.get(1)?, platform: r.get(2)?, os_name: r.get(3)?,
                agent_version: r.get(4)?, flags: r.get(5)?, light: r.get(6)?,
                last_checkin: r.get(7)?, group_name: r.get(8)?, quiet_alerted: r.get::<_, i64>(9)? != 0,
                person_name: r.get(10)?, update_channel: r.get(11)?,
            })
        }).ok()
    }

    /// the newest check-in raw, for the device page
    pub fn latest_checkin(&self, device_id: &str) -> Option<(f64, String, String)> {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT ts, data, flags FROM checkins WHERE device_id = ?1 ORDER BY ts DESC LIMIT 1",
            [device_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok()
    }

    /// flagged check-ins, newest first: the machine's incident list
    pub fn flagged_recent(&self, device_id: &str, limit: i64) -> Vec<(f64, String)> {
        let db = self.db.lock().unwrap();
        let Ok(mut rows) = db.prepare(
            "SELECT ts, flags FROM checkins WHERE device_id = ?1 AND flags != '[]' \
             ORDER BY ts DESC LIMIT ?2") else { return vec![] };
        let Ok(iter) = rows.query_map(rusqlite::params![device_id, limit], |r| {
            Ok((r.get(0)?, r.get(1)?))
        }) else { return vec![] };
        iter.flatten().collect()
    }

    /// the 90-day rollups prune keeps, newest day first
    pub fn daily_rollups(&self, device_id: &str) -> Vec<(i64, i64, String)> {
        let db = self.db.lock().unwrap();
        let Ok(mut rows) = db.prepare(
            "SELECT day, count, worst FROM checkin_daily WHERE device_id = ?1 ORDER BY day DESC") else { return vec![] };
        let Ok(iter) = rows.query_map([device_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        }) else { return vec![] };
        iter.flatten().collect()
    }

    /// the admin's people. name is a short label, note is anything the
    /// family wants to remember about them
    pub fn add_person(&self, now: f64, name: &str, note: &str) -> Result<i64, String> {
        let name: String = name.trim().chars().take(60).collect();
        if name.is_empty() {
            return Err("a person needs a name".into());
        }
        let db = self.db.lock().unwrap();
        db.execute("INSERT INTO people(name, note, created) VALUES(?1, ?2, ?3)",
                   rusqlite::params![name, note.trim(), now])
            .map_err(|e| e.to_string())?;
        Ok(db.last_insert_rowid())
    }

    pub fn list_people(&self) -> Vec<(i64, String, String)> {
        let db = self.db.lock().unwrap();
        let Ok(mut rows) = db.prepare("SELECT id, name, note FROM people ORDER BY name") else { return vec![] };
        let Ok(iter) = rows.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        }) else { return vec![] };
        iter.flatten().collect()
    }

    pub fn delete_person(&self, id: i64) -> bool {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM people WHERE id = ?1", [id])
            .map(|n| n > 0).unwrap_or(false)
    }

    /// whose machine is this. empty clears it; an unknown person name is a
    /// no-op bounce, same as the group form
    pub fn set_device_person(&self, device_id: &str, person: &str) -> bool {
        let db = self.db.lock().unwrap();
        let id: Option<i64> = db.query_row("SELECT id FROM people WHERE name = ?1",
                                           [person.trim()], |r| r.get(0)).ok();
        let Some(id) = id else { return false };
        db.execute("UPDATE devices SET person_id = ?1 WHERE id = ?2",
                   rusqlite::params![id, device_id])
            .map(|n| n > 0).unwrap_or(false)
    }

    pub fn clear_device_person(&self, device_id: &str) {
        let db = self.db.lock().unwrap();
        let _ = db.execute("UPDATE devices SET person_id = NULL WHERE id = ?1", [device_id]);
    }

    /// staged rollout: this device's channel. anything unrecognized reads
    /// as stable, the cautious answer
    pub fn set_device_channel(&self, device_id: &str, channel: &str) -> bool {
        let channel = channel.trim().to_lowercase();
        if channel != "canary" && channel != "stable" {
            return false;
        }
        let db = self.db.lock().unwrap();
        db.execute("UPDATE devices SET update_channel = ?1 WHERE id = ?2",
                   rusqlite::params![channel, device_id])
            .map(|n| n > 0).unwrap_or(false)
    }

    /// text meta, for rollout versions and other non-numeric settings
    fn set_meta_text(&self, key: &str, value: Option<String>) {
        let db = self.db.lock().unwrap();
        let _ = match value {
            Some(v) => db.execute("INSERT INTO meta(k, v) VALUES(?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                                  rusqlite::params![key, v]),
            None => db.execute("INSERT INTO meta(k, v) VALUES(?1, NULL) ON CONFLICT(k) DO UPDATE SET v = NULL",
                               rusqlite::params![key]),
        };
    }

    /// the version this device's channel is currently allowed to run:
    /// the canary gate when the device is a canary, else the stable one.
    /// no gate set means the channel has no ceiling - the cautious
    /// default while only one release exists
    pub fn update_gate(&self, device_id: &str) -> Option<String> {
        let db = self.db.lock().unwrap();
        let channel: String = db.query_row("SELECT update_channel FROM devices WHERE id = ?1",
                                           [device_id], |r| r.get(0)).unwrap_or_else(|_| "stable".into());
        let key = if channel == "canary" { "rollout_canary_version" } else { "rollout_stable_version" };
        self.meta(&db, key).filter(|v| !v.is_empty())
    }

    /// the admin's gates, for the rollout form: (stable, canary)
    pub fn rollout_versions(&self) -> (Option<String>, Option<String>) {
        let db = self.db.lock().unwrap();
        (self.meta(&db, "rollout_stable_version").filter(|v| !v.is_empty()),
         self.meta(&db, "rollout_canary_version").filter(|v| !v.is_empty()))
    }

    /// set or clear one gate: "stable" or "canary" decides which
    pub fn set_rollout_version(&self, channel: &str, version: &str) {
        let key = match channel.trim().to_lowercase().as_str() {
            "canary" => "rollout_canary_version",
            _ => "rollout_stable_version",
        };
        let v = version.trim();
        self.set_meta_text(key, if v.is_empty() { None } else { Some(v.to_string()) });
    }

    /// where state-change pings go. one row per target, so a family can
    /// have a phone each; kind + a small config json, see notify.rs
    pub fn add_channel(&self, now: f64, kind: &str, note: &str, config: &str) -> Result<i64, String> {
        let db = self.db.lock().unwrap();
        db.execute("INSERT INTO channels(kind, note, config, created) VALUES(?1, ?2, ?3, ?4)",
                   rusqlite::params![kind, note.trim(), config, now])
            .map_err(|e| e.to_string())?;
        Ok(db.last_insert_rowid())
    }

    pub fn list_channels(&self) -> Vec<Channel> {
        let db = self.db.lock().unwrap();
        let Ok(mut rows) = db.prepare("SELECT id, kind, note, config, created FROM channels") else { return vec![] };
        let Ok(iter) = rows.query_map([], |r| {
            Ok(Channel {
                id: r.get(0)?, kind: r.get(1)?, note: r.get(2)?,
                config: r.get(3)?, created: r.get(4)?,
            })
        }) else { return vec![] };
        iter.flatten().collect()
    }

    /// delete one channel; false means it was already gone
    pub fn delete_channel(&self, id: i64) -> bool {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM channels WHERE id = ?1", [id])
            .map(|n| n > 0).unwrap_or(false)
    }

    pub fn channel(&self, id: i64) -> Option<Channel> {
        let db = self.db.lock().unwrap();
        db.query_row("SELECT id, kind, note, config, created FROM channels WHERE id = ?1", [id], |r| {
            Ok(Channel {
                id: r.get(0)?, kind: r.get(1)?, note: r.get(2)?,
                config: r.get(3)?, created: r.get(4)?,
            })
        }).ok()
    }

    /// a device's latest heavy facts (apps, startup): one row per kind,
    /// replaced on every check-in that carries them
    pub fn set_snapshot(&self, device_id: &str, kind: &str, data: &str, now: f64) {
        let db = self.db.lock().unwrap();
        let _ = db.execute(
            "INSERT INTO snapshots(device_id, kind, data, updated) VALUES(?1, ?2, ?3, ?4) \
             ON CONFLICT(device_id, kind) DO UPDATE SET data = excluded.data, updated = excluded.updated",
            rusqlite::params![device_id, kind, data, now]);
    }

    pub fn snapshots(&self, device_id: &str) -> Vec<(String, String, f64)> {
        let db = self.db.lock().unwrap();
        let Ok(mut rows) = db.prepare(
            "SELECT kind, data, updated FROM snapshots WHERE device_id = ?1") else { return vec![] };
        let Ok(iter) = rows.query_map([device_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, f64>(2)?))
        }) else { return vec![] };
        iter.flatten().collect()
    }
}

#[derive(Clone)]
pub struct Device {
    pub id: String,
    pub hostname: String,
    pub platform: String,
    pub os_name: String,
    pub agent_version: String,
    pub flags: String,
    pub light: String,
    pub last_checkin: Option<f64>,
    pub group_name: String,
    /// has the quiet watcher already pinged about this machine's silence
    pub quiet_alerted: bool,
    /// whose machine this is, when the admin has said
    pub person_name: Option<String>,
    /// the staged rollout channel, "stable" or "canary"
    pub update_channel: String,
}

#[derive(Clone)]
pub struct Channel {
    pub id: i64,
    pub kind: String,
    pub note: String,
    pub config: String,
    pub created: f64,
}

#[derive(Clone)]
pub struct EnrollToken {
    pub hash: String,
    pub created: f64,
    pub revoked: bool,
    pub note: String,
    /// when its last machine enrolled
    pub used_at: Option<f64>,
    pub used_count: i64,
    /// how many machines this mint may enroll, the admin's number
    pub budget: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open(":memory:").unwrap()
    }

    #[test]
    fn enroll_tokens_hash_at_rest() {
        let s = store();
        let raw = s.mint_enroll_token(100.0, "test", TOKEN_BUDGET);
        assert!(s.enroll_token_ok(&raw));
        assert!(!s.enroll_token_ok("nope"));
        let hash_of = hash(&raw);
        assert!(s.revoke_enroll_token(&hash_of));
        assert!(!s.enroll_token_ok(&raw));
    }

    #[test]
    fn an_enroll_token_carries_a_budget() {
        let s = store();
        let raw = s.mint_enroll_token(100.0, "for the family", TOKEN_BUDGET);
        // five machines on one mint, each spend atomic
        for i in 0..TOKEN_BUDGET {
            assert!(s.enroll_token_ok(&raw));
            assert!(s.use_enroll_token(&raw, 101.0 + i as f64));
        }
        // the sixth is refused, and the spend itself holds the edge
        assert!(!s.enroll_token_ok(&raw));
        assert!(!s.use_enroll_token(&raw, 200.0));
        // the page shows the tally and the last use
        let tokens = s.list_enroll_tokens();
        assert_eq!(tokens.len(), 1);
        assert_eq!((tokens[0].note.as_str(), tokens[0].used_count, tokens[0].budget),
                   ("for the family", TOKEN_BUDGET, TOKEN_BUDGET));
        assert_eq!(tokens[0].used_at, Some(101.0 + TOKEN_BUDGET as f64 - 1.0));
        // the admin's own number at mint time: a two-machine token
        let two = s.mint_enroll_token(150.0, "the laptop pair", 2);
        assert!(s.use_enroll_token(&two, 151.0));
        assert!(s.use_enroll_token(&two, 152.0));
        assert!(!s.enroll_token_ok(&two));
        // a refused enroll never spends: a fresh mint stays fresh
        let fresh = s.mint_enroll_token(300.0, "", TOKEN_BUDGET);
        assert!(!s.enroll_token_ok("wrong"));
        assert!(s.enroll_token_ok(&fresh));
        assert_eq!(s.list_enroll_tokens()[0].used_count, 0);
    }

    #[test]
    fn the_admin_sets_the_daily_cap() {
        let s = store();
        assert_eq!(s.daily_new_devices_cap(), NEW_DEVICES_PER_DAY);
        s.set_new_devices_cap(2);
        s.register_agent_device(100.0, "h0", "mac", "macOS", "0.1").unwrap();
        s.register_agent_device(101.0, "h1", "mac", "macOS", "0.1").unwrap();
        // the third trips the admin's own number
        assert!(s.register_agent_device(102.0, "h2", "mac", "macOS", "0.1").is_err());
        s.resume_new_devices(103.0);
        // zero locks new machines out entirely
        s.set_new_devices_cap(0);
        assert!(s.register_agent_device(104.0, "h2", "mac", "macOS", "0.1").is_err());
        // and raising it admits again after the trip is lifted
        s.set_new_devices_cap(3);
        s.resume_new_devices(105.0);
        s.register_agent_device(106.0, "h2", "mac", "macOS", "0.1").unwrap();
    }

    #[test]
    fn the_admin_lift_clears_a_tripped_cap() {
        let s = store();
        for i in 0..NEW_DEVICES_PER_DAY {
            s.register_agent_device(100.0 + i as f64, &format!("h{i}"), "mac", "macOS", "0.1").unwrap();
        }
        // the next one trips and pauses
        assert!(s.register_agent_device(200.0, "h5", "mac", "macOS", "0.1").is_err());
        assert!(s.new_devices_paused(201.0));
        // the lift: counting starts from now
        s.resume_new_devices(202.0);
        assert!(!s.new_devices_paused(202.0));
        s.register_agent_device(203.0, "h5", "mac", "macOS", "0.1").unwrap();
        // five more fit in the fresh window, then it trips again
        for i in 6..10 {
            s.register_agent_device(203.0 + i as f64, &format!("h{i}"), "mac", "macOS", "0.1").unwrap();
        }
        assert_eq!(s.new_devices_today(300.0), NEW_DEVICES_PER_DAY);
        assert!(s.register_agent_device(400.0, "h10", "mac", "macOS", "0.1").is_err());
    }

    #[test]
    fn devices_auth_and_daily_cap() {
        let s = store();
        // grab a working credential before the cap trips: a pause blocks new
        // registrations, but never existing devices
        let (id, secret) = s.register_agent_device(100.0, "h0", "mac", "macOS", "0.1").unwrap();
        assert_eq!(s.auth_device(&id, &secret), Some(DEFAULT_INTERVAL));
        assert_eq!(s.auth_device(&id, "wrong"), None);
        for i in 1..NEW_DEVICES_PER_DAY {
            let now = 101.0 + i as f64;
            s.register_agent_device(now, &format!("h{i}"), "mac", "macOS", "0.1").unwrap();
        }
        // the next one trips the cap
        assert!(s.register_agent_device(200.0, "h6", "mac", "macOS", "0.1").is_err());
        // and existing devices still authenticate
        assert_eq!(s.auth_device(&id, &secret), Some(DEFAULT_INTERVAL));
    }

    #[test]
    fn devices_have_admin_groups() {
        let s = store();
        let (id0, _) = s.register_agent_device(100.0, "h0", "mac", "macOS", "0.1").unwrap();
        let (id1, _) = s.register_agent_device(101.0, "h1", "mac", "macOS", "0.1").unwrap();
        let (id2, _) = s.register_agent_device(102.0, "h2", "mac", "macOS", "0.1").unwrap();
        assert!(s.set_device_group(&id0, "servers"));
        assert!(s.set_device_group(&id1, "family"));
        // ungrouped lists first, then groups in name order
        let order: Vec<(String, String)> = s.list_devices().into_iter()
            .map(|d| (d.group_name.clone(), d.hostname.clone())).collect();
        assert_eq!(order, vec![
            ("".into(), "h2".into()), ("family".into(), "h1".into()), ("servers".into(), "h0".into())]);
        // labels are capped at 40 chars
        assert!(s.set_device_group(&id2, &"x".repeat(60)));
        let h2 = s.list_devices().into_iter().find(|d| d.hostname == "h2").unwrap();
        assert_eq!(h2.group_name.len(), 40);
        // clearing is an empty label: back to the ungrouped slot
        assert!(s.set_device_group(&id2, ""));
        assert_eq!((s.list_devices()[0].hostname.as_str(), s.list_devices()[0].group_name.as_str()), ("h2", ""));
        // an unknown id changes nothing
        assert!(!s.set_device_group("nope", "family"));
    }

    #[test]
    fn an_old_db_gains_the_group_column() {
        // a db created before groups: the column is added on open
        let dir = std::env::temp_dir().join("homebeat-old-db-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("old.db");
        let _ = std::fs::remove_file(&path);
        {
            let db = Connection::open(&path).unwrap();
            db.execute_batch(
                "CREATE TABLE devices (id TEXT PRIMARY KEY, secret_hash TEXT NOT NULL, \
                 hostname TEXT NOT NULL DEFAULT '', platform TEXT NOT NULL DEFAULT '', \
                 os_name TEXT NOT NULL DEFAULT '', agent_version TEXT NOT NULL DEFAULT '', \
                 flags TEXT NOT NULL DEFAULT '[]', last_light TEXT NOT NULL DEFAULT 'green', \
                 checkin_interval INTEGER NOT NULL DEFAULT 900, first_seen REAL NOT NULL, \
                 last_seen REAL NOT NULL, last_checkin REAL)").unwrap();
            db.execute("INSERT INTO devices(id, secret_hash, first_seen, last_seen) \
                       VALUES('abc', 'x', 0.0, 0.0)", []).unwrap();
        }
        let s = Store::open(path.to_str().unwrap()).unwrap();
        let d = s.list_devices();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].id, "abc");
        assert_eq!(d[0].group_name, "");
        assert!(s.set_device_group("abc", "family"));
        assert_eq!(s.list_devices()[0].group_name, "family");
        // re-open keeps the label and does not choke on the column again
        let s = Store::open(path.to_str().unwrap()).unwrap();
        assert_eq!(s.list_devices()[0].group_name, "family");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn checkins_roll_up_after_a_week() {
        let s = store();
        let (id, secret) = s.register_agent_device(0.0, "h", "mac", "macOS", "0.1").unwrap();
        assert!(s.auth_device(&id, &secret).is_some());
        let body = r#"{"schema":1,"hostname":"h","os":{"platform":"mac"}}"#;
        for i in 0..5 {
            s.add_checkin(&id, body, r#"[{"level":"amber","text":"x"}]"#, "amber", 1000.0 + i as f64);
        }
        // the live columns follow the check-in: light and flags update on the device row
        let d = s.list_devices();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].light, "amber");
        assert_eq!(d[0].flags, r#"[{"level":"amber","text":"x"}]"#);
        s.prune(7.0 * 86400.0 + 2000.0);
        let db = s.db.lock().unwrap();
        let raw: i64 = db.query_row("SELECT COUNT(*) FROM checkins", [], |r| r.get(0)).unwrap();
        let (n, worst): (i64, String) = db.query_row(
            "SELECT count, worst FROM checkin_daily WHERE device_id = ?1", [&id],
            |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(raw, 0);
        assert_eq!((n, worst.as_str()), (5, "amber"));
    }

    #[test]
    fn an_old_db_gains_the_channels_table_on_open() {
        let path = std::env::temp_dir().join("hb-channels-migrate.db");
        let _ = std::fs::remove_file(&path);
        let s = Store::open(path.to_str().unwrap()).unwrap();
        s.db.lock().unwrap().execute_batch("DROP TABLE channels").unwrap();
        drop(s);
        // the live server is exactly this: a db from before channels
        let s = Store::open(path.to_str().unwrap()).unwrap();
        s.add_channel(0.0, "ntfy", "mom's phone", r#"{"url":"https://ntfy.sh/x"}"#).unwrap();
        assert_eq!(s.list_channels().len(), 1);
        assert!(s.delete_channel(s.list_channels()[0].id));
        assert!(s.list_channels().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_quiet_machine_is_alerted_once_until_it_checks_in_again() {
        let s = store();
        let (id, _) = s.register_agent_device(0.0, "mom-laptop", "linux", "Debian", "0.1").unwrap();
        // two days stale
        s.add_checkin(&id, r#"{"hostname":"mom-laptop"}"#, "[]", "green", -2.0 * 86400.0);
        assert!(!s.list_devices()[0].quiet_alerted);
        // the watcher's one ping's worth of memory
        s.mark_quiet_alerted(&id);
        assert!(s.list_devices()[0].quiet_alerted);
        // a check-in clears it: the next silence pings again
        s.add_checkin(&id, r#"{"hostname":"mom-laptop"}"#, "[]", "green", 0.0);
        assert!(!s.list_devices()[0].quiet_alerted);
    }

    #[test]
    fn a_canary_runs_ahead_of_the_stable_crowd() {
        let s = store();
        let (id, _) = s.register_agent_device(0.0, "h", "linux", "Debian", "0.1").unwrap();
        // no gates set: no ceiling, the default while one release exists
        assert_eq!(s.update_gate(&id), None);
        s.set_rollout_version("stable", "0.1.0");
        s.set_rollout_version("canary", "0.2.0");
        assert_eq!(s.update_gate(&id).as_deref(), Some("0.1.0"));
        assert!(s.set_device_channel(&id, "canary"));
        assert_eq!(s.update_gate(&id).as_deref(), Some("0.2.0"));
        // unknown channel names never stick: cautious by construction
        assert!(!s.set_device_channel(&id, "beta"));
        assert_eq!(s.update_gate(&id).as_deref(), Some("0.2.0"));
        // and clearing a gate removes the ceiling
        s.set_rollout_version("canary", "");
        assert_eq!(s.update_gate(&id), None);
    }
}
