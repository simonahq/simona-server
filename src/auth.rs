use crate::{service::Service, store::*};
use loader_api::{
    REMEMBER_TTL_SECS, device_fingerprint_fields, identifier, normalize_platform, valid_hex_len,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    time::Instant,
};

#[derive(Default)]
pub struct AuthBudget {
    global: VecDeque<Instant>,
    per_ip: HashMap<String, VecDeque<Instant>>,
    failures: HashMap<String, (u32, Option<Instant>)>,
}

impl AuthBudget {
    pub fn check_ip(&mut self, peer: &str) -> Result<()> {
        let now = Instant::now();
        while self
            .global
            .front()
            .is_some_and(|t| now.duration_since(*t).as_secs() >= 60)
        {
            self.global.pop_front();
        }
        if self.global.len() >= 12 {
            return Err(429);
        }

        if let Some((_, Some(until))) = self.failures.get(peer)
            && now < *until
        {
            return Err(429);
        }

        if self.per_ip.len() > 2048 {
            self.per_ip.retain(|_, q| {
                q.front()
                    .is_some_and(|t| now.duration_since(*t).as_secs() < 60)
            });
        }
        let bucket = self.per_ip.entry(peer.to_owned()).or_default();
        while bucket
            .front()
            .is_some_and(|t| now.duration_since(*t).as_secs() >= 60)
        {
            bucket.pop_front();
        }
        if bucket.len() >= 8 {
            return Err(429);
        }

        self.global.push_back(now);
        bucket.push_back(now);
        Ok(())
    }

    pub fn record_outcome(&mut self, peer: &str, ok: bool) {
        if ok {
            self.failures.remove(peer);
            return;
        }
        if self.failures.len() > 2048 {
            let now = Instant::now();
            self.failures
                .retain(|_, (_, until)| until.is_some_and(|u| u > now));
        }
        let entry = self.failures.entry(peer.to_owned()).or_insert((0, None));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= 10 {
            entry.1 = Some(Instant::now() + std::time::Duration::from_secs(300));
        }
    }
}

pub struct Session {
    pub since: Instant,
    pub user: String,
    pub panel: bool,
    pub platform: &'static str,
    pub peer: String,
    pub device: Value,
}

fn clean_field(v: &Value, max: usize) -> Option<String> {
    v.as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
        .map(str::to_owned)
}

pub fn sanitize_device(v: &Value) -> Value {
    let mut map = serde_json::Map::new();
    for (k, max) in [
        ("id", 64),
        ("os", 24),
        ("arch", 24),
        ("host", 64),
        ("os_user", 64),
        ("version", 24),
        ("client", 24),
    ] {
        if let Some(s) = clean_field(&v[k], max) {
            map.insert(k.to_owned(), Value::String(s));
        }
    }
    Value::Object(map)
}

pub fn device_hash(device: &Value) -> String {
    let (os, arch, host, os_user) = device_fingerprint_fields(device);
    hash(&format!("{os}|{arch}|{host}|{os_user}"))
}

impl Service {
    fn issue_remember(&self, user: &str, platform: &str, device: &Value) -> Result<String> {
        let rt = hex::encode(random::<32>());
        let rec = RememberRecord {
            format: loader_api::REMEMBER_FORMAT_VERSION,
            user: user.to_owned(),
            platform: platform.to_owned(),
            device_hash: device_hash(device),
            expires_at: now_secs().saturating_add(REMEMBER_TTL_SECS),
        };
        self.store.put_remember(&hash(&rt), &rec)?;
        Ok(rt)
    }

    pub fn authenticate(
        &mut self,
        panel: bool,
        op: &str,
        req: &Value,
        peer: &str,
    ) -> Result<Value> {
        let nick = req["nick"].as_str().unwrap_or("");
        let pass = req["password"].as_str().unwrap_or("");
        if !identifier(nick) || !(12..=128).contains(&pass.len()) {
            return Err(400);
        }
        if self.sessions.len() >= 4096 {
            return Err(429);
        }
        let idx = usize::from(panel);
        self.auth[idx].check_ip(peer)?;

        let platform = normalize_platform(
            req["platform"]
                .as_str()
                .or_else(|| req["device"]["os"].as_str()),
        );
        let device = sanitize_device(&req["device"]);
        let cur_hwid = device_hash(&device);

        if op == "register" {
            if self.store.data.users.len() >= 2048 {
                return Err(429);
            }
            if self.store.data.users.contains_key(nick) {
                self.auth[idx].record_outcome(peer, false);
                return Err(409);
            }
            let invite_code = req["invite"].as_str().unwrap_or("");
            let inv = match self.store.consume_invite(invite_code, nick) {
                Ok(inv) => inv,
                Err(code) => {
                    self.auth[idx].record_outcome(peer, false);
                    return Err(code);
                }
            };
            let mut account = Account::new(pass);
            account.role = inv.role;
            account.hwid = Some(cur_hwid);
            account.invited_by = Some(if inv.note.is_empty() {
                inv.tag
            } else {
                inv.note
            });
            let mut next = self.store.data.clone();
            next.users.insert(nick.into(), account);
            self.store.commit(next)?;
        } else {
            let db = &self.store.data;
            let found = if panel {
                (nick == db.admin.0).then_some(&db.admin.1)
            } else {
                db.users.get(nick)
            };
            if !found.unwrap_or(&db.admin.1).valid(pass) || found.is_none() {
                self.auth[idx].record_outcome(peer, false);
                return Err(401);
            }
            if !panel {
                let acc = found.unwrap();
                if acc.banned {
                    self.auth[idx].record_outcome(peer, false);
                    return Err(403);
                }
                match acc.hwid.as_deref() {
                    Some(expected) if expected != cur_hwid => {
                        self.auth[idx].record_outcome(peer, false);
                        return Err(403);
                    }
                    None => {
                        let mut next = self.store.data.clone();
                        if let Some(u) = next.users.get_mut(nick) {
                            u.hwid = Some(cur_hwid);
                        }
                        self.store.commit(next)?;
                    }
                    _ => {}
                }
            }
        }
        self.auth[idx].record_outcome(peer, true);

        if panel {
            let mut panel_keys: Vec<_> = self
                .sessions
                .iter()
                .filter(|(_, s)| s.panel)
                .map(|(k, s)| (k.clone(), s.since))
                .collect();
            panel_keys.sort_by_key(|(_, since)| *since);
            while panel_keys.len() >= 4 {
                if let Some((oldest, _)) = panel_keys.first().cloned() {
                    self.sessions.remove(&oldest);
                    panel_keys.remove(0);
                } else {
                    break;
                }
            }
        } else {
            // Single active session per user account
            self.sessions.retain(|_, s| s.panel || s.user != nick);
        }

        let token = hex::encode(random::<32>());
        self.sessions.insert(
            hash(&token),
            Session {
                since: Instant::now(),
                user: nick.into(),
                panel,
                platform,
                peer: peer.to_owned(),
                device: device.clone(),
            },
        );
        if !panel
            && req["remember"].as_bool() == Some(true)
            && req["remember_format"].as_u64()
                == Some(u64::from(loader_api::REMEMBER_FORMAT_VERSION))
        {
            let rt = self.issue_remember(nick, platform, &device)?;
            Ok(json!({"token": token, "remember_token": rt}))
        } else {
            Ok(json!({"token": token}))
        }
    }

    pub fn remember_login(&mut self, req: &Value, peer: &str) -> Result<Value> {
        let rt = req["remember_token"]
            .as_str()
            .filter(|s| valid_hex_len(s, 64))
            .ok_or(400u16)?;
        if self.sessions.len() >= 4096 {
            return Err(429);
        }
        self.auth[0].check_ip(peer)?;

        let Some(rec) = self.store.take_remember(&hash(rt))? else {
            self.auth[0].record_outcome(peer, false);
            return Err(401);
        };
        let platform = normalize_platform(
            req["platform"]
                .as_str()
                .or_else(|| req["device"]["os"].as_str()),
        );
        let device = sanitize_device(&req["device"]);
        let cur_hwid = device_hash(&device);
        let valid = rec.format == loader_api::REMEMBER_FORMAT_VERSION
            && now_secs() <= rec.expires_at
            && self
                .store
                .data
                .users
                .get(&rec.user)
                .is_some_and(|a| !a.banned && a.hwid.as_deref() == Some(cur_hwid.as_str()))
            && rec.platform == platform
            && rec.device_hash == cur_hwid;
        if !valid {
            self.auth[0].record_outcome(peer, false);
            return Err(401);
        }
        self.auth[0].record_outcome(peer, true);
        self.sessions.retain(|_, s| s.panel || s.user != rec.user);

        let token = hex::encode(random::<32>());
        self.sessions.insert(
            hash(&token),
            Session {
                since: Instant::now(),
                user: rec.user.clone(),
                panel: false,
                platform,
                peer: peer.to_owned(),
                device: device.clone(),
            },
        );
        let next_rt = self.issue_remember(&rec.user, platform, &device)?;
        Ok(json!({
            "token": token,
            "remember_token": next_rt,
            "nick": rec.user
        }))
    }
}
