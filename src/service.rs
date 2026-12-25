use crate::auth::AuthBudget;
use crate::{
    catalog::{self, Unit, product, role, validate_unit},
    store::*,
};
use loader_api::{AdminRoute, ClientRoute, Route, SESSION_TTL_SECS, valid_hex_len};
use serde_json::{Value, json};
use std::collections::HashMap;

pub struct Service {
    pub auth: [AuthBudget; 2],
    pub store: Store,
    pub sessions: HashMap<String, crate::auth::Session>,
}

impl Service {
    pub fn session_for(&mut self, token: &str, peer: &str) -> Result<(String, bool, &'static str)> {
        self.sessions
            .retain(|_, s| s.since.elapsed().as_secs() < SESSION_TTL_SECS);
        let key = hash(token);
        let s = self.sessions.get(&key).ok_or(401u16)?;
        if s.peer != peer {
            return Err(401);
        }
        if !s.panel
            && self
                .store
                .data
                .users
                .get(&s.user)
                .is_none_or(|a| a.banned)
        {
            self.sessions.remove(&key);
            return Err(403);
        }
        Ok((s.user.clone(), s.panel, s.platform))
    }

    pub fn call(&mut self, op: &str, req: Value, token: &str, peer: &str) -> Result<Value> {
        self.sessions
            .retain(|_, s| s.since.elapsed().as_secs() < SESSION_TTL_SECS);
        let route = Route::from_op(op).ok_or(403u16)?;

        match route {
            Route::Client(ClientRoute::Login | ClientRoute::Register)
            | Route::Admin(AdminRoute::Panel) => {
                return self.authenticate(route == Route::Admin(AdminRoute::Panel), op, &req, peer);
            }
            Route::Client(ClientRoute::RememberLogin) => {
                return self.remember_login(&req, peer);
            }
            Route::Client(ClientRoute::ClientUpdate) => {
                let platform = req["platform"].as_str().unwrap_or("");
                if !matches!(platform, "linux" | "windows") {
                    return Ok(json!({"available": false}));
                }
                let Some(rel) = self.store.get_client_release(platform)? else {
                    return Ok(json!({"available": false}));
                };
                let blob = rel["blob"].as_str().ok_or(500u16)?;
                let sha256 = rel["sha256"].as_str().ok_or(500u16)?;
                let tok = self.store.update_token(platform, blob, sha256);
                return Ok(json!({
                    "available": true,
                    "update": {
                        "version": rel["version"],
                        "sha256": sha256,
                        "size": rel["size"],
                        "url": format!("/update/{platform}/{blob}?k={tok}")
                    }
                }));
            }
            _ => {}
        }

        let key = hash(token);
        let session = self.sessions.get(&key).ok_or(401u16)?;
        if session.peer != peer {
            return Err(401);
        }
        let user = session.user.clone();
        let panel = session.panel;
        let platform = session.platform;
        if !panel
            && self
                .store
                .data
                .users
                .get(&user)
                .is_none_or(|a| a.banned)
        {
            self.sessions.remove(&key);
            return Err(403);
        }

        match route {
            Route::Client(ClientRoute::Logout) => {
                if let Some(rt) = req["remember_token"]
                    .as_str()
                    .filter(|s| valid_hex_len(s, 64))
                {
                    let _ = self.store.delete_remember(&hash(rt));
                }
                self.sessions.remove(&key);
                return Ok(json!({}));
            }
            Route::Client(ClientRoute::Subscribe) => {
                return Ok(json!({"panel": panel}));
            }
            Route::Client(ClientRoute::Catalog) if !panel => {
                let mut res = catalog::visible(&self.store.data, &user, platform)?;
                res["portal_path"] =
                    json!(format!("/u/{}/{}", user, self.store.portal_token(&user)));
                return Ok(res);
            }
            Route::Client(ClientRoute::Run) if !panel => {
                let id = req["id"].as_str().ok_or(400u16)?;
                return catalog::prepare_run(&self.store.data, &user, platform, id);
            }
            Route::Client(ClientRoute::Scripts) if !panel => {
                let id = req["id"].as_str().ok_or(400u16)?;
                return catalog::scripts(&self.store, &user, id);
            }
            _ => {}
        }

        let Route::Admin(admin_op) = route else {
            return Err(403);
        };
        if !panel {
            return Err(403);
        }
        self.exec_admin(admin_op, req)
    }

    /// Unified admin execution path shared by both the CLI and the optional web panel.
    pub fn exec_admin(&mut self, admin_op: AdminRoute, mut req: Value) -> Result<Value> {
        let nick = req["nick"].as_str().unwrap_or("");
        match admin_op {
            AdminRoute::Save
            | AdminRoute::Workspace
            | AdminRoute::Discard
            | AdminRoute::Release => {
                return crate::workspace::handle(&mut self.store, admin_op.as_str(), &req);
            }
            AdminRoute::UploadInit => {
                let size = req["size"].as_u64().ok_or(400u16)?;
                let text = req["text"].as_bool().unwrap_or(false);
                return self.store.upload_init(size, text);
            }
            AdminRoute::UploadFinish => {
                let id = req["id"].as_str().ok_or(400u16)?;
                return self.store.upload_finish(id);
            }
            AdminRoute::BlobText => {
                let id = req["blob"].as_str().ok_or(400u16)?;
                let text = self.store.read_blob_text(id)?;
                return Ok(json!({"text": text}));
            }
            AdminRoute::Logs => return self.store.events(),
            AdminRoute::Users => {
                let db = &self.store.data;
                let products: Vec<_> = db
                    .items
                    .values()
                    .map(|item| {
                        let files: Vec<_> = item["files"]
                            .as_object()
                            .map(|m| m.keys().cloned().collect())
                            .unwrap_or_default();
                        json!({
                            "id": item["id"],
                            "title": item["title"],
                            "files": files,
                            "role": item["role"],
                            "unit": item["unit"],
                            "units": item["units"],
                            "hash": item["hash"]
                        })
                    })
                    .collect();
                return Ok(json!({
                    "drafts": db.drafts.iter().map(|(name, v)| json!({
                        "name": name,
                        "revision": v["revision"],
                        "count": v["files"].as_object().map(|f| f.len())
                    })).collect::<Vec<_>>(),
                    "roles":loader_api::Role::ALL.map(loader_api::Role::as_str),
                    "limits":{"file":loader_api::MAX_BLOB_SIZE,"chunk":loader_api::CHUNK_SIZE,"inline_edit":loader_api::MAX_TEXT_INLINE},
                    "users": db.users.iter().map(|(n, a)| {
                        let portal = format!("/u/{n}/{}", self.store.portal_token(n));
                        json!([n, a.role, a.banned, a.hwid.is_some(), a.invited_by, portal])
                    }).collect::<Vec<_>>(),
                    "products": products
                }));
            }
            AdminRoute::Unit => {
                let id = req["id"].as_str().ok_or(400u16)?;
                let item = self.store.data.items.get(id).ok_or(404u16)?;
                if item["hash"] != req["hash"] {
                    return Err(409);
                }
                let os = req["os"].as_str().unwrap_or("all");
                let spec: Unit = if req["unit"].is_object() {
                    serde_json::from_value(req["unit"].clone()).map_err(|_| 400u16)?
                } else {
                    Unit {
                        kind: req["kind"].as_str().unwrap_or("exec").to_owned(),
                        entry: req["entry"].as_str().ok_or(400u16)?.to_owned(),
                        args: req["args"]
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|v| v.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default(),
                        command: req["command"].as_str().map(str::to_owned),
                        cleanup: req["cleanup"].as_str().unwrap_or("after_exit").to_owned(),
                        memexec: req["memexec"].as_bool().unwrap_or(true),
                    }
                };
                validate_unit(&serde_json::to_string(&spec).map_err(|_| 400u16)?)?;
                let updated = catalog::set_unit(item, os, spec)?;
                let mut next = self.store.data.clone();
                next.items.insert(id.into(), updated);
                self.store.commit(next)?;
            }
            AdminRoute::Grant => {
                let mut next = self.store.data.clone();
                next.users.get_mut(nick).ok_or(404u16)?.role = role(&req["role"])?.into();
                self.store.commit(next)?;
            }
            AdminRoute::Ban => {
                let banned = req["banned"].as_bool().ok_or(400u16)?;
                let mut next = self.store.data.clone();
                next.users.get_mut(nick).ok_or(404u16)?.banned = banned;
                self.store.commit(next)?;
                if banned {
                    self.sessions.retain(|_, s| s.panel || s.user != nick);
                    self.store.revoke_user_remember(nick)?;
                }
            }
            AdminRoute::ResetPassword => {
                let pass = req["password"].as_str().unwrap_or("");
                if !(12..=128).contains(&pass.len()) {
                    return Err(400);
                }
                let mut next = self.store.data.clone();
                next.users.get_mut(nick).ok_or(404u16)?.set_password(pass);
                self.store.commit(next)?;
                self.sessions.retain(|_, s| s.panel || s.user != nick);
                self.store.revoke_user_remember(nick)?;
            }
            AdminRoute::ResetHwid => {
                let mut next = self.store.data.clone();
                next.users.get_mut(nick).ok_or(404u16)?.hwid = None;
                self.store.commit(next)?;
                self.sessions.retain(|_, s| s.panel || s.user != nick);
                self.store.revoke_user_remember(nick)?;
            }
            AdminRoute::DeleteUser => {
                let mut next = self.store.data.clone();
                next.users.remove(nick).ok_or(404u16)?;
                self.store.commit(next)?;
                self.sessions.retain(|_, s| s.panel || s.user != nick);
                self.store.revoke_user_remember(nick)?;
            }
            AdminRoute::Invites => {
                return Ok(json!({"invites": self.store.list_invites()?}));
            }
            AdminRoute::InviteCreate => {
                let r = role(&req["role"])?;
                let note = req["note"].as_str().unwrap_or("");
                let max_uses = req["max_uses"].as_u64().unwrap_or(1).clamp(1, 100) as u32;
                let ttl_secs = req["ttl_hours"]
                    .as_u64()
                    .filter(|&h| h > 0)
                    .map(|h| h.min(24 * 365) * 3600);
                let (code, rec) = self.store.create_invite(r, note, max_uses, ttl_secs)?;
                return Ok(json!({"code": code, "invite": rec}));
            }
            AdminRoute::InviteRevoke => {
                let tag = req["tag"].as_str().ok_or(400u16)?;
                self.store.revoke_invite(tag)?;
            }
            AdminRoute::Publish => {
                let mut item = product(&mut self.store, req["files"].take())?;
                let item_id = item["id"].as_str().ok_or(400u16)?.to_owned();
                if req.get("id").is_some() && req["id"] != item["id"] {
                    return Err(400);
                }
                if item["units"].is_null()
                    && item["unit"].is_null()
                    && let Some(prev) = self.store.data.items.get(&item_id)
                {
                    if let Some(u) = prev.get("unit").filter(|v| !v.is_null())
                        && let Ok(spec) = serde_json::from_value::<Unit>(u.clone())
                        && let Ok(updated) = catalog::set_unit(&item, "all", spec)
                    {
                        item = updated;
                    }
                    if let Some(units) = prev["units"].as_object() {
                        for (os, u) in units {
                            if let Ok(spec) = serde_json::from_value::<Unit>(u.clone())
                                && let Ok(updated) = catalog::set_unit(&item, os, spec)
                            {
                                item = updated;
                            }
                        }
                    }
                }
                let mut next = self.store.data.clone();
                if next.items.len() >= 256 && !next.items.contains_key(&item_id) {
                    return Err(413);
                }
                next.items.insert(item_id, item);
                self.store.commit(next)?;
            }
            AdminRoute::Remove => {
                let mut next = self.store.data.clone();
                next.items
                    .remove(req["id"].as_str().ok_or(400u16)?)
                    .ok_or(404u16)?;
                self.store.commit(next)?;
            }
            AdminRoute::ClientReleases => {
                return Ok(json!({"releases": self.store.list_client_releases()?}));
            }
            AdminRoute::ClientRelease => {
                let platform = req["platform"].as_str().ok_or(400u16)?;
                let version = req["version"].as_str().ok_or(400u16)?;
                let blob = req["blob"].as_str().ok_or(400u16)?;
                let rec = self.store.set_client_release(platform, version, blob)?;
                return Ok(rec);
            }
            AdminRoute::Panel | AdminRoute::UploadChunk => return Err(403),
        }
        Ok(json!({}))
    }
}
