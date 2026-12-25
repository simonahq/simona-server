use crate::{
    auth::sanitize_device,
    service::Service,
    store::{Result, hash},
};
use loader_api::{AdminRoute, ClientRoute, Route};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn agent(ua: &str) -> Value {
    let os = ["Android", "iPhone", "Windows", "Linux", "Macintosh"]
        .into_iter()
        .find(|name| ua.contains(name));
    let client = ["Loader", "Firefox", "Edg", "Chrome", "Safari"]
        .into_iter()
        .find(|name| ua.contains(&format!("{name}/")));
    let version = client
        .and_then(|name| ua.split_once(&format!("{name}/")))
        .and_then(|(_, v)| v.split_whitespace().next())
        .filter(|v| v.len() <= 24 && v.chars().all(|c| c.is_ascii_digit() || c == '.'));
    json!({"client": client, "os": os, "version": version})
}

fn merge_device(ua_device: Value, session_device: Option<&Value>, input_device: &Value) -> Value {
    let mut base = match ua_device {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    if let Some(Value::Object(m)) = session_device {
        for (k, v) in m {
            base.insert(k.clone(), v.clone());
        }
    }
    if let Value::Object(m) = sanitize_device(input_device) {
        for (k, v) in m {
            base.insert(k, v);
        }
    }
    Value::Object(base)
}

fn label(v: &Value) -> Option<&str> {
    v.as_str()
        .filter(|s| !s.is_empty() && s.len() <= 160 && !s.chars().any(char::is_control))
}

impl Service {
    pub fn dispatch(
        &mut self,
        op: &str,
        input: Value,
        token: &str,
        peer: &str,
        ua_device: Value,
    ) -> Result<Value> {
        let parsed = Route::from_op(op);
        let auth = matches!(
            parsed,
            Some(
                Route::Client(
                    ClientRoute::Login | ClientRoute::Register | ClientRoute::RememberLogin
                ) | Route::Admin(AdminRoute::Panel)
            )
        );
        let session_snapshot = self
            .sessions
            .get(&hash(token))
            .map(|s| (s.user.clone(), s.device.clone()));
        let mut actor = if matches!(
            parsed,
            Some(
                Route::Client(ClientRoute::Login | ClientRoute::Register)
                    | Route::Admin(AdminRoute::Panel)
            )
        ) {
            label(&input["nick"]).unwrap_or("unknown").to_string()
        } else {
            session_snapshot
                .as_ref()
                .map(|(u, _)| u.clone())
                .unwrap_or_default()
        };
        let subject = label(&input["name"])
            .or_else(|| label(&input["id"]))
            .or_else(|| label(&input["nick"]))
            .map(str::to_owned);
        let role = if parsed == Some(Route::Admin(AdminRoute::Grant)) {
            loader_api::role(&input["role"]).ok().map(str::to_owned)
        } else {
            None
        };
        let changes = if parsed == Some(Route::Admin(AdminRoute::Save)) {
            crate::workspace::changes(&self.store, &input)
        } else {
            Value::Null
        };
        let device = merge_device(
            ua_device,
            session_snapshot.as_ref().map(|(_, d)| d),
            &input["device"],
        );
        let result = self.call(op, input, token, peer);
        if parsed == Some(Route::Client(ClientRoute::RememberLogin))
            && let Ok(ref res) = result
            && let Some(nick) = res["nick"].as_str()
        {
            actor = nick.to_owned();
        }
        if auth
            || matches!(
                parsed,
                Some(
                    Route::Client(ClientRoute::Logout | ClientRoute::Run)
                        | Route::Admin(
                            AdminRoute::Grant
                                | AdminRoute::Ban
                                | AdminRoute::ResetPassword
                                | AdminRoute::ResetHwid
                                | AdminRoute::DeleteUser
                                | AdminRoute::InviteCreate
                                | AdminRoute::InviteRevoke
                                | AdminRoute::Publish
                                | AdminRoute::Unit
                                | AdminRoute::Remove
                                | AdminRoute::Save
                                | AdminRoute::Discard
                                | AdminRoute::Release
                                | AdminRoute::ClientRelease
                        )
                )
            )
            || result.as_ref().is_err_and(|e| *e == 403)
        {
            let status = result.as_ref().err().copied().unwrap_or(200);
            let at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| 500u16)?
                .as_secs();
            let record = json!({
                "at": at,
                "actor": actor,
                "action": if op.len() <= 32 { op } else { "unknown" },
                "status": status,
                "peer": peer,
                "device": device,
                "subject": subject,
                "role": role,
                "changes": changes
            });
            if self.store.log(&record).is_err() {
                eprintln!("Audit write failed");
            }
        }
        result
    }
}
