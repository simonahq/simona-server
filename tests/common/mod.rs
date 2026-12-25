#![allow(dead_code)]

use loader_api::obf::hex_encode;
use serde_json::{Value, json};
use simona_server::{
    service::Service,
    store::{Account, Database, Store, random},
};
use std::path::PathBuf;

pub fn temp_store() -> (Store, PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "loader-test-{}.sqlite3",
        hex_encode(&random::<8>())
    ));
    let key = random::<32>();
    let db = Database {
        admin: ("owner".into(), Account::new("panel-password")),
        users: Default::default(),
        items: Default::default(),
        drafts: Default::default(),
    };
    (Store::open(&path, &key, Some(db)).unwrap(), path)
}

pub fn new_service() -> (Service, PathBuf) {
    let (store, path) = temp_store();
    let app = Service {
        auth: Default::default(),
        store,
        sessions: Default::default(),
    };
    (app, path)
}

pub fn panel_login(app: &mut Service) -> String {
    app.call(
        "panel",
        json!({"nick": "owner", "password": "panel-password"}),
        "",
        "127.0.0.1",
    )
    .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

pub fn make_invite(app: &mut Service, role: &str) -> String {
    let (code, _) = app.store.create_invite(role, "test", 1, None).unwrap();
    code
}

pub fn default_device() -> Value {
    json!({"os": "linux", "arch": "x86_64", "host": "devbox", "os_user": "eva"})
}
