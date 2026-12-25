mod common;

use common::{default_device, make_invite, new_service, panel_login};
use serde_json::json;
use simona_server::auth::AuthBudget;
use std::fs;

#[test]
fn separate_panel_rate_budget() {
    let mut limits: [AuthBudget; 2] = Default::default();
    for _ in 0..8 {
        limits[0].check_ip("10.0.0.1").unwrap();
    }
    assert_eq!(limits[0].check_ip("10.0.0.1"), Err(429));
    // Another IP has its own per-IP bucket while global limit (<12) permits
    assert!(limits[0].check_ip("10.0.0.2").is_ok());
    assert!(limits[1].check_ip("10.0.0.1").is_ok());
}

#[test]
fn remember_token_rotation_binding_and_logout() {
    let (mut app, path) = new_service();
    let invite = make_invite(&mut app, "cue");
    let device = default_device();
    let reg = app
        .call(
            "register",
            json!({
                "nick": "reader",
                "password": "unique-password",
                "invite": invite,
                "remember": true,
                "remember_format": loader_api::REMEMBER_FORMAT_VERSION,
                "platform": "linux",
                "device": device
            }),
            "",
            "127.0.0.1",
        )
        .unwrap();
    let rt1 = reg["remember_token"].as_str().unwrap().to_owned();
    assert_eq!(rt1.len(), 64);

    // Tokens stored by the retired client crypto format are rejected.
    let old_token = "c".repeat(64);
    app.store
        .put_remember(
            &simona_server::store::hash(&old_token),
            &simona_server::store::RememberRecord {
                format: 0,
                user: "reader".into(),
                platform: "linux".into(),
                device_hash: simona_server::auth::device_hash(&device),
                expires_at: simona_server::store::now_secs() + 1000,
            },
        )
        .unwrap();
    assert_eq!(
        app.call(
            "remember_login",
            json!({"remember_token": old_token, "platform": "linux", "device": device}),
            "",
            "127.0.0.1"
        ),
        Err(401)
    );

    // Wrong device fingerprint must reject and consume the token
    assert_eq!(
        app.call(
            "remember_login",
            json!({
                "remember_token": rt1,
                "platform": "linux",
                "device": {"os": "linux", "arch": "x86_64", "host": "other-box", "os_user": "eva"}
            }),
            "",
            "127.0.0.1"
        ),
        Err(401)
    );

    // Re-issue on login
    let login = app
        .call(
            "login",
            json!({
                "nick": "reader",
                "password": "unique-password",
                "remember": true,
                "remember_format": loader_api::REMEMBER_FORMAT_VERSION,
                "platform": "linux",
                "device": device
            }),
            "",
            "127.0.0.1",
        )
        .unwrap();
    let rt2 = login["remember_token"].as_str().unwrap().to_owned();

    // Valid remember_login rotates token
    let auto = app
        .call(
            "remember_login",
            json!({"remember_token": rt2, "platform": "linux", "device": device}),
            "",
            "127.0.0.1",
        )
        .unwrap();
    let tok = auto["token"].as_str().unwrap().to_owned();
    let rt3 = auto["remember_token"].as_str().unwrap().to_owned();
    assert_ne!(rt2, rt3);
    assert_eq!(auto["nick"], "reader");

    // Old token rt2 is single-use and must fail now
    assert_eq!(
        app.call(
            "remember_login",
            json!({"remember_token": rt2, "platform": "linux", "device": device}),
            "",
            "127.0.0.1"
        ),
        Err(401)
    );

    // Logout revokes current remember_token
    app.call("logout", json!({"remember_token": rt3}), &tok, "127.0.0.1")
        .unwrap();
    assert_eq!(
        app.call(
            "remember_login",
            json!({"remember_token": rt3, "platform": "linux", "device": device}),
            "",
            "127.0.0.1"
        ),
        Err(401)
    );

    fs::remove_file(path).unwrap();
}

#[test]
fn old_clients_cannot_create_new_remember_tokens() {
    let (mut app, path) = new_service();
    let invite = make_invite(&mut app, "cue");
    let response = app
        .call(
            "register",
            json!({"nick":"reader","password":"unique-password","invite":invite,"remember":true}),
            "",
            "127.0.0.1",
        )
        .unwrap();
    assert!(response.get("remember_token").is_none());
    drop(app);
    fs::remove_file(path).unwrap();
}

#[test]
fn invites_hwid_lock_and_single_session() {
    let (mut app, path) = new_service();
    let panel = panel_login(&mut app);

    let dev_a = json!({"os": "linux", "arch": "x86_64", "host": "pc-a", "os_user": "eva"});
    let dev_b = json!({"os": "linux", "arch": "x86_64", "host": "pc-b", "os_user": "other"});

    // Registration without invite or with invalid invite is rejected
    assert_eq!(
        app.call(
            "register",
            json!({"nick": "alice", "password": "strong-password-1", "device": dev_a}),
            "",
            "127.0.0.1",
        ),
        Err(403)
    );
    assert_eq!(
        app.call(
            "register",
            json!({"nick": "alice", "password": "strong-password-1", "invite": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF", "device": dev_a}),
            "",
            "127.0.0.1",
        ),
        Err(403)
    );

    // Create a single-use encore invite via admin route
    let created = app
        .call(
            "invite_create",
            json!({"role": "encore", "note": "for alice", "max_uses": 1}),
            &panel,
            "127.0.0.1",
        )
        .unwrap();
    let code = created["code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 29);

    // Register with valid invite -> gets encore role and binds HWID to dev_a
    let reg = app
        .call(
            "register",
            json!({"nick": "alice", "password": "strong-password-1", "invite": code, "platform": "linux", "device": dev_a}),
            "",
            "127.0.0.1",
        )
        .unwrap();
    let tok1 = reg["token"].as_str().unwrap().to_owned();
    let cat = app.call("catalog", json!({}), &tok1, "127.0.0.1").unwrap();
    assert_eq!(cat["role"], "encore");

    // Exhausted invite cannot be reused
    assert_eq!(
        app.call(
            "register",
            json!({"nick": "bob", "password": "strong-password-2", "invite": code, "platform": "linux", "device": dev_b}),
            "",
            "127.0.0.1",
        ),
        Err(403)
    );

    // Login from another device is blocked by HWID lock
    assert_eq!(
        app.call(
            "login",
            json!({"nick": "alice", "password": "strong-password-1", "platform": "linux", "device": dev_b}),
            "",
            "127.0.0.1",
        ),
        Err(403)
    );

    // Second login from same device succeeds and evicts the first session
    let login2 = app
        .call(
            "login",
            json!({"nick": "alice", "password": "strong-password-1", "platform": "linux", "device": dev_a}),
            "",
            "127.0.0.1",
        )
        .unwrap();
    let tok2 = login2["token"].as_str().unwrap().to_owned();
    assert_eq!(app.call("catalog", json!({}), &tok1, "127.0.0.1"), Err(401));
    assert!(app.call("catalog", json!({}), &tok2, "127.0.0.1").is_ok());

    // Admin resets HWID -> dev_b can now log in and bind
    app.call("reset_hwid", json!({"nick": "alice"}), &panel, "127.0.0.1")
        .unwrap();
    assert!(
        app.call(
            "login",
            json!({"nick": "alice", "password": "strong-password-1", "platform": "linux", "device": dev_b}),
            "",
            "127.0.0.1",
        )
        .is_ok()
    );

    drop(app);
    fs::remove_file(path).unwrap();
}
