mod common;

use common::{default_device, make_invite, new_service, panel_login};
use serde_json::json;
use std::fs;

#[test]
fn admin_can_ban_reset_password_and_delete_user() {
    let (mut app, path) = new_service();
    let device = default_device();
    let panel = panel_login(&mut app);

    let invite = make_invite(&mut app, "cue");
    let reg = app
        .call(
            "register",
            json!({
                "nick": "target",
                "password": "initial-password-123",
                "invite": invite,
                "platform": "linux",
                "device": device
            }),
            "",
            "127.0.0.1",
        )
        .unwrap();
    let tok = reg["token"].as_str().unwrap().to_owned();

    // Ban immediately revokes session and blocks login
    app.call("ban", json!({"nick": "target", "banned": true}), &panel, "127.0.0.1")
        .unwrap();
    assert_eq!(app.call("catalog", json!({}), &tok, "127.0.0.1"), Err(401));
    assert_eq!(
        app.call(
            "login",
            json!({"nick": "target", "password": "initial-password-123", "platform": "linux", "device": device}),
            "",
            "127.0.0.1"
        ),
        Err(403)
    );

    // Unban restores login
    app.call("ban", json!({"nick": "target", "banned": false}), &panel, "127.0.0.1")
        .unwrap();
    let relogin = app
        .call(
            "login",
            json!({"nick": "target", "password": "initial-password-123", "platform": "linux", "device": device}),
            "",
            "127.0.0.1",
        )
        .unwrap();
    let tok2 = relogin["token"].as_str().unwrap().to_owned();

    // Password reset invalidates old session and old password
    app.call(
        "reset_password",
        json!({"nick": "target", "password": "brand-new-password-456"}),
        &panel,
        "127.0.0.1",
    )
    .unwrap();
    assert_eq!(app.call("catalog", json!({}), &tok2, "127.0.0.1"), Err(401));
    assert_eq!(
        app.call(
            "login",
            json!({"nick": "target", "password": "initial-password-123", "platform": "linux", "device": device}),
            "",
            "127.0.0.1"
        ),
        Err(401)
    );
    assert!(
        app.call(
            "login",
            json!({"nick": "target", "password": "brand-new-password-456", "platform": "linux", "device": device}),
            "",
            "127.0.0.1"
        )
        .is_ok()
    );

    // Delete user removes account and blocks future login
    app.call("delete_user", json!({"nick": "target"}), &panel, "127.0.0.1")
        .unwrap();
    assert_eq!(
        app.call(
            "login",
            json!({"nick": "target", "password": "brand-new-password-456", "platform": "linux", "device": device}),
            "",
            "127.0.0.1"
        ),
        Err(401)
    );
    fs::remove_file(path).unwrap();
}
