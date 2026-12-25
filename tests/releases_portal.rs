mod common;

use common::{default_device, make_invite, new_service, panel_login};
use serde_json::json;
use simona_server::portal::render_user_page;
use std::fs;

#[test]
fn client_release_and_update_token_flow() {
    let (mut app, path) = new_service();
    let panel = panel_login(&mut app);

    let empty = app
        .call("client_update", json!({"platform": "linux"}), "", "127.0.0.1")
        .unwrap();
    assert_eq!(empty["available"], false);

    let payload = b"\x7fELF-mock-binary-payload";
    let init = app
        .call(
            "upload_init",
            json!({"size": payload.len(), "text": false}),
            &panel,
            "127.0.0.1",
        )
        .unwrap();
    let blob_id = init["id"].as_str().unwrap().to_owned();
    app.store.upload_chunk(&blob_id, 0, payload).unwrap();
    app.call("upload_finish", json!({"id": blob_id}), &panel, "127.0.0.1")
        .unwrap();

    let rel = app
        .call(
            "client_release",
            json!({"platform": "linux", "version": "0.2.0", "blob": blob_id}),
            &panel,
            "127.0.0.1",
        )
        .unwrap();
    let sha = rel["sha256"].as_str().unwrap();
    assert_eq!(sha.len(), 64);

    let upd = app
        .call("client_update", json!({"platform": "linux"}), "", "127.0.0.1")
        .unwrap();
    assert_eq!(upd["available"], true);
    assert_eq!(upd["update"]["version"], "0.2.0");
    assert_eq!(upd["update"]["sha256"], sha);
    let url = upd["update"]["url"].as_str().unwrap();
    let tok = url.split("?k=").nth(1).unwrap();
    assert!(app.store.verify_update_token("linux", &blob_id, sha, tok));
    assert!(!app.store.verify_update_token("linux", &blob_id, sha, "bad"));

    let list = app
        .call("client_releases", json!({}), &panel, "127.0.0.1")
        .unwrap();
    assert_eq!(list["releases"].as_array().unwrap().len(), 1);

    // Unrelated DB commit (which runs gc_blobs) must never delete active client release blobs.
    let next = app.store.data.clone();
    app.store.commit(next).unwrap();
    assert_eq!(app.store.blob_chunks_count(&blob_id).unwrap(), 1);

    drop(app);
    fs::remove_file(path).unwrap();
}

#[test]
fn user_portal_renders_readonly_stats_and_rejects_bad_token() {
    let (mut app, path) = new_service();
    let panel = panel_login(&mut app);
    let invite = make_invite(&mut app, "curtain");
    let tok = app
        .call(
            "register",
            json!({
                "nick": "simona",
                "password": "strong-password-123",
                "invite": invite,
                "platform": "linux",
                "device": default_device()
            }),
            "",
            "127.0.0.1",
        )
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();

    app.call(
        "publish",
        json!({
            "files": {
                "product.json": r#"{"id":"alpha","title":"Alpha <Tool>","role":"cue","mode":"run"}"#,
                "run.sh": "#!/bin/sh\necho hi\n",
                "unit.linux.json": r#"{"kind":"exec","entry":"run.sh"}"#
            }
        }),
        &panel,
        "127.0.0.1",
    )
    .unwrap();

    // Launch product twice via dispatch so audit log records runs
    app.dispatch("run", json!({"id": "alpha"}), &tok, "127.0.0.1", json!({}))
        .unwrap();
    app.dispatch("run", json!({"id": "alpha"}), &tok, "127.0.0.1", json!({}))
        .unwrap();

    // Admin users endpoint exposes portal_path
    let users = app.call("users", json!({}), &panel, "127.0.0.1").unwrap();
    let row = users["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r[0] == "simona")
        .unwrap();
    let portal_path = row[5].as_str().unwrap();
    let portal_tok = portal_path.strip_prefix("/u/simona/").unwrap();
    assert_eq!(portal_tok.len(), 24);

    // Invalid token or unknown user returns 404
    assert_eq!(render_user_page(&app.store, "simona", "bad-token"), Err(404));
    assert_eq!(render_user_page(&app.store, "ghost", portal_tok), Err(404));

    // Valid token renders escaped HTML with user stats and no mutation forms
    let html = render_user_page(&app.store, "simona", portal_tok).unwrap();
    assert!(html.contains("simona"));
    assert!(html.contains("CURTAIN"));
    assert!(html.contains("Alpha &lt;Tool&gt;"));
    assert!(html.contains("2 runs"));
    assert!(!html.contains("<form"));
    assert!(!html.contains("reset_password"));
    assert!(!html.contains("reset_hwid"));

    drop(app);
    fs::remove_file(path).unwrap();
}
