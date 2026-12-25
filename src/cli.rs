use crate::{
    http,
    service::Service,
    store::{Account, Database, Store, random},
};
use loader_api::{AdminRoute, identifier};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Error, Result},
    path::Path,
    sync::{Arc, Mutex},
};

const USAGE: &str = "\
Simona Server — backend + optional web panel over unified CLI

Usage:
  simona-server [serve] [--panel | --no-panel]
  simona-server init <OWNER_NICK>              (reads password from stdin)
  simona-server set-owner <NICK>               (reads password from stdin)
  simona-server pubkey                         (print server Ed25519 public key)
  simona-server users
  simona-server grant <NICK> <ROLE>
  simona-server ban <NICK>
  simona-server unban <NICK>
  simona-server reset-hwid <NICK>
  simona-server reset-password <NICK>          (reads password from stdin)
  simona-server delete-user <NICK>
  simona-server invites
  simona-server invite-create <ROLE> [MAX_USES] [TTL_HOURS] [NOTE]
  simona-server invite-revoke <TAG>
  simona-server products
  simona-server remove-product <ID>
  simona-server releases
";

fn read_password_stdin() -> Result<String> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let pass = line.trim_end_matches(['\n', '\r']).to_owned();
    if !(12..=128).contains(&pass.len()) {
        return Err(Error::other("Password must be 12–128 bytes."));
    }
    Ok(pass)
}

fn open_service(path: &Path, keyfile: &Path) -> Result<Service> {
    let key = fs::read(keyfile).map_err(|_| {
        Error::other("Server not initialized. Run: simona-server init <OWNER_NICK>")
    })?;
    let store = Store::open(path, &key, None).map_err(|_| {
        Error::other("Cannot open the encrypted database. Check state/key and backup.")
    })?;
    Ok(Service {
        auth: Default::default(),
        store,
        sessions: Default::default(),
    })
}

fn exec_cli_admin(service: &mut Service, route: AdminRoute, payload: Value) -> Result<Value> {
    service
        .exec_admin(route, payload)
        .map_err(|code| Error::other(format!("Operation failed (status {code})")))
}

fn init_db(path: &Path, keyfile: &Path, nick: String) -> Result<()> {
    if !identifier(&nick) {
        return Err(Error::other(
            "Use 3–32 letters (A–Z, a–z), digits, underscores or hyphens.",
        ));
    }
    if keyfile.try_exists()? || path.try_exists()? {
        return Err(Error::other("Already initialized."));
    }
    let pass = read_password_stdin()?;
    let key = random::<32>();
    fs::write(keyfile, key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(keyfile, fs::Permissions::from_mode(0o600))?;
    }
    Store::open(
        path,
        &key,
        Some(Database {
            admin: (nick, Account::new(&pass)),
            users: Default::default(),
            items: Default::default(),
            drafts: Default::default(),
        }),
    )
    .map_err(|_| Error::other("Could not create the database."))?;
    println!("Server initialized.");
    Ok(())
}

fn resolve_panel_flag(args: &[String]) -> bool {
    if args.iter().any(|a| a == "--no-panel") {
        return false;
    }
    if args.iter().any(|a| a == "--panel") {
        return true;
    }
    match std::env::var("SIMONA_PANEL").as_deref() {
        Ok("0" | "false" | "off") => false,
        Ok("1" | "true" | "on") => true,
        _ => cfg!(feature = "panel"),
    }
}

pub async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("-h" | "--help" | "help")) {
        print!("{USAGE}");
        return Ok(());
    }

    let dir = Path::new("state");
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let _lock = fs::File::create(dir.join("lock"))?;
    _lock.try_lock().map_err(|e| {
        Error::other(format!(
            "Unable to lock state. Stop the running server before CLI mutations: {e}"
        ))
    })?;

    let legacy_path = dir.join("loader.sqlite3");
    let path = dir.join("simona.sqlite3");
    if !path.exists() && legacy_path.exists() {
        fs::rename(&legacy_path, &path)?;
    }
    let keyfile = dir.join("key");

    let cmd = args.first().map(String::as_str);
    match cmd {
        None | Some("serve") | Some("--panel") | Some("--no-panel") => {
            let service = open_service(&path, &keyfile)?;
            let panel_enabled = resolve_panel_flag(&args);
            let state = Arc::new(Mutex::new(service));
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut terminate = signal(SignalKind::terminate())?;
                let mut interrupt = signal(SignalKind::interrupt())?;
                tokio::select! {
                    result = http::serve(state, panel_enabled) => result,
                    _ = terminate.recv() => Ok(()),
                    _ = interrupt.recv() => Ok(()),
                }
            }
            #[cfg(not(unix))]
            {
                http::serve(state, panel_enabled).await
            }
        }
        Some("init") => {
            let nick = args
                .get(1)
                .cloned()
                .ok_or_else(|| Error::other("Usage: simona-server init <OWNER_NICK>"))?;
            init_db(&path, &keyfile, nick)
        }
        Some("set-owner") => {
            let nick = args
                .get(1)
                .cloned()
                .ok_or_else(|| Error::other("Usage: simona-server set-owner <NICK>"))?;
            if !identifier(&nick) {
                return Err(Error::other(
                    "Use 3–32 letters (A–Z, a–z), digits, underscores or hyphens.",
                ));
            }
            let pass = read_password_stdin()?;
            let mut service = open_service(&path, &keyfile)?;
            service
                .store
                .set_owner(nick, Account::new(&pass))
                .map_err(|_| Error::other("Could not update owner credentials."))?;
            println!("Owner updated.");
            Ok(())
        }
        Some("pubkey") => {
            let service = open_service(&path, &keyfile)?;
            println!("{}", service.store.signing_public_key_hex());
            Ok(())
        }
        Some("users") => {
            let mut service = open_service(&path, &keyfile)?;
            let res = exec_cli_admin(&mut service, AdminRoute::Users, json!({}))?;
            println!("{}", serde_json::to_string_pretty(&res["users"]).unwrap_or_default());
            Ok(())
        }
        Some("grant") => {
            let nick = args.get(1).ok_or_else(|| Error::other("Usage: simona-server grant <NICK> <ROLE>"))?;
            let role = args.get(2).ok_or_else(|| Error::other("Usage: simona-server grant <NICK> <ROLE>"))?;
            let mut service = open_service(&path, &keyfile)?;
            exec_cli_admin(&mut service, AdminRoute::Grant, json!({"nick": nick, "role": role}))?;
            println!("Updated role for {nick} -> {role}.");
            Ok(())
        }
        Some("ban") | Some("unban") => {
            let banned = cmd == Some("ban");
            let nick = args.get(1).ok_or_else(|| Error::other("Usage: simona-server ban|unban <NICK>"))?;
            let mut service = open_service(&path, &keyfile)?;
            exec_cli_admin(&mut service, AdminRoute::Ban, json!({"nick": nick, "banned": banned}))?;
            println!("{} {nick}.", if banned { "Banned" } else { "Unbanned" });
            Ok(())
        }
        Some("reset-hwid") => {
            let nick = args.get(1).ok_or_else(|| Error::other("Usage: simona-server reset-hwid <NICK>"))?;
            let mut service = open_service(&path, &keyfile)?;
            exec_cli_admin(&mut service, AdminRoute::ResetHwid, json!({"nick": nick}))?;
            println!("Reset HWID for {nick}.");
            Ok(())
        }
        Some("reset-password") => {
            let nick = args.get(1).ok_or_else(|| Error::other("Usage: simona-server reset-password <NICK>"))?;
            let pass = read_password_stdin()?;
            let mut service = open_service(&path, &keyfile)?;
            exec_cli_admin(&mut service, AdminRoute::ResetPassword, json!({"nick": nick, "password": pass}))?;
            println!("Password updated for {nick}.");
            Ok(())
        }
        Some("delete-user") => {
            let nick = args.get(1).ok_or_else(|| Error::other("Usage: simona-server delete-user <NICK>"))?;
            let mut service = open_service(&path, &keyfile)?;
            exec_cli_admin(&mut service, AdminRoute::DeleteUser, json!({"nick": nick}))?;
            println!("Deleted {nick}.");
            Ok(())
        }
        Some("invites") => {
            let mut service = open_service(&path, &keyfile)?;
            let res = exec_cli_admin(&mut service, AdminRoute::Invites, json!({}))?;
            println!("{}", serde_json::to_string_pretty(&res["invites"]).unwrap_or_default());
            Ok(())
        }
        Some("invite-create") => {
            let role = args.get(1).ok_or_else(|| Error::other("Usage: simona-server invite-create <ROLE> [MAX_USES] [TTL_HOURS] [NOTE]"))?;
            let max_uses: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
            let ttl_hours: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(0);
            let note = args.get(4).cloned().unwrap_or_default();
            let mut service = open_service(&path, &keyfile)?;
            let res = exec_cli_admin(
                &mut service,
                AdminRoute::InviteCreate,
                json!({
                    "role": role,
                    "max_uses": max_uses,
                    "ttl_hours": if ttl_hours > 0 { Value::from(ttl_hours) } else { Value::Null },
                    "note": note,
                }),
            )?;
            println!("{}", res["code"].as_str().unwrap_or_default());
            Ok(())
        }
        Some("invite-revoke") => {
            let tag = args.get(1).ok_or_else(|| Error::other("Usage: simona-server invite-revoke <TAG>"))?;
            let mut service = open_service(&path, &keyfile)?;
            exec_cli_admin(&mut service, AdminRoute::InviteRevoke, json!({"tag": tag}))?;
            println!("Revoked invite {tag}.");
            Ok(())
        }
        Some("products") => {
            let mut service = open_service(&path, &keyfile)?;
            let res = exec_cli_admin(&mut service, AdminRoute::Users, json!({}))?;
            println!("{}", serde_json::to_string_pretty(&res["products"]).unwrap_or_default());
            Ok(())
        }
        Some("remove-product") => {
            let id = args.get(1).ok_or_else(|| Error::other("Usage: simona-server remove-product <ID>"))?;
            let mut service = open_service(&path, &keyfile)?;
            exec_cli_admin(&mut service, AdminRoute::Remove, json!({"id": id}))?;
            println!("Removed product {id}.");
            Ok(())
        }
        Some("releases") => {
            let mut service = open_service(&path, &keyfile)?;
            let res = exec_cli_admin(&mut service, AdminRoute::ClientReleases, json!({}))?;
            println!("{}", serde_json::to_string_pretty(&res["releases"]).unwrap_or_default());
            Ok(())
        }
        Some(other) => {
            // Backwards-compatible shorthand: `simona-server <owner_nick>` when not initialized
            if !keyfile.try_exists()? && !path.try_exists()? && identifier(other) {
                return init_db(&path, &keyfile, other.to_owned());
            }
            Err(Error::other(format!("Unknown command '{other}'. Run --help for usage.")))
        }
    }
}
