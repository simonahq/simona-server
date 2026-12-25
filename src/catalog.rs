use crate::store::{
    CHUNK_SIZE, MAX_BLOB_SIZE, MAX_TEXT_INLINE, Result, Store, hash, valid_blob_id,
};
pub use loader_api::{Unit, identifier, role, target, valid_rel_path, validate_unit};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn materialize_file(store: &mut Store, val: &Value) -> Result<Value> {
    if let Some(text) = val.as_str() {
        if text.len() as u64 > MAX_TEXT_INLINE {
            return Err(413);
        }
        return store.put_inline_blob(text.as_bytes(), !text.contains('\0'));
    }
    let id = val["blob"]
        .as_str()
        .filter(|s| valid_blob_id(s))
        .ok_or(400u16)?;
    let meta = store.blob_meta(id)?;
    if !meta.complete || meta.size > MAX_BLOB_SIZE {
        return Err(400);
    }
    Ok(json!({
        "blob": id,
        "size": meta.size,
        "sha256": meta.sha256,
        "text": meta.text
    }))
}

fn parse_str(raw: &Value) -> Result<Value> {
    serde_json::from_str(raw.as_str().ok_or(400u16)?).map_err(|_| 400)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    id: String,
    title: String,
    role: String,
    #[serde(default)]
    mode: Option<String>,
}

fn valid_mode(mode: &str) -> bool {
    matches!(mode, "run" | "links" | "both")
}

fn effective_mode(item: &Value) -> &str {
    match item["mode"].as_str() {
        Some(m) if valid_mode(m) => m,
        _ => "both",
    }
}

fn allows_run(item: &Value) -> bool {
    matches!(effective_mode(item), "run" | "both")
}

fn allows_links(item: &Value) -> bool {
    matches!(effective_mode(item), "links" | "both")
}

fn has_suspicious_shell(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    [
        "/dev/tcp/",
        "/dev/udp/",
        "bash -i",
        "sh -i",
        "nc -e",
        "ncat -e",
        "mkfifo ",
        "socat ",
        "powershell -e",
        "powershell -enc",
        "encodedcommand",
        "iex(",
        "invoke-expression",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

pub fn product(store: &mut Store, files: Value) -> Result<Value> {
    let mut raw_files: BTreeMap<String, Value> =
        serde_json::from_value(files).map_err(|_| 400u16)?;
    let manifest_raw = raw_files.remove("product.json").ok_or(400u16)?;
    let m: Manifest = serde_json::from_value(parse_str(&manifest_raw)?).map_err(|_| 400u16)?;
    if !identifier(&m.id) || m.title.trim().is_empty() || m.title.len() > 128 {
        return Err(400);
    }
    if let Some(ref mode) = m.mode
        && !valid_mode(mode)
    {
        return Err(400);
    }
    role(&json!(m.role))?;

    let mut units = BTreeMap::new();
    for path in raw_files.keys().cloned().collect::<Vec<_>>() {
        if let Some(os) = target(&path) {
            let text = raw_files
                .remove(&path)
                .and_then(|v| v.as_str().map(str::to_owned))
                .ok_or(400u16)?;
            let spec = validate_unit(&text)?;
            if spec.command.as_deref().is_some_and(has_suspicious_shell) {
                return Err(400);
            }
            if units.insert(os, spec).is_some() {
                return Err(400);
            }
        }
    }

    if !(1..=64).contains(&raw_files.len()) {
        return Err(400);
    }

    let mut stored_files = BTreeMap::new();
    for (name, val) in &raw_files {
        if !valid_rel_path(name) {
            return Err(400);
        }
        stored_files.insert(name.clone(), materialize_file(store, val)?);
    }

    if units
        .values()
        .any(|spec| !stored_files.contains_key(&spec.entry))
    {
        return Err(400);
    }

    let mut item = json!({
        "id": m.id,
        "title": m.title,
        "role": m.role,
        "files": stored_files
    });
    if let Some(mode) = m.mode {
        item["mode"] = json!(mode);
    }
    for (os, spec) in units {
        if os == "all" {
            item["unit"] = serde_json::to_value(spec).map_err(|_| 500u16)?;
        } else {
            item["units"][os] = serde_json::to_value(spec).map_err(|_| 500u16)?;
        }
    }
    let digest_src = serde_json::to_string(&item).map_err(|_| 500u16)?;
    item["hash"] = json!(hash(&digest_src));
    Ok(item)
}

pub fn set_unit(item: &Value, os: &str, spec: Unit) -> Result<Value> {
    if !matches!(os, "linux" | "windows" | "all") {
        return Err(400);
    }
    if spec.command.as_deref().is_some_and(has_suspicious_shell) {
        return Err(400);
    }
    if item["files"].get(&spec.entry).is_none() {
        return Err(400);
    }
    let mut next = item.clone();
    let val = serde_json::to_value(spec).map_err(|_| 500u16)?;
    if os == "all" {
        next["unit"] = val;
    } else {
        next["units"][os] = val;
    }
    next.as_object_mut().map(|o| o.remove("hash"));
    let digest_src = serde_json::to_string(&next).map_err(|_| 500u16)?;
    next["hash"] = json!(hash(&digest_src));
    Ok(next)
}

pub fn unit_for_platform<'a>(item: &'a Value, platform: &str) -> Option<&'a Value> {
    if !matches!(platform, "linux" | "windows") {
        return None;
    }
    let specific = &item["units"][platform];
    if !specific.is_null() {
        return Some(specific);
    }
    let fallback = &item["unit"];
    if !fallback.is_null() {
        return Some(fallback);
    }
    None
}

fn allowed(item: &Value, role: &str) -> bool {
    let actual = role.parse::<loader_api::Role>().ok();
    let required = item["role"]
        .as_str()
        .and_then(|s| s.parse::<loader_api::Role>().ok());
    matches!((actual,required),(Some(actual),Some(required)) if actual.allows(required))
}

pub fn visible(db: &crate::store::Database, user: &str, platform: &str) -> Result<Value> {
    let role = &db.users.get(user).ok_or(403u16)?.role;
    let items: Vec<_> = db
        .items
        .values()
        .filter(|v| allowed(v, role))
        .map(|v| {
            let has_scripts = allows_links(v)
                && v["files"]
                    .as_object()
                    .is_some_and(|files| files.iter().any(|(path, desc)| exposed_text(path, desc)));
            json!({
                "id": v["id"],
                "title": v["title"],
                "available": allows_run(v) && unit_for_platform(v, platform).is_some(),
                "has_scripts": has_scripts
            })
        })
        .collect();
    Ok(json!({"role": role, "items": items}))
}

pub fn prepare_run(
    db: &crate::store::Database,
    user: &str,
    platform: &str,
    id: &str,
) -> Result<Value> {
    let role = &db.users.get(user).ok_or(403u16)?.role;
    let item = db
        .items
        .get(id)
        .filter(|v| allowed(v, role) && allows_run(v))
        .ok_or(404u16)?;
    let unit = unit_for_platform(item, platform).ok_or(404u16)?;
    let files_map = item["files"].as_object().ok_or(500u16)?;
    let files: Vec<Value> = files_map
        .iter()
        .map(|(path, desc)| {
            let size = desc["size"].as_u64().unwrap_or(0);
            let chunks = if size == 0 {
                1
            } else {
                size.div_ceil(CHUNK_SIZE as u64)
            };
            json!({
                "path": path,
                "blob": desc["blob"],
                "size": size,
                "sha256": desc["sha256"],
                "chunks": chunks
            })
        })
        .collect();
    Ok(json!({
        "id": item["id"],
        "hash": item["hash"],
        "unit": unit,
        "files": files
    }))
}

fn exposed_text(path: &str, desc: &Value) -> bool {
    path != "product.json" && target(path).is_none() && desc["text"].as_bool() == Some(true)
}

pub fn scripts(store: &Store, user: &str, id: &str) -> Result<Value> {
    let role = &store.data.users.get(user).ok_or(403u16)?.role;
    let item = store
        .data
        .items
        .get(id)
        .filter(|v| allowed(v, role) && allows_links(v))
        .ok_or(404u16)?;
    let hash = item["hash"].as_str().ok_or(500u16)?;
    let files = item["files"].as_object().ok_or(500u16)?;
    let scripts: Vec<Value> = files
        .iter()
        .filter(|(path, desc)| exposed_text(path, desc))
        .filter_map(|(path, desc)| {
            let blob = desc["blob"].as_str()?;
            let token = store.raw_token(id, blob, hash);
            Some(json!({
                "path": path,
                "url": format!("/raw/{id}/{blob}?k={token}"),
                "size": desc["size"].as_u64().unwrap_or(0)
            }))
        })
        .collect();
    Ok(json!({"id": item["id"], "scripts": scripts}))
}

pub fn raw_text(store: &Store, id: &str, blob: &str, token: &str) -> Result<String> {
    if !identifier(id) || !valid_blob_id(blob) {
        return Err(404);
    }
    let item = store.data.items.get(id).ok_or(404u16)?;
    if !allows_links(item) {
        return Err(404);
    }
    let hash = item["hash"].as_str().ok_or(404u16)?;
    if !store.verify_raw_token(id, blob, hash, token) {
        return Err(404);
    }
    let files = item["files"].as_object().ok_or(404u16)?;
    let exposed = files.iter().any(|(path, desc)| {
        exposed_text(path, desc) && desc["blob"].as_str() == Some(blob)
    });
    if !exposed {
        return Err(404);
    }
    store.read_blob_text(blob)
}

pub fn authorize_client_blob(
    db: &crate::store::Database,
    user: &str,
    platform: &str,
    id: &str,
    blob_id: &str,
) -> Result<()> {
    let role = &db.users.get(user).ok_or(403u16)?.role;
    let item = db
        .items
        .get(id)
        .filter(|v| allowed(v, role) && allows_run(v))
        .ok_or(404u16)?;
    if unit_for_platform(item, platform).is_none() {
        return Err(404);
    }
    let files = item["files"].as_object().ok_or(500u16)?;
    if files
        .values()
        .any(|desc| desc["blob"].as_str() == Some(blob_id))
    {
        Ok(())
    } else {
        Err(404)
    }
}
