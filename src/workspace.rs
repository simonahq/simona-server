use crate::{
    catalog,
    store::{Result, Store, random},
};
use loader_api::{identifier, role, target, valid_rel_path, validate_unit};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

fn component(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && !s.starts_with('.')
        && s.len() <= 96
        && s.chars()
            .all(|c| c.is_alphanumeric() || " ._-+".contains(c))
}

fn valid(path: &str, dirs: &BTreeSet<String>) -> bool {
    valid_rel_path(path)
        && path
            .rsplit_once('/')
            .is_none_or(|(parent, _)| dirs.contains(parent))
}

fn draft(store: &mut Store, req: &Value) -> Result<Value> {
    let dirs: BTreeSet<String> = serde_json::from_value(req["dirs"].clone()).map_err(|_| 400u16)?;
    let raw_files: BTreeMap<String, Value> =
        serde_json::from_value(req["files"].clone()).map_err(|_| 400u16)?;
    if dirs.len() > 64 || raw_files.len() > 64 {
        return Err(413);
    }
    if dirs.iter().any(|d| !valid(d, &dirs)) {
        return Err(400);
    }

    let mut files = BTreeMap::new();
    for (path, val) in &raw_files {
        if dirs.contains(path) || !valid(path, &dirs) {
            return Err(400);
        }
        if path == "product.json" {
            let text = val.as_str().ok_or(400u16)?;
            let manifest: Value = serde_json::from_str(text).map_err(|_| 400u16)?;
            if !identifier(manifest["id"].as_str().unwrap_or(""))
                || manifest["title"]
                    .as_str()
                    .is_none_or(|s| s.trim().is_empty() || s.len() > 128)
            {
                return Err(400);
            }
            role(&manifest["role"])?;
            files.insert(path.clone(), Value::String(text.to_owned()));
        } else if target(path).is_some() {
            let text = val.as_str().ok_or(400u16)?;
            validate_unit(text)?;
            files.insert(path.clone(), Value::String(text.to_owned()));
        } else {
            files.insert(path.clone(), catalog::materialize_file(store, val)?);
        }
    }
    Ok(json!({
        "files": files,
        "dirs": dirs,
        "revision": hex::encode(random::<16>())
    }))
}

pub fn handle(store: &mut Store, op: &str, req: &Value) -> Result<Value> {
    let name = req["name"]
        .as_str()
        .filter(|s| component(s))
        .ok_or(400u16)?;
    let previous = store.data.drafts.get(name);
    if op == "workspace" {
        return previous.cloned().ok_or(404);
    }
    if previous.map(|d| &d["revision"]).unwrap_or(&Value::Null) != &req["revision"] {
        return Err(409);
    }
    let mut next = store.data.clone();
    let mut result = json!({});
    match op {
        "save" => {
            if previous.is_none() && next.drafts.len() >= 256 {
                return Err(413);
            }
            result = draft(store, req)?;
            next.drafts.insert(name.into(), result.clone());
        }
        "discard" => {
            next.drafts.remove(name).ok_or(404u16)?;
        }
        "release" => {
            let files = previous.ok_or(404u16)?["files"].clone();
            let item = catalog::product(store, files)?;
            let id = item["id"].as_str().ok_or(400u16)?;
            if let Some(old) = next.items.get(id) {
                if old["hash"] != req["replace"] {
                    return Err(409);
                }
            } else if next.items.len() >= 256 {
                return Err(413);
            }
            result = json!({"id": id});
            next.items.insert(id.into(), item);
        }
        _ => return Err(403),
    }
    store.commit(next)?;
    Ok(result)
}

pub fn changes(store: &Store, req: &Value) -> Value {
    let Some(name) = req["name"].as_str() else {
        return Value::Null;
    };
    let old = store.data.drafts.get(name).unwrap_or(&Value::Null);
    let mut paths = BTreeSet::new();
    for source in [old, req] {
        if let Some(files) = source["files"].as_object() {
            for path in files.keys().take(64) {
                if valid_rel_path(path) && old["files"][path] != req["files"][path] {
                    paths.insert(path.as_str());
                }
            }
        }
        if let Some(dirs) = source["dirs"].as_array() {
            for path in dirs.iter().take(64).filter_map(Value::as_str) {
                if valid_rel_path(path)
                    && old["dirs"]
                        .as_array()
                        .is_some_and(|ds| ds.iter().any(|d| d == path))
                        != req["dirs"]
                            .as_array()
                            .is_some_and(|ds| ds.iter().any(|d| d == path))
                {
                    paths.insert(path);
                }
            }
        }
    }
    json!(paths.into_iter().take(12).collect::<Vec<_>>())
}
