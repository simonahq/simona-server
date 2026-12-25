use crate::store::{Result, Store};
use loader_api::{Role, identifier};
use std::collections::BTreeMap;

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_utc(ts: u64) -> String {
    if ts == 0 {
        return "Never".to_owned();
    }
    // Lightweight UTC formatter (YYYY-MM-DD HH:MM UTC) without extra crates.
    let days = (ts / 86400) as i64;
    let rem = ts % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02} UTC")
}

pub fn render_user_page(store: &Store, nick: &str, token: &str) -> Result<String> {
    if !identifier(nick) || !store.verify_portal_token(nick, token) {
        return Err(404);
    }
    let account = store.data.users.get(nick).ok_or(404u16)?;
    let user_role = account.role.parse::<Role>().ok();

    let mut total_runs: u64 = 0;
    let mut last_run: u64 = 0;
    let mut per_product: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    if let Ok(events_val) = store.events()
        && let Some(arr) = events_val["events"].as_array()
    {
        for ev in arr {
            if ev["action"].as_str() == Some("run")
                && ev["actor"].as_str() == Some(nick)
                && ev["status"].as_u64() == Some(200)
            {
                let at = ev["at"].as_u64().unwrap_or(0);
                total_runs += 1;
                if at > last_run {
                    last_run = at;
                }
                if let Some(subj) = ev["subject"].as_str() {
                    let entry = per_product.entry(subj.to_owned()).or_insert((0, 0));
                    entry.0 += 1;
                    if at > entry.1 {
                        entry.1 = at;
                    }
                }
            }
        }
    }

    let mut product_rows = String::new();
    for (id, item) in &store.data.items {
        let req_role = item["role"].as_str().and_then(|r| r.parse::<Role>().ok());
        if !matches!((user_role, req_role), (Some(a), Some(r)) if a.allows(r)) {
            continue;
        }
        let title = item["title"].as_str().unwrap_or(id);
        let (runs, last) = per_product.get(id).copied().unwrap_or((0, 0));
        let mode = item["mode"].as_str().unwrap_or("both");
        let badge = match mode {
            "run" => "LAUNCH",
            "links" => "SCRIPTS",
            _ => "ALL",
        };
        product_rows.push_str(&format!(
            "<div class=\"row\"><div><strong>{}</strong><span class=\"muted\">{}</span></div><div class=\"meta\"><span class=\"tag\">{}</span><span>{} runs</span><span class=\"muted\">{}</span></div></div>",
            escape_html(title),
            escape_html(id),
            badge,
            runs,
            escape_html(&format_utc(last))
        ));
    }
    if product_rows.is_empty() {
        product_rows.push_str("<p class=\"empty\">No products available for your tier yet.</p>");
    }

    let status_badge = if account.banned {
        "<span class=\"tag warn\">BANNED</span>"
    } else {
        "<span class=\"tag ok\">ACTIVE</span>"
    };
    let hwid_badge = if account.hwid.is_some() {
        "<span class=\"tag bin\">HWID BOUND</span>"
    } else {
        "<span class=\"tag\">HWID UNBOUND</span>"
    };
    let safe_nick = escape_html(nick);
    let safe_role = escape_html(&account.role.to_uppercase());
    let last_run_str = escape_html(&format_utc(last_run));

    const TEMPLATE: &str = include_str!("../panel/user/template.html");

    Ok(TEMPLATE
        .replace("{{NICK}}", &safe_nick)
        .replace("{{ROLE}}", &safe_role)
        .replace("{{STATUS_BADGE}}", status_badge)
        .replace("{{HWID_BADGE}}", hwid_badge)
        .replace("{{TOTAL_RUNS}}", &total_runs.to_string())
        .replace("{{LAST_RUN}}", &last_run_str)
        .replace("{{PRODUCT_ROWS}}", &product_rows))
}
