//! Watchlists: CVEs, products, vendors, packages and keywords. Matching feed
//! items raise a notification; the list view shows everything that matches.

use crate::db::{new_id, now, Db};
use crate::feed::{push_notification_structured, NotifyKind};
use crate::models::*;
use anyhow::{anyhow, Result};
use rusqlite::params;

pub fn list_watchlists(db: &Db) -> Result<Vec<Watchlist>> {
    let c = db.lock();
    let lists = c.prepare("SELECT id, name, description, created_at FROM watchlists ORDER BY CASE id WHEN 'default' THEN 0 ELSE 1 END, name")?
        .query_map([], |r| Ok(Watchlist { id: r.get(0)?, name: r.get(1)?, description: r.get(2)?, created_at: r.get(3)?, items: vec![], unread: 0 }))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut out = Vec::new();
    for mut l in lists {
        l.items = c.prepare("SELECT id, watchlist_id, kind, value, label, created_at FROM watch_items WHERE watchlist_id = ?1 ORDER BY created_at")?
            .query_map(params![l.id], |r| Ok(WatchItem { id: r.get(0)?, watchlist_id: r.get(1)?, kind: r.get(2)?, value: r.get(3)?, label: r.get(4)?, created_at: r.get(5)? }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        l.unread = matching_items(&c, &l, true)?.len() as i64;
        out.push(l);
    }
    Ok(out)
}

pub fn create_watchlist(db: &Db, name: &str, description: Option<&str>) -> Result<Watchlist> {
    if name.trim().is_empty() { return Err(anyhow!("Name required")); }
    let id = new_id();
    let c = db.lock();
    c.execute("INSERT INTO watchlists (id, name, description, created_at) VALUES (?1, ?2, ?3, ?4)", params![id, name.trim(), description, now()])?;
    drop(c);
    Ok(Watchlist { id, name: name.trim().to_string(), description: description.map(|s| s.to_string()), created_at: now(), items: vec![], unread: 0 })
}

pub fn delete_watchlist(db: &Db, id: &str) -> Result<()> {
    if id == "default" { return Err(anyhow!("The default watchlist cannot be deleted")); }
    let c = db.lock();
    let n = c.execute("DELETE FROM watchlists WHERE id = ?1", params![id])?;
    if n == 0 { return Err(anyhow!("watchlist not found")); }
    Ok(())
}

pub fn add_watch_item(db: &Db, list_id: &str, kind: &str, value: &str, label: Option<&str>) -> Result<WatchItem> {
    if !matches!(kind, "cve" | "product" | "vendor" | "package" | "keyword" | "ecosystem") { return Err(anyhow!("invalid watch kind")); }
    let value = value.trim();
    if value.is_empty() { return Err(anyhow!("Value required")); }
    let value = if kind == "cve" { value.to_uppercase() } else { value.to_lowercase() };
    let id = new_id();
    let c = db.lock();
    let exists: i64 = c.query_row("SELECT COUNT(*) FROM watchlists WHERE id = ?1", params![list_id], |r| r.get(0))?;
    if exists == 0 { return Err(anyhow!("watchlist not found")); }
    let n = c.execute("INSERT OR IGNORE INTO watch_items (id, watchlist_id, kind, value, label, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![id, list_id, kind, value, label, now()])?;
    if n == 0 {
        let eid: String = c.query_row("SELECT id FROM watch_items WHERE watchlist_id = ?1 AND kind = ?2 AND value = ?3", params![list_id, kind, value], |r| r.get(0))?;
        return Ok(WatchItem { id: eid, watchlist_id: list_id.to_string(), kind: kind.to_string(), value, label: label.map(|s| s.to_string()), created_at: now() });
    }
    Ok(WatchItem { id, watchlist_id: list_id.to_string(), kind: kind.to_string(), value, label: label.map(|s| s.to_string()), created_at: now() })
}

pub fn remove_watch_item(db: &Db, id: &str) -> Result<()> {
    let c = db.lock();
    let n = c.execute("DELETE FROM watch_items WHERE id = ?1", params![id])?;
    if n == 0 { return Err(anyhow!("watch item not found")); }
    Ok(())
}

pub fn item_matches(item: &WatchItem, fi: &FeedItem, extra_text: &str) -> bool {
    match item.kind.as_str() {
        "cve" => fi.cve_id.as_deref().map(|c| c.eq_ignore_ascii_case(&item.value)).unwrap_or(false) || fi.other_id.as_deref().map(|c| c.eq_ignore_ascii_case(&item.value)).unwrap_or(false),
        "product" => fi.affected_products.iter().any(|p| p.to_lowercase().contains(&item.value)) || extra_text.to_lowercase().contains(&item.value),
        "vendor" => fi.affected_products.iter().any(|p| p.to_lowercase().split_whitespace().next().map(|v| v == item.value).unwrap_or(false)) || extra_text.to_lowercase().split_whitespace().next().map(|v| v == item.value).unwrap_or(false),
        "package" => extra_text.to_lowercase().contains(&item.value),
        // OSV feed items carry their ecosystems in the payload ("ecosystems": [...]).
        "ecosystem" => fi.payload.as_ref()
            .and_then(|p| p.get("ecosystems"))
            .and_then(|e| e.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()).any(|e| e.eq_ignore_ascii_case(&item.value)))
            .unwrap_or(false),
        "keyword" => fi.title.to_lowercase().contains(&item.value) || fi.summary.to_lowercase().contains(&item.value) || extra_text.to_lowercase().contains(&item.value),
        _ => false,
    }
}

fn matching_items(c: &rusqlite::Connection, list: &Watchlist, unread_only: bool) -> Result<Vec<FeedItem>> {
    if list.items.is_empty() { return Ok(vec![]); }
    let sql = format!("SELECT {} FROM feed_items f {} ORDER BY f.detected_at DESC LIMIT 300", crate::feed::FEED_COLS, if unread_only { "WHERE f.read_at IS NULL" } else { "" });
    let items = c.prepare(&sql)?.query_map([], crate::feed::feed_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(items.into_iter().filter(|fi| list.items.iter().any(|it| {
        let extra = if it.kind == "package" || it.kind == "product" || it.kind == "vendor" {
            // matching against local package/product names of affected assets
            c.query_row(
                "SELECT IFNULL(GROUP_CONCAT(comp.name || ' ' || IFNULL(comp.version,''), ' '), '') FROM findings f JOIN components comp ON comp.id = f.component_id WHERE (f.cve_id = ?1 OR f.vuln_id = ?1 OR f.vuln_id = ?2) AND f.status != 'ignored'",
                params![fi.cve_id, fi.other_id],
                |r| r.get::<_, String>(0),
            ).unwrap_or_default()
        } else { String::new() };
        item_matches(it, fi, &extra)
    })).collect())
}

pub fn watchlist_feed(db: &Db, id: &str) -> Result<Vec<FeedItem>> {
    let c = db.lock();
    let items = c.prepare("SELECT id, watchlist_id, kind, value, label, created_at FROM watch_items WHERE watchlist_id = ?1")?
        .query_map(params![id], |r| Ok(WatchItem { id: r.get(0)?, watchlist_id: r.get(1)?, kind: r.get(2)?, value: r.get(3)?, label: r.get(4)?, created_at: r.get(5)? }))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let list = Watchlist { id: id.to_string(), name: String::new(), description: None, created_at: String::new(), items, unread: 0 };
    let mut res = matching_items(&c, &list, false)?;
    for fi in res.iter_mut() {
        if fi.affected_assets.is_empty() { if let Some(v) = fi.cve_id.as_ref() { fi.affected_assets = crate::feed::asset_hits_for_cve(&c, v)?.into_iter().map(|h| AffectedAsset { project_id: Some(h.project_id), project_name: h.project_name, component: Some(h.component_name), version: h.component_version, severity: Some(h.severity) }).collect(); } }
    }
    Ok(res)
}

/// Called after a feed batch is ingested: notify when a new item matches a watchlist.
pub fn process_watchlists(db: &Db, since_ids: &[String]) -> Result<i64> {
    if since_ids.is_empty() { return Ok(0); }
    let lists = list_watchlists(db)?;
    let mut n = 0;
    for id in since_ids {
        let Some(fi) = crate::feed::get_feed_item(db, id)? else { continue };
        for l in &lists {
            if l.items.is_empty() { continue; }
            let extra = {
                let c = db.lock();
                c.query_row(
                    "SELECT IFNULL(GROUP_CONCAT(comp.name || ' ' || IFNULL(comp.version,''), ' '), '') FROM findings f JOIN components comp ON comp.id = f.component_id WHERE (f.cve_id = ?1 OR f.vuln_id = ?1 OR f.vuln_id = ?2) AND f.status != 'ignored'",
                    params![fi.cve_id, fi.other_id],
                    |r| r.get::<_, String>(0),
                ).unwrap_or_default()
            };
            if let Some(it) = l.items.iter().find(|it| item_matches(it, &fi, &extra)) {
                push_notification_structured(
                    db, NotifyKind::System,
                    &format!("Watchlist · {}: {}", l.name, fi.cve_id.clone().or(fi.other_id.clone()).unwrap_or_default()),
                    &format!("{} ({})", fi.title, it.value),
                    fi.cve_id.as_ref().map(|c| format!("/cves/{c}")).as_deref().or(Some("/feed")),
                    fi.severity.as_deref(), fi.cve_id.as_deref(),
                    &crate::feed::NotificationFields {
                        project_id: None,
                        project_name: None,
                        engine: Some(fi.source.clone()),
                        vuln_id: fi.other_id.clone().or_else(|| fi.cve_id.clone()),
                        counts: Some(serde_json::json!({"watchlist_matches": 1, "affected_assets": fi.affected_assets.len() as i64})),
                        ok: Some(true),
                    },
                )?;
                n += 1;
            }
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_kind_ecosystem_is_accepted_and_matches_payload_ecosystems() {
        let db = Db::open_in_memory().unwrap();
        let item = add_watch_item(&db, "default", "ecosystem", "NPM", Some("npm registry")).unwrap();
        assert_eq!(item.kind, "ecosystem");
        assert_eq!(item.value, "npm", "ecosystem values are stored lowercase");
        // unknown kinds are still rejected
        assert!(add_watch_item(&db, "default", "galaxy", "andromeda", None).is_err());

        let item2 = add_watch_item(&db, "default", "ecosystem", "Cargo", None).unwrap();
        let fi = FeedItem {
            id: "f1".into(),
            title: "advisory".into(),
            payload: Some(serde_json::json!({"ecosystems": ["npm", "PyPI"]})),
            ..Default::default()
        };
        assert!(item_matches(&item, &fi, ""), "case-insensitive ecosystem match");
        assert!(!item_matches(&item2, &fi, ""), "non-matching ecosystem does not match");
        // item without payload ecosystems -> no match, no panic
        let fi2 = FeedItem { id: "f2".into(), title: "t".into(), ..Default::default() };
        assert!(!item_matches(&item, &fi2, ""));
        let fi3 = FeedItem { id: "f3".into(), payload: Some(serde_json::json!({"ecosystems": "npm"})), ..Default::default() };
        assert!(!item_matches(&item, &fi3, ""), "non-array payload shape is ignored");
    }

    #[test]
    fn removing_nonexistent_watch_items_and_lists_fails_cleanly() {
        let db = Db::open_in_memory().unwrap();
        let err = remove_watch_item(&db, "does-not-exist").unwrap_err();
        assert!(err.to_string().contains("watch item not found"));
        let err = delete_watchlist(&db, "does-not-exist").unwrap_err();
        assert!(err.to_string().contains("watchlist not found"));
        // existing entries still remove cleanly and are gone afterwards
        let list = create_watchlist(&db, "tmp-list", None).unwrap();
        let item = add_watch_item(&db, &list.id, "keyword", "rust", None).unwrap();
        remove_watch_item(&db, &item.id).unwrap();
        delete_watchlist(&db, &list.id).unwrap();
        assert!(remove_watch_item(&db, &item.id).is_err(), "second remove of same item now fails");
        assert!(delete_watchlist(&db, &list.id).is_err(), "second delete of same list now fails");
        // default list remains protected
        assert!(delete_watchlist(&db, "default").is_err());
    }
}
