//! Lightweight status refresh used by modules that change feed state
//! outside the engine loop (keeps the persisted status current for the tray).

use crate::db::Db;
use crate::engine::Status;
use serde_json::json;

pub fn refresh_status_light(db: &Db) {
    let c = db.lock();
    let unread: i64 = c.query_row("SELECT COUNT(*) FROM feed_items WHERE read_at IS NULL", [], |r| r.get(0)).unwrap_or(0);
    let notif: i64 = c.query_row("SELECT COUNT(*) FROM notifications WHERE read_at IS NULL", [], |r| r.get(0)).unwrap_or(0);
    let crit_notif: i64 = c.query_row("SELECT COUNT(*) FROM notifications WHERE read_at IS NULL AND kind = 'asset_critical'", [], |r| r.get(0)).unwrap_or(0);
    let crit_feed: i64 = c.query_row("SELECT COUNT(*) FROM feed_items f WHERE f.read_at IS NULL AND EXISTS (SELECT 1 FROM findings fd WHERE fd.status IN ('open','in_progress') AND fd.severity = 'critical' AND (fd.cve_id = f.cve_id OR fd.vuln_id = f.cve_id OR fd.vuln_id = f.other_id))", [], |r| r.get(0)).unwrap_or(0);
    let o = if crit_notif.max(crit_feed) > 0 { "critical" } else if unread > 0 || notif > 0 { "new" } else { "none" };
    let mut st: Status = c.query_row("SELECT value FROM settings WHERE key = 'status'", [], |r| r.get::<_, String>(0)).ok().and_then(|v| serde_json::from_str(&v).ok()).unwrap_or_default();
    st.unread_feed = unread;
    st.unread_notifications = notif;
    st.critical_assets_unread = crit_notif.max(crit_feed);
    st.o_state = o.to_string();
    let _ = c.execute("INSERT INTO settings (key, value) VALUES ('status', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value", rusqlite::params![json!(st).to_string()]);
}

/// Read status as a plain JSON value (desktop shell, CLI, API).
pub fn read_status(db: &Db) -> serde_json::Value {
    db.get_setting("status").unwrap_or(serde_json::Value::Null)
}
