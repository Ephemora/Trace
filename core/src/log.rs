//! Engine log (persisted, bounded) for the System → Background health view.

use crate::db::{json_opt, Db};
use anyhow::Result;
use rusqlite::params;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LogLine {
    pub id: i64,
    pub ts: String,
    pub level: String,
    pub message: String,
}

pub fn recent(db: &Db, limit: i64) -> Result<Vec<LogLine>> {
    let rows = {
        let c = db.lock();
        let rows = c.prepare("SELECT id, ts, level, message FROM engine_log ORDER BY id DESC LIMIT ?1")?
            .query_map(params![limit.clamp(1, 2000)], |r| Ok(LogLine { id: r.get(0)?, ts: r.get(1)?, level: r.get(2)?, message: r.get(3)? }))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    // Legacy rows may predate write-time redaction. Redact again at the read
    // boundary, including nested non-string secret values, and keep each row
    // single-line before it is returned to an API client.
    Ok(rows.into_iter().map(|mut row| {
        row.message = crate::advisor::redact_sensitive_with_settings(db, &row.message);
        row.message = row.message.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        row
    }).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recent_redacts_legacy_secret_rows_and_control_characters() {
        let db = Db::open_in_memory().unwrap();
        // Simulate a legacy row directly: current DB write validation correctly
        // rejects non-string secrets, but old databases can still contain them.
        let legacy = json!({"nested": "legacy-secret-9876"}).to_string();
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)",
                params!["api_token", legacy],
            ).unwrap();
            c.execute(
                "INSERT INTO engine_log (ts, level, message) VALUES (?1, ?2, ?3)",
                params!["2026-01-01T00:00:00Z", "error", "legacy-secret-9876\nhttps://user:password@example.com/path\rBearer legacy-secret-9876"],
            ).unwrap();
        }
        let rows = recent(&db, 10).unwrap();
        let message = &rows[0].message;
        assert!(!message.contains("legacy-secret"), "{message}");
        assert!(!message.contains("password"), "{message}");
        assert!(!message.contains('\n') && !message.contains('\r'), "{message:?}");
        assert!(message.contains("***") || message.contains("[redacted URL]"), "{message}");
    }
}

pub fn _unused() { let _: fn(Option<String>) -> Option<i32> = json_opt::<i32>; }
