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
    let c = db.lock();
    let rows = c
        .prepare("SELECT id, ts, level, message FROM engine_log ORDER BY id DESC LIMIT ?1")?
        .query_map(params![limit.clamp(1, 2000)], |r| Ok(LogLine { id: r.get(0)?, ts: r.get(1)?, level: r.get(2)?, message: r.get(3)? }))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn _unused() { let _: fn(Option<String>) -> Option<i32> = json_opt::<i32>; }
