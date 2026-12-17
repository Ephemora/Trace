//! Live intelligence source adapters. Every adapter is self-contained:
//! it fetches, normalises, deduplicates through `ingest_batch` and records
//! its own incremental state.

pub mod cisa_kev;
pub mod epss;
pub mod exploit_intel;
pub mod github_advisories;
pub mod nvd;
pub mod nvd_keyword;
pub mod osv;
pub mod patch_updates;

use crate::db::Db;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SyncOutcome {
    pub source: String,
    pub ok: bool,
    pub fetched: i64,
    pub inserted: i64,
    pub skipped: i64,
    pub affected_assets: i64,
    pub error: Option<String>,
    pub duration_ms: i64,
    pub detail: String,
}

/// Configured poll interval (minutes) for a source, from the `sources`
/// table — the single source of truth for cadence. Falls back to 60 when
/// the row is missing (e.g. a source id that was removed mid-run).
pub fn source_interval_minutes(db: &Db, id: &str) -> i64 {
    let c = db.lock();
    c.query_row("SELECT interval_minutes FROM sources WHERE id = ?1", rusqlite::params![id], |r| r.get(0))
        .unwrap_or(60)
        .max(1)
}

pub async fn sync_source(db: &Db, client: &reqwest::Client, id: &str) -> SyncOutcome {    let started = std::time::Instant::now();
    let res: anyhow::Result<(i64, i64, String)> = match id {
        "nvd" => nvd::sync(db, client).await,
        "cisa_kev" => cisa_kev::sync(db, client).await,
        "epss" => epss::sync(db, client).await,
        "osv" => osv::sync(db, client).await,
        "github_advisories" => github_advisories::sync(db, client).await,
        "nvd_keyword" => nvd_keyword::sync(db, client).await,
        "exploit_intel" => exploit_intel::sync(db, client).await,
        "patch_updates" => patch_updates::sync(db, client).await,
        other => Err(anyhow::anyhow!("unknown source {other}")),
    };
    let duration_ms = started.elapsed().as_millis() as i64;
    match res {
        Ok((fetched, inserted, detail)) => {
            let _ = db.set_source_result(id, true, None);
            db.log("info", &format!("{id}: {detail} ({fetched} fetched, {inserted} new)"));
            SyncOutcome { source: id.into(), ok: true, fetched, inserted, duration_ms, detail, ..Default::default() }
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let _ = db.set_source_result(id, false, Some(&msg));
            db.log("error", &format!("{id}: {msg}"));
            SyncOutcome { source: id.into(), ok: false, error: Some(msg), duration_ms, ..Default::default() }
        }
    }
}
