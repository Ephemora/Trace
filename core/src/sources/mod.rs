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
use serde_json::{json, Value};

/// Structured result returned by a source adapter. Adapters keep their legacy
/// tuple-returning `sync` wrappers for compatibility; the engine uses this
/// value directly, so counts never have to be recovered from `detail` text.
#[derive(Debug, Clone, Default)]
pub struct SourceSyncResult {
    pub fetched: i64,
    pub inserted: i64,
    pub skipped: i64,
    pub affected_assets: i64,
    pub critical_hits: i64,
    pub detail: String,
    pub partial: bool,
}

impl SourceSyncResult {
    pub fn from_ingest(fetched: i64, summary: &crate::feed::IngestSummary, detail: String, partial: bool) -> Self {
        Self {
            fetched,
            inserted: summary.inserted,
            skipped: summary.skipped,
            affected_assets: summary.affected_assets,
            critical_hits: summary.critical_hits,
            detail,
            partial,
        }
    }

    pub fn into_legacy(self) -> (i64, i64, String) {
        (self.fetched, self.inserted, self.detail)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SyncOutcome {
    pub source: String,
    pub ok: bool,
    pub fetched: i64,
    pub inserted: i64,
    pub skipped: i64,
    pub affected_assets: i64,
    pub critical_hits: i64,
    /// A non-fatal degraded result (for example NVD window errors). The
    /// legacy `ok` flag remains true for a completed sync with partial data.
    pub partial: bool,
    pub error: Option<String>,
    pub duration_ms: i64,
    pub detail: String,
}

impl SyncOutcome {
    pub fn status(&self) -> &'static str {
        if self.partial { "partial" } else if self.ok { "ok" } else { "error" }
    }

    pub fn counts(&self) -> Value {
        json!({
            "fetched": self.fetched,
            "inserted": self.inserted,
            "skipped": self.skipped,
            "affected_assets": self.affected_assets,
            "critical_hits": self.critical_hits,
        })
    }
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

pub async fn sync_source(db: &Db, client: &reqwest::Client, id: &str) -> SyncOutcome {
    let started = std::time::Instant::now();
    let res: anyhow::Result<SourceSyncResult> = match id {
        "nvd" => nvd::sync_structured(db, client).await,
        "cisa_kev" => cisa_kev::sync_structured(db, client).await,
        "epss" => epss::sync_structured(db, client).await,
        "osv" => osv::sync_structured(db, client).await,
        "github_advisories" => github_advisories::sync_structured(db, client).await,
        "nvd_keyword" => nvd_keyword::sync_structured(db, client).await,
        "exploit_intel" => exploit_intel::sync_structured(db, client).await,
        "patch_updates" => patch_updates::sync_structured(db, client).await,
        other => Err(anyhow::anyhow!("unknown source {other}")),
    };
    let duration_ms = started.elapsed().as_millis() as i64;
    let finished_at = crate::db::now();
    match res {
        Ok(result) => {
            let outcome = SyncOutcome {
                source: id.into(),
                ok: true,
                fetched: result.fetched,
                inserted: result.inserted,
                skipped: result.skipped,
                affected_assets: result.affected_assets,
                critical_hits: result.critical_hits,
                partial: result.partial,
                duration_ms,
                detail: result.detail,
                ..Default::default()
            };
            let counts = outcome.counts();
            let _ = db.set_source_result_structured(
                id,
                Some(outcome.detail.as_str()),
                outcome.status(),
                outcome.ok && !outcome.partial,
                &counts,
                duration_ms,
                &finished_at,
                None,
            );
            db.log("info", &format!("{id}: {} ({} fetched, {} new)", outcome.detail, outcome.fetched, outcome.inserted));
            outcome
        }
        Err(e) => {
            let msg = format!("{e:#}");
            let outcome = SyncOutcome {
                source: id.into(),
                ok: false,
                error: Some(msg.clone()),
                duration_ms,
                ..Default::default()
            };
            let counts = outcome.counts();
            // Keep the returned legacy detail empty on errors, but persist a
            // useful result text next to the structured error counters.
            let result_text = outcome.error.as_deref().or(Some(outcome.detail.as_str()));
            let _ = db.set_source_result_structured(
                id,
                result_text,
                outcome.status(),
                false,
                &counts,
                duration_ms,
                &finished_at,
                Some(&msg),
            );
            db.log("error", &format!("{id}: {msg}"));
            outcome
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn structured_sync_result_round_trip_preserves_counts_and_text() {
        let db = Db::open_in_memory().unwrap();
        let outcome = SyncOutcome {
            source: "nvd".into(),
            ok: true,
            fetched: 4583,
            inserted: 404,
            skipped: 4179,
            affected_assets: 2,
            critical_hits: 1,
            duration_ms: 12,
            detail: "4583 CVEs seen, 404 new feed items (0 after dedup)".into(),
            ..Default::default()
        };
        let counts = outcome.counts();
        let finished = crate::db::now();
        db.set_source_result_structured(
            "nvd", Some(&outcome.detail), "ok", true, &counts, outcome.duration_ms, &finished, None,
        ).unwrap();
        db.timer_finish_source(
            "source:nvd", 60, Some(&outcome.detail), None, outcome.duration_ms,
            "nvd", "ok", true, &counts, &finished,
        );
        let sources = crate::engine::list_sources(&db).unwrap();
        let source = sources.iter().find(|s| s.id == "nvd").unwrap();
        assert_eq!(source.last_result.as_deref(), Some(outcome.detail.as_str()));
        assert_eq!(source.last_result_status.as_deref(), Some("ok"));
        assert_eq!(source.last_result_ok, Some(true));
        assert_eq!(source.last_result_counts.as_ref().unwrap()["fetched"], 4583);
        assert_eq!(source.last_result_counts.as_ref().unwrap()["inserted"], 404);
        assert_eq!(source.last_result_duration_ms, Some(12));
        assert_eq!(source.last_result_finished_at.as_deref(), Some(finished.as_str()));

        let engine = crate::engine::Engine::new(Arc::new(db)).unwrap();
        let status = engine.refresh_status();
        let timer = status.timers.iter().find(|t| t.name == "source:nvd").unwrap();
        assert_eq!(timer.last_result.as_deref(), Some(outcome.detail.as_str()));
        assert_eq!(timer.source.as_deref(), Some("nvd"));
        assert_eq!(timer.status.as_deref(), Some("ok"));
        assert_eq!(timer.ok, Some(true));
        assert_eq!(timer.counts.as_ref().unwrap()["skipped"], 4179);
        assert_eq!(timer.duration_ms, Some(12));
        assert_eq!(timer.finished_at.as_deref(), Some(finished.as_str()));
    }
}
