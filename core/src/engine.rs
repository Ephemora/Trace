//! Background intelligence engine: timers for feed sources, scheduled project
//! scans, outdated-component checks, housekeeping, resource sampling and the
//! status model consumed by the desktop shell (tray icon state, notifications).

use crate::db::{parse_dt, Db};
use crate::feed::NotifyKind;
use crate::models::*;
use crate::sources::{sync_source, SyncOutcome};
use crate::util::bool_col;
use anyhow::Result;
use crate::time_util::{format_rfc3339, now_utc};
use time::{Duration, OffsetDateTime};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex};

/// Is this sync error a rate-limit hit? For the public feeds this app polls,
/// HTTP 429 and 403 (GitHub signals an exhausted budget with 403 + `remaining=0`)
/// mean "back off", never "retry sooner".
fn is_rate_limit_error(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("429") || m.contains("403") || m.contains("too many requests") || m.contains("rate limit")
}

fn source_notification_fields(id: &str, outcome: &SyncOutcome) -> crate::feed::NotificationFields {
    crate::feed::NotificationFields {
        project_id: None,
        project_name: None,
        engine: Some(id.to_string()),
        vuln_id: None,
        counts: Some(outcome.counts()),
        ok: Some(outcome.ok && !outcome.partial),
    }
}

#[derive(Clone)]
pub struct Engine {
    pub db: Arc<Db>,
    pub client: reqwest::Client,
    pub events: broadcast::Sender<String>,
    /// in-flight flags so a slow task is never started twice
    running: Arc<Mutex<HashMap<String, bool>>>,
    /// consecutive failures per source (any kind). Drives the "source down /
    /// source back" notifications (on the 1st failure and on recovery).
    failures: Arc<Mutex<HashMap<String, i64>>>,
    /// consecutive RATE-LIMIT failures per source (429/403). Drives an
    /// exponential poll backoff so the app never burns the very request
    /// budget a source needs to deliver new data.
    backoff: Arc<Mutex<HashMap<String, i64>>>,
    started_at: String,
    pid: u32,
    instance_id: String,
    t0: Option<(u64, u64)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Status {
    pub running: bool,
    pub paused: bool,
    pub online: bool,
    pub started_at: String,
    pub pid: u32,
    pub version: String,
    /// none | new | critical
    pub o_state: String,
    pub unread_notifications: i64,
    pub unread_feed: i64,
    pub critical_assets_unread: i64,
    pub pending_work: i64,
    pub next_source: Option<(String, String)>,
    pub next_scan: Option<(String, String)>,
    pub rss_mb: f64,
    pub cpu_percent: f64,
    pub uptime_seconds: i64,
    pub timers: Vec<EngineTimer>,
    pub sources: Vec<SourceStatus>,
    pub active: Vec<String>,
}

impl Engine {
    pub fn new(db: Arc<Db>) -> Result<Self> {
        let client = crate::util::http_client()?;
        // Share the event hub with Db so scan-internal progress (scan.rs only
        // holds &Db) reaches the same broadcast channel the API subscribes to.
        let events = db.events.clone();
        Ok(Engine {
            db,
            client,
            events,
            running: Arc::new(Mutex::new(HashMap::new())),
            failures: Arc::new(Mutex::new(HashMap::new())),
            backoff: Arc::new(Mutex::new(HashMap::new())),
            started_at: crate::db::now(),
            pid: std::process::id(),
            instance_id: crate::db::new_id(),
            t0: cpu_times(),
        })
    }

    pub fn emit(&self, event: &str) {
        let _ = self.events.send(event.to_string());
    }

    pub fn instance_id(&self) -> &str { &self.instance_id }

    pub async fn begin(&self, key: &str) -> bool {
        let mut m = self.running.lock().await;
        if m.get(key).copied().unwrap_or(false) {
            return false;
        }
        m.insert(key.to_string(), true);
        true
    }

    pub async fn end(&self, key: &str) {
        let mut m = self.running.lock().await;
        m.insert(key.to_string(), false);
    }

    /// Effective poll interval for a source: the configured interval, scaled
    /// by an exponential backoff while the source keeps answering with rate
    /// limits (2× per consecutive hit, capped at 16×), and never below a
    /// 5-minute floor — a misconfigured interval must never be able to turn
    /// the tick loop into a request storm again (that storm is what starved
    /// NVD/GitHub of their rate budgets and made the feed go quiet).
    async fn effective_interval(&self, id: &str, base: i64) -> i64 {
        let rl = self.backoff.lock().await.get(id).copied().unwrap_or(0);
        let factor: i64 = if rl > 0 { 1i64 << rl.min(4) } else { 1 };
        (base.max(1).saturating_mul(factor)).max(5)
    }

    /// Record a sync outcome for a source: notification on the FIRST failure
    /// of a streak and on recovery, backoff counter on rate-limit errors.
    /// This is the "the monitor must tell me when it is NOT monitoring" half
    /// of the deal — a silently dying source used to look identical to a
    /// quiet feed.
    async fn track_source_outcome(&self, id: &str, name: &str, outcome: &SyncOutcome) {
        let mut failed = self.failures.lock().await;
        if outcome.ok {
            if failed.remove(id).is_some() {
                drop(failed);
                let _ = crate::feed::push_notification_structured(
                    &self.db,
                    NotifyKind::System,
                    &format!("Source back · {name}"),
                    &format!("{} recovered — monitoring resumed. {}", name, outcome.detail),
                    Some("/system"),
                    Some("low"),
                    None,
                    &source_notification_fields(id, outcome),
                );
            }
            return;
        }
        let streak = failed.entry(id.to_string()).or_insert(0);
        *streak += 1;
        let first = *streak == 1;
        drop(failed);
        if first {
            let err = outcome.error.clone().unwrap_or_else(|| "unknown error".into());
            let hint = if outcome.error.as_deref().map(is_rate_limit_error).unwrap_or(false) {
                " Automatic checks back off until the limit resets."
            } else {
                ""
            };
            let _ = crate::feed::push_notification_structured(
                &self.db,
                NotifyKind::System,
                &format!("Source failing · {name}"),
                &format!("{} — no new items from this source until it recovers.{}", err, hint),
                Some("/system"),
                Some("medium"),
                None,
                &source_notification_fields(id, outcome),
            );
        }
    }

    /// Record a rate-limit hit for the backoff factor. Returns the streak.
    async fn note_rate_limit(&self, id: &str) -> i64 {
        let mut m = self.backoff.lock().await;
        let e = m.entry(id.to_string()).or_insert(0);
        *e += 1;
        *e
    }

    async fn clear_rate_limit(&self, id: &str) {
        self.backoff.lock().await.remove(id);
    }

    pub async fn active_tasks(&self) -> Vec<String> {
        let m = self.running.lock().await;
        m.iter().filter(|(_, v)| **v).map(|(k, _)| k.clone()).collect()
    }

    /// Run a source sync right now (manual trigger or timer). Returns None when
    /// the source is already running or disabled.
    pub async fn run_source(&self, id: &str, manual: bool) -> Option<SyncOutcome> {
        if let Err(message) = crate::sources::source_gate(&self.db, id) {
            return Some(crate::sources::source_gate_outcome(id, message));
        }
        let key = format!("source:{id}");
        if !self.begin(&key).await {
            return None;
        }
        let out = self.run_source_locked(id).await;
        self.end(&key).await;
        let _ = manual;
        self.emit("feed");
        self.emit("status");
        out
    }

    /// Run one source sync while the in-flight flag is ALREADY held (the caller
    /// called `begin` and is responsible for `end`). Used by the API handler so
    /// a rejected sync can answer 409 instead of a lying `{"started": true}`.
    pub async fn run_source_locked(&self, id: &str) -> Option<SyncOutcome> {
        if let Err(message) = crate::sources::source_gate(&self.db, id) {
            return Some(crate::sources::source_gate_outcome(id, message));
        }
        let since = crate::db::now();
        let outcome = sync_source(&self.db, &self.client, id).await;
        let interval = crate::sources::source_interval_minutes(&self.db, id);
        let counts = outcome.counts();
        let finished_at = crate::db::now();
        let result_text = if outcome.detail.is_empty() { outcome.error.as_deref() } else { Some(outcome.detail.as_str()) };
        self.db.timer_finish_source(
            &format!("source:{id}"), interval, result_text, outcome.error.as_deref(), outcome.duration_ms,
            id, outcome.status(), outcome.ok && !outcome.partial, &counts, &finished_at,
        );
        // Rate-limit bookkeeping BEFORE the notification (the hint mentions the backoff).
        if !outcome.ok && outcome.error.as_deref().map(is_rate_limit_error).unwrap_or(false) {
            self.note_rate_limit(id).await;
        } else if outcome.ok {
            self.clear_rate_limit(id).await;
        }
        let name = list_sources(&self.db).ok().and_then(|v| v.into_iter().find(|s| s.id == id)).map(|s| s.name).unwrap_or_else(|| id.to_string());
        self.track_source_outcome(id, &name, &outcome).await;
        self.refresh_status();
        if outcome.ok && outcome.inserted > 0 {
            // watchlists → notifications for the newest items
            let new_ids: Vec<String> = {
                let c = self.db.lock();
                c.prepare("SELECT id FROM feed_items WHERE detected_at >= ?1").ok().and_then(|mut s| s.query_map(rusqlite::params![since], |r| r.get::<_, String>(0)).ok().map(|rows| rows.filter_map(|x| x.ok()).collect())).unwrap_or_default()
            };
            let _ = crate::watchlists::process_watchlists(&self.db, &new_ids);
            // expire notifications
            let _ = self.apply_retention();
        }
        Some(outcome)
    }

    pub async fn run_scan_now(&self, project_id: &str, trigger: &str, emit: Option<Box<dyn Fn(&str) + Send + Sync>>) -> Result<ScanRun> {
        let key = format!("scan:{project_id}");
        if !self.begin(&key).await {
            // Do not clear the other scan's in-flight flag: this begin was
            // rejected, so this caller owns no task state.
            return Err(anyhow::anyhow!("A scan for this project is already running"));
        }
        if let Some(f) = &emit { f(&format!("scan-started:{project_id}")); }
        let request = crate::scan::ScanRequest::for_entry_point(&self.db, trigger);
        let res = crate::scan::run_scan_with_owner_and_start(&self.db, project_id, &request, &self.instance_id, self.pid, &self.started_at).await;
        self.db.timer_finish(&key, Some(if res.is_ok() { "ok" } else { "failed" }), res.as_ref().err().map(|e| e.to_string()).as_deref(), 0);
        self.end(&key).await;
        self.refresh_status();
        if let Some(f) = &emit { f(&format!("scan-finished:{project_id}")) }
        self.emit("projects");
        self.emit("findings");
        self.emit("status");
        res
    }

    pub async fn apply_retention(&self) -> Result<usize> {
        let days = self.db.setting_i64("retention_days", 365);
        let cutoff = format_rfc3339(now_utc() - Duration::days(days));
        let c = self.db.lock();
        let n = c.execute("DELETE FROM feed_items WHERE detected_at < ?1", rusqlite::params![cutoff])?;
        let _ = c.execute("DELETE FROM resource_samples WHERE ts < ?1", rusqlite::params![format_rfc3339(now_utc() - Duration::days(14))]);
        Ok(n)
    }

    /// Resolve an NVD cursor that still has pages left (large backfill).
    pub async fn continue_nvd(&self) {
        let st = self.db.get_source_state("nvd");
        let open = st.get("mod_open").and_then(|v| v.as_bool()).unwrap_or(false) || st.get("pub_open").and_then(|v| v.as_bool()).unwrap_or(false);
        if open {
            if self.db.timer_due("source:nvd", 15).is_some() {
                self.run_source("nvd", false).await;
            }
        }
    }

    pub async fn tick(&self) {
        if crate::sources::service_paused(&self.db).unwrap_or(true) {
            return;
        }
        // Sources
        let sources = list_sources(&self.db).unwrap_or_default();
        for s in sources {
            if !s.enabled { continue; }
            let key = format!("source:{}", s.id);
            let effective = self.effective_interval(&s.id, s.interval_minutes).await;
            if self.db.timer_due(&key, effective).is_some() {
                let eng = self.clone();
                tokio::spawn(async move { eng.run_source(&s.id, false).await; });
            }
        }
        // Scheduled scans — gated behind an explicit opt-in (`auto_scans`, default off).
        // Scans never run on their own: the user starts them (button / CLI) unless they
        // deliberately enable automatic rescans in Settings.
        if self.db.setting_bool_strict("auto_scans", false) { // strict: string values must never open the scan gate
            if let Ok(due) = crate::projects::due_scheduled_projects(&self.db) {
                for pid in due {
                    let eng = self.clone();
                    let pname = crate::projects::get_project(&self.db, &pid).ok().flatten().map(|p| p.name).unwrap_or_default();
                    tokio::spawn(async move {
                        let _ = crate::projects::schedule_ran(&eng.db, &pid);
                        if let Ok(run) = eng.run_scan_now(&pid, "schedule", None).await {
                            // The UI toggle "Notify for finished scans" writes
                            // notify_scan_complete; the legacy critical-hits key is
                            // honored as fallback so a previously stored preference
                            // keeps working (default off, matching the UI switch).
                            if run.findings_new > 0 && eng.db.setting_bool_fallback("notify_scan_complete", "notify_critical_asset_hits", false) {
                                let _ = crate::feed::push_notification_structured(
                                    &eng.db, NotifyKind::Scan,
                                    &format!("Scheduled scan · {pname}"),
                                    &format!("{} new finding(s), {} verified", run.findings_new, run.verified_now),
                                    Some(&format!("/assets/{pid}")), None, None,
                                    &crate::feed::NotificationFields {
                                        project_id: Some(pid.clone()),
                                        project_name: Some(pname.clone()),
                                        engine: Some("ephemora-core".into()),
                                        vuln_id: None,
                                        counts: Some(serde_json::json!({
                                            "components": run.components,
                                            "findings": run.findings_total,
                                            "new": run.findings_new,
                                            "resolved": run.resolved_now,
                                            "verified": run.verified_now,
                                            "reopened": run.reopened,
                                        })),
                                        ok: Some(run.status == "ok"),
                                    },
                                );
                            }
                        }
                    });
                }
            }
        }
        // Hourly: outdated components
        if self.db.timer_due("outdated", 720).is_some()
            && self.db.setting_bool_strict("outdated_check_enabled", false)
            && crate::sources::source_gate(&self.db, "patch_updates").is_ok()
        {
            if self.begin("outdated").await {
                let t0 = std::time::Instant::now();
                let res = crate::scanners::check_latest_versions(&self.db, 60).await;
                self.db.timer_finish("outdated", res.as_ref().map(|n| format!("{n} components checked")).ok().as_deref(), res.as_ref().err().map(|e| e.to_string()).as_deref(), t0.elapsed().as_millis() as i64);
                self.end("outdated").await;
                self.emit("components");
            }
        }
        // Daily: retention + vacuum
        if self.db.timer_due("retention", 1440).is_some() {
            let n = self.apply_retention().await.unwrap_or(0);
            self.db.timer_finish("retention", Some(&format!("{n} old feed items removed")), None, 0);
        }
        // 15 s: resource sample
        if self.db.timer_due("resources", 1).is_some() {
            self.usage_now();
            self.sample_resources();
            self.db.timer_finish("resources", None, None, 0);
        }
    }

    /// Manual "check now": synchronously run every enabled feed source whose
    /// interval timer is due and return the REAL result. Sources that are not
    /// due yet are listed with their remaining minutes instead of being
    /// hammered (that is what the automatic schedule is for); sources already
    /// syncing or exceeding the global wait budget are reported honestly —
    /// they keep running in the background and surface via the feed events.
    pub async fn check_now(&self) -> CheckNowResult {
        let t0 = std::time::Instant::now();
        let mut res = CheckNowResult::default();
        if crate::sources::service_paused(&self.db).unwrap_or(true) {
            res.paused = true;
            return res;
        }
        let sources = list_sources(&self.db).unwrap_or_default();
        let mut due: Vec<(String, String)> = Vec::new(); // (id, name)
        for s in sources.iter().filter(|s| s.enabled) {
            let key = format!("source:{}", s.id);
            let effective = self.effective_interval(&s.id, s.interval_minutes).await;
            if self.db.timer_due(&key, effective).is_some() {
                due.push((s.id.clone(), s.name.clone()));
            } else if let Some(mins) = self.db.timer_next_due_minutes(&key, effective) {
                res.not_due.push(serde_json::json!({ "id": s.id, "name": s.name, "minutes": mins }));
            }
        }
        // Global wait budget: a quick incremental check of due sources is
        // usually seconds; anything slower is reported as "still running".
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(45);
        let mut handles: Vec<(String, tokio::task::JoinHandle<Option<SyncOutcome>>)> = Vec::new();
        for (id, _name) in &due {
            let eng = self.clone();
            let idc = id.clone();
            handles.push((id.clone(), tokio::spawn(async move { eng.run_source(&idc, true).await })));
        }
        while !handles.is_empty() {
            // handles were pushed in `due` order, so remove(0) keeps the order
            let (id, handle) = handles.remove(0);
            let name = due.iter().find(|(did, _)| *did == id).map(|(_, n)| n.clone()).unwrap_or_default();
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                res.timed_out.push(id);
                continue;
            }
            match tokio::time::timeout(remaining, handle).await {
                Ok(Ok(Some(out))) => {
                    res.total_new += out.inserted;
                    res.total_affected += out.affected_assets;
                    res.checked.push(CheckSourceResult {
                        id,
                        name,
                        ok: out.ok && !out.partial,
                        status: out.status().to_string(),
                        partial: out.partial,
                        counts: out.counts(),
                        new_items: out.inserted,
                        affected_assets: out.affected_assets,
                        error: out.error,
                        duration_ms: out.duration_ms,
                        detail: out.detail,
                    });
                }
                Ok(Ok(None)) | Ok(Err(_)) => res.skipped_running.push(id),
                Err(_) => res.timed_out.push(id),
            }
        }
        res.waited_ms = t0.elapsed().as_millis() as i64;
        res
    }

    fn acquire_background_lease(&self) -> Result<Option<BackgroundLease>> {
        const KEY: &str = "engine_background_lease";
        self.db.tx(|tx| {
            let existing: Option<String> = tx.query_row("SELECT value FROM settings WHERE key = ?1", rusqlite::params![KEY], |r| r.get(0)).optional()?;
            if let Some(raw) = existing {
                let value: serde_json::Value = serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("invalid background engine lease"))?;
                let owner = value.get("owner").and_then(|v| v.as_str());
                let pid = value.get("pid").and_then(|v| v.as_u64()).and_then(|v| u32::try_from(v).ok());
                let (Some(_owner), Some(pid)) = (owner, pid) else {
                    return Err(anyhow::anyhow!("invalid background engine lease"));
                };
                if pid_alive(pid) { return Ok(None); }
            }
            let lease = serde_json::json!({"owner": self.instance_id, "pid": self.pid, "started_at": crate::db::now()});
            tx.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                rusqlite::params![KEY, lease.to_string()],
            )?;
            Ok(Some(BackgroundLease { db: self.db.clone(), owner: self.instance_id.clone() }))
        })
    }

    /// Fail only runs whose owner is demonstrably gone. A live PID (including
    /// another Engine in this process) is never touched. A self-PID row is not
    /// blindly preserved: if its owner is not this Engine and no in-process
    /// scan registration exists, the PID may have been reused after a restart.
    /// Legacy/malformed rows without a usable owner are left for inspection.
    fn cleanup_stale_scans(&self) -> Result<usize> {
        let rows: Vec<(String, Option<String>, Option<i64>)> = {
            let c = self.db.lock();
            let mut statement = c.prepare("SELECT id, owner_id, owner_pid FROM scan_runs WHERE status = 'running'")?;
            let rows = statement.query_map([], |r| Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<i64>>(2)?,
            )))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        let mut cleaned = 0;
        for (run_id, owner_id, owner_pid) in rows {
            let stale = match (owner_id.as_deref(), owner_pid) {
                (Some(owner), Some(pid)) if owner == self.instance_id.as_str() && pid == i64::from(self.pid) => false,
                (Some(_), Some(pid)) if pid == i64::from(self.pid) => {
                    // Another live Engine in this process registers its runs.
                    // An unregistered row with the same PID is stale/PID-reuse
                    // evidence, not proof of a live owner.
                    !crate::scanners::scan_is_registered(&run_id)
                }
                (Some(_), Some(pid)) if pid > 0 => match u32::try_from(pid) {
                    Ok(pid) => !pid_alive(pid),
                    Err(_) => false,
                },
                _ => false,
            };
            if !stale { continue; }
            let updated = self.db.tx(|tx| {
                let updated = tx.execute(
                    "UPDATE scan_runs SET status = 'failed', error = 'Interrupted by engine restart', finished_at = ?2 WHERE id = ?1 AND status = 'running' AND owner_pid IS ?3 AND owner_id IS ?4",
                    rusqlite::params![run_id, crate::db::now(), owner_pid, owner_id],
                )?;
                if updated > 0 {
                    tx.execute("DELETE FROM scan_leases WHERE run_id = ?1", rusqlite::params![run_id])?;
                    tx.execute("DELETE FROM scan_progress WHERE run_id = ?1", rusqlite::params![run_id])?;
                }
                Ok(updated)
            })?;
            cleaned += updated;
        }
        Ok(cleaned)
    }

    /// The background loop. The first sync runs right away.
    pub fn run_loop(self) {
        let lease = match self.acquire_background_lease() {
            Ok(Some(lease)) => lease,
            Ok(None) => return, // another live engine owns this database
            Err(e) => {
                eprintln!("Background engine lease failed: {e:#}");
                return;
            }
        };
        if let Err(e) = self.cleanup_stale_scans() {
            eprintln!("Stale scan cleanup failed: {e:#}");
            return;
        }
        // Restore "installed_at" for backfill computation only after the lease
        // has been acquired; a second engine must not mutate shared state.
        if self.db.get_setting("installed_at").is_none() {
            let _ = self.db.set_setting("installed_at", &serde_json::json!(crate::db::now()));
        }
        let eng = self.clone();
        tokio::spawn(async move {
            let _lease = lease;
            loop {
                eng.tick().await;
                eng.refresh_status();
                eng.emit("status");
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
        });
    }

    pub fn sample_resources(&self) {
        let rss = rss_mb();
        let cpu = cpu_times().map(|c| c.0 + c.1).unwrap_or(0);
        let c = self.db.lock();
        let _ = c.execute("INSERT OR REPLACE INTO resource_samples (ts, rss_mb, cpu_seconds) VALUES (?1, ?2, ?3)", rusqlite::params![crate::db::now(), rss, cpu as f64 / 100.0]);
    }

    /// Last N resource samples for the CPU overview (oldest first).
    pub fn resource_history(&self, limit: usize) -> Vec<(String, f64, f64)> {
        let c = self.db.lock();
        let rows: Vec<(String, f64, f64)> = c.prepare("SELECT ts, rss_mb, cpu_seconds FROM resource_samples ORDER BY ts DESC LIMIT ?1").ok().and_then(|mut s| s.query_map(rusqlite::params![limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).ok().map(|x| x.filter_map(|y| y.ok()).collect())).unwrap_or_default();
        let mut out: Vec<(String, f64, f64)> = Vec::new();
        let mut prev: Option<(f64, OffsetDateTime)> = None;
        for (ts, rss, cpu) in rows.into_iter().rev() {
            let dt = parse_dt(&ts);
            let pct = match (prev, dt) {
                (Some((pc, pt)), Some(d)) => { let secs = (d - pt).whole_milliseconds().max(500) as f64 / 1000.0; ((cpu - pc).max(0.0) / secs * 100.0).min(100.0) }
                _ => 0.0,
            };
            if let Some(d) = dt { prev = Some((cpu, d)); }
            out.push((ts, rss, pct));
        }
        out
    }

    /// Compute the status, include active tasks, persist it so the tray and
    /// other processes (CLI, MCP) can read it without a running dashboard.
    pub fn refresh_status(&self) -> Status {
        let active = self.running.try_lock().map(|m| m.iter().filter(|(_, v)| **v).map(|(k, _)| k.clone()).collect::<Vec<_>>()).unwrap_or_default();
        let mut st = self.status();
        st.pending_work = active.len() as i64;
        st.active = active;
        let _ = self.db.set_setting("status", &serde_json::to_value(&st).unwrap_or_default());
        st
    }

    pub fn status(&self) -> Status {
        let db = &self.db;
        let paused = db.setting_bool("service_paused", false);
        let c = db.lock();
        let mut st = Status::default();
        st.running = true;
        st.online = true;
        st.paused = paused;
        st.started_at = self.started_at.clone();
        st.pid = self.pid;
        st.version = env!("CARGO_PKG_VERSION").to_string();
        st.unread_feed = c.query_row("SELECT COUNT(*) FROM feed_items WHERE read_at IS NULL", [], |r| r.get(0)).unwrap_or(0);
        let notif_unread: i64 = c.query_row("SELECT COUNT(*) FROM notifications WHERE read_at IS NULL", [], |r| r.get(0)).unwrap_or(0);
        st.unread_notifications = notif_unread;
        // critical: unread critical asset-hit notifications or unread feed items touching critical findings
        let crit_notif: i64 = c.query_row("SELECT COUNT(*) FROM notifications WHERE read_at IS NULL AND kind = 'asset_critical'", [], |r| r.get(0)).unwrap_or(0);
        let crit_feed: i64 = c.query_row("SELECT COUNT(*) FROM feed_items f WHERE f.read_at IS NULL AND f.read_at IS NULL AND EXISTS (SELECT 1 FROM findings fd WHERE fd.status IN ('open','in_progress') AND fd.severity = 'critical' AND (fd.cve_id = f.cve_id OR fd.vuln_id = f.cve_id OR fd.vuln_id = f.other_id))", [], |r| r.get(0)).unwrap_or(0);
        st.critical_assets_unread = crit_notif.max(crit_feed);
        st.o_state = if st.critical_assets_unread > 0 { "critical".into() } else if st.unread_feed > 0 || notif_unread > 0 { "new".into() } else { "none".into() };
        let timers: Vec<EngineTimer> = c.prepare("SELECT name, interval_minutes, last_run_at, last_result, last_error, last_duration_ms, runs, source, status, ok, counts, duration_ms, finished_at FROM engine_timers ORDER BY name").ok().and_then(|mut s| {
            s.query_map([], |r| {
                let counts: Option<String> = r.get(10)?;
                Ok(EngineTimer {
                    name: r.get(0)?, interval_minutes: r.get(1)?, last_run_at: r.get(2)?, last_result: r.get(3)?,
                    last_error: r.get(4)?, last_duration_ms: r.get(5)?, runs: r.get(6)?, source: r.get(7)?,
                    status: r.get(8)?, ok: r.get::<_, Option<i64>>(9)?.map(|v| v != 0),
                    counts: counts.and_then(|v| serde_json::from_str(&v).ok()), duration_ms: r.get(11)?, finished_at: r.get(12)?,
                })
            }).ok().map(|rows| rows.filter_map(|x| x.ok()).collect::<Vec<_>>())
        }).unwrap_or_default();
        st.timers = timers;
        drop(c);
        st.sources = list_sources(&self.db).unwrap_or_default();
        let mut next: Option<(String, String)> = None;
        for s in &st.sources {
            if !s.enabled { continue; }
            let due = parse_dt(s.last_run_at.as_deref().unwrap_or("")).map(|d| d + Duration::minutes(s.interval_minutes)).unwrap_or_else(now_utc);
            let due_s = format_rfc3339(due);
            if next.as_ref().map(|(_, t)| due_s < *t).unwrap_or(true) { next = Some((s.name.clone(), due_s)); }
        }
        st.next_source = next;
        // strict gate: string values must never open the scan gate
        st.next_scan = if self.db.setting_bool_strict("auto_scans", false) { next_scan(&self.db) } else { None };
        let up = parse_dt(&self.started_at).map(|d| (now_utc() - d).whole_seconds()).unwrap_or(0);
        st.uptime_seconds = up;
        st.rss_mb = rss_mb();
        st.cpu_percent = match (self.t0, cpu_times(), up) {
            (Some(t0), Some(t1), _) => { let d = (t1.0 + t1.1).saturating_sub(t0.0 + t0.1); ((d as f64) / (up.max(1) as f64)).min(100.0) }
            _ => 0.0,
        };
        st
    }

    /// Latest resource sample as (rss_mb, cpu_percent). Called on every tick.
    pub fn usage_now(&self) -> (f64, f64) {
        let now_cpu = cpu_times().map(|c| (c.0 + c.1) as f64 / 100.0).unwrap_or(0.0);
        let c = self.db.lock();
        let prev: Option<(f64, String)> = c.query_row("SELECT cpu_seconds, ts FROM resource_samples ORDER BY ts DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).ok();
        let cpu_pct = match prev {
            Some((p, ts)) => {
                let dt = parse_dt(&ts).map(|t| (now_utc() - t).whole_seconds().max(1) as f64).unwrap_or(1.0);
                ((now_cpu - p).max(0.0) / dt * 100.0).min(100.0)
            }
            None => 0.0,
        };
        drop(c);
        let _ = self.db.set_setting("cpu_percent", &serde_json::json!(cpu_pct));
        (rss_mb(), cpu_pct)
    }
}

struct BackgroundLease { db: Arc<Db>, owner: String }

impl Drop for BackgroundLease {
    fn drop(&mut self) {
        const KEY: &str = "engine_background_lease";
        let c = self.db.lock();
        let current: Option<String> = c.query_row("SELECT value FROM settings WHERE key = ?1", rusqlite::params![KEY], |r| r.get(0)).optional().ok().flatten();
        let owned = current.and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|value| value.get("owner").and_then(|v| v.as_str()).map(str::to_string))
            .map(|owner| owner == self.owner)
            .unwrap_or(false);
        if owned { let _ = c.execute("DELETE FROM settings WHERE key = ?1", rusqlite::params![KEY]); }
    }
}

#[cfg(any(windows, test))]
fn csv_field(line: &str, wanted: usize) -> Option<String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(field);
                field = String::new();
            }
            _ => field.push(ch),
        }
    }
    fields.push(field);
    fields.get(wanted).cloned()
}

#[cfg(any(windows, test))]
fn tasklist_csv_has_pid(output: &str, pid: u32) -> bool {
    output.lines().any(|line| {
        // tasklist CSV columns are Image Name, PID, Session Name, ... .
        csv_field(line, 1).and_then(|value| value.trim().parse::<u32>().ok()) == Some(pid)
    })
}

#[cfg(unix)]
pub(crate) fn pid_alive(pid: u32) -> bool {
    if pid == 0 { return false; }
    if pid == std::process::id() { return true; }
    let output = std::process::Command::new("kill")
        .arg("-0")
        .arg(pid.to_string())
        .stdin(std::process::Stdio::null())
        .output();
    match output {
        Ok(output) if output.status.success() => true,
        Ok(output) => {
            // kill(1) uses a failing status for both ESRCH and EPERM. Only a
            // definite missing-process result is stale; permission/unknown
            // outcomes remain conservative and are not cleaned.
            let error = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
            !(error.contains("no such process")
                || error.contains("not found")
                || error.contains("illegal process id")
                || error.contains("invalid process id"))
        }
        Err(_) => true, // fail closed: an unknown liveness result is not stale
    }
}

#[cfg(windows)]
pub(crate) fn pid_alive(pid: u32) -> bool {
    if pid == 0 { return false; }
    if pid == std::process::id() { return true; }
    let filter = format!("PID eq {pid}");
    let output = std::process::Command::new("tasklist")
        .args(["/FI", filter.as_str(), "/FO", "CSV", "/NH"])
        .stdin(std::process::Stdio::null())
        .output();
    match output {
        Ok(output) if output.status.success() => {
            tasklist_csv_has_pid(&String::from_utf8_lossy(&output.stdout), pid)
        }
        // A missing tasklist or an unreadable response is not proof that the
        // owner died. Keep the lease/scan rather than deleting a live owner.
        _ => true,
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn pid_alive(_pid: u32) -> bool {
    // No portable standard-library process-liveness API exists on this
    // target. Conservatively preserve the owner (fail closed against data
    // loss); a native integration must provide a real liveness check before
    // enabling stale cleanup on such a platform.
    true
}

fn next_scan(db: &Db) -> Option<(String, String)> {
    let c = db.lock();
    c.query_row("SELECT p.name, s.next_run_at FROM scan_schedules s JOIN projects p ON p.id = s.project_id WHERE s.enabled = 1 AND s.next_run_at IS NOT NULL ORDER BY s.next_run_at LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?))).ok()
}

/// One checked feed source in a manual "check now" run.
#[derive(Debug, Serialize, Default)]
pub struct CheckSourceResult {
    pub id: String,
    pub name: String,
    pub ok: bool,
    /// Structured result state: `ok`, `partial` or `error`.
    pub status: String,
    pub partial: bool,
    pub counts: serde_json::Value,
    pub new_items: i64,
    pub affected_assets: i64,
    pub error: Option<String>,
    pub duration_ms: i64,
    pub detail: String,
}

/// Result of the manual "check now": real per-source outcomes for every source
/// whose interval timer was due, plus honest reporting for the rest.
#[derive(Debug, Serialize, Default)]
pub struct CheckNowResult {
    /// Engine is paused — nothing was checked.
    pub paused: bool,
    pub checked: Vec<CheckSourceResult>,
    /// Enabled sources that were not due yet: no re-fetch, next automatic check in `minutes`.
    pub not_due: Vec<serde_json::Value>,
    /// Already syncing when the check started (their result lands via the usual feed events).
    pub skipped_running: Vec<String>,
    /// Exceeded the wait budget but keep running in the background.
    pub timed_out: Vec<String>,
    pub total_new: i64,
    pub total_affected: i64,
    pub waited_ms: i64,
}

pub fn list_sources(db: &Db) -> Result<Vec<SourceStatus>> {
    let c = db.lock();
    let rows = c
        .prepare("SELECT s.id, s.name, s.description, s.url, s.enabled, s.interval_minutes, s.last_run_at, s.last_success_at, s.last_error, s.state, (SELECT COUNT(*) FROM feed_items f WHERE
                LOWER(f.source) = LOWER(s.name)
                OR LOWER(f.source) LIKE LOWER(s.name) || '%'
                OR (s.id = 'nvd' AND LOWER(f.source) = 'nvd')
                OR (s.id = 'nvd_keyword' AND LOWER(f.source) = 'vendor advisory')
                OR (s.id = 'github_advisories' AND LOWER(f.source) IN ('github', 'github advisories'))
                OR (s.id = 'patch_updates' AND LOWER(f.source) = 'patch updates')
                OR (s.id = 'exploit_intel' AND (LOWER(f.source) LIKE 'exploit%' OR LOWER(f.event_type) IN ('kev_added', 'exploit_intel')))
            ), s.last_result, s.last_result_status, s.last_result_ok, s.last_result_counts, s.last_result_duration_ms, s.last_result_finished_at FROM sources s ORDER BY s.rowid")?
        .query_map([], |r| {
            let st: String = r.get(9)?;
            let counts: Option<String> = r.get(14)?;
            Ok(SourceStatus {
                id: r.get(0)?, name: r.get(1)?, description: r.get(2)?, url: r.get(3)?, enabled: bool_col(r, 4)?, interval_minutes: r.get(5)?,
                last_run_at: r.get(6)?, last_success_at: r.get(7)?, last_error: r.get(8)?, state: serde_json::from_str(&st).unwrap_or(serde_json::Value::Null), items_total: r.get(10)?,
                last_result: r.get(11)?, last_result_status: r.get(12)?,
                last_result_ok: r.get::<_, Option<i64>>(13)?.map(|v| v != 0),
                last_result_counts: counts.and_then(|v| serde_json::from_str(&v).ok()),
                last_result_duration_ms: r.get(15)?, last_result_finished_at: r.get(16)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn update_source(db: &Db, id: &str, enabled: Option<bool>, interval_minutes: Option<i64>) -> Result<()> {
    let c = db.lock();
    c.execute("UPDATE sources SET enabled = COALESCE(?2, enabled), interval_minutes = COALESCE(?3, interval_minutes) WHERE id = ?1", rusqlite::params![id, enabled.map(|b| b as i64), interval_minutes.map(|m| m.clamp(5, 60 * 24 * 30))])?;
    Ok(())
}

// -------- resource helpers (portable, std only) --------

fn cpu_times() -> Option<(u64, u64)> {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("ps").args(["-o", "time=", "-p", &std::process::id().to_string()]).output().ok()?;
        let s = String::from_utf8_lossy(&out.stdout);
        let s = s.trim();
        // format [[dd-]hh:]mm:ss[.cc]
        let (main, frac) = s.split_once('.').unwrap_or((s, ""));
        let frac_centi: u64 = frac.chars().take(2).collect::<String>().parse().unwrap_or(0);
        let parts: Vec<&str> = main.split(':').collect();
        let mut secs: u64 = 0;
        for p in parts { if let Ok(n) = p.parse::<u64>() { secs = secs * 60 + n; } }
        Some((secs, frac_centi))
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
        let after = stat.rsplit_once(") ")?.1;
        let f: Vec<&str> = after.split_whitespace().collect();
        let utime: u64 = f.get(11)?.parse().ok()?;
        let stime: u64 = f.get(12)?.parse().ok()?;
        Some(((utime + stime) / 100, 0))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

pub fn rss_mb() -> f64 {
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output();
        if let Ok(o) = out {
            if let Ok(kb) = String::from_utf8_lossy(&o.stdout).trim().parse::<f64>() { return kb / 1024.0; }
        }
        // fallback: maxrss via getrusage is not available in std; report 0
        0.0
    }
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest.split_whitespace().next().and_then(|x| x.parse::<f64>().ok()) { return kb / 1024.0; }
            }
        }
        0.0
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{new_id, now};
    use rusqlite::params;

    fn engine() -> (tempfile::TempDir, Engine) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let eng = Engine::new(Arc::new(db)).unwrap();
        (dir, eng)
    }

    fn add_feed(eng: &Engine, cve: Option<&str>) {
        let item = crate::feed::NewFeedItem {
            event_type: "new_cve".into(),
            source: "test".into(),
            source_id: format!("src-{}", new_id()),
            cve_id: cve.map(|s| s.to_string()),
            title: format!("{} test event", cve.unwrap_or("CVE-2099-0001")),
            summary: "engine test".into(),
            severity: Some("high".into()),
            ..Default::default()
        };
        assert!(crate::feed::insert_feed_item(&eng.db.lock(), &item).unwrap());
    }

    /// Project + component + finding for the given vuln id / severity / status.
    fn add_finding(eng: &Engine, vuln_id: &str, cve_id: Option<&str>, severity: &str, status: &str) -> String {
        let ts = now();
        let pid = new_id();
        let cid = new_id();
        let fid = new_id();
        let c = eng.db.lock();
        c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, 'Engine test', ?2, ?2)", params![pid, ts]).unwrap();
        c.execute("INSERT INTO components (id, project_id, name, version, created_at, updated_at) VALUES (?1, ?2, 'openssl', '3.0.0', ?3, ?3)", params![cid, pid, ts]).unwrap();
        c.execute(
            "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, first_seen, last_seen, status_changed_at) VALUES (?1, ?2, ?3, ?4, ?5, 'osv', ?6, ?7, ?8, ?8, ?8)",
            params![fid, pid, cid, vuln_id, cve_id, severity, status, ts],
        )
        .unwrap();
        fid
    }

    #[test]
    fn scheduled_scans_are_gated_behind_auto_scans() {
        let (_dir, eng) = engine();
        // A project with an ENABLED schedule that is already due.
        let ts = now();
        let pid = new_id();
        {
            let c = eng.db.lock();
            c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, 'Schedule test', ?2, ?2)", params![pid, ts]).unwrap();
        }
        crate::projects::set_schedule(&eng.db, &pid, true, 5).unwrap();
        // Default (opt-in off): the engine reports no upcoming automatic scan…
        assert!(eng.status().next_scan.is_none(), "auto_scans defaults to off — nothing may be scheduled");
        // …and the tick must not fire a scheduled scan either.
        // (tick() spawns async scans; with the gate the schedule must stay untouched)
        // Opting in: the schedule becomes visible again.
        eng.db.set_setting("auto_scans", &serde_json::json!(true)).unwrap();
        assert!(eng.status().next_scan.is_some(), "after opting in, the schedule is honoured");
    }

    #[test]
    fn new_builds_offline_and_begins_default_status() {        let (_dir, eng) = engine();
        let st = eng.status();
        assert!(st.running);
        assert!(st.online);
        assert!(!st.paused);
        assert_eq!(st.o_state, "none");
        assert_eq!(st.unread_feed, 0);
        assert_eq!(st.unread_notifications, 0);
        assert_eq!(st.critical_assets_unread, 0);
        assert_eq!(st.pid, std::process::id());
        assert_eq!(st.version, env!("CARGO_PKG_VERSION"));
        assert!(!st.started_at.is_empty());
        // seeded sources are always present
        assert!(st.sources.iter().any(|s| s.id == "nvd"));
    }

    #[test]
    fn unread_feed_item_sets_state_new() {
        let (_dir, eng) = engine();
        add_feed(&eng, Some("CVE-2099-0001"));
        let st = eng.status();
        assert_eq!(st.unread_feed, 1);
        assert_eq!(st.unread_notifications, 0);
        assert_eq!(st.critical_assets_unread, 0);
        assert_eq!(st.o_state, "new");

        // Once read, a non-critical notification is still enough for "new".
        let note = crate::feed::push_notification(&eng.db, NotifyKind::NewCve, "Hello", "body", None, None, None).unwrap();
        crate::feed::mark_notification_read(&eng.db, note).unwrap();
        assert_eq!(crate::feed::mark_all_feed_read(&eng.db, None).unwrap(), 1);
        crate::feed::push_notification(&eng.db, NotifyKind::NewCve, "Hello 2", "body", None, None, None).unwrap();
        let st = eng.status();
        assert_eq!(st.unread_feed, 0);
        assert_eq!(st.unread_notifications, 1);
        assert_eq!(st.o_state, "new");

        // Everything read → back to "none".
        crate::feed::mark_all_notifications_read(&eng.db).unwrap();
        let st = eng.status();
        assert_eq!(st.unread_notifications, 0);
        assert_eq!(st.o_state, "none");
    }

    #[test]
    fn unread_critical_asset_notification_sets_state_critical() {
        let (_dir, eng) = engine();
        add_feed(&eng, Some("CVE-2099-0002"));
        crate::feed::push_notification(&eng.db, NotifyKind::AssetCritical, "Critical asset hit", "body", Some("/assets/x"), Some("critical"), Some("CVE-2099-0002")).unwrap();
        let st = eng.status();
        assert!(st.critical_assets_unread > 0, "expected critical_assets_unread > 0, got {}", st.critical_assets_unread);
        assert!(st.unread_notifications >= 1);
        assert_eq!(st.o_state, "critical");

        // Marking the notification read drops the state back to "new" (feed item still unread).
        crate::feed::mark_all_notifications_read(&eng.db).unwrap();
        let st = eng.status();
        assert_eq!(st.critical_assets_unread, 0);
        assert_eq!(st.o_state, "new");
    }

    #[test]
    fn unread_feed_item_touching_critical_finding_sets_state_critical() {
        let (_dir, eng) = engine();
        add_finding(&eng, "CVE-2099-0003", Some("CVE-2099-0003"), "critical", "open");
        add_feed(&eng, Some("CVE-2099-0003"));
        let st = eng.status();
        assert_eq!(st.unread_notifications, 0, "no notification rows expected");
        assert!(st.critical_assets_unread >= 1);
        assert_eq!(st.o_state, "critical");

        // Same feed item against a non-critical finding stays "new".
        let (_dir2, eng2) = engine();
        add_finding(&eng2, "CVE-2099-0004", Some("CVE-2099-0004"), "high", "open");
        add_feed(&eng2, Some("CVE-2099-0004"));
        let st2 = eng2.status();
        assert_eq!(st2.critical_assets_unread, 0);
        assert_eq!(st2.o_state, "new");
    }

    #[test]
    fn paused_setting_is_reflected_and_refresh_status_persists() {
        let (_dir, eng) = engine();
        eng.db.set_setting("service_paused", &serde_json::json!(true)).unwrap();
        add_feed(&eng, None);
        let st = eng.refresh_status();
        assert!(st.paused);
        assert_eq!(st.o_state, "new");
        assert_eq!(st.pending_work, 0);
        let persisted = eng.db.get_setting("status").expect("status setting persisted");
        assert_eq!(persisted["o_state"], "new");
        assert_eq!(persisted["unread_feed"], 1);
    }

    #[tokio::test]
    async fn run_scan_now_paused_git_scan_fails_before_network() {
        let (_dir, eng) = engine();
        let p = crate::projects::create_project(&eng.db, &crate::projects::NewProject {
            name: "paused git".into(),
            source_type: "git".into(),
            source_uri: Some("not-a-url".into()),
            ..Default::default()
        }).unwrap();
        eng.db.set_setting("service_paused", &serde_json::json!(true)).unwrap();
        let err = eng.run_scan_now(&p.id, "cli", None).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("Network access is disabled"), "paused entry point must use the network policy: {msg}");
        assert!(!msg.contains("git clone"), "the Git process must not be reached: {msg}");
    }

    #[test]
    fn begin_end_tracks_active_tasks_once() {
        let (_dir, eng) = engine();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            assert!(eng.begin("source:x").await);
            assert!(!eng.begin("source:x").await, "second begin must be rejected");
            assert_eq!(eng.active_tasks().await, vec!["source:x".to_string()]);
            eng.end("source:x").await;
            assert!(eng.active_tasks().await.is_empty());
            assert!(eng.begin("source:x").await, "can restart after end");
        });
    }

    #[test]
    fn apply_retention_removes_only_old_feed_items() {
        let (_dir, eng) = engine();
        let old_ts = format_rfc3339(now_utc() - Duration::days(400));
        let new_ts = now();
        {
            let c = eng.db.lock();
            c.execute(
                "INSERT INTO feed_items (id, event_type, source, source_id, title, detected_at) VALUES ('old', 'new_cve', 'test', 'old', 'old item', ?1)",
                params![old_ts],
            )
            .unwrap();
            c.execute(
                "INSERT INTO feed_items (id, event_type, source, source_id, title, detected_at) VALUES ('fresh', 'new_cve', 'test', 'fresh', 'fresh item', ?1)",
                params![new_ts],
            )
            .unwrap();
        }
        let removed = rt_block(eng.apply_retention()).unwrap();
        assert_eq!(removed, 1);
        let remaining: i64 = eng.db.lock().query_row("SELECT COUNT(*) FROM feed_items WHERE id = 'fresh'", [], |r| r.get(0)).unwrap();
        assert_eq!(remaining, 1);
        assert_eq!(eng.status().unread_feed, 1);
    }

    #[tokio::test]
    async fn retention_async_wrapper_keeps_fresh_items() {
        let (_dir, eng) = engine();
        add_feed(&eng, Some("CVE-2099-0005"));
        let removed = eng.apply_retention().await.unwrap();
        assert_eq!(removed, 0);
        assert_eq!(eng.status().unread_feed, 1);
    }

    fn rt_block<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(fut)
    }

    /// Harte Regel: Scans laufen NIE automatisch. Das Gate darf nur durch ein
    /// echtes JSON-Bool `true` öffnen — auch wenn (z. B. per API-Patch) ein
    /// String wie "yes"/"true" in die Settings gelangt ist.
    #[test]
    fn auto_scans_gate_stays_closed_for_string_values() {
        let (_dir, eng) = engine();
        let ts = now();
        let pid = new_id();
        {
            let c = eng.db.lock();
            c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, 'Gate string test', ?2, ?2)", params![pid, ts]).unwrap();
        }
        crate::projects::set_schedule(&eng.db, &pid, true, 5).unwrap();
        for stray in ["yes", "true", "1", "on"] {
            eng.db.set_setting("auto_scans", &serde_json::json!(stray)).unwrap();
            assert!(eng.status().next_scan.is_none(), "auto_scans={stray:?} (string) must NOT open the scan gate");
            assert!(!eng.db.setting_bool_strict("auto_scans", false), "strict read of {stray:?} must be false");
        }
        // Only a real JSON bool opens it (documented opt-in format).
        eng.db.set_setting("auto_scans", &serde_json::json!(true)).unwrap();
        assert!(eng.status().next_scan.is_some(), "real bool true opens the gate");
        eng.db.set_setting("auto_scans", &serde_json::json!(false)).unwrap();
        assert!(eng.status().next_scan.is_none());
    }

    #[test]
    fn background_lease_excludes_a_second_engine_and_releases() {
        let (_dir, first) = engine();
        let second = Engine::new(first.db.clone()).unwrap();
        let lease = first.acquire_background_lease().unwrap().expect("first engine must acquire the lease");
        assert!(second.acquire_background_lease().unwrap().is_none(), "a live second engine must not take over");
        drop(lease);
        assert!(second.acquire_background_lease().unwrap().is_some(), "lease must be reusable after release");
    }

    #[test]
    fn stale_cleanup_preserves_live_owner_and_scopes_progress_deletion() {
        let (_dir, eng) = engine();
        let ts = now();
        let active_project = new_id();
        let stale_project = new_id();
        // Use a real, reaped child PID instead of a hard-coded value such as
        // u32::MAX. Different operating systems classify that value differently.
        let mut child = if cfg!(windows) {
            std::process::Command::new("cmd").args(["/C", "exit", "0"]).spawn().unwrap()
        } else {
            std::process::Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap()
        };
        let dead_pid = child.id();
        child.wait().unwrap();
        {
            let c = eng.db.lock();
            for project in [&active_project, &stale_project] {
                c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, 'owner test', ?2, ?2)", params![project, ts]).unwrap();
            }
            c.execute(
                "INSERT INTO scan_runs (id, project_id, status, trigger, started_at, owner_id, owner_pid) VALUES ('active-run', ?1, 'running', 'test', ?2, 'engine-a', ?3)",
                params![active_project, ts, eng.pid as i64],
            ).unwrap();
            c.execute(
                "INSERT INTO scan_runs (id, project_id, status, trigger, started_at, owner_id, owner_pid) VALUES ('stale-run', ?1, 'running', 'test', ?2, 'dead-engine', ?3)",
                params![stale_project, ts, i64::from(dead_pid)],
            ).unwrap();
            c.execute("INSERT INTO scan_progress (project_id, run_id, step) VALUES (?1, 'active-run', 'active')", params![active_project]).unwrap();
            c.execute("INSERT INTO scan_progress (project_id, run_id, step) VALUES (?1, 'stale-run', 'stale')", params![stale_project]).unwrap();
        }
        // The other owner is live in this process because its run is
        // registered; an unregistered self-PID row is handled separately below.
        let active_registration = crate::scanners::register_scan("active-run");
        assert_eq!(eng.cleanup_stale_scans().unwrap(), 1);
        let c = eng.db.lock();
        let active_status: String = c.query_row("SELECT status FROM scan_runs WHERE id = 'active-run'", [], |r| r.get(0)).unwrap();
        let stale_status: String = c.query_row("SELECT status FROM scan_runs WHERE id = 'stale-run'", [], |r| r.get(0)).unwrap();
        assert_eq!(active_status, "running");
        assert_eq!(stale_status, "failed");
        assert!(c.query_row("SELECT 1 FROM scan_progress WHERE run_id = 'active-run'", [], |_| Ok(())).optional().unwrap().is_some());
        assert!(c.query_row("SELECT 1 FROM scan_progress WHERE run_id = 'stale-run'", [], |_| Ok(())).optional().unwrap().is_none());
        drop(c);
        drop(active_registration);
    }

    #[test]
    fn stale_cleanup_distinguishes_self_pid_reuse_from_a_registered_owner() {
        let (_dir, eng) = engine();
        let ts = now();
        let project = new_id();
        {
            let c = eng.db.lock();
            c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, 'pid reuse', ?2, ?2)", params![project, ts]).unwrap();
            for (run_id, owner) in [("reused-run", "old-engine"), ("registered-run", "other-engine")] {
                c.execute(
                    "INSERT INTO scan_runs (id, project_id, status, trigger, started_at, owner_id, owner_pid) VALUES (?1, ?2, 'running', 'test', ?3, ?4, ?5)",
                    params![run_id, project, ts, owner, eng.pid as i64],
                ).unwrap();
            }
        }
        let registration = crate::scanners::register_scan("registered-run");
        assert_eq!(eng.cleanup_stale_scans().unwrap(), 1, "only the unregistered self-PID row is stale");
        let c = eng.db.lock();
        let reused: String = c.query_row("SELECT status FROM scan_runs WHERE id = 'reused-run'", [], |r| r.get(0)).unwrap();
        let registered: String = c.query_row("SELECT status FROM scan_runs WHERE id = 'registered-run'", [], |r| r.get(0)).unwrap();
        assert_eq!(reused, "failed");
        assert_eq!(registered, "running");
        drop(c);
        drop(registration);
    }

    #[test]
    fn windows_tasklist_parser_requires_an_exact_pid() {
        assert!(tasklist_csv_has_pid("\"trace.exe\",\"123\",\"Console\",\"1\",\"10,000 K\"", 123));
        assert!(tasklist_csv_has_pid("\"trace, special.exe\",\"123\",\"Console\",\"1\",\"10,000 K\"", 123));
        assert!(!tasklist_csv_has_pid("\"trace.exe\",\"1234\",\"Console\",\"1\",\"10,000 K\"", 123));
        assert!(!tasklist_csv_has_pid("INFO: No tasks are running", 123));
    }
}
