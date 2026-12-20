//! SQLite persistence. A single connection guarded by a mutex keeps the
//! engine simple and predictable; all work critical for consistency happens
//! inside SQL transactions.

use anyhow::{Context, Result};
use chrono::{Duration, Utc};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde_json::Value;
use std::path::{Path, PathBuf};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS cves (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'Received',
  source_identifier TEXT,
  published TEXT,
  modified TEXT,
  title TEXT,
  summary TEXT,
  technical_details TEXT,
  severity TEXT NOT NULL DEFAULT 'unknown',
  cvss31_score REAL, cvss31_vector TEXT,
  cvss40_score REAL, cvss40_vector TEXT,
  cvss2_score REAL,
  cwes TEXT NOT NULL DEFAULT '[]',
  epss_score REAL, epss_percentile REAL, epss_updated TEXT,
  kev INTEGER NOT NULL DEFAULT 0, kev_date_added TEXT, kev_due_date TEXT,
  kev_ransomware TEXT, kev_required_action TEXT,
  has_exploit INTEGER NOT NULL DEFAULT 0, exploit_maturity TEXT,
  affected_products TEXT NOT NULL DEFAULT '[]',
  refs TEXT NOT NULL DEFAULT '[]',
  fix_versions TEXT NOT NULL DEFAULT '[]',
  workarounds TEXT NOT NULL DEFAULT '[]',
  merged_ids TEXT NOT NULL DEFAULT '[]',
  nvd_synced INTEGER NOT NULL DEFAULT 0,
  osv_synced INTEGER NOT NULL DEFAULT 0,
  local_match INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cves_published ON cves(published);
CREATE INDEX IF NOT EXISTS idx_cves_severity ON cves(severity);
CREATE INDEX IF NOT EXISTS idx_cves_modified ON cves(modified);

CREATE TABLE IF NOT EXISTS feed_items (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  source TEXT NOT NULL,
  source_id TEXT NOT NULL,
  source_url TEXT,
  cve_id TEXT,
  other_id TEXT,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  technical_details TEXT,
  severity TEXT,
  cvss_score REAL,
  epss_score REAL,
  affected_products TEXT NOT NULL DEFAULT '[]',
  original_link TEXT,
  published_at TEXT,
  detected_at TEXT NOT NULL,
  read_at TEXT,
  payload TEXT,
  kev INTEGER NOT NULL DEFAULT 0,
  UNIQUE(event_type, source, source_id)
);
CREATE INDEX IF NOT EXISTS idx_feed_detected ON feed_items(detected_at);
CREATE INDEX IF NOT EXISTS idx_feed_cve ON feed_items(cve_id);
CREATE INDEX IF NOT EXISTS idx_feed_type ON feed_items(event_type);

CREATE TABLE IF NOT EXISTS advisories (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  cve_id TEXT,
  title TEXT NOT NULL,
  severity TEXT,
  url TEXT,
  published_at TEXT,
  updated_at TEXT,
  body TEXT,
  package_ranges TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_adv_cve ON advisories(cve_id);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'repo',
  source_type TEXT NOT NULL DEFAULT 'local',
  source_uri TEXT,
  local_path TEXT,
  description TEXT,
  tags TEXT NOT NULL DEFAULT '[]',
  exclude_patterns TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS components (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  version TEXT,
  ecosystem TEXT NOT NULL DEFAULT 'generic',
  purl TEXT,
  cpe TEXT,
  license TEXT,
  found_by TEXT,
  direct INTEGER NOT NULL DEFAULT 0,
  is_container INTEGER NOT NULL DEFAULT 0,
  latest_version TEXT,
  latest_check_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  -- Optional generic JSON metadata for a component. NULL means unknown;
  -- recognized remediation fields are read by findings.rs, never invented.
  metadata TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_comp_uniq ON components(project_id, COALESCE(purl, ''), name, COALESCE(version, ''));
CREATE INDEX IF NOT EXISTS idx_comp_project ON components(project_id);

CREATE TABLE IF NOT EXISTS component_edges (
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  from_comp TEXT NOT NULL,
  to_comp TEXT NOT NULL,
  PRIMARY KEY (project_id, from_comp, to_comp)
);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  component_id TEXT NOT NULL REFERENCES components(id) ON DELETE CASCADE,
  vuln_id TEXT NOT NULL,
  cve_id TEXT,
  engine TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'unknown',
  score REAL, epss REAL, kev INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'open',
  fix_versions TEXT NOT NULL DEFAULT '[]',
  fix_state TEXT,
  workaround TEXT,
  priority TEXT NOT NULL DEFAULT 'none',
  notes TEXT,
  matched_rule TEXT,
  vendor_resolved TEXT,
  aliases TEXT NOT NULL DEFAULT '[]',
  task_id TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  status_changed_at TEXT NOT NULL,
  resolved_at TEXT, verified_at TEXT,
  resolved_in_scan TEXT, verified_in_scan TEXT,
  UNIQUE(project_id, component_id, vuln_id, engine)
);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_cve ON findings(cve_id);

CREATE TABLE IF NOT EXISTS finding_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  action TEXT NOT NULL,
  detail TEXT,
  actor TEXT NOT NULL DEFAULT 'user',
  created_at TEXT NOT NULL,
  prev_hash TEXT,
  hash TEXT
);
CREATE INDEX IF NOT EXISTS idx_fev_finding ON finding_events(finding_id);

-- Denormalised finding audit snapshots. There is intentionally no FK to
-- findings (or components): deleting a finding must not erase its history.
-- `finding_id` is nullable for events that are not tied to one finding.
CREATE TABLE IF NOT EXISTS finding_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT,
  cve_id TEXT,
  vuln_id TEXT,
  component_name TEXT,
  component_version TEXT,
  severity TEXT,
  project_id TEXT,
  project_name TEXT,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  detail TEXT,
  ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_project_ts ON finding_audit(project_id, ts);
CREATE INDEX IF NOT EXISTS idx_audit_finding ON finding_audit(finding_id);

CREATE TABLE IF NOT EXISTS remediation_tasks (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  description TEXT,
  owner TEXT,
  due_date TEXT,
  status TEXT NOT NULL DEFAULT 'open',
  priority TEXT NOT NULL DEFAULT 'medium',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_runs (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  status TEXT NOT NULL,
  trigger TEXT NOT NULL DEFAULT 'manual',
  engines TEXT NOT NULL DEFAULT '[]',
  components INTEGER NOT NULL DEFAULT 0,
  findings_total INTEGER NOT NULL DEFAULT 0,
  findings_new INTEGER NOT NULL DEFAULT 0,
  resolved_now INTEGER NOT NULL DEFAULT 0,
  verified_now INTEGER NOT NULL DEFAULT 0,
  reopened INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT, duration_ms INTEGER,
  owner_id TEXT,
  owner_pid INTEGER
);
CREATE INDEX IF NOT EXISTS idx_runs_project ON scan_runs(project_id);

-- One authoritative admission lease per project. The run row remains the audit
-- record; this table is the cross-process exclusion and fencing mechanism.
CREATE TABLE IF NOT EXISTS scan_leases (
  project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  run_id TEXT NOT NULL UNIQUE REFERENCES scan_runs(id) ON DELETE CASCADE,
  owner_id TEXT NOT NULL,
  owner_pid INTEGER NOT NULL,
  owner_started_at TEXT NOT NULL,
  heartbeat_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sboms (
  project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  sbom TEXT NOT NULL,
  component_count INTEGER NOT NULL,
  generated_by TEXT,
  generated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_schedules (
  project_id TEXT PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 0,
  interval_minutes INTEGER NOT NULL DEFAULT 60,
  next_run_at TEXT,
  last_run_at TEXT
);

-- Live scan progress: one row per project while a scan runs, deleted when the
-- scan finishes (ok or failed). Written by scan.rs, read by api.rs
-- (GET /api/projects/{id} → "scan_progress").
CREATE TABLE IF NOT EXISTS scan_progress (
  project_id TEXT PRIMARY KEY,
  run_id TEXT,
  step TEXT,
  detail TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS watchlists (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watch_items (
  id TEXT PRIMARY KEY,
  watchlist_id TEXT NOT NULL REFERENCES watchlists(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  label TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(watchlist_id, kind, value)
);

CREATE TABLE IF NOT EXISTS ignored_vulns (
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  vuln_id TEXT NOT NULL,
  reason TEXT,
  created_at TEXT NOT NULL,
  review_by TEXT,
  expires_at TEXT,
  justification TEXT,
  PRIMARY KEY (project_id, vuln_id)
);

CREATE TABLE IF NOT EXISTS sources (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  interval_minutes INTEGER NOT NULL DEFAULT 60,
  last_run_at TEXT, last_success_at TEXT, last_error TEXT,
  state TEXT NOT NULL DEFAULT '{}',
  last_result TEXT,
  last_result_status TEXT,
  last_result_ok INTEGER,
  last_result_counts TEXT,
  last_result_duration_ms INTEGER,
  last_result_finished_at TEXT
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL DEFAULT '',
  link TEXT,
  severity TEXT,
  cve_id TEXT,
  created_at TEXT NOT NULL,
  read_at TEXT,
  project_id TEXT,
  project_name TEXT,
  engine TEXT,
  vuln_id TEXT,
  counts TEXT,
  ok INTEGER
);

CREATE TABLE IF NOT EXISTS engine_timers (
  name TEXT PRIMARY KEY,
  interval_minutes INTEGER NOT NULL DEFAULT 60,
  last_run_at TEXT,
  last_result TEXT,
  last_error TEXT,
  last_duration_ms INTEGER,
  runs INTEGER NOT NULL DEFAULT 0,
  source TEXT,
  status TEXT,
  ok INTEGER,
  counts TEXT,
  duration_ms INTEGER,
  finished_at TEXT
);

CREATE TABLE IF NOT EXISTS engine_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  level TEXT NOT NULL DEFAULT 'info',
  message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_log_ts ON engine_log(ts);

CREATE TABLE IF NOT EXISTS finding_evidence (
  finding_id TEXT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
  data TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS resource_samples (
  ts TEXT PRIMARY KEY,
  rss_mb REAL NOT NULL,
  cpu_seconds REAL NOT NULL
);
"#;

pub fn now() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn now_dt() -> chrono::DateTime<Utc> {
    Utc::now()
}

pub fn parse_dt(s: &str) -> Option<chrono::DateTime<Utc>> {
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&Utc)).or_else(|| {
        // tolerate timestamps without timezone (treated as UTC)
        chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
            .ok()
            .map(|n| n.and_utc())
    })
}

pub fn add_minutes(minutes: i64) -> String {
    (Utc::now() + Duration::minutes(minutes)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn json_vec<T: serde::de::DeserializeOwned>(s: Option<String>) -> Vec<T> {
    s.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

pub fn json_opt<T: serde::de::DeserializeOwned>(s: Option<String>) -> Option<T> {
    s.and_then(|s| serde_json::from_str(&s).ok())
}

pub fn to_json<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "null".into())
}

pub struct Db {
    conn: Mutex<Connection>,
    /// Canonical location of the opened database, exposed through bootstrap for
    /// the UI instead of reconstructing a hard-coded path in the frontend.
    path: PathBuf,
    /// Broadcast hub for SSE engine events ("feed", "status", … and the
    /// scan-progress kind "scan"). `Engine` clones this sender so progress
    /// written during a scan (which only holds `&Db`) reaches the same
    /// event stream that `api.rs` subscribes to.
    pub(crate) events: tokio::sync::broadcast::Sender<String>,
}

thread_local! {
    static HELD_LOCKS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Guard for the single SQLite connection. Tracks per-thread ownership so a
/// re-entrant `Db::lock()` panics loudly instead of hanging forever.
pub struct DbGuard<'a> {
    inner: Option<parking_lot::MutexGuard<'a, Connection>>,
    id: usize,
}

impl std::ops::Deref for DbGuard<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection { self.inner.as_ref().expect("db guard") }
}
impl std::ops::DerefMut for DbGuard<'_> {
    fn deref_mut(&mut self) -> &mut Connection { self.inner.as_mut().expect("db guard") }
}
impl Drop for DbGuard<'_> {
    fn drop(&mut self) {
        self.inner.take();
        HELD_LOCKS.with(|h| {
            let mut v = h.borrow_mut();
            if let Some(pos) = v.iter().rposition(|x| *x == self.id) { v.remove(pos); }
        });
    }
}

const SCHEMA_VERSION: i32 = 2;
const MIGRATION_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);
"#;

fn has_column(c: &Connection, table: &str, column: &str) -> Result<bool> {
    let mut stmt = c.prepare(&format!("PRAGMA table_info({table})"))
        .with_context(|| format!("cannot inspect table {table}"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    for name in rows {
        if name?.eq_ignore_ascii_case(column) { return Ok(true); }
    }
    Ok(false)
}

fn add_column_if_missing(c: &Connection, table: &str, column: &str, definition: &str) -> Result<()> {
    if has_column(c, table, column)? { return Ok(()); }
    let sql = format!("ALTER TABLE {table} ADD COLUMN {column} {definition}");
    match c.execute(&sql, []) {
        Ok(_) => Ok(()),
        Err(error) => {
            // Another opener may have completed the same additive migration.
            // Accept that case only after verifying the column actually exists.
            if has_column(c, table, column)? { return Ok(()); }
            Err(error).with_context(|| format!("migration {table}.{column} failed"))
        }
    }
}

/// Additive forward migrations. Every statement is idempotent; errors are never
/// swallowed because a partially upgraded database must not be opened.
fn apply_migrations(c: &Connection) -> Result<()> {
    add_column_if_missing(c, "findings", "aliases", "TEXT NOT NULL DEFAULT '[]'")?;
    add_column_if_missing(c, "projects", "exclude_patterns", "TEXT NOT NULL DEFAULT '[]'")?;

    for (table, column) in [
        ("ignored_vulns", "review_by"),
        ("ignored_vulns", "expires_at"),
        ("ignored_vulns", "justification"),
        ("finding_events", "prev_hash"),
        ("finding_events", "hash"),
    ] {
        add_column_if_missing(c, table, column, "TEXT")?;
    }

    for (table, column, kind) in [
        ("notifications", "project_id", "TEXT"),
        ("notifications", "project_name", "TEXT"),
        ("notifications", "engine", "TEXT"),
        ("notifications", "vuln_id", "TEXT"),
        ("notifications", "counts", "TEXT"),
        ("notifications", "ok", "INTEGER"),
        ("sources", "last_result", "TEXT"),
        ("sources", "last_result_status", "TEXT"),
        ("sources", "last_result_ok", "INTEGER"),
        ("sources", "last_result_counts", "TEXT"),
        ("sources", "last_result_duration_ms", "INTEGER"),
        ("sources", "last_result_finished_at", "TEXT"),
        ("engine_timers", "source", "TEXT"),
        ("engine_timers", "status", "TEXT"),
        ("engine_timers", "ok", "INTEGER"),
        ("engine_timers", "counts", "TEXT"),
        ("engine_timers", "duration_ms", "INTEGER"),
        ("engine_timers", "finished_at", "TEXT"),
        ("scan_runs", "owner_id", "TEXT"),
        ("scan_runs", "owner_pid", "INTEGER"),
    ] {
        add_column_if_missing(c, table, column, kind)?;
    }

    add_column_if_missing(c, "components", "license", "TEXT")?;
    add_column_if_missing(c, "components", "metadata", "TEXT")?;
    Ok(())
}

/// Initialize and upgrade the schema in one immediate transaction. The version
/// is committed only after every schema statement and additive migration works.
fn migrate(c: &mut Connection) -> Result<()> {
    let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .context("cannot begin schema migration")?;
    let version: i32 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))
        .context("cannot read database schema version")?;
    if version > SCHEMA_VERSION {
        anyhow::bail!("database schema version {version} is newer than supported version {SCHEMA_VERSION}");
    }

    tx.execute_batch(SCHEMA).context("cannot initialize database schema")?;
    tx.execute_batch(MIGRATION_SCHEMA).context("cannot initialize migration registry")?;
    apply_migrations(&tx).context("database migration failed")?;
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
        params![SCHEMA_VERSION, now()],
    ).context("cannot record database schema version")?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)
        .context("cannot set database schema version")?;
    tx.commit().context("cannot commit schema migration")?;
    Ok(())
}

const SECRET_SETTING_KEYS: &[&str] = &["api_token", "ai_api_key", "nvd_api_key", "github_token"];

fn is_secret_setting_key(key: &str) -> bool {
    SECRET_SETTING_KEYS.contains(&key)
}

impl Db {
    /// Actual database filename, including custom `--db`/`EPHEMORA_DB` paths.
    pub fn path(&self) -> &Path { &self.path }

    pub fn open(path: &Path) -> Result<Self> {
        // Reject SQLite URI filenames before creating any parent directories.
        crate::paths::validate_database_path(path)?;
        let dedicated_data_dir = std::env::var_os(crate::paths::DB_ENV).is_none()
            && path.parent().map(|p| p.to_path_buf() == crate::paths::data_dir()).unwrap_or(false);
        if dedicated_data_dir {
            crate::paths::ensure_data_dir()?;
        }
        // A writable DB needs a real, current-user-owned parent without
        // group/other write permission. Existing custom parent modes are kept.
        crate::paths::ensure_database_parent(path)?;
        // SQLite follows symlinks while opening the main DB and its WAL/SHM
        // sidecars. Reject them before SQLite can touch a link target. Open the
        // canonical parent path so trusted system aliases do not trip NOFOLLOW.
        ensure_database_files_not_symlink(path)?;
        let open_path = crate::paths::canonical_database_path(path)?;
        ensure_database_files_not_symlink(&open_path)?;
        let conn = Connection::open_with_flags(
            &open_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        restrict_file_permissions(&open_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(15))?;
        let (events, _) = tokio::sync::broadcast::channel(128);
        let db = Db { conn: Mutex::new(conn), path: path.to_path_buf(), events };
        {
            let mut conn = db.conn.lock();
            migrate(&mut conn)?;
        }
        // WAL/SHM sidecar files hold the same data as the main database.
        restrict_file_permissions(&db_sidecar(&open_path, "-wal"))?;
        restrict_file_permissions(&db_sidecar(&open_path, "-shm"))?;
        db.backfill_severity()?;
        db.seed()?;
        // Persist the same derived location used by the cache and CLI. The
        // read-only MCP opener deliberately does not execute this write path.
        let data_dir = crate::paths::data_dir().to_string_lossy().to_string();
        db.set_setting("data_dir", &Value::String(data_dir))?;
        Ok(db)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let (events, _) = tokio::sync::broadcast::channel(128);
        let db = Db { conn: Mutex::new(conn), path: PathBuf::from(":memory:"), events };
        {
            let mut conn = db.conn.lock();
            migrate(&mut conn)?;
        }
        db.backfill_severity()?;
        db.seed()?;
        Ok(db)
    }

    /// Open an existing database without schema migration, seed data, WAL
    /// changes or permission changes. MCP uses this path so its read-only
    /// contract also covers initialization.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        crate::paths::validate_database_path(path)?;
        ensure_database_files_not_symlink(path)?;
        let open_path = crate::paths::canonical_database_path(path)?;
        ensure_database_files_not_symlink(&open_path)?;
        let conn = Connection::open_with_flags(
            &open_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        conn.busy_timeout(std::time::Duration::from_secs(15))?;
        let (events, _) = tokio::sync::broadcast::channel(128);
        Ok(Db { conn: Mutex::new(conn), path: path.to_path_buf(), events })
    }

    /// Idempotent one-shot backfill: records with an unset severity but a known
    /// CVSS score get the derived band label (v3.1 → v4.0 → v2 preference via
    /// COALESCE). The WHERE clauses make repeated runs a no-op.
    fn backfill_severity(&self) -> Result<()> {
        let c = self.lock();
        c.execute(
            "UPDATE cves SET severity = CASE
                WHEN COALESCE(cvss31_score, cvss40_score, cvss2_score) >= 9.0 THEN 'critical'
                WHEN COALESCE(cvss31_score, cvss40_score, cvss2_score) >= 7.0 THEN 'high'
                WHEN COALESCE(cvss31_score, cvss40_score, cvss2_score) >= 4.0 THEN 'medium'
                ELSE 'low' END
             WHERE severity = '' AND COALESCE(cvss31_score, cvss40_score, cvss2_score) > 0",
            [],
        )?;
        // feed_items store cvss_score at insert time, so the same derivation applies.
        c.execute(
            "UPDATE feed_items SET severity = CASE
                WHEN cvss_score >= 9.0 THEN 'critical'
                WHEN cvss_score >= 7.0 THEN 'high'
                WHEN cvss_score >= 4.0 THEN 'medium'
                ELSE 'low' END
             WHERE (severity IS NULL OR severity = '') AND cvss_score > 0",
            [],
        )?;
        Ok(())
    }

    pub fn lock(&self) -> DbGuard<'_> {
        let id = self as *const Self as usize;
        let reentered = HELD_LOCKS.with(|h| h.borrow().contains(&id));
        if reentered {
            let bt = std::backtrace::Backtrace::force_capture();
            eprintln!("=== NESTED Db::lock() DETECTED on thread {:?} ===\n{bt}", std::thread::current().name());
            panic!("nested Db::lock() detected — a DB guard is held across another DB call");
        }
        let guard = self.conn.lock();
        HELD_LOCKS.with(|h| h.borrow_mut().push(id));
        DbGuard { inner: Some(guard), id }
    }

    /// Broadcast an engine event (an SSE kind like "feed"/"status" or a JSON
    /// payload such as the scan-progress event) to all subscribers. Never fails.
    pub fn emit(&self, event: &str) {
        let _ = self.events.send(event.to_string());
    }

    pub fn tx<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let mut c = self.lock();
        // BEGIN IMMEDIATE takes the write lock up front, so the configured
        // busy timeout applies at BEGIN. A DEFERRED transaction that upgrades
        // to a write after another process has committed hits
        // SQLITE_BUSY_SNAPSHOT ("Cannot promote read transaction to write
        // transaction because of writes by another connection") immediately
        // and with no retry at all — which is exactly what two `ephemora
        // serve` processes on one database produced under parallel scans.
        // With the write lock taken at BEGIN that failure class cannot occur,
        // and statement-level BUSY inside the transaction is impossible
        // because the write lock is already held.
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    pub fn seed(&self) -> Result<()> {
        let c = self.lock();
        let ts = now();
        c.execute(
            "INSERT OR IGNORE INTO watchlists (id, name, description, created_at) VALUES ('default', 'My watchlist', 'CVEs, products and vendors you follow', ?1)",
            params![ts],
        )?;
        let defaults: Vec<(&str, &str, &str, &str, i64)> = vec![
            ("nvd", "NVD", "National Vulnerability Database CVE 2.0 API — new and updated CVEs, CVSS, affected configurations and references.", "https://nvd.nist.gov/", 15),
            ("cisa_kev", "CISA KEV", "CISA Known Exploited Vulnerabilities catalogue — vulnerabilities exploited in the wild.", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", 30),
            ("epss", "EPSS", "FIRST Exploit Prediction Scoring System — probability of exploitation in the next 30 days.", "https://www.first.org/epss/", 360),
            ("osv", "OSV · Package advisories", "Open Source Vulnerabilities for npm, PyPI, crates.io, Go, Maven, NuGet, RubyGems and more. New advisories plus fixes for components you track.", "https://osv.dev/", 60),
            ("github_advisories", "GitHub Advisories", "GitHub Security Advisories for open source ecosystems.", "https://github.com/advisories", 60),
            ("nvd_keyword", "NVD · Vendor advisories", "Vendor-published security advisories in NVD, filtered by reference tags.", "https://github.com/trickest/cve", 120),
            ("exploit_intel", "Exploit Intelligence", "Public exploit references: CISA KEV tags in NVD plus CISA's Vulnerability Exploitability eXchange (VEX).", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", 30),
            ("patch_updates", "Patch & version updates", "New fix versions for vulnerable components in your projects (registry metadata).", "https://registry.npmjs.org/", 720),
        ];
        for (id, name, desc, url, interval) in defaults {
            // Package-name/version lookups are metadata egress. They are
            // opt-in for new installations; public catalogue feeds stay on.
            let enabled = i64::from(!matches!(id, "osv" | "patch_updates"));
            c.execute(
                "INSERT OR IGNORE INTO sources (id, name, description, url, enabled, interval_minutes) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, name, desc, url, enabled, interval],
            )?;
        }
        let defaults_settings: Vec<(&str, Value)> = vec![
            ("notify_new_feed_items", Value::Bool(true)),
            ("notify_critical_asset_hits", Value::Bool(true)),
            ("notify_scan_complete", Value::Bool(false)),
            ("notify_min_epss", Value::from(0.1)),
            ("notification_cooldown_minutes", Value::from(5)),
            ("api_enabled", Value::Bool(false)),
            ("api_port", Value::from(47820)),
            ("initial_backfill_days", Value::from(7)),
            ("retention_days", Value::from(365)),
            ("grype_auto_update", Value::Bool(true)),
            ("osv_offline", Value::Bool(false)),
            ("scanner_timeout_seconds", Value::from(900)),
            ("engines", serde_json::json!({"syft": true, "osv": true, "grype": true, "trivy": true})),
            ("outdated_check_enabled", Value::Bool(false)),
            ("service_paused", Value::Bool(false)),
        ];
        for (k, v) in defaults_settings {
            c.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)", params![k, v.to_string()])?;
        }
        Ok(())
    }

    pub(crate) fn get_setting_raw(&self, key: &str) -> Option<String> {
        let c = self.lock();
        c.query_row("SELECT value FROM settings WHERE key = ?1", params![key], |r| r.get::<_, String>(0))
            .optional()
            .ok()
            .flatten()
    }

    pub fn get_setting(&self, key: &str) -> Option<Value> {
        if let Some(raw) = self.get_setting_raw(key) {
            let value: Value = serde_json::from_str(&raw).ok()?;
            // Legacy/corrupt non-string secrets are unavailable, never usable
            // credentials and never passed through as a display value.
            if is_secret_setting_key(key) && !value.is_string() { return None; }
            return Some(value);
        }
        // UI/legacy aliases are derived from the canonical engines object
        // when no alias row exists (for example after a canonical PATCH).
        if let Some(engine) = crate::settings::engine_for_setting(key) {
            return self.get_setting("engines").and_then(|value| value.get(engine).cloned());
        }
        None
    }

    pub fn set_setting(&self, key: &str, value: &Value) -> Result<()> {
        if is_secret_setting_key(key) {
            if value.is_null() {
                let c = self.lock();
                c.execute("DELETE FROM settings WHERE key = ?1", params![key])?;
                return Ok(());
            }
            if !value.is_string() {
                return Err(anyhow::anyhow!("secret setting {key} must be a JSON string or null"));
            }
        }
        if key == "data_dir" {
            let canonical = crate::paths::data_dir().to_string_lossy().to_string();
            if value.as_str() != Some(canonical.as_str()) {
                return Err(anyhow::anyhow!("data_dir is derived from EPHEMORA_DATA_DIR and cannot be changed independently of the cache location"));
            }
        }
        // Accept the UI's <engine>_enabled keys without creating a second,
        // contradictory source of truth. Both representations are written in
        // one transaction for backwards-compatible settings read-back.
        if let Some(engine) = crate::settings::engine_for_setting(key) {
            let enabled = value.as_bool().ok_or_else(|| {
                anyhow::anyhow!("scanner setting {key} must be a JSON boolean")
            })?;
            let mut c = self.lock();
            let tx = c.transaction()?;
            let raw: Option<String> = tx
                .query_row("SELECT value FROM settings WHERE key = 'engines'", [], |r| r.get(0))
                .optional()?;
            let mut engines = parse_engines_map(raw)?;
            engines.insert(engine.to_string(), Value::Bool(enabled));
            let canonical = Value::Object(engines);
            tx.execute(
                "INSERT INTO settings (key, value) VALUES ('engines', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![canonical.to_string()],
            )?;
            tx.execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value.to_string()],
            )?;
            tx.commit()?;
            return Ok(());
        }

        if key == "engines" {
            crate::settings::validate_engines_value(value).map_err(|e| anyhow::anyhow!(e))?;
            let mut c = self.lock();
            let tx = c.transaction()?;
            tx.execute(
                "INSERT INTO settings (key, value) VALUES ('engines', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![value.to_string()],
            )?;
            // A canonical write is newer than every legacy alias. Remove the
            // aliases atomically so they cannot mask this value on read.
            for alias in crate::settings::setting_aliases() {
                tx.execute("DELETE FROM settings WHERE key = ?1", params![alias])?;
            }
            tx.commit()?;
            return Ok(());
        }

        let c = self.lock();
        c.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value.to_string()],
        )?;
        Ok(())
    }

    /// Bool settings tolerate the value shapes a user can produce through the
    /// API/CLI: JSON booleans, numeric 1/0 and the strings "true"/"1"/"yes"/"on"
    /// (and their negatives). Anything unrecognised falls back to the default —
    /// a mistyped value must never flip a setting unnoticed or crash.
    pub fn setting_bool(&self, key: &str, default: bool) -> bool {
        match self.get_setting(key) {
            Some(Value::Bool(b)) => b,
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => true,
                "false" | "0" | "no" | "off" | "" => false,
                _ => default,
            },
            Some(Value::Number(n)) => n.as_i64().map(|i| i != 0).unwrap_or(default),
            _ => default,
        }
    }

    /// Boolean setting with a rename fallback chain: if `key` is not present
    /// in the settings table at all, `fallback_key` is read instead (with the
    /// same default). Used when a setting is renamed — existing preferences
    /// stored under the old key keep working until the UI writes the new key.
    /// A key that IS present (even "false") always wins over the fallback.
    pub fn setting_bool_fallback(&self, key: &str, fallback_key: &str, default: bool) -> bool {
        if self.get_setting(key).is_some() {
            self.setting_bool(key, default)
        } else {
            self.setting_bool(fallback_key, default)
        }
    }

    /// Strict boolean for security/cost gates: ONLY a real JSON bool opens them.
    /// The `auto_scans` gate must stay fail-closed even when a stray value was
    /// stored as a string ("yes"/"true") — string tolerance never turns it on.
    pub fn setting_bool_strict(&self, key: &str, default: bool) -> bool {
        match self.get_setting(key) {
            Some(Value::Bool(b)) => b,
            _ => default,
        }
    }

    pub fn setting_i64(&self, key: &str, default: i64) -> i64 {
        self.get_setting(key).and_then(|v| v.as_i64()).unwrap_or(default)
    }

    pub fn setting_f64(&self, key: &str, default: f64) -> f64 {
        self.get_setting(key).and_then(|v| v.as_f64()).unwrap_or(default)
    }

    pub fn setting_str(&self, key: &str, default: &str) -> String {
        self.get_setting(key).and_then(|v| v.as_str().map(|s| s.to_string())).unwrap_or_else(|| default.to_string())
    }

    pub fn get_source_state(&self, id: &str) -> Value {
        let c = self.lock();
        c.query_row("SELECT state FROM sources WHERE id = ?1", params![id], |r| r.get::<_, String>(0))
            .optional()
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(Value::Null)
    }

    pub fn set_source_state(&self, id: &str, state: &Value) -> Result<()> {
        let c = self.lock();
        c.execute("UPDATE sources SET state = ?2 WHERE id = ?1", params![id, state.to_string()])?;
        Ok(())
    }

    pub fn set_source_result(&self, id: &str, ok: bool, err: Option<&str>) -> Result<()> {
        let c = self.lock();
        let ts = now();
        if ok {
            c.execute(
                "UPDATE sources SET last_run_at = ?2, last_success_at = ?2, last_error = NULL WHERE id = ?1",
                params![id, ts],
            )?;
        } else {
            c.execute(
                "UPDATE sources SET last_run_at = ?2, last_error = ?3 WHERE id = ?1",
                params![id, ts, err.unwrap_or("unknown error")],
            )?;
        }
        Ok(())
    }

    /// Persist a source sync's legacy text and its structured result in one
    /// update. `status` is `ok`, `partial` or `error`; `ok` is the structured
    /// success flag (false for partial/error), independently of the legacy
    /// last-success timestamp semantics.
    pub fn set_source_result_structured(
        &self,
        id: &str,
        result: Option<&str>,
        status: &str,
        ok: bool,
        counts: &Value,
        duration_ms: i64,
        finished_at: &str,
        err: Option<&str>,
    ) -> Result<()> {
        let c = self.lock();
        let ts = now();
        c.execute(
            "UPDATE sources SET last_run_at = ?2, \
             last_success_at = CASE WHEN ?3 IN ('ok', 'partial') THEN ?2 ELSE last_success_at END, \
             last_error = CASE WHEN ?3 = 'error' THEN ?4 ELSE NULL END, \
             last_result = ?5, last_result_status = ?6, last_result_ok = ?7, \
             last_result_counts = ?8, last_result_duration_ms = ?9, last_result_finished_at = ?10 \
             WHERE id = ?1",
            params![id, ts, status, err, result, status, ok as i64, counts.to_string(), duration_ms, finished_at],
        )?;
        Ok(())
    }

    /// Redact credentials before an error can reach engine_log or a source's
    /// persisted last_error. The caller can also use this for non-log errors.
    pub fn redact_sensitive(&self, message: &str) -> String {
        let mut secrets: Vec<String> = Vec::new();
        for key in SECRET_SETTING_KEYS {
            if let Some(value) = self.get_setting(key).and_then(|v| v.as_str().map(str::to_string)) {
                if !value.is_empty() { secrets.push(value); }
            }
        }
        for key in ["GITHUB_TOKEN", "EPHEMORA_API_TOKEN"] {
            if let Ok(value) = std::env::var(key) {
                if !value.is_empty() { secrets.push(value); }
            }
        }
        redact_log_text(message, &secrets)
    }

    pub fn log(&self, level: &str, message: &str) {
        let message = self.redact_sensitive(message);
        let c = self.lock();
        let _ = c.execute("INSERT INTO engine_log (ts, level, message) VALUES (?1, ?2, ?3)", params![now(), level, message]);
        // keep the log bounded
        let _ = c.execute("DELETE FROM engine_log WHERE id < (SELECT MAX(id) - 5000 FROM engine_log)", []);
    }

    /// Is the timer `name` due? The caller's interval ALWAYS wins: the
    /// `interval_minutes` column in `engine_timers` is display state written
    /// by `timer_finish_interval`, never a second source of truth. (It used
    /// to be read here, which silently overrode every per-source interval
    /// with the table's DEFAULT 60 — dead settings, wrong cadences.)
    pub fn timer_due(&self, name: &str, default_interval: i64) -> Option<i64> {
        let c = self.lock();
        let last: Option<Option<String>> = c
            .query_row(
                "SELECT last_run_at FROM engine_timers WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let interval = default_interval.max(1);
        match last {
            None => Some(interval),
            Some(l) => match l.and_then(|ts| parse_dt(&ts)) {
                None => Some(interval),
                Some(dt) => {
                    let due = dt + Duration::minutes(interval);
                    if Utc::now() >= due {
                        Some(interval)
                    } else {
                        None
                    }
                }
            },
        }
    }

    /// Minutes until the timer is next due (None when it is due right now or
    /// has never run). Used by the manual "check now" to report honest
    /// "next automatic check in Xm" instead of re-hitting fresh sources.
    pub fn timer_next_due_minutes(&self, name: &str, default_interval: i64) -> Option<i64> {
        let c = self.lock();
        let last: Option<Option<String>> = c
            .query_row(
                "SELECT last_run_at FROM engine_timers WHERE name = ?1",
                params![name],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let interval = default_interval.max(1);
        match last {
            None => None, // never run → due now
            Some(l) => match l.and_then(|ts| parse_dt(&ts)) {
                None => None,
                Some(dt) => {
                    let mins = (dt + Duration::minutes(interval) - Utc::now()).num_minutes();
                    if mins > 0 { Some(mins) } else { None }
                }
            },
        }
    }

    pub fn timer_finish(&self, name: &str, result: Option<&str>, error: Option<&str>, duration_ms: i64) {
        let c = self.lock();
        let _ = c.execute(
            "INSERT INTO engine_timers (name, last_run_at, last_result, last_error, last_duration_ms, runs) VALUES (?1, ?2, ?3, ?4, ?5, 1)
             ON CONFLICT(name) DO UPDATE SET last_run_at = excluded.last_run_at, last_result = excluded.last_result, last_error = excluded.last_error, last_duration_ms = excluded.last_duration_ms, runs = runs + 1",
            params![name, now(), result, error, duration_ms],
        );
    }

    /// Same as `timer_finish`, but also records the interval the run actually
    /// used — so the System view shows the real cadence instead of the table
    /// DEFAULT 60. Gating itself never reads this column (see `timer_due`).
    pub fn timer_finish_interval(&self, name: &str, interval_minutes: i64, result: Option<&str>, error: Option<&str>, duration_ms: i64) {
        let c = self.lock();
        let _ = c.execute(
            "INSERT INTO engine_timers (name, interval_minutes, last_run_at, last_result, last_error, last_duration_ms, runs) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)
             ON CONFLICT(name) DO UPDATE SET interval_minutes = excluded.interval_minutes, last_run_at = excluded.last_run_at, last_result = excluded.last_result, last_error = excluded.last_error, last_duration_ms = excluded.last_duration_ms, runs = runs + 1",
            params![name, interval_minutes.max(1), now(), result, error, duration_ms],
        );
    }

    /// Source timers carry both the legacy composed result and a structured
    /// result. Non-source timers keep using `timer_finish[_interval]`.
    pub fn timer_finish_source(
        &self,
        name: &str,
        interval_minutes: i64,
        result: Option<&str>,
        error: Option<&str>,
        duration_ms: i64,
        source: &str,
        status: &str,
        ok: bool,
        counts: &Value,
        finished_at: &str,
    ) {
        let c = self.lock();
        let _ = c.execute(
            "INSERT INTO engine_timers (name, interval_minutes, last_run_at, last_result, last_error, last_duration_ms, runs, source, status, ok, counts, duration_ms, finished_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(name) DO UPDATE SET interval_minutes = excluded.interval_minutes, last_run_at = excluded.last_run_at, last_result = excluded.last_result, last_error = excluded.last_error, last_duration_ms = excluded.last_duration_ms, runs = runs + 1, source = excluded.source, status = excluded.status, ok = excluded.ok, counts = excluded.counts, duration_ms = excluded.duration_ms, finished_at = excluded.finished_at",
            params![name, interval_minutes.max(1), finished_at, result, error, duration_ms, source, status, ok as i64, counts.to_string(), duration_ms, finished_at],
        );
    }
}

fn redact_log_text(message: &str, secrets: &[String]) -> String {
    let mut out = message.to_string();
    for secret in secrets {
        if !secret.is_empty() { out = out.replace(secret, "***"); }
    }
    for (pattern, replacement) in [
        (r"(?i)(bearer\s+)[^\s]+", "${1}***"),
        (r"(?i)(token|api_key|apikey|access_token|authorization)=([^&\s]+)", "${1}=***"),
        (r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@", "${1}***@"),
    ] {
        if let Ok(regex) = regex::Regex::new(pattern) {
            out = regex.replace_all(&out, replacement).into_owned();
        }
    }
    out.replace('\n', " ").replace('\r', " ")
}

fn parse_engines_map(raw: Option<String>) -> Result<serde_json::Map<String, Value>> {
    let Some(raw) = raw else { return Ok(serde_json::Map::new()) };
    let value: Value = serde_json::from_str(&raw)?;
    crate::settings::validate_engines_value(&value).map_err(|e| anyhow::anyhow!(e))?;
    Ok(value.as_object().cloned().unwrap_or_default())
}

/// Path of a SQLite sidecar file ("-wal" / "-shm") for a database path.
fn db_sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

fn ensure_not_symlink(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing to use a symbolic link as a SQLite file or sidecar: {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn ensure_database_files_not_symlink(path: &Path) -> std::io::Result<()> {
    ensure_not_symlink(path)?;
    ensure_not_symlink(&db_sidecar(path, "-wal"))?;
    ensure_not_symlink(&db_sidecar(path, "-shm"))
}

/// Restrict an existing database file (and its WAL/SHM sidecars) to the owner
/// (0600). Missing sidecars are normal before SQLite creates them; symlinks
/// and all other permission errors are returned instead of being ignored.
#[cfg(unix)]
fn restrict_file_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure_not_symlink(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() => {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(_) => return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("SQLite file changed to a symbolic link: {}", path.display()),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_file_permissions(path: &Path) -> std::io::Result<()> {
    ensure_not_symlink(path)
}

pub fn table_exists(c: &Connection, name: &str) -> bool {
    c.query_row("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1", params![name], |r| r.get::<_, i64>(0))
        .optional()
        .ok()
        .flatten()
        .is_some()
}

// ---------------- scan progress (live scan steps) ----------------
// One row per project while a scan runs; deleted when the scan finishes
// (ok or failed). Written by scan.rs, read by api.rs / the SSE "scan" event.

/// Upsert the current scan step for a project. Failures are ignored on
/// purpose: progress bookkeeping must never abort a scan.
pub fn upsert_scan_progress(db: &Db, project_id: &str, run_id: &str, step: &str, detail: &str) {
    let c = db.lock();
    let _ = c.execute(
        "INSERT INTO scan_progress (project_id, run_id, step, detail, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(project_id) DO UPDATE SET run_id = excluded.run_id, step = excluded.step, detail = excluded.detail, updated_at = excluded.updated_at
         WHERE scan_progress.run_id = excluded.run_id OR scan_progress.run_id IS NULL",
        params![project_id, run_id, step, detail, now()],
    );
}

/// Remove the progress row after a scan ended (ok or failed). Idempotent.
pub fn delete_scan_progress(db: &Db, project_id: &str) {
    let c = db.lock();
    let _ = c.execute("DELETE FROM scan_progress WHERE project_id = ?1", params![project_id]);
}

/// Remove only the progress belonging to one run. A second engine must never
/// delete another run's live row merely because it shares the project id.
pub fn delete_scan_progress_for_run(db: &Db, run_id: &str) {
    let c = db.lock();
    let _ = c.execute("DELETE FROM scan_progress WHERE run_id = ?1", params![run_id]);
}

/// Current scan progress for the project detail response; `None` when no scan
/// is active (the row is deleted at scan end, so its presence means active).
pub fn get_scan_progress(db: &Db, project_id: &str) -> Option<Value> {
    let c = db.lock();
    c.query_row(
        "SELECT step, detail, updated_at FROM scan_progress WHERE project_id = ?1",
        params![project_id],
        |r| {
            Ok(serde_json::json!({
                "step": r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                "detail": r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                "updated_at": r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            }))
        },
    )
    .optional()
    .ok()
    .flatten()
}

#[allow(dead_code)]
pub fn row_get_string(row: &Row, idx: usize) -> Option<String> {
    row.get::<_, Option<String>>(idx).ok().flatten()
}

/// A SQLite-bindable parameter that is independent of serde_json features.
#[derive(Debug, Clone)]
pub enum SqlVal {
    S(String),
    I(i64),
    F(f64),
    N,
}

impl SqlVal {
    pub fn push_str(v: &mut Vec<SqlVal>, s: &str) { v.push(SqlVal::S(s.to_string())); }
    pub fn text(s: &str) -> SqlVal { SqlVal::S(s.to_string()) }
    pub fn int(i: i64) -> SqlVal { SqlVal::I(i) }
    pub fn float(f: f64) -> SqlVal { SqlVal::F(f) }
}

impl From<String> for SqlVal { fn from(s: String) -> Self { SqlVal::S(s) } }
impl From<&str> for SqlVal { fn from(s: &str) -> Self { SqlVal::S(s.to_string()) } }
impl From<i64> for SqlVal { fn from(i: i64) -> Self { SqlVal::I(i) } }
impl From<f64> for SqlVal { fn from(i: f64) -> Self { SqlVal::F(i) } }
impl From<bool> for SqlVal { fn from(i: bool) -> Self { SqlVal::I(i as i64) } }

impl rusqlite::ToSql for SqlVal {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        use rusqlite::types::ToSqlOutput;
        Ok(match self {
            SqlVal::S(s) => ToSqlOutput::Borrowed(rusqlite::types::ValueRef::Text(s.as_bytes())),
            SqlVal::I(i) => ToSqlOutput::Owned(rusqlite::types::Value::Integer(*i)),
            SqlVal::F(f) => ToSqlOutput::Owned(rusqlite::types::Value::Real(*f)),
            SqlVal::N => ToSqlOutput::Owned(rusqlite::types::Value::Null),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_due_uses_the_callers_interval_not_the_stored_one() {
        let db = Db::open_in_memory().unwrap();
        // never run → due, with the caller's interval
        assert_eq!(db.timer_due("source:osv", 15), Some(15));
        // a fresh run pushes the next due moment a full caller-interval out —
        // even though the row carries the table DEFAULT of 60 minutes
        db.timer_finish_interval("source:osv", 60, Some("ok"), None, 0);
        assert_eq!(db.timer_due("source:osv", 15), None, "15 min after a run nothing is due — the stored 60 must not shrink or stretch this");
        assert_eq!(db.timer_next_due_minutes("source:osv", 15).unwrap_or(0) <= 15, true, "next due is reported against the caller's interval");
        // backdate the last run beyond the caller's interval → due again
        {
            let c = db.lock();
            let old = (Utc::now() - Duration::minutes(16)).to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            c.execute("UPDATE engine_timers SET last_run_at = ?1 WHERE name = 'source:osv'", params![old]).unwrap();
        }
        assert_eq!(db.timer_due("source:osv", 15), Some(15));
        // interval floor: 0 is clamped, never "due every tick"
        assert_eq!(db.timer_due("source:new", 0), Some(1));
    }

    #[test]
    fn scan_progress_upsert_delete_roundtrip() {
        let db = Db::open_in_memory().unwrap();
        // no scan active → null in the API response
        assert!(get_scan_progress(&db, "p1").is_none());
        // first step
        upsert_scan_progress(&db, "p1", "run-1", "inventory", "resolving source and collecting inventory");
        let v = get_scan_progress(&db, "p1").expect("row present");
        assert_eq!(v["step"], "inventory");
        assert!(v["run_id"].is_null()); // not part of the API payload
        assert!(!v["updated_at"].as_str().unwrap_or_default().is_empty());
        // step change: upsert overwrites the same row (one row per project)
        upsert_scan_progress(&db, "p1", "run-1", "grype", "grype: vulnerability DB update required — first run downloads ~3 GB, can take 10+ min");
        let v = get_scan_progress(&db, "p1").expect("row still present");
        assert_eq!(v["step"], "grype");
        assert!(v["detail"].as_str().unwrap().contains("downloads ~3 GB"));
        // a second project keeps its own row
        upsert_scan_progress(&db, "p2", "run-2", "osv", "matching packages against OSV advisories");
        assert_eq!(get_scan_progress(&db, "p2").unwrap()["step"], "osv");
        assert_eq!(get_scan_progress(&db, "p1").unwrap()["step"], "grype");
        // scan end (ok or failed) deletes exactly that project's row; deleting
        // an unknown id is a no-op
        delete_scan_progress(&db, "p1");
        delete_scan_progress(&db, "p1");
        delete_scan_progress(&db, "unknown-project");
        assert!(get_scan_progress(&db, "p1").is_none());
        assert!(get_scan_progress(&db, "p2").is_some());
    }

    /// A database created before scan_progress existed must keep working: the
    /// schema init adds the table (IF NOT EXISTS) without touching old tables.
    #[test]
    fn scan_progress_table_added_to_existing_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE projects (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'repo',
                    source_type TEXT NOT NULL DEFAULT 'local', source_uri TEXT, local_path TEXT,
                    description TEXT, tags TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 INSERT INTO projects VALUES ('p-legacy', 'Legacy project', 'repo', 'local', NULL, NULL, NULL, '[]', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        // legacy data intact …
        let c = db.lock();
        let name: String = c.query_row("SELECT name FROM projects WHERE id = 'p-legacy'", [], |r| r.get(0)).unwrap();
        drop(c);
        assert_eq!(name, "Legacy project");
        // … and the new table works immediately
        upsert_scan_progress(&db, "p-legacy", "run-9", "correlate", "correlating findings with components");
        assert_eq!(get_scan_progress(&db, "p-legacy").unwrap()["step"], "correlate");
        delete_scan_progress(&db, "p-legacy");
        assert!(get_scan_progress(&db, "p-legacy").is_none());
    }

    /// A findings table from before the `aliases` column must migrate forward
    /// in place: `ALTER TABLE ADD COLUMN` runs idempotently on open, keeps
    /// every existing row and value, and defaults the new column to `[]`.
    /// Older app versions keep working against the upgraded file because they
    /// only use named columns (the column carries a DEFAULT).
    #[test]
    fn findings_aliases_column_migrates_legacy_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE projects (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'repo',
                    source_type TEXT NOT NULL DEFAULT 'local', source_uri TEXT, local_path TEXT,
                    description TEXT, tags TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 CREATE TABLE components (
                    id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    name TEXT NOT NULL, version TEXT, ecosystem TEXT NOT NULL DEFAULT '',
                    purl TEXT, cpe TEXT, license TEXT, found_by TEXT,
                    direct INTEGER NOT NULL DEFAULT 0, is_container INTEGER NOT NULL DEFAULT 0,
                    latest_version TEXT, latest_check_at TEXT,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 CREATE TABLE findings (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    component_id TEXT NOT NULL REFERENCES components(id) ON DELETE CASCADE,
                    vuln_id TEXT NOT NULL,
                    cve_id TEXT,
                    engine TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'unknown',
                    score REAL, epss REAL, kev INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'open',
                    fix_versions TEXT NOT NULL DEFAULT '[]',
                    fix_state TEXT,
                    workaround TEXT,
                    priority TEXT NOT NULL DEFAULT 'none',
                    notes TEXT,
                    matched_rule TEXT,
                    vendor_resolved TEXT,
                    task_id TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    status_changed_at TEXT NOT NULL,
                    resolved_at TEXT, verified_at TEXT,
                    resolved_in_scan TEXT, verified_in_scan TEXT,
                    UNIQUE(project_id, component_id, vuln_id, engine));
                 INSERT INTO projects VALUES ('p1', 'Legacy', 'repo', 'local', NULL, NULL, NULL, '[]', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');
                 INSERT INTO components VALUES ('c1', 'p1', 'path-to-regexp', '0.1.7', 'npm', NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');
                 INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, first_seen, last_seen, status_changed_at)
                   VALUES ('f1', 'p1', 'c1', 'CVE-2026-4867', 'CVE-2026-4867', 'grype', 'high', 'open', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        {
            let c = db.lock();
            // legacy row intact, new column present with its default
            let (vuln, engine, severity): (String, String, String) = c.query_row("SELECT vuln_id, engine, severity FROM findings WHERE id = 'f1'", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
            assert_eq!((vuln.as_str(), engine.as_str(), severity.as_str()), ("CVE-2026-4867", "grype", "high"));
            let aliases: String = c.query_row("SELECT aliases FROM findings WHERE id = 'f1'", [], |r| r.get(0)).unwrap();
            assert_eq!(aliases, "[]");
        }
        // opening the same file again is a no-op (idempotent migration)
        let db2 = Db::open(&path).unwrap();
        let c2 = db2.lock();
        let count: i64 = c2.query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1, "migration must not duplicate or lose rows");
    }

    /// A projects table from before the `exclude_patterns` column (WP4) must
    /// migrate forward in place: existing rows keep every value, the new
    /// column defaults to `[]` (scan everything), and reopening is a no-op.
    #[test]
    fn projects_exclude_patterns_column_migrates_legacy_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE projects (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'repo',
                    source_type TEXT NOT NULL DEFAULT 'local', source_uri TEXT, local_path TEXT,
                    description TEXT, tags TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 INSERT INTO projects VALUES ('p1', 'Legacy', 'repo', 'local', NULL, NULL, 'desc', '[\"a\"]', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        {
            let c = db.lock();
            let (name, tags): (String, String) = c.query_row("SELECT name, tags FROM projects WHERE id = 'p1'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            assert_eq!((name.as_str(), tags.as_str()), ("Legacy", "[\"a\"]"));
            let excl: String = c.query_row("SELECT exclude_patterns FROM projects WHERE id = 'p1'", [], |r| r.get(0)).unwrap();
            assert_eq!(excl, "[]", "legacy project starts with an empty pattern list");
        }
        // opening the same file again is a no-op (idempotent migration)
        let db2 = Db::open(&path).unwrap();
        let c2 = db2.lock();
        let count: i64 = c2.query_row("SELECT COUNT(*) FROM projects", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1, "migration must not duplicate or lose rows");
    }

    /// P2.17: an ignored_vulns table from before the governance columns must
    /// migrate forward in place: existing rows keep every value, the new
    /// columns start out NULL (not set), and reopening is a no-op.
    #[test]
    fn ignored_vulns_governance_columns_migrate_legacy_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE projects (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'repo',
                    source_type TEXT NOT NULL DEFAULT 'local', source_uri TEXT, local_path TEXT,
                    description TEXT, tags TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 CREATE TABLE ignored_vulns (
                    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    vuln_id TEXT NOT NULL,
                    reason TEXT,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (project_id, vuln_id));
                 INSERT INTO projects VALUES ('p1', 'Legacy', 'repo', 'local', NULL, NULL, NULL, '[]', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');
                 INSERT INTO ignored_vulns VALUES ('p1', 'RUSTSEC-2026-0543', 'not network-exposed', '2024-01-01T00:00:00Z');",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        {
            let c = db.lock();
            let (reason, review_by, expires_at, justification): (String, Option<String>, Option<String>, Option<String>) = c.query_row(
                "SELECT reason, review_by, expires_at, justification FROM ignored_vulns WHERE project_id = 'p1' AND vuln_id = 'RUSTSEC-2026-0543'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            ).unwrap();
            assert_eq!(reason, "not network-exposed", "legacy ignore row intact");
            assert_eq!((review_by.as_deref(), expires_at.as_deref()), (None, None), "governance columns start empty");
            assert_eq!(justification, None, "the Diana#7 justification column starts empty (NULL)");
        }
        // opening the same file again is a no-op (idempotent migration)
        let db2 = Db::open(&path).unwrap();
        let c2 = db2.lock();
        let count: i64 = c2.query_row("SELECT COUNT(*) FROM ignored_vulns", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1, "migration must not duplicate or lose rows");
    }

    /// A components table from before the `license` column (S16) must migrate
    /// forward in place: existing rows keep every value, the new column is
    /// NULL for legacy rows (unknown != empty license) and reopening is a
    /// no-op. The column is part of SCHEMA, so this covers defensively-old
    /// databases only — the test builds exactly that shape.
    #[test]
    fn components_license_column_migrates_legacy_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE projects (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'repo',
                    source_type TEXT NOT NULL DEFAULT 'local', source_uri TEXT, local_path TEXT,
                    description TEXT, tags TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 CREATE TABLE components (
                    id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    name TEXT NOT NULL, version TEXT, ecosystem TEXT NOT NULL DEFAULT 'generic',
                    purl TEXT, cpe TEXT, found_by TEXT,
                    direct INTEGER NOT NULL DEFAULT 0, is_container INTEGER NOT NULL DEFAULT 0,
                    latest_version TEXT, latest_check_at TEXT,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 INSERT INTO projects VALUES ('p1', 'Legacy', 'repo', 'local', NULL, NULL, NULL, '[]', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');
                 INSERT INTO components VALUES ('c1', 'p1', 'path-to-regexp', '0.1.7', 'npm', NULL, NULL, NULL, 0, 0, NULL, NULL, '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        {
            let c = db.lock();
            // legacy row intact, new column present and NULL (unknown license)
            let (name, version): (String, String) = c.query_row("SELECT name, version FROM components WHERE id = 'c1'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            assert_eq!((name.as_str(), version.as_str()), ("path-to-regexp", "0.1.7"));
            let lic: Option<String> = c.query_row("SELECT license FROM components WHERE id = 'c1'", [], |r| r.get(0)).unwrap();
            assert_eq!(lic, None, "legacy row has no license — unknown, not empty");
            let metadata: Option<String> = c.query_row("SELECT metadata FROM components WHERE id = 'c1'", [], |r| r.get(0)).unwrap();
            assert_eq!(metadata, None, "legacy row has no generic metadata — unknown, not an empty object");
            // the column is writable immediately
            c.execute("UPDATE components SET license = 'MIT' WHERE id = 'c1'", []).unwrap();
            c.execute("UPDATE components SET metadata = '{\"owner\":\"root:wheel\"}' WHERE id = 'c1'", []).unwrap();
            let lic: Option<String> = c.query_row("SELECT license FROM components WHERE id = 'c1'", [], |r| r.get(0)).unwrap();
            assert_eq!(lic.as_deref(), Some("MIT"));
            let metadata: String = c.query_row("SELECT metadata FROM components WHERE id = 'c1'", [], |r| r.get(0)).unwrap();
            assert!(metadata.contains("root:wheel"));
        }
        // opening the same file again is a no-op (idempotent migration)
        let db2 = Db::open(&path).unwrap();
        let c2 = db2.lock();
        let count: i64 = c2.query_row("SELECT COUNT(*) FROM components", [], |r| r.get(0)).unwrap();
        let lic: String = c2.query_row("SELECT license FROM components WHERE id = 'c1'", [], |r| r.get(0)).unwrap();
        let metadata: String = c2.query_row("SELECT metadata FROM components WHERE id = 'c1'", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 1, "migration must not duplicate or lose rows");
        assert_eq!(lic, "MIT", "reopening must not reset migrated data");
        assert!(metadata.contains("root:wheel"), "reopening must preserve generic metadata");
    }

    /// P1.7: a finding_events table from before the hash-chain columns must
    /// migrate forward in place: existing rows keep every value (a legacy
    /// actor `"user"` is never rewritten) and the new columns start out NULL
    /// ("outside the chain"). The first event written after the migration is
    /// the chain genesis and verifies immediately.
    #[test]
    fn finding_events_hash_chain_columns_migrate_legacy_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE projects (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'repo',
                    source_type TEXT NOT NULL DEFAULT 'local', source_uri TEXT, local_path TEXT,
                    description TEXT, tags TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 CREATE TABLE components (
                    id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    name TEXT NOT NULL, version TEXT, ecosystem TEXT NOT NULL DEFAULT 'generic',
                    purl TEXT, cpe TEXT, license TEXT, found_by TEXT,
                    direct INTEGER NOT NULL DEFAULT 0, is_container INTEGER NOT NULL DEFAULT 0,
                    latest_version TEXT, latest_check_at TEXT,
                    created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
                 CREATE TABLE findings (
                    id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                    component_id TEXT NOT NULL REFERENCES components(id) ON DELETE CASCADE,
                    vuln_id TEXT NOT NULL, cve_id TEXT, engine TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'unknown',
                    score REAL, epss REAL, kev INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'open',
                    fix_versions TEXT NOT NULL DEFAULT '[]',
                    fix_state TEXT, workaround TEXT, priority TEXT NOT NULL DEFAULT 'none',
                    notes TEXT, matched_rule TEXT, vendor_resolved TEXT, task_id TEXT,
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, status_changed_at TEXT NOT NULL,
                    resolved_at TEXT, verified_at TEXT, resolved_in_scan TEXT, verified_in_scan TEXT,
                    UNIQUE(project_id, component_id, vuln_id, engine));
                 CREATE TABLE finding_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
                    action TEXT NOT NULL, detail TEXT,
                    actor TEXT NOT NULL DEFAULT 'user', created_at TEXT NOT NULL);
                 INSERT INTO projects VALUES ('p1', 'Legacy', 'repo', 'local', NULL, NULL, NULL, '[]', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');
                 INSERT INTO components VALUES ('c1', 'p1', 'lodash', '4.17.20', 'npm', NULL, NULL, NULL, NULL, 0, 0, NULL, NULL, '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');
                 INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, first_seen, last_seen, status_changed_at)
                   VALUES ('f1', 'p1', 'c1', 'CVE-2024-0001', 'grype', 'open', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z', '2024-01-01T00:00:00Z');
                 INSERT INTO finding_events (finding_id, action, detail, actor, created_at)
                   VALUES ('f1', 'detected', 'Detected by grype', 'engine', '2024-01-01T00:00:00Z');",
            )
            .unwrap();
        }
        let db = Db::open(&path).unwrap();
        {
            let c = db.lock();
            // legacy event intact, chain columns present and NULL (outside the chain)
            let (actor, detail, prev_hash, hash): (String, String, Option<String>, Option<String>) = c.query_row(
                "SELECT actor, detail, prev_hash, hash FROM finding_events WHERE id = 1", [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            ).unwrap();
            assert_eq!((actor.as_str(), detail.as_str()), ("engine", "Detected by grype"), "legacy event row intact");
            assert_eq!((prev_hash.as_deref(), hash.as_deref()), (None, None), "legacy rows start outside the chain");
        }
        // opening the same file again is a no-op (idempotent migration)
        let db2 = Db::open(&path).unwrap();
        // the first new event becomes the chain genesis and verifies at once
        crate::findings::log_event(&db2.lock(), "f1", "comment", "after migration", "cli").unwrap();
        {
            let c = db2.lock();
            let (prev_hash, hash): (String, String) = c.query_row(
                "SELECT prev_hash, hash FROM finding_events WHERE action = 'comment'", [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ).unwrap();
            assert_eq!(prev_hash, "", "first new event is the chain genesis");
            assert_eq!(hash.len(), 64, "hash is a lowercase SHA-256 hex digest");
            let count: i64 = c.query_row("SELECT COUNT(*) FROM finding_events", [], |r| r.get(0)).unwrap();
            assert_eq!(count, 2, "migration must not duplicate or lose rows");
        }
        let v = crate::findings::verify_event_chain(&db2, Some("p1")).unwrap();
        assert!(v.ok, "mixed legacy + new trail verifies (legacy prefix valid)");
        assert_eq!((v.checked, v.broken_at), (1, None), "only the new, chained event is checked");
    }

    /// Opening a custom DB must not chmod an arbitrary pre-existing parent;
    /// only the DB file itself is restricted to the owner.
    #[cfg(unix)]
    #[test]
    fn db_open_preserves_existing_parent_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("trace.db");
        let _db = Db::open(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "trace.db must be 0600, got {mode:o}");
        let dmode = std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(dmode, 0o755, "an existing custom parent must remain unchanged, got {dmode:o}");
    }

    #[test]
    fn read_only_open_does_not_initialize_or_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trace.db");
        {
            let db = Db::open(&path).unwrap();
            db.set_setting("read_only_marker", &Value::String("present".into())).unwrap();
        }
        let db = Db::open_read_only(&path).unwrap();
        assert_eq!(db.get_setting("read_only_marker").and_then(|v| v.as_str().map(str::to_string)).as_deref(), Some("present"));
        assert!(db.set_setting("read_only_marker", &Value::String("changed".into())).is_err());
        let missing = dir.path().join("missing.db");
        assert!(Db::open_read_only(&missing).is_err());
        assert!(!missing.exists(), "read-only open must not create a database");
    }

    #[test]
    fn engine_log_redacts_secrets_urls_and_multiline_input() {
        let db = Db::open_in_memory().unwrap();
        db.set_setting("api_token", &Value::String("super-secret-token".into())).unwrap();
        db.log("error", "https://user:password@example.com/path token=super-secret-token\nBearer super-secret-token");
        let c = db.lock();
        let message: String = c.query_row("SELECT message FROM engine_log ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).unwrap();
        assert!(!message.contains("super-secret-token"), "{message}");
        assert!(!message.contains("password"), "{message}");
        assert!(!message.contains('\n') && !message.contains('\r'), "log rows must stay single-line: {message:?}");
        assert!(message.contains("***"), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn database_and_sidecar_symlinks_are_rejected_before_permissions_are_changed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.db");
        {
            let db = Db::open(&target).unwrap();
            drop(db);
        }
        let link = dir.path().join("link.db");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(Db::open(&link).is_err(), "a symlinked main DB must not be opened");

        let safe = dir.path().join("safe.db");
        {
            let db = Db::open(&safe).unwrap();
            drop(db);
        }
        let outside = dir.path().join("outside-wal");
        std::fs::write(&outside, b"do not chmod or follow").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o644)).unwrap();
        let wal = db_sidecar(&safe, "-wal");
        let _ = std::fs::remove_file(&wal);
        std::os::unix::fs::symlink(&outside, &wal).unwrap();
        assert!(Db::open(&safe).is_err(), "a symlinked WAL sidecar must be rejected");
        assert_eq!(std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(std::fs::read(&outside).unwrap(), b"do not chmod or follow");
    }

    #[test]
    fn sqlite_uri_paths_are_rejected_before_database_creation() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("uri-target.db");
        let uri = format!("file:{}", target.display());
        assert!(Db::open(std::path::Path::new(&uri)).is_err());
        assert!(!target.exists(), "URI rejection must happen before SQLite creates the target");
    }

    #[cfg(unix)]
    #[test]
    fn database_parent_symlinks_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let link = dir.path().join("linked-parent");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        let path = link.join("trace.db");
        assert!(Db::open(&path).is_err());
        assert!(!outside.path().join("trace.db").exists());
    }

    #[cfg(unix)]
    #[test]
    fn group_other_writable_database_parent_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = dir.path().join("trace.db");
        let result = Db::open(&path);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err(), "a group/other-writable parent must fail closed");
        assert!(!path.exists());
    }

    #[test]
    fn data_dir_is_derived_from_the_cache_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("custom.db")).unwrap();
        let canonical = crate::paths::data_dir().to_string_lossy().to_string();
        assert_eq!(db.get_setting("data_dir"), Some(Value::String(canonical.clone())));
        assert!(db.set_setting("data_dir", &Value::String("/some/other/parent".into())).is_err());
        assert_eq!(db.get_setting("data_dir"), Some(Value::String(canonical)));
    }

    /// setting_bool must tolerate the value shapes users can produce through
    /// the API/CLI (strings, numbers) and fall back to the default otherwise.
    #[test]
    fn setting_bool_tolerates_string_and_numeric_values() {
        let db = Db::open_in_memory().unwrap();
        for (raw, expected) in [
            ("true", true), ("TRUE", true), ("1", true), ("yes", true), ("on", true),
            ("false", false), ("0", false), ("no", false), ("off", false),
        ] {
            db.set_setting("flag", &serde_json::Value::String(raw.into())).unwrap();
            assert_eq!(db.setting_bool("flag", false), expected, "string {raw:?}");
        }
        db.set_setting("flag", &Value::Bool(true)).unwrap();
        assert!(db.setting_bool("flag", false));
        db.set_setting("flag", &Value::from(1)).unwrap();
        assert!(db.setting_bool("flag", false));
        db.set_setting("flag", &Value::from(0)).unwrap();
        assert!(!db.setting_bool("flag", true));
        // unrecognised shapes keep the documented default
        db.set_setting("flag", &Value::String("maybe".into())).unwrap();
        assert!(db.setting_bool("flag", true), "unknown string → default");
        assert!(!db.setting_bool("flag", false), "unknown string → default");
        db.set_setting("flag", &json_obj()).unwrap();
        assert!(!db.setting_bool("flag", false), "object → default");
        // missing key → default
        assert!(!db.setting_bool("missing", false));
        assert!(db.setting_bool("missing", true));
    }

    fn json_obj() -> Value {
        serde_json::json!({"a": 1})
    }

    /// set_setting accepts unknown keys and arbitrary type changes; readers
    /// (settings_get/list/typed getters) must never crash — even on a raw,
    /// non-JSON value smuggled into the settings table.
    #[test]
    fn secret_settings_reject_non_strings_and_null_deletes() {
        let db = Db::open_in_memory().unwrap();
        db.set_setting("api_token", &serde_json::json!("secret")).unwrap();
        assert!(db.set_setting("api_token", &serde_json::json!({"token": "other"})).is_err());
        assert_eq!(db.get_setting("api_token"), Some(serde_json::json!("secret")));
        db.set_setting("api_token", &Value::Null).unwrap();
        assert_eq!(db.get_setting("api_token"), None);
        let c = db.lock();
        let rows: i64 = c.query_row("SELECT COUNT(*) FROM settings WHERE key = 'api_token'", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 0);
    }

    #[test]
    fn legacy_non_string_secrets_are_not_returned() {
        let db = Db::open_in_memory().unwrap();
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO settings (key, value) VALUES ('api_token', ?1)",
                params![serde_json::json!({"token": "legacy"}).to_string()],
            ).unwrap();
        }
        assert_eq!(db.get_setting("api_token"), None);
    }

    #[test]
    fn settings_survive_unknown_keys_type_changes_and_corrupt_values() {
        let db = Db::open_in_memory().unwrap();
        // unknown key: stored, readable
        db.set_setting("totally_unknown_key", &Value::Bool(true)).unwrap();
        assert!(db.setting_bool("totally_unknown_key", false));
        // documented type changes: bool → string → json object
        db.set_setting("k", &Value::Bool(true)).unwrap();
        assert_eq!(db.get_setting("k"), Some(Value::Bool(true)));
        db.set_setting("k", &Value::String("hello".into())).unwrap();
        assert_eq!(db.setting_bool("k", true), true, "string 'hello' is unknown → default(true)");
        db.set_setting("k", &serde_json::json!({"deep": [1, 2]})).unwrap();
        assert_eq!(db.get_setting("k").unwrap()["deep"][1], 2);
        // corrupt raw value in the table (bypassing set_setting): getters default, never panic
        {
            let c = db.lock();
            c.execute("INSERT INTO settings (key, value) VALUES ('corrupt', 'not-json{') ON CONFLICT(key) DO UPDATE SET value = excluded.value", []).unwrap();
        }
        assert_eq!(db.get_setting("corrupt"), None);
        assert_eq!(db.setting_bool("corrupt", true), true);
        assert_eq!(db.setting_i64("corrupt", 42), 42);
        assert_eq!(db.setting_f64("corrupt", 1.5), 1.5);
        assert_eq!(db.setting_str("corrupt", "d"), "d");
        // typed getters on type mismatches fall back to the default as well
        db.set_setting("num", &Value::String("abc".into())).unwrap();
        assert_eq!(db.setting_i64("num", 7), 7);
        assert_eq!(db.setting_f64("num", 2.5), 2.5);
        db.set_setting("num", &Value::String("600".into())).unwrap();
        assert_eq!(db.setting_i64("num", 7), 7, "numeric strings are not coerced for i64 (documented default)");
    }

    /// Two connections on one database file (the "two `ephemora serve` on one
    /// DB" case): a transaction that READS, then sees another connection
    /// COMMIT, then WRITES must not fail with SQLITE_BUSY_SNAPSHOT. `Db::tx`
    /// uses BEGIN IMMEDIATE, so the second writer waits on the busy timeout
    /// instead, and our own transaction never has to promote a stale snapshot.
    #[test]
    fn tx_immediate_survives_concurrent_writer_between_read_and_write() {
        let dir = tempfile::tempdir().unwrap();
        let db = std::sync::Arc::new(Db::open(&dir.path().join("multi.db")).unwrap());
        // seed one row so the reader has something to read
        db.set_setting("seed", &Value::Bool(true)).unwrap();
        // a second, independent connection simulating the other process
        let other = Connection::open(dir.path().join("multi.db")).unwrap();
        other.busy_timeout(std::time::Duration::from_secs(15)).unwrap();

        let writer_db = std::sync::Arc::clone(&db);
        let writer = std::thread::spawn(move || {
            // our transaction: read … (other process commits here) … then write
            writer_db.tx(|tx| -> Result<()> {
                let _: i64 = tx.query_row("SELECT COUNT(*) FROM settings", [], |r| r.get(0))?;
                std::thread::sleep(std::time::Duration::from_millis(400));
                tx.execute("INSERT INTO settings (key, value) VALUES ('from-db', '1')", [])?;
                Ok(())
            })
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        // the other process commits a write while our transaction is between read and write
        other.execute("INSERT INTO settings (key, value) VALUES ('from-other', '1')", []).unwrap();
        let ours = writer.join().unwrap();
        assert!(ours.is_ok(), "Db::tx must survive a concurrent commit between its read and write: {:?}", ours.err());
        let c_cnt: i64 = {
            let c = db.lock();
            c.query_row("SELECT COUNT(*) FROM settings WHERE key IN ('from-db','from-other')", [], |r| r.get(0)).unwrap()
        };
        assert_eq!(c_cnt, 2, "both writes must be durable");
    }

    #[test]
    fn schema_version_is_recorded_and_newer_versions_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("versioned.db");
        let db = Db::open(&path).unwrap();
        {
            let c = db.lock();
            let version: i32 = c.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert_eq!(version, SCHEMA_VERSION);
            let registered: i64 = c.query_row("SELECT COUNT(*) FROM schema_migrations WHERE version = ?1", params![SCHEMA_VERSION], |r| r.get(0)).unwrap();
            assert_eq!(registered, 1);
        }
        drop(db);
        {
            let conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1).unwrap();
        }
        assert!(Db::open(&path).is_err(), "a newer schema must fail closed instead of being downgraded");
    }

    #[test]
    fn schema_initialization_failure_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("broken.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("CREATE VIEW components AS SELECT 1 AS id;").unwrap();
        }
        assert!(Db::open(&path).is_err());
        let conn = Connection::open(&path).unwrap();
        let cves: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'cves'", [], |r| r.get(0)).unwrap();
        let version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
        assert_eq!(cves, 0, "schema statements before the failure must roll back");
        assert_eq!(version, 0, "a failed migration must not advance user_version");
    }

    /// Additive structured columns must upgrade a database created by an
    /// older build without dropping its legacy rows or breaking a second open.
    #[test]
    fn structured_result_columns_migrate_legacy_db() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy-structured.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE notifications (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, title TEXT NOT NULL,
                    body TEXT NOT NULL DEFAULT '', link TEXT, severity TEXT, cve_id TEXT,
                    created_at TEXT NOT NULL, read_at TEXT);
                 CREATE TABLE sources (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
                    url TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
                    interval_minutes INTEGER NOT NULL DEFAULT 60, last_run_at TEXT,
                    last_success_at TEXT, last_error TEXT, state TEXT NOT NULL DEFAULT '{}');
                 CREATE TABLE engine_timers (
                    name TEXT PRIMARY KEY, interval_minutes INTEGER NOT NULL DEFAULT 60,
                    last_run_at TEXT, last_result TEXT, last_error TEXT,
                    last_duration_ms INTEGER, runs INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO notifications (kind, title, body, created_at) VALUES ('scan', 'legacy', 'legacy text', '2024-01-01T00:00:00Z');
                 INSERT INTO sources (id, name) VALUES ('nvd', 'NVD');
                 INSERT INTO engine_timers (name, last_result) VALUES ('source:nvd', 'legacy result');",
            ).unwrap();
        }
        let db = Db::open(&path).unwrap();
        {
            let c = db.lock();
            let (title, project, counts): (String, Option<String>, Option<String>) = c.query_row(
                "SELECT title, project_name, counts FROM notifications WHERE kind = 'scan'", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            ).unwrap();
            assert_eq!(title, "legacy");
            assert_eq!(project, None);
            assert_eq!(counts, None);
            let result: String = c.query_row("SELECT last_result FROM engine_timers WHERE name = 'source:nvd'", [], |r| r.get(0)).unwrap();
            assert_eq!(result, "legacy result");
            let audit_tables: i64 = c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'finding_audit'", [], |r| r.get(0)).unwrap();
            assert_eq!(audit_tables, 1);
        }
        // Idempotent reopen: no duplicate columns or lost legacy values.
        let db2 = Db::open(&path).unwrap();
        let c2 = db2.lock();
        let n: i64 = c2.query_row("SELECT COUNT(*) FROM notifications", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }
}
