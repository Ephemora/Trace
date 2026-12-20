//! Scanner integrations. Every engine runs as an external process through a
//! thin adapter; results are normalised to the same shape and tagged with
//! the engine that produced them.

pub mod grype;
pub mod metadata;
pub mod sbom;
pub mod trivy;

use crate::db::Db;
use crate::time_util::{format_rfc3339, now_utc};
use crate::models::*;
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::watch;

#[derive(Clone)]
pub struct CancelToken { sender: watch::Sender<bool> }

impl CancelToken {
    fn new() -> Self {
        let (sender, _) = watch::channel(false);
        Self { sender }
    }

    pub fn cancel(&self) { self.sender.send_replace(true); }
    pub fn is_cancelled(&self) -> bool { *self.sender.borrow() }

    pub async fn cancelled(&self) {
        let mut receiver = self.sender.subscribe();
        loop {
            if *receiver.borrow_and_update() { return; }
            if receiver.changed().await.is_err() { return; }
        }
    }
}

tokio::task_local! {
    static CURRENT_SCAN_CANCEL: CancelToken;
}

static SCAN_REGISTRY: OnceLock<parking_lot::Mutex<HashMap<String, CancelToken>>> = OnceLock::new();

fn scan_registry() -> &'static parking_lot::Mutex<HashMap<String, CancelToken>> {
    SCAN_REGISTRY.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

pub struct ScanRegistration { run_id: String, token: CancelToken }

impl ScanRegistration {
    pub fn token(&self) -> CancelToken { self.token.clone() }
}

impl Drop for ScanRegistration {
    fn drop(&mut self) { scan_registry().lock().remove(&self.run_id); }
}

pub fn register_scan(run_id: &str) -> ScanRegistration {
    let token = CancelToken::new();
    scan_registry().lock().insert(run_id.to_string(), token.clone());
    ScanRegistration { run_id: run_id.to_string(), token }
}

/// Request cancellation of exactly one registered run. Returns false for an
/// unknown, completed or foreign-process run instead of touching another scan.
pub fn cancel_scan(run_id: &str) -> bool {
    let token = scan_registry().lock().get(run_id).cloned();
    if let Some(token) = token {
        token.cancel();
        true
    } else {
        false
    }
}

pub fn scan_is_cancelled(run_id: &str) -> bool {
    scan_registry().lock().get(run_id).map(|token| token.is_cancelled()).unwrap_or(false)
}

/// Whether a run is still registered in this process. Engine cleanup uses this
/// to distinguish a live in-process owner from a stale row whose PID was
/// reused by the current process.
pub fn scan_is_registered(run_id: &str) -> bool {
    scan_registry().lock().contains_key(run_id)
}

pub async fn with_scan_cancellation<F>(token: CancelToken, future: F) -> F::Output
where
    F: Future,
{
    CURRENT_SCAN_CANCEL.scope(token, future).await
}

fn current_cancel_token() -> Option<CancelToken> {
    CURRENT_SCAN_CANCEL.try_with(|token| token.clone()).ok()
}

pub fn current_scan_is_cancelled() -> bool {
    current_cancel_token().map(|token| token.is_cancelled()).unwrap_or(false)
}

pub const ENGINE_SYFT: &str = "syft";
pub const ENGINE_OSV: &str = "osv-scanner";
pub const ENGINE_GRYPE: &str = "grype";
pub const ENGINE_TRIVY: &str = "trivy";

pub fn engine_binary(engine: &str) -> &'static str {
    match engine {
        ENGINE_SYFT => "syft",
        ENGINE_OSV => "osv-scanner",
        ENGINE_GRYPE => "grype",
        ENGINE_TRIVY => "trivy",
        _ => "unknown",
    }
}

pub fn engine_available(engine: &str) -> bool {
    let bin = engine_binary(engine);
    std::env::var(format!("EPHEMORA_{}_PATH", engine.to_uppercase().replace('-', "_")))
        .ok()
        .filter(|p| !p.is_empty())
        .map(|p| PathBuf::from(p).exists())
        .unwrap_or(false)
        || which(bin).is_some()
}

pub fn which(bin: &str) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(format!("EPHEMORA_{}_PATH", bin.to_uppercase().replace('-', "_"))) {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    // On Windows the binaries carry an .exe suffix — try the bare name first
    // (covers shims), then the suffixed ones (PATHEXT is not applied by is_file).
    let names: Vec<String> = if cfg!(windows) {
        vec![format!("{bin}.exe"), format!("{bin}.cmd"), bin.to_string()]
    } else {
        vec![bin.to_string()]
    };
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    // Common install locations when the app is launched from a GUI without shell PATH
    for extra in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/home/linuxbrew/.linuxbrew/bin"] {
        for name in &names {
            let candidate = PathBuf::from(extra).join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn reduced_std_command_env(cmd: &mut std::process::Command) {
    cmd.env_clear();
    for key in ["HOME", "USERPROFILE", "SystemRoot", "COMSPEC", "PATHEXT", "TMPDIR", "TEMP", "TMP", "SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if let Some(value) = std::env::var_os(key) { cmd.env(key, value); }
    }
    let path = std::env::var("PATH").unwrap_or_default();
    cmd.env("PATH", format!("{path}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/home/linuxbrew/.linuxbrew/bin"));
}

fn read_sync_capped<R: Read>(mut reader: R, max_bytes: usize) -> std::io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 { break; }
        total = total.saturating_add(n);
        let keep = max_bytes.saturating_sub(out.len()).min(n);
        if keep > 0 { out.extend_from_slice(&buf[..keep]); }
        if total > max_bytes { truncated = true; }
    }
    Ok((out, truncated))
}

fn spawn_sync_reader<R>(index: usize, reader: R, max_bytes: usize, tx: std::sync::mpsc::Sender<(usize, std::io::Result<(Vec<u8>, bool)>)>)
where
    R: Read + Send + 'static,
{
    std::thread::spawn(move || {
        let _ = tx.send((index, read_sync_capped(reader, max_bytes)));
    });
}

/// Synchronous counterpart of `run_cmd` for capability reporting. It never
/// waits forever on a broken scanner and never buffers an unbounded version
/// response in memory.
fn bounded_version_output(program: &Path, arg: &str, timeout: std::time::Duration, max_bytes: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut cmd = std::process::Command::new(program);
    cmd.arg(arg)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    reduced_std_command_env(&mut cmd);
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let stderr = child.stderr.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    spawn_sync_reader(0, stdout, max_bytes, tx.clone());
    spawn_sync_reader(1, stderr, max_bytes, tx);
    let deadline = std::time::Instant::now() + timeout;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() >= deadline => {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut outputs: [Option<(Vec<u8>, bool)>; 2] = [None, None];
    for _ in 0..2 {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let wait = if remaining.is_zero() { std::time::Duration::from_millis(100) } else { remaining };
        let (index, result) = rx.recv_timeout(wait).ok()?;
        let (bytes, truncated) = result.ok()?;
        if truncated { return None; }
        outputs[index] = Some((bytes, truncated));
    }
    if timed_out { return None; }
    Some((outputs[0].take()?.0, outputs[1].take()?.0))
}

pub fn tool_version(engine: &str) -> Option<String> {
    // osv-scanner has no `version` subcommand — a bare word is treated as a scan
    // target and fails. It prints "osv-scanner version: x.y.z" for `--version`.
    let version_arg = if engine == ENGINE_OSV { "--version" } else { "version" };
    // Resolve through which() so EPHEMORA_<TOOL>_PATH overrides apply here too.
    let program = which(engine_binary(engine)).unwrap_or_else(|| PathBuf::from(engine_binary(engine)));
    let (stdout, stderr) = bounded_version_output(&program, version_arg, std::time::Duration::from_secs(5), 64 * 1024)?;
    let text = String::from_utf8_lossy(&stdout).to_string() + &String::from_utf8_lossy(&stderr).to_string();
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("Version:") {
            return Some(rest.trim().to_string());
        }
        if l.starts_with("osv-scanner version") {
            // e.g. "osv-scanner version: 2.7.1" — drop prefix and leading colon
            let v = l.replace("osv-scanner version", "").trim().trim_start_matches(':').trim().to_string();
            if !v.is_empty() { return Some(v); }
        }
        if let Some(rest) = l.strip_prefix("Application:") {
            let _ = rest;
            continue;
        }
        if let Some(rest) = l.strip_prefix(engine_binary(engine)).and_then(|s| s.trim().split_whitespace().nth(1)) {
            if rest.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
                return Some(rest.trim_start_matches('v').to_string());
            }
        }
        if let Some(rest) = l.strip_prefix("version:").or_else(|| l.strip_prefix("Version")) {
            let _ = rest;
        }
    }
    None
}

pub struct RunOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

const MAX_PROCESS_OUTPUT_BYTES: usize = 1024 * 1024;

fn reduced_command_env(cmd: &mut Command) {
    cmd.env_clear();
    // Keep only variables scanners commonly need to locate executables,
    // certificates, home caches and platform tools. In particular, tokens and
    // unrelated application secrets are not inherited by child processes.
    for key in ["HOME", "USERPROFILE", "SystemRoot", "COMSPEC", "PATHEXT", "TMPDIR", "TEMP", "TMP", "SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if let Some(value) = std::env::var_os(key) { cmd.env(key, value); }
    }
    let path = std::env::var("PATH").unwrap_or_default();
    cmd.env("PATH", format!("{path}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/home/linuxbrew/.linuxbrew/bin"));
}

async fn read_capped<R>(mut reader: R, max_bytes: usize) -> std::io::Result<(Vec<u8>, bool)>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 { break; }
        total = total.saturating_add(n);
        let keep = max_bytes.saturating_sub(out.len()).min(n);
        if keep > 0 { out.extend_from_slice(&buf[..keep]); }
        if total > max_bytes { truncated = true; }
    }
    Ok((out, truncated))
}

pub async fn run_cmd(bin: &str, args: &[String], timeout_secs: u64, envs: &[(String, String)]) -> Result<RunOutput> {
    // Resolve through which() so the documented EPHEMORA_<TOOL>_PATH overrides
    // apply to every spawned tool, not only to the availability check.
    let program = which(bin).unwrap_or_else(|| PathBuf::from(bin));
    let mut cmd = Command::new(&program);
    cmd.args(args).kill_on_drop(true);
    reduced_command_env(&mut cmd);
    for (k, v) in envs { cmd.env(k, v); }
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| anyhow!("failed to start {bin}: {e}"))?;
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("{bin} stdout was not piped"))?;
    let stderr = child.stderr.take().ok_or_else(|| anyhow!("{bin} stderr was not piped"))?;
    let operation = async {
        match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), async {
            tokio::join!(read_capped(stdout, MAX_PROCESS_OUTPUT_BYTES), read_capped(stderr, MAX_PROCESS_OUTPUT_BYTES), child.wait())
        }).await {
            Ok((stdout, stderr, status)) => {
                let (stdout, stdout_truncated) = stdout.map_err(|e| anyhow!("{bin} stdout failed: {e}"))?;
                let (stderr, stderr_truncated) = stderr.map_err(|e| anyhow!("{bin} stderr failed: {e}"))?;
                let status = status.map_err(|e| anyhow!("{bin} failed: {e}"))?;
                if stdout_truncated || stderr_truncated {
                    return Err(anyhow!("{bin} output exceeded the {MAX_PROCESS_OUTPUT_BYTES}-byte per-stream cap"));
                }
                Ok(RunOutput {
                    success: status.success(),
                    code: status.code(),
                    stdout: String::from_utf8_lossy(&stdout).to_string(),
                    stderr: String::from_utf8_lossy(&stderr).to_string(),
                })
            }
            Err(_) => Err(anyhow!("{bin} timed out after {timeout_secs}s")),
        }
    };
    if let Some(token) = current_cancel_token() {
        tokio::select! {
            result = operation => result,
            _ = token.cancelled() => Err(anyhow!("cancelled")),
        }
    } else {
        operation.await
    }
}

/// Normalised vulnerability match produced by a scanner (not yet correlated).
#[derive(Debug, Clone, Default)]
pub struct RawFinding {
    pub engine: String,
    pub vuln_id: String,
    pub cve_id: Option<String>,
    pub aliases: Vec<String>,
    pub severity: String,
    pub score: Option<f64>,
    pub epss: Option<f64>,
    pub fixed_versions: Vec<String>,
    pub fix_state: Option<String>,
    pub description: Option<String>,
    pub title: Option<String>,
    pub urls: Vec<String>,
    pub matched_rule: Option<String>,
    /// Explicit component-level fields found in scanner JSON. Entries stay
    /// raw until all matches for a component have been aggregated, so
    /// conflicting scanner values become unknown instead of first-match-wins.
    pub component_metadata: metadata::Entries,
    pub kind: RawKind,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub enum RawKind {
    #[default]
    Component,
    /// OS package match without a component id is unsupported in this beta.
    Unsupported,
}

impl RawFinding {
    pub fn all_ids(&self) -> Vec<String> {
        let mut v = vec![self.vuln_id.clone()];
        if let Some(c) = &self.cve_id { if !v.contains(c) { v.push(c.clone()); } }
        for a in &self.aliases { if !v.contains(a) { v.push(a.clone()); } }
        v
    }

    pub fn primary_cve(&self) -> Option<String> {
        if let Some(c) = &self.cve_id { if c.starts_with("CVE-") { return Some(c.clone()); } }
        if self.vuln_id.starts_with("CVE-") { return Some(self.vuln_id.clone()); }
        self.aliases.iter().find(|a| a.starts_with("CVE-")).cloned()
    }
}

pub fn component_id_for_match(comp: &Component, vuln_ids: &[String]) -> Option<String> {
    let _ = (comp, vuln_ids);
    None
}

/// Effective scanner switches. The canonical `engines` object is the write
/// contract; UI/legacy `<engine>_enabled` rows are accepted as explicit
/// overrides for older databases. Missing keys retain the historical default
/// (enabled), while present but malformed values fail closed.
pub fn engines_enabled(db: &Db) -> serde_json::Map<String, serde_json::Value> {
    let mut result = serde_json::Map::new();
    match db.get_setting_raw("engines") {
        Some(raw) => match serde_json::from_str::<serde_json::Value>(&raw) {
            Ok(serde_json::Value::Object(map)) => {
                for (key, value) in map {
                    let key = crate::settings::canonical_engine_key(&key).unwrap_or(&key).to_string();
                    result.insert(key, value);
                }
            }
            _ => {
                result = crate::settings::SCANNER_ENGINES
                    .iter()
                    .map(|engine| (engine.to_string(), serde_json::Value::Bool(false)))
                    .collect();
            }
        },
        None => {}
    }
    for alias in crate::settings::setting_aliases() {
        if let Some(engine) = crate::settings::engine_for_setting(alias) {
            if let Some(raw) = db.get_setting_raw(alias) {
                // A malformed alias is an explicit fail-closed override, not
                // an absent setting that could reveal the canonical default.
                let value = serde_json::from_str(&raw).unwrap_or(serde_json::Value::String(raw));
                result.insert(engine.to_string(), value);
            }
        }
    }
    result
}

pub fn engine_on(db: &Db, key: &str) -> bool {
    let key = crate::settings::canonical_engine_key(key).unwrap_or(key);
    match engines_enabled(db).get(key) {
        None => true,
        Some(serde_json::Value::Bool(enabled)) => *enabled,
        Some(_) => false,
    }
}

/// Always-available fallback engine: registry metadata lookups for the
/// ecosystems this installation actually contains. No engine required.
pub async fn check_latest_versions(db: &Db, limit: usize) -> Result<usize> {
    // Do not even construct the HTTP path when the registry source is missing,
    // disabled, paused or malformed. Every per-component lookup repeats this
    // gate so a mid-run settings change cannot open another request.
    crate::sources::source_gate(db, "patch_updates").map_err(|e| anyhow!(e))?;
    let client = crate::util::http_client()?;
    let comps: Vec<(String, String, String, Option<String>, Option<String>)> = db.tx(|tx| {
        let mut stmt = tx.prepare("SELECT id, ecosystem, name, version, latest_check_at FROM components WHERE is_container = 0 AND version IS NOT NULL AND (latest_check_at IS NULL OR latest_check_at < ?1) LIMIT ?2")?;
        let cutoff = format_rfc3339(now_utc() - time::Duration::days(1));
        let rows = stmt.query_map(rusqlite::params![cutoff, limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })?;
    let mut n = 0;
    for (id, eco, name, version, _) in comps {
        let latest = match crate::sources::patch_updates::latest_version_pub(db, &client, &eco, &name).await {
            Ok(latest) => latest,
            Err(message) => return Err(anyhow!(message)),
        };
        let Some(latest) = latest else {
            let c = db.lock();
            let _ = c.execute("UPDATE components SET latest_check_at = ?2 WHERE id = ?1", rusqlite::params![id, crate::db::now()]);
            continue;
        };
        let c = db.lock();
        let _ = c.execute("UPDATE components SET latest_version = ?2, latest_check_at = ?3 WHERE id = ?1", rusqlite::params![id, latest, crate::db::now()]);
        let _ = version;
        n += 1;
    }
    Ok(n)
}

pub fn capability_report(db: &Db) -> Vec<ToolCapability> {
    let mut out = vec![];
    for (engine, role) in [
        (ENGINE_SYFT, "Generates the SBOM (CycloneDX) from repositories, lockfiles, directories and container images"),
        (ENGINE_OSV, "Matches packages against OSV package advisories (npm, PyPI, crates.io, Go, Maven, NuGet, RubyGems)"),
        (ENGINE_GRYPE, "Scans SBOMs for vulnerabilities using the Anchore vulnerability database (supports fix versions and distro data)"),
        (ENGINE_TRIVY, "Additional security analysis for filesystems and container images (OS packages, language packages, IaC/config)"),
    ] {
        let path = which(engine_binary(engine));
        let key = if engine == ENGINE_OSV { "osv" } else { engine };
        out.push(ToolCapability {
            engine: engine.to_string(),
            role: role.to_string(),
            available: path.is_some(),
            version: if path.is_some() { tool_version(engine) } else { None },
            path: path.map(|p| p.to_string_lossy().to_string()),
            enabled: engine_on(db, key),
        });
    }
    out
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, Default)]
#[serde(default)]
pub struct ToolCapability {
    pub engine: String,
    pub role: String,
    pub available: bool,
    pub version: Option<String>,
    pub path: Option<String>,
    pub enabled: bool,
}

/// RAII owner for a scanner work directory. All scanner exits, including
/// early errors and panics, get a best-effort cleanup through `Drop`.
pub struct TempWorkdir { path: PathBuf }

impl TempWorkdir {
    pub fn path(&self) -> &Path { &self.path }
}

impl std::ops::Deref for TempWorkdir {
    type Target = Path;
    fn deref(&self) -> &Self::Target { &self.path }
}

impl AsRef<Path> for TempWorkdir {
    fn as_ref(&self) -> &Path { &self.path }
}

impl Drop for TempWorkdir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.path); }
}

pub fn temp_workdir(prefix: &str) -> Result<TempWorkdir> {
    anyhow::ensure!(!prefix.is_empty() && prefix.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'), "invalid scanner workdir prefix");
    let dir = std::env::temp_dir().join(format!("ephemora-trace-{prefix}-{}", uuid::Uuid::new_v4()));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir)?;
    Ok(TempWorkdir { path: dir })
}

#[cfg(test)]
mod which_tests {
    use super::*;

    #[test]
    fn which_returns_none_for_unknown_tool() {
        assert!(which("definitely-not-a-real-tool-xyz").is_none());
    }

    #[test]
    fn which_resolves_existing_tool_on_this_platform() {
        // `sh` exists on macOS/Linux; on Windows the .exe/.cmd suffixes are tried.
        let name = if cfg!(windows) { "cmd" } else { "sh" };
        let p = which(name).expect("system tool must resolve");
        assert!(p.is_file(), "{p:?}");
        // EPHEMORA_<TOOL>_PATH override wins even for a nonexistent path.
        let key = format!("EPHEMORA_{}_PATH", name.to_uppercase());
        std::env::set_var(&key, "/nonexistent/override/path");
        let overridden = which(name).unwrap();
        std::env::remove_var(&key);
        assert_eq!(overridden, PathBuf::from("/nonexistent/override/path"));
    }

    #[cfg(unix)]
    #[test]
    fn temp_workdir_is_owner_only_and_cleaned_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let path = {
            let dir = temp_workdir("test").unwrap();
            let mode = std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
            dir.path().to_path_buf()
        };
        assert!(!path.exists(), "RAII drop must remove the scanner workdir");
    }

    #[test]
    fn ui_scanner_aliases_update_the_canonical_engine_contract() {
        let db = Db::open_in_memory().unwrap();
        db.set_setting("syft_enabled", &serde_json::json!(false)).unwrap();
        assert!(!engine_on(&db, "syft"));
        assert_eq!(db.get_setting("engines").unwrap()["syft"], serde_json::json!(false));

        db.set_setting("osv-scanner_enabled", &serde_json::json!(false)).unwrap();
        assert!(!engine_on(&db, "osv"));
        assert!(db.set_setting("osv-scanner_enabled", &serde_json::json!("false")).is_err());

        // A canonical write is newer than all aliases and removes stale rows.
        db.set_setting("engines", &serde_json::json!({"syft": true, "osv": true, "grype": true, "trivy": true})).unwrap();
        assert!(engine_on(&db, "syft"));
        assert!(engine_on(&db, "osv"));
        let c = db.lock();
        let aliases: i64 = c.query_row("SELECT COUNT(*) FROM settings WHERE key IN ('syft_enabled','osv-scanner_enabled','osv_enabled','grype_enabled','trivy_enabled')", [], |r| r.get(0)).unwrap();
        assert_eq!(aliases, 0);
        drop(c);

        // Malformed explicit values never open an engine.
        db.lock().execute("INSERT INTO settings (key, value) VALUES ('syft_enabled', '\"not-a-bool\"')", []).unwrap();
        assert!(!engine_on(&db, "syft"));
    }

    #[tokio::test]
    async fn latest_version_checks_fail_closed_before_registry_io() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        let project = crate::db::new_id();
        let component = crate::db::new_id();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, 'gate', ?2, ?2)", rusqlite::params![project, ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES (?1, ?2, 'left-pad', '1.0.0', 'npm', ?3, ?3)", rusqlite::params![component, project, ts]).unwrap();
            c.execute("UPDATE sources SET enabled = 0 WHERE id = 'patch_updates'", []).unwrap();
        }
        let error = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            check_latest_versions(&db, 1),
        ).await.expect("disabled registry gate must return immediately").unwrap_err();
        assert!(error.to_string().contains("disabled"), "{error}");
        let checked: Option<String> = db.lock().query_row("SELECT latest_check_at FROM components WHERE id = ?1", rusqlite::params![component], |r| r.get(0)).unwrap();
        assert!(checked.is_none(), "a gated check must not write registry state");

        db.lock().execute("UPDATE sources SET enabled = 1 WHERE id = 'patch_updates'", []).unwrap();
        db.set_setting("service_paused", &serde_json::json!(true)).unwrap();
        let error = check_latest_versions(&db, 1).await.unwrap_err();
        assert!(error.to_string().contains("paused"), "{error}");
        db.set_setting("service_paused", &serde_json::json!("invalid")).unwrap();
        assert!(check_latest_versions(&db, 1).await.is_err());
    }

    #[test]
    fn cancellation_is_registered_per_run() {
        let first = register_scan("cancel-a");
        let second = register_scan("cancel-b");
        assert!(cancel_scan("cancel-a"));
        assert!(scan_is_cancelled("cancel-a"));
        assert!(!scan_is_cancelled("cancel-b"));
        assert!(!cancel_scan("missing-run"));
        drop(first);
        assert!(!scan_is_cancelled("cancel-a"));
        drop(second);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_cmd_caps_output_and_kills_on_timeout() {
        let err = match run_cmd("sh", &["-c".into(), "dd if=/dev/zero bs=1024 count=2000 2>/dev/null".into()], 5, &[]).await {
            Err(e) => e,
            Ok(_) => panic!("oversized scanner output must be rejected"),
        };
        assert!(err.to_string().contains("cap"), "{err}");
        let started = std::time::Instant::now();
        let err = match run_cmd("sh", &["-c".into(), "sleep 5".into()], 1, &[]).await {
            Err(e) => e,
            Ok(_) => panic!("timeout must be reported"),
        };
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelling_one_run_stops_its_active_process_only() {
        let registration = register_scan("cancel-process");
        let other = register_scan("cancel-other");
        let token = registration.token();
        let task = tokio::spawn(async move {
            with_scan_cancellation(token, async {
                run_cmd("sh", &["-c".into(), "sleep 30".into()], 30, &[]).await
            }).await
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(cancel_scan("cancel-process"));
        let result = tokio::time::timeout(std::time::Duration::from_secs(3), task).await.unwrap().unwrap();
        let error = match result {
            Err(e) => e,
            Ok(_) => panic!("cancelled process must not succeed"),
        };
        assert!(error.to_string().contains("cancelled"));
        assert!(!scan_is_cancelled("cancel-other"));
        drop(registration);
        drop(other);
    }
}
