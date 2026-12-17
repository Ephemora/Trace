//! Scanner integrations. Every engine runs as an external process through a
//! thin adapter; results are normalised to the same shape and tagged with
//! the engine that produced them.

pub mod grype;
pub mod sbom;
pub mod trivy;

use crate::db::Db;
use crate::models::*;
use anyhow::{anyhow, Result};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::process::Command;

static CANCELLED: AtomicBool = AtomicBool::new(false);

pub fn request_cancel() {
    CANCELLED.store(true, Ordering::SeqCst);
}

pub fn clear_cancel() {
    CANCELLED.store(false, Ordering::SeqCst);
}

pub fn is_cancelled() -> bool {
    CANCELLED.load(Ordering::SeqCst)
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

pub fn tool_version(engine: &str) -> Option<String> {
    // osv-scanner has no `version` subcommand — a bare word is treated as a scan
    // target and fails. It prints "osv-scanner version: x.y.z" for `--version`.
    let version_arg = if engine == ENGINE_OSV { "--version" } else { "version" };
    // Resolve through which() so EPHEMORA_<TOOL>_PATH overrides apply here too.
    let program = which(engine_binary(engine)).unwrap_or_else(|| PathBuf::from(engine_binary(engine)));
    let out = std::process::Command::new(&program).arg(version_arg).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr).to_string();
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

pub async fn run_cmd(bin: &str, args: &[String], timeout_secs: u64, envs: &[(String, String)]) -> Result<RunOutput> {
    // Resolve through which() so the documented EPHEMORA_<TOOL>_PATH overrides
    // (docs/SCANNERS.md → Tool detection) apply to every spawned tool, not only
    // to the availability check. Falls back to the plain name (PATH search).
    let program = which(bin).unwrap_or_else(|| PathBuf::from(bin));
    let mut cmd = Command::new(&program);
    cmd.args(args).kill_on_drop(true);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    // scanners often live in Homebrew paths that a GUI app does not inherit
    let path = std::env::var("PATH").unwrap_or_default();
    cmd.env("PATH", format!("{path}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/home/linuxbrew/.linuxbrew/bin"));
    let child = cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().map_err(|e| anyhow!("failed to start {bin}: {e}"))?;
    let fut = child.wait_with_output();
    match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), fut).await {
        Ok(Ok(out)) => Ok(RunOutput {
            success: out.status.success(),
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        }),
        Ok(Err(e)) => Err(anyhow!("{bin} failed: {e}")),
        Err(_) => Err(anyhow!("{bin} timed out after {timeout_secs}s")),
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

/// Registry helper: persist the latest known version per component for the
/// "outdated libraries" view (also filled by the patch source).
pub fn engines_enabled(db: &Db) -> serde_json::Map<String, serde_json::Value> {
    db.get_setting("engines").and_then(|v| v.as_object().cloned()).unwrap_or_default()
}

pub fn engine_on(db: &Db, key: &str) -> bool {
    engines_enabled(db).get(key).and_then(|v| v.as_bool()).unwrap_or(true)
}

/// Always-available fallback engine: registry metadata lookups for the
/// ecosystems this installation actually contains. No engine required.
pub async fn check_latest_versions(db: &Db, limit: usize) -> Result<usize> {
    let client = crate::util::http_client()?;
    let comps: Vec<(String, String, String, Option<String>, Option<String>)> = db.tx(|tx| {
        let mut stmt = tx.prepare("SELECT id, ecosystem, name, version, latest_check_at FROM components WHERE is_container = 0 AND version IS NOT NULL AND (latest_check_at IS NULL OR latest_check_at < ?1) LIMIT ?2")?;
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(1)).to_rfc3339();
        let rows = stmt.query_map(rusqlite::params![cutoff, limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })?;
    let mut n = 0;
    for (id, eco, name, version, _) in comps {
        let Some(latest) = crate::sources::patch_updates::latest_version_pub(&client, &eco, &name).await else {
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

pub fn temp_workdir(prefix: &str) -> Result<PathBuf> {
    let dir = std::env::temp_dir().join(format!("ephemora-trace-{prefix}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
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
}
