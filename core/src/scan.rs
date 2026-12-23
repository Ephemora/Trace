//! The scan pipeline: resolve source → SBOM/inventory → engines → correlation →
//! findings reconciliation → recorded history.

use crate::cve::merge_cve;
use crate::db::{json_vec, new_id, now, parse_dt, to_json, Db};
use crate::feed::attach_assets_to_existing_feed;
use crate::models::*;
use crate::scanners::{self, grype, sbom, trivy, RawFinding, ENGINE_GRYPE, ENGINE_OSV, ENGINE_SYFT, ENGINE_TRIVY};
use crate::sources::osv as osv_src;
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ScanRequest {
    pub trigger: String,
    pub use_network: bool,
}

/// The global pause is a network gate, not a reason to reject an otherwise
/// local scan. Missing or malformed pause state fails closed.
fn global_network_gate_open(db: &Db) -> bool {
    matches!(crate::sources::service_paused(db), Ok(false))
}

impl ScanRequest {
    /// Construct the request used by API, CLI and engine entry points without
    /// changing their public shapes. Capability-specific gates are evaluated
    /// by `ScanNetworkPolicy` when the scan runs.
    pub(crate) fn for_entry_point(db: &Db, trigger: impl Into<String>) -> Self {
        Self { trigger: trigger.into(), use_network: global_network_gate_open(db) }
    }

    /// Apply the global policy even for direct `run_scan` callers. An explicit
    /// `false` can never be upgraded by database settings.
    fn effective_for_db(&self, db: &Db) -> Self {
        Self {
            trigger: self.trigger.clone(),
            use_network: self.use_network && global_network_gate_open(db),
        }
    }
}

/// Network permission is capability-scoped. The global request/pause gate is
/// independent of OSV's offline setting and source gate: disabling OSV must
/// not accidentally disable Git, image, Grype or Trivy network access (and
/// vice versa). Every read defaults to closed when its gate is unavailable.
struct ScanNetworkPolicy<'a> {
    db: &'a Db,
    requested: bool,
}

impl<'a> ScanNetworkPolicy<'a> {
    fn new(db: &'a Db, requested: bool) -> Self {
        Self { db, requested }
    }

    /// Git, image/Syft, Grype and Trivy share only the explicit request and
    /// global pause gate. OSV-specific settings do not affect these paths.
    fn general(&self) -> bool {
        self.requested && global_network_gate_open(self.db)
    }

    /// OSV network access additionally requires an explicit JSON `false` for
    /// `osv_offline` and a valid, enabled OSV source gate. Missing/malformed
    /// values therefore select the existing offline scanner mode.
    fn osv(&self) -> bool {
        self.general()
            && !self.db.setting_bool_strict("osv_offline", true)
            && crate::sources::source_gate(self.db, "osv").is_ok()
    }
}

pub fn cache_dir(_db: &Db) -> Result<PathBuf> {
    // Cache and cloned repositories belong to the configured application data
    // directory, never to a shared fixed /tmp path or a custom DB parent.
    Ok(crate::paths::ensure_cache_dir()?)
}

pub fn resolve_source_path(db: &Db, project: &Project) -> Result<PathBuf> {
    match project.source_type.as_str() {
        "local" => {
            let p = project.local_path.clone().ok_or_else(|| anyhow!("This project has no local path"))?;
            let p = PathBuf::from(p);
            if !p.exists() { return Err(anyhow!("Path no longer exists: {}", p.display())); }
            Ok(p)
        }
        "git" => {
            let url = project.source_uri.clone().ok_or_else(|| anyhow!("This project has no git URL"))?;
            let _ = project.local_path.clone().filter(|l| Path::new(l).join(".git").exists());
            let target = cache_dir(db)?.join("git").join(format!("{}-{}", project.id.chars().take(8).collect::<String>(), url.trim_end_matches('/').rsplit('/').next().unwrap_or("repo").trim_end_matches(".git").chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect::<String>()));
            Ok(target)
        }
        other => Err(anyhow!("Source type {other} is scanned through its SBOM instead")),
    }
}

/// Update the project after resolving a git clone so the UI shows the cache path.
fn record_git_path(db: &Db, project_id: &str, path: &str) {
    let c = db.lock();
    let _ = c.execute("UPDATE projects SET local_path = ?2 WHERE id = ?1", params![project_id, path]);
}

/// Shared directory walk for inventory discovery: bounded depth, bounded
/// result count, known dependency/build directories skipped, and — M-01 —
/// symbolic links never followed. A link to a directory is not descended
/// into, a link to a file is not reported, so nothing outside the project
/// folder is ever inventoried: an outside lockfile is neither inventoried
/// for scanning nor offered to the fixers — a "fix" click can therefore
/// never rewrite files of other projects. The skip list is shared with the
/// manifest walkers in `manifests.rs` so both discoveries stay in sync.
///
/// WP4: the project's exclude patterns prune matching directories before
/// descent (the whole subtree disappears) and drop matching files before they
/// are reported — for manifests and standalone SBOM files alike. See
/// `crate::exclude` for the pattern semantics.
fn collect_project_files(root: &Path, want: &dyn Fn(&str) -> bool, excl: &crate::exclude::Excludes) -> Vec<PathBuf> {
    let skip = crate::manifests::WALK_SKIP_DIRS;
    let mut out = Vec::new();
    fn walk(dir: &Path, rel: &str, depth: usize, skip: &[&str], excl: &crate::exclude::Excludes, out: &mut Vec<PathBuf>, want: &dyn Fn(&str) -> bool) {
        if depth > 5 || out.len() > 400 { return; }
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let fname = e.file_name().to_string_lossy().to_string();
            // DirEntry::file_type() does not follow symlinks: an entry that is
            // a link (to a directory or to a manifest) is never descended into
            // and never inventoried.
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() { continue; }
            let erel = if rel.is_empty() { fname.clone() } else { format!("{rel}/{fname}") };
            // WP4: an excluded directory is pruned before descent, an excluded
            // file is never reported (checked before every other rule).
            if excl.matches(&erel) { continue; }
            if ft.is_dir() {
                if skip.contains(&fname.as_str()) || fname.starts_with('.') && fname != "." { continue; }
                walk(&p, &erel, depth + 1, skip, excl, out, want);
            } else if want(&fname) {
                out.push(p);
            }
        }
    }
    walk(root, "", 0, &skip, excl, &mut out, want);
    out.sort();
    out
}

/// Collect dependency manifests inside a directory (bounded depth, skipping
/// dependency and build directories).
pub fn find_manifests(root: &Path) -> Vec<PathBuf> {
    find_manifests_excluding(root, &crate::exclude::Excludes::default())
}

/// Same as `find_manifests`, but with the project's exclude patterns applied
/// (WP4). Used by the scan pipeline; the fixer paths keep the unfiltered
/// variant (a fix must still be able to reach a manifest the user scoped out
/// of *scanning*).
pub fn find_manifests_excluding(root: &Path, excl: &crate::exclude::Excludes) -> Vec<PathBuf> {
    let mut out = collect_project_files(root, &|fname| crate::manifests::is_manifest(fname), excl);
    // Prefer lockfiles over manifests when both exist in the same directory
    let locks = ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "Cargo.lock", "go.mod", "packages.lock.json", "Gemfile.lock", "composer.lock"];
    out.retain(|p| {
        let fname = p.file_name().and_then(|f| f.to_str()).unwrap_or("");
        let dir = p.parent().unwrap_or(Path::new(""));
        let has_lock = locks.iter().any(|l| l != &fname && dir.join(l).exists());
        if fname == "package.json" && dir.join("package-lock.json").exists() { return false; }
        if fname == "Cargo.toml" && dir.join("Cargo.lock").exists() { return false; }
        if fname == "go.sum" && dir.join("go.mod").exists() { return false; }
        if fname == "pyproject.toml" && (dir.join("poetry.lock").exists() || dir.join("requirements.txt").exists()) { return false; }
        if fname == "requirements.txt" && dir.join("poetry.lock").exists() { return false; }
        let _ = has_lock;
        true
    });
    out
}

/// Standalone SBOM files inside the project tree: `*.cdx.json` (CycloneDX) and
/// `*.spdx.json` (SPDX). The extension is only a candidate filter — ingestion
/// validates the content (`bomFormat: "CycloneDX"` resp. `spdxVersion`) before
/// a file is trusted, so a foreign JSON that happens to end in `.cdx.json` is
/// reported as a warning, never ingested. See `merge_standalone_sboms`.
pub fn find_sbom_files(root: &Path) -> Vec<PathBuf> {
    find_sbom_files_excluding(root, &crate::exclude::Excludes::default())
}

/// Same as `find_sbom_files`, but with the project's exclude patterns applied
/// (WP4): a standalone SBOM under an excluded path is not ingested.
pub fn find_sbom_files_excluding(root: &Path, excl: &crate::exclude::Excludes) -> Vec<PathBuf> {
    collect_project_files(root, &|fname| fname.ends_with(".cdx.json") || fname.ends_with(".spdx.json"), excl)
}

/// Read one candidate SBOM file under the ingestion guards: symlinks are never
/// followed (M-01) and oversized files are refused before they are read.
fn read_sbom_file(path: &Path, max_bytes: u64) -> Result<String, String> {
    let name = path.file_name().and_then(|f| f.to_str()).unwrap_or("").to_string();
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("{name}: unreadable ({e})"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{name}: skipped — symlinks are never followed"));
    }
    if meta.len() > max_bytes {
        return Err(format!("{name}: skipped — file is {} bytes, above the {} MB SBOM size limit", meta.len(), max_bytes / (1024 * 1024)));
    }
    let content = std::fs::read_to_string(path).map_err(|e| format!("{name}: skipped — not readable as UTF-8 text ({e})"))?;
    if content.len() as u64 > max_bytes {
        return Err(format!("{name}: skipped — content is {} bytes, above the {} MB SBOM size limit", content.len(), max_bytes / (1024 * 1024)));
    }
    Ok(content)
}

/// Merge summary for the standalone-SBOM ingestion.
#[derive(Debug, Default)]
struct SbomFileMerge {
    files: usize,
    added: usize,
    enriched: usize,
    warnings: Vec<String>,
}

fn merge_component_metadata_sidecar(
    target: &mut Vec<(String, scanners::metadata::Entries)>,
    component_id: &str,
    incoming: scanners::metadata::Entries,
) -> bool {
    if incoming.is_empty() { return false; }
    let before = target.iter()
        .find(|(id, _)| id == component_id)
        .map(|(_, entries)| scanners::metadata::extract_metadata(entries.clone()))
        .unwrap_or_default();
    match target.iter_mut().find(|(id, _)| id == component_id) {
        Some((_, current)) => current.extend(incoming),
        None => target.push((component_id.to_string(), incoming)),
    }
    let after = target.iter()
        .find(|(id, _)| id == component_id)
        .map(|(_, entries)| scanners::metadata::extract_metadata(entries.clone()))
        .unwrap_or_default();
    before != after
}

/// Return a project-relative path with `/` separators for diagnostics and
/// serialized SBOM metadata.
fn relative_path_for_display(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace(std::path::MAIN_SEPARATOR, "/")
}

/// Ingest standalone SBOM files (`*.cdx.json` / `*.spdx.json`) found in the
/// project tree into the scan's inventory document. Components are merged by
/// package identity (ecosystem, name, version):
/// - already inventoried (e.g. from a lockfile) → the existing component is
///   kept untouched (found_by/direct never regress); only missing purl,
///   license or cpe are enriched from the SBOM;
/// - new → added with `direct = false` and
///   `found_by = "CycloneDX SBOM"` / `"SPDX SBOM"`.
///
/// A file that is not a valid SBOM (content-validated: `bomFormat` resp.
/// `spdxVersion` must be present) yields a warning, never a scan failure.
/// The returned text is the merged CycloneDX document — the same text the
/// OSV-Scanner (`--sbom`) and Grype engines consume, so SBOM-only components
/// are vulnerability-matched like lockfile components.
fn merge_standalone_sboms(project: &Project, root: &Path, current: &str) -> Result<(String, SbomFileMerge)> {
    // WP4: standalone SBOM files under an excluded path are not ingested —
    // the discovery walkers enforce the same patterns as the manifest walk.
    let excl = crate::exclude::Excludes::from_normalized(&project.exclude_patterns);
    let files = find_sbom_files_excluding(root, &excl);
    let mut summary = SbomFileMerge { files: files.len(), ..Default::default() };
    if files.is_empty() {
        return Ok((current.to_string(), summary));
    }
    let parsed = sbom::parse_sbom(current, &project.id)?;
    let mut comps = parsed.components;
    let edges = parsed.edges;
    let mut component_metadata_entries = parsed.component_metadata_entries;
    for f in &files {
        let rel = relative_path_for_display(f, root);
        let content = match read_sbom_file(f, sbom::SBOM_FILE_MAX_BYTES) {
            Ok(c) => c,
            Err(w) => { summary.warnings.push(w); continue; }
        };
        match sbom::parse_sbom(&content, &project.id) {
            Ok(parsed_file) => {
                let label = format!("{} SBOM", parsed_file.format);
                let file_metadata = parsed_file.component_metadata_entries.clone();
                for c in parsed_file.components {
                    let incoming = file_metadata.iter()
                        .find(|(id, _)| id == &c.id)
                        .map(|(_, metadata)| metadata.clone())
                        .unwrap_or_default();
                    let exists = |x: &Component| {
                        x.ecosystem.eq_ignore_ascii_case(&c.ecosystem)
                            && x.name.eq_ignore_ascii_case(&c.name)
                            && x.version == c.version
                    };
                    if let Some(existing) = comps.iter_mut().find(|x| exists(x)) {
                        // Keep the existing component (identity wins over the
                        // SBOM); only fill fields the inventory is missing.
                        let mut touched = false;
                        if existing.purl.is_none() && c.purl.is_some() { existing.purl = c.purl.clone(); touched = true; }
                        if existing.license.is_none() && c.license.is_some() { existing.license = c.license.clone(); touched = true; }
                        if existing.cpe.is_none() && c.cpe.is_some() { existing.cpe = c.cpe.clone(); touched = true; }
                        if merge_component_metadata_sidecar(&mut component_metadata_entries, &existing.id, incoming) {
                            touched = true;
                        }
                        if touched { summary.enriched += 1; }
                    } else {
                        let id = c.id.clone();
                        comps.push(Component { direct: false, found_by: Some(label.clone()), ..c });
                        component_metadata_entries.push((id, incoming));
                        summary.added += 1;
                    }
                }
            }
            Err(e) => summary.warnings.push(format!("{rel}: {e}")),
        }
    }
    if summary.added == 0 && summary.enriched == 0 {
        // Nothing changed: keep the original document byte-for-byte.
        return Ok((current.to_string(), summary));
    }
    let component_metadata: Vec<(String, serde_json::Map<String, Value>)> = component_metadata_entries
        .into_iter()
        .map(|(id, entries)| (id, scanners::metadata::extract_metadata(entries)))
        .collect();
    let doc = sbom::export_cyclonedx_with_metadata(project, &comps, &edges, &[], &component_metadata);
    Ok((doc.to_string(), summary))
}

fn purl_to_type_eco(eco: &str) -> &'static str {
    match eco {
        "npm" => "npm", "pypi" => "python", "cargo" => "rust", "go" => "go", "maven" => "java-archive", "nuget" => "dotnet", "gem" => "ruby",
        "apk" | "deb" | "rpm" => "os-pkg", _ => "generic",
    }
}

const SCAN_LEASE_HEARTBEAT_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
const SCAN_LEASE_STALE_AFTER_MINUTES: i64 = 2;

#[derive(Debug, Clone)]
struct ScanLeaseRow {
    run_id: String,
    owner_id: String,
    owner_pid: i64,
    owner_started_at: String,
    heartbeat_at: String,
}

fn scan_lease_row(c: &Connection, project_id: &str) -> Result<Option<ScanLeaseRow>> {
    let row = c.query_row(
        "SELECT run_id, owner_id, owner_pid, owner_started_at, heartbeat_at FROM scan_leases WHERE project_id = ?1",
        params![project_id],
        |r| Ok(ScanLeaseRow {
            run_id: r.get(0)?,
            owner_id: r.get(1)?,
            owner_pid: r.get(2)?,
            owner_started_at: r.get(3)?,
            heartbeat_at: r.get(4)?,
        }),
    ).optional()?;
    Ok(row)
}

/// Liveness is fail-closed: malformed timestamps, invalid PIDs and unknown
/// liveness results preserve the lease. A recent heartbeat is required when a
/// PID is alive, which also covers PID reuse by an unrelated process.
fn scan_lease_is_live(row: &ScanLeaseRow) -> bool {
    if scanners::scan_is_registered(&row.run_id) { return true; }
    let Some(owner_started) = parse_dt(&row.owner_started_at) else { return true; };
    let Some(heartbeat) = parse_dt(&row.heartbeat_at) else { return true; };
    if heartbeat < owner_started || row.owner_pid <= 0 { return true; }
    let Ok(pid) = u32::try_from(row.owner_pid) else { return true; };
    if !crate::engine::pid_alive(pid) { return false; }
    (crate::time_util::now_utc() - heartbeat)
        <= time::Duration::minutes(SCAN_LEASE_STALE_AFTER_MINUTES)
}

fn clear_stale_scan_lease(c: &Connection, project_id: &str, row: &ScanLeaseRow) -> Result<()> {
    c.execute(
        "UPDATE scan_runs SET status = 'failed', error = 'Interrupted by stale scan lease', finished_at = ?2 \
         WHERE id = ?1 AND status = 'running' AND owner_id = ?3 AND owner_pid = ?4",
        params![row.run_id, now(), row.owner_id, row.owner_pid],
    )?;
    c.execute(
        "DELETE FROM scan_leases WHERE project_id = ?1 AND run_id = ?2 AND owner_id = ?3 AND owner_pid = ?4",
        params![project_id, row.run_id, row.owner_id, row.owner_pid],
    )?;
    c.execute("DELETE FROM scan_progress WHERE run_id = ?1", params![row.run_id])?;
    Ok(())
}

struct ScanLeaseGuard<'a> {
    db: &'a Db,
    project_id: String,
    run_id: String,
    owner_id: String,
    owner_pid: u32,
    armed: bool,
}

impl ScanLeaseGuard<'_> {
    fn disarm(&mut self) { self.armed = false; }
}

impl Drop for ScanLeaseGuard<'_> {
    fn drop(&mut self) {
        if !self.armed { return; }
        let _ = self.db.tx(|tx| {
            let deleted = tx.execute(
                "DELETE FROM scan_leases WHERE project_id = ?1 AND run_id = ?2 AND owner_id = ?3 AND owner_pid = ?4",
                params![self.project_id, self.run_id, self.owner_id, self.owner_pid],
            )?;
            if deleted > 0 {
                tx.execute(
                    "UPDATE scan_runs SET status = 'failed', error = COALESCE(error, 'Interrupted scan'), finished_at = ?2 \
                     WHERE id = ?1 AND status = 'running' AND owner_id = ?3 AND owner_pid = ?4",
                    params![self.run_id, now(), self.owner_id, self.owner_pid],
                )?;
                tx.execute("DELETE FROM scan_progress WHERE run_id = ?1", params![self.run_id])?;
            }
            Ok(())
        });
    }
}

fn acquire_scan_lease<'a>(
    db: &'a Db,
    project_id: &str,
    run_id: &str,
    req: &ScanRequest,
    owner_id: &str,
    owner_pid: u32,
    owner_started_at: &str,
    started_at: &str,
) -> Result<ScanLeaseGuard<'a>> {
    db.tx(|tx| {
        if let Some(existing) = scan_lease_row(tx, project_id)? {
            if scan_lease_is_live(&existing) {
                return Err(anyhow!("A scan for this project is already running"));
            }
            clear_stale_scan_lease(tx, project_id, &existing)?;
        } else {
            // Legacy running rows predate scan_leases. Preserve unknown owners;
            // reclaim only rows with a usable owner and demonstrably stale state.
            let legacy: Vec<(String, Option<String>, Option<i64>, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT id, owner_id, owner_pid, started_at FROM scan_runs WHERE project_id = ?1 AND status = 'running'",
                )?;
                let rows = stmt.query_map(params![project_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                rows
            };
            for (legacy_run_id, legacy_owner, legacy_pid, legacy_started) in legacy {
                let (Some(legacy_owner), Some(legacy_pid)) = (legacy_owner, legacy_pid) else {
                    return Err(anyhow!("A scan for this project is already running"));
                };
                let row = ScanLeaseRow {
                    run_id: legacy_run_id,
                    owner_id: legacy_owner,
                    owner_pid: legacy_pid,
                    owner_started_at: legacy_started.clone(),
                    heartbeat_at: legacy_started,
                };
                if scan_lease_is_live(&row) {
                    return Err(anyhow!("A scan for this project is already running"));
                }
                clear_stale_scan_lease(tx, project_id, &row)?;
            }
        }

        let trigger = if req.trigger.is_empty() { "manual" } else { req.trigger.as_str() };
        tx.execute(
            "INSERT INTO scan_runs (id, project_id, status, trigger, started_at, owner_id, owner_pid) VALUES (?1, ?2, 'running', ?3, ?4, ?5, ?6)",
            params![run_id, project_id, trigger, started_at, owner_id, owner_pid],
        )?;
        tx.execute(
            "INSERT INTO scan_leases (project_id, run_id, owner_id, owner_pid, owner_started_at, heartbeat_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![project_id, run_id, owner_id, owner_pid, owner_started_at, started_at],
        )?;
        Ok(())
    })?;
    Ok(ScanLeaseGuard {
        db,
        project_id: project_id.to_string(),
        run_id: run_id.to_string(),
        owner_id: owner_id.to_string(),
        owner_pid,
        armed: true,
    })
}

fn ensure_scan_lease_owned(db: &Db, project_id: &str, run_id: &str, owner_id: &str, owner_pid: u32) -> Result<()> {
    let c = db.lock();
    let owned: Option<i64> = c.query_row(
        "SELECT 1 FROM scan_leases l JOIN scan_runs r ON r.id = l.run_id \
         WHERE l.project_id = ?1 AND l.run_id = ?2 AND l.owner_id = ?3 AND l.owner_pid = ?4 AND r.status = 'running'",
        params![project_id, run_id, owner_id, owner_pid],
        |r| r.get(0),
    ).optional()?;
    if owned.is_some() { Ok(()) } else { Err(anyhow!("scan lease ownership lost")) }
}

async fn heartbeat_scan_lease(db: &Db, project_id: String, run_id: String, owner_id: String, owner_pid: u32) {
    let mut interval = tokio::time::interval(SCAN_LEASE_HEARTBEAT_INTERVAL);
    interval.tick().await; // the acquisition already wrote the initial heartbeat
    loop {
        interval.tick().await;
        let _ = db.tx(|tx| {
            tx.execute(
                "UPDATE scan_leases SET heartbeat_at = ?1 WHERE project_id = ?2 AND run_id = ?3 AND owner_id = ?4 AND owner_pid = ?5",
                params![now(), project_id.as_str(), run_id.as_str(), owner_id.as_str(), owner_pid],
            )?;
            Ok(())
        });
    }
}

pub async fn run_scan(db: &Db, project_id: &str, req: &ScanRequest) -> Result<ScanRun> {
    let owner_id = format!("process:{}:{}", std::process::id(), new_id());
    let owner_started_at = now();
    run_scan_with_owner_and_start(db, project_id, req, &owner_id, std::process::id(), &owner_started_at).await
}

pub async fn run_scan_with_owner(db: &Db, project_id: &str, req: &ScanRequest, owner_id: &str, owner_pid: u32) -> Result<ScanRun> {
    let owner_started_at = now();
    run_scan_with_owner_and_start(db, project_id, req, owner_id, owner_pid, &owner_started_at).await
}

/// Run a scan with an explicit owner-start identity. Engine callers pass their
/// instance start time; the compatibility wrapper uses the run start time.
pub async fn run_scan_with_owner_and_start(
    db: &Db,
    project_id: &str,
    req: &ScanRequest,
    owner_id: &str,
    owner_pid: u32,
    owner_started_at: &str,
) -> Result<ScanRun> {
    let started = std::time::Instant::now();
    let started_at = now();
    let project = crate::projects::get_project(db, project_id)?.ok_or_else(|| anyhow!("Project not found"))?;
    let run_id = new_id();
    let mut lease = acquire_scan_lease(db, project_id, &run_id, req, owner_id, owner_pid, owner_started_at, &started_at)?;
    let registration = scanners::register_scan(&run_id);
    // Keep the large scan state machine off the caller's stack. CLI and test
    // threads can have small stacks even when the scan itself is short-lived.
    let scan_project = project.clone();
    let scan_run_id = run_id.clone();
    let scan = Box::pin(async move {
        run_scan_inner(db, &scan_project, scan_run_id, req, owner_id, owner_pid).await
    });
    let heartbeat = heartbeat_scan_lease(db, project_id.to_string(), run_id.clone(), owner_id.to_string(), owner_pid);
    let result = scanners::with_scan_cancellation(
        registration.token(),
        async {
            tokio::select! {
                result = scan => result,
                _ = heartbeat => unreachable!("scan heartbeat stopped"),
            }
        },
    ).await;
    drop(registration);
    let duration_ms = started.elapsed().as_millis() as i64;
    match result {
        Ok(mut run) => {
            run.duration_ms = Some(duration_ms);
            if run.finished_at.is_none() { run.finished_at = Some(now()); }
            save_run(db, &run, owner_id, owner_pid)?;
            lease.disarm();
            finish_run(db, &run, &project)?;
            Ok(run)
        }
        Err((mut run, e)) => {
            run.status = "failed".into();
            run.error = Some(format!("{e:#}"));
            run.duration_ms = Some(duration_ms);
            if run.finished_at.is_none() { run.finished_at = Some(now()); }
            save_run(db, &run, owner_id, owner_pid)?;
            lease.disarm();
            Err(anyhow!("Scan failed: {e:#}"))
        }
    }
}

/// Record the current scan step (scan_progress table) and broadcast it as an
/// SSE "scan" event so the UI can show live progress during long engine calls.
/// Payload: {"kind":"scan","project_id":…,"step":…,"detail":…}
fn set_step(db: &Db, project_id: &str, run_id: &str, step: &str, detail: &str) {
    crate::db::upsert_scan_progress(db, project_id, run_id, step, detail);
    db.emit(&serde_json::json!({"kind": "scan", "project_id": project_id, "step": step, "detail": detail}).to_string());
}

fn save_run(db: &Db, run: &ScanRun, owner_id: &str, owner_pid: u32) -> Result<()> {
    db.tx(|tx| {
        let updated = tx.execute(
            "UPDATE scan_runs SET status=?2, engines=?3, components=?4, findings_total=?5, findings_new=?6, resolved_now=?7, verified_now=?8, reopened=?9, error=?10, finished_at=?11, duration_ms=?12 \
             WHERE id=?1 AND status='running' AND owner_id=?13 AND owner_pid=?14",
            params![run.id, run.status, to_json(&run.engines), run.components, run.findings_total, run.findings_new, run.resolved_now, run.verified_now, run.reopened, run.error, run.finished_at, run.duration_ms, owner_id, owner_pid],
        )?;
        if updated != 1 { return Err(anyhow!("scan lease ownership lost")); }
        let deleted = tx.execute(
            "DELETE FROM scan_leases WHERE project_id=?1 AND run_id=?2 AND owner_id=?3 AND owner_pid=?4",
            params![run.project_id, run.id, owner_id, owner_pid],
        )?;
        if deleted != 1 { return Err(anyhow!("scan lease is missing")); }
        tx.execute("DELETE FROM scan_progress WHERE run_id=?1", params![run.id])?;
        Ok(())
    })
}

fn scan_notification_fields(run: &ScanRun, project: &Project, ok: bool) -> crate::feed::NotificationFields {
    crate::feed::NotificationFields {
        project_id: Some(project.id.clone()),
        project_name: Some(project.name.clone()),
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
        ok: Some(ok),
    }
}

fn finish_run(db: &Db, run: &ScanRun, project: &Project) -> Result<()> {
    if !db.setting_bool("notify_scan_complete", false) {
        return Ok(());
    }
    if run.status == "ok" {
        let _ = crate::feed::push_notification_structured(
            db, crate::feed::NotifyKind::Scan,
            &format!("Scan finished · {}", project.name),
            &format!("{} components · {} findings ({} new, {} resolved, {} verified)", run.components, run.findings_total, run.findings_new, run.resolved_now, run.verified_now),
            Some(&format!("/assets/{}", project.id)), None, None,
            &scan_notification_fields(run, project, true),
        );
    } else if run.status == "partial" {
        // A degraded scan (bug B1) must be heard, not silent: this is the
        // engine-side counterpart of the CLI's `warn_degraded_scan`
        // (bin/trace.rs) — same degraded engines, same `[status] detail`
        // form — so the notification and the stderr warning tell one story.
        // A warning that cannot name its cause is not sent.
        let (n, list) = degraded_engine_list(&run.engines);
        if n > 0 {
            let _ = crate::feed::push_notification_structured(
                db, crate::feed::NotifyKind::Scan,
                &format!("Scan incomplete · {}", project.name),
                &format!("{n} engine(s) degraded: {list}"),
                Some(&format!("/assets/{}", project.id)), Some("warning"), None,
                &scan_notification_fields(run, project, false),
            );
        }
    }
    // `failed` never reaches finish_run: it is set on the Err path of
    // run_scan, which skips this call entirely. An engine-level `error` is
    // not a run status — it degrades the run to `partial`, covered above.
    // See the Run-Status section in docs/SCANNERS.md.
    Ok(())
}

/// The engine statuses that degrade a scan — the single engine-side rule
/// behind `aggregate_scan_status` (run status `partial`) and the degraded
/// list below, mirroring the CLI's `is_degraded_engine` (bin/trace.rs).
fn is_degraded_engine(status: &str) -> bool {
    status == "error" || status == "unavailable" || status == "partial"
}

/// The degraded engines of a run in the exact form the CLI's
/// `warn_degraded_scan` prints them on stderr: `engine [status] detail`
/// with the detail truncated at 80 chars (mirroring the CLI's `trunc`),
/// joined with " · ". Returns the count and the joined list; empty when
/// nothing degraded — a warning must name its cause.
fn degraded_engine_list(engines: &[EngineOutcome]) -> (usize, String) {
    let degraded: Vec<String> = engines.iter()
        .filter(|e| is_degraded_engine(&e.status))
        .map(|e| format!("{} [{}] {}", e.engine, e.status, trunc_chars(&e.detail, 80)))
        .collect();
    (degraded.len(), degraded.join(" · "))
}

/// Truncate at n chars with a visible `…` (same semantics as the CLI's
/// `trunc` in bin/trace.rs): never cut mid-notification silently.
fn trunc_chars(s: &str, n: usize) -> String {
    if s.chars().count() <= n { s.to_string() } else { format!("{}…", s.chars().take(n - 1).collect::<String>()) }
}

/// Severity of a raw finding, refined with the global CVE store when a CVE is known.
fn refine_severity(c: &rusqlite::Connection, raw: &RawFinding) -> (String, Option<f64>, Option<f64>, bool) {
    let mut sev = raw.severity.clone();
    let mut score = raw.score;
    let mut epss = raw.epss;
    let mut kev = false;
    for id in raw.all_ids() {
        if let Ok(Some(cve)) = crate::cve::get_cve_conn(c, &id) {
            if cve.severity != "unknown" && (sev == "unknown" || severity_rank(&cve.severity) > severity_rank(&sev)) {
                sev = cve.severity.clone();
            }
            if score.is_none() { score = cve.cvss31_score.or(cve.cvss40_score); }
            if epss.is_none() { epss = cve.epss_score; }
            kev |= cve.kev;
        }
    }
    if sev.is_empty() || sev == "unknown" {
        if let Ok(Some(cve)) = crate::cve::get_cve_conn(c, &raw.vuln_id) { sev = cve.severity.clone(); }
    }
    if sev.is_empty() { sev = "unknown".into(); }
    (sev, score, epss, kev)
}

struct Prepared {
    run: ScanRun,
    path: PathBuf,
    sbom_text: String,
    generated_by: String,
    /// WP4: the project's compiled exclude patterns. Empty for sources without
    /// a project tree (image, machine, sbom import).
    excl: crate::exclude::Excludes,
}

async fn prepare_source(db: &Db, project: &Project, run: &mut ScanRun, policy: &ScanNetworkPolicy<'_>) -> Result<Option<Prepared>, anyhow::Error> {
    let timeout = db.setting_i64("scanner_timeout_seconds", 900).clamp(30, 7200);
    let mut syft_ok = false;
    let mut sbom_text;
    let generated_by;
    let path;
    // WP4: exclude patterns only scope real project trees (local/git); image,
    // machine and SBOM-import sources have no project tree to walk.
    let mut excl = crate::exclude::Excludes::default();
    match project.source_type.as_str() {
        "sbom" => {
            let p = Path::new(project.local_path.as_deref().ok_or_else(|| anyhow!("SBOM file missing"))?);
            sbom_text = std::fs::read_to_string(p).map_err(|e| anyhow!("Cannot read SBOM {}: {e}", p.display()))?;
            generated_by = Some("Imported SBOM".to_string());
            run.engines.push(EngineOutcome { engine: "sbom-import".into(), status: "ok".into(), version: None, detail: format!("Imported {}", p.file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default()), findings: 0, duration_ms: 0 });
            path = p.to_path_buf();
            return Ok(Some(Prepared { run: std::mem::take(run), path, sbom_text, generated_by: "Imported SBOM".into(), excl: crate::exclude::Excludes::default() }));
        }
        "image" => {
            let image = project.source_uri.clone().ok_or_else(|| anyhow!("Image reference missing"))?;
            if !scanners::engine_on(db, "syft") || !scanners::engine_available(ENGINE_SYFT) {
                return Err(anyhow!("Scanning container images requires Syft. Install syft and make sure it is on your PATH (see docs/SCANNERS.md)."));
            }
            if !policy.general() {
                // Syft's image target is `registry:<image>` and can pull from a
                // registry. Stop before Syft is invoked.
                let message = "Network access is disabled (use_network=false); container image scanning requires network access";
                run.engines.push(EngineOutcome { engine: ENGINE_SYFT.into(), status: "error".into(), version: None, detail: message.into(), findings: 0, duration_ms: 0 });
                return Err(anyhow!(message));
            }
            let t0 = std::time::Instant::now();
            set_step(db, &project.id, &run.id, "syft", "generating SBOM from container image with Syft");
            match sbom::generate_with_syft(&image, true, timeout as u64, &[]).await {
                Ok(text) => {
                    syft_ok = true;
                    sbom_text = text;
                    generated_by = Some("syft".into());
                    run.engines.push(EngineOutcome { engine: ENGINE_SYFT.into(), status: "ok".into(), version: scanners::tool_version(ENGINE_SYFT), detail: format!("SBOM generated from image {image}"), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                    let matcher_available = (scanners::engine_on(db, "grype") && scanners::engine_available(ENGINE_GRYPE))
                        || (scanners::engine_on(db, "trivy") && scanners::engine_available(ENGINE_TRIVY));
                    if !matcher_available {
                        let detail = "Container image scanning needs Grype or Trivy for vulnerability matching. Syft only inventories the image.";
                        run.engines.push(EngineOutcome { engine: ENGINE_GRYPE.into(), status: "unavailable".into(), version: None, detail: detail.into(), findings: 0, duration_ms: 0 });
                        run.error = Some(format!("Inventory only — {detail}"));
                    }
                }
                Err(e) => {
                    run.engines.push(EngineOutcome { engine: ENGINE_SYFT.into(), status: "error".into(), version: scanners::tool_version(ENGINE_SYFT), detail: format!("{e:#}"), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                    return Err(anyhow!("{e:#}"));
                }
            }
            path = PathBuf::from(&image);
        }
        "machine" => {
            // "This computer": collect installed software, synthesise a
            // CycloneDX SBOM and flow it into the existing pipeline as
            // sbom_text — no separate matching path.
            set_step(db, &project.id, &run.id, "collect", "scanning installed software on this computer");
            let t0 = std::time::Instant::now();
            match crate::machine::collect(db).await {
                Ok(inv) => {
                    let sbom = crate::machine::to_cyclonedx(&inv, &inv.hostname);
                    // Persist like other projects: SBOM text goes into the sboms
                    // table (store_inventory), plus a file on disk in the cache
                    // that local_path points at (like imported SBOMs).
                    let dir = cache_dir(db)?.join("machine");
                    let p = dir.join(format!("{}.cdx.json", project.id));
                    let persist = (|| -> Result<()> {
                        std::fs::create_dir_all(&dir)?;
                        std::fs::write(&p, &sbom)?;
                        let c = db.lock();
                        c.execute(
                            "UPDATE projects SET local_path = ?2, updated_at = ?3 WHERE id = ?1",
                            params![project.id, p.to_string_lossy(), now()],
                        )?;
                        Ok(())
                    })();
                    match persist {
                        Ok(()) => {
                            let status = if inv.any_collected() { "ok" } else { "partial" };
                            run.engines.push(EngineOutcome {
                                engine: crate::machine::ENGINE_LABEL.into(),
                                status: status.into(),
                                version: Some(env!("CARGO_PKG_VERSION").into()),
                                detail: inv.summary(),
                                findings: 0,
                                duration_ms: t0.elapsed().as_millis() as i64,
                            });
                            sbom_text = sbom;
                            generated_by = Some(crate::machine::GENERATED_BY.into());
                            path = p;
                        }
                        Err(e) => {
                            run.engines.push(EngineOutcome {
                                engine: crate::machine::ENGINE_LABEL.into(),
                                status: "error".into(),
                                version: Some(env!("CARGO_PKG_VERSION").into()),
                                detail: format!("collection succeeded but the SBOM could not be stored: {e:#}"),
                                findings: 0,
                                duration_ms: t0.elapsed().as_millis() as i64,
                            });
                            return Err(anyhow!("cannot store machine SBOM: {e:#}"));
                        }
                    }
                }
                Err(e) => {
                    run.engines.push(EngineOutcome {
                        engine: crate::machine::ENGINE_LABEL.into(),
                        status: "error".into(),
                        version: Some(env!("CARGO_PKG_VERSION").into()),
                        detail: format!("{e:#}"),
                        findings: 0,
                        duration_ms: t0.elapsed().as_millis() as i64,
                    });
                    return Err(anyhow!("machine collection failed: {e:#}"));
                }
            }
        }
        _ => {
            // local or git
            let p = if project.source_type == "git" {
                let url = project.source_uri.clone().ok_or_else(|| anyhow!("Git URL missing"))?;
                let target = resolve_source_path(db, project)?;
                if !policy.general() {
                    // Offline scans may reuse an existing clone, but must never
                    // fall through to ensure_git_repo (which can clone or pull).
                    let cached = project.local_path.as_deref()
                        .map(PathBuf::from)
                        .filter(|path| path.join(".git").exists())
                        .or_else(|| target.join(".git").exists().then(|| target.clone()));
                    let Some(cached) = cached else {
                        let message = format!("Network access is disabled (use_network=false); Git repository is not cached at {}. Clone/pull requires use_network=true", target.display());
                        run.engines.push(EngineOutcome { engine: "git".into(), status: "error".into(), version: None, detail: message.clone(), findings: 0, duration_ms: 0 });
                        return Err(anyhow!(message));
                    };
                    let dir = cached.to_string_lossy().to_string();
                    record_git_path(db, &project.id, &dir);
                    run.engines.push(EngineOutcome { engine: "git".into(), status: "ok".into(), version: None, detail: format!("Using cached repository at {dir} (network disabled)"), findings: 0, duration_ms: 0 });
                    cached
                } else {
                    let t0 = std::time::Instant::now();
                    match crate::projects::ensure_git_repo(&url, target.parent().unwrap()).await {
                        Ok(dir) => {
                            record_git_path(db, &project.id, &dir);
                            run.engines.push(EngineOutcome { engine: "git".into(), status: "ok".into(), version: None, detail: format!("Repository available at {dir}"), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                            PathBuf::from(dir)
                        }
                        Err(e) => {
                            run.engines.push(EngineOutcome { engine: "git".into(), status: "error".into(), version: None, detail: format!("{e:#}"), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                            return Err(e);
                        }
                    }
                }
            } else {
                let p = PathBuf::from(project.local_path.clone().ok_or_else(|| anyhow!("Local path missing"))?);
                if !p.exists() { return Err(anyhow!("Path no longer exists: {}", p.display())); }
                p
            };
            path = p;
            // WP4: the project's exclude patterns scope every discovery path of
            // this scan — the shared walker (manifests + standalone SBOM files),
            // the Cargo direct-flag walker and the Syft catalog (which receives
            // the patterns translated as `--exclude` arguments). Without them
            // the engines would catalog excluded trees and their packages would
            // re-enter the inventory behind the walker's back.
            excl = crate::exclude::Excludes::from_normalized(&project.exclude_patterns);
            let manifests = find_manifests_excluding(&path, &excl);
            let syft_available = scanners::engine_on(db, "syft") && scanners::engine_available(ENGINE_SYFT);
            if syft_available && policy.general() {
                let t0 = std::time::Instant::now();
                set_step(db, &project.id, &run.id, "syft", "generating SBOM with Syft");
                let syft_excludes = excl.syft_args();
                match sbom::generate_with_syft(&path.to_string_lossy(), false, timeout as u64, &syft_excludes).await {
                    Ok(text) => {
                        let parsed = sbom::parse_sbom(&text, &project.id)?;
                        if manifests.is_empty() {
                            // Syft found package types our manifest parser does not cover (e.g. RPM/APK inside the tree)
                            syft_ok = true;
                            sbom_text = text;
                            generated_by = Some("syft".into());
                            run.engines.push(EngineOutcome { engine: ENGINE_SYFT.into(), status: "ok".into(), version: scanners::tool_version(ENGINE_SYFT), detail: format!("SBOM generated ({} components)", parsed.components.len()), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                        } else {
                            // Only use the Syft SBOM when it captures every manifest we can parse.
                            let covered = parsed.components.len() >= manifests.len() && manifests.iter().all(|m| manifest_covered(&path, m, &parsed.components));
                            if covered {
                                syft_ok = true;
                                sbom_text = text;
                                generated_by = Some("syft".into());
                                run.engines.push(EngineOutcome { engine: ENGINE_SYFT.into(), status: "ok".into(), version: scanners::tool_version(ENGINE_SYFT), detail: format!("SBOM generated by Syft ({} components from {} manifests)", parsed.components.len(), manifests.len()), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                            } else {
                                run.engines.push(EngineOutcome { engine: ENGINE_SYFT.into(), status: "partial".into(), version: scanners::tool_version(ENGINE_SYFT), detail: format!("Syft captured {} components; some manifests were parsed directly instead", parsed.components.len()), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                                let (t, c, _e, blocked) = build_manual_sbom(db, project, &path, &manifests)?;
                                run.engines.push(EngineOutcome { engine: "ephemora-manifests".into(), status: if blocked.is_empty() { "ok".into() } else { "partial".into() }, version: None, detail: format!("{} packages parsed from {} manifests{}", c, manifests.len(), if blocked.is_empty() { String::new() } else { format!(" · skipped: {}", blocked.join(", ")) }), findings: 0, duration_ms: 0 });
                                sbom_text = t;
                                generated_by = Some("ephemora-manifests".into());
                            }
                        }
                    }
                    Err(e) => {
                        run.engines.push(EngineOutcome { engine: ENGINE_SYFT.into(), status: "error".into(), version: scanners::tool_version(ENGINE_SYFT), detail: format!("{e:#}"), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                        let (t, c, e2, blocked) = build_manual_sbom(db, project, &path, &manifests)?;
                        let _ = e2;
                        run.engines.push(EngineOutcome { engine: "ephemora-manifests".into(), status: if blocked.is_empty() { "ok".into() } else { "partial".into() }, version: None, detail: format!("{} packages parsed from {} manifests{}", c, manifests.len(), if blocked.is_empty() { String::new() } else { format!(" · skipped: {}", blocked.join(", ")) }), findings: 0, duration_ms: 0 });
                        sbom_text = t;
                        generated_by = Some("ephemora-manifests".into());
                    }
                }
            } else {
                let (status, detail) = if syft_available {
                    ("skipped", "Network disabled (use_network=false) — Syft skipped; local manifest parsers used instead.")
                } else {
                    ("not-installed", "Syft not found — manifest parsers used instead. Install Syft for full SBOM coverage.")
                };
                run.engines.push(EngineOutcome { engine: ENGINE_SYFT.into(), status: status.into(), version: None, detail: detail.into(), findings: 0, duration_ms: 0 });
                let (t, c, _e, blocked) = build_manual_sbom(db, project, &path, &manifests)?;
                run.engines.push(EngineOutcome { engine: "ephemora-manifests".into(), status: if blocked.is_empty() { "ok".into() } else { "partial".into() }, version: None, detail: format!("{} packages parsed from {} manifests{}", c, manifests.len(), if blocked.is_empty() { String::new() } else { format!(" · skipped (no pinned versions): {}", blocked.join(", ")) }), findings: 0, duration_ms: 0 });
                sbom_text = t;
                generated_by = Some("ephemora-manifests".into());
            }
            // Standalone SBOM files in the tree (CycloneDX / SPDX) also feed the
            // inventory — and with it the OSV-Scanner (--sbom) and Grype engine
            // inputs, which consume exactly this document.
            match merge_standalone_sboms(project, &path, &sbom_text) {
                Ok((merged, s)) => {
                    if s.added > 0 || s.enriched > 0 { sbom_text = merged; }
                    if s.files > 0 {
                        let mut detail = format!("{} new component{}, {} enriched from {} standalone SBOM file{}", s.added, if s.added == 1 { "" } else { "s" }, s.enriched, s.files, if s.files == 1 { "" } else { "s" });
                        if !s.warnings.is_empty() { detail.push_str(&format!(" · {}", s.warnings.join("; "))); }
                        run.engines.push(EngineOutcome { engine: "sbom-files".into(), status: if s.warnings.is_empty() { "ok".into() } else { "partial".into() }, version: None, detail, findings: 0, duration_ms: 0 });
                    }
                }
                Err(e) => run.engines.push(EngineOutcome { engine: "sbom-files".into(), status: "error".into(), version: None, detail: format!("standalone SBOM ingestion skipped: {e:#}"), findings: 0, duration_ms: 0 }),
            }
        }
    }
    let _ = syft_ok;
    Ok(Some(Prepared { run: std::mem::take(run), path, sbom_text, generated_by: generated_by.unwrap_or_default(), excl }))
}

fn manifest_covered(root: &Path, manifest: &Path, comps: &[Component]) -> bool {
    let Ok(content) = std::fs::read_to_string(manifest) else { return false };
    let Ok(pkgs) = crate::manifests::parse_manifest(manifest, &content) else { return false };
    let _ = root;
    if pkgs.is_empty() {
        // manifest with nothing pinned (ranges only) is trivially covered
        return true;
    }
    let have: Vec<String> = comps.iter().filter_map(|c| c.purl.as_ref().map(|p| p.to_lowercase())).collect();
    let hit = pkgs.iter().filter(|p| p.purl.as_ref().map(|p| have.contains(&p.to_lowercase())).unwrap_or(false)).count();
    hit * 100 / pkgs.len() >= 90
}

/// Set `direct` on cargo components that any Cargo.toml of the project tree
/// declares ([dependencies], [dev-dependencies], [build-dependencies], incl.
/// `target.*` variants). A Cargo.lock carries no direct information, and the
/// no-incoming-edge heuristic in `mark_direct` only catches direct dependencies
/// that no other crate depends on — serde, tokio & co. would stay indirect even
/// though the workspace declares them. Only ever sets the flag: the inventory
/// itself is metadata-neutral here.
///
/// When the lockfile records several versions of one declared crate, only the
/// version the workspace members actually depend on is direct; a second,
/// transitively pulled version of the same crate stays indirect.
///
/// WP4: the walker behind these lookups applies the project's exclude
/// patterns, so a manifest under an excluded path neither marks its
/// dependencies direct nor defines the locked member versions.
fn apply_cargo_direct_flags(comps: &mut [Component], root: &Path, excl: &crate::exclude::Excludes) {
    let direct = crate::manifests::cargo_direct_names_excluding(root, excl);
    if direct.is_empty() { return; }
    let member_purls = crate::manifests::cargo_lock_member_purls_excluding(root, excl);
    let pinned_names: std::collections::HashSet<&str> = member_purls.iter().filter_map(|p| {
        p.split('/').nth(1).map(|n| n.split('@').next().unwrap_or(""))
    }).filter(|n| !n.is_empty()).collect();
    for c in comps.iter_mut() {
        if c.ecosystem != "cargo" || !direct.contains(c.name.as_str()) { continue; }
        if pinned_names.contains(c.name.as_str()) {
            if let Some(purl) = &c.purl {
                if member_purls.contains(purl) { c.direct = true; }
                continue;
            }
        }
        c.direct = true;
    }
}

/// Build a CycloneDX document from our own manifest parsers.
fn build_manual_sbom(db: &Db, project: &Project, root: &Path, manifests: &[PathBuf]) -> Result<(String, i64, Vec<String>, Vec<String>)> {
    let ts = now();
    // S16: licenses reach the inventory through the manifest path — from the
    // parsed manifest entry itself (npm package-lock carries a `license`
    // field) and, for cargo, from the [package] license of every Cargo.toml
    // in the tree (Cargo.lock records no licenses). Same exclude rules as the
    // discovery walk, so an excluded manifest contributes no license either.
    let excl = crate::exclude::Excludes::from_normalized(&project.exclude_patterns);
    let cargo_licenses = crate::manifests::cargo_license_map_excluding(root, &excl);
    let mut comps: Vec<Component> = Vec::new();
    let mut edges: Vec<(String, String)> = Vec::new();
    let mut blocked: Vec<String> = Vec::new();
    for m in manifests {
        let Ok(content) = std::fs::read_to_string(m) else { continue };
        let rel = relative_path_for_display(m, root);
        match crate::manifests::parse_manifest(m, &content) {
            Ok(pkgs) => {
                if pkgs.is_empty() && !dir_has_lock(m) {
                    blocked.push(rel);
                }
                // parent package edge resolution
                let mut local: HashMap<String, String> = Default::default();
                for p in &pkgs {
                    let purl = p.purl.clone().unwrap_or_else(|| format!("pkg:{}/{}", p.ecosystem, p.name));
                    let id = new_id();
                    local.insert(purl.clone(), id.clone());
                    // dedupe across manifests
                    if comps.iter().any(|c| c.purl.as_deref() == Some(purl.as_str())) { continue; }
                    comps.push(Component { id, project_id: project.id.clone(), name: p.name.clone(), version: p.version.clone(), ecosystem: p.ecosystem.clone(), purl: Some(purl), found_by: p.found_by.clone(), license: p.license.clone().or_else(|| cargo_licenses.get(p.name.as_str()).cloned()), direct: p.direct, created_at: ts.clone(), updated_at: ts.clone(), ..Default::default() });
                }
                for p in &pkgs {
                    let from = p.purl.clone().unwrap_or_default();
                    for e in &p.edges {
                        if local.contains_key(e) && local.contains_key(&from) {
                            edges.push((from.clone(), e.clone()));
                        }
                    }
                }
            }
            Err(e) => blocked.push(format!("{rel}: {e}")),
        }
    }
    let _ = db;
    let comps2: Vec<Component> = comps.into_iter().map(|mut c| { c.id = c.purl.clone().unwrap_or_else(|| c.id.clone()); c }).collect();
    let edges2: Vec<(String, String)> = edges.into_iter().filter(|(a, b)| comps2.iter().any(|c| &c.id == a) && comps2.iter().any(|c| &c.id == b)).collect();
    let doc = sbom::export_cyclonedx(project, &comps2, &edges2, &[]);
    Ok((doc.to_string(), comps2.len() as i64, Vec::new(), blocked))
}

fn dir_has_lock(manifest: &Path) -> bool {
    let dir = manifest.parent().unwrap_or(Path::new(""));
    let f = manifest.file_name().and_then(|f| f.to_str()).unwrap_or("");
    match f {
        "package.json" => dir.join("package-lock.json").exists() || dir.join("yarn.lock").exists() || dir.join("pnpm-lock.yaml").exists(),
        "Cargo.toml" => dir.join("Cargo.lock").exists(),
        "pyproject.toml" => dir.join("poetry.lock").exists() || dir.join("requirements.txt").exists(),
        _ => false,
    }
}

/// Overall scan status derived from the per-engine outcomes (bug B1): the
/// pipeline finished, so the run is never "failed" here — but it only reads
/// as "ok" when every engine ended `ok`, `not-installed` (a missing optional
/// tool is not a failure) or a justified `skipped`. One engine on `error`
/// (it failed), `unavailable` (a needed combination is missing) or `partial`
/// (it degraded the result and named the gap in its detail) degrades the
/// run to `partial`: completed, but incomplete. The CLI prints a warning
/// for it instead of "Scan ok"; `failed` stays reserved for a pipeline
/// abort (the `Err` path of `run_scan`).
fn aggregate_scan_status(engines: &[EngineOutcome]) -> String {
    let degraded = engines.iter().any(|e| is_degraded_engine(&e.status));
    if degraded { "partial".into() } else { "ok".into() }
}

/// F9 (Sandra#2) + S2 (Sandra#2-Rest): the engine-agnostic scope note for a run
/// whose inventory shrank — "N components excluded by project patterns" — now
/// also NAMES the findings that cascade-deleted with the dropped components
/// (their `finding_events` die with the finding, so the run row is the only
/// durable trace of WHY they vanished). It rides on the run row as one extra
/// (non-degrading, `status: "ok"`) outcome entry, because the run record cannot
/// grow a new struct field without touching the CLI's ScanRun literals
/// (trace.rs); the scan reference is the run row itself (`scan_runs.engines`).
/// `removed` lists (advisory id, component label, severity) of the findings
/// that existed before the inventory replace and no longer exist after it.
/// Fires when exclude patterns scoped the inventory (F9) or when findings were
/// lost to the inventory replace at all — such runs previously left no trace.
/// `None` when neither applies, so such runs read exactly as before.
fn excluded_scope_outcome(dropped: i64, excl: &crate::exclude::Excludes, removed: &[(String, String, String)], run_id: &str) -> Option<EngineOutcome> {
    let scoped = dropped > 0 && !excl.is_empty();
    if !scoped && removed.is_empty() { return None; }
    const NAMED: usize = 5;
    let mut named: Vec<&(String, String, String)> = removed.iter().collect();
    named.sort_by_key(|(_, _, sev)| std::cmp::Reverse(severity_rank(sev)));
    let names = named.iter().take(NAMED)
        .map(|(adv, comp, sev)| format!("{adv} ({comp}, {sev})"))
        .collect::<Vec<_>>().join(", ");
    let more = removed.len().saturating_sub(NAMED);
    let more_clause = if more > 0 { format!(" … +{more} further") } else { String::new() };
    let detail = if scoped {
        let removed_clause = if removed.is_empty() {
            String::new()
        } else {
            format!("; {} finding(s) removed by this scan: {names}{more_clause}", removed.len())
        };
        format!("{} component(s) excluded by project patterns ({}) — their findings left the inventory with the components{removed_clause} · scan {run_id}", dropped, excl.as_list().join(", "))
    } else {
        format!("{} finding(s) removed because their components left the inventory: {names}{more_clause} · scan {run_id}", removed.len())
    };
    Some(EngineOutcome {
        engine: "scope".into(), status: "ok".into(), version: None,
        detail, findings: 0, duration_ms: 0,
    })
}

/// The run-level trace of findings that stayed open because their reporting
/// engine produced no complete report in this scan. It rides on the run row as
/// one extra (non-degrading, `status: "ok"`) outcome entry, exactly like
/// `excluded_scope_outcome`: a degraded verdict here would make every offline
/// or engine-disabled rescan read as `partial`, and a warning that always
/// fires carries no information. The engines are named so the operator can see
/// which tool's silence was accepted as nothing.
fn carried_over_outcome(stats: &ReconcileStats, run_id: &str) -> Option<EngineOutcome> {
    if stats.carried_over == 0 { return None; }
    Some(EngineOutcome {
        engine: "reconcile".into(), status: "ok".into(), version: None,
        detail: format!("{} finding(s) kept open because their reporting engine ({}) did not run to completion in this scan — absence from an engine that produced no complete report is not evidence of a fix · scan {run_id}", stats.carried_over, stats.carried_engines.join(", ")),
        findings: 0, duration_ms: 0,
    })
}

/// Distill a scanner's raw, possibly multi-line stderr into one concise,
/// single-line detail for the EngineOutcome (bug B1): the decisive message
/// is usually the last line; progress chatter above it is dropped,
/// whitespace is collapsed and the length is bounded. The structured
/// `status` field carries the verdict — `detail` stays one readable line.
fn condense_stderr(stderr: &str) -> String {
    let last = stderr.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    let line = last.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() > 200 { format!("{}…", line.chars().take(199).collect::<String>()) } else { line }
}

/// Decide whether a non-zero osv-scanner exit still produced a complete,
/// reconcilable report (GitHub Issue #17). The documented return-code table
/// (google.github.io/osv-scanner/output/#return-codes, read 2026-12-22) names
/// exactly one result signal: `1` = packages were found and there are
/// vulnerabilities or findings. `0` means nothing matched (`res.success`
/// already covers it), `127` is a general error, `128` means no packages were
/// found and `129-255` are reserved for non-result errors; the band `1-126` is
/// itself *reserved for vulnerability result related errors*, so every code
/// above `1` is an error signal and must not be read as a result.
///
/// The exit code alone is still not enough: a report only counts as complete
/// when it carries the findings shape, a non-empty top-level `results` array.
/// Exit `1` next to an empty or result-less document contradicts itself and
/// proves nothing. Everything else fails closed, so engine silence cannot close
/// findings. A signal-killed process reports `code: None` and also fails closed.
///
/// D3: a non-empty `results` array whose entries carry no `packages` at all
/// (`results:[{}]`) proves nothing either — the scan examined no package, so
/// its silence is not evidence. The same package-less shape on an exit-0
/// report is incomplete as well (see [`osv_report_carries_no_packages`]); a
/// clean exit-0 scan still reports `results: []` or entries with packages.
fn osv_nonzero_exit_is_complete_report(code: Option<i32>, report: &Value) -> bool {
    if code != Some(1) { return false; }
    report.get("results").and_then(|r| r.as_array()).is_some_and(|a| !a.is_empty()) && !osv_report_carries_no_packages(report)
}

/// D3: a non-empty `results` array in which *no* entry carries a non-empty
/// `packages` array (`results:[{}]`, or `packages: []` everywhere) means the
/// report examined no package. A missing or empty `results` array is not
/// this case — that is a clean "nothing matched" report.
fn osv_report_carries_no_packages(report: &Value) -> bool {
    match report.get("results").and_then(|r| r.as_array()) {
        Some(results) if !results.is_empty() => results.iter().all(|r| {
            r.get("packages").and_then(|p| p.as_array()).map(|p| p.is_empty()).unwrap_or(true)
        }),
        _ => false,
    }
}

async fn run_scan_inner(db: &Db, project: &Project, run_id: String, req: &ScanRequest, owner_id: &str, owner_pid: u32) -> Result<ScanRun, (ScanRun, anyhow::Error)> {
    let effective_req = req.effective_for_db(db);
    let req = &effective_req;
    let network = ScanNetworkPolicy::new(db, req.use_network);
    let mut run = ScanRun { id: run_id, project_id: project.id.clone(), project_name: project.name.clone(), status: "running".into(), trigger: if req.trigger.is_empty() { "manual".into() } else { req.trigger.clone() }, started_at: now(), ..Default::default() };
    set_step(db, &project.id, &run.id, "inventory", "resolving source and collecting inventory");
    let prepared = match prepare_source(db, project, &mut run, &network).await {
        Ok(Some(p)) => p,
        Ok(None) => return Err((run, anyhow!("no source"))),
        Err(e) => return Err((run, e)),
    };
    run = prepared.run;
    let timeout = db.setting_i64("scanner_timeout_seconds", 900).clamp(30, 7200) as u64;
    let is_image = project.source_type == "image";
    let is_sbom_import = project.source_type == "sbom";
    let is_machine = project.source_type == "machine";

    // Write SBOM to a temp file for the scanners
    let workdir = scanners::temp_workdir("scan").map_err(|e| (run.clone(), e))?;
    let sbom_path = workdir.join("sbom.cdx.json");
    std::fs::write(&sbom_path, &prepared.sbom_text).map_err(|e| (run.clone(), anyhow!("cannot write SBOM: {e}")))?;

    let mut raw_items: Vec<(Option<String>, String, Option<String>, String, RawFinding)> = Vec::new();
    let offline = !network.osv();
    // Engines that ran but did not finish cleanly. Their silence must not close
    // findings — see the `ran_complete` gate in `reconcile_findings`.
    let mut incomplete: Vec<String> = Vec::new();

    // --- OSV-Scanner ---
    if !is_image && scanners::engine_on(db, "osv") {
        set_step(db, &project.id, &run.id, "osv", "matching packages against OSV advisories");
        // Machine SBOMs (like imported ones and manual manifests) are matched
        // with the explicit --sbom input; a source scan of the cached SBOM
        // file would look for lockfiles and find none.
        if scanners::engine_available(ENGINE_OSV) && prepared.generated_by != "ephemora-manifests" && !is_machine {
            let t0 = std::time::Instant::now();
            let osv_out = workdir.join("osv.json");
            let mut args: Vec<String> = vec!["scan".into(), "source".into(), "-r".into(), "--format".into(), "json".into(), "--output-file".into(), osv_out.display().to_string()];
            if offline { args.push("--offline-vulnerabilities".into()); args.push("--no-resolve".into()); }
            args.push("--".into());
            args.push(prepared.path.to_string_lossy().to_string());
            if scanners::current_scan_is_cancelled() { return Err((run.clone(), anyhow!("cancelled"))); }
            match scanners::run_cmd(ENGINE_OSV, &args, timeout, &[]).await {
                Ok(res) => {
                    let text = std::fs::read_to_string(&osv_out).unwrap_or_default();
                    match serde_json::from_str::<Value>(&text) {
                        Ok(v) => {
                            let n = ingest_osv_output(db, &v, &mut raw_items);
                            // Issue #17: osv-scanner exits 1 when it *reports
                            // findings*. With a findings-shaped report that is a
                            // complete result, not an error; every other non-zero
                            // exit (including the documented error band above 1)
                            // stays fail closed and may not close findings. D3:
                            // an exit-0 report that is package-less
                            // (`results:[{}]`) is incomplete too.
                            let complete = (res.success && !osv_report_carries_no_packages(&v)) || osv_nonzero_exit_is_complete_report(res.code, &v);
                            if !complete { incomplete.push(ENGINE_OSV.to_string()); }
                            run.engines.push(EngineOutcome { engine: ENGINE_OSV.into(), status: "ok".into(), version: scanners::tool_version(ENGINE_OSV), detail: format!("{n} package vulnerabilities matched (source scan, {})", if complete {"complete"} else {"partial"}), findings: n, duration_ms: t0.elapsed().as_millis() as i64 });
                        }
                        Err(_) => {
                            // D3: unparsable output is no complete report,
                            // whatever the exit code — never let it close
                            // findings through the ran_complete gate.
                            incomplete.push(ENGINE_OSV.to_string());
                            run.engines.push(EngineOutcome { engine: ENGINE_OSV.into(), status: "error".into(), version: scanners::tool_version(ENGINE_OSV), detail: if res.stderr.trim().is_empty() { "No OSV output (no supported lockfiles found)".into() } else { format!("OSV-Scanner: {}", condense_stderr(&res.stderr)) }, findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                        }
                    }
                }
                Err(e) => run.engines.push(EngineOutcome { engine: ENGINE_OSV.into(), status: "error".into(), version: scanners::tool_version(ENGINE_OSV), detail: format!("{e:#}"), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 }),
            }
        } else if scanners::engine_available(ENGINE_OSV) {
            let t0 = std::time::Instant::now();
            let osv_out = workdir.join("osv-sbom.json");
            let mut args: Vec<String> = vec!["scan".into(), "source".into(), "--sbom".into(), sbom_path.display().to_string(), "--format".into(), "json".into(), "--output-file".into(), osv_out.display().to_string()];
            if offline { args.push("--offline-vulnerabilities".into()); args.push("--no-resolve".into()); }
            match scanners::run_cmd(ENGINE_OSV, &args, timeout, &[]).await {
                Ok(res) => {
                    let text = std::fs::read_to_string(&osv_out).unwrap_or_default();
                    match serde_json::from_str::<Value>(&text) {
                        Ok(v) => {
                            let n = ingest_osv_output(db, &v, &mut raw_items);
                            // Issue #17, SBOM branch: same exit semantics as the
                            // source-scan branch above — exit 1 with a findings-
                            // shaped report is complete, everything else fails
                            // closed and may not close findings. D3: same
                            // package-less exit-0 rule as the source branch.
                            let complete = (res.success && !osv_report_carries_no_packages(&v)) || osv_nonzero_exit_is_complete_report(res.code, &v);
                            if !complete { incomplete.push(ENGINE_OSV.to_string()); }
                            run.engines.push(EngineOutcome { engine: ENGINE_OSV.into(), status: "ok".into(), version: scanners::tool_version(ENGINE_OSV), detail: format!("{n} package vulnerabilities matched (SBOM scan{})", if complete {""} else {", partial"}), findings: n, duration_ms: t0.elapsed().as_millis() as i64 });
                        }
                        // Bug B1: a failed engine run (osv-scanner exits non-zero,
                        // e.g. on a tree with no package sources) must never
                        // disappear silently from the engine list. D3: unparsable
                        // output is incomplete even on exit 0.
                        Err(_) => {
                            incomplete.push(ENGINE_OSV.to_string());
                            run.engines.push(EngineOutcome { engine: ENGINE_OSV.into(), status: "error".into(), version: scanners::tool_version(ENGINE_OSV), detail: if res.stderr.trim().is_empty() { "No OSV output".into() } else { format!("OSV-Scanner: {}", condense_stderr(&res.stderr)) }, findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                        }
                    }
                }
                Err(e) => run.engines.push(EngineOutcome { engine: ENGINE_OSV.into(), status: "error".into(), version: scanners::tool_version(ENGINE_OSV), detail: format!("{e:#}"), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 }),
            }
        } else {
            run.engines.push(EngineOutcome { engine: ENGINE_OSV.into(), status: "not-installed".into(), version: None, detail: "OSV-Scanner not found".into(), findings: 0, duration_ms: 0 });
        }
    }

    // --- Grype on the SBOM ---
    if scanners::engine_on(db, "grype") {
        if scanners::engine_available(ENGINE_GRYPE) {
            // Fast, non-fatal pre-check: grype may have to download its
            // vulnerability DB first (~3 GB, 10+ min on the very first run).
            // Surface that as the step detail instead of leaving the scan
            // silent for half an hour; a failing check never aborts the scan.
            let grype_detail = if network.general() {
                match grype::db_check(60).await {
                    // the UI renders "{step}: {detail}" — no engine prefix here, or it reads "grype: grype: …"
                    Some(true) => "vulnerability DB update required — first run downloads ~3 GB, can take 10+ min",
                    Some(false) | None => "matching SBOM against the Anchore vulnerability DB",
                }
            } else {
                // db_check may contact the upstream DB; the actual scan keeps
                // GRYPE_DB_AUTO_UPDATE=false below for offline operation.
                "Network disabled — Grype DB update check skipped; using the local vulnerability DB"
            };
            set_step(db, &project.id, &run.id, "grype", grype_detail);
            let t0 = std::time::Instant::now();
            let auto_update = db.setting_bool_strict("grype_auto_update", false) && network.general() && !is_sbom_import;
            match grype::run_on_sbom(&sbom_path.to_string_lossy(), auto_update, timeout + 600).await {
                Ok(matches) => {
                    let n = matches.len();
                    for m in matches {
                        raw_items.push((m.purl.clone(), m.name.clone(), m.version.clone(), m.package_type.clone(), m.raw));
                    }
                    run.engines.push(EngineOutcome { engine: ENGINE_GRYPE.into(), status: "ok".into(), version: scanners::tool_version(ENGINE_GRYPE), detail: format!("{n} matches from Anchore vulnerability DB"), findings: n as i64, duration_ms: t0.elapsed().as_millis() as i64 });
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    let hint = if msg.contains("db") || msg.contains("database") { " — the vulnerability database may be missing. Run `grype db update` once." } else { "" };
                    run.engines.push(EngineOutcome { engine: ENGINE_GRYPE.into(), status: "error".into(), version: scanners::tool_version(ENGINE_GRYPE), detail: format!("{msg}{hint}"), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 });
                }
            }
        } else {
            run.engines.push(EngineOutcome { engine: ENGINE_GRYPE.into(), status: "not-installed".into(), version: None, detail: "Grype not found".into(), findings: 0, duration_ms: 0 });
        }
    }

    // --- Trivy (optional) ---
    if scanners::engine_on(db, "trivy") {
        if !network.general() {
            // Trivy can refresh its vulnerability DB or pull image data and
            // this wrapper exposes no guaranteed offline switch.
            run.engines.push(EngineOutcome { engine: ENGINE_TRIVY.into(), status: "skipped".into(), version: None, detail: "Network disabled (use_network=false) — Trivy skipped to prevent network access".into(), findings: 0, duration_ms: 0 });
        } else if scanners::engine_available(ENGINE_TRIVY) {
            let t0 = std::time::Instant::now();
            let res = if is_image { trivy::run_image(project.source_uri.as_deref().unwrap_or(""), timeout).await } else if is_sbom_import || is_machine { Err(anyhow!("skipped — SBOM input is matched by Grype/OSV-Scanner")) } else { trivy::run_fs(&prepared.path.to_string_lossy(), timeout).await };
            match res {
                Ok(matches) => {
                    let n = matches.len();
                    for m in matches {
                        let ty = if m.purl.as_deref().map(|p| p.starts_with("pkg:golang")).unwrap_or(false) { "go".to_string() } else { String::new() };
                        raw_items.push((m.purl.clone(), m.package.clone(), m.version.clone(), ty, m.raw));
                    }
                    run.engines.push(EngineOutcome { engine: ENGINE_TRIVY.into(), status: "ok".into(), version: scanners::tool_version(ENGINE_TRIVY), detail: format!("{n} additional matches (linked only to recorded components)"), findings: n as i64, duration_ms: t0.elapsed().as_millis() as i64 });
                }
                Err(e) => run.engines.push(EngineOutcome { engine: ENGINE_TRIVY.into(), status: if is_sbom_import || is_machine { "skipped".into() } else { "error".into() }, version: scanners::tool_version(ENGINE_TRIVY), detail: format!("{e:#}"), findings: 0, duration_ms: t0.elapsed().as_millis() as i64 }),
            }
        } else {
            run.engines.push(EngineOutcome { engine: ENGINE_TRIVY.into(), status: "not-installed".into(), version: None, detail: "Trivy not found".into(), findings: 0, duration_ms: 0 });
        }
    }

    // --- Parse SBOM & store inventory ---
    let parsed = sbom::parse_sbom(&prepared.sbom_text, &project.id).map_err(|e| (run.clone(), e))?;
    let mut comps = parsed.components;
    sbom::mark_direct(&mut comps, &parsed.edges);
    // Cargo lockfiles record no direct/indirect distinction; the workspace
    // manifests do. Only real project trees (local directory / git clone)
    // have manifests to read — never SBOM/image/machine sources.
    if !is_image && !is_sbom_import && !is_machine {
        apply_cargo_direct_flags(&mut comps, &prepared.path, &prepared.excl);
    }
    // Container image scanning by Syft marks the image itself as a component; it is the subject, not a dependency.
    let comps: Vec<Component> = if is_image { comps.into_iter().filter(|c| c.ecosystem != "oci").collect() } else { comps };
    let edge_ids: Vec<(String, String)> = parsed.edges.clone();
    // F9: count the inventory before the replace, so an exclude-scoped rescan
    // that drops components can be marked on the run row afterwards.
    let comps_before: i64 = {
        let c = db.lock();
        c.query_row("SELECT COUNT(*) FROM components WHERE project_id = ?1", params![project.id], |r| r.get(0)).unwrap_or(0)
    };
    // S2 (Sandra#2-Rest): snapshot the project's findings before the replace.
    // Findings whose component is dropped cascade-delete (with their
    // finding_events), so they can only be named on the run row afterwards
    // from this snapshot. Best-effort: a snapshot failure never aborts a scan.
    let findings_before: Vec<crate::findings::AuditSnapshot> = {
        let c = db.lock();
        crate::findings::audit_snapshots_for_project(&c, &project.id).unwrap_or_default()
    };
    ensure_scan_lease_owned(db, &project.id, &run.id, owner_id, owner_pid).map_err(|e| (run.clone(), e))?;
    let (ncomp, _ne) = crate::projects::store_inventory(db, &project.id, Some(&prepared.sbom_text), &comps, &edge_ids, Some(&prepared.generated_by)).map_err(|e| (run.clone(), e))?;
    // REVIEW FIX: store_inventory only persists SBOM metadata for components
    // with an unambiguous identity match in the current SBOM. Components that
    // carried SBOM-generated metadata from an earlier scan but have no current
    // raw SBOM entry must not keep stale Location/Owner/Management/Reachability
    // values. Clean them up conservatively: an empty SBOM-source update removes
    // the stale generated values while explicit and scanner-produced values
    // remain protected by the metadata merge.
    let _ = cleanup_stale_sbom_metadata(db, &project.id, &prepared.sbom_text);
    run.components = ncomp as i64;
    let dropped = (comps_before - ncomp as i64).max(0);
    // S2: the findings that existed before the replace but no longer exist
    // were cascade-deleted with their components — name them on the run row.
    let removed_snapshots: Vec<crate::findings::AuditSnapshot> = {
        let c = db.lock();
        let still: std::collections::HashSet<String> = c.prepare("SELECT id FROM findings WHERE project_id = ?1")
            .ok()
            .and_then(|mut stmt| stmt.query_map(params![project.id], |r| r.get::<_, String>(0)).ok()
                .map(|rows| rows.filter_map(|r| r.ok()).collect()))
            .unwrap_or_default();
        findings_before.iter()
            .filter(|s| s.finding_id.as_ref().map(|id| !still.contains(id)).unwrap_or(false))
            .cloned()
            .collect()
    };
    let removed_findings: Vec<(String, String, String)> = removed_snapshots.iter().map(|s| {
        let adv = s.cve_id.clone().or_else(|| s.vuln_id.clone()).unwrap_or_default();
        let comp = format!("{} {}", s.component_name.clone().unwrap_or_default(), s.component_version.clone().unwrap_or_default()).trim().to_string();
        (adv, comp, s.severity.clone().unwrap_or_else(|| "unknown".into()))
    }).collect();
    // The component cascade has already removed these rows. Write one
    // independent audit snapshot per finding; finding_events cannot provide
    // this trace because its rows were cascade-deleted as well.
    if !removed_snapshots.is_empty() {
        db.tx(|tx| {
            for snapshot in &removed_snapshots {
                // The action keeps its historical name; the detail must not
                // claim an exclude pattern as the cause — the inventory is
                // replaced on every scan, so a component missing from the new
                // SBOM takes its findings with it for any reason.
                let detail = format!("Finding removed by scan {} because its component left the inventory during the SBOM replace", run.id);
                crate::findings::write_audit(tx, snapshot, "excluded_scope_drop", "engine", Some(&detail))?;
            }
            Ok(())
        }).map_err(|e| (run.clone(), e))?;
    }

    // --- Correlate raw findings with components ---
    set_step(db, &project.id, &run.id, "correlate", "correlating findings with components");
    let mut correlated: Vec<Correlated> = correlate_with_identities(db, &project.id, &raw_items, network.general()).map_err(|e| (run.clone(), e))?;
    // Scanner metadata is additive and best-effort; correlation and finding
    // reconciliation must still succeed on legacy databases without it.
    // REVIEW: a persistence failure here is intentionally swallowed (legacy
    // best-effort behaviour) — the scan must not fail solely because an
    // optional metadata update could not be written. This is documented and
    // tested; it is not silently reported as a successful metadata update.
    let _ = persist_scanner_metadata(db, &project.id, &raw_items);
    let scanners_installed = scanners::engine_available(ENGINE_OSV) || scanners::engine_available(ENGINE_GRYPE) || scanners::engine_available(ENGINE_TRIVY);
    if !scanners_installed {
        // Own matching engine: match the inventory against the local CVE/OSV store.
        let extra = trace_engine_matches(db, &project.id, &comps).map_err(|e| (run.clone(), e))?;
        run.engines.push(EngineOutcome { engine: "trace-engine".into(), status: "ok".into(), version: Some(env!("CARGO_PKG_VERSION").into()), detail: format!("Own matching engine: {} matches from the local CVE/OSV store", extra.len()), findings: extra.len() as i64, duration_ms: 0 });
        correlated.extend(extra);
    }
    let correlated = dedupe_correlated(correlated);
    if scanners::current_scan_is_cancelled() {
        return Err((run.clone(), anyhow!("cancelled")));
    }

    // --- Reconcile findings ---
    ensure_scan_lease_owned(db, &project.id, &run.id, owner_id, owner_pid).map_err(|e| (run.clone(), e))?;
    // Only engines that finished cleanly may close findings. Everything else —
    // `error`, `skipped`, `not-installed`, an incomplete report, or a disabled
    // engine that produced no outcome at all — leaves its findings open.
    let ran_complete: Vec<&str> = run.engines.iter()
        .filter(|e| e.status == "ok")
        .map(|e| e.engine.as_str())
        .filter(|name| !incomplete.iter().any(|i| i == name))
        .collect();
    let stats = reconcile_findings(db, &project.id, &run.id, &correlated, &ran_complete).map_err(|e| (run.clone(), e))?;
    run.findings_total = stats.total;
    run.findings_new = stats.new;
    run.resolved_now = stats.resolved;
    run.verified_now = stats.verified;
    run.reopened = stats.reopened;
    // Bug B1: the overall status honours the engine outcomes — a scan with a
    // failed engine is `partial`, never a silent "ok".
    run.status = aggregate_scan_status(&run.engines);
    run.finished_at = Some(now());
    // mark per-engine outcomes with correlated counts
    let mut per_engine: HashMap<String, i64> = Default::default();
    for c in &correlated { *per_engine.entry(c.raw.engine.clone()).or_default() += 1; }
    for e in run.engines.iter_mut() {
        if let Some(n) = per_engine.get(&e.engine) { e.findings = *n; }
        if e.status == "ok" && e.findings == 0 { e.detail = format!("{} · no findings linked to recorded components", e.detail); }
    }
    // F9/S2: the scope note goes in AFTER the per-engine marking loop, so it
    // does not collect the "no findings linked" suffix (it is not an engine).
    if let Some(note) = excluded_scope_outcome(dropped, &prepared.excl, &removed_findings, &run.id) {
        run.engines.push(note);
    }
    if let Some(note) = carried_over_outcome(&stats, &run.id) {
        run.engines.push(note);
    }
    let _ = crate::projects::schedule_ran(db, &project.id);
    Ok(run)
}

/// Multiple engines often report the same vulnerability for the same component
/// (e.g. OSV-Scanner and Grype). Merge them into one correlated finding.
///
/// # Dedup policy (cross-engine)
///
/// Two raw findings merge into one finding iff they are about the same
/// component and have the **same asserted advisory identity**:
///
/// - The asserted advisory identity of a raw finding is the canonical CVE the
///   engine asserts for its match (grype: the match's CVE, derived from its
///   own id or `relatedVulnerabilities`; OSV-Scanner: the first CVE listed in
///   the advisory record's `aliases`), or the native advisory id (GHSA /
///   RUSTSEC / …) when the engine asserts no CVE.
/// - Identifiers that appear only inside an alias list are **not** identities.
///   Different advisories can cross-list each other's ids (real OSV data does:
///   e.g. path-to-regexp has the separate advisories GHSA-37ch-88jc-xwx2 and
///   GHSA-9wv6-86v2-598j, which both list CVE-2024-45296 and CVE-2026-4867 in
///   their alias sets). A shared alias therefore never merges findings on its
///   own — no alias transitivity, no alias-set intersection.
///
/// Consequence for the path-to-regexp case: OSV's GHSA-9wv6 record (asserted
/// identity CVE-2024-45296) merges with the other matches asserting
/// CVE-2024-45296, while grype's separate CVE-2026-4867 match stays its own
/// finding. The merged finding keeps the first reporter's `vuln_id`/`engine`;
/// the losing engines are recorded in `matched_rule` ("also reported by …")
/// and their identifier sets are unioned into the finding's `aliases`.
fn dedupe_correlated(items: Vec<Correlated>) -> Vec<Correlated> {
    let mut out: Vec<Correlated> = Vec::new();
    for item in items {
        let k = advisory_identity(&item.raw);
        if let Some(existing) = out.iter_mut().find(|e| e.component_id == item.component_id && advisory_identity(&e.raw) == k) {
            let r = &mut existing.raw;
            for f in &item.raw.fixed_versions { if !r.fixed_versions.contains(f) { r.fixed_versions.push(f.clone()); } }
            for a in &item.raw.aliases { if !r.aliases.contains(a) { r.aliases.push(a.clone()); } }
            for u in &item.raw.urls { if !r.urls.contains(u) { r.urls.push(u.clone()); } }
            r.component_metadata.extend(item.raw.component_metadata.iter().cloned());
            if severity_rank(&item.raw.severity) > severity_rank(&r.severity) { r.severity = item.raw.severity.clone(); }
            if r.score.is_none() { r.score = item.raw.score; }
            if r.epss.is_none() { r.epss = item.raw.epss; }
            if r.title.is_none() { r.title = item.raw.title.clone(); }
            if r.description.is_none() { r.description = item.raw.description.clone(); }
            if r.matched_rule.is_none() { r.matched_rule = item.raw.matched_rule.clone(); }
            if item.raw.fix_state.as_deref() == Some("fixed") { r.fix_state = Some("fixed".into()); }
            let note = format!("also reported by {}", item.raw.engine);
            let rule = r.matched_rule.clone().unwrap_or_default();
            if !rule.contains(&note) { r.matched_rule = Some(if rule.is_empty() { note } else { format!("{rule} · {note}") }); }
        } else {
            out.push(item);
        }
    }
    out
}

/// The asserted advisory identity of a raw finding — the merge key of
/// `dedupe_correlated`. See its doc comment for the full policy.
fn advisory_identity(r: &RawFinding) -> String {
    r.primary_cve().unwrap_or_else(|| r.vuln_id.clone())
}

/// Alias set stored on the finding: every identifier the engines assert for
/// this advisory (native id, CVE and aliases), minus the canonical id that is
/// displayed as the finding's primary identity.
fn finding_aliases(raw: &RawFinding) -> Vec<String> {
    let canonical = advisory_identity(raw);
    let mut out: Vec<String> = Vec::new();
    for id in raw.all_ids() {
        if id != canonical && !out.contains(&id) { out.push(id); }
    }
    out
}

fn ingest_osv_output(db: &Db, v: &Value, out: &mut Vec<(Option<String>, String, Option<String>, String, RawFinding)>) -> i64 {
    let mut n = 0;
    if let Some(results) = v.get("results").and_then(|r| r.as_array()) {
        for r in results {
            if let Some(pkgs) = r.get("packages").and_then(|p| p.as_array()) {
                for p in pkgs {
                    let Some(pkg) = p.get("package") else { continue };
                    if let Some(vulns) = p.get("vulnerabilities").and_then(|v| v.as_array()) {
                        for vuln in vulns {
                            if let Some(raw) = grype::osv_to_raw(vuln, pkg) {
                                // store the advisory in the CVE/OSV store
                                if let Some(parsed) = osv_src::parse_osv(vuln) {
                                    let _ = osv_src::upsert_osv_cve(db, &parsed);
                                }
                                let pname = pkg.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
                                let pver = pkg.get("version").and_then(|n| n.as_str()).map(|s| s.to_string());
                                let purl = pkg.get("purl").and_then(|n| n.as_str()).map(|s| s.split('?').next().unwrap_or(s).to_string());
                                out.push((purl, pname.clone(), pver, raw_pkg_type(&raw, &pname), raw));
                                n += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    n
}

pub struct Correlated {
    pub component_id: String,
    pub raw: RawFinding,
}

/// Aggregate explicit scanner fields only when the scanner identity has one
/// recorded component candidate. Raw entries are combined before extraction
/// so two scanners disagreeing on a value produce unknown, not a winner.
fn persist_scanner_metadata(
    db: &Db,
    project_id: &str,
    items: &[(Option<String>, String, Option<String>, String, RawFinding)],
) -> Result<()> {
    let mut by_component: HashMap<String, scanners::metadata::Entries> = HashMap::new();
    let mut ambiguous = std::collections::HashSet::new();
    {
        let c = db.lock();
        for (purl, name, version, package_type, raw) in items {
            if (raw.engine != ENGINE_GRYPE && raw.engine != ENGINE_TRIVY && raw.engine != ENGINE_OSV)
                || raw.kind != scanners::RawKind::Component
            {
                continue;
            }
            let ids = crate::projects::find_components_for_match(&c, project_id, purl.as_deref(), name, version.as_deref(), package_type)?;
            if ids.len() == 1 {
                by_component.entry(ids[0].clone()).or_default()
                    .extend(raw.component_metadata.iter().cloned());
            } else if ids.len() > 1 {
                ambiguous.extend(ids);
            }
        }
        // REVIEW FIX: Components that carry metadata from an earlier scan but
        // have NO current raw entry must not keep stale scanner-generated
        // Location/Owner/Management/Reachability values. Every existing
        // metadata row without a current entry receives an empty update; rows
        // without scanner provenance are left unchanged by the merge.
        let existing_metadata: Vec<(String, String)> = c.prepare(
            "SELECT id, metadata FROM components WHERE project_id = ?1 AND metadata IS NOT NULL"
        )?
        .query_map(params![project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
        for (id, raw) in existing_metadata {
            let has_scanner = serde_json::from_str::<Value>(&raw)
                .ok()
                .as_ref()
                .map(|value| scanners::metadata::has_source(value, scanners::metadata::SCANNER_SOURCE))
                .unwrap_or(false);
            if has_scanner && !by_component.contains_key(&id) && !ambiguous.contains(&id) {
                by_component.insert(id, Vec::new());
            }
        }
    }
    // If any match for a component was ambiguous, do not let another match
    // for that same component re-enable its metadata. Empty updates also
    // remove scanner-generated values from an earlier scan, while explicit
    // and SBOM-produced values remain protected by the metadata merge.
    for component_id in ambiguous {
        by_component.remove(&component_id);
        by_component.entry(component_id).or_default();
    }
    let updates: Vec<(String, serde_json::Map<String, Value>)> = by_component
        .into_iter()
        .map(|(component_id, entries)| (component_id, scanners::metadata::extract_metadata(entries)))
        .collect();
    crate::projects::persist_component_metadata(db, scanners::metadata::SCANNER_SOURCE, &updates)
}

/// REVIEW FIX: Components that carry SBOM-produced metadata from an earlier
/// scan but have NO current raw SBOM entry must not keep stale
/// Location/Owner/Management/Reachability values. They receive an empty
/// SBOM-source update so the metadata merge removes the stale generated
/// values while preserving explicit and scanner-produced values.
///
/// Best-effort: a failure never aborts the scan, mirroring the legacy
/// `let _ = persist_component_metadata(...)` behaviour in store_inventory.
fn cleanup_stale_sbom_metadata(db: &Db, project_id: &str, sbom_text: &str) -> Result<()> {
    // Only a valid inventory document is a source for clearing SBOM facts. An
    // unreadable/unsupported document must not erase the last known values.
    if sbom::parse_sbom(sbom_text, project_id).is_err() {
        return Ok(());
    }
    let entries = sbom::metadata_entries(sbom_text);
    let (rows, existing_metadata): (
        Vec<(String, Option<String>, String, Option<String>, String)>,
        HashMap<String, String>,
    ) = {
        let c = db.lock();
        let rows = c.prepare(
            "SELECT id, purl, name, version, ecosystem FROM components WHERE project_id = ?1"
        )?
        .query_map(params![project_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
        let existing_metadata = c.prepare(
            "SELECT id, metadata FROM components WHERE project_id = ?1 AND metadata IS NOT NULL"
        )?
        .query_map(params![project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<HashMap<_, _>>>()?;
        (rows, existing_metadata)
    };
    let comps: Vec<Component> = rows.into_iter()
        .map(|(id, purl, name, version, ecosystem)| Component {
            id,
            project_id: project_id.to_string(),
            name,
            version,
            ecosystem,
            purl,
            ..Default::default()
        })
        .collect();
    // Use exactly the same identity and ambiguity rules as store_inventory.
    // An unassigned row receives an empty SBOM update: this clears stale SBOM
    // facts, while explicit and scanner-produced values remain protected by
    // the source-aware metadata merge.
    let assignments = sbom::metadata_assignments(&comps, &entries);
    let mut updates = Vec::new();
    for (comp, assignment) in comps.iter().zip(assignments) {
        let generated = assignment
            .and_then(|index| entries.get(index))
            .map(|entry| entry.metadata.clone())
            .unwrap_or_default();
        let has_sbom = existing_metadata.get(&comp.id)
            .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
            .map(|value| scanners::metadata::has_source(&value, scanners::metadata::SBOM_SOURCE))
            .unwrap_or(false);
        if generated.is_empty() && !has_sbom {
            continue;
        }
        updates.push((comp.id.clone(), generated));
    }
    if updates.is_empty() {
        return Ok(());
    }
    crate::projects::persist_component_metadata(db, scanners::metadata::SBOM_SOURCE, &updates)
}

/// Correlate raw scanner findings to recorded components. Findings that cannot
/// be linked to a recorded component are dropped (never invented as assets).
pub fn correlate_with_identities(db: &Db, project_id: &str, items: &[(Option<String>, String, Option<String>, String, RawFinding)], online: bool) -> Result<Vec<Correlated>> {
    let c = db.lock();
    let mut out = Vec::new();
    let mut seen: Vec<(String, String, String)> = Vec::new();
    for (purl, name, version, package_type, raw) in items {
        let cid = crate::projects::find_component_for_match(&c, project_id, purl.as_deref(), name, version.as_deref(), package_type)?;
        if let Some(cid) = cid {
            let key = (cid.clone(), raw.vuln_id.clone(), raw.engine.clone());
            if seen.contains(&key) { continue; }
            seen.push(key);
            out.push(Correlated { component_id: cid, raw: raw.clone() });
        }
    }
    drop(c);
    let _ = online;
    Ok(out)
}

/// Own matching engine fallback: match every component against the local CVE /
/// OSV store (CPE product names and version ranges). Used when no external
/// scanner engine is installed so the pipeline still works.
pub fn trace_engine_matches(db: &Db, project_id: &str, comps: &[Component]) -> Result<Vec<Correlated>> {
    let c = db.lock();
    let rows: Vec<(String, String, String, Option<String>, String)> = c.prepare("SELECT id, name, version, purl, ecosystem FROM components WHERE project_id = ?1")?
        .query_map(params![project_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let cves: Vec<(String, String, Vec<AffectedProduct>, Vec<String>)> = {
        let collected: rusqlite::Result<Vec<(String, String, Vec<AffectedProduct>, Vec<String>)>> = c.prepare("SELECT id, severity, affected_products, fix_versions FROM cves WHERE local_match = 1 OR osv_synced = 1 OR nvd_synced = 1")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?, json_vec::<AffectedProduct>(r.get(2)?), json_vec::<String>(r.get(3)?))))?.collect();
        collected?
    };
    let mut out: Vec<Correlated> = Vec::new();
    let mut seen: Vec<(String, String)> = Vec::new();
    for (cid, name, version, _purl, eco) in &rows {
        for (cve_id, sev, affected, fixes) in &cves {
            let matched_entry = affected.iter().find(|p| crate::manifests::component_affected(p, name, eco, version));
            if let Some(p) = matched_entry {
                if seen.contains(&(cid.clone(), cve_id.clone())) { continue; }
                seen.push((cid.clone(), cve_id.clone()));
                out.push(Correlated {
                    component_id: cid.clone(),
                    raw: RawFinding {
                        engine: "trace-engine".into(), vuln_id: cve_id.clone(), cve_id: Some(cve_id.clone()), aliases: vec![],
                        severity: sev.clone(), score: None, epss: None, fixed_versions: fixes.clone(),
                        fix_state: Some(if fixes.is_empty() { "no-fix".into() } else { "fixed".into() }),
                        description: None, title: None, urls: vec![],
                        matched_rule: Some(format!("own matching engine · {} {} matches {} {}", name, version, p.product, p.versions)),
                        component_metadata: Vec::new(),
                        kind: scanners::RawKind::Component,
                    },
                });
            }
        }
    }
    let _ = comps;
    Ok(out)
}

fn raw_pkg_type(raw: &RawFinding, _name: &str) -> String {
    if raw.engine == ENGINE_OSV { "osv".into() } else { String::new() }
}

#[derive(Default, Debug)]
pub struct ReconcileStats {
    pub total: i64,
    pub new: i64,
    pub resolved: i64,
    pub verified: i64,
    pub reopened: i64,
    /// Open findings whose reporting engine produced no complete report in this
    /// scan. They stay open: silence from an engine that did not run proves
    /// nothing. `carried_engines` names those engines for the run note.
    pub carried_over: i64,
    pub carried_engines: Vec<String>,
}

/// Return only syntactically valid, strictly comparable fix versions that the
/// installed version satisfies. An empty result means that verification is not
/// proven: this includes missing/malformed installed versions, empty or
/// placeholder-only fix lists, malformed candidates and unsatisfied fixes. Fix
/// candidates are validated ecosystem-aware (`is_fix_version`), so a RubyGems
/// four-segment fix (`3.0.1.1`) can verify while malformed values fail closed.
fn strict_satisfied_fixes(ecosystem: &str, installed: Option<&str>, fixes: &[String]) -> Vec<String> {
    let Some(installed) = installed.filter(|v| !v.is_empty()) else {
        return Vec::new();
    };
    if crate::version::derive_version_flags_strict(ecosystem, Some(installed), fixes).1 != Some(true) {
        return Vec::new();
    }
    fixes
        .iter()
        .filter(|raw| {
            let candidate = raw.trim();
            !candidate.is_empty()
                && candidate != "*"
                && crate::version::is_fix_version(ecosystem, candidate)
                && crate::version::compare_version_like(installed, candidate)
                    .is_some_and(|ordering| ordering != std::cmp::Ordering::Less)
        })
        .cloned()
        .collect()
}

/// Apply scan results to the findings table:
/// - new findings become `open`;
/// - existing open/in-progress findings are kept;
/// - existing `resolved` **and** `verified` findings that are still reported
///   are always reopened — presence and `fix_state == "fixed"` are not
///   verification evidence;
/// - findings absent from this scan are closed **only when the engine that
///   reported them ran to completion in this scan** (`ran_complete`). Closed
///   means `resolved`, or `verified` when the installed version strictly
///   satisfies a recorded, valid fix version. When that engine errored, was
///   skipped, is disabled or is not installed, its silence is not evidence:
///   the finding stays `open` and is counted in `carried_over`.
pub fn reconcile_findings(db: &Db, project_id: &str, run_id: &str, correlated: &[Correlated], ran_complete: &[&str]) -> Result<ReconcileStats> {
    let mut stats = ReconcileStats::default();
    let ts = now();
    let mut cve_ids_touched: Vec<String> = Vec::new();
    let mut new_finding_ids: Vec<String> = Vec::new();
    // Master gate for ALL asset notifications (asset_hit AND asset_critical).
    // `notify_asset_hits` is the new key; until the UI writes it, the legacy
    // `notify_critical_asset_hits` value keeps working (read-time fallback).
    let notify_asset = db.setting_bool_fallback("notify_asset_hits", "notify_critical_asset_hits", true);
    db.tx(|tx| {
        let existing: Vec<(String, String, String, String, String, String, String)> = tx
            .prepare("SELECT id, component_id, vuln_id, engine, status, COALESCE(cve_id,''), vuln_id FROM findings WHERE project_id = ?1")?
            .query_map(params![project_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut kept: Vec<String> = Vec::new();
        for cor in correlated {
            let raw = &cor.raw;
            let (sev, score, epss, kev) = refine_severity(tx, raw);
            let fix_state = raw.fix_state.clone().or_else(|| Some(if raw.fixed_versions.is_empty() { "no-fix".into() } else { "fixed".into() }));
            let fix_json = to_json(&raw.fixed_versions);
            let canon_cve = raw.primary_cve();
            let existing_row = existing.iter().find(|(_, cid, vid, _eng, _, cve,col_vid)| {
                cid == &cor.component_id && (
                    (canon_cve.is_some() && (cve.as_str() == canon_cve.as_deref().unwrap_or("") || col_vid == canon_cve.as_deref().unwrap_or("")))
                    || vid == &raw.vuln_id || col_vid == &raw.vuln_id
                )
            });
            let title_snip = raw.title.clone().or_else(|| raw.description.clone()).map(|s| s.chars().take(240).collect::<String>());
            // enrich the advisory store with what the scanner told us (CVEs and GHSA/OSV ids alike)
            let record_id = raw.primary_cve().or_else(|| {
                let v = raw.vuln_id.as_str();
                if v.starts_with("GHSA-") || v.starts_with("OSV-") || v.starts_with("PYSEC-") || v.starts_with("RUSTSEC-") || v.starts_with("MAL-") || v.starts_with("GO-") || v.starts_with("SNYK-") { Some(v.to_string()) } else { None }
            });
            if let Some(cve) = record_id {
                if !cve_ids_touched.contains(&cve) { cve_ids_touched.push(cve.clone()); }
                let existing_cve = crate::cve::get_cve_conn(tx, &cve)?;
                let is_osv = raw.engine == ENGINE_OSV || cve.starts_with("GHSA-") || cve.starts_with("OSV-") || cve.starts_with("MAL-") || cve.starts_with("PYSEC-") || cve.starts_with("RUSTSEC-");
                let inc = Cve {
                    id: cve.clone(),
                    title: existing_cve.as_ref().and_then(|c| c.title.clone()).or(title_snip.clone()),
                    summary: existing_cve.as_ref().and_then(|c| c.summary.clone()).or_else(|| raw.description.clone()),
                    technical_details: existing_cve.as_ref().and_then(|c| c.technical_details.clone()).or_else(|| raw.description.clone()),
                    severity: if sev != "unknown" { sev.clone() } else { "unknown".into() },
                    cvss31_score: score, epss_score: epss, has_exploit: kev,
                    // Welle 3: for osv-scanner findings the complete OSV record
                    // was already stored by ingest_osv_output (upsert_osv_cve
                    // applies the refresh/staleness policy). Unioning the
                    // package-narrowed scanner view here would only re-add
                    // branches the source dropped when the scanner's local DB
                    // lags behind the feed sync. Other engines keep the union.
                    fix_versions: if raw.engine == ENGINE_OSV { Vec::new() } else { raw.fixed_versions.clone() },
                    local_match: true, osv_synced: is_osv, created_at: ts.clone(), updated_at: ts.clone(),
                    ..Default::default()
                };
                let mut merged = existing_cve.unwrap_or_else(|| Cve { id: cve.clone(), created_at: ts.clone(), updated_at: ts.clone(), ..Default::default() });
                merge_cve(&mut merged, &inc);
                merged.local_match = true;
                crate::cve::write_cve(tx, &merged)?;
            }
            match existing_row {
                None => {
                    let id = new_id();
                    tx.execute(
                        "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, score, epss, kev, status, fix_versions, fix_state, matched_rule, aliases, first_seen, last_seen, status_changed_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'open',?11,?12,?13,?14,?15,?15,?15)",
                        params![id, project_id, cor.component_id, raw.vuln_id, raw.primary_cve(), raw.engine, sev, score, epss, kev as i64, fix_json, fix_state, raw.matched_rule, to_json(&finding_aliases(raw)), ts],
                    )?;
                    // Diana#10: the UI titles this action "Detected by scan" — the detail must
                    // not repeat "Detected", only name scanner + severity. D1: chained
                    // through log_event like every other engine event; no audit
                    // snapshot, matching the pre-D1 detected behaviour.
                    crate::findings::log_event(tx, &id, "detected", &format!("{} · severity {}", raw.engine, sev), "engine")?;
                    new_finding_ids.push(id.clone());
                    stats.new += 1;
                    if kev || sev == "critical" || sev == "high" {
                        // Honest labelling: only KEV or critical severity is a
                        // "critical asset hit"; a plain high finding is an
                        // asset_hit (same notification family, milder label).
                        let kind = if kev || sev == "critical" { crate::feed::NotifyKind::AssetCritical.as_str() } else { crate::feed::NotifyKind::AssetHit.as_str() };
                        let proj = tx.query_row("SELECT name FROM projects WHERE id = ?1", params![project_id], |r| r.get::<_, String>(0)).unwrap_or_default();
                        let comp = tx.query_row("SELECT name || ' ' || COALESCE(version,'') FROM components WHERE id = ?1", params![cor.component_id], |r| r.get::<_, String>(0)).unwrap_or_default();
                        let link = raw.primary_cve().map(|c| format!("/cves/{c}")).unwrap_or_else(|| format!("/assets/{project_id}"));
                        let cve_lab = raw.primary_cve().unwrap_or_else(|| raw.vuln_id.clone());
                        let recent: i64 = tx.query_row("SELECT COUNT(*) FROM notifications WHERE kind = ?1 AND cve_id = ?2 AND title = ?3", params![kind, raw.primary_cve(), format!("{cve_lab} — {sev} in {proj}")], |r| r.get(0))?;
                        if recent == 0 && notify_asset {
                            let fields = crate::feed::NotificationFields {
                                project_id: Some(project_id.to_string()),
                                project_name: Some(proj.clone()),
                                engine: Some(raw.engine.clone()),
                                vuln_id: Some(raw.vuln_id.clone()),
                                counts: Some(serde_json::json!({"findings": 1, "components": 1})),
                                ok: Some(true),
                            };
                            let counts = fields.counts.as_ref().map(|v| v.to_string());
                            let ok = fields.ok.map(|v| v as i64);
                            tx.execute("INSERT INTO notifications (kind, title, body, link, severity, cve_id, created_at, project_id, project_name, engine, vuln_id, counts, ok) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                                params![kind, format!("{cve_lab} — {sev} in {proj}"), format!("Affects {} · found by {}", comp.trim(), raw.engine), link, sev, raw.primary_cve(), ts, fields.project_id, fields.project_name, fields.engine, fields.vuln_id, counts, ok])?;
                        }
                    }
                }
                Some((fid, _, _, _, status, cve_id, row_vid)) => {
                    kept.push(fid.clone());
                    if status == "resolved" {
                        // A still-reported finding is presence evidence, never
                        // verification evidence. In particular, `fix_state =
                        // fixed` and a raw fix list cannot turn it back into
                        // `verified`; the existing resolved row is reopened.
                        tx.execute("UPDATE findings SET status = 'open', resolved_at = NULL, verified_at = NULL, resolved_in_scan = NULL, verified_in_scan = NULL, status_changed_at = ?2, last_seen = ?2, severity = ?3, score = COALESCE(?4, score) WHERE id = ?1", params![fid, ts, sev, score])?;
                        let detail = format!("Still present in scan by {}; a previously resolved finding was reopened because presence alone does not verify a fix", raw.engine);
                        crate::findings::log_event(tx, fid, "reopened", &detail, "engine")?;
                        crate::findings::audit_for_finding(tx, fid, "reopened", "engine", Some(&detail))?;
                        stats.reopened += 1;
                    } else if status == "verified" {
                        // D2: a verified finding that is reported again was
                        // not fixed after all — presence is evidence against
                        // the verification, exactly like a still-reported
                        // `resolved` finding. Reopen it; the next complete
                        // silent report must re-earn `verified`.
                        tx.execute("UPDATE findings SET status = 'open', resolved_at = NULL, verified_at = NULL, resolved_in_scan = NULL, verified_in_scan = NULL, status_changed_at = ?2, last_seen = ?2, severity = ?3, score = COALESCE(?4, score) WHERE id = ?1", params![fid, ts, sev, score])?;
                        let detail = format!("Still present in scan by {}; a previously verified finding was reopened because presence alone does not verify a fix", raw.engine);
                        crate::findings::log_event(tx, fid, "reopened", &detail, "engine")?;
                        crate::findings::audit_for_finding(tx, fid, "reopened", "engine", Some(&detail))?;
                        stats.reopened += 1;
                    } else if status != "ignored" {
                        // Union the new scan's alias set into the stored one:
                        // an engine may learn further identifiers for the same
                        // advisory between scans. Row identity (vuln_id, cve_id,
                        // engine) never changes here; the row's canonical id
                        // stays excluded from the alias set.
                        let row_canonical = if cve_id.is_empty() { row_vid.clone() } else { cve_id.clone() };
                        let mut merged_aliases = finding_aliases(raw);
                        merged_aliases.retain(|a| a != &row_canonical);
                        let stored: Vec<String> = json_vec(Some(tx.query_row("SELECT aliases FROM findings WHERE id = ?1", params![fid], |r| r.get::<_, String>(0)).unwrap_or_else(|_| "[]".into())));
                        for a in stored {
                            if a != row_canonical && !merged_aliases.contains(&a) { merged_aliases.push(a); }
                        }
                        tx.execute("UPDATE findings SET last_seen = ?2, severity = ?3, score = COALESCE(?4, score), fix_versions = ?5, fix_state = ?6, matched_rule = COALESCE(?7, matched_rule), aliases = ?8 WHERE id = ?1", params![fid, ts, sev, score, fix_json, fix_state, raw.matched_rule, to_json(&merged_aliases)])?;
                    }
                    let _ = cve_id;
                }
            }
        }
        let _ = kept;
        // Findings not reported in this scan
        let present: Vec<(String, String)> = correlated.iter().map(|c| (c.component_id.clone(), c.raw.primary_cve().unwrap_or_else(|| c.raw.vuln_id.clone()))).collect();
        for (fid, cid, _vid, eng, status, cve_id, raw_vid) in &existing {
            if present.iter().any(|(c, canon)| c == cid && (canon == raw_vid || (!cve_id.is_empty() && canon == cve_id))) { continue; }
            // Thread #16: `resolved` means "fixed but not verified". A complete
            // report that no longer mentions it must be able to promote it to
            // `verified` when the installed version satisfies a recorded fix —
            // otherwise `resolved` was a dead end and old findings never healed.
            // Any other state (`ignored` and beyond) is terminal and stays
            // untouched; an incomplete engine leaves a resolved finding exactly
            // as it is instead of counting it as carried over (it is already
            // closed — its verification simply waits for a complete report).
            if status == "resolved" && !ran_complete.contains(&eng.as_str()) { continue; }
            if status != "open" && status != "in_progress" && status != "resolved" { continue; }
            if !ran_complete.contains(&eng.as_str()) {
                // The engine that reported this finding produced no complete
                // report in this scan, so its silence cannot close anything.
                // The explaining event is written once per finding; the
                // per-scan count rides on the run note instead of growing
                // `finding_events` with every rescan.
                let already: i64 = tx.query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = ?1 AND action = 'carried_over'", params![fid], |r| r.get(0))?;
                if already == 0 {
                    let detail = format!("Kept open by scan {run_id}: {eng} did not run to completion in this scan. A finding is closed only when the engine that reported it ran and stayed silent — an engine that errored, was skipped, is disabled or is not installed proves nothing");
                    crate::findings::log_event(tx, fid, "carried_over", &detail, "engine")?;
                    crate::findings::audit_for_finding(tx, fid, "carried_over", "engine", Some(&detail))?;
                }
                stats.carried_over += 1;
                if !stats.carried_engines.contains(eng) { stats.carried_engines.push(eng.clone()); }
                continue;
            }
            // The engine that reported the finding ran and no longer reports it.
            let comp_version: Option<String> = tx.query_row("SELECT version FROM components WHERE id = ?1", params![cid], |r| r.get(0)).ok().flatten();
            let comp_eco: String = tx.query_row("SELECT COALESCE(ecosystem, '') FROM components WHERE id = ?1", params![cid], |r| r.get::<_, String>(0)).unwrap_or_default();
            let fixes: Vec<String> = json_vec(tx.query_row("SELECT fix_versions FROM findings WHERE id = ?1", params![fid], |r| r.get(0))?);
            let satisfied = strict_satisfied_fixes(&comp_eco, comp_version.as_deref(), &fixes);
            if !satisfied.is_empty() {
                // Diana#9 + F6: never format an Option with {:?} into
                // user-visible event text (it prints Some("7.29.17")); and the
                // verification end event carries the scan reference.
                let installed = comp_version.as_deref().unwrap_or("unknown");
                let detail = format!("No longer reported by {eng} after rescan · installed version {installed} satisfies fix {} · scan {run_id}", satisfied.join(" / "));
                // COALESCE keeps the original resolution stamps when an already
                // `resolved` finding is promoted (thread #16): resolving and
                // verifying are two different moments, and the CSV export plus
                // the scan-diff fallback read these columns. For an `open`
                // finding both are NULL, so this is unchanged from before.
                tx.execute("UPDATE findings SET status = 'verified', resolved_at = COALESCE(resolved_at, ?2), verified_at = ?2, resolved_in_scan = COALESCE(resolved_in_scan, ?3), verified_in_scan = ?3, status_changed_at = ?2 WHERE id = ?1", params![fid, ts, run_id])?;
                crate::findings::log_event(tx, fid, "verified", &detail, "engine")?;
                crate::findings::audit_for_finding(tx, fid, "verified", "engine", Some(&detail))?;
                // Evidence is captured separately (capture_after) from the recorded "before" state.
                stats.verified += 1;
                stats.resolved += 1;
            } else if status == "resolved" {
                // Already closed without verification and still no recorded fix
                // satisfied by the installed version: leave it exactly as it is.
                // No new event and no new resolved count on every rescan — the
                // finding waits for a report that proves a fix, nothing more.
                continue;
            } else {
                // Diana#9: same clean formatting — no {:?} on the Option.
                let installed = comp_version.as_deref().unwrap_or("unknown");
                let detail = format!("No longer reported by {eng} after rescan. Installed version {installed} satisfies no recorded fix version — verification needs a rescan that confirms a fix version from the vendor.");
                // Not independently verifiable: keep it as resolved but clearly unverified.
                tx.execute("UPDATE findings SET status = 'resolved', resolved_at = COALESCE(resolved_at, ?2), verified_at = NULL, verified_in_scan = NULL, resolved_in_scan = ?3, status_changed_at = ?2 WHERE id = ?1", params![fid, ts, run_id])?;
                crate::findings::log_event(tx, fid, "resolved", &detail, "engine")?;
                crate::findings::audit_for_finding(tx, fid, "resolved", "engine", Some(&detail))?;
                stats.resolved += 1;
            }
        }
        // background correlation of existing feed items with the new findings
        for cve in &cve_ids_touched {
            let _ = attach_assets_to_existing_feed(tx, cve);
        }
        stats.total = tx.query_row("SELECT COUNT(*) FROM findings WHERE project_id = ?1 AND status IN ('open','in_progress')", params![project_id], |r| r.get(0))?;
        let _ = parse_dt;
        Ok(())
    })?;
    // Capture the "before" state of freshly detected findings so a later fix/rescan
    // can prove the change; then record the "after" state for findings being verified.
    for fid in &new_finding_ids {
        if let Ok(Some(f)) = crate::findings::get_finding(db, fid) { crate::evidence::capture_before(db, &f); }
    }
    let _ = crate::evidence::capture_after(db, project_id, run_id);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::projects::{create_project, NewProject};
    use serde_json::json;

    /// Disable every external scanner engine so the pipeline is fully local and
    /// deterministic (the own trace-engine fallback needs no tools).
    fn disable_engines(db: &Db) {
        db.set_setting("engines", &json!({"syft": false, "osv": false, "grype": false, "trivy": false})).unwrap();
    }

    fn project(db: &Db, req: &NewProject) -> Project {
        disable_engines(db);
        create_project(db, req).unwrap()
    }

    #[test]
    fn network_policy_is_fail_closed_and_capability_scoped() {
        let db = Db::open_in_memory().unwrap();
        db.lock().execute("UPDATE sources SET enabled = 1 WHERE id = 'osv'", []).unwrap();
        let policy = ScanNetworkPolicy::new(&db, true);
        assert!(policy.general());
        assert!(policy.osv());

        // OSV-only settings must not disable Git/image/Grype/Trivy paths.
        db.set_setting("osv_offline", &json!(true)).unwrap();
        assert!(policy.general());
        assert!(!policy.osv());
        db.set_setting("osv_offline", &json!(false)).unwrap();
        db.lock().execute("UPDATE sources SET enabled = 0 WHERE id = 'osv'", []).unwrap();
        assert!(policy.general());
        assert!(!policy.osv());

        // Explicit offline is never upgraded by settings.
        let offline = ScanNetworkPolicy::new(&db, false);
        assert!(!offline.general());
        assert!(!offline.osv());

        // Pause and missing/invalid gates fail closed globally.
        db.set_setting("service_paused", &json!(true)).unwrap();
        assert!(!policy.general());
        assert!(!policy.osv());
        db.set_setting("service_paused", &json!("not-a-boolean")).unwrap();
        assert!(!policy.general());
        db.lock().execute("DELETE FROM settings WHERE key = 'service_paused'", []).unwrap();
        assert!(!policy.general());

        // OSV also fails closed when its own setting is missing/malformed.
        db.set_setting("service_paused", &json!(false)).unwrap();
        db.lock().execute("UPDATE sources SET enabled = 1 WHERE id = 'osv'", []).unwrap();
        db.lock().execute("DELETE FROM settings WHERE key = 'osv_offline'", []).unwrap();
        assert!(policy.general());
        assert!(!policy.osv());
        db.set_setting("osv_offline", &json!("not-a-boolean")).unwrap();
        assert!(!policy.osv());
    }

    #[test]
    fn entry_point_request_uses_the_global_pause_policy() {
        let db = Db::open_in_memory().unwrap();
        let direct = ScanRequest { trigger: "verify".into(), use_network: true };
        assert!(ScanRequest::for_entry_point(&db, "cli").use_network);
        assert!(direct.effective_for_db(&db).use_network);
        db.set_setting("service_paused", &json!(true)).unwrap();
        assert!(!ScanRequest::for_entry_point(&db, "cli").use_network);
        assert!(!direct.effective_for_db(&db).use_network, "direct callers must not bypass pause either");
        let explicit_offline = ScanRequest { trigger: "verify".into(), use_network: false };
        assert!(!explicit_offline.effective_for_db(&db).use_network);
    }

    /// S16: the manifest fallback carries licenses into the built SBOM — npm
    /// from the package-lock `license` fields, cargo from the tree's Cargo.toml
    /// `[package] license`. A package without any license source stays without
    /// one. This is the only path the repo project's scans take (syft loses
    /// the coverage check), so it decides whether the license column fills.
    #[test]
    fn build_manual_sbom_carries_licenses_from_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let write = |rel: &str, content: &str| {
            let p = dir.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
        };
        write("Cargo.toml", "[workspace]\nmembers = [\"app\"]\n");
        write("Cargo.lock", "[[package]]\nname = \"libc\"\nversion = \"0.2.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n");
        write("app/Cargo.toml", "[package]\nname = \"app\"\nversion = \"0.1.0\"\nlicense = \"MIT OR Apache-2.0\"\n");
        write("package-lock.json", r#"{"name":"demo","lockfileVersion":3,"packages":{
            "":{"name":"demo"},
            "node_modules/express":{"version":"4.17.1","license":"MIT"},
            "node_modules/left-pad":{"version":"1.3.0"}}}"#);
        let db = Db::open_in_memory().unwrap();
        let p = project(&db, &NewProject {
            name: "lic".into(), source_type: "local".into(),
            local_path: Some(dir.path().to_string_lossy().to_string()), ..Default::default()
        });
        let manifests = find_manifests(dir.path());
        assert!(manifests.len() >= 2, "lockfiles are the manifests here");
        let (doc, _count, _e, blocked) = build_manual_sbom(&db, &p, dir.path(), &manifests).unwrap();
        // app/Cargo.toml pins no dependency versions — reported as skipped,
        // exactly like the recorded "skipped: core/Cargo.toml" engine detail.
        assert_eq!(blocked, vec!["app/Cargo.toml".to_string()]);
        let parsed = sbom::parse_sbom(&doc, &p.id).unwrap();
        let by = |n: &str| parsed.components.iter().find(|c| c.name == n).unwrap();
        assert_eq!(by("express").license.as_deref(), Some("MIT"), "npm lockfile license flows through");
        assert_eq!(by("libc").license, None, "Cargo.lock crate without in-tree license source has no license — not invented");
        assert_eq!(by("left-pad").license, None, "npm package without license field stays unknown");
        assert!(!parsed.components.iter().any(|c| c.name == "app"), "the skipped member itself is not inventoried");
    }

    async fn run_status(db: &Db, project_id: &str) -> (String, Option<String>) {
        let c = db.lock();
        c.query_row(
            "SELECT status, error FROM scan_runs WHERE project_id = ?1 ORDER BY started_at DESC LIMIT 1",
            params![project_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
        )
        .unwrap()
    }

    // --- SBOM import (CycloneDX/SPDX, valid and broken) -------------------

    #[tokio::test]
    async fn sbom_import_broken_json_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let sbom = dir.path().join("broken.cdx.json");
        std::fs::write(&sbom, "{ this is definitely not json").unwrap();
        let p = project(&db, &NewProject {
            name: "broken".into(), source_type: "sbom".into(),
            local_path: Some(sbom.to_string_lossy().to_string()), ..Default::default()
        });
        let err = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("not valid JSON"), "unexpected error: {msg}");
        let (status, error) = run_status(&db, &p.id).await;
        assert_eq!(status, "failed");
        assert!(error.unwrap_or_default().contains("not valid JSON"));
    }

    #[tokio::test]
    async fn sbom_import_valid_but_contentless_cyclonedx_is_an_empty_scan() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let sbom = dir.path().join("empty.cdx.json");
        // valid CycloneDX document without a single component
        std::fs::write(&sbom, json!({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1}).to_string()).unwrap();
        let p = project(&db, &NewProject {
            name: "empty".into(), source_type: "sbom".into(),
            local_path: Some(sbom.to_string_lossy().to_string()), ..Default::default()
        });
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "ok");
        assert_eq!(run.components, 0);
        assert_eq!(run.findings_total, 0);
        assert!(run.error.is_none());
    }

    #[tokio::test]
    async fn sbom_import_spdx_json_imports_packages() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let sbom = dir.path().join("doc.spdx.json");
        std::fs::write(&sbom, json!({
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "packages": [
                {"name": "lodash", "versionInfo": "4.17.20", "SPDXID": "SPDXRef-a",
                 "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.20"}]},
                {"name": "no-purl-pkg", "versionInfo": "1.0.0", "SPDXID": "SPDXRef-b"}
            ]
        }).to_string()).unwrap();
        let p = project(&db, &NewProject {
            name: "spdx".into(), source_type: "sbom".into(),
            local_path: Some(sbom.to_string_lossy().to_string()), ..Default::default()
        });
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "ok");
        assert_eq!(run.components, 2, "SPDX packages must be imported");
    }

    #[tokio::test]
    async fn sbom_import_xml_is_rejected_with_a_clear_error() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let sbom = dir.path().join("doc.xml");
        std::fs::write(&sbom, "<?xml version=\"1.0\"?><bom xmlns=\"http://cyclonedx.org/schema/bom/1.5\"></bom>").unwrap();
        let p = project(&db, &NewProject {
            name: "xml".into(), source_type: "sbom".into(),
            local_path: Some(sbom.to_string_lossy().to_string()), ..Default::default()
        });
        let err = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap_err();
        assert!(format!("{err:#}").contains("XML SBOMs are not supported"));
        assert_eq!(run_status(&db, &p.id).await.0, "failed");
    }

    // --- local path --------------------------------------------------------

    /// M-01 regression (mirrors the audit repro): a project containing a
    /// symlink to a directory outside — and a symlink to a single manifest
    /// file outside — must have neither of them inventoried. The outside
    /// lockfile stays untouched; only the project's own manifests are found.
    #[test]
    fn find_manifests_never_follows_symlinks() {
        let outside = tempfile::tempdir().unwrap();
        let outside_dir = outside.path().join("elsewhere");
        std::fs::create_dir_all(&outside_dir).unwrap();
        let outside_lock = outside_dir.join("package-lock.json");
        const OUTSIDE_CONTENT: &str = r#"{"name":"outside","lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0"}}}"#;
        std::fs::write(&outside_lock, OUTSIDE_CONTENT).unwrap();
        let outside_req = outside.path().join("requirements.txt");
        std::fs::write(&outside_req, "flask==2.3.2\n").unwrap();

        let project_dir = tempfile::tempdir().unwrap();
        std::fs::write(project_dir.path().join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_dir, project_dir.path().join("escape")).unwrap();
            std::os::unix::fs::symlink(&outside_req, project_dir.path().join("requirements.txt")).unwrap();
        }

        let found = find_manifests(project_dir.path());
        assert!(found.iter().any(|p| p.file_name().and_then(|f| f.to_str()) == Some("package-lock.json") && p.starts_with(project_dir.path())), "the project's own lockfile must be inventoried: {found:?}");
        assert!(found.iter().all(|p| !p.starts_with(outside.path())), "no manifest outside the project folder may be inventoried: {found:?}");
        #[cfg(unix)]
        {
            assert!(found.iter().all(|p| p.components().all(|c| c.as_os_str() != "escape")), "the symlinked directory must not be walked into: {found:?}");
            assert!(!found.iter().any(|p| p.file_name().and_then(|f| f.to_str()) == Some("requirements.txt")), "the symlinked manifest file must not be inventoried: {found:?}");
            // and the outside files are byte-identical after the walk
            assert_eq!(std::fs::read_to_string(&outside_lock).unwrap(), OUTSIDE_CONTENT);
            assert_eq!(std::fs::read_to_string(&outside_req).unwrap(), "flask==2.3.2\n");
        }
    }

    /// The direct flag for cargo components is derived from the workspace
    /// manifests: declared crates flip to direct, undeclared ones, first-party
    /// members and other ecosystems stay untouched. When the lockfile records
    /// several versions of a declared crate, only the member-pinned version is
    /// direct.
    #[test]
    fn apply_cargo_direct_flags_uses_manifests_as_source_of_truth() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"first-party\"\n\n[dependencies]\nserde = \"1\"\n\n[dev-dependencies]\ntempfile = \"3\"\n").unwrap();
        std::fs::write(dir.path().join("Cargo.lock"), "[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.99\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"first-party\"\nversion = \"0.1.0\"\ndependencies = [\n \"serde 1.0.100\",\n]\n").unwrap();
        let comp = |name: &str, version: &str, eco: &str| Component { id: format!("{name}@{version}"), name: name.into(), version: Some(version.into()), ecosystem: eco.into(), purl: Some(format!("pkg:{eco}/{name}@{version}")), ..Default::default() };
        let mut comps = vec![
            comp("serde", "1.0.100", "cargo"),
            comp("serde", "1.0.99", "cargo"),
            comp("undeclared-crate", "1.0.0", "cargo"),
            comp("first-party", "0.1.0", "cargo"),
            comp("lodash", "4.17.20", "npm"),
        ];
        apply_cargo_direct_flags(&mut comps, dir.path(), &crate::exclude::Excludes::default());
        assert!(comps[0].direct, "the member-pinned version must be direct");
        assert!(!comps[1].direct, "a second, transitively locked version of the same crate stays indirect");
        assert!(!comps[2].direct, "undeclared crate must stay indirect");
        assert!(!comps[3].direct, "first-party member must never be marked");
        assert!(!comps[4].direct, "other ecosystems must be untouched");

        // No manifests in the tree: nothing changes, nothing panics.
        let empty = tempfile::tempdir().unwrap();
        let mut comps2 = vec![comp("serde", "1.0.100", "cargo")];
        apply_cargo_direct_flags(&mut comps2, empty.path(), &crate::exclude::Excludes::default());
        assert!(!comps2[0].direct);
    }

    #[tokio::test]
    async fn local_scan_on_vanished_path_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        let p = project(&db, &NewProject {
            name: "gone".into(), source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()), ..Default::default()
        });
        // the path disappears between project creation and the scan
        std::fs::remove_dir_all(&root).unwrap();
        let err = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap_err();
        assert!(format!("{err:#}").contains("Path no longer exists"), "unexpected error: {err:#}");
        assert_eq!(run_status(&db, &p.id).await.0, "failed");
        // no partial inventory was recorded
        assert_eq!(crate::projects::count_components(&db.lock(), &p.id).unwrap(), 0);
    }

    #[tokio::test]
    async fn local_scan_records_components_from_lockfile_without_external_tools() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}"#).unwrap();
        let p = project(&db, &NewProject {
            name: "app".into(), source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()), ..Default::default()
        });
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "ok");
        assert_eq!(run.components, 1, "the lockfile dependency must be inventoried");
        assert_eq!(run.findings_total, 0);
    }

    /// WP4: a project tree with a package-lock.json AND a standalone
    /// CycloneDX SBOM under an excluded directory inventories neither of them,
    /// while the root inventory (lockfile + root-level standalone SBOM) stays
    /// complete. Both discovery walkers enforce the same patterns.
    #[tokio::test]
    async fn exclude_patterns_remove_excluded_trees_from_the_inventory() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(root.join("examples")).unwrap();
        std::fs::write(root.join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}"#).unwrap();
        std::fs::write(root.join("root.cdx.json"), r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"root-extra","version":"1.0.0"}]}"#).unwrap();
        std::fs::write(root.join("examples/package-lock.json"), r#"{"name":"vuln-app","lockfileVersion":3,"packages":{"":{"name":"vuln-app"},"node_modules/elliptic":{"version":"6.5.4"}}}"#).unwrap();
        std::fs::write(root.join("examples/sample.cdx.json"), r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"sbom-evil","version":"1.0.0"}]}"#).unwrap();
        let p = project(&db, &NewProject {
            name: "scoped".into(), source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()),
            exclude_patterns: vec!["examples".into()],
            ..Default::default()
        });
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "ok");
        let names = inventory_names(&db, &p.id);
        assert!(names.contains(&"lodash".to_string()), "root lockfile inventoried: {names:?}");
        assert!(names.contains(&"root-extra".to_string()), "root standalone SBOM ingested: {names:?}");
        for evil in ["elliptic", "sbom-evil"] {
            assert!(!names.contains(&evil.to_string()), "{evil} lives under the excluded dir and must not be inventoried: {names:?}");
        assert!(!names.contains(&"vuln-app".to_string()), "the examples lockfile root package is not a dependency and is never inventoried");
        }
        // and the reverse: clearing the patterns brings the excluded tree back
        crate::projects::update_project(&db, &p.id, None, None, None, None, None, Some(vec![])).unwrap();
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "ok");
        let names = inventory_names(&db, &p.id);
        for expected in ["lodash", "root-extra", "elliptic", "sbom-evil"] {
            assert!(names.contains(&expected.to_string()), "{expected} must be back after the pattern was removed: {names:?}");
        }
    }

    /// WP4: rescanning under (changing) exclude patterns is deterministic —
    /// the same patterns always produce the same inventory, and component ids
    /// stay stable across rescans so findings stay attached.
    #[tokio::test]
    async fn rescan_with_exclude_patterns_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(root.join("examples")).unwrap();
        std::fs::write(root.join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}"#).unwrap();
        std::fs::write(root.join("examples/package-lock.json"), r#"{"name":"vuln-app","lockfileVersion":3,"packages":{"":{"name":"vuln-app"},"node_modules/elliptic":{"version":"6.5.4"}}}"#).unwrap();
        let p = project(&db, &NewProject {
            name: "scoped".into(), source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()),
            exclude_patterns: vec!["examples".into()],
            ..Default::default()
        });
        let req = ScanRequest { trigger: "test".into(), use_network: false };
        let first = run_scan(&db, &p.id, &req).await.unwrap();
        let ids_first = inventory_ids(&db, &p.id);
        let names_first = inventory_names(&db, &p.id);
        let second = run_scan(&db, &p.id, &req).await.unwrap();
        assert_eq!(first.components, second.components, "same patterns, same inventory size");
        assert_eq!(ids_first, inventory_ids(&db, &p.id), "component ids are stable across rescans (findings stay attached)");
        // widening the scope to `**` inventories nothing and does not corrupt state;
        // narrowing back restores exactly the first inventory. (Ids are only
        // stable while a component row survives: `**` removes the row, so the
        // restored component gets a fresh id — names and counts stay equal.)
        crate::projects::update_project(&db, &p.id, None, None, None, None, None, Some(vec!["**".into()])).unwrap();
        let run = run_scan(&db, &p.id, &req).await.unwrap();
        assert_eq!(run.status, "ok");
        assert_eq!(run.components, 0, "** excludes everything");
        crate::projects::update_project(&db, &p.id, None, None, None, None, None, Some(vec!["examples".into()])).unwrap();
        let run = run_scan(&db, &p.id, &req).await.unwrap();
        assert_eq!(run.components, first.components, "back to the same deterministic inventory");
        assert_eq!(inventory_names(&db, &p.id), names_first);
    }

    fn inventory_names(db: &Db, project_id: &str) -> Vec<String> {
        let c = db.lock();
        let sql = format!("{} WHERE c.project_id = ?1", crate::projects::COMPONENT_SELECT);
        let comps: Vec<Component> = c.prepare(&sql).unwrap().query_map(params![project_id], crate::projects::component_from_row).unwrap()
            .collect::<rusqlite::Result<Vec<Component>>>().unwrap();
        comps.into_iter().map(|c| c.name).collect()
    }

    fn inventory_ids(db: &Db, project_id: &str) -> Vec<String> {
        let c = db.lock();
        let sql = format!("{} WHERE c.project_id = ?1 ORDER BY c.name", crate::projects::COMPONENT_SELECT);
        let comps: Vec<Component> = c.prepare(&sql).unwrap().query_map(params![project_id], crate::projects::component_from_row).unwrap()
            .collect::<rusqlite::Result<Vec<Component>>>().unwrap();
        comps.into_iter().map(|c| c.id).collect()
    }


    // --- container image ---------------------------------------------------

    #[tokio::test]
    async fn image_scan_without_syft_fails_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        // image reference without a tag must reach the same clean error path
        let p = project(&db, &NewProject {
            name: "img".into(), source_type: "image".into(), source_uri: Some("nginx".into()), ..Default::default()
        });
        let err = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("Syft"), "unexpected error: {msg}");
        assert_eq!(run_status(&db, &p.id).await.0, "failed");
    }

    // --- git URLs ----------------------------------------------------------

    #[test]
    fn resolve_source_path_never_panics_on_odd_git_urls() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        for url in ["https://github.com/", "https://github.com", "git@github.com:org/repo.git", "", "/", "https://"] {
            // Create/Update intentionally reject malformed, empty and local
            // Git sources. These values represent legacy database rows, so
            // construct the project directly to test the resolver itself.
            let p = Project {
                id: new_id(),
                name: format!("g{url}"),
                source_type: "git".into(),
                source_uri: Some(url.into()),
                ..Default::default()
            };
            let target = resolve_source_path(&db, &p).unwrap();
            let target = target.parent().unwrap().join(target.file_name().unwrap());
            assert!(target.starts_with(cache_dir(&db).unwrap().join("git")), "target {target:?} must stay in the git cache");
        }
    }

    // --- advisory branch-list consolidation (Welle 3) ----------------------

    /// The OSV record behind an osv-scanner finding is already stored by
    /// `ingest_osv_output` (via `upsert_osv_cve`, with the refresh/freshness
    /// policy). The reconcile merge must not union the scanner's package-
    /// narrowed view back in: with a fresh scanner it is a subset (no-op), but
    /// with a STALE scanner DB it would re-add branches the source dropped
    /// (evidence: CVE-2026-39365 kept the dead 6.4.2 branch). Other engines
    /// keep the union — their fix lists are cross-source enrichment.
    #[test]
    fn reconcile_ignores_osv_engine_fix_list_but_other_engines_still_union() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let ts = now();
        let (pid, cid) = {
            let c = db.lock();
            let pid = new_id();
            c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)", params![pid, "BranchList", ts, ts]).unwrap();
            let cid = new_id();
            c.execute("INSERT INTO components (id, project_id, name, version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![cid, pid, "vite", "5.4.21", ts, ts]).unwrap();
            (pid, cid)
        };
        // CVE row as the consolidated feed sync left it: source dropped 6.4.2.
        crate::cve::write_cve(&db.lock(), &Cve {
            id: "CVE-2026-39365".into(),
            severity: "medium".into(),
            fix_versions: vec!["6.4.4".into(), "6.4.6".into()],
            merged_ids: vec!["GHSA-4w7w-66w2-5vf9".into()],
            osv_synced: true,
            modified: Some("2026-12-17T10:00:00Z".into()),
            created_at: ts.clone(), updated_at: ts.clone(),
            ..Default::default()
        }).unwrap();
        drop(db.lock());
        let mk = |engine: &str, fixed: Vec<String>| Correlated {
            component_id: cid.clone(),
            raw: RawFinding {
                engine: engine.into(),
                vuln_id: "GHSA-4w7w-66w2-5vf9".into(),
                cve_id: Some("CVE-2026-39365".into()),
                severity: "medium".into(),
                fixed_versions: fixed,
                ..Default::default()
            },
        };
        // Stale osv-scanner view: only knows the dropped 6.4.2 branch.
        reconcile_findings(&db, &pid, &new_id(), &[mk(ENGINE_OSV, vec!["6.4.2".into()])], &[ENGINE_OSV]).unwrap();
        let fixes = crate::cve::get_cve(&db, "CVE-2026-39365").unwrap().unwrap().fix_versions;
        assert_eq!(fixes, vec!["6.4.4", "6.4.6"], "osv-scanner reconcile must not re-add the dropped branch");

        // A different engine stays a different source: its list still unions.
        reconcile_findings(&db, &pid, &new_id(), &[mk(ENGINE_TRIVY, vec!["9.9.9".into()])], &[ENGINE_TRIVY]).unwrap();
        let fixes = crate::cve::get_cve(&db, "CVE-2026-39365").unwrap().unwrap().fix_versions;
        assert_eq!(fixes, vec!["6.4.4", "6.4.6", "9.9.9"], "non-OSV engines keep the cross-source union");
    }

    // --- notification honesty (asset_hit vs asset_critical) ----------------

    /// Scan-side labelling: a plain `high` finding must notify as
    /// `asset_hit`, only KEV or `critical` as `asset_critical`. The title
    /// format "{cve} — {sev} in {proj}" stays identical for both kinds.
    /// With no `notify_asset_hits` key in the settings table the read-time
    /// fallback to the legacy `notify_critical_asset_hits` default (true)
    /// keeps both notifications enabled — this test also pins that migration
    /// behaviour for a fresh DB.
    #[test]
    fn reconcile_notifications_label_high_as_asset_hit_and_critical_as_asset_critical() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let ts = now();
        let (pid, cid_high, cid_crit) = {
            let c = db.lock();
            let pid = new_id();
            c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)", params![pid, "NotifyLab", ts, ts]).unwrap();
            let cid_high = new_id();
            c.execute("INSERT INTO components (id, project_id, name, version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![cid_high, pid, "libhigh", "1.0.0", ts, ts]).unwrap();
            let cid_crit = new_id();
            c.execute("INSERT INTO components (id, project_id, name, version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![cid_crit, pid, "libcrit", "2.0.0", ts, ts]).unwrap();
            (pid, cid_high, cid_crit)
        };
        let mk = |cid: String, cve: &str, sev: &str| Correlated {
            component_id: cid,
            raw: RawFinding { engine: "trace-engine".into(), vuln_id: cve.into(), cve_id: Some(cve.into()), severity: sev.into(), ..Default::default() },
        };
        let correlated = vec![
            mk(cid_high, "CVE-2026-9101", "high"),
            mk(cid_crit, "CVE-2026-9102", "critical"),
        ];
        let stats = reconcile_findings(&db, &pid, &new_id(), &correlated, &["trace-engine"]).unwrap();
        assert_eq!(stats.new, 2, "both findings must be inserted as new");
        let c = db.lock();
        let mut rows: Vec<(String, String)> = c.prepare("SELECT kind, title FROM notifications ORDER BY rowid").unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        rows.sort();
        assert_eq!(rows, vec![
            ("asset_critical".to_string(), "CVE-2026-9102 — critical in NotifyLab".to_string()),
            ("asset_hit".to_string(), "CVE-2026-9101 — high in NotifyLab".to_string()),
        ], "high must be asset_hit, critical must be asset_critical, title format unchanged");
    }

    /// Gate semantics for asset notifications: `notify_asset_hits` is the
    /// master gate for BOTH families (`asset_hit` and `asset_critical`).
    /// Until the UI writes the new key, the legacy
    /// `notify_critical_asset_hits` value keeps working (read-time fallback
    /// chain in `Db::setting_bool_fallback`).
    #[test]
    fn reconcile_notifications_respect_notify_asset_hits_gate_with_legacy_fallback() {
        let mk = |cid: String, cve: &str, sev: &str| Correlated {
            component_id: cid,
            raw: RawFinding { engine: "trace-engine".into(), vuln_id: cve.into(), cve_id: Some(cve.into()), severity: sev.into(), ..Default::default() },
        };
        // Fresh DB + one project with a high and a critical component.
        let seeded = |dir: &tempfile::TempDir| -> (Db, String, String, String) {
            let db = Db::open(&dir.path().join("t.db")).unwrap();
            let ts = now();
            let (pid, cid_high, cid_crit) = {
                let c = db.lock();
                let pid = new_id();
                c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)", params![pid, "GateLab", ts, ts]).unwrap();
                let cid_high = new_id();
                c.execute("INSERT INTO components (id, project_id, name, version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![cid_high, pid, "libhigh", "1.0.0", ts, ts]).unwrap();
                let cid_crit = new_id();
                c.execute("INSERT INTO components (id, project_id, name, version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![cid_crit, pid, "libcrit", "2.0.0", ts, ts]).unwrap();
                (pid, cid_high, cid_crit)
            };
            (db, pid, cid_high, cid_crit)
        };
        let kinds = |db: &Db| -> Vec<String> {
            let c = db.lock();
            let mut rows: Vec<String> = c.prepare("SELECT kind FROM notifications ORDER BY rowid").unwrap()
                .query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            rows.sort();
            rows
        };
        let correlated = |cid_high: &str, cid_crit: &str, suffix: &str| vec![
            mk(cid_high.to_string(), &format!("CVE-2026-93{suffix}1"), "high"),
            mk(cid_crit.to_string(), &format!("CVE-2026-93{suffix}2"), "critical"),
        ];

        // (1) New key OFF → no asset notifications at all (neither hit nor critical).
        {
            let dir = tempfile::tempdir().unwrap();
            let (db, pid, cid_high, cid_crit) = seeded(&dir);
            db.set_setting("notify_asset_hits", &Value::Bool(false)).unwrap();
            let stats = reconcile_findings(&db, &pid, &new_id(), &correlated(&cid_high, &cid_crit, "0"), &["trace-engine"]).unwrap();
            assert_eq!(stats.new, 2, "findings are still recorded when notifications are off");
            assert!(kinds(&db).is_empty(), "notify_asset_hits=false must silence asset_hit AND asset_critical");
        }
        // (2) New key ON → both families as before.
        {
            let dir = tempfile::tempdir().unwrap();
            let (db, pid, cid_high, cid_crit) = seeded(&dir);
            db.set_setting("notify_asset_hits", &Value::Bool(true)).unwrap();
            reconcile_findings(&db, &pid, &new_id(), &correlated(&cid_high, &cid_crit, "1"), &["trace-engine"]).unwrap();
            assert_eq!(kinds(&db), vec!["asset_critical".to_string(), "asset_hit".to_string()]);
        }
        // (3) Fallback: legacy key OFF, new key absent → silenced.
        {
            let dir = tempfile::tempdir().unwrap();
            let (db, pid, cid_high, cid_crit) = seeded(&dir);
            assert!(db.get_setting("notify_asset_hits").is_none(), "fresh DB must not pre-seed the new key (fallback must stay reachable)");
            db.set_setting("notify_critical_asset_hits", &Value::Bool(false)).unwrap();
            reconcile_findings(&db, &pid, &new_id(), &correlated(&cid_high, &cid_crit, "2"), &["trace-engine"]).unwrap();
            assert!(kinds(&db).is_empty(), "legacy notify_critical_asset_hits=false must keep gating while the new key is unwritten");
        }
        // (4) Fallback: new key absent, legacy key left at default true → both notifications.
        {
            let dir = tempfile::tempdir().unwrap();
            let (db, pid, cid_high, cid_crit) = seeded(&dir);
            reconcile_findings(&db, &pid, &new_id(), &correlated(&cid_high, &cid_crit, "3"), &["trace-engine"]).unwrap();
            assert_eq!(kinds(&db), vec!["asset_critical".to_string(), "asset_hit".to_string()], "fallback to legacy default must keep notifications on");
        }
    }

    // --- standalone SBOM files in the project tree (WP2) -------------------

    #[test]
    fn find_sbom_files_finds_cdx_and_spdx_and_never_follows_symlinks() {
        let outside = tempfile::tempdir().unwrap();
        let outside_sbom = outside.path().join("evil.cdx.json");
        std::fs::write(&outside_sbom, r#"{"bomFormat":"CycloneDX","components":[]}"#).unwrap();

        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("sbom.cdx.json"), r#"{"bomFormat":"CycloneDX"}"#).unwrap();
        std::fs::create_dir_all(root.path().join("sub")).unwrap();
        std::fs::write(root.path().join("sub/doc.spdx.json"), r#"{"spdxVersion":"SPDX-2.3"}"#).unwrap();
        // not a candidate by extension
        std::fs::write(root.path().join("config.json"), r#"{}"#).unwrap();
        // skipped directory
        std::fs::create_dir_all(root.path().join("node_modules")).unwrap();
        std::fs::write(root.path().join("node_modules/x.cdx.json"), r#"{}"#).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside_sbom, root.path().join("link.cdx.json")).unwrap();

        let found = find_sbom_files(root.path());
        let names: Vec<String> = found.iter().map(|p| relative_path_for_display(p, root.path())).collect();
        assert_eq!(names, vec!["sbom.cdx.json".to_string(), "sub/doc.spdx.json".to_string()], "only the project's own candidate files, sorted: {names:?}");
        #[cfg(unix)]
        assert!(found.iter().all(|p| !p.starts_with(outside.path())), "the symlinked SBOM must not be reported: {found:?}");
    }

    #[test]
    fn read_sbom_file_enforces_size_limit_and_symlink_guard() {
        let dir = tempfile::tempdir().unwrap();
        let ok = dir.path().join("ok.cdx.json");
        std::fs::write(&ok, r#"{"bomFormat":"CycloneDX"}"#).unwrap();
        assert!(read_sbom_file(&ok, 1024).is_ok());

        let big = dir.path().join("big.cdx.json");
        std::fs::write(&big, "x".repeat(64)).unwrap();
        let err = read_sbom_file(&big, 16).unwrap_err();
        assert!(err.contains("size limit"), "unexpected error: {err}");

        #[cfg(unix)]
        {
            let link = dir.path().join("link.cdx.json");
            std::os::unix::fs::symlink(&ok, &link).unwrap();
            let err = read_sbom_file(&link, 1024).unwrap_err();
            assert!(err.contains("symlink"), "unexpected error: {err}");
        }
    }

    /// The merge keeps lockfile identity, enriches missing fields, adds
    /// unknown packages with direct=false and a "… SBOM" found_by, and
    /// turns unparseable candidate files into warnings only.
    #[test]
    fn merge_standalone_sboms_dedups_by_identity_and_labels_new_components() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // the current inventory document: as built from the lockfiles
        let current = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[
            {"type":"library","name":"express","version":"4.17.1","purl":"pkg:npm/express@4.17.1",
             "properties":[{"name":"syft:package:foundBy","value":"npm package-lock.json parser"}]},
            {"type":"library","name":"minimist","version":"1.2.8","purl":"pkg:npm/minimist@1.2.8",
             "properties":[{"name":"syft:package:foundBy","value":"npm package-lock.json parser"}]}
        ]}"#;
        // a CycloneDX SBOM: express@4.17.1 is already inventoried (gets its
        // missing license), express@4.17.2 / minimist@1.2.5 / jinja2 are new
        std::fs::write(root.join("sbom.cdx.json"), r#"{"bomFormat":"CycloneDX","specVersion":"1.4","components":[
            {"type":"library","name":"express","version":"4.17.1","purl":"pkg:npm/express@4.17.1","licenses":[{"license":{"name":"MIT"}}]},
            {"type":"library","name":"express","version":"4.17.2","purl":"pkg:npm/express@4.17.2"},
            {"type":"library","name":"minimist","version":"1.2.5","purl":"pkg:npm/minimist@1.2.5"},
            {"type":"library","name":"jinja2","version":"3.1.2","purl":"pkg:pypi/jinja2@3.1.2"}
        ]}"#).unwrap();
        // foreign JSON with a CDX-ish name: content is not CycloneDX → warning
        std::fs::write(root.join("foreign.cdx.json"), r#"{"editor":"config"}"#).unwrap();
        // valid CycloneDX without components: harmless no-op
        std::fs::write(root.join("empty.cdx.json"), r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#).unwrap();
        // SPDX with a purl-less package → generic ecosystem
        std::fs::write(root.join("doc.spdx.json"), r#"{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","packages":[
            {"name":"vendored","versionInfo":"1.0.0","SPDXID":"SPDXRef-a","licenseDeclared":"MIT"}
        ]}"#).unwrap();

        let project = Project { id: "p1".into(), name: "merge-test".into(), ..Default::default() };
        let (merged, s) = merge_standalone_sboms(&project, root, current).unwrap();
        assert_eq!(s.files, 4);
        assert_eq!(s.added, 4, "express@4.17.2, minimist@1.2.5, jinja2, vendored are new");
        assert_eq!(s.enriched, 1, "express@4.17.1 gains its missing license");
        assert_eq!(s.warnings.len(), 1, "only the foreign file warns");
        assert!(s.warnings[0].contains("foreign.cdx.json"), "warning names the file: {:?}", s.warnings);

        let comps = sbom::parse_sbom(&merged, "p1").unwrap().components;
        assert_eq!(comps.len(), 6, "2 lockfile comps + 4 SBOM comps");
        let express = comps.iter().find(|c| c.name == "express" && c.version.as_deref() == Some("4.17.1")).unwrap();
        assert_eq!(express.found_by.as_deref(), Some("npm package-lock.json parser"), "lockfile identity is kept, never overwritten");
        assert_eq!(express.license.as_deref(), Some("MIT"), "missing license is enriched from the SBOM");
        let minimist5 = comps.iter().find(|c| c.name == "minimist" && c.version.as_deref() == Some("1.2.5")).unwrap();
        assert_eq!(minimist5.found_by.as_deref(), Some("CycloneDX SBOM"));
        assert!(!minimist5.direct, "SBOM-only components are not direct dependencies");
        assert_eq!(minimist5.ecosystem, "npm");
        let jinja = comps.iter().find(|c| c.name == "jinja2").unwrap();
        assert_eq!(jinja.ecosystem, "pypi", "the purl decides the ecosystem");
        assert_eq!(jinja.found_by.as_deref(), Some("CycloneDX SBOM"));
        let vendored = comps.iter().find(|c| c.name == "vendored").unwrap();
        assert_eq!(vendored.ecosystem, "generic", "SPDX package without purl is generic");
        assert_eq!(vendored.found_by.as_deref(), Some("SPDX SBOM"));
        let minimist8 = comps.iter().find(|c| c.name == "minimist" && c.version.as_deref() == Some("1.2.8")).unwrap();
        assert_eq!(minimist8.found_by.as_deref(), Some("npm package-lock.json parser"), "a different version of the same name stays a separate component");
    }

    #[test]
    fn merge_standalone_sboms_preserves_metadata_through_reexport() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let current = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{
                "type": "library", "name": "express", "version": "4.17.1", "purl": "pkg:npm/express@4.17.1",
                "licenses": [{"license": {"name": "MIT"}}]
            }]
        }).to_string();
        std::fs::write(root.join("metadata.cdx.json"), json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{
                "type": "library", "name": "express", "version": "4.17.1", "purl": "pkg:npm/express@4.17.1",
                "licenses": [{"license": {"name": "MIT"}}],
                "properties": [
                    {"name": "ephemora:install_path", "value": "/opt/express"},
                    {"name": "owner_user", "value": "root"},
                    {"name": "owner_group", "value": "wheel"},
                    {"name": "reachability", "value": "internal-only"}
                ]
            }]
        }).to_string()).unwrap();
        let project = Project { id: "p1".into(), name: "metadata-merge".into(), ..Default::default() };
        let (merged, summary) = merge_standalone_sboms(&project, root, &current).unwrap();
        assert_eq!(summary.enriched, 1, "metadata-only enrichment must trigger a re-export");
        let entries = sbom::metadata_entries(&merged);
        let entry = entries.iter().find(|entry| entry.name == "express").unwrap();
        assert_eq!(entry.metadata.get("location"), Some(&json!("/opt/express")));
        assert_eq!(entry.metadata.get("owner_user"), Some(&json!("root")));
        assert_eq!(entry.metadata.get("owner_group"), Some(&json!("wheel")));
        assert_eq!(entry.metadata.get("reachability"), Some(&json!("internal-only")));
    }

    /// No SBOM files in the tree → the inventory document is returned
    /// byte-for-byte unchanged and nothing is reported.
    #[test]
    fn merge_standalone_sboms_without_files_keeps_document_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let current = r#"{"bomFormat":"CycloneDX","components":[]}"#;
        let project = Project { id: "p1".into(), name: "t".into(), ..Default::default() };
        let (merged, s) = merge_standalone_sboms(&project, dir.path(), current).unwrap();
        assert_eq!(merged, current);
        assert_eq!((s.files, s.added, s.enriched), (0, 0, 0));
    }

    /// A very large candidate file is refused by the size limit even when its
    /// content would parse; the rest of the tree is still ingested.
    #[test]
    fn merge_standalone_sboms_skips_oversized_files_with_a_warning() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("huge.cdx.json"), format!(r#"{{"bomFormat":"CycloneDX","components":[],"pad":"{}"}}"#, "x".repeat(4096))).unwrap();
        std::fs::write(root.join("small.cdx.json"), r#"{"bomFormat":"CycloneDX","components":[{"type":"library","name":"a","version":"1.0.0"}]}"#).unwrap();
        let project = Project { id: "p1".into(), name: "t".into(), ..Default::default() };
        // tiny limit stands in for the 10 MB production constant
        let files = find_sbom_files(root);
        assert_eq!(files.len(), 2);
        let mut added = 0;
        let mut warnings = Vec::new();
        for f in &files {
            match read_sbom_file(f, 1024) {
                Ok(content) => {
                    let parsed = sbom::parse_sbom(&content, "p1").unwrap();
                    added += parsed.components.len();
                }
                Err(w) => warnings.push(w),
            }
        }
        assert_eq!(added, 1, "only the small file is ingested");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("huge.cdx.json") && warnings[0].contains("size limit"), "unexpected: {warnings:?}");
    }

    /// End-to-end: a project with a lockfile and a standalone CycloneDX SBOM.
    /// SBOM-only components enter the inventory (deduped against the lockfile
    /// by ecosystem+name+version) and the stored SBOM — the document the
    /// OSV-Scanner and Grype engines are fed — carries their purls.
    #[tokio::test]
    async fn local_scan_ingests_standalone_sbom_into_inventory_and_engine_feed() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/minimist":{"version":"1.2.8"}}}"#).unwrap();
        std::fs::write(root.join("sbom.cdx.json"), r#"{"bomFormat":"CycloneDX","specVersion":"1.4","components":[
            {"type":"library","name":"minimist","version":"1.2.8","purl":"pkg:npm/minimist@1.2.8"},
            {"type":"library","name":"minimist","version":"1.2.5","purl":"pkg:npm/minimist@1.2.5"},
            {"type":"library","name":"jinja2","version":"3.1.2","purl":"pkg:pypi/jinja2@3.1.2"},
            {"type":"library","name":"requests","version":"2.31.0","purl":"pkg:pypi/requests@2.31.0"}
        ]}"#).unwrap();
        let p = project(&db, &NewProject {
            name: "with-sbom".into(), source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()), ..Default::default()
        });
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "ok");
        assert_eq!(run.components, 4, "lockfile minimist@1.2.8 + SBOM-only minimist@1.2.5, jinja2, requests (1.2.8 dedups onto the lockfile comp)");
        let rows: Vec<(String, Option<String>, Option<String>, i64)> = {
            let c = db.lock();
            let mut stmt = c.prepare("SELECT name, version, found_by, direct FROM components WHERE project_id = ?1 ORDER BY name, version").unwrap();
            stmt.query_map(params![p.id], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, Option<String>>(2)?, r.get(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let sbom_only = |name: &str, ver: &str| rows.iter().find(|(n, v, _, _)| n == name && v.as_deref() == Some(ver)).unwrap();
        let (_, _, found_by, direct) = sbom_only("minimist", "1.2.5");
        assert_eq!(found_by.as_deref(), Some("CycloneDX SBOM"), "SBOM-only component carries the SBOM label: {rows:?}");
        assert_eq!(*direct, 0, "SBOM-only components are recorded with direct=0");
        let (_, _, found_by_lock, _) = sbom_only("minimist", "1.2.8");
        assert_eq!(found_by_lock.as_deref(), Some("npm package-lock.json parser"), "the lockfile component keeps its found_by");
        // engine feed: the stored SBOM (what OSV-Scanner --sbom / Grype read) contains the SBOM-only purls
        let (text, count, generated_by, _) = crate::projects::get_sbom(&db, &p.id).unwrap().unwrap();
        assert_eq!(count, 4);
        assert!(text.contains("pkg:pypi/jinja2@3.1.2") && text.contains("pkg:pypi/requests@2.31.0") && text.contains("pkg:npm/minimist@1.2.5"), "engine feed must carry SBOM-only purls");
        assert_eq!(generated_by.as_deref(), Some("ephemora-manifests"));
        // the scan reported the ingestion as its own engine outcome
        let sbom_files = run.engines.iter().find(|e| e.engine == "sbom-files").expect("sbom-files engine outcome recorded");
        assert_eq!(sbom_files.status, "ok");
        assert!(sbom_files.detail.contains("3 new components"), "unexpected detail: {}", sbom_files.detail);
    }

    /// An invalid candidate file never breaks the scan: it is reported as a
    /// warning on the sbom-files engine outcome and the rest is ingested.
    #[tokio::test]
    async fn local_scan_survives_invalid_sbom_file_with_warning() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#).unwrap();
        std::fs::write(root.join("broken.cdx.json"), "{ this is not json").unwrap();
        std::fs::write(root.join("foreign.cdx.json"), r#"{"not":"an sbom"}"#).unwrap();
        std::fs::write(root.join("good.cdx.json"), r#"{"bomFormat":"CycloneDX","components":[{"type":"library","name":"jinja2","version":"3.1.2","purl":"pkg:pypi/jinja2@3.1.2"}]}"#).unwrap();
        let p = project(&db, &NewProject {
            name: "broken-sbom".into(), source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()), ..Default::default()
        });
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "partial", "parse errors are warnings: the scan completes degraded, never failed (bug B1 status rules)");
        assert_eq!(run.components, 2, "lockfile comp + the one valid SBOM component");
        let sbom_files = run.engines.iter().find(|e| e.engine == "sbom-files").expect("sbom-files engine outcome recorded");
        assert_eq!(sbom_files.status, "partial");
        assert!(sbom_files.detail.contains("broken.cdx.json"), "warning names the broken file: {}", sbom_files.detail);
        assert!(sbom_files.detail.contains("foreign.cdx.json"), "warning names the foreign file: {}", sbom_files.detail);
    }

    /// Bug B1 regression: an empty project directory makes osv-scanner exit
    /// non-zero ("No package sources found"). The scan must NOT read as
    /// "ok": the run status degrades to `partial`, the osv-scanner outcome
    /// records the failure as one structured single line (never raw
    /// multi-line stderr), and the scan itself still completes (never
    /// `failed`). Gated on osv-scanner being installed; skips elsewhere.
    #[tokio::test]
    async fn scan_with_engine_error_reports_partial_not_ok() {
        if !scanners::engine_available(ENGINE_OSV) {
            eprintln!("skipped: osv-scanner is not installed on this machine");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        // Only osv-scanner is enabled: syft off forces the `--sbom` engine
        // input and keeps the run independent of the other tools' state.
        db.set_setting("engines", &json!({"syft": false, "osv": true, "grype": false, "trivy": false})).unwrap();
        let root = dir.path().join("empty-app");
        std::fs::create_dir_all(&root).unwrap();
        let p = create_project(&db, &NewProject {
            name: "empty-probe".into(), source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()), ..Default::default()
        }).unwrap();
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "partial", "bug B1: one engine on `error` must degrade the scan status, not read as ok");
        let osv = run.engines.iter().find(|e| e.engine == ENGINE_OSV).expect("osv-scanner outcome must be recorded, never dropped silently");
        assert_eq!(osv.status, "error");
        assert!(!osv.detail.contains('\n'), "engine detail is one condensed line, not raw multi-line stderr: {:?}", osv.detail);
        // the scan still completed and reconciled its (empty) inventory
        assert_eq!(run.components, 0);
    }

    // --- scan status aggregation (bug B1) -----------------------------------

    #[test]
    fn aggregate_scan_status_degrades_only_on_degraded_engines() {
        let eo = |engine: &str, status: &str| EngineOutcome { engine: engine.into(), status: status.into(), ..Default::default() };
        // ok only when every engine is ok / not-installed / justified skip
        assert_eq!(aggregate_scan_status(&[]), "ok");
        assert_eq!(aggregate_scan_status(&[eo("syft", "ok"), eo("grype", "not-installed")]), "ok", "not-installed is not an error (bug B1d)");
        assert_eq!(aggregate_scan_status(&[eo("trivy", "skipped"), eo("osv-scanner", "ok")]), "ok", "a justified skip keeps the scan ok");
        // one degraded engine degrades the run
        assert_eq!(aggregate_scan_status(&[eo("syft", "ok"), eo("osv-scanner", "error")]), "partial", "bug B1: engine error degrades the scan status");
        assert_eq!(aggregate_scan_status(&[eo("grype", "unavailable")]), "partial", "a missing engine combination is not an ok scan");
        assert_eq!(aggregate_scan_status(&[eo("sbom-files", "partial")]), "partial", "a degraded engine outcome is not an ok scan");
        // degradation wins regardless of position among healthy engines
        assert_eq!(aggregate_scan_status(&[eo("osv-scanner", "error"), eo("trivy", "not-installed")]), "partial");
    }

    #[test]
    fn condense_stderr_reduces_multi_line_output_to_one_decisive_line() {
        let raw = "Scanning dir /tmp/ro-empty\nStarting filesystem walk for root: /\nEnd status: 1 dirs visited\nNo package sources found, --help for usage information.\n";
        let out = condense_stderr(raw);
        assert_eq!(out, "No package sources found, --help for usage information.");
        assert!(!out.contains('\n'), "one line, never raw multi-line stderr");
        assert_eq!(condense_stderr("   \n  \n"), "", "whitespace-only stderr condenses to nothing");
        let condensed = condense_stderr(&"x".repeat(500));
        assert!(condensed.chars().count() <= 200, "detail stays bounded: {}", condensed.chars().count());
    }

    // --- scan completion notifications (Ro-2) --------------------------------
    //
    // finish_run used to notify only on run status `ok`: exactly the scan that
    // needs to be heard about — a degraded one (run status `partial`, bug B1)
    // stayed silent. These tests pin the honest behavior: `partial` sends its
    // own warning notification naming the degraded engines in the same form
    // the CLI's `warn_degraded_scan` prints them on stderr.

    /// A partial run (setting on) must send one warning notification that
    /// names the degraded engines — and nothing else: healthy engines stay
    /// out of the warning, the "Scan finished" title must not appear.
    #[test]
    fn partial_run_sends_scan_incomplete_notification_with_degraded_engines() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        db.set_setting("notify_scan_complete", &json!(true)).unwrap();
        let p = project(&db, &NewProject { name: "degraded-proj".into(), source_type: "local".into(), ..Default::default() });
        let run = ScanRun {
            project_id: p.id.clone(),
            status: "partial".into(),
            components: 12,
            findings_total: 3,
            findings_new: 1,
            engines: vec![
                EngineOutcome { engine: "syft".into(), status: "ok".into(), ..Default::default() },
                EngineOutcome { engine: "osv-scanner".into(), status: "error".into(), detail: "No package sources found".into(), ..Default::default() },
                EngineOutcome { engine: "grype".into(), status: "unavailable".into(), detail: "container image scan needs Grype or Trivy".into(), ..Default::default() },
            ],
            ..Default::default()
        };
        finish_run(&db, &run, &p).unwrap();
        let c = db.lock();
        let rows: Vec<(String, String, String, Option<String>, Option<String>)> = c
            .prepare("SELECT kind, title, body, severity, link FROM notifications ORDER BY rowid").unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).unwrap()
            .collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(rows.len(), 1, "exactly one notification for a partial run, got: {:?}", rows);
        let (kind, title, body, severity, link) = (&rows[0].0, &rows[0].1, &rows[0].2, &rows[0].3, &rows[0].4);
        assert_eq!(kind, "scan");
        assert_eq!(title, "Scan incomplete · degraded-proj", "warning title, never 'Scan finished'");
        assert!(body.contains("2 engine(s) degraded:"), "count matches the degraded engines only: {body}");
        assert!(body.contains("osv-scanner [error] No package sources found"), "degraded engine named in the CLI warning form: {body}");
        assert!(body.contains("grype [unavailable] container image scan needs Grype or Trivy"), "every degraded engine named: {body}");
        assert!(!body.contains("syft"), "healthy engines are not part of the warning: {body}");
        assert_eq!(severity.as_deref(), Some("warning"), "the warning severity is honest metadata");
        assert_eq!(link.as_deref(), Some(format!("/assets/{}", p.id).as_str()));
    }

    /// The notify_scan_complete gate (default off) must hold for the warning
    /// too: no setting, no notification — the warning is not a backdoor.
    #[test]
    fn partial_run_without_scan_complete_setting_stays_silent() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let p = project(&db, &NewProject { name: "silent-proj".into(), source_type: "local".into(), ..Default::default() });
        let run = ScanRun {
            project_id: p.id.clone(),
            status: "partial".into(),
            engines: vec![EngineOutcome { engine: "osv-scanner".into(), status: "error".into(), detail: "boom".into(), ..Default::default() }],
            ..Default::default()
        };
        finish_run(&db, &run, &p).unwrap();
        let c = db.lock();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM notifications", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "notify_scan_complete defaults off: no notification");
    }

    /// Regression guard for the existing behavior: an `ok` run keeps sending
    /// exactly the old "Scan finished" notification (severity NULL) — and
    /// never the warning title.
    #[test]
    fn ok_run_keeps_scan_finished_notification() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        db.set_setting("notify_scan_complete", &json!(true)).unwrap();
        let p = project(&db, &NewProject { name: "healthy-proj".into(), source_type: "local".into(), ..Default::default() });
        let run = ScanRun {
            project_id: p.id.clone(),
            status: "ok".into(),
            components: 4,
            findings_total: 2,
            findings_new: 2,
            engines: vec![EngineOutcome { engine: "syft".into(), status: "ok".into(), ..Default::default() }],
            ..Default::default()
        };
        finish_run(&db, &run, &p).unwrap();
        let c = db.lock();
        let rows: Vec<(String, String, Option<String>)> = c
            .prepare("SELECT kind, title, severity FROM notifications ORDER BY rowid").unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
            .collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "scan");
        assert_eq!(rows[0].1, "Scan finished · healthy-proj");
        assert_eq!(rows[0].2, None, "the ok notification carries no severity, as before");
    }

    /// The degraded-engine list must match the CLI's `warn_degraded_scan`
    /// format one-to-one: degraded engines only, original order,
    /// `engine [status] detail` with the detail truncated at 80 chars,
    /// joined with " · ". A warning must name its cause: an empty list
    /// yields no text to send.
    #[test]
    fn degraded_engine_list_matches_cli_warning_format() {
        let eo = |engine: &str, status: &str, detail: &str| EngineOutcome { engine: engine.into(), status: status.into(), detail: detail.into(), ..Default::default() };
        let engines = vec![
            eo("syft", "ok", ""),
            eo("osv-scanner", "error", "No package sources found"),
            eo("grype", "unavailable", "container image scan needs Grype or Trivy"),
            eo("trivy", "not-installed", ""),
        ];
        let (n, list) = degraded_engine_list(&engines);
        assert_eq!(n, 2, "only error/unavailable/partial count as degraded (same rule as aggregate_scan_status)");
        assert_eq!(list, "osv-scanner [error] No package sources found · grype [unavailable] container image scan needs Grype or Trivy");
        // detail truncation mirrors the CLI's trunc(detail, 80)
        let long = "x".repeat(200);
        let (_, list) = degraded_engine_list(&[eo("sbom-files", "partial", &long)]);
        let detail_part = list.strip_prefix("sbom-files [partial] ").unwrap();
        assert_eq!(detail_part.chars().count(), 80, "detail bounded at 80 chars like the stderr warning");
        assert!(detail_part.ends_with('…'), "truncation is visible");
        // empty list: a warning with no named cause must never be sent
        assert_eq!(degraded_engine_list(&[]), (0, String::new()));
        assert_eq!(degraded_engine_list(&[eo("syft", "ok", ""), eo("trivy", "skipped", "")]), (0, String::new()));
    }

    /// Defensive pin: a `partial` run whose engine list names no degraded
    /// engine (only possible via direct DB writes; aggregate_scan_status
    /// guarantees at least one) must stay silent instead of sending a
    /// content-free "0 engine(s) degraded" warning.
    #[test]
    fn partial_run_without_nameable_degraded_engines_stays_silent() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        db.set_setting("notify_scan_complete", &json!(true)).unwrap();
        let p = project(&db, &NewProject { name: "odd-proj".into(), source_type: "local".into(), ..Default::default() });
        let run = ScanRun {
            project_id: p.id.clone(),
            status: "partial".into(),
            engines: vec![EngineOutcome { engine: "syft".into(), status: "ok".into(), ..Default::default() }],
            ..Default::default()
        };
        finish_run(&db, &run, &p).unwrap();
        let c = db.lock();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM notifications", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 0, "a warning that cannot name its cause is not sent");
    }

    // --- Cross-engine dedup policy ------------------------------------------
    //
    // Modeled on the real path-to-regexp 0.1.7 data: OSV publishes the two
    // separate advisories GHSA-37ch-88jc-xwx2 and GHSA-9wv6-86v2-598j, whose
    // records cross-list each other and both carry CVE-2024-45296 and
    // CVE-2026-4867 in their alias sets. Grype additionally reports the CVE ids
    // directly. Merging must follow the asserted advisory identity only —
    // never alias transitivity.

    fn raw(engine: &str, vuln_id: &str, cve_id: Option<&str>, aliases: &[&str]) -> RawFinding {
        RawFinding {
            engine: engine.into(),
            vuln_id: vuln_id.into(),
            cve_id: cve_id.map(|c| c.into()),
            aliases: aliases.iter().map(|a| a.to_string()).collect(),
            severity: "high".into(),
            kind: scanners::RawKind::Component,
            ..Default::default()
        }
    }

    fn corr(component: &str, raw: RawFinding) -> Correlated {
        Correlated { component_id: component.into(), raw }
    }

    #[test]
    fn same_advisory_from_two_engines_merges_into_one_finding() {
        // (a) grype reports CVE-2026-4867; OSV-Scanner reports the same
        // advisory as GHSA-9wv6-86v2-598j asserting CVE-2026-4867.
        let out = dedupe_correlated(vec![
            corr("c1", raw("grype", "CVE-2026-4867", Some("CVE-2026-4867"), &[])),
            corr("c1", raw("osv-scanner", "GHSA-9wv6-86v2-598j", Some("CVE-2026-4867"), &["GHSA-9wv6-86v2-598j", "CVE-2024-45296"])),
        ]);
        assert_eq!(out.len(), 1, "same advisory identity on one component must merge");
        assert_eq!(out[0].raw.engine, "grype", "the first reporter wins the row identity");
        assert!(out[0].raw.aliases.contains(&"GHSA-9wv6-86v2-598j".to_string()), "the merged alias set keeps the other engine's id");
        assert!(out[0].raw.matched_rule.as_deref().unwrap_or_default().contains("also reported by osv-scanner"));
    }

    #[test]
    fn shared_cve_alias_alone_never_merges_different_advisories() {
        // (b) GHSA-37ch-88jc-xwx2 is a SEPARATE advisory that cross-lists
        // CVE-2026-4867 and GHSA-9wv6-86v2-598j in its alias set (real OSV
        // data). Its asserted identity is CVE-2024-45296, so it must stay
        // its own finding next to the CVE-2026-4867 advisory — alias
        // intersection alone must not merge.
        let out = dedupe_correlated(vec![
            corr("c1", raw("grype", "CVE-2026-4867", Some("CVE-2026-4867"), &[])),
            corr("c1", raw("osv-scanner", "GHSA-9wv6-86v2-598j", Some("CVE-2026-4867"), &["GHSA-9wv6-86v2-598j", "CVE-2024-45296"])),
            // 37ch: aliases overlap the group above, asserted identity differs.
            corr("c1", raw("osv-scanner", "GHSA-37ch-88jc-xwx2", Some("CVE-2024-45296"), &["CVE-2026-4867", "GHSA-9wv6-86v2-598j"])),
        ]);
        assert_eq!(out.len(), 2, "two advisories must stay two findings even with overlapping aliases");
        let ids: Vec<&str> = out.iter().map(|c| c.raw.vuln_id.as_str()).collect();
        assert!(ids.contains(&"GHSA-37ch-88jc-xwx2"), "GHSA-37ch must remain its own finding");
        assert!(ids.contains(&"CVE-2026-4867"), "the CVE-2026-4867 advisory must remain its own finding");
    }

    #[test]
    fn advisories_without_cve_merge_only_on_equal_native_id() {
        // RUSTSEC notices have no CVE: identity is the native id.
        let out = dedupe_correlated(vec![
            corr("c1", raw("osv-scanner", "RUSTSEC-2026-0370", None, &[])),
            corr("c1", raw("trace-engine", "RUSTSEC-2026-0370", None, &[])),
            corr("c1", raw("osv-scanner", "RUSTSEC-2026-0371", None, &[])),
        ]);
        assert_eq!(out.len(), 2, "equal native ids merge; different advisories stay separate");
    }

    #[test]
    fn same_advisory_on_different_components_never_merges() {
        let out = dedupe_correlated(vec![
            corr("c1", raw("grype", "CVE-2026-4867", Some("CVE-2026-4867"), &[])),
            corr("c2", raw("osv-scanner", "GHSA-9wv6-86v2-598j", Some("CVE-2026-4867"), &["GHSA-9wv6-86v2-598j"])),
        ]);
        assert_eq!(out.len(), 2, "dedup is per component");
    }

    #[test]
    fn finding_aliases_exclude_the_canonical_id() {
        let r = raw("osv-scanner", "GHSA-37ch-88jc-xwx2", Some("CVE-2024-45296"), &["CVE-2026-4867", "GHSA-9wv6-86v2-598j"]);
        let al = finding_aliases(&r);
        assert_eq!(al, vec!["GHSA-37ch-88jc-xwx2".to_string(), "CVE-2026-4867".to_string(), "GHSA-9wv6-86v2-598j".to_string()]);
        assert!(!al.contains(&"CVE-2024-45296".to_string()), "the canonical CVE is the displayed id, not an alias");
    }

    /// Seed one project with one component (version 4.17.20).
    fn textlab(db: &Db) -> (String, String) {
        let ts = now();
        let c = db.lock();
        let pid = new_id();
        c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)", params![pid, "TextLab", ts, ts]).unwrap();
        let cid = new_id();
        c.execute("INSERT INTO components (id, project_id, name, version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)", params![cid, pid, "libx", "4.17.20", ts, ts]).unwrap();
        (pid, cid)
    }

    #[test]
    fn resolved_still_reported_is_reopened_even_with_fix_state() {
        let cases = vec![
            ("4.17.20", vec![], "open"),
            ("4.17.20", vec!["*".to_string()], "open"),
            ("4.17.20", vec!["latest".to_string()], "open"),
            ("4.17.20", vec!["1.0.0junk".to_string()], "open"),
            ("4.17.20", vec!["4.17.21".to_string()], "open"),
            ("4.17.20junk", vec!["4.17.19".to_string()], "open"),
            (" 4.17.20 ", vec!["4.17.19".to_string()], "open"),
            ("4.17.20", vec!["4.17.19".to_string()], "open"),
        ];
        for (installed, fixes, expected) in cases {
            let db = Db::open_in_memory().unwrap();
            let (pid, cid) = textlab(&db);
            let ts = now();
            if installed != "4.17.20" {
                db.lock().execute("UPDATE components SET version = ?1 WHERE id = ?2", params![installed, cid]).unwrap();
            }
            let fix_json = to_json(&fixes);
            db.lock().execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, status, fix_versions, fix_state, first_seen, last_seen, status_changed_at) VALUES ('f-present',?1,?2,'CVE-present','CVE-present','grype','resolved',?3,'fixed',?4,?4,?4)",
                params![pid, cid, fix_json, ts],
            ).unwrap();
            let correlated = vec![Correlated {
                component_id: cid,
                raw: RawFinding {
                    engine: "grype".into(), vuln_id: "CVE-present".into(), cve_id: Some("CVE-present".into()),
                    fixed_versions: fixes, fix_state: Some("fixed".into()), ..Default::default()
                },
            }];
            reconcile_findings(&db, &pid, &new_id(), &correlated, &["grype"]).unwrap();
            let status: String = db.lock().query_row("SELECT status FROM findings WHERE id = 'f-present'", [], |r| r.get(0)).unwrap();
            assert_eq!(status, expected, "installed={installed}, fixes={fix_json}");
        }
    }

    #[test]
    fn absent_findings_only_verify_with_strict_fix_evidence() {
        let cases = vec![
            (Some("4.17.20"), vec![], "resolved"),
            (Some("4.17.20"), vec!["*".to_string()], "resolved"),
            (Some("4.17.20"), vec!["latest".to_string()], "resolved"),
            (Some("4.17.20"), vec!["1.0.0junk".to_string()], "resolved"),
            (Some("4.17.20"), vec!["4.17.21".to_string()], "resolved"),
            (Some("4.17.20junk"), vec!["4.17.19".to_string()], "resolved"),
            (Some(" 4.17.20 "), vec!["4.17.19".to_string()], "resolved"),
            (None, vec!["4.17.19".to_string()], "resolved"),
            (Some("4.17.20"), vec!["4.17.19".to_string()], "verified"),
        ];
        for (installed, fixes, expected) in cases {
            let db = Db::open_in_memory().unwrap();
            let (pid, cid) = textlab(&db);
            let ts = now();
            match installed {
                Some(version) if version != "4.17.20" => {
                    db.lock().execute("UPDATE components SET version = ?1 WHERE id = ?2", params![version, cid]).unwrap();
                }
                None => { db.lock().execute("UPDATE components SET version = NULL WHERE id = ?1", params![cid]).unwrap(); }
                _ => {}
            }
            let fix_json = to_json(&fixes);
            db.lock().execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f-absent',?1,?2,'CVE-absent','grype','open',?3,?4,?4,?4)",
                params![pid, cid, fix_json, ts],
            ).unwrap();
            reconcile_findings(&db, &pid, &new_id(), &[], &["grype"]).unwrap();
            let status: String = db.lock().query_row("SELECT status FROM findings WHERE id = 'f-absent'", [], |r| r.get(0)).unwrap();
            assert_eq!(status, expected, "installed={installed:?}, fixes={fix_json}");
        }
    }

    /// Diana#9 + F6: the resolved/verified event texts must not contain Rust
    /// Debug syntax (`Some("7.29.17")`), and the verified end event carries
    /// the scan reference.
    #[test]
    fn reconcile_event_texts_are_clean_and_carry_scan_reference() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let (pid, cid) = textlab(&db);
        let ts = now();
        {
            let c = db.lock();
            // fix BELOW the installed version → satisfied → 'verified' event
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f-ver',?1,?2,'CVE-2026-8001','osv-scanner','high','open','[\"4.17.19\"]',?3,?3,?3)", params![pid, cid, ts]).unwrap();
            // fix ABOVE the installed version → not satisfied → 'resolved' event
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f-res',?1,?2,'CVE-2026-8002','osv-scanner','high','open','[\"4.17.21\"]',?3,?3,?3)", params![pid, cid, ts]).unwrap();
        }
        let run_id = new_id();
        reconcile_findings(&db, &pid, &run_id, &[], &["osv-scanner"]).unwrap();
        let c = db.lock();
        let detail = |action: &str, fid: &str| -> String {
            c.query_row("SELECT detail FROM finding_events WHERE finding_id = ?1 AND action = ?2", params![fid, action], |r| r.get(0)).unwrap()
        };
        let ver = detail("verified", "f-ver");
        assert!(!ver.contains("Some("), "no Debug syntax in event text: {ver}");
        assert!(ver.contains("installed version 4.17.20 satisfies fix 4.17.19"), "got: {ver}");
        assert!(ver.contains(&format!("· scan {run_id}")), "the verified end event carries the scan reference, got: {ver}");
        let res = detail("resolved", "f-res");
        assert!(!res.contains("Some("), "no Debug syntax in event text: {res}");
        assert!(res.contains("Installed version 4.17.20 satisfies no recorded fix version"), "got: {res}");
    }

    /// Diana#10: the first history event must not double "Detected" — the
    /// detail names scanner + severity only (the UI title says it already).
    #[test]
    fn detected_event_detail_names_scanner_and_severity_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let (pid, cid) = textlab(&db);
        let correlated = vec![Correlated {
            component_id: cid,
            raw: RawFinding { engine: "osv-scanner".into(), vuln_id: "GHSA-det-1".into(), cve_id: Some("CVE-2026-8003".into()), severity: "high".into(), ..Default::default() },
        }];
        reconcile_findings(&db, &pid, &new_id(), &correlated, &["osv-scanner"]).unwrap();
        let c = db.lock();
        let detail: String = c.query_row("SELECT detail FROM finding_events WHERE action = 'detected'", [], |r| r.get(0)).unwrap();
        assert_eq!(detail, "osv-scanner · severity high");
        assert!(!detail.contains("Detected"), "no Doppler with the UI title, got: {detail}");
    }

    // --- D1: every engine event is chained (gapless audit chain) -------------

    /// One reconcile that produces all five engine actions at once: a new
    /// `detected`, a still-reported `resolved` reopened, and three absent
    /// findings — one verified, one resolved, one carried over because its
    /// engine (trivy) was not complete. Every one of the five events must be
    /// chained (`hash IS NOT NULL`), counted in `verify_event_chain`'s
    /// `checked`, and the chain must verify; tampering with a chained engine
    /// event must break it. The audit-snapshot policy is pinned as it is
    /// today: the four actions that already snapshot keep their `finding_audit`
    /// row, `detected` (which never snapshotted) stays snapshot-free — D1
    /// routes events through `log_event` without inventing a new policy.
    #[test]
    fn reconcile_engine_events_are_all_chained_and_verify() {
        let db = Db::open_in_memory().unwrap();
        let ts = now();
        let comp = |db: &Db, name: &str| -> (String, String) {
            let c = db.lock();
            let pid = new_id();
            let cid = new_id();
            c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)", params![pid, name, ts, ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES (?1, ?2, ?3, '4.17.20', 'npm', ?4, ?4)", params![cid, pid, name, ts]).unwrap();
            (pid, cid)
        };
        let (pid, _) = comp(&db, "host");
        // One project row hosts all five components; the helper makes a
        // project per call, so re-point each new component onto `pid`.
        let mut cids = std::collections::HashMap::new();
        for name in ["reopen", "ver", "res", "carry", "new"] {
            let (_, cid) = comp(&db, name);
            cids.insert(name, cid.clone());
            let c = db.lock();
            c.execute("UPDATE components SET project_id = ?1 WHERE id = ?2", params![pid, cid]).unwrap();
        }
        let seed = |db: &Db, fid: &str, comp: &str, vuln: &str, engine: &str, status: &str, fixes: &str| {
            let c = db.lock();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES (?1, ?2, ?3, ?4, ?4, ?5, 'high', ?6, ?7, ?8, ?8, ?8)", params![fid, pid, cids[comp], vuln, engine, status, fixes, ts]).unwrap();
        };
        seed(&db, "f-reopen", "reopen", "CVE-reopen", "grype", "resolved", "[]");
        seed(&db, "f-ver", "ver", "CVE-ver", "osv-scanner", "open", r#"["4.17.19"]"#);
        seed(&db, "f-res", "res", "CVE-res", "osv-scanner", "open", r#"["4.17.21"]"#);
        seed(&db, "f-carry", "carry", "CVE-carry", "trivy", "open", "[]");
        let correlated = vec![
            Correlated {
                component_id: cids["new"].clone(),
                raw: RawFinding { engine: "osv-scanner".into(), vuln_id: "GHSA-new-1".into(), cve_id: Some("CVE-new-1".into()), severity: "high".into(), ..Default::default() },
            },
            Correlated {
                component_id: cids["reopen"].clone(),
                raw: RawFinding { engine: "grype".into(), vuln_id: "CVE-reopen".into(), cve_id: Some("CVE-reopen".into()), severity: "high".into(), ..Default::default() },
            },
        ];
        let stats = reconcile_findings(&db, &pid, &new_id(), &correlated, &["osv-scanner", "grype"]).unwrap();
        // `resolved` is 2: the verified promotion also counts as a closure
        // (pre-existing semantics — verified ⊆ resolved), one per action row.
        assert_eq!((stats.new, stats.reopened, stats.verified, stats.resolved, stats.carried_over), (1, 1, 1, 2, 1),
            "the scenario must produce exactly one event of each of the five actions");

        let new_fid: String = {
            let c = db.lock();
            c.query_row("SELECT id FROM findings WHERE vuln_id = 'GHSA-new-1'", [], |r| r.get(0)).unwrap()
        };
        for (fid, action) in [
            (new_fid.as_str(), "detected"),
            ("f-reopen", "reopened"),
            ("f-ver", "verified"),
            ("f-res", "resolved"),
            ("f-carry", "carried_over"),
        ] {
            let c = db.lock();
            let (hash, prev, actor, detail): (Option<String>, Option<String>, String, String) = c
                .query_row("SELECT hash, prev_hash, actor, detail FROM finding_events WHERE finding_id = ?1 AND action = ?2", params![fid, action], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap();
            assert!(hash.is_some(), "{action} event for {fid} must be chained (hash IS NOT NULL)");
            assert!(prev.is_some(), "{action} event for {fid} must carry a prev_hash link");
            assert_eq!(actor, "engine", "{action} keeps the engine actor");
            assert!(!detail.is_empty(), "{action} keeps its detail text");
        }
        // Snapshot policy preserved: the four snapshotting actions wrote an
        // audit row, `detected` wrote none (unchanged from before D1).
        for (fid, action, expected) in [("f-reopen", "reopened", 1), ("f-ver", "verified", 1), ("f-res", "resolved", 1), ("f-carry", "carried_over", 1), (new_fid.as_str(), "detected", 0)] {
            let c = db.lock();
            let n: i64 = c.query_row("SELECT COUNT(*) FROM finding_audit WHERE finding_id = ?1 AND action = ?2", params![fid, action], |r| r.get(0)).unwrap();
            assert_eq!(n, expected, "{action} audit snapshot count for {fid}");
        }
        let v = crate::findings::verify_event_chain(&db, Some(&pid)).unwrap();
        assert!(v.ok, "chain must verify: {v:?}");
        assert_eq!((v.checked, v.unchained, v.total_events), (5, 0, 5), "all five engine events are checked, none unchained");
        assert_eq!(v.checked + v.unchained, v.total_events, "invariant: checked + unchained == total_events");

        // Tampering with a chained engine event breaks the chain at that row.
        let victim: i64 = {
            let c = db.lock();
            c.query_row("SELECT id FROM finding_events WHERE finding_id = 'f-ver' AND action = 'verified'", [], |r| r.get(0)).unwrap()
        };
        db.lock().execute("UPDATE finding_events SET detail = 'forged' WHERE id = ?1", params![victim]).unwrap();
        let v = crate::findings::verify_event_chain(&db, Some(&pid)).unwrap();
        assert!(!v.ok, "a rewritten engine event must break the chain");
        assert_eq!(v.broken_at, Some(victim));
    }

    // --- D2: verified + re-reported = reopen ---------------------------------

    /// A `verified` finding that shows up again in a scan is presence
    /// evidence against the fix: reopen it to `open` with a `reopened`
    /// event, exactly like a still-reported `resolved` finding. Before D2
    /// the present-loop fell through to the keep-open branch and the
    /// finding silently stayed `verified` (this test pins the fixed
    /// behaviour; it was red before the fix).
    #[test]
    fn verified_finding_still_reported_is_reopened() {
        let db = Db::open_in_memory().unwrap();
        let (pid, cid) = textlab(&db);
        let ts = now();
        db.lock().execute(
            "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, status, fix_versions, fix_state, verified_at, first_seen, last_seen, status_changed_at) VALUES ('f-verified',?1,?2,'CVE-verified','CVE-verified','grype','verified','[\"4.17.19\"]','fixed',?3,?3,?3,?3)",
            params![pid, cid, ts],
        ).unwrap();
        let correlated = vec![Correlated {
            component_id: cid,
            raw: RawFinding {
                engine: "grype".into(), vuln_id: "CVE-verified".into(), cve_id: Some("CVE-verified".into()),
                fixed_versions: vec!["4.17.19".into()], fix_state: Some("fixed".into()), ..Default::default()
            },
        }];
        let stats = reconcile_findings(&db, &pid, &new_id(), &correlated, &["grype"]).unwrap();
        assert_eq!(stats.reopened, 1, "a re-reported verified finding counts as reopened");
        let c = db.lock();
        let (status, verified_at): (String, Option<String>) = c
            .query_row("SELECT status, verified_at FROM findings WHERE id = 'f-verified'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(status, "open", "presence after verification reopens the finding");
        assert!(verified_at.is_none(), "the stale verification stamp is cleared on reopen");
        let (events, hash): (i64, Option<String>) = c
            .query_row("SELECT COUNT(*), MAX(hash) FROM finding_events WHERE finding_id = 'f-verified' AND action = 'reopened'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        assert_eq!(events, 1, "exactly one reopened event is written");
        assert!(hash.is_some(), "the reopened event is chained");
        let audit: i64 = c.query_row("SELECT COUNT(*) FROM finding_audit WHERE finding_id = 'f-verified' AND action = 'reopened'", [], |r| r.get(0)).unwrap();
        assert_eq!(audit, 1, "the reopen keeps the audit snapshot the resolved-reopen path writes");
    }

    // --- absence is evidence only from an engine that ran -------------------

    /// One open finding reported by `engine` on the textlab component
    /// (libx 4.17.20), carrying `fixes` as its recorded fix versions. A fix of
    /// 4.17.19 is satisfied by the installed version, so a reconciler that
    /// closes without evidence would mark it `verified` — the strongest claim
    /// the product makes.
    fn seed_open_finding(db: &Db, pid: &str, cid: &str, engine: &str, fixes: &str) {
        let ts = now();
        db.lock().execute(
            "INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f-stuck',?1,?2,'CVE-2026-9001',?3,'critical','open',?4,?5,?5,?5)",
            params![pid, cid, engine, fixes, ts],
        ).unwrap();
    }

    /// The regression this gate exists for: a finding whose reporting engine
    /// errored (or was skipped, disabled or is not installed) must stay open.
    /// Before the gate it was closed — and with a satisfied fix even `verified`
    /// — on the strength of an engine that never produced a report.
    #[test]
    fn absent_finding_survives_when_its_reporting_engine_did_not_run() {
        let db = Db::open_in_memory().unwrap();
        let (pid, cid) = textlab(&db);
        seed_open_finding(&db, &pid, &cid, "grype", r#"["4.17.19"]"#);
        // osv-scanner ran and stayed silent; grype errored and is therefore not
        // in `ran_complete`. Its silence closes nothing.
        let stats = reconcile_findings(&db, &pid, &new_id(), &[], &["osv-scanner"]).unwrap();
        assert_eq!(stats.carried_over, 1, "grype's silence is not evidence");
        assert_eq!(stats.resolved, 0, "nothing closes without a complete report from the reporting engine");
        assert_eq!(stats.verified, 0, "a failed engine must never produce the verified claim");
        assert_eq!(stats.carried_engines, vec!["grype".to_string()]);
        let c = db.lock();
        let status: String = c.query_row("SELECT status FROM findings WHERE id = 'f-stuck'", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "open", "the finding stays in the open set");
        assert_eq!(stats.total, 1, "and it still counts as open");
        let detail: String = c.query_row("SELECT detail FROM finding_events WHERE finding_id = 'f-stuck' AND action = 'carried_over'", [], |r| r.get(0)).unwrap();
        assert!(detail.contains("grype"), "the event names the engine whose silence was accepted as nothing: {detail}");
        assert!(!detail.contains("Some("), "no Debug syntax in event text: {detail}");
        let audited: i64 = c.query_row("SELECT COUNT(*) FROM finding_audit WHERE finding_id = 'f-stuck' AND action = 'carried_over'", [], |r| r.get(0)).unwrap();
        assert_eq!(audited, 1, "the durable audit trace is written with it");
    }

    /// The counter-guard: an engine that DID run and stayed silent still closes,
    /// so the gate narrows false closures instead of freezing the open set.
    #[test]
    fn engine_that_ran_and_stayed_silent_still_closes() {
        let verified = Db::open_in_memory().unwrap();
        let (pid, cid) = textlab(&verified);
        seed_open_finding(&verified, &pid, &cid, "grype", r#"["4.17.19"]"#);
        let stats = reconcile_findings(&verified, &pid, &new_id(), &[], &["grype"]).unwrap();
        assert_eq!(stats.verified, 1, "a complete silent report plus a satisfied fix verifies");
        assert_eq!(stats.carried_over, 0, "no carry-over when the engine ran");

        let resolved = Db::open_in_memory().unwrap();
        let (pid, cid) = textlab(&resolved);
        seed_open_finding(&resolved, &pid, &cid, "grype", "[]");
        let stats = reconcile_findings(&resolved, &pid, &new_id(), &[], &["grype"]).unwrap();
        assert_eq!(stats.resolved, 1, "without a recorded fix it resolves unverified, as before");
        assert_eq!(stats.verified, 0);
    }

    /// The explaining event is written once per finding; the count rides on
    /// every scan instead, so a permanently disabled engine cannot grow
    /// `finding_events` with one row per finding per rescan.
    #[test]
    fn carried_over_is_counted_on_every_scan_but_explained_once() {
        let db = Db::open_in_memory().unwrap();
        let (pid, cid) = textlab(&db);
        seed_open_finding(&db, &pid, &cid, "grype", "[]");
        for _ in 0..3 {
            let stats = reconcile_findings(&db, &pid, &new_id(), &[], &[]).unwrap();
            assert_eq!(stats.carried_over, 1, "every rescan reports the carry-over");
        }
        let events: i64 = db.lock().query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = 'f-stuck' AND action = 'carried_over'", [], |r| r.get(0)).unwrap();
        assert_eq!(events, 1, "the explanation is written once, not per rescan");
    }

    /// Cross-engine presence: grype is down, but osv-scanner ran and still
    /// reports the same advisory. The finding is present, not absent — it stays
    /// open through the ordinary path and is never counted as carried over.
    #[test]
    fn another_engine_still_reporting_keeps_the_finding_open() {
        let db = Db::open_in_memory().unwrap();
        let (pid, cid) = textlab(&db);
        seed_open_finding(&db, &pid, &cid, "grype", r#"["4.17.19"]"#);
        let correlated = vec![Correlated {
            component_id: cid,
            raw: RawFinding { engine: "osv-scanner".into(), vuln_id: "CVE-2026-9001".into(), cve_id: Some("CVE-2026-9001".into()), severity: "critical".into(), ..Default::default() },
        }];
        let stats = reconcile_findings(&db, &pid, &new_id(), &correlated, &["osv-scanner"]).unwrap();
        assert_eq!(stats.resolved, 0);
        assert_eq!(stats.verified, 0);
        assert_eq!(stats.carried_over, 0, "the finding is present, not absent");
        let status: String = db.lock().query_row("SELECT status FROM findings WHERE id = 'f-stuck'", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "open");
    }

    /// The run-level note: non-degrading (an offline or engine-free rescan must
    /// not read as `partial`), and it names the engines whose silence was
    /// accepted as nothing.
    #[test]
    fn carried_over_note_is_non_degrading_and_names_the_engines() {
        assert!(carried_over_outcome(&ReconcileStats::default(), "run-1").is_none(), "no note when nothing was carried over");
        let stats = ReconcileStats { carried_over: 2, carried_engines: vec!["grype".to_string(), "trivy".to_string()], ..Default::default() };
        let note = carried_over_outcome(&stats, "run-9").expect("a carry-over yields a run note");
        assert_eq!(note.engine, "reconcile");
        assert_eq!(note.status, "ok", "the note must never degrade the run");
        assert!(note.detail.contains("2 finding(s)"), "{}", note.detail);
        assert!(note.detail.contains("grype") && note.detail.contains("trivy"), "names the engines: {}", note.detail);
        assert!(note.detail.contains("· scan run-9"), "carries the scan reference: {}", note.detail);
    }

    /// End-to-end through the real pipeline: every scanner is switched off in
    /// the settings, so no engine reports anything and the run reads `ok` — the
    /// silent case. A finding recorded by grype earlier must survive the rescan
    /// open, and the run must carry the note explaining why.
    #[tokio::test]
    async fn rescan_without_any_reporting_engine_keeps_findings_open() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package-lock.json"), r#"{"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo"},"node_modules/left-pad":{"version":"1.0.0"}}}"#).unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        disable_engines(&db);
        let p = create_project(&db, &NewProject {
            name: "carry".into(), source_type: "local".into(),
            local_path: Some(dir.path().to_string_lossy().to_string()), ..Default::default()
        }).unwrap();
        run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        let cid: String = db.lock().query_row("SELECT id FROM components WHERE project_id = ?1 AND name = 'left-pad'", params![p.id], |r| r.get(0)).unwrap();
        seed_open_finding(&db, &p.id, &cid, "grype", "[]");
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        assert_eq!(run.status, "ok", "no engine degraded — this is the silent case the gate exists for");
        let status: String = db.lock().query_row("SELECT status FROM findings WHERE id = 'f-stuck'", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "open", "grype is switched off; another engine's silence may not close its finding");
        let note = run.engines.iter().find(|e| e.engine == "reconcile").expect("the run carries the carry-over note");
        assert_eq!(note.status, "ok", "the note must never degrade the run");
        assert!(note.detail.contains("grype"), "names the engine: {}", note.detail);
    }

    /// F9/S2: the scope note appears only when the inventory actually shrank
    /// while exclude patterns are active, or when findings were lost to the
    /// inventory replace — and it never degrades the run. Removed findings are
    /// named by advisory, component and severity (most severe first, capped).
    #[test]
    fn excluded_scope_outcome_marks_only_real_drops_with_patterns() {
        let ex = |patterns: &[&str]| crate::exclude::Excludes::from_normalized(&patterns.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let note = excluded_scope_outcome(2, &ex(&["excluded"]), &[], "run-1").expect("a drop with patterns yields a note");
        assert_eq!(note.engine, "scope");
        assert_eq!(note.status, "ok", "the note must never degrade the run");
        assert!(note.detail.contains("2 component(s) excluded by project patterns"), "got: {}", note.detail);
        assert!(note.detail.contains("excluded"), "the patterns are named, got: {}", note.detail);
        assert!(note.detail.contains("scan run-1"), "the scan reference is named, got: {}", note.detail);
        assert!(!note.detail.contains("finding(s) removed"), "no findings lost → no removal clause, got: {}", note.detail);
        assert!(excluded_scope_outcome(0, &ex(&["excluded"]), &[], "run-1").is_none(), "no drop, no findings lost → no note");
        assert!(excluded_scope_outcome(2, &crate::exclude::Excludes::default(), &[], "run-1").is_none(), "no patterns, no findings lost → no note");
    }

    /// S2: findings cascade-deleted with dropped components are named on the
    /// scope outcome — most severe first, capped at five names plus a count.
    #[test]
    fn excluded_scope_outcome_names_removed_findings_by_severity() {
        let ex = |patterns: &[&str]| crate::exclude::Excludes::from_normalized(&patterns.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let removed = vec![
            ("CVE-2026-0001".to_string(), "lodash 4.17.20".to_string(), "low".to_string()),
            ("CVE-2026-0002".to_string(), "vite 5.4.21".to_string(), "critical".to_string()),
            ("CVE-2026-0003".to_string(), "elliptic 6.5.4".to_string(), "high".to_string()),
        ];
        let note = excluded_scope_outcome(3, &ex(&["examples"]), &removed, "run-2").expect("a drop with patterns and lost findings yields a note");
        assert!(note.detail.contains("3 finding(s) removed by this scan"), "got: {}", note.detail);
        let crit = note.detail.find("CVE-2026-0002 (vite 5.4.21, critical)").expect("the critical finding is named");
        let high = note.detail.find("CVE-2026-0003 (elliptic 6.5.4, high)").expect("the high finding is named");
        let low = note.detail.find("CVE-2026-0001 (lodash 4.17.20, low)").expect("the low finding is named");
        assert!(crit < high && high < low, "most severe first, got: {}", note.detail);
        // without exclude patterns the same loss is still audited, with its own reason
        let note = excluded_scope_outcome(0, &crate::exclude::Excludes::default(), &removed[..1], "run-3").expect("lost findings alone yield a note");
        assert!(note.detail.contains("1 finding(s) removed because their components left the inventory"), "got: {}", note.detail);
        assert!(note.detail.contains("CVE-2026-0001 (lodash 4.17.20, low)"), "got: {}", note.detail);
        // cap: six removed findings → five named + "+1 further"
        let many: Vec<(String, String, String)> = (0..6).map(|i| (format!("CVE-2026-100{i}"), format!("pkg{i} 1.0.0"), "high".to_string())).collect();
        let note = excluded_scope_outcome(6, &ex(&["examples"]), &many, "run-4").unwrap();
        assert!(note.detail.contains("+1 further"), "got: {}", note.detail);
        assert!(!note.detail.contains("CVE-2026-1005"), "only five names, got: {}", note.detail);
    }

    /// S2 (Sandra#2-Rest) end-to-end: when exclude patterns drop the
    /// components, their findings cascade-delete (with the finding_events) —
    /// the run row's scope outcome must still name them, and the persisted
    /// run record (scan_runs.engines) must survive the deletion.
    #[tokio::test]
    async fn exclude_dropped_findings_are_named_on_the_persisted_run_record() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(root.join("examples")).unwrap();
        std::fs::write(root.join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}"#).unwrap();
        std::fs::write(root.join("examples/package-lock.json"), r#"{"name":"vuln-app","lockfileVersion":3,"packages":{"":{"name":"vuln-app"},"node_modules/elliptic":{"version":"6.5.4"}}}"#).unwrap();
        let p = project(&db, &NewProject {
            name: "audit".into(), source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()),
            ..Default::default()
        });
        let req = ScanRequest { trigger: "test".into(), use_network: false };
        run_scan(&db, &p.id, &req).await.unwrap();
        // a finding on the examples component, as a scanner run would have left it
        let ts = crate::db::now();
        {
            let c = db.lock();
            let cid: String = c.query_row("SELECT id FROM components WHERE project_id = ?1 AND name = 'elliptic'", params![p.id], |r| r.get(0)).unwrap();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f-audit',?1,?2,'CVE-2026-7777','CVE-2026-7777','test','high','open','[]',?3,?3,?3)",
                params![p.id, cid, ts],
            ).unwrap();
            c.execute("INSERT INTO finding_events (finding_id, action, detail, actor, created_at) VALUES ('f-audit', 'detected', 'test · severity high', 'engine', ?1)", params![ts]).unwrap();
        }
        // exclude the examples tree → the component and its finding cascade away
        crate::projects::update_project(&db, &p.id, None, None, None, None, None, Some(vec!["examples".into()])).unwrap();
        let run = run_scan(&db, &p.id, &req).await.unwrap();
        let scope = run.engines.iter().find(|e| e.engine == "scope").expect("the scope outcome names the removed findings");
        assert!(scope.detail.contains("1 finding(s) removed by this scan"), "got: {}", scope.detail);
        assert!(scope.detail.contains("CVE-2026-7777 (elliptic 6.5.4, high)"), "got: {}", scope.detail);
        // the finding (and its events) are really gone — the run row is the only trace
        {
            let c = db.lock();
            let n: i64 = c.query_row("SELECT COUNT(*) FROM findings WHERE id = 'f-audit'", [], |r| r.get(0)).unwrap();
            assert_eq!(n, 0, "the finding cascade-deleted with its component");
            let ev: i64 = c.query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = 'f-audit'", [], |r| r.get(0)).unwrap();
            assert_eq!(ev, 0, "the finding_events cascade-deleted too");
            let audit: i64 = c.query_row("SELECT COUNT(*) FROM finding_audit WHERE finding_id = 'f-audit' AND action = 'excluded_scope_drop'", [], |r| r.get(0)).unwrap();
            assert_eq!(audit, 1, "the durable audit snapshot survives the cascade");
            let (cve, component, version, severity, project): (Option<String>, Option<String>, Option<String>, Option<String>, Option<String>) = c.query_row(
                "SELECT cve_id, component_name, component_version, severity, project_name FROM finding_audit WHERE finding_id = 'f-audit'",
                [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            ).unwrap();
            assert_eq!(cve.as_deref(), Some("CVE-2026-7777"));
            assert_eq!(component.as_deref(), Some("elliptic"));
            assert_eq!(version.as_deref(), Some("6.5.4"));
            assert_eq!(severity.as_deref(), Some("high"));
            assert_eq!(project.as_deref(), Some("audit"));
        }
        // …and the persisted run record still carries the audit text
        let engines_json: String = {
            let c = db.lock();
            c.query_row("SELECT engines FROM scan_runs WHERE id = ?1", params![run.id], |r| r.get(0)).unwrap()
        };
        assert!(engines_json.contains("CVE-2026-7777 (elliptic 6.5.4, high)"), "the run record survives the deletion: {engines_json}");
    }

    #[test]
    fn scanner_metadata_is_aggregated_after_component_correlation() {
        let db = Db::open_in_memory().unwrap();
        let p = project(&db, &NewProject { name: "scanner-metadata".into(), ..Default::default() });
        let ts = now();
        let comp = Component {
            id: "scanner-comp".into(), project_id: p.id.clone(), name: "demo".into(),
            version: Some("1.0.0".into()), ecosystem: "npm".into(),
            purl: Some("pkg:npm/demo@1.0.0".into()), created_at: ts.clone(), updated_at: ts,
            ..Default::default()
        };
        crate::projects::store_inventory(&db, &p.id, None, &[comp], &[], Some("test")).unwrap();
        let raw = |engine: &str, entries: scanners::metadata::Entries| RawFinding {
            engine: engine.into(), component_metadata: entries, ..Default::default()
        };
        let item = |engine: &str, entries: scanners::metadata::Entries| {
            (Some("pkg:npm/demo@1.0.0".to_string()), "demo".to_string(), Some("1.0.0".to_string()), "npm".to_string(), raw(engine, entries))
        };
        let items = vec![
            item(ENGINE_GRYPE, vec![
                ("install_path".into(), json!("/opt/demo")),
                ("managed_by".into(), json!("system")),
            ]),
            item(ENGINE_TRIVY, vec![
                ("usage_signal".into(), json!("internal-only")),
                ("reachability".into(), json!("internet")),
            ]),
        ];
        persist_scanner_metadata(&db, &p.id, &items).unwrap();
        let raw_metadata: Option<String> = {
            let c = db.lock();
            c.query_row("SELECT metadata FROM components WHERE id = 'scanner-comp'", [], |r| r.get(0)).unwrap()
        };
        let metadata: Value = serde_json::from_str(&raw_metadata.unwrap()).unwrap();
        assert_eq!(metadata.get("location"), Some(&json!("/opt/demo")));
        assert_eq!(metadata.get("managed_by"), Some(&json!("system")));
        assert_eq!(metadata.get("usage_signal"), Some(&json!("internal-only")));
        assert_eq!(metadata.get("reachability"), Some(&json!("internet")));

        let conflicting = vec![
            item(ENGINE_GRYPE, vec![("location".into(), json!("/one"))]),
            item(ENGINE_TRIVY, vec![("location".into(), json!("/two"))]),
        ];
        persist_scanner_metadata(&db, &p.id, &conflicting).unwrap();
        let raw_metadata: Option<String> = {
            let c = db.lock();
            c.query_row("SELECT metadata FROM components WHERE id = 'scanner-comp'", [], |r| r.get(0)).unwrap()
        };
        let metadata: Option<Value> = raw_metadata.map(|raw| serde_json::from_str(&raw).unwrap());
        assert!(metadata.as_ref().and_then(|value| value.get("location")).is_none(), "conflicting scanner locations stay unknown");

        // Two rows normalize to the same scanner purl (one has a qualifier).
        // The legacy correlator may pick one, but metadata must not.
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO components (id, project_id, name, version, ecosystem, purl, created_at, updated_at) VALUES ('scanner-comp-2', ?1, 'demo', '1.0.0', 'npm', 'pkg:npm/demo@1.0.0?arch=x', ?2, ?2)",
                params![p.id, now()],
            ).unwrap();
        }
        persist_scanner_metadata(&db, &p.id, &items).unwrap();
        for component_id in ["scanner-comp", "scanner-comp-2"] {
            let raw_metadata: Option<String> = {
                let c = db.lock();
                c.query_row("SELECT metadata FROM components WHERE id = ?1", params![component_id], |r| r.get(0)).unwrap()
            };
            let metadata: Option<Value> = raw_metadata.map(|raw| serde_json::from_str(&raw).unwrap());
            assert!(metadata.as_ref().and_then(|value| value.get("location")).is_none(), "ambiguous scanner identity must not produce metadata for {component_id}");
        }
    }

    #[test]
    fn scanner_metadata_without_current_raw_entry_is_cleared_without_touching_sbom() {
        let db = Db::open_in_memory().unwrap();
        let p = project(&db, &NewProject { name: "scanner-stale".into(), ..Default::default() });
        let ts = now();
        let comp = Component {
            id: "scanner-stale-comp".into(), project_id: p.id.clone(), name: "demo".into(),
            version: Some("1.0.0".into()), ecosystem: "npm".into(),
            purl: Some("pkg:npm/demo@1.0.0".into()), created_at: ts.clone(), updated_at: ts,
            ..Default::default()
        };
        crate::projects::store_inventory(&db, &p.id, None, &[comp], &[], Some("test")).unwrap();
        let component_id = "scanner-stale-comp".to_string();
        crate::projects::persist_component_metadata(
            &db,
            scanners::metadata::SBOM_SOURCE,
            &[(component_id.clone(), serde_json::Map::from_iter([("location".into(), json!("/sbom"))]))],
        ).unwrap();
        let raw = RawFinding {
            engine: ENGINE_GRYPE.into(),
            component_metadata: vec![
                ("managed_by".into(), json!("system")),
                ("reachability".into(), json!("internet")),
            ],
            ..Default::default()
        };
        let item = (Some("pkg:npm/demo@1.0.0".to_string()), "demo".to_string(), Some("1.0.0".to_string()), "npm".to_string(), raw);
        persist_scanner_metadata(&db, &p.id, &[item]).unwrap();
        persist_scanner_metadata(&db, &p.id, &[]).unwrap();
        let raw_metadata: Option<String> = {
            let c = db.lock();
            c.query_row("SELECT metadata FROM components WHERE id = ?1", params![component_id], |r| r.get(0)).unwrap()
        };
        let metadata: Option<Value> = raw_metadata.map(|raw| serde_json::from_str(&raw).unwrap());
        assert_eq!(metadata.as_ref().and_then(|value| value.get("location")), Some(&json!("/sbom")), "another source must survive");
        assert!(metadata.as_ref().and_then(|value| value.get("managed_by")).is_none(), "stale scanner management must be cleared");
        assert!(metadata.as_ref().and_then(|value| value.get("reachability")).is_none(), "stale scanner reachability must be cleared");
    }

    #[test]
    fn sbom_reconciliation_clears_stale_and_ambiguous_metadata_but_ignores_invalid_source() {
        let db = Db::open_in_memory().unwrap();
        let p = project(&db, &NewProject { name: "sbom-stale".into(), ..Default::default() });
        let ts = now();
        let comp = Component {
            id: "sbom-stale-comp".into(), project_id: p.id.clone(), name: "demo".into(),
            version: Some("1.0.0".into()), ecosystem: "npm".into(),
            purl: Some("pkg:npm/demo@1.0.0".into()), created_at: ts.clone(), updated_at: ts,
            ..Default::default()
        };
        crate::projects::store_inventory(&db, &p.id, None, &[comp.clone()], &[], Some("test")).unwrap();
        let initial = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [{
                "bom-ref": "initial-entry", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0",
                "properties": [{"name": "location", "value": "/old"}]
            }]
        }).to_string();
        let parsed = sbom::parse_sbom(&initial, &p.id).unwrap();
        crate::projects::store_inventory(&db, &p.id, Some(&initial), &parsed.components, &parsed.edges, Some("test")).unwrap();
        let stored = |db: &Db| {
            let c = db.lock();
            let raw: Option<String> = c.query_row("SELECT metadata FROM components WHERE id = ?1", params!["sbom-stale-comp"], |r| r.get(0)).unwrap();
            raw.map(|raw| serde_json::from_str::<Value>(&raw).unwrap())
        };
        assert_eq!(stored(&db).as_ref().and_then(|value| value.get("location")), Some(&json!("/old")));
        cleanup_stale_sbom_metadata(&db, &p.id, "not json").unwrap();
        assert_eq!(stored(&db).as_ref().and_then(|value| value.get("location")), Some(&json!("/old")), "an invalid source must not erase facts");
        let ambiguous = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [
                {"bom-ref": "one", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0", "properties": [{"name": "location", "value": "/one"}]},
                {"bom-ref": "two", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0", "properties": [{"name": "location", "value": "/two"}]}
            ]
        }).to_string();
        cleanup_stale_sbom_metadata(&db, &p.id, &ambiguous).unwrap();
        assert!(stored(&db).as_ref().and_then(|value| value.get("location")).is_none(), "ambiguous current identities must not retain an old path");
    }

    #[test]
    fn standalone_sbom_merge_treats_unknown_as_unknown_instead_of_keeping_old_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let current = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [{
                "type": "library", "name": "express", "version": "4.17.1", "purl": "pkg:npm/express@4.17.1",
                "properties": [{"name": "location", "value": "/old"}]
            }]
        }).to_string();
        std::fs::write(root.join("metadata.cdx.json"), json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [{
                "type": "library", "name": "express", "version": "4.17.1", "purl": "pkg:npm/express@4.17.1",
                "properties": [{"name": "location", "value": "unknown"}]
            }]
        }).to_string()).unwrap();
        let project = Project { id: "p1".into(), name: "metadata-unknown-merge".into(), ..Default::default() };
        let (merged, summary) = merge_standalone_sboms(&project, root, &current).unwrap();
        assert_eq!(summary.enriched, 1, "unknown current evidence must invalidate the old sidecar");
        let entries = sbom::metadata_entries(&merged);
        let entry = entries.iter().find(|entry| entry.name == "express").unwrap();
        assert!(entry.metadata.get("location").is_none(), "unknown must not become the old path: {entry:?}");
    }

    #[tokio::test]
    async fn metadata_persistence_failure_is_reported_but_scan_remains_best_effort() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let sbom_path = dir.path().join("input.cdx.json");
        let document = |location: &str| json!({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [{
                "bom-ref": "demo-entry", "name": "demo", "version": "1.0.0", "purl": "pkg:npm/demo@1.0.0",
                "properties": [{"name": "location", "value": location}]
            }]
        }).to_string();
        std::fs::write(&sbom_path, document("/old")).unwrap();
        let p = project(&db, &NewProject {
            name: "metadata-write-failure".into(), source_type: "sbom".into(),
            local_path: Some(sbom_path.to_string_lossy().to_string()), ..Default::default()
        });
        let req = ScanRequest { trigger: "test".into(), use_network: false };
        let first = run_scan(&db, &p.id, &req).await.unwrap();
        assert_eq!(first.status, "ok");
        {
            let c = db.lock();
            c.execute(
                "CREATE TRIGGER reject_metadata_update BEFORE UPDATE OF metadata ON components BEGIN SELECT RAISE(ABORT, 'metadata update rejected'); END",
                [],
            ).unwrap();
        }
        std::fs::write(&sbom_path, document("/new")).unwrap();
        let second = run_scan(&db, &p.id, &req).await.unwrap();
        assert_eq!(second.status, "ok", "an optional metadata write failure must not fail the scan: {second:?}");
        let (component_id, raw_metadata): (String, Option<String>) = {
            let c = db.lock();
            c.query_row(
                "SELECT id, metadata FROM components WHERE project_id = ?1",
                params![p.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ).unwrap()
        };
        let metadata: Value = serde_json::from_str(&raw_metadata.unwrap()).unwrap();
        assert_eq!(metadata.get("location"), Some(&json!("/old")), "the rejected write must not be reported as persisted");
        let rejected = crate::projects::persist_component_metadata(
            &db,
            scanners::metadata::SBOM_SOURCE,
            &[(component_id, serde_json::Map::from_iter([("location".into(), json!("/third"))]))],
        );
        assert!(rejected.is_err(), "the persistence layer must return the write error to its caller");
    }

    /// Issue #16 regression: a four-part RubyGems fix version must satisfy
    /// verification, while the same version under a strict-semver ecosystem
    /// must not. `strict_satisfied_fixes` is the gate `reconcile_findings`
    /// uses to mark a finding verified.
    #[test]
    fn strict_satisfied_fixes_accepts_four_part_rubygems_versions() {
        let fixes = vec!["3.0.1.1".to_string()];
        let gem = strict_satisfied_fixes("rubygems", Some("3.1.1"), &fixes);
        assert_eq!(gem, fixes, "a recorded four-part gem fix must verify");
        let npm = strict_satisfied_fixes("npm", Some("3.1.1"), &fixes);
        assert!(npm.is_empty(), "npm must stay strict-semver and reject 3.0.1.1");
    }

    // --- Issue #17 / thread #16: finding reconciliation --------------------

    /// Seed a project, one component with an explicit ecosystem and a single
    /// finding in `status` carrying `fixes` as recorded fix versions. Used for
    /// the `resolved`-state dead end reported in thread #16 (stringio 3.1.1
    /// installed, recorded RubyGems fix 3.0.1.1).
    fn seed_component_with_finding(db: &Db, name: &str, version: &str, ecosystem: &str, status: &str, fixes: &str) -> String {
        let ts = now();
        let c = db.lock();
        let pid = new_id();
        c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)", params![pid, "SeedLab", ts, ts]).unwrap();
        let cid = new_id();
        c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)", params![cid, pid, name, version, ecosystem, ts, ts]).unwrap();
        c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, resolved_at, first_seen, last_seen, status_changed_at) VALUES ('f-seed',?1,?2,'CVE-2024-27280','osv-scanner','high',?3,?4,?5,?5,?5,?5)", params![pid, cid, status, fixes, ts]).unwrap();
        pid
    }

    /// Thread #16: a finding that landed as `resolved` (fixed but unverified —
    /// e.g. while the four-part RubyGems fix was still rejected by the strict
    /// comparison) must be promotable to `verified` by a later complete rescan
    /// whose report no longer mentions it and whose installed version satisfies
    /// the recorded fix. Before this, the absent-finding loop skipped every
    /// status other than `open`/`in_progress`, so `resolved` was a dead end:
    /// old findings could never heal even after the fix landed.
    #[test]
    fn resolved_finding_absent_from_complete_report_is_promoted_to_verified() {
        let db = Db::open_in_memory().unwrap();
        let pid = seed_component_with_finding(&db, "stringio", "3.1.1", "rubygems", "resolved", r#"["3.0.1.1"]"#);
        // The resolution happened in an earlier scan: promoting it must add the
        // verification without rewriting when and where it was resolved.
        {
            let c = db.lock();
            c.execute("UPDATE findings SET resolved_at = '2026-01-01T00:00:00.000Z', resolved_in_scan = 'scan-old' WHERE id = 'f-seed'", []).unwrap();
        }
        let run_id = new_id();
        let stats = reconcile_findings(&db, &pid, &run_id, &[], &["osv-scanner"]).unwrap();
        assert_eq!(stats.verified, 1, "a complete silent report plus a satisfied recorded fix must verify a resolved finding");
        let c = db.lock();
        let (status, verified_at, verified_in_scan, resolved_at, resolved_in_scan): (String, Option<String>, Option<String>, Option<String>, Option<String>) = c
            .query_row("SELECT status, verified_at, verified_in_scan, resolved_at, resolved_in_scan FROM findings WHERE id = 'f-seed'", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .unwrap();
        assert_eq!(status, "verified", "resolved must not be a dead end for verification");
        assert!(verified_at.is_some(), "verified_at must be set on promotion");
        assert_eq!(verified_in_scan.as_deref(), Some(run_id.as_str()), "verified_in_scan must name the verifying scan");
        assert_eq!(resolved_at.as_deref(), Some("2026-01-01T00:00:00.000Z"), "promotion keeps the original resolution moment");
        assert_eq!(resolved_in_scan.as_deref(), Some("scan-old"), "promotion keeps the scan that resolved the finding");
        let events: i64 = c.query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = 'f-seed' AND action = 'verified'", [], |r| r.get(0)).unwrap();
        assert_eq!(events, 1, "the verified end event is written exactly like the open-path one");
    }

    /// Counter-guard for the promotion: a `resolved` finding whose installed
    /// version satisfies no recorded fix stays resolved and unverified —
    /// absence from a report alone never fabricates verification.
    #[test]
    fn resolved_finding_without_satisfied_fix_stays_resolved_unverified() {
        let db = Db::open_in_memory().unwrap();
        let pid = seed_component_with_finding(&db, "stringio", "2.0.0", "rubygems", "resolved", "[]");
        let stats = reconcile_findings(&db, &pid, &new_id(), &[], &["osv-scanner"]).unwrap();
        assert_eq!(stats.verified, 0, "no recorded fix satisfied by the installed version means no verified claim");
        let c = db.lock();
        let (status, verified_at): (String, Option<String>) = c
            .query_row("SELECT status, verified_at FROM findings WHERE id = 'f-seed'", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(status, "resolved");
        assert!(verified_at.is_none(), "an unproven promotion must never stamp verified_at");
    }

    /// Terminal, intentional states stay terminal: an `ignored` finding with a
    /// satisfied fix must not be reopened, resolved or verified by a complete
    /// silent report.
    #[test]
    fn ignored_finding_is_never_rewritten_by_a_complete_silent_report() {
        let db = Db::open_in_memory().unwrap();
        let pid = seed_component_with_finding(&db, "stringio", "3.1.1", "rubygems", "ignored", r#"["3.0.1.1"]"#);
        let stats = reconcile_findings(&db, &pid, &new_id(), &[], &["osv-scanner"]).unwrap();
        assert_eq!(stats.verified, 0);
        assert_eq!(stats.resolved, 0);
        assert_eq!(stats.carried_over, 0);
        let c = db.lock();
        let status: String = c.query_row("SELECT status FROM findings WHERE id = 'f-seed'", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "ignored", "an intentional state is never rewritten by absence");
    }

    /// A test double for `osv-scanner` (GitHub Issue #17). Behaviour comes from
    /// a marker file `.fake-osv` found next to any scan-target argument: first
    /// line = exit code, remaining lines = the report written to
    /// `--output-file`. Without a marker it emulates the real tool on a tree
    /// with no package sources (no output file, stderr diagnostic, documented
    /// exit 128), so a concurrently running test that resolves the override
    /// still sees honest behaviour instead of a canned report.
    fn fake_osv_scanner(dir: &Path) -> String {
        let script = dir.join("fake-osv-scanner");
        std::fs::write(&script, "#!/bin/sh\n\
if [ \"$1\" = \"--version\" ]; then\n  echo \"osv-scanner version: 2.8.0-testdouble\"\n  exit 0\nfi\n\
out=\"\"\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--output-file\" ]; then out=\"$a\"; fi\n  prev=\"$a\"\ndone\n\
marker=\"\"\nfor a in \"$@\"; do\n  if [ -f \"$a/.fake-osv\" ]; then marker=\"$a/.fake-osv\"; break; fi\n  d=$(dirname \"$a\")\n  if [ -f \"$d/.fake-osv\" ]; then marker=\"$d/.fake-osv\"; break; fi\ndone\n\
if [ -z \"$marker\" ]; then\n  echo \"No package sources found, --help for usage information.\" >&2\n  exit 128\nfi\n\
code=$(head -n 1 \"$marker\")\nif [ -n \"$out\" ]; then tail -n +2 \"$marker\" > \"$out\"; fi\nexit \"$code\"\n")
            .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o755);
        }
        std::fs::set_permissions(&script, perms).unwrap();
        script.to_string_lossy().to_string()
    }

    /// One OSV report body: pillow 10.0.1 with a fixed-in-10.0.2 advisory.
    const FAKE_OSV_PILLOW_REPORT: &str = r#"{"results":[{"source":{"path":"/fake/requirements.txt"},"packages":[{"package":{"name":"pillow","version":"10.0.1","ecosystem":"PyPI","purl":"pkg:pypi/pillow@10.0.1"},"vulnerabilities":[{"id":"GHSA-fake-pillow","summary":"Fake pillow advisory for tests","affected":[{"package":{"name":"pillow","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"10.0.2"}]}]}]}]}]}]}"#;

    /// `EPHEMORA_OSV_SCANNER_PATH` is process-global while these tests run on
    /// parallel threads, so the override is taken under one lock and removed by
    /// the guard even when an assertion panics: a leaked override pointing at a
    /// deleted tempdir would make every later scan spawn a missing binary.
    static OSV_OVERRIDE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct OsvOverrideGuard;
    impl Drop for OsvOverrideGuard {
        fn drop(&mut self) { std::env::remove_var("EPHEMORA_OSV_SCANNER_PATH"); }
    }

    /// Run one full pipeline scan of an imported SBOM project (pillow 10.0.1 +
    /// transformers 5.27.1) against the fake osv-scanner whose behaviour the
    /// `.fake-osv` marker prescribes. Returns the run.
    ///
    /// `second_scan_engine` replaces the engine path for the scan under test:
    /// `None` keeps the test double, a path that does not exist reproduces an
    /// execution failure (the spawn error of a missing or broken install).
    async fn scan_with_fake_osv(dir: &Path, marker_body: &str, second_scan_engine: Option<&Path>) -> ScanRun {
        let _lock = OSV_OVERRIDE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let db_path = dir.join("t.db");
        std::fs::write(
            dir.join("app.cdx.json"),
            r#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[
                {"type":"library","name":"pillow","version":"10.0.1","purl":"pkg:pypi/pillow@10.0.1"},
                {"type":"library","name":"transformers","version":"5.27.1","purl":"pkg:pypi/transformers@5.27.1"}]}"#,
        ).unwrap();
        let db = Db::open(&db_path).unwrap();
        db.set_setting("engines", &json!({"syft": false, "osv": true, "grype": false, "trivy": false})).unwrap();
        let p = create_project(&db, &NewProject {
            name: "fake-osv".into(), source_type: "sbom".into(),
            local_path: Some(dir.join("app.cdx.json").to_string_lossy().to_string()), ..Default::default()
        }).unwrap();
        // Point the engine override at the test double for both scans, so the
        // real osv-scanner (installed on dev machines) never runs here.
        std::env::set_var("EPHEMORA_OSV_SCANNER_PATH", fake_osv_scanner(dir));
        let _osv_override = OsvOverrideGuard;
        // First scan with an empty, successful report: stores the components
        // without findings so the seeded finding below can reference them.
        std::fs::write(dir.join(".fake-osv"), "0\n{\"results\":[]}\n").unwrap();
        let _ = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        // Seed the already-fixed-but-open finding (Issue #17 case): recorded fix
        // 5.25.0 is satisfied by the installed transformers 5.27.1.
        {
            let c = db.lock();
            let cid: String = c.query_row("SELECT id FROM components WHERE project_id = ?1 AND name = 'transformers'", params![p.id], |r| r.get(0)).unwrap();
            let ts = now();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f-trans',?1,?2,'GHSA-fake-transformers','osv-scanner','high','open',?3,?4,?4,?4)", params![p.id, cid, r#"["5.25.0"]"#, ts]).unwrap();
        }
        // The scan under test: the marker now prescribes the real behaviour.
        std::fs::write(dir.join(".fake-osv"), marker_body).unwrap();
        if let Some(engine) = second_scan_engine {
            std::env::set_var("EPHEMORA_OSV_SCANNER_PATH", engine.to_string_lossy().as_ref());
        }
        let run = run_scan(&db, &p.id, &ScanRequest { trigger: "test".into(), use_network: false }).await.unwrap();
        run
    }

    /// Issue #17, the core case: osv-scanner exits 1 when it *reports findings*
    /// (documented return code), while writing a well-formed JSON report. That
    /// is a complete report, not an error — the absent transformers finding
    /// with a satisfied recorded fix must reconcile to `verified` instead of
    /// being carried over forever. Before the fix every non-zero exit pushed
    /// osv-scanner into `incomplete`, so no OSV finding could ever verify.
    #[tokio::test]
    async fn osv_exit_one_with_findings_report_is_a_complete_reconcilable_scan() {
        let dir = tempfile::tempdir().unwrap();
        let run = scan_with_fake_osv(dir.path(), &format!("1\n{FAKE_OSV_PILLOW_REPORT}\n"), None).await;
        assert_eq!(run.verified_now, 1, "exit 1 + findings-shaped report must reconcile like exit 0");
        assert_eq!(run.resolved_now, 1, "verification counts as closure, exactly like the exit-0 path");
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let c = db.lock();
        let (status, verified_in_scan): (String, Option<String>) = c
            .query_row("SELECT status, verified_in_scan FROM findings WHERE id = 'f-trans'", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(status, "verified", "the already-fixed finding must verify on an exit-1 report (Issue #17)");
        assert!(verified_in_scan.is_some(), "the verifying scan is recorded");
        let carried: i64 = c.query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = 'f-trans' AND action = 'carried_over'", [], |r| r.get(0)).unwrap();
        assert_eq!(carried, 0, "a complete exit-1 report is evidence, not silence");
        let pillow: i64 = c.query_row("SELECT COUNT(*) FROM findings WHERE vuln_id = 'GHSA-fake-pillow' AND status = 'open'", [], |r| r.get(0)).unwrap();
        assert_eq!(pillow, 1, "the reported foreign finding is ingested and stays open");
        let osv = run.engines.iter().find(|e| e.engine == ENGINE_OSV).expect("osv outcome recorded");
        assert_eq!(osv.status, "ok");
    }

    /// Fail-closed guard: exit 1 with a parseable JSON document that proves
    /// nothing — no `results` array at all, or an empty one, which contradicts
    /// the exit code that claims findings were reported. In both cases the
    /// finding stays open and counted as carried over.
    #[tokio::test]
    async fn osv_exit_one_without_results_shape_stays_fail_closed() {
        for body in ["{\"error\":\"scanner internal problem\"}", "{\"results\":[]}"] {
            let dir = tempfile::tempdir().unwrap();
            let run = scan_with_fake_osv(dir.path(), &format!("1\n{body}\n"), None).await;
            assert_eq!(run.verified_now, 0, "exit 1 with `{body}` must never verify");
            let db = Db::open(&dir.path().join("t.db")).unwrap();
            let c = db.lock();
            let status: String = c.query_row("SELECT status FROM findings WHERE id = 'f-trans'", [], |r| r.get(0)).unwrap();
            assert_eq!(status, "open", "fail closed: the finding stays open");
            let carried: i64 = c.query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = 'f-trans' AND action = 'carried_over'", [], |r| r.get(0)).unwrap();
            assert_eq!(carried, 1, "the carry-over is explained once");
        }
    }

    /// Fail-closed guard for every non-result exit: `2` sits in the documented
    /// band reserved for vulnerability result related *errors*, `127` is a
    /// general error and `128` means no packages were found. All three stay
    /// closed even when the output document happens to be well formed — only
    /// exit `1` with a findings-shaped report may close anything.
    #[tokio::test]
    async fn osv_error_exit_codes_stay_fail_closed_even_with_wellformed_report() {
        for code in [2, 127, 128] {
            let dir = tempfile::tempdir().unwrap();
            let run = scan_with_fake_osv(dir.path(), &format!("{code}\n{FAKE_OSV_PILLOW_REPORT}\n"), None).await;
            assert_eq!(run.verified_now, 0, "exit {code} must never verify");
            let db = Db::open(&dir.path().join("t.db")).unwrap();
            let c = db.lock();
            let status: String = c.query_row("SELECT status FROM findings WHERE id = 'f-trans'", [], |r| r.get(0)).unwrap();
            assert_eq!(status, "open", "exit {code} stays fail closed");
        }
    }

    /// Issue #17, the reporter's second coverage item: an execution failure must
    /// keep existing findings open end to end. Here the engine path points at
    /// nothing, so the spawn fails exactly like a missing or broken osv-scanner
    /// install; a timeout takes the same `Err` branch in `run_cmd`, records the
    /// outcome as `error` and is therefore absent from `ran_complete`.
    #[tokio::test]
    async fn osv_execution_failure_keeps_the_finding_open_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-osv-scanner");
        let run = scan_with_fake_osv(dir.path(), &format!("1\n{FAKE_OSV_PILLOW_REPORT}\n"), Some(&missing)).await;
        assert_eq!(run.verified_now, 0, "a scanner that never ran produces no evidence");
        assert_eq!(run.resolved_now, 0);
        let osv = run.engines.iter().find(|e| e.engine == ENGINE_OSV).expect("osv outcome recorded");
        assert_eq!(osv.status, "error", "the failed engine stays visible in the engine list");
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let c = db.lock();
        let status: String = c.query_row("SELECT status FROM findings WHERE id = 'f-trans'", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "open", "the finding survives a scanner that never ran");
        let carried: i64 = c.query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = 'f-trans' AND action = 'carried_over'", [], |r| r.get(0)).unwrap();
        assert_eq!(carried, 1, "the carry-over is explained once");
    }

    /// D3 completeness contract for OSV: a report only counts when it is
    /// parseable and actually examined packages. Exit 0 with unparsable JSON
    /// and a non-empty but package-less `results:[{}]` are incomplete —
    /// exactly like exit 1 with `results:[{}]` and exit 100 with a
    /// well-formed report — so the finding stays open and is carried over.
    /// Before D3 the exit-0 cases verified (parse error read as `ok`, and
    /// `res.success` trusted the package-less document): this test was red.
    #[tokio::test]
    async fn osv_incomplete_reports_never_close_findings() {
        let cases: [(&str, &str); 4] = [
            ("0", "not json at all"),
            ("0", r#"{"results":[{}]}"#),
            ("1", r#"{"results":[{}]}"#),
            ("100", FAKE_OSV_PILLOW_REPORT),
        ];
        for (code, body) in cases {
            let dir = tempfile::tempdir().unwrap();
            let run = scan_with_fake_osv(dir.path(), &format!("{code}\n{body}\n"), None).await;
            assert_eq!(run.verified_now, 0, "exit {code} with `{body}` must never verify");
            assert_eq!(run.resolved_now, 0, "exit {code} with `{body}` must never resolve");
            let db = Db::open(&dir.path().join("t.db")).unwrap();
            let c = db.lock();
            let status: String = c.query_row("SELECT status FROM findings WHERE id = 'f-trans'", [], |r| r.get(0)).unwrap();
            assert_eq!(status, "open", "exit {code} with `{body}` stays fail closed");
            let carried: i64 = c.query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = 'f-trans' AND action = 'carried_over'", [], |r| r.get(0)).unwrap();
            assert_eq!(carried, 1, "exit {code} with `{body}` is explained as carried over");
        }
    }

    /// D3 counterpart: exit 0 with a package-bearing report (packages
    /// examined, no vulnerabilities) is still complete and reconciles.
    #[tokio::test]
    async fn osv_exit_zero_with_package_bearing_report_is_complete() {
        let dir = tempfile::tempdir().unwrap();
        let run = scan_with_fake_osv(dir.path(), "0\n{\"results\":[{\"source\":{\"path\":\"/fake/requirements.txt\"},\"packages\":[{\"package\":{\"name\":\"pillow\",\"version\":\"10.0.1\",\"ecosystem\":\"PyPI\"},\"vulnerabilities\":[]}]}]}\n", None).await;
        assert_eq!(run.verified_now, 1, "exit 0 + packages examined must reconcile like the empty-results case");
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let status: String = db.lock().query_row("SELECT status FROM findings WHERE id = 'f-trans'", [], |r| r.get(0)).unwrap();
        assert_eq!(status, "verified");
    }
}
