//! Project, component, SBOM and schedule management.

use crate::db::{add_minutes, json_vec, new_id, now, parse_dt, to_json, Db};
use crate::util::bool_col;
use crate::models::*;
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

pub const SEV_ORDER: &str = "CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NewProject {
    pub name: String,
    pub source_type: String, // local | git | image | sbom | machine
    pub source_uri: Option<String>,
    pub local_path: Option<String>,
    pub description: Option<String>,
    pub tags: Vec<String>,
    /// Optional scan exclude patterns (WP4); normalized and validated via
    /// `crate::exclude::normalize_exclude_patterns` before they are stored.
    pub exclude_patterns: Vec<String>,
}

pub fn detect_kind(source_type: &str) -> &'static str {
    match source_type {
        "local" | "git" => "repo",
        "image" => "container",
        "sbom" => "sbom",
        "machine" => "machine",
        _ => "repo",
    }
}

/// Allowed project source types. `remote` is intentionally not supported: projects
/// of that type could be created but never scanned.
pub fn validate_source_type(source_type: &str) -> Result<()> {
    if !matches!(source_type, "local" | "git" | "image" | "sbom" | "machine") {
        return Err(anyhow!("unsupported source type {source_type}: source type must be one of local, git, image, sbom, machine"));
    }
    Ok(())
}

/// The existing "This computer" project, if any (deterministically the oldest).
pub fn find_machine_project(db: &Db) -> Result<Option<Project>> {
    let mut ps: Vec<Project> = list_projects(db)?.into_iter().filter(|p| p.source_type == crate::machine::SOURCE_TYPE).collect();
    ps.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    Ok(ps.into_iter().next())
}

/// Idempotent "This computer" project: at most one per database. A second call
/// returns the existing project unchanged (created=false).
pub fn ensure_machine_project(db: &Db, hostname: &str) -> Result<(Project, bool)> {
    if let Some(p) = find_machine_project(db)? {
        return Ok((p, false));
    }
    let p = create_project(
        db,
        &NewProject {
            name: format!("This computer — {hostname}"),
            source_type: crate::machine::SOURCE_TYPE.into(),
            description: Some("Scans the software installed on this computer.".into()),
            ..Default::default()
        },
    )?;
    Ok((p, true))
}

/// H2: shared `local_path` validation for project CREATE and UPDATE.
/// `local` projects scan a directory, `sbom` imports read one SBOM file — a
/// missing path or a path of the wrong kind is rejected with an error that
/// names the path, never stored silently (the scan would fail later on a
/// missing folder / SBOM file). Other source types (git/image/machine) do
/// not take a user-supplied `local_path` and stay unchecked.
fn validate_project_path(source_type: &str, p: &str) -> Result<()> {
    let path = Path::new(p);
    match source_type {
        "local" => {
            if !path.exists() { return Err(anyhow!("Path does not exist: {p}")); }
            if !path.is_dir() { return Err(anyhow!("Path is not a directory: {p}")); }
        }
        "sbom" => {
            if !path.exists() { return Err(anyhow!("Path does not exist: {p}")); }
            if !path.is_file() { return Err(anyhow!("Path is not a file: {p}")); }
        }
        _ => {}
    }
    Ok(())
}

pub fn create_project(db: &Db, req: &NewProject) -> Result<Project> {
    let name = req.name.trim();
    if name.is_empty() {
        return Err(anyhow!("A project name is required"));
    }
    let source_type = if req.source_type.is_empty() { "local".into() } else { req.source_type.clone() };
    validate_source_type(&source_type)?;
    if let Some(p) = &req.local_path {
        validate_project_path(&source_type, p)?;
    }
    let id = new_id();
    let ts = now();
    // Exclude patterns are normalized/validated once at the boundary so every
    // consumer (walkers, Syft translation, UI) sees the same canonical list.
    let exclude_patterns = crate::exclude::normalize_exclude_patterns(&req.exclude_patterns).map_err(|e| anyhow!(e))?;
    let c = db.lock();
    c.execute(
        "INSERT INTO projects (id, name, kind, source_type, source_uri, local_path, description, tags, exclude_patterns, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?10)",
        params![id, name, detect_kind(&source_type), source_type, req.source_uri, req.local_path, req.description, to_json(&req.tags), to_json(&exclude_patterns), ts],
    )?;
    // Every project gets a default schedule row (disabled) so "scan automatically" is a toggle away.
    c.execute("INSERT OR IGNORE INTO scan_schedules (project_id, enabled, interval_minutes) VALUES (?1, 0, 60)", params![id])?;
    drop(c);
    get_project(db, &id)?.ok_or_else(|| anyhow!("project not found after insert"))
}

/// Update a project. `None` leaves a field unchanged; for the list-valued
/// fields `Some(vec![])` clears them. `exclude_patterns` must already be
/// normalized (callers go through `crate::exclude::normalize_exclude_patterns`
/// so API/CLI share the same validation and errors).
pub fn update_project(db: &Db, id: &str, name: Option<&str>, description: Option<&str>, local_path: Option<&str>, source_uri: Option<&str>, tags: Option<Vec<String>>, exclude_patterns: Option<Vec<String>>) -> Result<()> {
    // H2: a supplied `local_path` is validated like at CREATE (existence and
    // kind, per the project's source type) — a typo'd path must not be stored
    // silently. The project lookup also keeps the "not found" error ahead of
    // any write.
    if let Some(p) = local_path {
        let c = db.lock();
        let source_type: Option<String> = c.query_row("SELECT source_type FROM projects WHERE id = ?1", params![id], |r| r.get(0)).optional()?;
        let Some(source_type) = source_type else { return Err(anyhow!("project {id} not found")); };
        validate_project_path(&source_type, p)?;
    }
    let c = db.lock();
    let n = c.execute(
        "UPDATE projects SET name = COALESCE(?2, name), description = COALESCE(?3, description), local_path = COALESCE(?4, local_path), source_uri = COALESCE(?5, source_uri), tags = COALESCE(?6, tags), exclude_patterns = COALESCE(?7, exclude_patterns), updated_at = ?8 WHERE id = ?1",
        params![id, name, description, local_path, source_uri, tags.map(|t| to_json(&t)), exclude_patterns.map(|t| to_json(&t)), now()],
    )?;
    if n == 0 { return Err(anyhow!("project {id} not found")); }
    Ok(())
}

/// Returns `false` when no project with that id exists (callers turn this into
/// a 404 / CLI error instead of a silent 200 "ok").
pub fn delete_project(db: &Db, id: &str) -> Result<bool> {
    let c = db.lock();
    let n = c.execute("DELETE FROM projects WHERE id = ?1", params![id])?;
    Ok(n > 0)
}

pub fn get_project(db: &Db, id: &str) -> Result<Option<Project>> {
    Ok(list_projects_where(db, "p.id = ?1", params![id])?.into_iter().next())
}

pub fn list_projects(db: &Db) -> Result<Vec<Project>> {
    list_projects_where(db, "1 = 1", params![])
}

fn list_projects_where(db: &Db, r#where: &str, args: impl rusqlite::Params) -> Result<Vec<Project>> {
    let c = db.lock();
    list_projects_conn(&c, r#where, args)
}

/// Same as `list_projects` but on an existing connection (no locking).
pub fn list_projects_conn(c: &rusqlite::Connection, r#where: &str, args: impl rusqlite::Params) -> Result<Vec<Project>> {
    // F2 (Diana): the buckets are disjoint — `resolved_findings` counts ONLY
    // `resolved`, the new `ignored_findings` counts ONLY `ignored`. Before
    // this split an ignored finding landed in the resolved bucket, so the
    // UI's awaiting-verification number was inflated by every ignore.
    let sql = format!(
        "SELECT p.id, p.name, p.kind, p.source_type, p.source_uri, p.local_path, p.description, p.created_at, p.updated_at, p.tags,
                (SELECT COUNT(*) FROM components c WHERE c.project_id = p.id),
                (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status IN ('open','in_progress')),
                (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status IN ('open','in_progress') AND f.severity = 'critical'),
                (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status IN ('open','in_progress') AND f.severity = 'high'),
                (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status IN ('open','in_progress') AND f.severity = 'medium'),
                (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status IN ('open','in_progress') AND f.severity = 'low'),
                (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status = 'resolved'),
                (SELECT COUNT(*) FROM findings f WHERE f.project_id = p.id AND f.status = 'ignored'),
                0,
                (SELECT started_at FROM scan_runs r WHERE r.project_id = p.id ORDER BY started_at DESC LIMIT 1),
                (SELECT status FROM scan_runs r WHERE r.project_id = p.id ORDER BY started_at DESC LIMIT 1),
                IFNULL(s.enabled, 0), IFNULL(s.interval_minutes, 60), s.next_run_at,
                p.exclude_patterns
         FROM projects p LEFT JOIN scan_schedules s ON s.project_id = p.id WHERE {where} ORDER BY p.name COLLATE NOCASE"
    );
    let mut stmt = c.prepare(&sql)?;
    let rows = stmt
        .query_map(args, |r| {
            let enabled: i64 = r.get(21)?;
            Ok(Project {
                id: r.get(0)?, name: r.get(1)?, kind: r.get(2)?, source_type: r.get(3)?, source_uri: r.get(4)?, local_path: r.get(5)?,
                description: r.get(6)?, created_at: r.get(7)?, updated_at: r.get(8)?, tags: json_vec(r.get(9)?),
                components: r.get(10)?, open_findings: r.get(11)?, critical_findings: r.get(12)?, high_findings: r.get(13)?,
                medium_findings: r.get(14)?, low_findings: r.get(15)?, resolved_findings: r.get(16)?, ignored_findings: r.get(17)?,
                outdated_components: 0, last_scan_at: r.get::<_, Option<String>>(19)?, last_scan_status: r.get::<_, Option<String>>(20)?,
                schedule: Some(ScanSchedule { enabled: enabled != 0, interval_minutes: r.get(22)?, next_run_at: r.get(23)? }),
                exclude_patterns: json_vec::<String>(Some(r.get::<_, String>(24)?)),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // outdated count is computed properly below (numeric-aware)
    let mut out = rows;
    for p in out.iter_mut() {
        p.outdated_components = count_outdated(c, &p.id)?;
    }
    Ok(out)
}

pub fn count_outdated(c: &Connection, project_id: &str) -> Result<i64> {
    let mut stmt = c.prepare("SELECT version, latest_version FROM components WHERE project_id = ?1 AND version IS NOT NULL AND latest_version IS NOT NULL AND latest_version != ''")?;
    let rows = stmt.query_map(params![project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows.iter().filter(|(v, l)| crate::version::is_older(v, l)).count() as i64)
}

pub const COMPONENT_SELECT: &str = "SELECT c.id, c.project_id, c.name, c.version, c.ecosystem, c.purl, c.cpe, c.license, c.found_by, c.direct, c.is_container, c.latest_version, c.latest_check_at, c.created_at, c.updated_at,
  (SELECT COUNT(*) FROM findings f WHERE f.component_id = c.id AND f.status IN ('open','in_progress')),
  (SELECT f.severity FROM findings f WHERE f.component_id = c.id AND f.status IN ('open','in_progress') ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC LIMIT 1)
  FROM components c";

pub fn component_from_row(r: &rusqlite::Row) -> rusqlite::Result<Component> {
    Ok(Component {
        id: r.get(0)?, project_id: r.get(1)?, name: r.get(2)?, version: r.get(3)?, ecosystem: r.get(4)?, purl: r.get(5)?, cpe: r.get(6)?,
        license: r.get(7)?, found_by: r.get(8)?, direct: bool_col(r, 9)?, is_container: bool_col(r, 10)?,
        latest_version: r.get(11)?, latest_check_at: r.get(12)?, created_at: r.get(13)?, updated_at: r.get(14)?,
        open_findings: r.get(15)?, highest_severity: r.get(16)?, ..Default::default()
    })
}

pub fn list_components(db: &Db, project_id: Option<&str>, q: Option<&str>, ecosystem: Option<&str>, vulnerable_only: bool, outdated_only: bool, page: i64, per_page: i64) -> Result<(Vec<Component>, i64)> {
    let c = db.lock();
    let mut w = vec!["1 = 1".to_string()];
    let mut args: Vec<crate::db::SqlVal> = vec![];
    if let Some(p) = project_id { w.push("c.project_id = ?".into()); args.push(crate::db::SqlVal::S(p.to_string())); }
    if let Some(q) = q.filter(|q| !q.trim().is_empty()) { w.push("(c.name LIKE ? OR c.purl LIKE ?)".into()); args.push(crate::db::SqlVal::S(format!("%{}%", q.trim()))); args.push(crate::db::SqlVal::S(format!("%{}%", q.trim()))); }
    if let Some(e) = ecosystem.filter(|e| !e.is_empty() && *e != "all") { w.push("c.ecosystem = ?".into()); args.push(crate::db::SqlVal::S(e.to_string())); }
    if vulnerable_only { w.push("EXISTS (SELECT 1 FROM findings f WHERE f.component_id = c.id AND f.status IN ('open','in_progress'))".into()); }
    let where_sql = format!("WHERE {}", w.join(" AND "));
    let all = c.prepare(&format!("{COMPONENT_SELECT} {where_sql} ORDER BY c.name COLLATE NOCASE"))?.query_map(rusqlite::params_from_iter(args.iter()), component_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    let all: Vec<Component> = all.into_iter().filter(|c| !outdated_only || (c.version.is_some() && c.latest_version.as_ref().map(|l| crate::version::is_older(c.version.as_deref().unwrap_or(""), l)).unwrap_or(false))).collect();
    let total = all.len() as i64;
    let per_page = per_page.clamp(1, 500);
    let start = ((page.max(1) - 1) * per_page) as usize;
    Ok((all.into_iter().skip(start).take(per_page as usize).collect(), total))
}

pub fn component_detail(db: &Db, id: &str) -> Result<Option<(Component, Vec<Finding>)>> {
    let c = db.lock();
    let comp = c.query_row(&format!("{COMPONENT_SELECT} WHERE c.id = ?1"), params![id], component_from_row).optional()?;
    let Some(comp) = comp else { return Ok(None) };
    let findings = crate::findings::findings_query(&c, "f.component_id = ?1", rusqlite::params![id])?;
    Ok(Some((comp, findings)))
}

pub fn count_components(c: &Connection, project_id: &str) -> Result<i64> {
    Ok(c.query_row("SELECT COUNT(*) FROM components WHERE project_id = ?1", params![project_id], |r| r.get(0))?)
}

/// Replace the inventory of a project (components + edges + SBOM) atomically.
/// Components keep their ids when identity (purl or name+version) is unchanged,
/// so findings stay attached across scans.
///
/// WP4 (exclude patterns): the inventory is *replaced* per scan, so components
/// that live under a path the project now excludes are absent from `comps` and
/// are removed here together with the findings attached to them (the findings
/// table cascades on component delete) — they leave the open set with their
/// component. Components that also exist outside the excluded paths keep their
/// ids and findings; the reconciler (`crate::scan::reconcile_findings`) then
/// decides kept/resolved/reopened from what the engines still report. Setting
/// or removing patterns therefore changes the inventory exactly on the next
/// rescan, deterministically in both directions.
pub fn store_inventory(db: &Db, project_id: &str, sbom_text: Option<&str>, comps: &[Component], edges: &[(String, String)], generated_by: Option<&str>) -> Result<(usize, usize)> {
    db.tx(|tx| {
        let ts = now();
        // Map new components onto existing rows by package identity. Matching by
        // name/ecosystem (not only exact purl/version) keeps component ids stable
        // when a package is upgraded, so findings and their evidence survive rescans.
        let mut existing: Vec<(String, String, String, String, String)> = tx
            .prepare("SELECT id, COALESCE(purl, ''), name, COALESCE(version, ''), ecosystem FROM components WHERE project_id = ?1")?
            .query_map(params![project_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let base_purl = |p: &str| -> String {
            let p = p.split('?').next().unwrap_or(p);
            // pkg:npm/vite@5.4.21 -> pkg:npm/vite
            if let Some(at) = p.rfind('@') {
                if at > p.find('/').map(|i| i.saturating_add(1)).unwrap_or(0) { return p[..at].to_lowercase(); }
            }
            p.to_lowercase()
        };
        let mut id_map: std::collections::HashMap<String, String> = Default::default();
        let mut used: std::collections::HashSet<String> = Default::default();
        for comp in comps {
            let purl = comp.purl.clone().unwrap_or_default();
            let bpur = if purl.is_empty() { String::new() } else { base_purl(&purl) };
            let name_l = comp.name.to_lowercase();
            let ver = comp.version.clone().unwrap_or_default();
            let pick = |pred: &dyn Fn(&(String, String, String, String, String)) -> bool| -> Option<String> {
                existing.iter().find(|e| !used.contains(&e.0) && pred(e)).map(|e| e.0.clone())
            };
            let mut found: Option<String> = None;
            if !purl.is_empty() {
                found = pick(&|e| !e.1.is_empty() && e.1.eq_ignore_ascii_case(&purl));
                if found.is_none() { found = pick(&|e| !e.1.is_empty() && base_purl(&e.1) == bpur && e.2.eq_ignore_ascii_case(&comp.name)); }
            }
            if found.is_none() {
                found = pick(&|e| e.2.eq_ignore_ascii_case(&comp.name) && e.4.eq_ignore_ascii_case(&comp.ecosystem));
            }
            if found.is_none() {
                found = pick(&|e| e.2.to_lowercase() == name_l && e.3.eq_ignore_ascii_case(&ver));
            }
            if let Some(eid) = found {
                used.insert(eid.clone());
                id_map.insert(comp.id.clone(), eid);
            }
        }
        tx.execute("DELETE FROM component_edges WHERE project_id = ?1", params![project_id])?;
        // Upsert in place (never DELETE + re-INSERT: findings reference components with ON DELETE CASCADE)
        let mut n = 0;
        let mut final_ids: Vec<String> = Vec::new();
        for comp in comps {
            let id = id_map.get(&comp.id).cloned().unwrap_or_else(|| comp.id.clone());
            // if two components map to the same existing id, keep the first and give others fresh ids
            let id = if final_ids.contains(&id) { new_id() } else { id };
            id_map.insert(comp.id.clone(), id.clone());
            final_ids.push(id.clone());
            let old_ver: Option<String> = tx.query_row("SELECT version FROM components WHERE id = ?1", params![id], |r| r.get(0)).optional().ok().flatten();
            let version_changed = old_ver.as_deref().is_some() && old_ver.as_deref() != comp.version.as_deref();
            tx.execute(
                "INSERT INTO components (id, project_id, name, version, ecosystem, purl, cpe, license, found_by, direct, is_container, latest_version, latest_check_at, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?14)
                 ON CONFLICT(id) DO UPDATE SET
                   name = excluded.name, version = excluded.version, ecosystem = excluded.ecosystem,
                   purl = excluded.purl, cpe = excluded.cpe,
                   -- S16: a source that reports no license for a component must
                   -- not wipe the license an earlier scan recorded — NULL means
                   -- unknown to this source, never license removed.
                   license = COALESCE(excluded.license, components.license), found_by = excluded.found_by,
                   direct = excluded.direct, is_container = excluded.is_container,
                   latest_version = CASE WHEN ?15 = 1 THEN NULL ELSE components.latest_version END,
                   latest_check_at = CASE WHEN ?15 = 1 THEN NULL ELSE components.latest_check_at END,
                   updated_at = excluded.updated_at",
                params![id, project_id, comp.name, comp.version, comp.ecosystem, comp.purl, comp.cpe, comp.license, comp.found_by, comp.direct as i64, comp.is_container as i64, comp.latest_version, comp.latest_check_at, ts, version_changed as i64],
            )?;
            n += 1;
        }
        // Remove components that are no longer part of the inventory (their findings cascade).
        let stale: Vec<String> = tx
            .prepare("SELECT id FROM components WHERE project_id = ?1 AND id NOT IN (SELECT value FROM json_each(?2))")?
            .query_map(params![project_id, serde_json::to_string(&final_ids).unwrap_or_else(|_| "[]".into())], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for id in stale {
            tx.execute("DELETE FROM components WHERE id = ?1", params![id])?;
        }
        let mut ne = 0;
        for (from, to) in edges {
            let (Some(f), Some(t)) = (id_map.get(from), id_map.get(to)) else { continue };
            if f == t { continue; }
            ne += tx.execute("INSERT OR IGNORE INTO component_edges (project_id, from_comp, to_comp) VALUES (?1, ?2, ?3)", params![project_id, f, t])?;
        }
        if let Some(sbom) = sbom_text {
            tx.execute(
                "INSERT INTO sboms (project_id, sbom, component_count, generated_by, generated_at) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(project_id) DO UPDATE SET sbom = excluded.sbom, component_count = excluded.component_count, generated_by = excluded.generated_by, generated_at = excluded.generated_at",
                params![project_id, sbom, n as i64, generated_by, ts],
            )?;
        }
        existing.clear();
        Ok((n, ne))
    })
}

pub fn get_sbom(db: &Db, project_id: &str) -> Result<Option<(String, i64, Option<String>, String)>> {
    let c = db.lock();
    Ok(c.query_row("SELECT sbom, component_count, generated_by, generated_at FROM sboms WHERE project_id = ?1", params![project_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).optional()?)
}

pub fn find_component_for_match(c: &Connection, project_id: &str, purl: Option<&str>, name: &str, version: Option<&str>, package_type: &str) -> Result<Option<String>> {
    let norm = |p: &str| p.split('?').next().unwrap_or(p).to_lowercase();
    if let Some(p) = purl {
        let np = norm(p);
        let stripped = split_purl_version(&np).0;
        let mut stmt = c.prepare("SELECT id, purl, name, version FROM components WHERE project_id = ?1 AND purl IS NOT NULL")?;
        let rows = stmt.query_map(params![project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, Option<String>>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        for (id, cp, _n, cv) in &rows {
            let cpn = norm(cp);
            if cpn == np { return Ok(Some(id.clone())); }
            let (cbase, cver) = split_purl_version(&cpn);
            if cbase == stripped && (version.is_none() || Some(cver.as_str()) == Some(version.map(|v| v.to_lowercase()).as_deref().unwrap_or("")) || cv.as_deref().map(|v| v.eq_ignore_ascii_case(version.unwrap_or(""))).unwrap_or(false)) {
                return Ok(Some(id.clone()));
            }
        }
    }
    let eco = match package_type {
        "npm" | "javascript" => Some("npm"), "python" | "pip" | "python-pkg" => Some("pypi"), "cargo" | "rust" => Some("cargo"),
        "go" | "gomod" => Some("go"), "java-archive" | "jar" | "maven" => Some("maven"), "nuget" | "dotnet" => Some("nuget"),
        "gem" | "ruby" => Some("gem"), _ => None,
    };
    let lname = name.to_lowercase();
    let mut stmt = c.prepare("SELECT id, name, version, ecosystem FROM components WHERE project_id = ?1")?;
    let rows = stmt.query_map(params![project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, String>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, n, v, e) in rows {
        if eco.map(|x| x != e).unwrap_or(false) { continue; }
        let nn = n.to_lowercase();
        let name_ok = nn == lname || nn.ends_with(&format!("/{lname}")) || nn.ends_with(&format!(":{lname}")) || nn == format!("{}:{}", lname, lname) || lname.ends_with(&format!(":{nn}"));
        if name_ok && (version.is_none() || v.as_deref() == version) {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

fn split_purl_version(purl: &str) -> (String, String) {
    match purl.rsplit_once('@') {
        Some((a, b)) if !b.contains('/') => (a.to_string(), b.to_string()),
        _ => (purl.to_string(), String::new()),
    }
}

pub fn set_schedule(db: &Db, project_id: &str, enabled: bool, interval_minutes: i64) -> Result<()> {
    let interval = interval_minutes.clamp(5, 60 * 24 * 30);
    let c = db.lock();
    c.execute(
        "INSERT INTO scan_schedules (project_id, enabled, interval_minutes, next_run_at) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(project_id) DO UPDATE SET enabled = excluded.enabled, interval_minutes = excluded.interval_minutes,
           next_run_at = CASE WHEN excluded.enabled = 0 THEN NULL
                              WHEN scan_schedules.enabled = 0 AND excluded.enabled = 1 THEN excluded.next_run_at
                              ELSE scan_schedules.next_run_at END",
        params![project_id, enabled as i64, interval, if enabled { Some(add_minutes(interval)) } else { None }],
    )?;
    Ok(())
}

pub fn due_scheduled_projects(db: &Db) -> Result<Vec<String>> {
    let c = db.lock();
    let now_ts = now();
    let mut stmt = c.prepare("SELECT project_id, next_run_at FROM scan_schedules WHERE enabled = 1 AND (next_run_at IS NULL OR next_run_at <= ?1)")?;
    let rows = stmt.query_map(params![now_ts], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let mut due = Vec::new();
    for (pid, next) in rows {
        let ok = next.and_then(|n| parse_dt(&n)).map(|d| d <= chrono::Utc::now()).unwrap_or(true);
        if ok { due.push(pid); }
    }
    Ok(due)
}

/// Record that a scan ran and advance `next_run_at`. Only a schedule that is
/// actually enabled is touched: a manual scan on a project with a disabled
/// schedule must never invent a phantom next run (the UI would show a
/// scheduled rescan that no background loop will ever perform).
pub fn schedule_ran(db: &Db, project_id: &str) -> Result<()> {
    let c = db.lock();
    let row: Option<(i64, Option<i64>)> = c
        .query_row(
            "SELECT enabled, interval_minutes FROM scan_schedules WHERE project_id = ?1",
            params![project_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((enabled, interval)) = row else { return Ok(()) };
    if enabled == 0 {
        return Ok(());
    }
    c.execute(
        "UPDATE scan_schedules SET last_run_at = ?3, next_run_at = ?2 WHERE project_id = ?1",
        params![project_id, add_minutes(interval.unwrap_or(60)), now()],
    )?;
    Ok(())
}

/// Graph projection for the dependency graph view: project → components → edges → CVEs.
pub fn dependency_graph(db: &Db, project_id: &str) -> Result<Value> {
    let c = db.lock();
    let mut stmt = c.prepare(&format!("{COMPONENT_SELECT} WHERE c.project_id = ?1"))?;
    let comps = stmt.query_map(params![project_id], component_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    let mut est = c.prepare("SELECT from_comp, to_comp FROM component_edges WHERE project_id = ?1")?;
    let edges = est.query_map(params![project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let project = c.query_row("SELECT name, source_type, source_uri, local_path FROM projects WHERE id = ?1", params![project_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?))).optional()?;
    let Some((pname, ptype, puri, ppath)) = project else { return Err(anyhow!("project not found")) };
    let mut nodes: Vec<Value> = vec![serde_json::json!({"id": format!("project:{project_id}"), "type": "project", "data": {"label": pname, "kind": ptype, "uri": puri.or(ppath), "components": comps.len()}})];
    let mut out_edges: Vec<Value> = vec![];
    let mut seen_cves: std::collections::HashSet<String> = Default::default();
    let mut fstmt = c.prepare("SELECT f.id, COALESCE(f.cve_id, f.vuln_id), f.vuln_id, f.severity, f.score, f.status, f.fix_versions, f.epss, f.kev, f.verified_at, f.engine FROM findings f WHERE f.component_id = ?1 AND f.status != 'ignored'")?;
    for comp in &comps {
        let cid = format!("comp:{}", comp.id);
        let label = match &comp.version { Some(v) => format!("{}\n{}", comp.name, v), None => comp.name.clone() };
        nodes.push(serde_json::json!({"id": cid, "type": "component", "data": {
            "label": label, "name": comp.name, "version": comp.version, "ecosystem": comp.ecosystem, "purl": comp.purl, "direct": comp.direct,
            "is_container": comp.is_container, "open_findings": comp.open_findings, "severity": comp.highest_severity, "latest": comp.latest_version, "outdated": comp.version.as_ref().zip(comp.latest_version.as_ref()).map(|(v,l)| crate::version::is_older(v,l)).unwrap_or(false)
        }}));
        if comp.direct && !comp.is_container {
            out_edges.push(serde_json::json!({"id": format!("e:root:{project_id}:{}", comp.id), "source": format!("project:{project_id}"), "target": cid, "kind": "direct"}));
        }
        let findings = fstmt.query_map(params![comp.id], |r| Ok((
            r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, Option<f64>>(4)?,
            r.get::<_, String>(5)?, json_vec::<String>(r.get(6)?), r.get::<_, Option<f64>>(7)?, bool_col(r, 8)?, r.get::<_, Option<String>>(9)?, r.get::<_, String>(10)?,
        )))?.collect::<rusqlite::Result<Vec<_>>>()?;
        for (fid, vuln, raw_id, sev, score, status, fixes, epss, kev, verified_at, engine) in findings {
            let nid = format!("cve:{vuln}");
            if seen_cves.insert(nid.clone()) {
                let fix = fixes.first().cloned();
                nodes.push(serde_json::json!({"id": nid, "type": "cve", "data": {
                    "label": vuln, "severity": sev, "score": score, "epss": epss, "kev": kev, "fix": fix.clone(),
                    "fix_available": fix.is_some(), "vuln_id": vuln,
                }}));
            }
            // edge keeps per-finding context (status of this project's finding)
            out_edges.push(serde_json::json!({
                "id": format!("e:{fid}"), "source": cid, "target": nid, "kind": "vulnerability",
                "data": {"finding_id": fid, "status": status, "severity": sev, "verified": verified_at.is_some(), "engine": engine, "raw_id": raw_id, "fix": fixes.first().cloned()}
            }));
        }
    }
    for (f, t) in &edges {
        out_edges.push(serde_json::json!({"id": format!("e:dep:{f}:{t}"), "source": format!("comp:{f}"), "target": format!("comp:{t}"), "kind": "dependency"}));
    }
    Ok(serde_json::json!({"project_id": project_id, "nodes": nodes, "edges": out_edges, "note": "Edges come from the SBOM (lockfile) dependencies and recorded findings only. No hypothetical links."}))
}

/// Run git to update a cloned repository (fast-forward only).
pub async fn pull_git_repo(path: &str) -> Result<String> {
    let out = tokio::process::Command::new("git").args(["-C", path, "pull", "--ff-only"]).output().await?;
    if !out.status.success() {
        return Err(anyhow!("git pull failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Clone (or reuse) a git repository into the local cache directory.
pub async fn ensure_git_repo(url: &str, cache_dir: &Path) -> Result<String> {
    std::fs::create_dir_all(cache_dir)?;
    let slug: String = url.trim_end_matches('/').rsplit('/').next().unwrap_or("repo").trim_end_matches(".git").chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let host: String = url.split('/').nth(2).unwrap_or("git").chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let target = cache_dir.join(format!("{host}-{slug}"));
    if target.join(".git").exists() {
        let _ = pull_git_repo(&target.to_string_lossy()).await;
        return Ok(target.to_string_lossy().to_string());
    }
    let out = tokio::process::Command::new("git")
        .args(["clone", "--depth", "1", url, &target.to_string_lossy()])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .await?;
    if !out.status.success() {
        return Err(anyhow!("git clone failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(target.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_project_reports_missing_id_instead_of_silent_ok() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        // unknown id: not a silent success — callers must surface 404 / CLI error
        assert!(!delete_project(&db, "does-not-exist").unwrap());
        let req = NewProject { name: "real".into(), source_type: "local".into(), ..Default::default() };
        let p = create_project(&db, &req).unwrap();
        assert!(delete_project(&db, &p.id).unwrap(), "existing project must delete");
        assert!(!delete_project(&db, &p.id).unwrap(), "second delete must report missing");
        assert!(list_projects(&db).unwrap().is_empty());
    }

    #[test]
    fn create_project_rejects_remote_source_type() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let req = NewProject { name: "legacy".into(), source_type: "remote".into(), ..Default::default() };
        let err = create_project(&db, &req).unwrap_err().to_string();
        assert!(err.contains("unsupported source type remote"), "unexpected error: {err}");
        assert!(err.contains("local, git, image, sbom"), "unexpected error: {err}");
    }

    #[test]
    fn machine_project_is_idempotent_and_named_after_the_host() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let (first, created1) = ensure_machine_project(&db, "mbp.local").unwrap();
        assert!(created1);
        assert_eq!(first.name, "This computer — mbp.local");
        assert_eq!(first.source_type, "machine");
        assert_eq!(first.kind, "machine");
        // second call returns the SAME project, no duplicate rows
        let (second, created2) = ensure_machine_project(&db, "mbp.local").unwrap();
        assert!(!created2);
        assert_eq!(second.id, first.id);
        assert_eq!(list_projects(&db).unwrap().len(), 1);
        assert_eq!(find_machine_project(&db).unwrap().unwrap().id, first.id);
    }

    #[test]
    fn machine_project_is_not_confused_with_other_projects() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let other = create_project(&db, &NewProject { name: "webapp".into(), source_type: "local".into(), ..Default::default() }).unwrap();
        let (machine, _) = ensure_machine_project(&db, "host").unwrap();
        assert_ne!(other.id, machine.id);
        assert_eq!(find_machine_project(&db).unwrap().unwrap().id, machine.id, "only source_type=machine counts");
    }

    #[test]
    fn create_project_accepts_local_directory() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        let req = NewProject {
            name: "Local app".into(),
            source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()),
            ..Default::default()
        };
        let project = create_project(&db, &req).unwrap();
        assert_eq!(project.source_type, "local");
        assert_eq!(project.kind, "repo");
    }

    /// H2: a project UPDATE must validate a supplied `local_path` like CREATE
    /// does — a nonexistent path or a path of the wrong kind is rejected with
    /// an error that names the path, never stored silently (the next scan
    /// would fail on a missing folder).
    #[test]
    fn update_project_validates_local_path_for_local_projects() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let root = dir.path().join("app");
        std::fs::create_dir_all(&root).unwrap();
        let p = create_project(&db, &NewProject {
            name: "local".into(), source_type: "local".into(),
            local_path: Some(root.to_string_lossy().to_string()), ..Default::default()
        }).unwrap();
        // nonexistent path → rejected, the error names the path
        let missing = dir.path().join("nope");
        let err = update_project(&db, &p.id, None, None, Some(missing.to_str().unwrap()), None, None, None).unwrap_err().to_string();
        assert!(err.contains("Path does not exist"), "unexpected error: {err}");
        assert!(err.contains(missing.to_str().unwrap()), "error must name the path: {err}");
        // a regular file is not a directory
        let file = dir.path().join("file.txt");
        std::fs::write(&file, "x").unwrap();
        let err = update_project(&db, &p.id, None, None, Some(file.to_str().unwrap()), None, None, None).unwrap_err().to_string();
        assert!(err.contains("not a directory"), "unexpected error: {err}");
        assert!(err.contains(file.to_str().unwrap()), "error must name the path: {err}");
        // a rejected update leaves the stored path untouched
        assert_eq!(get_project(&db, &p.id).unwrap().unwrap().local_path.as_deref(), Some(root.to_string_lossy().as_ref()));
        // an existing directory is accepted and stored
        update_project(&db, &p.id, None, None, Some(root.to_string_lossy().as_ref()), None, None, None).unwrap();
        assert_eq!(get_project(&db, &p.id).unwrap().unwrap().local_path.as_deref(), Some(root.to_string_lossy().as_ref()));
    }

    /// H2: SBOM projects reference one SBOM FILE as `local_path` — CREATE and
    /// UPDATE both validate it (existence + is-a-file), with the path in the
    /// error. A project without any path stays creatable (the scan reports
    /// "SBOM file missing" later, as before).
    #[test]
    fn sbom_project_paths_are_validated_at_create_and_update() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let sbom = dir.path().join("doc.cdx.json");
        std::fs::write(&sbom, "{}").unwrap();
        // nonexistent SBOM path → rejected at CREATE, error names the path
        let missing = dir.path().join("missing.cdx.json");
        let err = create_project(&db, &NewProject {
            name: "sbom".into(), source_type: "sbom".into(),
            local_path: Some(missing.to_string_lossy().to_string()), ..Default::default()
        }).unwrap_err().to_string();
        assert!(err.contains("Path does not exist"), "unexpected error: {err}");
        assert!(err.contains(missing.to_str().unwrap()), "error must name the path: {err}");
        // a directory is not an SBOM file
        let err = create_project(&db, &NewProject {
            name: "sbom".into(), source_type: "sbom".into(),
            local_path: Some(dir.path().to_string_lossy().to_string()), ..Default::default()
        }).unwrap_err().to_string();
        assert!(err.contains("not a file"), "unexpected error: {err}");
        // an existing SBOM file is accepted
        let p = create_project(&db, &NewProject {
            name: "sbom".into(), source_type: "sbom".into(),
            local_path: Some(sbom.to_string_lossy().to_string()), ..Default::default()
        }).unwrap();
        // UPDATE on an sbom project validates the same way
        let err = update_project(&db, &p.id, None, None, Some(dir.path().to_string_lossy().as_ref()), None, None, None).unwrap_err().to_string();
        assert!(err.contains("not a file"), "unexpected error: {err}");
        update_project(&db, &p.id, None, None, Some(sbom.to_string_lossy().as_ref()), None, None, None).unwrap();
        assert_eq!(get_project(&db, &p.id).unwrap().unwrap().local_path.as_deref(), Some(sbom.to_string_lossy().as_ref()));
        // no path at all stays allowed (unchanged behaviour)
        create_project(&db, &NewProject { name: "sbom-nopath".into(), source_type: "sbom".into(), ..Default::default() }).unwrap();
    }

    /// A local project still accepts a directory at CREATE (the strengthened
    /// check requires is_dir, not just exists).
    #[test]
    fn create_project_rejects_file_as_local_directory() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let file = dir.path().join("file.txt");
        std::fs::write(&file, "x").unwrap();
        let err = create_project(&db, &NewProject {
            name: "local".into(), source_type: "local".into(),
            local_path: Some(file.to_string_lossy().to_string()), ..Default::default()
        }).unwrap_err().to_string();
        assert!(err.contains("not a directory"), "unexpected error: {err}");
        assert!(err.contains(file.to_str().unwrap()), "error must name the path: {err}");
    }

    /// WP4: exclude patterns round-trip through create and update; the stored
    /// list is the normalized one (trimmed, deduped, capped).
    #[test]
    fn exclude_patterns_persist_normalized_through_create_and_update() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let raw: Vec<String> = ["  examples ", "", "examples/", "DIST"].iter().map(|s| s.to_string()).collect();
        let p = create_project(&db, &NewProject { name: "scoped".into(), exclude_patterns: raw, ..Default::default() }).unwrap();
        let stored = get_project(&db, &p.id).unwrap().unwrap();
        assert_eq!(stored.exclude_patterns, vec!["examples".to_string(), "DIST".to_string()], "create normalizes (dedupe, trim, empty dropped)");
        // update: None keeps, Some replaces (and normalizes again is the caller's duty — API/CLI normalize)
        update_project(&db, &p.id, None, None, None, None, None, Some(vec!["dist".into(), "target".into()])).unwrap();
        let stored = get_project(&db, &p.id).unwrap().unwrap();
        assert_eq!(stored.exclude_patterns, vec!["dist".to_string(), "target".to_string()]);
        // Some(vec![]) clears
        update_project(&db, &p.id, None, None, None, None, None, Some(vec![])).unwrap();
        let stored = get_project(&db, &p.id).unwrap().unwrap();
        assert!(stored.exclude_patterns.is_empty(), "empty list clears the patterns");
        // None leaves everything untouched
        update_project(&db, &p.id, Some("renamed"), None, None, None, None, None).unwrap();
        let stored = get_project(&db, &p.id).unwrap().unwrap();
        assert_eq!(stored.name, "renamed");
        assert!(stored.exclude_patterns.is_empty());
        // an over-long pattern is rejected at the boundary
        let err = create_project(&db, &NewProject { name: "bad".into(), exclude_patterns: vec!["x".repeat(201)], ..Default::default() }).unwrap_err().to_string();
        assert!(err.contains("too long"), "unexpected error: {err}");
    }

    fn next_run(db: &Db, project_id: &str) -> (Option<String>, Option<String>, i64) {
        let c = db.lock();
        c.query_row(
            "SELECT next_run_at, last_run_at, enabled FROM scan_schedules WHERE project_id = ?1",
            params![project_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    }

    /// A scan on a project whose schedule is disabled must not invent a
    /// phantom `next_run_at` (schedule_ran is a no-op for disabled schedules).
    #[test]
    fn schedule_ran_is_a_noop_for_disabled_schedules() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let p = create_project(&db, &NewProject { name: "noschedule".into(), ..Default::default() }).unwrap();
        // every project starts with a disabled default schedule row
        assert_eq!(next_run(&db, &p.id).2, 0);
        schedule_ran(&db, &p.id).unwrap();
        let (next, last, enabled) = next_run(&db, &p.id);
        assert_eq!(enabled, 0);
        assert!(next.is_none(), "disabled schedule must keep next_run_at NULL, got {next:?}");
        assert!(last.is_none(), "disabled schedule must not record a last run");
    }

    /// Disabling a schedule clears a previously set next_run_at.
    #[test]
    fn disabling_a_schedule_clears_next_run_at() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let p = create_project(&db, &NewProject { name: "sched".into(), ..Default::default() }).unwrap();
        set_schedule(&db, &p.id, true, 60).unwrap();
        assert!(next_run(&db, &p.id).0.is_some(), "enabled schedule has a next run");
        set_schedule(&db, &p.id, false, 60).unwrap();
        let (next, _, enabled) = next_run(&db, &p.id);
        assert_eq!(enabled, 0);
        assert!(next.is_none(), "disable must clear next_run_at, got {next:?}");
    }

    /// An enabled schedule still advances normally after a scan.
    #[test]
    fn schedule_ran_advances_enabled_schedules() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let p = create_project(&db, &NewProject { name: "sched2".into(), ..Default::default() }).unwrap();
        set_schedule(&db, &p.id, true, 60).unwrap();
        schedule_ran(&db, &p.id).unwrap();
        let (next, last, enabled) = next_run(&db, &p.id);
        assert_eq!(enabled, 1);
        assert!(next.is_some() && last.is_some(), "enabled schedule records last_run_at and next_run_at");
    }

    /// S16: store_inventory keeps a recorded license when a later inventory
    /// has none for the component (NULL = unknown to that source, never
    /// "license removed"), and updates it when a source reports one.
    #[test]
    fn store_inventory_preserves_license_when_source_reports_none() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let p = create_project(&db, &NewProject { name: "lic".into(), ..Default::default() }).unwrap();
        let ts = crate::db::now();
        let mk = |lic: Option<&str>| Component {
            id: "c1".into(), project_id: p.id.clone(), name: "express".into(),
            version: Some("4.17.1".into()), ecosystem: "npm".into(),
            purl: Some("pkg:npm/express@4.17.1".into()),
            license: lic.map(|s| s.to_string()),
            created_at: ts.clone(), updated_at: ts.clone(), ..Default::default()
        };
        // first scan records MIT …
        store_inventory(&db, &p.id, None, &[mk(Some("MIT"))], &[], Some("test")).unwrap();
        let lic: Option<String> = { let c = db.lock(); c.query_row("SELECT license FROM components WHERE id = 'c1'", [], |r| r.get(0)).unwrap() };
        assert_eq!(lic.as_deref(), Some("MIT"));
        // … a source-less rescan (manifest without license data) must not wipe it …
        store_inventory(&db, &p.id, None, &[mk(None)], &[], Some("test")).unwrap();
        let lic: Option<String> = { let c = db.lock(); c.query_row("SELECT license FROM components WHERE id = 'c1'", [], |r| r.get(0)).unwrap() };
        assert_eq!(lic.as_deref(), Some("MIT"), "NULL from the source must not overwrite a recorded license");
        // … and a source that reports a value updates it.
        store_inventory(&db, &p.id, None, &[mk(Some("Apache-2.0"))], &[], Some("test")).unwrap();
        let lic: Option<String> = { let c = db.lock(); c.query_row("SELECT license FROM components WHERE id = 'c1'", [], |r| r.get(0)).unwrap() };
        assert_eq!(lic.as_deref(), Some("Apache-2.0"));
    }

    /// F2 (Diana): the buckets are disjoint — `resolved_findings` counts ONLY
    /// `resolved`, the new `ignored_findings` counts ONLY `ignored`. Before
    /// the fix an ignored finding landed in the resolved bucket, so the UI's
    /// "awaiting verification" number was inflated by every ignore.
    #[test]
    fn resolved_and_ignored_buckets_are_disjoint() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let p = create_project(&db, &NewProject { name: "buckets".into(), ..Default::default() }).unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1',?1,'lodash','4.17.20','npm',?2,?2)", params![p.id, ts]).unwrap();
            for (id, status) in [("f_open", "open"), ("f_res", "resolved"), ("f_res2", "resolved"), ("f_ign", "ignored"), ("f_ver", "verified")] {
                c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, first_seen, last_seen, status_changed_at) VALUES (?1,?2,'c1',?3,'test',?4,?5,?5,?5)",
                    params![id, p.id, format!("CVE-2024-{id}"), status, ts]).unwrap();
            }
        }
        let stored = get_project(&db, &p.id).unwrap().unwrap();
        assert_eq!(stored.resolved_findings, 2, "only resolved counts — ignored/verified stay out");
        assert_eq!(stored.ignored_findings, 1, "the new field counts only ignored");
        assert_eq!(stored.open_findings, 1, "open/in_progress bucket unchanged");
        // and the fields serialize into the API row
        let v = serde_json::to_value(&stored).unwrap();
        assert_eq!(v["resolved_findings"], serde_json::json!(2));
        assert_eq!(v["ignored_findings"], serde_json::json!(1));
    }
}
