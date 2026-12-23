//! Findings: queries, remediation status changes, tasks, history and verification.

use crate::db::{json_vec, new_id, now, Db};
use crate::util::bool_col;
use crate::models::*;
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const FINDING_SELECT: &str = "SELECT f.id, f.project_id, p.name, f.component_id, c.name, c.version, c.ecosystem, f.cve_id, f.vuln_id, f.engine, f.severity, f.score, f.epss, f.kev, f.status, f.fix_versions, f.fix_state, f.workaround, f.priority, f.notes, f.matched_rule, f.vendor_resolved, f.first_seen, f.last_seen, f.status_changed_at, f.resolved_at, f.verified_at, f.resolved_in_scan, f.verified_in_scan, cv.title, cv.summary, c.latest_version, f.aliases
  FROM findings f JOIN projects p ON p.id = f.project_id JOIN components c ON c.id = f.component_id LEFT JOIN cves cv ON cv.id = COALESCE(f.cve_id, f.vuln_id)";

pub fn finding_from_row(r: &rusqlite::Row) -> rusqlite::Result<Finding> {
    Ok(Finding {
        id: r.get(0)?, project_id: r.get(1)?, project_name: r.get(2)?, component_id: r.get(3)?, component_name: r.get(4)?, component_version: r.get(5)?,
        ecosystem: r.get(6)?, cve_id: r.get(7)?, vuln_id: r.get(8)?, engine: r.get(9)?, severity: r.get(10)?, score: r.get(11)?, epss: r.get(12)?,
        kev: bool_col(r, 13)?, status: r.get(14)?, fix_versions: json_vec(r.get(15)?), fix_state: r.get(16)?, workaround: r.get(17)?,
        priority: r.get(18)?, notes: r.get(19)?,
        // Empty stored values ("" from scanners without a rule match) serialize
        // as null so API consumers can treat matched_rule as a plain Option.
        matched_rule: r.get::<_, Option<String>>(20)?.filter(|s| !s.is_empty()), vendor_resolved: r.get(21)?, first_seen: r.get(22)?, last_seen: r.get(23)?,
        status_changed_at: r.get(24)?, resolved_at: r.get(25)?, verified_at: r.get(26)?, resolved_in_scan: r.get(27)?, verified_in_scan: r.get(28)?,
        cve_title: r.get(29)?, cve_summary: r.get(30)?, component_latest: r.get(31)?, task_id: None,
        aliases: json_vec(r.get(32)?),
        ignore_justification: None,
        // Structured remediation/verification contract — populated by the
        // detail endpoint only; defaults here keep the list endpoint unchanged.
        affected_range: None,
        affects_installed_version: None,
        installed_satisfies_fix: None,
        location: None,
        owner: None,
        managed_by: None,
        upgrade_blocked: None,
        remediation_constraint: None,
        usage_signal: None,
        corroborated_by: Vec::new(),
        published: None,
        score_source: None,
        cvss_vector: None,
        cwes: Vec::new(),
        component_context: None,
    })
}

pub fn findings_query(c: &Connection, r#where: &str, args: impl rusqlite::Params) -> Result<Vec<Finding>> {
    let sql = format!("{FINDING_SELECT} WHERE {where} ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.first_seen DESC");
    let rows = c.prepare(&sql)?.query_map(args, finding_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FindingQuery {
    pub project_id: Option<String>,
    pub component_id: Option<String>,
    pub status: Option<String>,
    pub severity: Option<String>,
    pub engine: Option<String>,
    pub q: Option<String>,
    pub kev: Option<bool>,
    pub task_id: Option<String>,
    pub unassigned: Option<bool>,
}

pub fn list_findings(db: &Db, q: &FindingQuery) -> Result<Vec<Finding>> {
    let c = db.lock();
    let mut w = vec!["1 = 1".to_string()];
    let mut args: Vec<crate::db::SqlVal> = Vec::new();
    if let Some(p) = &q.project_id { w.push("f.project_id = ?".into()); args.push(crate::db::SqlVal::S(p.clone())); }
    if let Some(p) = &q.component_id { w.push("f.component_id = ?".into()); args.push(crate::db::SqlVal::S(p.clone())); }
    if let Some(s) = &q.status {
        let parts: Vec<&str> = s.split(',').filter(|x| !x.is_empty()).collect();
        if parts.len() == 1 && parts[0] == "active" { w.push("f.status IN ('open','in_progress','resolved')".into()); }
        else if !parts.is_empty() && parts[0] != "all" {
            w.push(format!("f.status IN ({})", parts.iter().map(|_| "?").collect::<Vec<_>>().join(",")));
            args.extend(parts.iter().map(|p| crate::db::SqlVal::S(p.to_string())));
        }
    }
    // Severity filter: single value or comma-separated OR list
    // (`critical,high` → `severity IN (?,?)`), same pattern as the status
    // filter above. Backwards compatible: one value still uses `= ?`.
    if let Some(s) = q.severity.as_ref().filter(|s| *s != "all" && !s.is_empty()) {
        let parts: Vec<&str> = s.split(',').filter(|x| !x.is_empty()).collect();
        if parts.len() == 1 {
            w.push("f.severity = ?".into());
            args.push(crate::db::SqlVal::S(parts[0].to_string()));
        } else if !parts.is_empty() {
            w.push(format!("f.severity IN ({})", parts.iter().map(|_| "?").collect::<Vec<_>>().join(",")));
            args.extend(parts.iter().map(|p| crate::db::SqlVal::S(p.to_string())));
        }
    }
    if let Some(s) = q.engine.as_ref().filter(|s| *s != "all" && !s.is_empty()) { w.push("f.engine = ?".into()); args.push(crate::db::SqlVal::S(s.clone())); }
    if let Some(s) = q.q.as_ref().filter(|s| !s.trim().is_empty()) {
        let like = format!("%{}%", s.trim());
        w.push("(f.vuln_id LIKE ? OR f.cve_id LIKE ? OR c.name LIKE ? OR cv.title LIKE ? OR p.name LIKE ?)".into());
        for _ in 0..5 { args.push(crate::db::SqlVal::S(like.clone())); }
    }
    if q.kev == Some(true) { w.push("f.kev = 1".into()); }
    if let Some(t) = &q.task_id { w.push("f.task_id = ?".into()); args.push(crate::db::SqlVal::S(t.clone())); }
    if q.unassigned == Some(true) { w.push("f.task_id IS NULL".into()); }
    let mut rows = findings_query(&c, &w.join(" AND "), rusqlite::params_from_iter(args.iter()))?;
    let mut stmt = c.prepare("SELECT task_id FROM findings WHERE id = ?1")?;
    let mut seen: Vec<String> = Vec::new();
    for f in rows.iter_mut() {
        f.task_id = stmt.query_row(params![f.id], |r| r.get(0)).ok().flatten();
        seen.push(f.id.clone());
    }
    drop(stmt);
    // Lazily record the "before" state of active findings the first time they are listed,
    // so a later fix + rescan has a baseline to compare against.
    let missing: Vec<Finding> = {
        let ev_ids: Vec<String> = match c.prepare("SELECT finding_id FROM finding_evidence WHERE finding_id IN (SELECT value FROM json_each(?1))") {
            Ok(mut s) => s.query_map(params![serde_json::to_string(&seen).unwrap_or_else(|_| "[]".into())], |r| r.get(0)).map(|r| r.filter_map(|x| x.ok()).collect()).unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        rows.iter().filter(|f| matches!(f.status.as_str(), "open" | "in_progress" | "resolved") && !ev_ids.contains(&f.id)).cloned().collect()
    };
    drop(c);
    for f in missing.iter().take(200) {
        crate::evidence::capture_before(db, f);
    }
    Ok(rows)
}

pub fn get_finding(db: &Db, id: &str) -> Result<Option<Finding>> {
    let c = db.lock();
    let mut f = findings_query(&c, "f.id = ?1", params![id])?.into_iter().next();
    if let Some(f) = f.as_mut() {
        f.task_id = c.query_row("SELECT task_id FROM findings WHERE id = ?1", params![id], |r| r.get(0)).ok().flatten();
    }
    Ok(f)
}

/// The ignore governance info of one finding, as stored on its
/// `ignored_vulns` row (P2.17 governance columns). `ignored_at` is the row's
/// `created_at` — the moment the *current* ignore decision was recorded;
/// re-ignoring replaces the row. Serialized verbatim as the `ignore` field of
/// `GET /api/findings/{id}` (`null` when the advisory is not ignored).
#[derive(Debug, Clone, Serialize)]
pub struct IgnoreInfo {
    pub reason: Option<String>,
    pub review_by: Option<String>,
    pub expires_at: Option<String>,
    pub justification: Option<String>,
    pub ignored_at: String,
}

/// The ignore info for a finding: `None` when the advisory is not ignored in
/// the project. The lookup follows the write path of
/// POST /api/projects/{id}/ignore: the row keyed by the finding's `vuln_id`
/// wins, the one keyed by its `cve_id` is the fallback (ignoring via either
/// id matches the same finding).
pub fn ignore_info(db: &Db, project_id: &str, vuln_id: &str, cve_id: Option<&str>) -> Result<Option<IgnoreInfo>> {
    let c = db.lock();
    c.query_row(
        "SELECT reason, review_by, expires_at, justification, created_at FROM ignored_vulns \
         WHERE project_id = ?1 AND vuln_id IN (?2, ?3) \
         ORDER BY CASE WHEN vuln_id = ?2 THEN 0 ELSE 1 END LIMIT 1",
        params![project_id, vuln_id, cve_id.unwrap_or(vuln_id)],
        |r| Ok(IgnoreInfo { reason: r.get(0)?, review_by: r.get(1)?, expires_at: r.get(2)?, justification: r.get(3)?, ignored_at: r.get(4)? }),
    )
    .optional()
    .map_err(Into::into)
}

pub fn finding_events(db: &Db, finding_id: &str) -> Result<Vec<FindingEvent>> {
    let c = db.lock();
    let rows = c
        .prepare("SELECT id, finding_id, action, detail, actor, created_at FROM finding_events WHERE finding_id = ?1 ORDER BY id DESC")?
        .query_map(params![finding_id], |r| Ok(FindingEvent { id: r.get(0)?, finding_id: r.get(1)?, action: r.get(2)?, detail: r.get(3)?, actor: r.get(4)?, created_at: r.get(5)? }))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn recent_events(db: &Db, limit: i64) -> Result<Vec<(FindingEvent, String, String)>> {
    let c = db.lock();
    let rows = c
        .prepare("SELECT e.id, e.finding_id, e.action, e.detail, e.actor, e.created_at, COALESCE(f.cve_id, f.vuln_id), p.name FROM finding_events e JOIN findings f ON f.id = e.finding_id JOIN projects p ON p.id = f.project_id ORDER BY e.id DESC LIMIT ?1")?
        .query_map(params![limit], |r| Ok((FindingEvent { id: r.get(0)?, finding_id: r.get(1)?, action: r.get(2)?, detail: r.get(3)?, actor: r.get(4)?, created_at: r.get(5)? }, r.get::<_, String>(6)?, r.get::<_, String>(7)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// A denormalised snapshot of the finding fields needed by the durable audit
/// log. It is captured before a mutation or before a cascading delete, so the
/// audit row never depends on the finding still existing.
#[derive(Debug, Clone, Default)]
pub struct AuditSnapshot {
    pub finding_id: Option<String>,
    pub cve_id: Option<String>,
    pub vuln_id: Option<String>,
    pub component_name: Option<String>,
    pub component_version: Option<String>,
    pub severity: Option<String>,
    pub project_id: Option<String>,
    pub project_name: Option<String>,
}

impl AuditSnapshot {
    pub fn from_finding(f: &Finding) -> Self {
        Self {
            finding_id: Some(f.id.clone()),
            cve_id: f.cve_id.clone(),
            vuln_id: Some(f.vuln_id.clone()),
            component_name: Some(f.component_name.clone()),
            component_version: f.component_version.clone(),
            severity: Some(f.severity.clone()),
            project_id: Some(f.project_id.clone()),
            project_name: Some(f.project_name.clone()),
        }
    }
}

const AUDIT_SNAPSHOT_SELECT: &str = "SELECT f.id, f.cve_id, f.vuln_id, c.name, c.version, f.severity, f.project_id, p.name FROM findings f JOIN components c ON c.id = f.component_id JOIN projects p ON p.id = f.project_id";

fn audit_snapshot_from_row(r: &rusqlite::Row) -> rusqlite::Result<AuditSnapshot> {
    Ok(AuditSnapshot {
        finding_id: Some(r.get(0)?),
        cve_id: r.get(1)?,
        vuln_id: Some(r.get(2)?),
        component_name: Some(r.get(3)?),
        component_version: r.get(4)?,
        severity: Some(r.get(5)?),
        project_id: Some(r.get(6)?),
        project_name: Some(r.get(7)?),
    })
}

pub fn audit_snapshot(c: &Connection, finding_id: &str) -> Result<Option<AuditSnapshot>> {
    let sql = format!("{AUDIT_SNAPSHOT_SELECT} WHERE f.id = ?1");
    Ok(c.query_row(&sql, params![finding_id], audit_snapshot_from_row).optional()?)
}

pub fn audit_snapshots_for_project(c: &Connection, project_id: &str) -> Result<Vec<AuditSnapshot>> {
    let sql = format!("{AUDIT_SNAPSHOT_SELECT} WHERE f.project_id = ?1 ORDER BY f.id");
    let rows = c.prepare(&sql)?.query_map(params![project_id], audit_snapshot_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Append one snapshot to `finding_audit`. There is deliberately no foreign
/// key here: callers may write after the finding/component cascade has run.
pub fn write_audit(c: &Connection, snapshot: &AuditSnapshot, action: &str, actor: &str, detail: Option<&str>) -> Result<()> {
    c.execute(
        "INSERT INTO finding_audit (finding_id, cve_id, vuln_id, component_name, component_version, severity, project_id, project_name, action, actor, detail, ts) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            snapshot.finding_id.as_deref(), snapshot.cve_id.as_deref(), snapshot.vuln_id.as_deref(),
            snapshot.component_name.as_deref(), snapshot.component_version.as_deref(), snapshot.severity.as_deref(),
            snapshot.project_id.as_deref(), snapshot.project_name.as_deref(), action, actor, detail, now(),
        ],
    )?;
    Ok(())
}

/// Write an audit row for a finding that still exists. The snapshot is read
/// inside the caller's transaction/connection, never through a nested `Db`
/// lock.
pub fn audit_for_finding(c: &Connection, finding_id: &str, action: &str, actor: &str, detail: Option<&str>) -> Result<()> {
    if let Some(snapshot) = audit_snapshot(c, finding_id)? {
        write_audit(c, &snapshot, action, actor, detail)?;
    }
    Ok(())
}

fn audit_event_from_row(r: &rusqlite::Row) -> rusqlite::Result<AuditEvent> {
    Ok(AuditEvent {
        ts: r.get(0)?, action: r.get(1)?, actor: r.get(2)?, cve_id: r.get(3)?,
        component: r.get(4)?, version: r.get(5)?, severity: r.get(6)?, detail: r.get(7)?,
        project_id: r.get(8)?, project_name: r.get(9)?,
    })
}

/// Page the durable audit log. `total` is computed before LIMIT/OFFSET and the
/// query never joins findings, so deleted findings remain listable.
pub fn list_audit(db: &Db, project_id: Option<&str>, limit: i64, offset: i64) -> Result<(Vec<AuditEvent>, i64)> {
    if limit < 0 { return Err(anyhow!("limit must be non-negative")); }
    if offset < 0 { return Err(anyhow!("offset must be non-negative")); }
    let c = db.lock();
    const COLS: &str = "ts, action, actor, cve_id, component_name, component_version, severity, detail, project_id, project_name";
    let (total, rows) = if let Some(pid) = project_id {
        let total = c.query_row("SELECT COUNT(*) FROM finding_audit WHERE project_id = ?1", params![pid], |r| r.get(0))?;
        let sql = format!("SELECT {COLS} FROM finding_audit WHERE project_id = ?1 ORDER BY ts DESC, id DESC LIMIT ?2 OFFSET ?3");
        let rows = c.prepare(&sql)?.query_map(params![pid, limit, offset], audit_event_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        (total, rows)
    } else {
        let total = c.query_row("SELECT COUNT(*) FROM finding_audit", [], |r| r.get(0))?;
        let sql = format!("SELECT {COLS} FROM finding_audit ORDER BY ts DESC, id DESC LIMIT ?1 OFFSET ?2");
        let rows = c.prepare(&sql)?.query_map(params![limit, offset], audit_event_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        (total, rows)
    };
    Ok((rows, total))
}

/// Actor values for `finding_events.actor` (P1.7). The default is `cli`: the
/// local-operator context the `trace` CLI (and any direct library use) runs
/// in. The HTTP server passes `api` explicitly at its call sites, and the
/// scan engine writes `engine` directly (scan.rs). Rows written before the
/// actor context existed keep `"user"` — existing rows are never rewritten.
pub const ACTOR_CLI: &str = "cli";
pub const ACTOR_API: &str = "api";

pub fn log_event(c: &Connection, finding_id: &str, action: &str, detail: &str, actor: &str) -> Result<()> {
    let ts = now();
    c.execute("INSERT INTO finding_events (finding_id, action, detail, actor, created_at) VALUES (?1, ?2, ?3, ?4, ?5)", params![finding_id, action, detail, actor, ts])?;
    let id = c.last_insert_rowid();
    // P1.7 tamper-evidence: link the row into its finding's hash chain. The
    // previous hash is the last *chained* event of this finding (`""` marks
    // the chain genesis); rows written without a hash — the legacy prefix
    // written before P1.7 — stay outside the chain as pass-throughs. Since
    // D1 the engine events from scan.rs go through here too and are chained.
    let prev_hash: String = c
        .query_row(
            "SELECT hash FROM finding_events WHERE finding_id = ?1 AND hash IS NOT NULL ORDER BY id DESC LIMIT 1",
            params![finding_id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_default();
    let hash = event_hash(&prev_hash, id, &ts, finding_id, action, actor, detail);
    c.execute("UPDATE finding_events SET prev_hash = ?2, hash = ?3 WHERE id = ?1", params![id, prev_hash, hash])?;
    Ok(())
}

/// SHA-256 over one finding event — the canonical input order is fixed
/// (P1.7): `prev_hash`, `id`, `created_at`, `finding_id`, `action`, `actor`,
/// `detail`, joined with the ASCII unit separator U+001F. The row id hashes
/// as its decimal representation; the chain genesis (`prev_hash` = `""`) and
/// a NULL `detail` both hash as the empty string. Changing the order, the
/// separator or either NULL mapping changes every subsequent hash — it must
/// never happen without a new chain generation.
pub fn event_hash(prev_hash: &str, id: i64, created_at: &str, finding_id: &str, action: &str, actor: &str, detail: &str) -> String {
    use sha2::{Digest, Sha256};
    let payload = format!("{prev_hash}\u{1f}{id}\u{1f}{created_at}\u{1f}{finding_id}\u{1f}{action}\u{1f}{actor}\u{1f}{detail}");
    hex::encode(Sha256::digest(payload.as_bytes()))
}

/// Result of [`verify_event_chain`]. `checked` counts the chained (hashed)
/// events that verified; `broken_at` is the row id of the first event whose
/// stored link or hash does not match (`None` when the chain holds, including
/// the empty and legacy-only cases).
///
/// F4 (Ben): `total_events` and `unchained` make the scope visible — a trail
/// with `ok: true, checked: 0` now also says how many events exist at all and
/// how many of them are outside the chain (legacy/engine rows), so scripts
/// can see that nothing was actually verified instead of reading a green
/// `ok` into empty space. Semantics of `ok` are unchanged.
#[derive(Debug, Clone, Serialize)]
pub struct ChainVerification {
    pub ok: bool,
    pub checked: u64,
    pub broken_at: Option<i64>,
    /// Every event row in scope, chained or not (`checked + unchained == total_events`).
    pub total_events: u64,
    /// Rows without a hash — the legacy prefix written before P1.7. They pass
    /// unchecked by design.
    pub unchained: u64,
}

/// Verify the tamper-evident hash chain over `finding_events` (P1.7), scoped
/// to one project's findings when `project_id` is set, otherwise across all
/// projects. The chain is per finding (rows ordered by `id`): every *hashed*
/// row must carry `prev_hash` = the hash of the previous hashed row of the
/// same finding (`""` for the first one — the chain genesis) and a `hash`
/// that matches [`event_hash`] over its own fields.
///
/// Rows with a NULL `hash` — the legacy prefix written before P1.7 — are
/// outside the chain: they pass unchecked and the chain continues across
/// them with the last known hash. Since D1 every engine event written by
/// scan.rs goes through `log_event` and is chained.
/// The legacy segment start is therefore valid by definition. Deleting a
/// chained middle row breaks the next row's link and is detected; deleting
/// trailing rows or whole unchained rows is not — a hash chain cannot prove
/// the absence of an append-only log's tail.
pub fn verify_event_chain(db: &Db, project_id: Option<&str>) -> Result<ChainVerification> {
    let c = db.lock();
    let sql = if project_id.is_some() {
        "SELECT e.id, e.finding_id, e.created_at, e.action, e.actor, COALESCE(e.detail, ''), e.prev_hash, e.hash \
         FROM finding_events e JOIN findings f ON f.id = e.finding_id WHERE f.project_id = ?1 ORDER BY e.finding_id, e.id"
    } else {
        "SELECT e.id, e.finding_id, e.created_at, e.action, e.actor, COALESCE(e.detail, ''), e.prev_hash, e.hash \
         FROM finding_events e ORDER BY e.finding_id, e.id"
    };
    let map = |r: &rusqlite::Row| -> rusqlite::Result<(i64, String, String, String, String, String, Option<String>, Option<String>)> {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
    };
    let rows: Vec<(i64, String, String, String, String, String, Option<String>, Option<String>)> = match project_id {
        Some(pid) => c.prepare(sql)?.query_map(params![pid], map)?.collect::<rusqlite::Result<Vec<_>>>()?,
        None => c.prepare(sql)?.query_map([], map)?.collect::<rusqlite::Result<Vec<_>>>()?,
    };
    drop(c);
    let total_events = rows.len() as u64;
    let unchained = rows.iter().filter(|r| r.7.is_none()).count() as u64;
    let mut current_finding: Option<String> = None;
    let mut last_hash: Option<String> = None; // last chained row of the current finding
    let mut checked: u64 = 0;
    for (id, fid, created_at, action, actor, detail, prev_hash, hash) in rows {
        if current_finding.as_deref() != Some(fid.as_str()) {
            current_finding = Some(fid);
            last_hash = None;
        }
        let Some(hash) = hash else { continue }; // legacy / engine row: unchained pass-through
        let expected_prev = last_hash.clone().unwrap_or_default();
        let expected_hash = event_hash(&expected_prev, id, &created_at, &current_finding.clone().unwrap_or_default(), &action, &actor, &detail);
        if prev_hash.as_deref() != Some(expected_prev.as_str()) || hash != expected_hash {
            return Ok(ChainVerification { ok: false, checked, broken_at: Some(id), total_events, unchained });
        }
        last_hash = Some(hash);
        checked += 1;
    }
    Ok(ChainVerification { ok: true, checked, broken_at: None, total_events, unchained })
}

/// Distinguish "field absent" (no change) from "field explicitly null" (clear it).
/// JSON null → Some(None); a value → Some(Some(v)); a missing field → None.
fn deserialize_some<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    serde::Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FindingPatch {
    pub status: Option<String>,
    pub priority: Option<String>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub notes: Option<Option<String>>,
    pub workaround: Option<String>,
    pub task_id: Option<String>,
    pub clear_task: Option<bool>,
}

/// Update remediation tracking fields in the local-operator context (actor
/// `cli`). The HTTP server uses [`update_finding_actor`] to record `api`.
pub fn update_finding(db: &Db, id: &str, patch: &FindingPatch) -> Result<Finding> {
    update_finding_actor(db, id, patch, ACTOR_CLI)
}

/// Write the legacy finding event and its durable snapshot in the same
/// transaction. The snapshot comes from the pre-mutation `Finding`, so the
/// audit record remains useful even if a later cascade removes the row.
fn log_event_with_audit(tx: &Connection, finding: &Finding, action: &str, detail: &str, actor: &str) -> Result<()> {
    log_event(tx, finding.id.as_str(), action, detail, actor)?;
    write_audit(tx, &AuditSnapshot::from_finding(finding), action, actor, Some(detail))
}

/// Update remediation tracking fields with an explicit call context for the
/// audit trail (`cli` from the CLI, `api` from the serve process). Status
/// changes are restricted to clear rules.
pub fn update_finding_actor(db: &Db, id: &str, patch: &FindingPatch, actor: &str) -> Result<Finding> {
    let existing = get_finding(db, id)?.ok_or_else(|| anyhow!("Finding not found"))?;
    let ts = now();
    // Evidence is captured AFTER the transaction below: capture_before takes the
    // DB lock itself, and a nested Db::lock() inside this transaction would panic.
    let mut capture_evidence = false;
    db.tx(|tx| {
        if let Some(status) = &patch.status {
            if status != &existing.status {
                match status.as_str() {
                    "open" => {
                        // reopen: allowed from any tracked state; the event label
                        // follows the previous status (B12): only resolved/verified
                        // was ever closed, so only those are a real reopen. Coming
                        // from ignored this is an un-ignore; otherwise the status was
                        // merely set back to open (e.g. in_progress → open).
                        tx.execute("UPDATE findings SET status = 'open', resolved_at = NULL, resolved_in_scan = NULL, status_changed_at = ?2 WHERE id = ?1", params![id, ts])?;
                        // F7 (Diana): the actor must be the call context, never a hardcoded
                        // "user" — the serve process passes `api`, the CLI `cli`.
                        match existing.status.as_str() {
                            "resolved" | "verified" => log_event_with_audit(tx, &existing, "reopened", "Reopened by user", actor)?,
                            "ignored" => log_event_with_audit(tx, &existing, "unignored", "Un-ignored by user (tracking resumed)", actor)?,
                            _ => log_event_with_audit(tx, &existing, "status", "Status set to open", actor)?,
                        }
                    }
                    "in_progress" => {
                        tx.execute("UPDATE findings SET status = 'in_progress', status_changed_at = ?2 WHERE id = ?1", params![id, ts])?;
                        log_event_with_audit(tx, &existing, "status", "Marked as in progress", actor)?;
                    }
                    "ignored" => {
                        tx.execute("UPDATE findings SET status = 'ignored', status_changed_at = ?2, verified_at = NULL WHERE id = ?1", params![id, ts])?;
                        log_event_with_audit(tx, &existing, "ignored", "Ignored by user (no longer tracked; still listed under Ignored)", actor)?;
                    }
                    "resolved" => {
                        return Err(anyhow!("A finding can only be resolved automatically by a rescan that no longer reports it, or by vendor confirmation. Run a rescan after updating the dependency."));
                    }
                    "verified" => {
                        return Err(anyhow!("A finding is verified automatically by a rescan that confirms the fix. Run a rescan."));
                    }
                    other => return Err(anyhow!("unknown status {other}")),
                }
            }
        }
        if let Some(p) = &patch.priority {
            if !matches!(p.as_str(), "none" | "low" | "medium" | "high" | "urgent") { return Err(anyhow!("invalid priority")); }
            let n: i64 = tx.query_row("SELECT COUNT(*) FROM findings WHERE id = ?1 AND priority != ?2", params![id, p], |r| r.get(0))?;
            if n > 0 {
                tx.execute("UPDATE findings SET priority = ?2 WHERE id = ?1", params![id, p])?;
                log_event(tx, id, "priority", &format!("Priority set to {p}"), actor)?;
            }
        }
        if let Some(notes) = &patch.notes {
            // null or an empty/whitespace note clears the field; a value sets it.
            let notes: Option<String> = notes.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if existing.notes != notes {
                tx.execute("UPDATE findings SET notes = ?2 WHERE id = ?1", params![id, notes])?;
                log_event(tx, id, "note", "Note updated", actor)?;
            }
        }
        if let Some(w) = &patch.workaround {
            if existing.workaround.as_deref() != Some(w.as_str()) {
                tx.execute("UPDATE findings SET workaround = ?2 WHERE id = ?1", params![id, w])?;
                log_event(tx, id, "workaround", "Workaround updated", actor)?;
            }
        }
        if patch.clear_task == Some(true) {
            tx.execute("UPDATE findings SET task_id = NULL WHERE id = ?1", params![id])?;
            log_event(tx, id, "task", "Removed from remediation task", actor)?;
        } else if let Some(tid) = &patch.task_id {
            if tid.is_empty() {
                tx.execute("UPDATE findings SET task_id = NULL WHERE id = ?1", params![id])?;
                log_event(tx, id, "task", "Removed from remediation task", actor)?;
            } else {
                let exists: i64 = tx.query_row("SELECT COUNT(*) FROM remediation_tasks WHERE id = ?1", params![tid], |r| r.get(0))?;
                if exists == 0 { return Err(anyhow!("task not found")); }
                tx.execute("UPDATE findings SET task_id = ?2 WHERE id = ?1", params![id, tid])?;
                tx.execute("UPDATE remediation_tasks SET updated_at = ?2 WHERE id = ?1", params![tid, ts])?;
                log_event(tx, id, "task", &format!("Assigned to remediation task {tid}"), actor)?;
                capture_evidence = true;
            }
        }
        Ok(())
    })?;
    if capture_evidence {
        if let Some(f) = get_finding(db, id)? {
            crate::evidence::capture_before(db, &f);
        }
    }
    get_finding(db, id)?.ok_or_else(|| anyhow!("Finding disappeared"))
}

/// Record the user's manual verification note for a finding (does not
/// replace the engine verification; adds context) in the local-operator
/// context (actor `cli`). The HTTP server uses [`annotate_actor`].
pub fn annotate(db: &Db, id: &str, text: &str) -> Result<()> {
    annotate_actor(db, id, text, ACTOR_CLI)
}

/// Same as [`annotate`] with an explicit call context for the audit trail.
pub fn annotate_actor(db: &Db, id: &str, text: &str, actor: &str) -> Result<()> {
    let _ = crate::evidence::load(db, id);
    let c = db.lock();
    log_event(&c, id, "comment", text, actor)
}

// ---------------- Remediation tasks ----------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NewTask {
    pub title: String,
    pub description: Option<String>,
    pub owner: Option<String>,
    pub due_date: Option<String>,
    pub priority: Option<String>,
    pub finding_ids: Vec<String>,
}

/// Create a remediation task in the local-operator context (actor `cli`).
/// The HTTP server uses [`create_task_actor`].
pub fn create_task(db: &Db, req: &NewTask) -> Result<RemediationTask> {
    create_task_actor(db, req, ACTOR_CLI)
}

/// Create a remediation task with an explicit call context for the audit
/// trail of the assigned findings.
pub fn create_task_actor(db: &Db, req: &NewTask, actor: &str) -> Result<RemediationTask> {
    if req.title.trim().is_empty() { return Err(anyhow!("Task title required")); }
    // Drop empty entries (e.g. `--findings ""`) so they never reach the FK-checked
    // findings_events log, and fail cleanly on ids that do not exist.
    let mut finding_ids: Vec<String> = Vec::new();
    for fid in &req.finding_ids {
        let fid = fid.trim();
        if fid.is_empty() { continue; }
        if get_finding(db, fid)?.is_none() { return Err(anyhow!("finding {fid} not found")); }
        finding_ids.push(fid.to_string());
    }
    let id = new_id();
    let ts = now();
    db.tx(|tx| {
        tx.execute(
            "INSERT INTO remediation_tasks (id, title, description, owner, due_date, status, priority, created_at, updated_at) VALUES (?1,?2,?3,?4,?5,'open',?6,?7,?7)",
            params![id, req.title.trim(), req.description, req.owner, req.due_date, req.priority.clone().unwrap_or_else(|| "medium".into()), ts],
        )?;
        for fid in &finding_ids {
            tx.execute("UPDATE findings SET task_id = ?2 WHERE id = ?1", params![fid, id])?;
            log_event(tx, fid, "task", &format!("Assigned to task: {}", req.title.trim()), actor)?;
        }
        Ok(())
    })?;
    // capture "before" evidence for all assigned findings
    for fid in &finding_ids {
        if let Some(f) = get_finding(db, fid)? { crate::evidence::capture_before(db, &f); }
    }
    get_task(db, &id)?.ok_or_else(|| anyhow!("task not created"))
}

pub fn get_task(db: &Db, id: &str) -> Result<Option<RemediationTask>> {
    let c = db.lock();
    let t = c.query_row("SELECT id, title, description, owner, due_date, status, priority, created_at, updated_at FROM remediation_tasks WHERE id = ?1", params![id], |r| {
        Ok(RemediationTask { id: r.get(0)?, title: r.get(1)?, description: r.get(2)?, owner: r.get(3)?, due_date: r.get(4)?, status: r.get(5)?, priority: r.get(6)?, created_at: r.get(7)?, updated_at: r.get(8)?, findings: vec![] })
    }).optional()?;
    drop(c);
    let Some(mut task) = t else { return Ok(None) };
    task.findings = list_findings(db, &FindingQuery { task_id: Some(id.to_string()), ..Default::default() })?;
    Ok(Some(task))
}

pub fn list_tasks(db: &Db) -> Result<Vec<RemediationTask>> {
    let c = db.lock();
    let tasks = c.prepare("SELECT id, title, description, owner, due_date, status, priority, created_at, updated_at FROM remediation_tasks ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END, updated_at DESC")?
        .query_map([], |r| Ok(RemediationTask { id: r.get(0)?, title: r.get(1)?, description: r.get(2)?, owner: r.get(3)?, due_date: r.get(4)?, status: r.get(5)?, priority: r.get(6)?, created_at: r.get(7)?, updated_at: r.get(8)?, findings: vec![] }))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(c);
    let mut out = Vec::new();
    for mut t in tasks {
        t.findings = list_findings(db, &FindingQuery { task_id: Some(t.id.clone()), ..Default::default() })?;
        out.push(t);
    }
    Ok(out)
}

pub fn update_task(db: &Db, id: &str, title: Option<&str>, description: Option<&str>, owner: Option<&str>, due_date: Option<&str>, status: Option<&str>, priority: Option<&str>) -> Result<()> {
    if let Some(s) = status { if !matches!(s, "open" | "in_progress" | "done") { return Err(anyhow!("invalid task status")); } }
    let c = db.lock();
    let n = c.execute(
        "UPDATE remediation_tasks SET title = COALESCE(?2, title), description = COALESCE(?3, description), owner = COALESCE(?4, owner), due_date = COALESCE(?5, due_date), status = COALESCE(?6, status), priority = COALESCE(?7, priority), updated_at = ?8 WHERE id = ?1",
        params![id, title, description, owner, due_date, status, priority, now()],
    )?;
    if n == 0 { return Err(anyhow!("task not found")); }
    Ok(())
}

pub fn delete_task(db: &Db, id: &str) -> Result<()> {
    db.tx(|tx| {
        let n = tx.execute("DELETE FROM remediation_tasks WHERE id = ?1", params![id])?;
        if n == 0 { return Err(anyhow!("task not found")); }
        tx.execute("UPDATE findings SET task_id = NULL WHERE task_id = ?1", params![id])?;
        Ok(())
    })
}

/// Validate the complete version syntax before the deliberately lenient
/// comparison parser sees it. `strict` is used for advisory fix versions;
/// installed versions may retain the existing lenient numeric-segment form,
/// but trailing text can never be silently converted into version zero.
fn valid_version_syntax(value: &str, strict: bool) -> bool {
    if value.is_empty() || value.contains(['\n', '\r']) {
        return false;
    }
    if value != value.trim() {
        return false;
    }
    if value.is_empty() {
        return false;
    }
    let value = value.strip_prefix('v').unwrap_or(value);
    if value.is_empty() || !value.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) {
        return false;
    }

    let (core_pre, build) = match value.split_once('+') {
        Some((core, build)) => (core, Some(build)),
        None => (value, None),
    };
    if let Some(build) = build {
        // SemVer build metadata may contain numeric identifiers with leading
        // zeroes (for example `+build.01`); only the character set applies.
        if !build.split('.').all(valid_build_identifier) {
            return false;
        }
    }
    let (core, pre) = match core_pre.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (core_pre, None),
    };
    if core.is_empty()
        || core.split('.').any(|part| {
            part.is_empty() || !part.chars().all(|c| c.is_ascii_digit())
        })
    {
        return false;
    }
    if strict
        && (core.split('.').count() != 3
            || core.split('.').any(|part| part.len() > 1 && part.starts_with('0')))
    {
        return false;
    }
    if let Some(pre) = pre {
        if !pre.split('.').all(|id| valid_prerelease_identifier(id, strict)) {
            return false;
        }
    }
    true
}

fn valid_build_identifier(id: &str) -> bool {
    !id.is_empty() && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn valid_prerelease_identifier(id: &str, strict: bool) -> bool {
    valid_build_identifier(id)
        && (!strict
            || !(id.len() > 1 && id.starts_with('0') && id.chars().all(|c| c.is_ascii_digit())))
}

/// Conservative fix selection shared by `suggested_fix` and component
/// context. Validate every candidate first so a malformed value cannot be
/// discarded in favor of a convenient valid sibling. The version module's
/// conservative selector then handles applicability and equivalent-target
/// ambiguity; the local validation keeps its lenient installed-version guard
/// from admitting trailing junk.
pub(crate) fn conservative_fix_target_evaluation(
    installed: Option<&str>,
    per_finding: &[(Vec<String>, Vec<String>)],
) -> crate::version::FixTargetEvaluation {
    let Some(installed) = installed.filter(|v| !v.is_empty()) else {
        return crate::version::FixTargetEvaluation::Unknown;
    };
    if !valid_version_syntax(installed, false) || per_finding.is_empty() {
        return crate::version::FixTargetEvaluation::Unknown;
    }
    for (finding_fixes, cve_fixes) in per_finding {
        for raw in finding_fixes.iter().chain(cve_fixes.iter()) {
            if raw.trim().is_empty() || raw.trim() == "*" {
                continue;
            }
            if !valid_version_syntax(raw, true) {
                return crate::version::FixTargetEvaluation::Unknown;
            }
        }
    }
    crate::version::evaluate_conservative_fix_target(Some(installed), per_finding)
}

pub(crate) fn conservative_fix_target(
    installed: Option<&str>,
    per_finding: &[(Vec<String>, Vec<String>)],
) -> Option<String> {
    match conservative_fix_target_evaluation(installed, per_finding) {
        crate::version::FixTargetEvaluation::Target(target) => Some(target),
        crate::version::FixTargetEvaluation::NoApplicableFix
        | crate::version::FixTargetEvaluation::Unknown => None,
    }
}

/// A supplied context remains authoritative only when its target is itself a
/// valid, strictly newer upgrade over a reliably readable installed version.
/// This prevents old or manually constructed context JSON from bypassing the
/// conservative selector.
fn context_fix_evaluation(f: &Finding, context: &ComponentContext) -> crate::version::FixTargetEvaluation {
    let Some(target) = context.consolidated_min_fix.as_deref() else {
        return crate::version::FixTargetEvaluation::Unknown;
    };
    let installed = f.component_version.as_deref().or(context.installed_version.as_deref());
    if crate::version::validate_fix_target(target, installed).is_err() {
        crate::version::FixTargetEvaluation::Unknown
    } else {
        crate::version::FixTargetEvaluation::Target(target.to_string())
    }
}

/// Suggested dependency bump for a finding. When a component context is
/// present, its consolidated target is authoritative after the same validity
/// and installed-version checks. Without a context, select the smallest
/// applicable valid fix for this finding rather than returning the first raw
/// scanner string.
pub fn suggested_fix(f: &Finding) -> Option<String> {
    if let Some(context) = f.component_context.as_ref() {
        return match context_fix_evaluation(f, context) {
            crate::version::FixTargetEvaluation::Target(target) => Some(target),
            _ => None,
        };
    }
    let per_finding = vec![(f.fix_versions.clone(), Vec::new())];
    conservative_fix_target(f.component_version.as_deref(), &per_finding)
}

/// DB-aware variant used by API, CLI and AI handoff. It uses an already
/// supplied component context when present, otherwise builds the same context
/// (including open siblings), and finally falls back to the current finding's
/// CVE branch candidates. This avoids a raw first-fix or a finding-only target
/// diverging between user-facing surfaces.
pub(crate) fn suggested_fix_evaluation_with_db(db: &Db, f: &Finding) -> Result<crate::version::FixTargetEvaluation> {
    if let Some(context) = f.component_context.as_ref() {
        return Ok(context_fix_evaluation(f, context));
    }
    if let Some(context) = build_component_context(db, f)? {
        return Ok(context_fix_evaluation(f, &context));
    }
    let per_finding = fix_candidates(db, std::slice::from_ref(f));
    Ok(conservative_fix_target_evaluation(f.component_version.as_deref(), &per_finding))
}

pub fn suggested_fix_with_db(db: &Db, f: &Finding) -> Result<Option<String>> {
    Ok(match suggested_fix_evaluation_with_db(db, f)? {
        crate::version::FixTargetEvaluation::Target(target) => Some(target),
        crate::version::FixTargetEvaluation::NoApplicableFix
        | crate::version::FixTargetEvaluation::Unknown => None,
    })
}

// ---- Structured remediation/verification contract derivations ----
// These helpers derive fields exclusively from data already stored in the
// database. They never invent values: when the source data is absent, the
// caller leaves the field null.

/// Derive `affects_installed_version` and `installed_satisfies_fix` by
/// comparing the installed component version against the finding's fix
/// versions. Returns `(affects, satisfies)`; both are `None` when either the
/// installed version or the fix list is missing or ambiguous.
///
/// Semantics:
/// - `affects_installed_version = Some(true)`  → installed < every fix (vulnerable)
/// - `affects_installed_version = Some(false)` → installed >= some fix (not vulnerable to the listed fixes)
/// - `installed_satisfies_fix = Some(true)`    → installed >= at least one fix
/// - `installed_satisfies_fix = Some(false)`   → installed < every fix
/// - `None`                                     → cannot determine (no version data)
pub fn derive_version_flags(f: &Finding) -> (Option<bool>, Option<bool>) {
    // Keep the public finding derivation and the detail/AI-pack contract on
    // exactly the same strict parser. In particular, trailing junk, malformed
    // candidates and ambiguous values must never become a false version flag.
    crate::version::derive_version_flags_strict(&f.ecosystem, f.component_version.as_deref(), &f.fix_versions)
}

fn score_matches(score: f64, candidate: Option<f64>) -> bool {
    candidate.is_some_and(|candidate| {
        score.is_finite() && candidate.is_finite() && score == candidate
    })
}

/// Derive `score_source` only when the finding's actual `score` equals a
/// recorded CVSS/EPSS value. Field presence alone is not provenance. If the
/// score is present but matches none of those values, it remains scanner
/// provenance; if there is no score, the source is unknown.
pub fn derive_score_source(f: &Finding, cve: Option<&crate::models::Cve>) -> Option<String> {
    let score = f.score?;
    if !score.is_finite() {
        return None;
    }
    if let Some(c) = cve {
        if score_matches(score, c.cvss31_score) { return Some("cvss31".into()); }
        if score_matches(score, c.cvss40_score) { return Some("cvss40".into()); }
        if score_matches(score, c.cvss2_score) { return Some("cvss2".into()); }
    }
    if score_matches(score, f.epss) || cve.is_some_and(|c| score_matches(score, c.epss_score)) {
        return Some("epss".into());
    }
    Some("scanner".into())
}

/// Derive `cvss_vector` from the CVE row: v3.1 vector preferred, then v4.0.
pub fn derive_cvss_vector(cve: Option<&crate::models::Cve>) -> Option<String> {
    let c = cve?;
    c.cvss31_vector.clone().or_else(|| c.cvss40_vector.clone())
}

fn engine_token_boundary(c: Option<char>) -> bool {
    c.map_or(true, |c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
}

/// Match a complete engine token, not an arbitrary substring. Hyphens and
/// underscores are token characters: consequently `osv-scanner` is one engine
/// token and does not also produce an `osv` corroboration.
fn contains_engine_token(rule: &str, engine: &str) -> bool {
    let rule = rule.to_ascii_lowercase();
    let engine = engine.to_ascii_lowercase();
    let mut offset = 0;
    while let Some(relative) = rule[offset..].find(&engine) {
        let start = offset + relative;
        let end = start + engine.len();
        if engine_token_boundary(rule[..start].chars().next_back())
            && engine_token_boundary(rule[end..].chars().next())
        {
            return true;
        }
        offset = end;
    }
    false
}

/// Derive `corroborated_by` from the finding's engine and matched_rule.
/// The primary engine is excluded; only exact engine tokens in `matched_rule`
/// (e.g. "also reported by grype") are returned.
pub fn derive_corroborated_by(f: &Finding) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(rule) = &f.matched_rule {
        let primary = f.engine.trim().to_ascii_lowercase();
        for engine in ["grype", "trivy", "osv-scanner", "osv", "trace-engine"] {
            if primary == engine
                || out.iter().any(|e| e.eq_ignore_ascii_case(engine))
                || !contains_engine_token(rule, engine)
            {
                continue;
            }
            out.push(engine.to_string());
        }
    }
    out
}

// ---- Generic component metadata ------------------------------------------------
// `components.metadata` is an optional JSON object written by a future
// inventory/metadata producer. Existing rows have NULL and therefore produce
// no facts. The reader also understands explicitly labelled CycloneDX/SPDX
// properties in the already stored SBOM, so no scanner rewrite is required.
// Only scalar values are considered; nested objects and arrays are ignored.

type MetadataMap = BTreeMap<String, Vec<String>>;
const INVALID_METADATA_VALUE: &str = "\u{0}invalid";

/// Normalize property names for matching without changing the stored value.
/// `ephemora:`/`trace:` namespaces are accepted as explicit metadata labels.
fn metadata_key(key: &str) -> String {
    let key = key.trim();
    let key = key
        .strip_prefix("ephemora:")
        .or_else(|| key.strip_prefix("ephemora."))
        .or_else(|| key.strip_prefix("trace:"))
        .or_else(|| key.strip_prefix("trace."))
        .or_else(|| key.strip_prefix("syft:package:"))
        .or_else(|| key.strip_prefix("syft:package."))
        .unwrap_or(key);
    key.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Map equivalent property names to one API field for source precedence.
/// This prevents an SBOM `owner` from overriding explicit `owner_user` +
/// `owner_group`, or an SBOM `location` from overriding `install_path`.
fn metadata_field(key: &str) -> Option<&'static str> {
    let key = metadata_key(key);
    match key.as_str() {
        "location" | "installpath" | "installationpath" | "installlocation" | "packageinstallpath" | "packageinstallationpath" => Some("location"),
        "owner" | "owneruser" | "ownergroup" => Some("owner"),
        "managedby" | "manager" | "packagemanager" => Some("managed_by"),
        "affectedrange" | "versionrange" | "versionconstraint" | "vulnerablerange" => Some("affected_range"),
        "usagesignal" | "usage" | "exposure" => Some("usage_signal"),
        "reachability" | "reachabilitysignal" => Some("reachability"),
        "remediationconstraint" | "upgradeconstraint" => Some("remediation_constraint"),
        "upgradeblocked" => Some("upgrade_blocked"),
        "systemmanaged" | "issystemmanaged" => Some("system_managed"),
        _ => None,
    }
}

fn has_metadata_field(map: &MetadataMap, field: &str) -> bool {
    map.keys().any(|key| metadata_field(key) == Some(field))
}

fn add_metadata(map: &mut MetadataMap, key: &str, value: Option<String>) {
    let key = metadata_key(key);
    if key.is_empty() { return; }
    let value = value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    match value {
        Some(value) => {
            map.entry(key).or_default().push(value);
        }
        None if metadata_field(&key).is_some() => {
            // Keep recognized but malformed values visible to source
            // precedence as invalid, without exposing them as API facts.
            map.entry(key).or_default().push(INVALID_METADATA_VALUE.into());
        }
        None => {}
    }
}

/// Return a value only when all supplied aliases agree on one non-empty
/// value. Conflicting values are unknown, never resolved by array order.
fn metadata_value(map: &MetadataMap, aliases: &[&str]) -> Option<String> {
    let raw_values: Vec<String> = aliases
        .iter()
        .filter_map(|alias| map.get(&metadata_key(alias)))
        .flatten()
        .cloned()
        .collect();
    if raw_values.iter().any(|value| value == INVALID_METADATA_VALUE) {
        return None;
    }
    let mut values: Vec<String> = raw_values
        .into_iter()
        .filter(|value| !value.trim().is_empty())
        .collect();
    values.sort();
    values.dedup();
    if values.len() == 1 { values.pop() } else { None }
}

fn metadata_bool(map: &MetadataMap, aliases: &[&str]) -> Option<bool> {
    match metadata_value(map, aliases).map(|v| v.trim().to_ascii_lowercase()) {
        Some(v) if matches!(v.as_str(), "true" | "1" | "yes") => Some(true),
        Some(v) if matches!(v.as_str(), "false" | "0" | "no") => Some(false),
        _ => None,
    }
}

/// Treat common unknown sentinels as absent rather than displaying them as
/// facts. Other strings are preserved verbatim after trimming. Keep this list
/// aligned with the scanner metadata canonicalizer, including the normalized
/// `not available` spelling.
fn known_metadata_value(map: &MetadataMap, aliases: &[&str]) -> Option<String> {
    let value = metadata_value(map, aliases)?;
    let normalized: String = value
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '_' && *c != '-')
        .collect();
    if matches!(normalized.as_str(), "unknown" | "noassertion" | "notspecified" | "unspecified" | "null" | "none" | "n/a" | "notreported" | "notavailable") {
        None
    } else {
        Some(value)
    }
}

fn has_metadata_alias(map: &MetadataMap, aliases: &[&str]) -> bool {
    aliases.iter().any(|alias| map.contains_key(&metadata_key(alias)))
}

/// Resolve the owner representations with the scanner's ambiguity rules.
/// Unknown, malformed, conflicting, or incomplete values never become a
/// fact. An explicit owner key still has source precedence; the merge logic
/// below preserves a complete pair when it comes from one fallback source.
fn owner_from_metadata(map: &MetadataMap) -> Option<String> {
    let owner_present = has_metadata_alias(map, &["owner"]);
    let user_present = has_metadata_alias(map, &["owner_user", "ownerUser"]);
    let group_present = has_metadata_alias(map, &["owner_group", "ownerGroup"]);
    let owner = if owner_present {
        known_metadata_value(map, &["owner"])
    } else {
        None
    };
    let user = if user_present {
        known_metadata_value(map, &["owner_user", "ownerUser"])
    } else {
        None
    };
    let group = if group_present {
        known_metadata_value(map, &["owner_group", "ownerGroup"])
    } else {
        None
    };

    // Presence plus a missing known value means unknown/malformed/conflicting
    // evidence. It must not be replaced by a more convenient representation.
    if (owner_present && owner.is_none())
        || (user_present && user.is_none())
        || (group_present && group.is_none())
    {
        return None;
    }

    if let Some(owner) = owner {
        if let (Some(user), Some(group)) = (&user, &group) {
            if format!("{user}:{group}") != owner {
                return None;
            }
        }
        return Some(owner);
    }
    match (user, group) {
        (Some(user), Some(group)) => Some(format!("{user}:{group}")),
        _ => None,
    }
}

/// Derive the compatibility usage signal and the strictly explicit
/// reachability signal from the same metadata map. A reachability value is
/// accepted as the legacy usage signal only when no usage signal exists;
/// reachability itself is never inferred from usage_signal.
fn usage_signals_from_values(values: &MetadataMap) -> (Option<String>, Option<String>) {
    let reachability = known_metadata_value(values, &["reachability", "reachability_signal", "reachabilitySignal"]);
    let usage_signal = known_metadata_value(values, &["usage_signal", "usageSignal", "usage", "exposure"])
        .or_else(|| reachability.clone());
    (usage_signal, reachability)
}

/// Component metadata has priority over SBOM metadata for the compatibility
/// usage signal as well as for reachability. The two signals remain distinct
/// when both are explicitly present.
fn usage_signals_from_sources(explicit: &MetadataMap, from_sbom: &MetadataMap) -> (Option<String>, Option<String>) {
    let (explicit_usage, explicit_reachability) = usage_signals_from_values(explicit);
    let (sbom_usage, sbom_reachability) = usage_signals_from_values(from_sbom);
    let explicit_has_usage = has_metadata_field(explicit, "usage_signal");
    let explicit_has_reachability = has_metadata_field(explicit, "reachability");
    // An explicitly unknown or malformed component value blocks fallback for
    // that logical field; it must not be replaced by a more convenient SBOM
    // value. Reachability remains independently readable when it is explicit.
    let usage_signal = if explicit_has_usage || explicit_has_reachability {
        explicit_usage
    } else {
        sbom_usage
    };
    let reachability = if explicit_has_reachability {
        explicit_reachability
    } else {
        sbom_reachability
    };
    (usage_signal, reachability)
}

fn metadata_from_object(object: &serde_json::Map<String, Value>) -> MetadataMap {
    let mut map = MetadataMap::new();
    for (key, value) in object {
        let boolean_field = matches!(metadata_field(key), Some("upgrade_blocked") | Some("system_managed"));
        match value {
            Value::String(value) => add_sbom_property(&mut map, key, Some(value.clone())),
            Value::Bool(value) if boolean_field => add_sbom_property(&mut map, key, Some(value.to_string())),
            Value::Number(value) if boolean_field => add_sbom_property(&mut map, key, Some(value.to_string())),
            _ if metadata_field(key).is_some() => add_sbom_property(&mut map, key, None),
            // Null, arrays, objects, and non-boolean values in boolean fields
            // are not facts for this contract.
            _ => {}
        }
    }
    map
}

/// Syft's `syft:package:location` is a source-file location, not proof of an
/// installed-package path. It is ignored just like the scanner metadata
/// extractor does.
fn is_syft_package_location(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    (lower.starts_with("syft:package:") || lower.starts_with("syft:package.")) && metadata_key(key) == "location"
}

/// Only explicit installation/location labels are promoted to `location`.
/// In particular, a Syft source-file location is not automatically an
/// installed-package path.
fn is_install_location_key(key: &str) -> bool {
    let key = metadata_key(key);
    matches!(key.as_str(), "location" | "installpath" | "installationpath" | "installlocation" | "packageinstallpath" | "packageinstallationpath")
        || (key.contains("install") && (key.ends_with("path") || key.ends_with("location")))
}

fn add_sbom_property(map: &mut MetadataMap, key: &str, value: Option<String>) {
    if is_syft_package_location(key) {
        return;
    }
    if is_install_location_key(key) {
        add_metadata(map, "location", value);
    } else {
        add_metadata(map, key, value);
    }
}

fn sbom_purl(component: &Value) -> Option<String> {
    if let Some(purl) = component.get("purl").and_then(Value::as_str) {
        return Some(purl.to_string());
    }
    component.get("externalRefs").and_then(Value::as_array).and_then(|refs| {
        refs.iter().find(|r| r.get("referenceType").and_then(Value::as_str).map(|t| t.eq_ignore_ascii_case("purl")).unwrap_or(false))
            .and_then(|r| r.get("referenceLocator").and_then(Value::as_str))
            .map(|p| p.to_string())
    })
}

fn sbom_component_metadata(component: &Value) -> MetadataMap {
    let mut map = MetadataMap::new();
    if let Some(properties) = component.get("properties").and_then(Value::as_array) {
        for property in properties {
            let Some(name) = property.get("name").and_then(Value::as_str) else { continue };
            let value = property.get("value").and_then(Value::as_str).map(|v| v.to_string());
            add_sbom_property(&mut map, name, value);
        }
    }
    // SPDX external references can carry the same explicitly labelled
    // metadata. PURL/CPE references remain identity data, not remediation
    // facts; unrecognised reference types are simply ignored by the reader.
    if let Some(references) = component.get("externalRefs").and_then(Value::as_array) {
        for reference in references {
            let Some(kind) = reference.get("referenceType").and_then(Value::as_str) else { continue };
            let value = reference.get("referenceLocator").and_then(Value::as_str).map(|v| v.to_string());
            add_sbom_property(&mut map, kind, value);
        }
    }
    map
}

fn sbom_component_matches(
    component: &Value,
    purl: Option<&str>,
    name: &str,
    version: Option<&str>,
) -> bool {
    let item_purl = sbom_purl(component);
    if let Some(expected) = purl {
        if let Some(actual) = item_purl.as_deref() {
            if expected.eq_ignore_ascii_case(actual) { return true; }
            // A different explicit PURL is a different identity, not a reason
            // to fall back to a possibly ambiguous name/version match.
            return false;
        }
    }
    let item_name = component.get("name").and_then(Value::as_str).unwrap_or("");
    if !item_name.eq_ignore_ascii_case(name) { return false; }
    let item_version = component.get("version").or_else(|| component.get("versionInfo")).and_then(Value::as_str);
    match (version, item_version) {
        (Some(expected), Some(actual)) => expected == actual,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

/// Extract metadata only from an unambiguous component match in the stored
/// SBOM. Malformed/old SBOM JSON simply means "unknown" for this optional
/// source and must not make the finding detail endpoint fail.
fn metadata_from_sbom(
    sbom: Option<&str>,
    component_id: &str,
    purl: Option<&str>,
    name: &str,
    version: Option<&str>,
) -> MetadataMap {
    let Some(text) = sbom else { return MetadataMap::new() };
    let Ok(document) = serde_json::from_str::<Value>(text) else { return MetadataMap::new() };
    let Some(items) = document.get("components").and_then(Value::as_array)
        .or_else(|| document.get("packages").and_then(Value::as_array)) else { return MetadataMap::new() };
    let mut exact = Vec::new();
    let mut identity = Vec::new();
    for item in items {
        if item.get("bom-ref").and_then(Value::as_str) == Some(component_id) {
            exact.push(item);
        } else if sbom_component_matches(item, purl, name, version) {
            identity.push(item);
        }
    }
    let selected = match (exact.len(), identity.len()) {
        (1, _) => exact.first().copied(),
        (0, 1) => identity.first().copied(),
        _ => None,
    };
    selected.map(sbom_component_metadata).unwrap_or_default()
}

fn load_metadata_sources(db: &Db, f: &Finding) -> (MetadataMap, MetadataMap) {
    let c = db.lock();
    // Each source is optional and best-effort: an old read-only database may
    // not have the new column or sboms table yet. Normal opens migrate them.
    let identity = c.query_row(
        "SELECT purl, name, version FROM components WHERE id = ?1",
        params![f.component_id],
        |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)),
    ).optional().ok().flatten();
    let raw_metadata = c.query_row(
        "SELECT metadata FROM components WHERE id = ?1",
        params![f.component_id],
        |r| r.get::<_, Option<String>>(0),
    ).optional().ok().flatten().flatten();
    let raw_sbom = c.query_row(
        "SELECT sbom FROM sboms WHERE project_id = ?1",
        params![f.project_id],
        |r| r.get::<_, String>(0),
    ).optional().ok().flatten();
    drop(c);
    let Some((purl, name, version)) = identity else { return (MetadataMap::new(), MetadataMap::new()) };
    let explicit = raw_metadata.as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .and_then(|value| value.as_object().cloned())
        .map(|object| metadata_from_object(&object))
        .unwrap_or_default();
    let from_sbom = metadata_from_sbom(raw_sbom.as_deref(), &f.component_id, purl.as_deref(), &name, version.as_deref());
    (explicit, from_sbom)
}

fn merge_missing(base: &mut MetadataMap, fallback: MetadataMap) {
    // Owner user/group are two halves of one representation, not independent
    // logical fields that can suppress one another while iterating a fallback
    // map. If the explicit source has no owner evidence, retain the complete
    // fallback representation (including both halves) for ambiguity checks.
    // If the explicit source has any owner evidence, it retains precedence and
    // an incomplete/unknown explicit owner remains unknown instead of being
    // completed from a different source.
    let explicit_has_owner = has_metadata_field(base, "owner");
    for (key, values) in fallback {
        if metadata_field(&key) == Some("owner") && explicit_has_owner {
            continue;
        }
        let present = match metadata_field(&key) {
            Some(field) if field != "owner" => {
                base.keys().any(|existing| metadata_field(existing) == Some(field))
            }
            Some(_) => false,
            None => base.contains_key(&key),
        };
        if !present {
            base.insert(key, values);
        }
    }
}

/// Read usage and reachability through exactly the same source precedence as
/// the top-level metadata derivation. This is kept separate so building a
/// component context never invents a signal from the Finding struct itself.
fn component_usage_signals(db: &Db, f: &Finding) -> (Option<String>, Option<String>) {
    let (explicit, from_sbom) = load_metadata_sources(db, f);
    usage_signals_from_sources(&explicit, &from_sbom)
}

/// Extract only the scanner's explicit `affected by <constraint>` segment.
/// Other matched-rule text (matcher names, package names) is not a range.
fn affected_range_from_matched_rule(rule: Option<&str>) -> Option<String> {
    let rule = rule?;
    let mut ranges = Vec::new();
    for part in rule.split(" · ") {
        let part = part.trim();
        let prefix = "affected by ";
        let Some(head) = part.get(..prefix.len()) else { continue };
        if head.eq_ignore_ascii_case(prefix) {
            if let Some(range) = part.get(prefix.len()..).map(str::trim).filter(|r| !r.is_empty()) {
                ranges.push(range.to_string());
            }
        }
    }
    ranges.sort();
    ranges.dedup();
    if ranges.len() == 1 { ranges.pop() } else { None }
}

fn is_system_manager(value: &str) -> bool {
    matches!(metadata_key(value).as_str(), "system" | "os" | "operatingsystem" | "systempackagemanager" | "systemmanaged" | "systemwide")
}

/// Replace the generic metadata object for a component. `null` clears it;
/// any other non-object value is rejected. Recognized keys are `location` or
/// `install_path`/`installation_path`, `owner` or `owner_user` +
/// `owner_group`, `managed_by`/`manager`/`package_manager`, `affected_range`
/// or `version_constraint`, `usage_signal`/`reachability`, `upgrade_blocked`,
/// `remediation_constraint`, and `system_managed`. Unknown keys are retained
/// for forward compatibility but are never surfaced as facts.
pub fn replace_component_metadata(db: &Db, component_id: &str, metadata: &Value) -> Result<()> {
    let encoded = if metadata.is_null() {
        None
    } else if metadata.is_object() {
        Some(serde_json::to_string(metadata).map_err(|e| anyhow!("cannot encode component metadata: {e}"))?)
    } else {
        return Err(anyhow!("component metadata must be a JSON object or null"));
    };
    let c = db.lock();
    let updated = c.execute("UPDATE components SET metadata = ?2 WHERE id = ?1", params![component_id, encoded])?;
    if updated == 0 { return Err(anyhow!("component not found")); }
    Ok(())
}

/// Populate the optional remediation metadata fields on a detail `Finding`.
/// Explicit component JSON wins; matching SBOM properties fill only missing
/// keys; a scanner constraint is the final affected-range fallback. Every
/// assignment is replaced on each call, so removed metadata becomes null
/// again instead of leaving stale API data. Usage/reachability use the same
/// source-aware derivation as `build_component_context`.
pub fn apply_component_metadata(db: &Db, f: &mut Finding) {
    let (explicit, from_sbom) = load_metadata_sources(db, f);
    let (usage_signal, _) = usage_signals_from_sources(&explicit, &from_sbom);
    let mut values = explicit;
    merge_missing(&mut values, from_sbom);
    let has_affected_range = has_metadata_field(&values, "affected_range");
    if !has_affected_range {
        if let Some(range) = affected_range_from_matched_rule(f.matched_rule.as_deref()) {
            values.insert("affectedrange".into(), vec![range]);
        }
    }

    // Every public metadata field uses the same known/unknown filter as the
    // scanner. Presence is tracked separately so an unknown value also blocks
    // a fallback instead of merely becoming null and then being refilled.
    f.affected_range = known_metadata_value(&values, &["affected_range", "affectedRange", "version_range", "version_constraint", "vulnerable_range"]);
    f.location = known_metadata_value(&values, &["location", "install_path", "installation_path", "install_location"]);
    f.owner = owner_from_metadata(&values);
    f.usage_signal = usage_signal;
    f.upgrade_blocked = metadata_bool(&values, &["upgrade_blocked", "upgradeBlocked"]);

    let managed_by_present = has_metadata_field(&values, "managed_by");
    let managed_by_known = known_metadata_value(&values, &["managed_by", "managedBy", "manager", "package_manager", "packageManager"]);
    let managed_by_unknown = managed_by_present && managed_by_known.is_none();
    f.managed_by = managed_by_known;

    let system_flag = metadata_bool(&values, &["system_managed", "systemManaged", "is_system_managed"]);
    if !managed_by_present && system_flag == Some(true) {
        // This is a direct consequence of an explicit boolean, not a path or
        // ecosystem heuristic. An explicitly unknown managed_by blocks it.
        f.managed_by = Some("system".into());
    }
    let system_manager = f.managed_by.as_deref().map(is_system_manager).unwrap_or(false);
    let system_evidence = if managed_by_unknown {
        false
    } else {
        match system_flag {
            Some(false) => false,
            Some(true) => f.managed_by.as_deref().map(is_system_manager).unwrap_or(true),
            None => system_manager,
        }
    };
    let constraint_present = has_metadata_field(&values, "remediation_constraint");
    let explicit_constraint = known_metadata_value(&values, &["remediation_constraint", "remediationConstraint", "upgrade_constraint", "upgradeConstraint"]);
    f.remediation_constraint = explicit_constraint;
    if f.remediation_constraint.is_none() && !constraint_present && system_evidence {
        f.remediation_constraint = Some("system-managed".into());
    }
}

/// Build the component context for a finding: the current finding, all open
/// siblings, the consolidated minimum fix, and optional usage/reachability
/// metadata. Returns `None` only when there are no siblings and neither signal
/// is known. The fix target includes the current finding's CVE branch and every
/// open sibling, and stays null for unknown, malformed, or ambiguous candidates.
pub fn build_component_context(db: &Db, f: &Finding) -> Result<Option<ComponentContext>> {
    let c = db.lock();
    // Full rows are needed here, not just the public sibling projection:
    // fix_candidates also reads each finding's CVE branch fix list.
    let sibling_findings = findings_query(
        &c,
        "f.component_id = ?1 AND f.id != ?2 AND f.status IN ('open','in_progress')",
        params![f.component_id, f.id],
    )?;
    let siblings: Vec<SiblingFinding> = sibling_findings
        .iter()
        .map(|s| SiblingFinding {
            id: s.id.clone(),
            vuln_id: s.vuln_id.clone(),
            cve_id: s.cve_id.clone(),
            severity: s.severity.clone(),
            status: s.status.clone(),
            fix_versions: s.fix_versions.clone(),
        })
        .collect();
    drop(c);

    let (usage_signal, reachability) = component_usage_signals(db, f);
    if siblings.is_empty() && usage_signal.is_none() && reachability.is_none() {
        return Ok(None);
    }

    // The current finding is part of the component-wide calculation even when
    // there are no siblings. fix_candidates supplies both finding-level fixes
    // and the CVE branch list for every row; the conservative wrapper rejects
    // unknown/malformed candidate sets instead of dropping them silently.
    let mut context_findings = Vec::with_capacity(sibling_findings.len() + 1);
    context_findings.push(f.clone());
    context_findings.extend(sibling_findings.iter().cloned());
    let per_finding = fix_candidates(db, &context_findings);
    let consolidated_min_fix = conservative_fix_target(
        f.component_version.as_deref(),
        &per_finding,
    );
    Ok(Some(ComponentContext {
        component_id: f.component_id.clone(),
        component_name: f.component_name.clone(),
        installed_version: f.component_version.clone(),
        sibling_open_findings: siblings,
        consolidated_min_fix,
        usage_signal,
        reachability,
    }))
}

/// Internal invalid candidate used when a CVE fix list cannot be read or
/// deserialized. It is deliberately not SemVer, so every conservative selector
/// returns Unknown instead of silently treating the branch as empty.
pub(crate) const INVALID_CVE_FIX_CANDIDATE: &str = "\u{0}invalid-cve-fix-list";

/// Read a CVE branch list on an existing connection. Missing rows contribute no
/// candidates; malformed JSON or query errors contribute an invalid candidate
/// and therefore remain Unknown in the conservative evaluator.
pub(crate) fn cve_fix_versions_conn(c: &Connection, id: &str) -> Vec<String> {
    let raw = c.query_row(
        "SELECT fix_versions FROM cves WHERE id = ?1",
        params![id],
        |row| row.get::<_, String>(0),
    ).optional();
    match raw {
        Ok(Some(raw)) => serde_json::from_str(&raw)
            .unwrap_or_else(|_| vec![INVALID_CVE_FIX_CANDIDATE.to_string()]),
        Ok(None) => Vec::new(),
        Err(_) => vec![INVALID_CVE_FIX_CANDIDATE.to_string()],
    }
}

/// Per finding, the fix-version candidate pair (finding fix_versions, the
/// CVE's branch fix list) that feeds the conservative target selectors. The
/// CVE row is looked up by `cve_id`, falling back to the advisory id; a missing
/// CVE row simply contributes no extra candidates.
pub fn fix_candidates(db: &Db, findings: &[Finding]) -> Vec<(Vec<String>, Vec<String>)> {
    let c = db.lock();
    findings.iter().map(|f| {
        let cve_fixes = f.cve_id.as_deref()
            .or(Some(f.vuln_id.as_str()))
            .map(|id| cve_fix_versions_conn(&c, id))
            .unwrap_or_default();
        (f.fix_versions.clone(), cve_fixes)
    }).collect()
}

pub fn evidence_for(db: &Db, id: &str) -> Option<crate::evidence::FindingEvidence> {
    crate::evidence::load(db, id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    /// Seed one project with one component, one open finding and one task.
    fn seed(db: &Db) -> (String, String) {
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','lodash','4.17.20','npm',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, first_seen, last_seen, status_changed_at) VALUES ('f1','p1','c1','CVE-2024-0001','test','open',?1,?1,?1)", params![ts]).unwrap();
        }
        let task = create_task(db, &NewTask { title: "T".into(), ..Default::default() }).unwrap();
        ("f1".to_string(), task.id)
    }

    /// Assigning a finding to a task must capture "before" evidence without
    /// re-entering the DB lock (a nested Db::lock() panics by design).
    #[test]
    fn task_assignment_captures_evidence_without_nested_lock() {
        let db = Db::open_in_memory().unwrap();
        let (fid, tid) = seed(&db);
        let f = update_finding(&db, &fid, &FindingPatch { task_id: Some(tid.clone()), ..Default::default() }).unwrap();
        assert_eq!(f.task_id.as_deref(), Some(tid.as_str()));
        assert_eq!(f.status, "open");
        // evidence baseline exists for the assigned finding
        let ev = crate::evidence::load(&db, "f1").expect("evidence captured on task assignment");
        assert_eq!(ev.finding_id, "f1");
        assert_eq!(ev.before_version.as_deref(), Some("4.17.20"));
        // assigning the same finding twice stays clean and keeps one evidence row
        let f2 = update_finding(&db, &fid, &FindingPatch { clear_task: Some(true), ..Default::default() }).unwrap();
        assert!(f2.task_id.is_none());
        let f3 = update_finding(&db, &fid, &FindingPatch { task_id: Some("does-not-exist".into()), ..Default::default() });
        assert!(f3.is_err(), "unknown task id must fail cleanly");
        let c = db.lock();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM finding_evidence WHERE finding_id = 'f1'", [], |r| r.get(0)).unwrap();
        let events: i64 = c.query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = 'f1' AND action = 'task'", [], |r| r.get(0)).unwrap();
        drop(c);
        assert_eq!(n, 1, "evidence row must not duplicate");
        assert_eq!(events, 2, "two successful assignments logged, failed one leaves no event");
    }

    /// B9: fix_candidates pairs each finding's fix_versions with its CVE's
    /// branch fix list — the exact input of the explanation engine's
    /// pick_applicable_fix. A missing CVE row contributes no extra candidates.
    #[test]
    fn fix_candidates_pairs_finding_fixes_with_cve_branch_list() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','vite','5.4.21','npm',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO cves (id, severity, fix_versions, created_at, updated_at) VALUES ('CVE-2026-39365','high','[\"8.0.5\",\"7.3.2\",\"6.4.2\"]',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, cve_id, vuln_id, engine, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f1','p1','c1','CVE-2026-39365','GHSA-4w7w-66w2-5vf9','test','open','[\"6.4.2\"]',?1,?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, cve_id, vuln_id, engine, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f2','p1','c1','CVE-2026-no-cve-row','GHSA-no-row','test','open','[\"6.4.6\"]',?1,?1,?1)", params![ts]).unwrap();
        }
        let fs = findings_query(&db.lock(), "f.component_id = 'c1'", rusqlite::params![]).unwrap();
        let cands = fix_candidates(&db, &fs);
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0], (vec!["6.4.2".to_string()], vec!["8.0.5".to_string(), "7.3.2".to_string(), "6.4.2".to_string()]), "finding fixes + CVE branch list");
        assert_eq!(cands[1], (vec!["6.4.6".to_string()], Vec::<String>::new()), "missing CVE row: no extra candidates");
        // and the component target over both findings is the covering max
        assert_eq!(crate::version::component_fix_target("5.4.21", &cands).as_deref(), Some("6.4.6"));
    }

    /// Severity filter accepts a comma-separated OR list (CLI
    /// `finding list --severity critical,high`) without changing
    /// single-value behaviour. The CLI validates values before the query
    /// (usage error on unknown ones), so the lib only ever sees stored
    /// values here; `all` disables the filter entirely.
    #[test]
    fn severity_filter_supports_comma_separated_or() {
        let db = Db::open_in_memory().unwrap();
        seed(&db);
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("UPDATE findings SET severity = 'critical' WHERE id = 'f1'", []).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, first_seen, last_seen, status_changed_at) VALUES ('f2','p1','c1','CVE-2024-0002','test','high','open',?1,?1,?1)", params![ts]).unwrap();
        }
        let single = list_findings(&db, &FindingQuery { severity: Some("critical".into()), ..Default::default() }).unwrap();
        assert_eq!(single.len(), 1, "single value keeps exact-match behaviour");
        assert_eq!(single[0].id, "f1");
        let multi = list_findings(&db, &FindingQuery { severity: Some("critical,high".into()), ..Default::default() }).unwrap();
        assert_eq!(multi.len(), 2, "comma-separated severities must OR-combine");
        let none = list_findings(&db, &FindingQuery { severity: Some("medium".into()), ..Default::default() }).unwrap();
        assert!(none.is_empty(), "a stored value that matches nothing returns no rows");
        let all = list_findings(&db, &FindingQuery { severity: Some("all".into()), ..Default::default() }).unwrap();
        assert_eq!(all.len(), 2, "'all' disables the severity filter");
    }

    #[test]
    fn update_finding_rejects_bad_input_cleanly() {        let db = Db::open_in_memory().unwrap();
        seed(&db);
        assert!(update_finding(&db, "missing", &FindingPatch { priority: Some("low".into()), ..Default::default() }).is_err());
        assert!(update_finding(&db, "f1", &FindingPatch { priority: Some("urgent!".into()), ..Default::default() }).is_err());
        assert!(update_finding(&db, "f1", &FindingPatch { status: Some("resolved".into()), ..Default::default() }).is_err());
        assert!(update_finding(&db, "f1", &FindingPatch { status: Some("verified".into()), ..Default::default() }).is_err());
        // failed patches must not have touched the finding
        let f = get_finding(&db, "f1").unwrap().unwrap();
        assert_eq!(f.priority, "none");
        assert_eq!(f.status, "open");
    }

    #[test]
    fn status_reopen_and_unignore_write_durable_audit_rows() {
        let db = Db::open_in_memory().unwrap();
        seed(&db);
        update_finding(&db, "f1", &FindingPatch { status: Some("in_progress".into()), ..Default::default() }).unwrap();
        // Simulate the engine's resolved state; the public patch API deliberately
        // does not allow users to resolve directly.
        { db.lock().execute("UPDATE findings SET status = 'resolved' WHERE id = 'f1'", []).unwrap(); }
        update_finding(&db, "f1", &FindingPatch { status: Some("open".into()), ..Default::default() }).unwrap();
        update_finding(&db, "f1", &FindingPatch { status: Some("ignored".into()), ..Default::default() }).unwrap();
        update_finding(&db, "f1", &FindingPatch { status: Some("open".into()), ..Default::default() }).unwrap();
        let (items, total) = list_audit(&db, Some("p1"), 100, 0).unwrap();
        assert_eq!(total, 4);
        for action in ["status", "reopened", "ignored", "unignored"] {
            assert!(items.iter().any(|e| e.action == action), "missing {action} audit event: {items:?}");
        }
        assert!(items.iter().all(|e| e.component.as_deref() == Some("lodash") && e.project_name.as_deref() == Some("P")));
        let (empty, empty_total) = list_audit(&db, Some("p1"), 0, 0).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty_total, 4);
        let (page, page_total) = list_audit(&db, Some("p1"), 1, 1).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page_total, 4);
    }

    /// B12: "Reopened by user" is only truthful when the finding was closed
    /// before (resolved/verified). open → in_progress → open must read
    /// "Status set to open", and coming from ignored the trail must say
    /// "Un-ignored by user" — never a reopen that never happened.
    #[test]
    fn reopen_label_follows_previous_status() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','lodash','4.17.20','npm',?1,?1)", params![ts]).unwrap();
            // one finding per previous status (distinct vuln_ids: UNIQUE per project+component+vuln+engine)
            for (id, vuln, status) in [("f_wip", "CVE-2024-0001", "in_progress"), ("f_res", "CVE-2024-0002", "resolved"), ("f_ver", "CVE-2024-0003", "verified"), ("f_ign", "CVE-2024-0004", "ignored")] {
                c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, first_seen, last_seen, status_changed_at) VALUES (?1,'p1','c1',?2,'test',?3,?4,?4,?4)", params![id, vuln, status, ts]).unwrap();
            }
        }
        let events = |db: &Db, fid: &str| -> Vec<(String, String)> {
            let c = db.lock();
            let mut stmt = c.prepare("SELECT action, detail FROM finding_events WHERE finding_id = ?1 ORDER BY id").unwrap();
            stmt.query_map(params![fid], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };

        // B12: open → in_progress → open is not a reopen
        update_finding(&db, "f_wip", &FindingPatch { status: Some("open".into()), ..Default::default() }).unwrap();
        assert_eq!(events(&db, "f_wip"), vec![("status".to_string(), "Status set to open".to_string())], "in_progress → open must not say 'Reopened by user'");

        // real reopens (previous status was closed) keep their label
        for fid in ["f_res", "f_ver"] {
            update_finding(&db, fid, &FindingPatch { status: Some("open".into()), ..Default::default() }).unwrap();
            assert_eq!(events(&db, fid), vec![("reopened".to_string(), "Reopened by user".to_string())], "{fid}: resolved/verified → open stays a reopen");
        }

        // un-ignore gets its own truthful label
        update_finding(&db, "f_ign", &FindingPatch { status: Some("open".into()), ..Default::default() }).unwrap();
        assert_eq!(events(&db, "f_ign"), vec![("unignored".to_string(), "Un-ignored by user (tracking resumed)".to_string())]);
        assert_eq!(get_finding(&db, "f_ign").unwrap().unwrap().status, "open");
    }

    /// The findings serializer (list /api/findings AND detail
    /// /api/findings/{id} — both run through `finding_from_row`) must expose
    /// matched_rule; NULL and empty-string stored values serialize as null,
    /// a real rule passes through unchanged.
    #[test]
    fn finding_serializer_exposes_matched_rule_and_nulls_empty_values() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','lodash','4.17.20','npm',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, matched_rule, first_seen, last_seen, status_changed_at) VALUES ('f_null','p1','c1','CVE-2024-0001','test','open',NULL,?1,?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, matched_rule, first_seen, last_seen, status_changed_at) VALUES ('f_empty','p1','c1','CVE-2024-0002','test','open','',?1,?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, matched_rule, first_seen, last_seen, status_changed_at) VALUES ('f_rule','p1','c1','CVE-2024-0003','test','open','vulnerable range for lodash',?1,?1,?1)", params![ts]).unwrap();
        }
        let list = list_findings(&db, &FindingQuery::default()).unwrap();
        assert_eq!(list.len(), 3);
        let expected = |id: &str| match id {
            "f_null" | "f_empty" => serde_json::Value::Null,
            "f_rule" => serde_json::json!("vulnerable range for lodash"),
            _ => panic!("unexpected finding {id}"),
        };
        for f in &list {
            // list path: the Finding struct as the list handler serializes it
            let v = serde_json::to_value(f).unwrap();
            assert_eq!(v.get("matched_rule").cloned().unwrap_or(serde_json::Value::Null), expected(&f.id), "list serialization of {}", f.id);
            // detail path: get_finding runs through the same row mapper
            let detail = get_finding(&db, &f.id).unwrap().unwrap();
            let dv = serde_json::to_value(detail).unwrap();
            assert_eq!(dv.get("matched_rule").cloned().unwrap_or(serde_json::Value::Null), expected(&f.id), "detail serialization of {}", f.id);
        }
    }

    // ---------------- P1.7: actor context + hash chain ----------------

    /// Two findings on one project for the chain tests.
    fn seed_two_findings(db: &Db) {
        let ts = crate::db::now();
        let c = db.lock();
        c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
        c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','lodash','4.17.20','npm',?1,?1)", params![ts]).unwrap();
        for (id, vuln) in [("f1", "CVE-2024-0001"), ("f2", "CVE-2024-0002")] {
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, first_seen, last_seen, status_changed_at) VALUES (?1,'p1','c1',?2,'test','open',?3,?3,?3)", params![id, vuln, ts]).unwrap();
        }
    }

    /// An event written the way scan.rs (and every pre-P1.7 build) writes
    /// them: raw INSERT without hash columns — a row outside the chain.
    fn raw_event(db: &Db, finding_id: &str, action: &str) {
        let c = db.lock();
        c.execute(
            "INSERT INTO finding_events (finding_id, action, detail, actor, created_at) VALUES (?1, ?2, 'raw', 'engine', ?3)",
            params![finding_id, action, crate::db::now()],
        ).unwrap();
    }

    fn event_id(db: &Db, finding_id: &str, action: &str) -> i64 {
        let c = db.lock();
        c.query_row("SELECT id FROM finding_events WHERE finding_id = ?1 AND action = ?2", params![finding_id, action], |r| r.get(0)).unwrap()
    }

    /// The default call context of the mutating functions is the CLI; the
    /// HTTP server passes `api` explicitly. Both must land in
    /// `finding_events.actor` verbatim.
    #[test]
    fn actor_context_flows_into_event_log() {
        let db = Db::open_in_memory().unwrap();
        seed_two_findings(&db);
        // default path = local operator (CLI / direct library use)
        update_finding(&db, "f1", &FindingPatch { priority: Some("high".into()), ..Default::default() }).unwrap();
        // explicit API context
        update_finding_actor(&db, "f1", &FindingPatch { status: Some("in_progress".into()), ..Default::default() }, ACTOR_API).unwrap();
        annotate_actor(&db, "f1", "triaged via api", ACTOR_API).unwrap();
        annotate(&db, "f1", "cli note").unwrap();
        create_task_actor(&db, &NewTask { title: "T".into(), finding_ids: vec!["f1".into()], ..Default::default() }, ACTOR_API).unwrap();
        let actors = |action: &str| -> Vec<String> {
            let c = db.lock();
            let mut stmt = c.prepare("SELECT actor FROM finding_events WHERE finding_id = 'f1' AND action = ?1 ORDER BY id").unwrap();
            stmt.query_map(params![action], |r| r.get(0))
                .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        assert_eq!(actors("priority"), vec![ACTOR_CLI.to_string()], "update_finding default = cli");
        assert_eq!(actors("status"), vec![ACTOR_API.to_string()], "update_finding_actor(api) = api");
        assert_eq!(actors("comment"), vec![ACTOR_API.to_string(), ACTOR_CLI.to_string()]);
        assert_eq!(actors("task"), vec![ACTOR_API.to_string()], "create_task_actor(api) = api");
    }

    /// The hash input is a fixed contract: fields in the documented order,
    /// joined with U+001F, genesis prev_hash and NULL detail as "" — checked
    /// against an externally computed SHA-256 known-answer vector.
    #[test]
    fn event_hash_matches_known_answer_and_is_field_sensitive() {
        use sha2::{Digest, Sha256};
        // genesis event: prev_hash "" — externally computed (python hashlib)
        let h = event_hash("", 1, "2026-01-01T00:00:00.000Z", "f1", "detected", "cli", "d");
        assert_eq!(h, "04acfa08e4c5314b6e8b55b35275d37799103fba546dad68b9dd466782dd56b4");
        // deterministic
        assert_eq!(h, event_hash("", 1, "2026-01-01T00:00:00.000Z", "f1", "detected", "cli", "d"));
        // every canonical field is inside the digest: changing it must change the hash
        for other in [
            event_hash("x", 1, "2026-01-01T00:00:00.000Z", "f1", "detected", "cli", "d"),   // prev_hash
            event_hash("", 2, "2026-01-01T00:00:00.000Z", "f1", "detected", "cli", "d"),    // id
            event_hash("", 1, "2026-01-01T00:00:00.001Z", "f1", "detected", "cli", "d"),    // created_at
            event_hash("", 1, "2026-01-01T00:00:00.000Z", "f2", "detected", "cli", "d"),    // finding_id
            event_hash("", 1, "2026-01-01T00:00:00.000Z", "f1", "status", "cli", "d"),      // action
            event_hash("", 1, "2026-01-01T00:00:00.000Z", "f1", "detected", "api", "d"),    // actor
            event_hash("", 1, "2026-01-01T00:00:00.000Z", "f1", "detected", "cli", "e"),    // detail
        ] {
            assert_ne!(h, other);
        }
        // a wrong canonical order (detail before actor) is a different digest
        let wrong = hex::encode(Sha256::digest("\u{1f}1\u{1f}2026-01-01T00:00:00.000Z\u{1f}f1\u{1f}detected\u{1f}d\u{1f}cli".as_bytes()));
        assert_ne!(h, wrong, "field order is part of the contract");
    }

    /// Every event written through log_event is chained: the first hashed
    /// event of a finding is the genesis (prev_hash ""), later ones link to
    /// the previous chained hash across unchained (raw) pass-through rows,
    /// and different findings carry independent chains.
    #[test]
    fn log_event_chains_events_per_finding_across_unchained_rows() {
        let db = Db::open_in_memory().unwrap();
        seed_two_findings(&db);
        raw_event(&db, "f1", "detected"); // legacy/engine row: outside the chain
        {
            let c = db.lock();
            log_event(&c, "f1", "priority", "Priority set to high", ACTOR_CLI).unwrap();
        }
        raw_event(&db, "f1", "verified"); // unchained gap in the middle
        {
            let c = db.lock();
            log_event(&c, "f1", "comment", "cli note", ACTOR_CLI).unwrap();
            log_event(&c, "f2", "priority", "Priority set to low", ACTOR_CLI).unwrap(); // second, independent chain
        }
        let cols = |db: &Db, action: &str, finding: &str| -> (Option<String>, Option<String>) {
            let c = db.lock();
            c.query_row("SELECT prev_hash, hash FROM finding_events WHERE finding_id = ?1 AND action = ?2", params![finding, action], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
        };
        // the raw rows stay outside the chain
        for (prev, hash) in [cols(&db, "detected", "f1"), cols(&db, "verified", "f1")] {
            assert_eq!((prev.as_deref(), hash.as_deref()), (None, None), "raw/legacy rows are unchained");
        }
        // genesis and link match the documented computation, recomputed from
        // the stored row values (id, created_at read back from the DB)
        let (genesis_prev, genesis_hash) = cols(&db, "priority", "f1");
        assert_eq!(genesis_prev.as_deref(), Some(""), "first hashed event is the chain genesis");
        let genesis_row: (i64, String) = {
            let c = db.lock();
            c.query_row("SELECT id, created_at FROM finding_events WHERE finding_id = 'f1' AND action = 'priority'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
        };
        assert_eq!(
            genesis_hash.as_deref(),
            Some(event_hash("", genesis_row.0, &genesis_row.1, "f1", "priority", ACTOR_CLI, "Priority set to high").as_str()),
            "stored hash matches event_hash over the stored row",
        );
        let (link_prev, link_hash) = cols(&db, "comment", "f1");
        assert_eq!(link_prev, genesis_hash, "later event links to the previous chained hash across the raw gap");
        let link_row: (i64, String) = {
            let c = db.lock();
            c.query_row("SELECT id, created_at FROM finding_events WHERE finding_id = 'f1' AND action = 'comment'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
        };
        assert_eq!(
            link_hash.as_deref(),
            Some(event_hash(genesis_hash.as_deref().unwrap(), link_row.0, &link_row.1, "f1", "comment", ACTOR_CLI, "cli note").as_str()),
            "stored link hash matches event_hash over the stored row",
        );
        let (other_prev, other_hash) = cols(&db, "priority", "f2");
        assert_eq!(other_prev.as_deref(), Some(""), "the second finding starts its own chain");
        assert_ne!(other_hash, genesis_hash);
        // full verification passes over both chains: 3 chained events checked
        let v = verify_event_chain(&db, None).unwrap();
        assert!(v.ok, "chain must verify after honest writes");
        assert_eq!(v.checked, 3);
        assert_eq!(v.broken_at, None);
    }

    /// verify_event_chain accepts the legacy prefix (rows without hash) as
    /// valid, and reports the first tampered or unlinked row: a rewritten
    /// detail, a rewritten actor, a deleted chain link.
    #[test]
    fn verify_event_chain_accepts_legacy_prefix_and_reports_tampering() {
        // --- rewritten detail ---
        let db = Db::open_in_memory().unwrap();
        seed_two_findings(&db);
        raw_event(&db, "f1", "detected");
        {
            let c = db.lock();
            log_event(&c, "f1", "priority", "Priority set to high", ACTOR_CLI).unwrap();
            log_event(&c, "f1", "comment", "honest note", ACTOR_CLI).unwrap();
        }
        let v = verify_event_chain(&db, Some("p1")).unwrap();
        assert!(v.ok && v.checked == 2 && v.broken_at.is_none(), "honest chain with legacy prefix verifies");
        let comment_id = event_id(&db, "f1", "comment");
        {
            let c = db.lock();
            c.execute("UPDATE finding_events SET detail = 'forged note' WHERE id = ?1", params![comment_id]).unwrap();
        }
        let v = verify_event_chain(&db, Some("p1")).unwrap();
        assert!(!v.ok, "a rewritten detail must break the chain");
        assert_eq!(v.broken_at, Some(comment_id));

        // --- rewritten actor ---
        let db = Db::open_in_memory().unwrap();
        seed_two_findings(&db);
        {
            let c = db.lock();
            log_event(&c, "f1", "priority", "Priority set to high", ACTOR_CLI).unwrap();
            log_event(&c, "f1", "comment", "note", ACTOR_CLI).unwrap();
        }
        let priority_id = event_id(&db, "f1", "priority");
        {
            let c = db.lock();
            c.execute("UPDATE finding_events SET actor = 'api' WHERE id = ?1", params![priority_id]).unwrap();
        }
        let v = verify_event_chain(&db, Some("p1")).unwrap();
        assert!(!v.ok, "a rewritten actor must break the chain");
        assert_eq!(v.broken_at, Some(priority_id));

        // --- deleted chain link (middle row) ---
        let db = Db::open_in_memory().unwrap();
        seed_two_findings(&db);
        {
            let c = db.lock();
            log_event(&c, "f1", "priority", "a", ACTOR_CLI).unwrap();
            log_event(&c, "f1", "comment", "b", ACTOR_CLI).unwrap();
            log_event(&c, "f1", "status", "c", ACTOR_CLI).unwrap();
        }
        let middle_id = event_id(&db, "f1", "comment");
        {
            let c = db.lock();
            c.execute("DELETE FROM finding_events WHERE id = ?1", params![middle_id]).unwrap();
        }
        let v = verify_event_chain(&db, Some("p1")).unwrap();
        assert!(!v.ok, "a deleted chained row must break the next link");
        assert_eq!(v.broken_at, Some(event_id(&db, "f1", "status")));

        // --- empty and legacy-only trails verify trivially ---
        let db = Db::open_in_memory().unwrap();
        seed_two_findings(&db);
        raw_event(&db, "f1", "detected");
        let v = verify_event_chain(&db, Some("p1")).unwrap();
        assert!(v.ok, "legacy-only trail is valid by definition");
        assert_eq!((v.checked, v.broken_at), (0, None));
        let v = verify_event_chain(&db, Some("p-missing")).unwrap();
        assert!(v.ok && v.checked == 0, "a project without events verifies trivially");
    }

    /// The ignore info of a finding comes straight from its `ignored_vulns`
    /// row; the row keyed by the finding's vuln_id wins over the one keyed by
    /// its cve_id; a finding without a row has none.
    #[test]
    fn ignore_info_reads_the_ignored_vulns_row() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','left-pad','1.3.0','npm',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, status, first_seen, last_seen, status_changed_at) VALUES ('f1','p1','c1','GHSA-x','CVE-2024-0009','test','open',?1,?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO ignored_vulns (project_id, vuln_id, reason, created_at, review_by, expires_at) VALUES ('p1','CVE-2024-0009','via cve',?1,'2026-01-31','2026-12-31')", params![ts]).unwrap();
        }
        // no row keyed by the vuln_id yet → the cve_id-keyed row is the fallback
        let info = ignore_info(&db, "p1", "GHSA-x", Some("CVE-2024-0009")).unwrap().expect("cve-keyed row found");
        assert_eq!(info.reason.as_deref(), Some("via cve"));
        assert_eq!(info.review_by.as_deref(), Some("2026-01-31"));
        assert_eq!(info.expires_at.as_deref(), Some("2026-12-31"));
        assert_eq!(info.ignored_at, ts);
        // a row keyed by the vuln_id wins (the POST /ignore write path)
        {
            let c = db.lock();
            c.execute("INSERT INTO ignored_vulns (project_id, vuln_id, reason, created_at) VALUES ('p1','GHSA-x','via ghsa',?1)", params![ts]).unwrap();
        }
        let info = ignore_info(&db, "p1", "GHSA-x", Some("CVE-2024-0009")).unwrap().unwrap();
        assert_eq!(info.reason.as_deref(), Some("via ghsa"), "vuln_id-keyed row wins");
        assert_eq!((info.review_by.as_deref(), info.expires_at.as_deref()), (None, None), "nullable governance fields stay null");
        // NULL reason serializes as null, not ""
        {
            let c = db.lock();
            c.execute("UPDATE ignored_vulns SET reason = NULL WHERE vuln_id = 'GHSA-x'", []).unwrap();
        }
        let info = ignore_info(&db, "p1", "GHSA-x", Some("CVE-2024-0009")).unwrap().unwrap();
        let v = serde_json::to_value(&info).unwrap();
        assert!(v["reason"].is_null(), "a NULL reason serializes as null");
        assert!(!v["ignored_at"].is_null());
        // an unrelated advisory has no ignore info
        assert!(ignore_info(&db, "p1", "GHSA-other", None).unwrap().is_none());
        assert!(ignore_info(&db, "p-other", "GHSA-x", None).unwrap().is_none());
    }

    /// F7: the actor in reopen/unignore/status events is the call context —
    /// `api` from the serve process, `cli` from the CLI — never the
    /// hardcoded "user" of the old code.
    #[test]
    fn reopen_events_carry_the_call_context_actor() {
        let db = Db::open_in_memory().unwrap();
        seed_two_findings(&db);
        {
            let c = db.lock();
            c.execute("UPDATE findings SET status = 'resolved' WHERE id = 'f1'", []).unwrap();
            c.execute("UPDATE findings SET status = 'ignored' WHERE id = 'f2'", []).unwrap();
        }
        // api context: reopen of a resolved finding and an un-ignore
        update_finding_actor(&db, "f1", &FindingPatch { status: Some("open".into()), ..Default::default() }, ACTOR_API).unwrap();
        update_finding_actor(&db, "f2", &FindingPatch { status: Some("open".into()), ..Default::default() }, ACTOR_API).unwrap();
        // cli context: a plain status reset (in_progress → open)
        {
            let c = db.lock();
            c.execute("UPDATE findings SET status = 'in_progress' WHERE id = 'f1'", []).unwrap();
        }
        update_finding(&db, "f1", &FindingPatch { status: Some("open".into()), ..Default::default() }).unwrap();
        let actors = |fid: &str, action: &str| -> Vec<String> {
            let c = db.lock();
            let mut stmt = c.prepare("SELECT actor FROM finding_events WHERE finding_id = ?1 AND action = ?2 ORDER BY id").unwrap();
            stmt.query_map(params![fid, action], |r| r.get(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        assert_eq!(actors("f1", "reopened"), vec![ACTOR_API.to_string()], "api reopen must record actor api");
        assert_eq!(actors("f2", "unignored"), vec![ACTOR_API.to_string()], "api un-ignore must record actor api");
        assert_eq!(actors("f1", "status"), vec![ACTOR_CLI.to_string()], "cli status reset must record actor cli");
    }

    /// F4: total_events/unchained expose the scope of the verification — a
    /// green `checked: 0` now shows how many rows exist and how many sit
    /// outside the chain instead of reading as "everything verified".
    #[test]
    fn chain_verification_reports_total_and_unchained_counts() {
        let db = Db::open_in_memory().unwrap();
        seed_two_findings(&db);
        raw_event(&db, "f1", "detected"); // unchained engine/legacy row
        {
            let c = db.lock();
            log_event(&c, "f1", "priority", "Priority set to high", ACTOR_CLI).unwrap();
            log_event(&c, "f2", "comment", "note", ACTOR_API).unwrap();
        }
        let v = verify_event_chain(&db, None).unwrap();
        assert!(v.ok);
        assert_eq!(v.checked, 2);
        assert_eq!(v.unchained, 1, "the raw engine row is outside the chain");
        assert_eq!(v.total_events, 3, "checked + unchained must equal the row count");
        // empty scope verifies trivially with zero counts
        let v = verify_event_chain(&db, Some("p-missing")).unwrap();
        assert!(v.ok && v.checked == 0 && v.total_events == 0 && v.unchained == 0);
    }

    // ---------------- Structured remediation/verification contract ----------------

    /// A finding whose installed version is below every fix version must
    /// report `affects_installed_version = Some(true)` and
    /// `installed_satisfies_fix = Some(false)` — even when `fix_state` says
    /// "fixed". This is the bundler-1.17.2 regression: a scanner can report
    /// a fix as available while the installed version still violates it.
    #[test]
    fn derive_version_flags_open_despite_fix_state_fixed() {
        let mut f = Finding {
            component_version: Some("1.17.2".into()),
            fix_versions: vec!["1.17.3".into()],
            fix_state: Some("fixed".into()), // misleading: fix exists but not applied
            status: "open".into(),
            ..Default::default()
        };
        let (affects, satisfies) = derive_version_flags(&f);
        assert_eq!(affects, Some(true), "installed 1.17.2 < fix 1.17.3 → still affected");
        assert_eq!(satisfies, Some(false), "installed 1.17.2 does not satisfy fix 1.17.3");

        // After upgrade: installed >= fix → not affected, satisfies fix.
        f.component_version = Some("1.17.3".into());
        let (affects, satisfies) = derive_version_flags(&f);
        assert_eq!(affects, Some(false), "installed 1.17.3 >= fix 1.17.3 → not affected");
        assert_eq!(satisfies, Some(true), "installed 1.17.3 satisfies fix 1.17.3");

        // No installed version → both null (cannot determine, never invent).
        f.component_version = None;
        let (affects, satisfies) = derive_version_flags(&f);
        assert_eq!((affects, satisfies), (None, None));

        // No fix versions → both null.
        f.component_version = Some("1.17.2".into());
        f.fix_versions = vec![];
        let (affects, satisfies) = derive_version_flags(&f);
        assert_eq!((affects, satisfies), (None, None));

        // "*" placeholder is not a real fix version.
        f.fix_versions = vec!["*".into()];
        let (affects, satisfies) = derive_version_flags(&f);
        assert_eq!((affects, satisfies), (None, None));
    }

    #[test]
    fn derive_version_flags_rejects_unknown_and_trailing_junk() {
        let mut f = Finding {
            component_version: Some("1.3.0".into()),
            fix_versions: vec!["latest".into()],
            ..Default::default()
        };
        assert_eq!(derive_version_flags(&f), (None, None), "latest is not a fix version");

        f.fix_versions = vec!["1.3.17\ninjected==1".into()];
        assert_eq!(derive_version_flags(&f), (None, None), "trailing junk invalidates the whole candidate set");

        f.fix_versions = vec!["1.3.17".into(), "1.3.x".into()];
        assert_eq!(derive_version_flags(&f), (None, None), "a valid value must not hide an ambiguous sibling");

        f.fix_versions = vec!["1.3.17".into()];
        f.component_version = Some("1.3.0junk".into());
        assert_eq!(derive_version_flags(&f), (None, None), "installed trailing junk is unknown");
        f.component_version = Some("latest".into());
        assert_eq!(derive_version_flags(&f), (None, None));

        // Lenient numeric installed versions remain supported, but only when
        // the complete value is numeric rather than a free-text prefix.
        f.component_version = Some("1.3".into());
        assert_eq!(derive_version_flags(&f), (Some(true), Some(false)));
    }

    /// `score_source` compares the actual score with each candidate source.
    /// A different EPSS value must never relabel a scanner/CVSS score.
    #[test]
    fn derive_score_source_prefers_most_specific_matching_value() {
        let cve = crate::models::Cve {
            cvss31_score: Some(8.1),
            cvss31_vector: Some("CVSS:3.1/AV:N/AC:L".into()),
            ..Default::default()
        };
        let f = Finding { score: Some(8.1), epss: Some(0.31), ..Default::default() };
        assert_eq!(derive_score_source(&f, Some(&cve)).as_deref(), Some("cvss31"));

        let cve_no31 = crate::models::Cve {
            cvss40_score: Some(9.0),
            ..Default::default()
        };
        let f_cvss40 = Finding { score: Some(9.0), ..Default::default() };
        assert_eq!(derive_score_source(&f_cvss40, Some(&cve_no31)).as_deref(), Some("cvss40"));

        let cve_v2 = crate::models::Cve {
            cvss2_score: Some(7.5),
            ..Default::default()
        };
        let f_cvss2 = Finding { score: Some(7.5), ..Default::default() };
        assert_eq!(derive_score_source(&f_cvss2, Some(&cve_v2)).as_deref(), Some("cvss2"));

        // Equal EPSS values are provenance; a different value is not.
        let cve_empty = crate::models::Cve::default();
        let f_epss = Finding { score: Some(0.31), epss: Some(0.31), ..Default::default() };
        assert_eq!(derive_score_source(&f_epss, Some(&cve_empty)).as_deref(), Some("epss"));
        let f_mismatch = Finding { score: Some(5.0), epss: Some(0.2), ..Default::default() };
        assert_eq!(derive_score_source(&f_mismatch, Some(&cve_empty)).as_deref(), Some("scanner"));

        // A CVE EPSS value can also be matched, but field presence alone is
        // insufficient when the finding has no score.
        let cve_epss = crate::models::Cve { epss_score: Some(0.2), ..Default::default() };
        let f_cve_epss = Finding { score: Some(0.2), ..Default::default() };
        assert_eq!(derive_score_source(&f_cve_epss, Some(&cve_epss)).as_deref(), Some("epss"));
        let f_no_score = Finding { epss: Some(0.2), ..Default::default() };
        assert_eq!(derive_score_source(&f_no_score, Some(&cve)), None);

        // Only scanner score.
        let f_scanner_only = Finding { score: Some(5.0), ..Default::default() };
        assert_eq!(derive_score_source(&f_scanner_only, None).as_deref(), Some("scanner"));

        // No scores at all → null.
        let f_none = Finding::default();
        assert_eq!(derive_score_source(&f_none, None), None);
    }

    /// `cvss_vector` prefers the v3.1 vector, then v4.0. No vector → null.
    #[test]
    fn derive_cvss_vector_prefers_v31() {
        let cve = crate::models::Cve {
            cvss31_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N".into()),
            cvss40_vector: Some("CVSS:4.0/AV:N/AC:L".into()),
            ..Default::default()
        };
        assert_eq!(derive_cvss_vector(Some(&cve)).as_deref(), Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N"));

        let cve_v4_only = crate::models::Cve {
            cvss40_vector: Some("CVSS:4.0/AV:N/AC:L".into()),
            ..Default::default()
        };
        assert_eq!(derive_cvss_vector(Some(&cve_v4_only)).as_deref(), Some("CVSS:4.0/AV:N/AC:L"));

        assert_eq!(derive_cvss_vector(None), None);
        assert_eq!(derive_cvss_vector(Some(&crate::models::Cve::default())), None);
    }

    /// `corroborated_by` extracts additional engine names from `matched_rule`
    /// while excluding the primary engine. Empty when no rule is stored.
    #[test]
    fn derive_corroborated_by_from_matched_rule() {
        let f = Finding {
            engine: "osv".into(),
            matched_rule: Some("ecosystem:npm · also reported by grype and trivy".into()),
            ..Default::default()
        };
        let corroborated = derive_corroborated_by(&f);
        assert!(corroborated.contains(&"grype".to_string()));
        assert!(corroborated.contains(&"trivy".to_string()));
        assert!(!corroborated.contains(&"osv".to_string()), "primary engine is excluded");

        // No matched_rule → empty.
        let f_none = Finding { engine: "osv".into(), ..Default::default() };
        assert!(derive_corroborated_by(&f_none).is_empty());

        // Primary engine only mentioned → empty.
        let f_self = Finding {
            engine: "grype".into(),
            matched_rule: Some("vulnerable range for lodash via grype".into()),
            ..Default::default()
        };
        assert!(derive_corroborated_by(&f_self).is_empty(), "only the primary engine → no corroboration");

        // Engine names are tokens, not substrings. In particular, the longer
        // osv-scanner token must not invent a separate osv corroboration.
        let f_osv_scanner = Finding {
            engine: "grype".into(),
            matched_rule: Some("matched by osv-scanner".into()),
            ..Default::default()
        };
        assert_eq!(derive_corroborated_by(&f_osv_scanner), vec!["osv-scanner".to_string()]);
        let f_osv_exact = Finding {
            engine: "grype".into(),
            matched_rule: Some("also reported by osv".into()),
            ..Default::default()
        };
        assert_eq!(derive_corroborated_by(&f_osv_exact), vec!["osv".to_string()]);
        let f_substrings = Finding {
            engine: "grype".into(),
            matched_rule: Some("notgrype osv-scannerish trace-engineering".into()),
            ..Default::default()
        };
        assert!(derive_corroborated_by(&f_substrings).is_empty());
    }

    #[test]
    fn semver_build_and_prerelease_zero_rules_are_independent() {
        for valid in ["1.2.3+build.01", "1.2.3-alpha+build.01"] {
            assert!(crate::version::is_semver(valid), "{valid} is valid SemVer");
            assert!(valid_version_syntax(valid, true), "the findings parser must accept {valid}");
        }
        for invalid in ["1.2.3-01", "1.2.3-alpha.01"] {
            assert!(!crate::version::is_semver(invalid), "{invalid} has a numeric prerelease leading zero");
            assert!(!valid_version_syntax(invalid, true), "the findings parser must reject {invalid}");
        }
    }

    #[test]
    fn suggested_fix_uses_the_same_conservative_target_contract() {
        let mut f = Finding {
            component_version: Some("1.3.0".into()),
            fix_versions: vec!["1.3.20".into(), "1.3.17".into()],
            ..Default::default()
        };
        // Without a component context, choose the smallest applicable fix,
        // not the first raw scanner entry.
        assert_eq!(suggested_fix(&f).as_deref(), Some("1.3.17"));

        // Once the context exists, its consolidated target is authoritative,
        // including when it is intentionally unknown.
        f.component_context = Some(ComponentContext {
            consolidated_min_fix: Some("1.3.20".into()),
            ..Default::default()
        });
        assert_eq!(suggested_fix(&f).as_deref(), Some("1.3.20"));
        f.component_context = Some(ComponentContext::default());
        assert_eq!(suggested_fix(&f), None);

        f.component_context = None;
        f.fix_versions = vec!["latest".into(), "1.3.17".into()];
        assert_eq!(suggested_fix(&f), None, "malformed candidates must not be silently discarded");

        f.component_context = Some(ComponentContext {
            consolidated_min_fix: Some("latest".into()),
            ..Default::default()
        });
        assert_eq!(suggested_fix(&f), None, "a supplied context cannot inject a raw target");
        f.component_context = Some(ComponentContext {
            consolidated_min_fix: Some("1.3.20".into()),
            ..Default::default()
        });
        f.component_version = Some("1.3.0junk".into());
        assert_eq!(suggested_fix(&f), None, "a malformed installed version invalidates a supplied target");
    }

    #[test]
    fn suggested_fix_with_db_includes_cve_branch_without_context() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','left-pad','1.3.0','npm',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO cves (id, severity, fix_versions, created_at, updated_at) VALUES ('CVE-branch','high','[\"1.3.17\"]',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, cve_id, vuln_id, engine, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f1','p1','c1','CVE-branch','GHSA-branch','test','open','[]',?1,?1,?1)", params![ts]).unwrap();
        }
        let f = get_finding(&db, "f1").unwrap().unwrap();
        assert!(f.component_context.is_none());
        assert_eq!(suggested_fix_with_db(&db, &f).unwrap().as_deref(), Some("1.3.17"));
    }

    /// Component context: sibling open findings on the same component and
    /// the consolidated minimum fix that covers ALL of them. The bundler
    /// scenario: bundler 1.17.2 with two open findings needing fixes
    /// 2.2.33 and 2.2.31 → consolidated min fix is 2.2.33.
    #[test]
    fn build_component_context_sibling_and_consolidated_min_fix() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','bundler','1.17.2','rubygems',?1,?1)", params![ts]).unwrap();
            // The finding itself: bundler CVE needing fix 2.2.31
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f_main','p1','c1','CVE-2024-0001','test','high','open','[\"2.2.31\"]',?1,?1,?1)", params![ts]).unwrap();
            // Sibling 1: needs fix 2.2.33 (higher)
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f_sib1','p1','c1','CVE-2024-0002','test','critical','open','[\"2.2.33\"]',?1,?1,?1)", params![ts]).unwrap();
            // Sibling 2: already resolved — must NOT appear as sibling
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f_res','p1','c1','CVE-2024-0003','test','medium','resolved','[\"2.2.30\"]',?1,?1,?1)", params![ts]).unwrap();
            // Sibling on a different component — must NOT appear
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c2','p1','rails','7.0.0','rubygems',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f_other','p1','c2','CVE-2024-0004','test','high','open','[\"7.0.1\"]',?1,?1,?1)", params![ts]).unwrap();
        }
        let f = get_finding(&db, "f_main").unwrap().unwrap();
        let ctx = build_component_context(&db, &f).unwrap().expect("component context exists");
        assert_eq!(ctx.component_id, "c1");
        assert_eq!(ctx.component_name, "bundler");
        assert_eq!(ctx.installed_version.as_deref(), Some("1.17.2"));
        assert_eq!(ctx.sibling_open_findings.len(), 1, "only f_sib1 is an open sibling");
        assert_eq!(ctx.sibling_open_findings[0].id, "f_sib1");
        assert_eq!(ctx.sibling_open_findings[0].fix_versions, vec!["2.2.33".to_string()]);
        // Consolidated min fix: the highest of per-sibling applicable fixes.
        // f_main needs 2.2.31, f_sib1 needs 2.2.33 → covering max is 2.2.33.
        assert_eq!(ctx.consolidated_min_fix.as_deref(), Some("2.2.33"), "consolidated min fix covers every sibling");
    }

    /// The current finding's CVE branch is part of the component target even
    /// when there are no siblings and the context exists only for usage data.
    #[test]
    fn component_context_uses_current_finding_cve_branch_without_siblings() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','vite','5.4.21','npm',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO cves (id, severity, fix_versions, created_at, updated_at) VALUES ('CVE-current','high','[\"8.0.5\",\"6.4.2\",\"7.3.2\"]',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, cve_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f_main','p1','c1','CVE-current','GHSA-current','test','high','open','[]',?1,?1,?1)", params![ts]).unwrap();
        }
        replace_component_metadata(&db, "c1", &serde_json::json!({"usage_signal": "internal-only"})).unwrap();
        let f = get_finding(&db, "f_main").unwrap().unwrap();
        let ctx = build_component_context(&db, &f).unwrap().expect("usage context exists");
        assert!(ctx.sibling_open_findings.is_empty());
        assert_eq!(ctx.consolidated_min_fix.as_deref(), Some("6.4.2"), "the CVE branch supplies the applicable current-finding fix");
        assert_eq!(ctx.usage_signal.as_deref(), Some("internal-only"));
    }

    /// A higher sibling fix wins over the current finding's lower branch fix;
    /// malformed or wholly unknown sibling candidates make the target null
    /// instead of silently returning the current finding's target.
    #[test]
    fn component_context_combines_siblings_and_rejects_unknown_candidates() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','vite','5.4.21','npm',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO cves (id, severity, fix_versions, created_at, updated_at) VALUES ('CVE-current','high','[\"8.0.5\",\"6.4.2\"]',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO cves (id, severity, fix_versions, created_at, updated_at) VALUES ('CVE-sib','critical','[\"8.3.7\",\"6.4.6\"]',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, cve_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f_main','p1','c1','CVE-current','GHSA-current','test','high','open','[\"6.4.2\"]',?1,?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, cve_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f_sib','p1','c1','CVE-sib','GHSA-sib','test','critical','open','[\"6.4.6\"]',?1,?1,?1)", params![ts]).unwrap();
        }
        let f = get_finding(&db, "f_main").unwrap().unwrap();
        let ctx = build_component_context(&db, &f).unwrap().expect("sibling context exists");
        assert_eq!(ctx.consolidated_min_fix.as_deref(), Some("6.4.6"), "the highest per-finding applicable fix covers both findings");

        {
            let c = db.lock();
            c.execute("UPDATE findings SET fix_versions = '[\"latest\",\"6.4.6\"]' WHERE id = 'f_sib'", []).unwrap();
        }
        let ctx = build_component_context(&db, &f).unwrap().unwrap();
        assert_eq!(ctx.consolidated_min_fix, None, "a malformed candidate is ambiguous, not ignored");

        {
            let c = db.lock();
            c.execute("UPDATE findings SET fix_versions = '[]', cve_id = NULL WHERE id = 'f_sib'", []).unwrap();
        }
        let ctx = build_component_context(&db, &f).unwrap().unwrap();
        assert_eq!(ctx.consolidated_min_fix, None, "a sibling without any usable fix makes the component target unknown");
    }

    /// No siblings → component context is None (nothing to consolidate).
    #[test]
    fn build_component_context_none_without_siblings() {
        let db = Db::open_in_memory().unwrap();
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','lodash','4.17.20','npm',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f1','p1','c1','CVE-2024-0001','test','high','open','[\"4.17.21\"]',?1,?1,?1)", params![ts]).unwrap();
        }
        let f = get_finding(&db, "f1").unwrap().unwrap();
        assert!(build_component_context(&db, &f).unwrap().is_none(), "no siblings or usage/reachability signals → no component context");
    }

    /// Usage/reachability metadata is enough to create a context without
    /// siblings. Reachability remains explicit-only; unknown sentinels and
    /// nested non-scalar values do not create a context.
    #[test]
    fn component_context_without_siblings_carries_explicit_signals() {
        let db = Db::open_in_memory().unwrap();
        let (fid, _) = seed(&db);
        replace_component_metadata(&db, "c1", &serde_json::json!({
            "reachability": "internet-facing"
        })).unwrap();
        let mut f = get_finding(&db, &fid).unwrap().unwrap();
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.usage_signal.as_deref(), Some("internet-facing"), "legacy usage alias remains compatible");
        let ctx = build_component_context(&db, &f).unwrap().expect("usage metadata creates a context without siblings");
        assert!(ctx.sibling_open_findings.is_empty());
        assert_eq!(ctx.consolidated_min_fix, None);
        assert_eq!(ctx.usage_signal, f.usage_signal, "nested and top-level usage signals must agree");
        assert_eq!(ctx.reachability.as_deref(), Some("internet-facing"));

        // Unknown and non-scalar legacy values are not facts and do not keep
        // an otherwise empty context alive.
        replace_component_metadata(&db, "c1", &serde_json::json!({
            "reachability": "unknown",
            "usage_signal": {"nested": "not-a-signal"}
        })).unwrap();
        // Even a valid SBOM fallback must not replace explicitly unknown or
        // malformed component values.
        let fallback_sbom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "components": [{
                "bom-ref": "c1", "name": "lodash", "version": "4.17.20",
                "properties": [
                    {"name": "usage_signal", "value": "internal-only"},
                    {"name": "reachability", "value": "internet-facing"}
                ]
            }]
        });
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO sboms (project_id, sbom, component_count, generated_at) VALUES ('p1', ?1, 1, ?2)",
                params![fallback_sbom.to_string(), crate::db::now()],
            ).unwrap();
        }
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.usage_signal, None);
        assert!(build_component_context(&db, &f).unwrap().is_none());
    }

    /// Generic metadata is additive and scanner constraints are read only
    /// from their explicit `affected by …` segment.
    #[test]
    fn component_metadata_and_scanner_range_are_derived() {
        let db = Db::open_in_memory().unwrap();
        let (fid, _) = seed(&db);
        replace_component_metadata(&db, "c1", &serde_json::json!({
            "install_path": "/opt/example/lib",
            "owner_user": "root",
            "owner_group": "wheel",
            "managed_by": "system",
            "usage_signal": "internal-only",
            "upgrade_blocked": true
        })).unwrap();
        // Conflicting SBOM aliases must not override the explicit JSON
        // fields, even when their property names differ.
        let conflicting_sbom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "components": [{
                "bom-ref": "c1", "name": "lodash", "version": "4.17.20",
                "properties": [
                    {"name": "location", "value": "/sbom/wrong"},
                    {"name": "owner", "value": "wrong:owner"}
                ]
            }]
        });
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO sboms (project_id, sbom, component_count, generated_at) VALUES ('p1', ?1, 1, ?2)",
                params![conflicting_sbom.to_string(), crate::db::now()],
            ).unwrap();
        }
        let mut f = get_finding(&db, &fid).unwrap().unwrap();
        f.matched_rule = Some("affected by < 4.17.21 · matcher test".into());
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.location.as_deref(), Some("/opt/example/lib"));
        assert_eq!(f.owner.as_deref(), Some("root:wheel"));
        assert_eq!(f.managed_by.as_deref(), Some("system"));
        assert_eq!(f.remediation_constraint.as_deref(), Some("system-managed"));
        assert_eq!(f.usage_signal.as_deref(), Some("internal-only"));
        assert_eq!(f.upgrade_blocked, Some(true));

        // Multiple different scanner constraints are ambiguous, not a reason
        // to pick the first one arbitrarily.
        f.matched_rule = Some("affected by < 4.17.21 · affected by < 4.17.22".into());
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.affected_range, None);
    }

    /// Unknown values and a path/owner without management evidence must not
    /// become facts. In particular, no system constraint is inferred from a
    /// path or from `root:wheel` alone.
    #[test]
    fn unknown_metadata_and_path_alone_stay_null() {
        let db = Db::open_in_memory().unwrap();
        let (fid, _) = seed(&db);
        replace_component_metadata(&db, "c1", &serde_json::json!({
            "location": "/tmp/only-a-path",
            "owner": "root:wheel",
            "upgrade_blocked": "perhaps",
            "system_managed": "perhaps",
            "usage_signal": {"nested": "not-a-signal"}
        })).unwrap();
        let mut f = get_finding(&db, &fid).unwrap().unwrap();
        f.matched_rule = Some("matcher only, no range".into());
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.location.as_deref(), Some("/tmp/only-a-path"));
        assert_eq!(f.owner.as_deref(), Some("root:wheel"));
        assert_eq!(f.managed_by, None);
        assert_eq!(f.remediation_constraint, None);
        assert_eq!(f.upgrade_blocked, None);
        assert_eq!(f.usage_signal, None);
        assert_eq!(f.affected_range, None);

        // Explicitly denying system management also wins over a system label.
        replace_component_metadata(&db, "c1", &serde_json::json!({
            "managed_by": "system",
            "system_managed": false
        })).unwrap();
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.remediation_constraint, None);
    }

    /// A future producer can supply the Mac-style system Ruby facts as
    /// ordinary SBOM metadata. The test fixture is explicit data; production
    /// code contains no Apple/Bundler path or owner heuristic.
    #[test]
    fn sbom_system_metadata_supports_system_ruby_constraint() {
        let db = Db::open_in_memory().unwrap();
        let (fid, _) = seed(&db);
        let sbom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "components": [{
                "bom-ref": "c1",
                "name": "lodash",
                "version": "4.17.20",
                "properties": [
                    {"name": "ephemora:install_path", "value": "/Library/Ruby/Gems/example"},
                    {"name": "syft:package:location", "value": "/source/file"},
                    {"name": "ephemora:owner", "value": "root:wheel"},
                    {"name": "ephemora:managed_by", "value": "system"},
                    {"name": "ephemora:usage_signal", "value": "internal-only"}
                ]
            }]
        });
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO sboms (project_id, sbom, component_count, generated_at) VALUES ('p1', ?1, 1, ?2)",
                params![sbom.to_string(), crate::db::now()],
            ).unwrap();
        }
        let mut f = get_finding(&db, &fid).unwrap().unwrap();
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.location.as_deref(), Some("/Library/Ruby/Gems/example"));
        assert_eq!(f.owner.as_deref(), Some("root:wheel"));
        assert_eq!(f.managed_by.as_deref(), Some("system"));
        assert_eq!(f.remediation_constraint.as_deref(), Some("system-managed"));
        assert_eq!(f.usage_signal.as_deref(), Some("internal-only"));
        assert_eq!(f.upgrade_blocked, None, "system management does not automatically mean blocked");
    }

    #[test]
    fn sbom_owner_pair_survives_and_unknown_fields_block_fallbacks() {
        let db = Db::open_in_memory().unwrap();
        let (fid, _) = seed(&db);
        let sbom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "components": [{
                "bom-ref": "c1", "name": "lodash", "version": "4.17.20",
                "properties": [
                    {"name": "owner_user", "value": "root"},
                    {"name": "owner_group", "value": "wheel"},
                    {"name": "location", "value": "NOASSERTION"},
                    {"name": "managed_by", "value": "not available"},
                    {"name": "affected_range", "value": "unknown"},
                    {"name": "remediation_constraint", "value": "NOASSERTION"}
                ]
            }]
        });
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO sboms (project_id, sbom, component_count, generated_at) VALUES ('p1', ?1, 1, ?2)",
                params![sbom.to_string(), crate::db::now()],
            ).unwrap();
        }
        let mut f = get_finding(&db, &fid).unwrap().unwrap();
        f.matched_rule = Some("affected by < 4.17.21".into());
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.owner.as_deref(), Some("root:wheel"), "both SBOM owner halves must survive the merge");
        assert_eq!(f.location, None);
        assert_eq!(f.managed_by, None);
        assert_eq!(f.remediation_constraint, None);
        assert_eq!(f.affected_range, None, "unknown SBOM range must not fall back to the scanner range");
    }

    #[test]
    fn explicit_unknown_metadata_blocks_every_fallback() {
        let db = Db::open_in_memory().unwrap();
        let (fid, _) = seed(&db);
        replace_component_metadata(&db, "c1", &serde_json::json!({
            "location": "unknown",
            "owner": "NOASSERTION",
            "managed_by": "not available",
            "affected_range": "NOASSERTION",
            "remediation_constraint": "unknown",
            "system_managed": true
        })).unwrap();
        let sbom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "components": [{
                "bom-ref": "c1", "name": "lodash", "version": "4.17.20",
                "properties": [
                    {"name": "location", "value": "/sbom/valid"},
                    {"name": "owner_user", "value": "root"},
                    {"name": "owner_group", "value": "wheel"},
                    {"name": "managed_by", "value": "system"},
                    {"name": "affected_range", "value": "< 4.17.21"},
                    {"name": "remediation_constraint", "value": "pinned"}
                ]
            }]
        });
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO sboms (project_id, sbom, component_count, generated_at) VALUES ('p1', ?1, 1, ?2)",
                params![sbom.to_string(), crate::db::now()],
            ).unwrap();
        }
        let mut f = get_finding(&db, &fid).unwrap().unwrap();
        f.matched_rule = Some("affected by < 4.17.21".into());
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.location, None);
        assert_eq!(f.owner, None);
        assert_eq!(f.managed_by, None, "unknown managed_by must not be replaced by system");
        assert_eq!(f.affected_range, None);
        assert_eq!(f.remediation_constraint, None, "unknown constraint must not be replaced by system-managed");

        // Malformed owner halves are unknown too, never a partial pair.
        replace_component_metadata(&db, "c1", &serde_json::json!({
            "owner_user": {"nested": "root"},
            "owner_group": "wheel"
        })).unwrap();
        apply_component_metadata(&db, &mut f);
        assert_eq!(f.owner, None);
    }
}
