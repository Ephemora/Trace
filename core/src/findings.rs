//! Findings: queries, remediation status changes, tasks, history and verification.

use crate::db::{json_vec, new_id, now, Db};
use crate::util::bool_col;
use crate::models::*;
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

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
    // the chain genesis); rows written without a hash — the legacy prefix and
    // engine events from scan.rs — stay outside the chain as pass-throughs.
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
    /// Rows without a hash — the legacy prefix and engine events written
    /// directly by scan.rs. They pass unchecked by design.
    pub unchained: u64,
}

/// Verify the tamper-evident hash chain over `finding_events` (P1.7), scoped
/// to one project's findings when `project_id` is set, otherwise across all
/// projects. The chain is per finding (rows ordered by `id`): every *hashed*
/// row must carry `prev_hash` = the hash of the previous hashed row of the
/// same finding (`""` for the first one — the chain genesis) and a `hash`
/// that matches [`event_hash`] over its own fields.
///
/// Rows with a NULL `hash` — the legacy prefix written before P1.7 and engine
/// events written directly by scan.rs — are outside the chain: they pass
/// unchecked and the chain continues across them with the last known hash.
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

/// Suggested dependency bump for a finding: the fix version for the package.
pub fn suggested_fix(f: &Finding) -> Option<String> {
    f.fix_versions.iter().find(|v| **v != "*").cloned()
}

/// Per finding, the fix-version candidate pair (finding fix_versions, the
/// CVE's branch fix list) that feeds `version::pick_applicable_fix` /
/// `version::component_fix_target` — the same two sources the explanation
/// engine unions (S18, B9). The CVE row is looked up by `cve_id`, falling
/// back to the advisory id; a missing CVE row simply contributes no extra
/// candidates.
pub fn fix_candidates(db: &Db, findings: &[Finding]) -> Vec<(Vec<String>, Vec<String>)> {
    findings.iter().map(|f| {
        let cve_fixes = f.cve_id.as_deref()
            .or(Some(f.vuln_id.as_str()))
            .and_then(|id| crate::cve::get_cve(db, id).ok().flatten())
            .map(|c| c.fix_versions)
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
}
