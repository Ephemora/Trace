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

pub fn log_event(c: &Connection, finding_id: &str, action: &str, detail: &str, actor: &str) -> Result<()> {
    c.execute("INSERT INTO finding_events (finding_id, action, detail, actor, created_at) VALUES (?1, ?2, ?3, ?4, ?5)", params![finding_id, action, detail, actor, now()])?;
    Ok(())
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

/// Update remediation tracking fields. Status changes are restricted to clear rules.
pub fn update_finding(db: &Db, id: &str, patch: &FindingPatch) -> Result<Finding> {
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
                        match existing.status.as_str() {
                            "resolved" | "verified" => log_event(tx, id, "reopened", "Reopened by user", "user")?,
                            "ignored" => log_event(tx, id, "unignored", "Un-ignored by user (tracking resumed)", "user")?,
                            _ => log_event(tx, id, "status", "Status set to open", "user")?,
                        }
                    }
                    "in_progress" => {
                        tx.execute("UPDATE findings SET status = 'in_progress', status_changed_at = ?2 WHERE id = ?1", params![id, ts])?;
                        log_event(tx, id, "status", "Marked as in progress", "user")?;
                    }
                    "ignored" => {
                        tx.execute("UPDATE findings SET status = 'ignored', status_changed_at = ?2, verified_at = NULL WHERE id = ?1", params![id, ts])?;
                        log_event(tx, id, "ignored", "Ignored by user (no longer tracked; still listed under Ignored)", "user")?;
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
                log_event(tx, id, "priority", &format!("Priority set to {p}"), "user")?;
            }
        }
        if let Some(notes) = &patch.notes {
            // null or an empty/whitespace note clears the field; a value sets it.
            let notes: Option<String> = notes.as_ref().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            if existing.notes != notes {
                tx.execute("UPDATE findings SET notes = ?2 WHERE id = ?1", params![id, notes])?;
                log_event(tx, id, "note", "Note updated", "user")?;
            }
        }
        if let Some(w) = &patch.workaround {
            if existing.workaround.as_deref() != Some(w.as_str()) {
                tx.execute("UPDATE findings SET workaround = ?2 WHERE id = ?1", params![id, w])?;
                log_event(tx, id, "workaround", "Workaround updated", "user")?;
            }
        }
        if patch.clear_task == Some(true) {
            tx.execute("UPDATE findings SET task_id = NULL WHERE id = ?1", params![id])?;
            log_event(tx, id, "task", "Removed from remediation task", "user")?;
        } else if let Some(tid) = &patch.task_id {
            if tid.is_empty() {
                tx.execute("UPDATE findings SET task_id = NULL WHERE id = ?1", params![id])?;
                log_event(tx, id, "task", "Removed from remediation task", "user")?;
            } else {
                let exists: i64 = tx.query_row("SELECT COUNT(*) FROM remediation_tasks WHERE id = ?1", params![tid], |r| r.get(0))?;
                if exists == 0 { return Err(anyhow!("task not found")); }
                tx.execute("UPDATE findings SET task_id = ?2 WHERE id = ?1", params![id, tid])?;
                tx.execute("UPDATE remediation_tasks SET updated_at = ?2 WHERE id = ?1", params![tid, ts])?;
                log_event(tx, id, "task", &format!("Assigned to remediation task {tid}"), "user")?;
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
/// replace the engine verification; adds context).
pub fn annotate(db: &Db, id: &str, text: &str) -> Result<()> {
    let _ = crate::evidence::load(db, id);
    let c = db.lock();
    log_event(&c, id, "comment", text, "user")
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

pub fn create_task(db: &Db, req: &NewTask) -> Result<RemediationTask> {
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
            log_event(tx, fid, "task", &format!("Assigned to task: {}", req.title.trim()), "user")?;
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
}
