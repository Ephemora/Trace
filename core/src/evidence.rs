//! Machine-readable evidence captured when a finding is verified, so a
//! remediation can be confirmed from facts rather than a checkbox.

use crate::db::{json_opt, to_json, Db};
use crate::models::Finding;
use anyhow::Result;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FindingEvidence {
    pub finding_id: String,
    pub project_id: Option<String>,
    pub component_id: Option<String>,
    pub cve_id: Option<String>,
    pub raw_vid: String,
    pub before_version: Option<String>,
    pub after_version: Option<String>,
    pub before_fix_ok: bool,
    pub after_fix_ok: bool,
    pub before_ids: Vec<String>,
    pub after_ids: Vec<String>,
    pub new_ids: Vec<String>,
    pub gone_ids: Vec<String>,
    pub scans: Vec<String>,
}

pub fn save(tx: &rusqlite::Connection, ev: &FindingEvidence) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO finding_evidence (finding_id, data, created_at) VALUES (?1, ?2, ?3)",
        params![ev.finding_id, to_json(ev), crate::db::now()],
    )?;
    Ok(())
}

pub fn load(db: &Db, finding_id: &str) -> Option<FindingEvidence> {
    let c = db.lock();
    let s: Option<String> = c.query_row("SELECT data FROM finding_evidence WHERE finding_id = ?1", params![finding_id], |r| r.get(0)).optional().ok().flatten();
    json_opt(s)
}

/// Open/active ids for one component across the given CVE aliases.
fn open_ids(c: &rusqlite::Connection, component_id: &str, ids: &BTreeSet<String>) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    if ids.is_empty() { return vec![]; }
    if let Ok(mut stmt) = c.prepare("SELECT COALESCE(cve_id, vuln_id) FROM findings WHERE component_id = ?1 AND status IN ('open','in_progress') AND (cve_id = ?2 OR vuln_id = ?2)") {
        for id in ids {
            if let Ok(rows) = stmt.query_map(params![component_id, id], |r| r.get::<_, String>(0)) {
                for r in rows.flatten() { out.insert(r); }
            }
        }
    }
    out.into_iter().collect()
}

fn fix_ok(version: Option<&str>, fixes: &[String]) -> bool {
    match (version, fixes.first()) {
        (Some(v), Some(f)) => f == "*" || crate::version::at_least(v, f),
        _ => false,
    }
}

/// Capture the "before" state of a finding the first time it is touched
/// (assigned to a task, or before a rescan).
pub fn capture_before(db: &Db, f: &Finding) {
    if load(db, &f.id).is_some() { return; }
    db.tx(|tx| {
        let ids: BTreeSet<String> = [f.cve_id.clone(), Some(f.vuln_id.clone())].into_iter().flatten().collect();
        let before = open_ids(tx, &f.component_id, &ids);
        let fixes: Vec<String> = tx.query_row("SELECT fix_versions FROM findings WHERE id = ?1", params![f.id], |r| r.get::<_, String>(0)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let version: Option<String> = tx.query_row("SELECT version FROM components WHERE id = ?1", params![f.component_id], |r| r.get(0)).optional().ok().flatten();
        let ev = FindingEvidence {
            finding_id: f.id.clone(),
            project_id: Some(f.project_id.clone()),
            component_id: Some(f.component_id.clone()),
            cve_id: f.cve_id.clone(),
            raw_vid: f.vuln_id.clone(),
            before_version: version.clone(),
            before_fix_ok: fix_ok(version.as_deref(), &fixes),
            before_ids: before,
            ..Default::default()
        };
        save(tx, &ev)
    })
    .ok();
}

/// After a rescan: record the installed version now and which ids are still open.
pub fn capture_after(db: &Db, project_id: &str, scan_id: &str) -> Result<usize> {
    let items: Vec<(String, String)> = {
        let c = db.lock();
        let collected: rusqlite::Result<Vec<(String, String)>> = c.prepare("SELECT finding_id, data FROM finding_evidence")?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.collect();
        collected?
    };
    let mut n = 0;
    for (fid, data) in items {
        let Ok(mut ev) = serde_json::from_str::<FindingEvidence>(&data) else { continue };
        if ev.project_id.as_deref() != Some(project_id) { continue; }
        if ev.scans.last().map(|s| s == scan_id).unwrap_or(false) { continue; }
        let Some(cid) = ev.component_id.clone() else { continue };
        let c = db.lock();
        let version: Option<String> = c.query_row("SELECT version FROM components WHERE id = ?1", params![cid], |r| r.get(0)).optional().ok().flatten();
        let fixes: Vec<String> = c.query_row("SELECT fix_versions FROM findings WHERE id = ?1", params![fid], |r| r.get::<_, String>(0)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let ids: BTreeSet<String> = [ev.cve_id.clone(), Some(ev.raw_vid.clone())].into_iter().flatten().collect();
        let after = open_ids(&c, &cid, &ids);
        ev.after_version = version.clone();
        ev.after_fix_ok = fix_ok(version.as_deref(), &fixes);
        ev.new_ids = after.iter().filter(|x| !ev.before_ids.contains(x)).cloned().collect();
        ev.gone_ids = ev.before_ids.iter().filter(|x| !after.contains(x)).cloned().collect();
        ev.after_ids = after;
        ev.scans.push(scan_id.to_string());
        if ev.scans.len() > 20 { ev.scans.remove(0); }
        save(&c, &ev)?;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use rusqlite::params;

    /// One project, one component (lodash 4.17.20), one open finding with fix 4.17.21.
    fn seed(db: &Db) -> String {
        let ts = crate::db::now();
        {
            let c = db.lock();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','P','repo','local',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1','lodash','4.17.20','npm',?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f1','p1','c1','CVE-2024-0001','CVE-2024-0001','test','open','[\"4.17.21\"]',?1,?1,?1)", params![ts]).unwrap();
        }
        "f1".to_string()
    }

    #[test]
    fn capture_before_is_idempotent_and_keeps_the_first_baseline() {
        let db = Db::open_in_memory().unwrap();
        let fid = seed(&db);
        let f = crate::findings::get_finding(&db, &fid).unwrap().unwrap();
        capture_before(&db, &f);
        capture_before(&db, &f); // second call must not duplicate or overwrite
        let ev = load(&db, &fid).expect("evidence row exists");
        assert_eq!(ev.before_version.as_deref(), Some("4.17.20"));
        assert!(!ev.before_fix_ok, "4.17.20 < 4.17.21 → fix not satisfied yet");
        assert_eq!(ev.before_ids, vec!["CVE-2024-0001"]);
        let c = db.lock();
        let n: i64 = c.query_row("SELECT COUNT(*) FROM finding_evidence", [], |r| r.get(0)).unwrap();
        drop(c);
        assert_eq!(n, 1, "exactly one evidence row");
    }

    #[test]
    fn capture_after_skips_corrupt_rows_and_other_projects() {
        let db = Db::open_in_memory().unwrap();
        let fid = seed(&db);
        let f = crate::findings::get_finding(&db, &fid).unwrap().unwrap();
        capture_before(&db, &f);
        // a corrupt evidence row (unparsable data, bypassed the API) and a foreign project row
        {
            let c = db.lock();
            let ts2 = crate::db::now();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, first_seen, last_seen, status_changed_at) VALUES ('corrupt','p1','c1','CVE-2024-0002','test','open',?1,?1,?1)", params![ts2]).unwrap();
            c.execute("INSERT INTO finding_evidence (finding_id, data, created_at) VALUES ('corrupt', 'not-json{', ?1)", params![crate::db::now()]).unwrap();
            c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p2','Q','repo','local',?1,?1)", params![ts2]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('cx','p2','left-pad','1.3.0','npm',?1,?1)", params![ts2]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, first_seen, last_seen, status_changed_at) VALUES ('foreign','p2','cx','GHSA-foreign','test','open',?1,?1,?1)", params![ts2]).unwrap();
            c.execute("INSERT INTO finding_evidence (finding_id, data, created_at) VALUES ('foreign', ?1, ?2)", params![serde_json::to_string(&FindingEvidence { finding_id: "foreign".into(), project_id: Some("p2".into()), component_id: Some("cx".into()), ..Default::default() }).unwrap(), crate::db::now()]).unwrap();
        }
        let n = capture_after(&db, "p1", "run-1").unwrap();
        assert_eq!(n, 1, "only the valid row of project p1 is updated");
        // corrupt row untouched (still unparsable, no crash), foreign row untouched
        let ev = load(&db, &fid).unwrap();
        assert_eq!(ev.scans, vec!["run-1"]);
        assert_eq!(ev.after_version.as_deref(), Some("4.17.20"));
        assert_eq!(ev.after_ids, vec!["CVE-2024-0001"], "finding is still open");
        let c = db.lock();
        let raw: String = c.query_row("SELECT data FROM finding_evidence WHERE finding_id = 'corrupt'", [], |r| r.get(0)).unwrap();
        let foreign: i64 = c.query_row("SELECT COUNT(*) FROM finding_evidence WHERE finding_id = 'foreign' AND data LIKE '%\"p2\"%'", [], |r| r.get(0)).unwrap();
        drop(c);
        assert_eq!(raw, "not-json{");
        assert_eq!(foreign, 1);
    }

    #[test]
    fn capture_after_is_once_per_scan_and_bounded() {
        let db = Db::open_in_memory().unwrap();
        let fid = seed(&db);
        let f = crate::findings::get_finding(&db, &fid).unwrap().unwrap();
        capture_before(&db, &f);
        assert_eq!(capture_after(&db, "p1", "run-1").unwrap(), 1);
        // the same scan id again is a no-op
        assert_eq!(capture_after(&db, "p1", "run-1").unwrap(), 0);
        // a new scan appends; the scan list stays bounded
        for i in 2..30 {
            capture_after(&db, "p1", &format!("run-{i}")).unwrap();
        }
        let ev = load(&db, &fid).unwrap();
        assert!(ev.scans.len() <= 20, "scan list must stay bounded, got {}", ev.scans.len());
        assert_eq!(ev.scans.last().unwrap(), "run-29");
    }
}
