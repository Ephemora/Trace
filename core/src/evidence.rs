//! Machine-readable evidence captured when a finding is verified, so a
//! remediation can be confirmed from facts rather than a checkbox.

use crate::db::{json_opt, to_json, Db};
use crate::models::Finding;
use anyhow::Result;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The evidence contract does not supply a reachability verdict.
pub const REACHABILITY_UNKNOWN: &str = "unknown";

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
    pub before_fix_ok: Option<bool>,
    pub after_fix_ok: Option<bool>,
    pub before_ids: Vec<String>,
    pub after_ids: Vec<String>,
    pub new_ids: Vec<String>,
    pub gone_ids: Vec<String>,
    pub scans: Vec<String>,
}

/// Stable display label for the tri-state fix comparison. `None` is unknown,
/// never a proven negative result.
pub fn fix_ok_label(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    }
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

/// Readable scan-run metadata for the references stored in an evidence row.
/// Counts are project-wide scan counters, not a finding-specific severity or
/// reachability verdict. Missing scan rows stay explicitly unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanVerification {
    pub scan_id: String,
    pub trigger: Option<String>,
    pub status: Option<String>,
    pub project_findings_total: Option<i64>,
    pub project_findings_new: Option<i64>,
    pub resolved_now: Option<i64>,
    pub verified_now: Option<i64>,
    pub reopened: Option<i64>,
}

pub fn scan_verifications(db: &Db, ev: &FindingEvidence) -> Vec<ScanVerification> {
    let c = db.lock();
    ev.scans
        .iter()
        .map(|scan_id| {
            let row = c
                .query_row(
                    "SELECT trigger, status, findings_total, findings_new, resolved_now, verified_now, reopened \
                     FROM scan_runs WHERE id = ?1 AND project_id = ?2",
                    params![scan_id, ev.project_id.as_deref().unwrap_or("")],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                            r.get::<_, i64>(6)?,
                        ))
                    },
                )
                .optional()
                .ok()
                .flatten();
            let mut verification = ScanVerification { scan_id: scan_id.clone(), ..Default::default() };
            if let Some((trigger, status, total, new, resolved, verified, reopened)) = row {
                verification.trigger = Some(trigger);
                verification.status = Some(status);
                verification.project_findings_total = Some(total);
                verification.project_findings_new = Some(new);
                verification.resolved_now = Some(resolved);
                verification.verified_now = Some(verified);
                verification.reopened = Some(reopened);
            }
            verification
        })
        .collect()
}

/// Whether the evidence contains a genuinely later after-scan measurement.
///
/// The first scan records both sides of a newly detected finding in the same
/// pass. For an open/in-progress finding, one reference is therefore only a
/// baseline; a second reference is required before an after-state can be
/// described as a later measurement. A pipeline-closed finding is the
/// exception because its resolving/confirming scan is the measurement itself.
pub fn after_scan_measured(ev: &FindingEvidence, finding_status: &str) -> bool {
    ev.scans.len() >= 2 || matches!(finding_status, "resolved" | "verified")
}

/// `Some(true)` only when two recorded versions are both present and represent
/// different versions. Missing versions are unknown, never a fabricated diff.
pub fn version_changed(ev: &FindingEvidence) -> Option<bool> {
    match (&ev.before_version, &ev.after_version) {
        (Some(before), Some(after)) => crate::version::compare_version_like(before, after)
            .map(|ordering| ordering != std::cmp::Ordering::Equal),
        _ => None,
    }
}

/// Compare open identifier sets, ignoring their storage order.
pub fn ids_changed(ev: &FindingEvidence) -> bool {
    let before = ev.before_ids.iter().map(String::as_str).collect::<BTreeSet<_>>();
    let after = ev.after_ids.iter().map(String::as_str).collect::<BTreeSet<_>>();
    before != after
}

/// A fix comparison changes only when both sides are known and differ. Moving
/// from unknown to a known value is new information, not proof that the fix
/// state itself changed.
fn fix_ok_changed(before: Option<bool>, after: Option<bool>) -> bool {
    match (before, after) {
        (Some(before), Some(after)) => before != after,
        _ => false,
    }
}

/// Whether a later measurement contains an observable change. A lone baseline
/// reference never produces a before/after diff.
pub fn has_real_changes(ev: &FindingEvidence, finding_status: &str) -> bool {
    // Even for a closed finding, an empty scan list is not evidence of an
    // after-measurement; never turn missing scan metadata into a diff.
    if ev.scans.is_empty() || !after_scan_measured(ev, finding_status) {
        return false;
    }
    version_changed(ev) == Some(true)
        || ids_changed(ev)
        || fix_ok_changed(ev.before_fix_ok, ev.after_fix_ok)
        || !ev.new_ids.is_empty()
        || !ev.gone_ids.is_empty()
}

/// The narrow, evidence-backed verdict used by the canonical handoff: a later
/// scan, unchanged comparable version and identifier sets, and the finding is
/// still open/reported. This is only a presence/report verdict; reachability
/// remains unknown. If version comparison is unavailable, do not claim that
/// the version is unchanged.
pub fn unchanged_still_vulnerable(ev: &FindingEvidence, finding: &Finding) -> bool {
    // Do not rely on a possibly stale detail flag when the current finding and
    // its fix list are available. Keep the tri-state result here: `None` is
    // unknown and is never treated as proof that a fix is absent or that a
    // finding is still vulnerable.
    let current_fix = fix_ok(&finding.ecosystem, finding.component_version.as_deref(), &finding.fix_versions);
    // A known component version alone is not a fix comparison. An empty or
    // placeholder-only fix list means there is no candidate to compare; the
    // unchanged presence verdict may still be made from the two scan records.
    // A non-placeholder candidate, on the other hand, makes an unknown fix
    // comparison (for example a malformed value) suppress the verdict.
    let has_fix_context = finding.fix_versions.iter().any(|fix| {
        let placeholder = fix.trim();
        !placeholder.is_empty() && placeholder != "*"
    });
    if ev.scans.is_empty()
        || ev.after_fix_ok == Some(true)
        || current_fix == Some(true)
        || (current_fix.is_none() && has_fix_context)
        || finding.installed_satisfies_fix == Some(true)
        || finding.affects_installed_version == Some(false)
        || !after_scan_measured(ev, &finding.status)
        || has_real_changes(ev, &finding.status)
        || !matches!(finding.status.as_str(), "open" | "in_progress")
        || version_changed(ev) != Some(false)
    {
        return false;
    }
    let canonical = [finding.cve_id.as_deref(), Some(finding.vuln_id.as_str())]
        .into_iter()
        .flatten()
        .collect::<BTreeSet<_>>();
    ev.after_ids.iter().any(|id| canonical.contains(id.as_str()))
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

/// Tri-state fix comparison for verdict logic. `None` is unknown and must not
/// be collapsed into either a satisfied or an unsatisfied fix.
fn fix_ok(ecosystem: &str, version: Option<&str>, fixes: &[String]) -> Option<bool> {
    crate::version::derive_version_flags_strict(ecosystem, version, fixes).1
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
            before_fix_ok: fix_ok(&f.ecosystem, version.as_deref(), &fixes),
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
        let eco: String = c.query_row("SELECT COALESCE(ecosystem, '') FROM components WHERE id = ?1", params![cid], |r| r.get::<_, String>(0)).unwrap_or_default();
        let fixes: Vec<String> = c.query_row("SELECT fix_versions FROM findings WHERE id = ?1", params![fid], |r| r.get::<_, String>(0)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        let ids: BTreeSet<String> = [ev.cve_id.clone(), Some(ev.raw_vid.clone())].into_iter().flatten().collect();
        let after = open_ids(&c, &cid, &ids);
        ev.after_version = version.clone();
        ev.after_fix_ok = fix_ok(&eco, version.as_deref(), &fixes);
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
        assert_eq!(ev.before_fix_ok, Some(false), "4.17.20 < 4.17.21 → fix not satisfied yet");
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
    fn after_scan_measurement_is_conservative_for_open_findings() {
        let mut ev = FindingEvidence { scans: vec!["detect".into()], ..Default::default() };
        assert!(!after_scan_measured(&ev, "open"));
        assert!(!after_scan_measured(&ev, "in_progress"));
        assert!(!has_real_changes(&ev, "open"), "one baseline reference is not an after-scan diff");
        ev.scans.push("after".into());
        assert!(after_scan_measured(&ev, "open"));
        assert!(after_scan_measured(&ev, "resolved"));
        assert!(after_scan_measured(&FindingEvidence { scans: vec!["verify".into()], ..Default::default() }, "verified"));
        assert!(!has_real_changes(&FindingEvidence::default(), "resolved"), "no scan reference means no measurable after-state");
    }

    #[test]
    fn fix_ok_uses_conservative_any_applicable_fix_semantics() {
        let branch = vec!["2.0.0".to_string(), "1.0.1".to_string()];
        assert_eq!(fix_ok("npm", Some("1.0.5"), &branch), Some(true), "any satisfied fix must count, not only the first");
        assert_eq!(fix_ok("npm", Some("1.0.0"), &branch), Some(false), "an upgrade target is not yet a satisfied installed fix");
        assert_eq!(fix_ok("npm", Some("1.0.0"), &["*".to_string()]), None, "* is a placeholder, never proof of a fix");
        assert_eq!(fix_ok("npm", Some("1.0.0"), &["  *  ".to_string(), " ".to_string()]), None, "whitespace placeholders are ignored too");
        assert_eq!(fix_ok("npm", Some("1.0.0"), &["latest".to_string(), "1.0.1".to_string()]), None, "malformed candidates stay unknown");
        assert_eq!(fix_ok("npm", Some("1.0.0"), &["1.0.1\ninjected".to_string()]), None, "newline-bearing candidates are not valid fixes");
        assert_eq!(fix_ok("npm", Some("1.0.1junk"), &["1.0.1".to_string()]), None, "trailing junk in the installed version is unknown");
        assert_eq!(fix_ok("npm", None, &branch), None);
    }

    #[test]
    fn legacy_bool_evidence_and_unknown_fix_state_deserialize_conservatively() {
        let legacy: FindingEvidence = serde_json::from_str(
            r#"{"finding_id":"f1","before_fix_ok":true,"after_fix_ok":false}"#,
        ).unwrap();
        assert_eq!(legacy.before_fix_ok, Some(true));
        assert_eq!(legacy.after_fix_ok, Some(false));

        let unknown: FindingEvidence = serde_json::from_str(
            r#"{"finding_id":"f1","before_fix_ok":null}"#,
        ).unwrap();
        assert_eq!(unknown.before_fix_ok, None);
        assert_eq!(unknown.after_fix_ok, None);
        assert_eq!(fix_ok_label(unknown.before_fix_ok), "unknown");
        let api_json = serde_json::to_value(&unknown).unwrap();
        assert!(api_json["before_fix_ok"].is_null(), "API JSON must expose Unknown as null, not false");
        assert!(api_json["after_fix_ok"].is_null());
        assert!(!has_real_changes(
            &FindingEvidence { scans: vec!["one".into(), "two".into()], ..unknown },
            "open",
        ));
    }

    #[test]
    fn unchanged_verdict_also_checks_the_current_fix_list() {
        let finding = Finding {
            status: "open".into(),
            component_version: Some("1.0.5".into()),
            fix_versions: vec!["2.0.0".into(), "1.0.1".into()],
            cve_id: Some("CVE-2024-0001".into()),
            vuln_id: "CVE-2024-0001".into(),
            ..Default::default()
        };
        let ev = FindingEvidence {
            before_version: Some("1.0.5".into()),
            after_version: Some("1.0.5".into()),
            before_ids: vec!["CVE-2024-0001".into()],
            after_ids: vec!["CVE-2024-0001".into()],
            scans: vec!["one".into(), "two".into()],
            ..Default::default()
        };
        assert!(!unchanged_still_vulnerable(&ev, &finding), "a current satisfied fix must suppress the vulnerable verdict even with stale detail flags");
    }

    #[test]
    fn unchanged_verdict_allows_known_component_without_fix_candidates() {
        let finding = Finding {
            status: "open".into(),
            component_version: Some("1.0.0".into()),
            fix_versions: vec![],
            cve_id: Some("CVE-2024-0001".into()),
            vuln_id: "CVE-2024-0001".into(),
            ..Default::default()
        };
        let ev = FindingEvidence {
            before_version: Some("1.0.0".into()),
            after_version: Some("1.0.0".into()),
            before_ids: vec!["CVE-2024-0001".into()],
            after_ids: vec!["CVE-2024-0001".into()],
            scans: vec!["one".into(), "two".into()],
            ..Default::default()
        };
        assert!(unchanged_still_vulnerable(&ev, &finding), "an empty fix list is not an unknown fix comparison; unchanged presence is still evidenced");

        let mut placeholder = finding.clone();
        placeholder.fix_versions = vec!["*".into(), "  ".into()];
        assert!(unchanged_still_vulnerable(&ev, &placeholder), "placeholders likewise do not invent a fix comparison");
    }

    #[test]
    fn unchanged_and_changed_evidence_are_distinguished_without_inventing_versions() {
        let finding = Finding {
            status: "open".into(),
            cve_id: Some("CVE-2024-0001".into()),
            vuln_id: "CVE-2024-0001".into(),
            ..Default::default()
        };
        let ev = FindingEvidence {
            before_version: Some("1.0".into()),
            after_version: Some("1.0.0".into()),
            before_ids: vec!["CVE-2024-0001".into()],
            after_ids: vec!["CVE-2024-0001".into()],
            scans: vec!["one".into(), "two".into()],
            ..Default::default()
        };
        assert_eq!(version_changed(&ev), Some(false), "equivalent version spellings are not a real change");
        assert!(!ids_changed(&ev));
        assert!(!has_real_changes(&ev, "open"));
        assert!(unchanged_still_vulnerable(&ev, &finding));

        let mut satisfied = ev.clone();
        satisfied.before_fix_ok = Some(true);
        satisfied.after_fix_ok = Some(true);
        let mut satisfied_finding = finding.clone();
        satisfied_finding.installed_satisfies_fix = Some(true);
        satisfied_finding.affects_installed_version = Some(false);
        assert!(!unchanged_still_vulnerable(&satisfied, &satisfied_finding), "a satisfied fix must not be called still vulnerable");

        let mut changed = ev.clone();
        changed.after_version = Some("1.1".into());
        changed.after_ids.clear();
        assert_eq!(version_changed(&changed), Some(true));
        assert!(ids_changed(&changed));
        assert!(has_real_changes(&changed, "open"));
        assert!(!unchanged_still_vulnerable(&changed, &finding));

        let mut unknown_version = ev.clone();
        unknown_version.before_version = None;
        unknown_version.after_version = None;
        assert_eq!(version_changed(&unknown_version), None);
        assert!(!unchanged_still_vulnerable(&unknown_version, &finding), "missing versions cannot prove an unchanged version");
    }

    #[test]
    fn malformed_versions_are_unknown_not_unchanged_vulnerable() {
        let finding = Finding {
            status: "open".into(),
            component_version: Some("1.0.0junk".into()),
            fix_versions: vec!["1.0.1".into()],
            cve_id: Some("CVE-2024-0001".into()),
            vuln_id: "CVE-2024-0001".into(),
            ..Default::default()
        };
        let ev = FindingEvidence {
            before_version: Some("1.0.0junk".into()),
            after_version: Some("1.0.0junk".into()),
            before_ids: vec!["CVE-2024-0001".into()],
            after_ids: vec!["CVE-2024-0001".into()],
            scans: vec!["one".into(), "two".into()],
            ..Default::default()
        };
        assert_eq!(version_changed(&ev), None, "malformed versions cannot be compared");
        assert!(!has_real_changes(&ev, "open"));
        assert!(!unchanged_still_vulnerable(&ev, &finding));
        assert_eq!(
            crate::version::derive_version_flags_strict(&finding.ecosystem, finding.component_version.as_deref(), &finding.fix_versions),
            (None, None),
            "detail flags must remain unknown"
        );

        let mut malformed_fix = finding.clone();
        malformed_fix.component_version = Some("1.0.0".into());
        malformed_fix.fix_versions = vec!["latest".into()];
        let mut comparable_ev = ev.clone();
        comparable_ev.before_version = Some("1.0.0".into());
        comparable_ev.after_version = Some("1.0.0".into());
        assert!(!unchanged_still_vulnerable(&comparable_ev, &malformed_fix), "an unknown fix comparison is not a vulnerable verdict");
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
