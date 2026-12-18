//! AI Pack: canonical Markdown context briefs that hand a finding (or a whole
//! project) to an LLM. Pure data assembly from the local store — no network
//! traffic happens here (the LLM client lives in `advisor.rs`).

use crate::db::Db;
use anyhow::{anyhow, Result};

/// System-prompt headline of every pack.
pub const PACK_HEADLINE: &str = "You are a security engineer analyzing a verified dependency vulnerability finding from EPHEMORA TRACE (local-first vulnerability intelligence). Be concrete and actionable.";

/// Trailing task instruction of every pack.
pub const PACK_TASKS: &str = "Tasks: 1) Explain the real-world impact. 2) Draft a concrete remediation plan. 3) Note residual risk.";

/// Default cap for `project_pack`.
pub const DEFAULT_MAX_FINDINGS: usize = 50;

/// `technical_details` cut-off (characters) to keep the pack compact.
const MAX_TECH_DETAILS_CHARS: usize = 1500;

const MAX_REFERENCES: usize = 5;

/// Canonical, compact Markdown brief for one finding: finding, component,
/// vulnerability, evidence and remediation task, framed as an LLM task.
pub fn finding_pack(db: &Db, finding_id: &str) -> Result<String> {
    let f = crate::findings::get_finding(db, finding_id)?.ok_or_else(|| anyhow!("finding not found: {finding_id}"))?;
    let cve = crate::cve::get_cve(db, f.cve_id.as_deref().unwrap_or(&f.vuln_id))?;
    let evidence = crate::evidence::load(db, &f.id);
    let task = f.task_id.as_deref().and_then(|tid| crate::findings::get_task(db, tid).ok().flatten());

    let mut m = String::new();
    m.push_str(PACK_HEADLINE);
    m.push_str("\n\n## Finding\n");
    line(&mut m, "id", &f.id);
    line(&mut m, "status", &f.status);
    line(&mut m, "severity", &f.severity);
    if let Some(s) = f.score { line(&mut m, "score", &format!("{s:.1}")); }
    if let Some(e) = f.epss { line(&mut m, "epss", &format!("{e}")); }
    line(&mut m, "kev", if f.kev { "yes (CISA Known Exploited Vulnerabilities)" } else { "no" });
    if let Some(r) = f.matched_rule.as_deref().filter(|s| !s.trim().is_empty()) { line(&mut m, "matched_rule", r); }
    line(&mut m, "first_seen", &f.first_seen);
    line(&mut m, "last_seen", &f.last_seen);

    m.push_str("\n## Component\n");
    line(&mut m, "name", &f.component_name);
    if let Some(v) = f.component_version.as_deref().filter(|s| !s.trim().is_empty()) { line(&mut m, "version", v); }
    line(&mut m, "ecosystem", &f.ecosystem);
    if !f.fix_versions.is_empty() { line(&mut m, "fix_versions", &f.fix_versions.join(", ")); }
    if let Some(s) = f.fix_state.as_deref().filter(|s| !s.trim().is_empty()) { line(&mut m, "fix_state", s); }
    if let Some(l) = f.component_latest.as_deref().filter(|s| !s.trim().is_empty()) { line(&mut m, "latest", l); }

    m.push_str("\n## Vulnerability\n");
    line(&mut m, "id", f.cve_id.as_deref().unwrap_or(&f.vuln_id));
    let title = cve.as_ref().and_then(|c| c.title.clone()).or_else(|| f.cve_title.clone());
    let summary = cve.as_ref().and_then(|c| c.summary.clone()).or_else(|| f.cve_summary.clone());
    if let Some(t) = title.filter(|t| !t.trim().is_empty()) { line(&mut m, "title", &t); }
    if let Some(s) = summary.filter(|s| !s.trim().is_empty()) { line(&mut m, "summary", &s); }
    if let Some(c) = &cve {
        if !c.cwes.is_empty() { line(&mut m, "cwes", &c.cwes.join(", ")); }
        if let Some(td) = c.technical_details.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            line(&mut m, "technical_details", &compact(td, MAX_TECH_DETAILS_CHARS));
        }
        if !c.references.is_empty() {
            m.push_str("- references:\n");
            for r in c.references.iter().take(MAX_REFERENCES) {
                m.push_str(&format!("  - {}\n", r.url));
            }
        }
    }

    if let Some(ev) = evidence {
        m.push_str("\n## Evidence\n");
        let ver = |v: &Option<String>| v.clone().unwrap_or_else(|| "?".into());
        line(&mut m, "version_before_after", &format!("{} → {}", ver(&ev.before_version), ver(&ev.after_version)));
        line(&mut m, "fix_satisfied_before_after", &format!("{} → {}", ev.before_fix_ok, ev.after_fix_ok));
        if !ev.before_ids.is_empty() || !ev.after_ids.is_empty() {
            line(&mut m, "open_vuln_ids_before_after", &format!("[{}] → [{}]", ev.before_ids.join(", "), ev.after_ids.join(", ")));
        }
        if !ev.gone_ids.is_empty() { line(&mut m, "resolved_by_fix", &ev.gone_ids.join(", ")); }
        if !ev.new_ids.is_empty() { line(&mut m, "new_after_fix", &ev.new_ids.join(", ")); }
    }

    if let Some(t) = task {
        m.push_str("\n## Task\n");
        line(&mut m, "task", &format!("{} (status: {})", t.title, t.status));
        if let Some(d) = t.description.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            line(&mut m, "notes", d);
        }
    }

    m.push('\n');
    m.push_str(PACK_TASKS);
    m.push('\n');
    Ok(m)
}

/// Compact table of a project's open findings (same fields as `finding_pack`,
/// one row per finding) plus a summary line, for handing a whole project to an LLM.
pub fn project_pack(db: &Db, project_id: &str, max_findings: usize) -> Result<String> {
    let Some(p) = crate::projects::get_project(db, project_id)? else { return Err(anyhow!("project not found: {project_id}")) };
    let findings = crate::findings::list_findings(db, &crate::findings::FindingQuery {
        project_id: Some(project_id.to_string()),
        status: Some("open,in_progress".into()),
        ..Default::default()
    })?;
    let total = findings.len();
    let (critical, high, medium, low, unknown) = findings.iter().fold((0, 0, 0, 0, 0), |(c, h, m, l, u), f| match f.severity.as_str() {
        "critical" => (c + 1, h, m, l, u),
        "high" => (c, h + 1, m, l, u),
        "medium" => (c, h, m + 1, l, u),
        "low" => (c, h, m, l + 1, u),
        _ => (c, h, m, l, u + 1),
    });
    let kev = findings.iter().filter(|f| f.kev).count();
    let components = findings.iter().map(|f| f.component_id.as_str()).collect::<std::collections::BTreeSet<_>>().len();

    let mut m = String::new();
    m.push_str(PACK_HEADLINE);
    m.push_str(&format!("\n\n## Project\n- id: {}\n- name: {}\n- open findings: {total}\n", p.id, p.name));
    if findings.is_empty() {
        m.push_str("\nNo open findings.\n");
    } else {
        m.push_str("\n## Open findings\n\n");
        m.push_str("| id | vulnerability | status | severity | score | epss | kev | component | version | fix_versions | matched_rule | first_seen |\n");
        m.push_str("|---|---|---|---|---|---|---|---|---|---|---|---|\n");
        for f in findings.iter().take(max_findings) {
            m.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                short(&f.id),
                f.cve_id.as_deref().unwrap_or(&f.vuln_id),
                f.status,
                f.severity,
                f.score.map(|s| format!("{s:.1}")).unwrap_or_default(),
                f.epss.map(|e| format!("{e}")).unwrap_or_default(),
                if f.kev { "yes" } else { "no" },
                f.component_name,
                f.component_version.clone().unwrap_or_default(),
                f.fix_versions.join(", "),
                f.matched_rule.clone().unwrap_or_default(),
                &f.first_seen[..f.first_seen.len().min(10)],
            ));
        }
        m.push_str(&format!(
            "\nSummary: {total} open findings — critical {critical}, high {high}, medium {medium}, low {low}, unknown {unknown} · KEV: {kev} · affected components: {components}\n"
        ));
        if total > max_findings {
            m.push_str(&format!("(showing first {max_findings} of {total} open findings)\n"));
        }
    }
    m.push('\n');
    m.push_str(PACK_TASKS);
    m.push('\n');
    Ok(m)
}

fn line(m: &mut String, k: &str, v: &str) {
    m.push_str(&format!("- {k}: {v}\n"));
}

/// Collapse whitespace and cut to `max_chars` characters with an explicit marker.
fn compact(s: &str, max_chars: usize) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= max_chars {
        flat
    } else {
        format!("{}… [truncated]", flat.chars().take(max_chars).collect::<String>())
    }
}

fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{new_id, now, Db};
    use crate::models::*;
    use rusqlite::params;

    const CVE_ID: &str = "CVE-2026-31337";
    const FINDING_ID: &str = "finding-pack-test-1";

    /// Seed one project with one component, one CVE (long technical details,
    /// 8 references) and one open finding — plus a remediation task and evidence.
    fn seed() -> Db {
        let db = Db::open_in_memory().unwrap();
        let ts = now();
        let project = crate::projects::create_project(&db, &crate::projects::NewProject {
            name: "AI Pack Project".into(),
            source_type: "local".into(),
            source_uri: None,
            local_path: None,
            description: None,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
        let comp_id = new_id();
        let comps = vec![Component {
            id: comp_id.clone(),
            project_id: project.id.clone(),
            name: "openssl".into(),
            version: Some("3.0.0".into()),
            ecosystem: "generic".into(),
            latest_version: Some("3.0.9".into()),
            ..Default::default()
        }];
        crate::projects::store_inventory(&db, &project.id, None, &comps, &[], Some("test")).unwrap();
        crate::cve::upsert_cve(
            &db,
            &Cve {
                id: CVE_ID.into(),
                title: Some("PackTest Title".into()),
                summary: Some("A seeded vulnerability used to verify the AI pack contents.".into()),
                severity: "critical".into(),
                cvss31_score: Some(9.8),
                epss_score: Some(0.42),
                kev: true,
                cwes: vec!["CWE-787".into(), "CWE-125".into()],
                technical_details: Some("very long technical details ".repeat(200)),
                references: (0..8).map(|i| Reference { url: format!("https://example.invalid/ref-{i}"), tags: vec![], source: None }).collect(),
                fix_versions: vec!["3.0.9".into()],
                created_at: ts.clone(),
                updated_at: ts.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, score, epss, kev, status, fix_versions, fix_state, matched_rule, first_seen, last_seen, status_changed_at)
                 VALUES (?1, ?2, ?3, ?4, ?4, 'osv', 'critical', 9.8, 0.42, 1, 'open', '[\"3.0.9\"]', 'fixed', 'ecosystem:generic', ?5, ?5, ?5)",
                params![FINDING_ID, project.id, comp_id, CVE_ID, ts],
            )
            .unwrap();
        }
        let task = crate::findings::create_task(&db, &crate::findings::NewTask {
            title: "Upgrade openssl".into(),
            description: Some("Bump to 3.0.9 and rescan.".into()),
            owner: None, due_date: None, priority: Some("high".into()),
            finding_ids: vec![FINDING_ID.into()],
        })
        .unwrap();
        assert_eq!(task.findings.len(), 1);
        // evidence: "before" is captured on task assignment
        assert!(crate::evidence::load(&db, FINDING_ID).is_some());
        db
    }

    #[test]
    fn finding_pack_contains_required_fields() {
        let db = seed();
        let pack = finding_pack(&db, FINDING_ID).unwrap();
        for required in [
            PACK_HEADLINE, PACK_TASKS,
            "## Finding", "## Component", "## Vulnerability", "## Evidence", "## Task",
            FINDING_ID, "status: open", "severity: critical", "score: 9.8", "epss: 0.42", "kev: yes",
            "matched_rule: ecosystem:generic", "first_seen:", "last_seen:",
            "name: openssl", "version: 3.0.0", "ecosystem: generic", "fix_versions: 3.0.9", "fix_state: fixed", "latest: 3.0.9",
            CVE_ID, "title: PackTest Title", "cwes: CWE-787, CWE-125", "technical_details:", "[truncated]",
            "Upgrade openssl (status: open)", "notes: Bump to 3.0.9 and rescan.",
        ] {
            assert!(pack.contains(required), "pack missing {required:?}\n---\n{pack}");
        }
        // technical_details cut to ~1500 chars
        let td = pack.split("technical_details: ").nth(1).unwrap();
        let cut: usize = td.split('…').next().unwrap().chars().count();
        assert!(cut <= MAX_TECH_DETAILS_CHARS, "technical_details not truncated ({cut} chars)");
        // exactly 5 of the 8 seeded references survive
        assert_eq!(pack.matches("https://example.invalid/ref-").count(), MAX_REFERENCES);
    }

    #[test]
    fn finding_pack_unknown_id_is_clean_error() {
        let db = seed();
        let err = finding_pack(&db, "does-not-exist").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("finding not found"), "unexpected error: {msg}");
        assert!(!msg.to_lowercase().contains("panic") && !msg.contains("INTERNAL"), "error must be clean: {msg}");
    }

    #[test]
    fn project_pack_respects_max_findings() {
        let db = seed();
        let project_id = crate::projects::list_projects(&db).unwrap()[0].id.clone();
        // two more findings (high + low) in the same project
        let comp_id: String = { let c = db.lock(); c.query_row("SELECT id FROM components LIMIT 1", [], |r| r.get(0)).unwrap() };
        for (i, (fid, sev, score)) in [("pack-f-2", "high", 8.1), ("pack-f-3", "low", 3.1)].into_iter().enumerate() {
            let c = db.lock();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, score, kev, status, first_seen, last_seen, status_changed_at)
                 VALUES (?1, ?2, ?3, ?4, ?4, 'osv', ?5, ?6, 0, 'open', ?7, ?7, ?7)",
                params![fid, project_id, comp_id, format!("CVE-2026-3134{i}"), sev, score, now()],
            )
            .unwrap();
        }
        // cap at 2 rows: severity order keeps critical + high, low is cut
        let pack = project_pack(&db, &project_id, 2).unwrap();
        assert!(pack.contains(CVE_ID) && pack.contains("CVE-2026-31340"), "top-2 findings missing\n{pack}");
        assert!(!pack.contains("CVE-2026-31341"), "low finding must be cut\n{pack}");
        assert!(pack.contains("showing first 2 of 3 open findings"), "cap note missing\n{pack}");
        assert!(pack.contains("Summary: 3 open findings — critical 1, high 1, medium 0, low 1, unknown 0"));
        // without cap: all three rows
        let full = project_pack(&db, &project_id, DEFAULT_MAX_FINDINGS).unwrap();
        assert!(full.contains("CVE-2026-31341"));
        assert!(!full.contains("showing first"));
        // empty project renders cleanly
        let empty = crate::projects::create_project(&db, &crate::projects::NewProject { name: "Empty".into(), ..Default::default() }).unwrap();
        let none = project_pack(&db, &empty.id, 50).unwrap();
        assert!(none.contains("No open findings."), "{none}");
        // unknown project → clean error
        assert!(format!("{:#}", project_pack(&db, "nope", 50).unwrap_err()).contains("project not found"));
    }
}
