//! My Exposure: the overview of this installation's software security posture
//! and the generated risk explanation for each CVE.

use crate::db::{json_vec, Db};
use crate::models::*;
use anyhow::Result;
use rusqlite::params;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ExposureProjectRow {
    pub project_id: String,
    pub name: String,
    pub source_type: String,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub open_total: i64,
    pub components: i64,
    pub last_scan_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TopRisk {
    pub finding_id: String,
    pub project_id: String,
    pub project_name: String,
    pub cve_id: String,
    pub title: String,
    pub component: String,
    pub severity: String,
    pub score: Option<f64>,
    pub epss: Option<f64>,
    pub kev: bool,
    pub status: String,
    pub priority: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Exposure {
    pub projects_total: i64,
    pub components_total: i64,
    pub affected_assets: i64,
    pub critical_findings: i64,
    pub high_findings: i64,
    pub medium_findings: i64,
    pub low_findings: i64,
    pub open_findings: i64,
    pub in_progress_findings: i64,
    pub resolved_unverified: i64,
    pub verified_findings: i64,
    pub kev_findings: i64,
    pub outdated_components: i64,
    pub projects: Vec<ExposureProjectRow>,
    pub top_risks: Vec<TopRisk>,
    pub updated_at: String,
    pub scope_note: String,
}

pub fn risk_priority(score: Option<f64>, epss: Option<f64>, kev: bool, severity: &str) -> f64 {
    let base = severity_rank(severity) as f64 * 10.0;
    let cvss = score.unwrap_or(0.0);
    let e = epss.unwrap_or(0.0);
    base + cvss + 15.0 * e + if kev { 15.0 } else { 0.0 }
}

pub fn exposure(db: &Db) -> Result<Exposure> {
    let c = db.lock();
    let mut e = Exposure::default();
    e.updated_at = crate::db::now();
    e.projects_total = c.query_row("SELECT COUNT(*) FROM projects", [], |r| r.get(0))?;
    e.components_total = c.query_row("SELECT COUNT(*) FROM components", [], |r| r.get(0))?;
    e.affected_assets = c.query_row("SELECT COUNT(DISTINCT project_id) FROM findings WHERE status IN ('open','in_progress','resolved')", [], |r| r.get(0))?;
    let count = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
    e.critical_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND severity = 'critical'");
    e.high_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND severity = 'high'");
    e.medium_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND severity = 'medium'");
    e.low_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND severity = 'low'");
    e.open_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress')");
    e.in_progress_findings = count("SELECT COUNT(*) FROM findings WHERE status = 'in_progress'");
    e.resolved_unverified = count("SELECT COUNT(*) FROM findings WHERE status = 'resolved'");
    e.verified_findings = count("SELECT COUNT(*) FROM findings WHERE status = 'verified'");
    e.kev_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND kev = 1");
    for p in crate::projects::list_projects_conn(&c, "1 = 1", rusqlite::params![])? {
        e.projects.push(ExposureProjectRow {
            project_id: p.id.clone(), name: p.name.clone(), source_type: p.source_type.clone(),
            critical: p.critical_findings, high: p.high_findings, medium: p.medium_findings, low: p.low_findings,
            open_total: p.open_findings, components: p.components, last_scan_at: p.last_scan_at.clone(),
        });
        e.outdated_components += p.outdated_components;
    }
    e.projects.sort_by(|a, b| (b.critical, b.high, b.open_total).cmp(&(a.critical, a.high, a.open_total)));
    let mut stmt = c.prepare(
        "SELECT f.id, f.project_id, p.name, COALESCE(f.cve_id, f.vuln_id), COALESCE(cv.title, cv.summary, ''), comp.name || ' ' || COALESCE(comp.version,''), f.severity, f.score, f.epss, f.kev, f.status
         FROM findings f JOIN projects p ON p.id = f.project_id JOIN components comp ON comp.id = f.component_id LEFT JOIN cves cv ON cv.id = COALESCE(f.cve_id, f.vuln_id)
         WHERE f.status IN ('open','in_progress') AND f.priority != 'none' OR (f.status IN ('open','in_progress') AND f.priority = 'none')
         ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.kev DESC, COALESCE(f.score,0) DESC, COALESCE(f.epss,0) DESC LIMIT 12",
    )?;
    let rows = stmt.query_map([], |r| {
        let sev: String = r.get(6)?;
        let score: Option<f64> = r.get(7)?;
        let epss: Option<f64> = r.get(8)?;
        let kev: i64 = r.get(9)?;
        Ok(TopRisk {
            finding_id: r.get(0)?, project_id: r.get(1)?, project_name: r.get(2)?, cve_id: r.get(3)?, title: r.get(4)?, component: r.get(5)?,
            priority: risk_priority(score, epss, kev != 0, &sev), severity: sev, score, epss, kev: kev != 0, status: r.get(10)?,
        })
    })?.collect::<rusqlite::Result<Vec<_>>>()?;
    let mut rows = rows;
    rows.sort_by(|a, b| b.priority.partial_cmp(&a.priority).unwrap_or(std::cmp::Ordering::Equal));
    e.top_risks = rows;
    e.scope_note = "Based only on projects and components actually recorded in this installation. Local software inventory is not automatically complete.".into();
    let _ = json_vec::<String>;
    let _ = params![];
    Ok(e)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Explanation {
    pub headline: String,
    pub sentences: Vec<String>,
    pub signals: Vec<(String, String)>,
    pub recommendation: String,
    pub risk_level: String,
}

/// Plain-language risk explanation for a CVE, built only from evidence held
/// in the local database.
pub fn explain(db: &Db, cve_id: &str) -> Result<Explanation> {
    let cve = crate::cve::cve_detail(db, cve_id)?;
    let c = db.lock();
    let hits = crate::feed::asset_hits_for_cve(&c, cve_id)?;
    drop(c);
    let cve = cve.unwrap_or_else(|| Cve { id: cve_id.to_string(), severity: "unknown".into(), ..Default::default() });
    let mut s: Vec<String> = Vec::new();
    let mut signals: Vec<(String, String)> = Vec::new();
    let active: Vec<&AssetHit> = hits.iter().filter(|h| h.status == "open" || h.status == "in_progress" || h.status == "resolved").collect();
    let verified_only = !hits.is_empty() && active.is_empty();
    let title = cve.title.clone().or_else(|| cve.summary.clone()).unwrap_or_else(|| cve.id.clone());

    if cve.id.starts_with("GHSA-") || cve.id.starts_with("PYSEC-") || cve.id.starts_with("RUSTSEC-") || cve.id.starts_with("GO-") {
        s.push("This advisory has no CVE identifier assigned. It is tracked by its advisory ID.".into());
    }
    if active.is_empty() {
        if verified_only {
            s.push("No current component in your projects is affected. The previously matched finding was verified as remediated.".into());
        } else {
            s.push("None of the components recorded in your projects currently match this vulnerability.".into());
        }
    } else {
        let projects: Vec<String> = {
            let mut v: Vec<String> = active.iter().map(|h| h.project_name.clone()).collect();
            v.dedup();
            v
        };
        let first = active[0];
        s.push(format!(
            "This vulnerability affects {} ({}){} in {} of your project{} ({}).",
            first.component_name,
            first.component_version.clone().unwrap_or_else(|| "version unknown".into()),
            if first.engine == "grype" || first.engine == "osv-scanner" || first.engine == "trivy" { format!(" — reported by {}", first.engine) } else { String::new() },
            active.len(),
            if active.len() == 1 { "" } else { "s" },
            projects.join(", ")
        ));
        let verified = active.iter().any(|h| h.status == "resolved");
        let open = active.iter().any(|h| h.status == "open" || h.status == "in_progress");
        if verified { s.push("At least one finding is remediated and verified by rescan.".into()); }
        if open { s.push(format!("{} finding{} still open or in progress.", active.iter().filter(|a| a.status != "resolved").count(), if active.len() == 1 { "" } else { "s" })); }
    }
    let fix_known = !cve.fix_versions.is_empty();
    if fix_known {
        s.push(format!("A fix version is known: {}.", cve.fix_versions.iter().take(4).cloned().collect::<Vec<_>>().join(", ")));
    } else if !active.is_empty() {
        match active[0].fix_versions.first() {
            Some(f) if f != "*" => s.push(format!("The scanner reports fix version {f} for this package.")),
            Some(_) => s.push("The vendor states that current releases are no longer affected.".into()),
            None => s.push("No fix version is recorded yet.".into()),
        }
    }
    if cve.kev {
        s.push(format!("CISA lists it in the Known Exploited Vulnerabilities catalogue{} — exploitation in the wild is known.", cve.kev_date_added.as_ref().map(|d| format!(" (added {d})")).unwrap_or_default()));
    }
    if let Some(e) = cve.epss_score {
        s.push(format!("EPSS estimates a {:.1}% probability of exploitation in the next 30 days (percentile {:.0}).", e * 100.0, cve.epss_percentile.unwrap_or(0.0) * 100.0));
    }
    if !cve.has_exploit && !cve.kev {
        s.push("No confirmed external exploit of your installation has been identified.".into());
    }
    let sev_label = match cve.severity.as_str() { "critical" => "Critical", "high" => "High", "medium" => "Medium", "low" => "Low", _ => "Unknown" }.to_string();
    if let Some(sc) = cve.cvss31_score { signals.push(("CVSS v3.1".into(), format!("{sc:.1} ({sev_label})"))); }
    if let Some(sc) = cve.cvss40_score { signals.push(("CVSS v4.0".into(), format!("{sc:.1}"))); }
    if let Some(e) = cve.epss_score { signals.push(("EPSS".into(), format!("{:.4} · {:.1}%", e, e * 100.0))); }
    if cve.kev { signals.push(("CISA KEV".into(), cve.kev_date_added.clone().unwrap_or_else(|| "listed".into()))); }
    signals.push(("Known exploit".into(), if cve.has_exploit || cve.kev { cve.exploit_maturity.clone().unwrap_or_else(|| "public reporting".into()) } else { "none identified".into() }));
    signals.push(("Affected assets".into(), if active.is_empty() { if verified_only { "verified remediated".into() } else { "none".into() } } else { format!("{} finding(s) in {}", active.len(), {
        let mut v: Vec<String> = active.iter().map(|h| h.project_name.clone()).collect(); v.dedup(); v.join(", ")
    }) }));
    signals.push(("Fix".into(), if fix_known { cve.fix_versions.iter().take(3).cloned().collect::<Vec<_>>().join(", ") } else if active.is_empty() { "—".into() } else { active[0].fix_versions.first().cloned().unwrap_or_else(|| "not available".into()) }));

    let recommendation = if !active.is_empty() && active.iter().any(|h| h.status != "resolved") {
        if let Some(f) = active[0].fix_versions.first().filter(|f| *f != "*") {
            format!("Update {} ({}) to {} or later, then run a rescan to verify.", active[0].component_name, active[0].component_version.clone().unwrap_or_default(), f)
        } else if cve.kev {
            "No fix is recorded. Treat as urgent: apply vendor workarounds, restrict exposure and re-check for an update.".into()
        } else { "Check the vendor advisory and package registry for a fixed version, then rescan.".into() }
    } else if verified_only { "No action required. The fix was verified.".into() } else { "No action required for your recorded assets.".into() };

    let risk_level = if active.is_empty() { "none".into() } else if cve.kev || cve.severity == "critical" { "urgent".into() } else if cve.severity == "high" { "high".into() } else { "moderate".into() };
    Ok(Explanation { headline: format!("{} · {}", cve.id, title), sentences: s, signals, recommendation, risk_level })
}
