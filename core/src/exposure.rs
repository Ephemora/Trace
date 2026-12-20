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
    exposure_impl(db, None)
}

/// Exposure projection restricted to one project. The global [`exposure`]
/// entry point remains unchanged for the status/API callers.
pub fn exposure_for_project(db: &Db, project_id: &str) -> Result<Exposure> {
    if crate::projects::get_project(db, project_id)?.is_none() {
        return Err(anyhow::anyhow!("project not found: {project_id}"));
    }
    exposure_impl(db, Some(project_id))
}

fn exposure_impl(db: &Db, project_id: Option<&str>) -> Result<Exposure> {
    let c = db.lock();
    let mut e = Exposure::default();
    e.updated_at = crate::db::now();
    let pid = project_id.map(str::to_string);
    e.projects_total = c.query_row(
        "SELECT COUNT(*) FROM projects WHERE (?1 IS NULL OR id = ?1)",
        params![pid.as_deref()], |r| r.get(0),
    )?;
    e.components_total = c.query_row(
        "SELECT COUNT(*) FROM components WHERE (?1 IS NULL OR project_id = ?1)",
        params![pid.as_deref()], |r| r.get(0),
    )?;
    e.affected_assets = c.query_row(
        "SELECT COUNT(DISTINCT project_id) FROM findings WHERE status IN ('open','in_progress','resolved') AND (?1 IS NULL OR project_id = ?1)",
        params![pid.as_deref()], |r| r.get(0),
    )?;
    let count = |sql: &str| -> i64 {
        c.query_row(sql, params![pid.as_deref()], |r| r.get(0)).unwrap_or(0)
    };
    e.critical_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND severity = 'critical' AND (?1 IS NULL OR project_id = ?1)");
    e.high_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND severity = 'high' AND (?1 IS NULL OR project_id = ?1)");
    e.medium_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND severity = 'medium' AND (?1 IS NULL OR project_id = ?1)");
    e.low_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND severity = 'low' AND (?1 IS NULL OR project_id = ?1)");
    e.open_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND (?1 IS NULL OR project_id = ?1)");
    e.in_progress_findings = count("SELECT COUNT(*) FROM findings WHERE status = 'in_progress' AND (?1 IS NULL OR project_id = ?1)");
    e.resolved_unverified = count("SELECT COUNT(*) FROM findings WHERE status = 'resolved' AND (?1 IS NULL OR project_id = ?1)");
    e.verified_findings = count("SELECT COUNT(*) FROM findings WHERE status = 'verified' AND (?1 IS NULL OR project_id = ?1)");
    e.kev_findings = count("SELECT COUNT(*) FROM findings WHERE status IN ('open','in_progress') AND kev = 1 AND (?1 IS NULL OR project_id = ?1)");
    for p in crate::projects::list_projects_conn(&c, "(?1 IS NULL OR p.id = ?1)", params![pid.as_deref()])? {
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
         WHERE (f.status IN ('open','in_progress') AND f.priority != 'none' OR (f.status IN ('open','in_progress') AND f.priority = 'none'))
           AND (?1 IS NULL OR f.project_id = ?1)
         ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.kev DESC, COALESCE(f.score,0) DESC, COALESCE(f.epss,0) DESC LIMIT 12",
    )?;
    let rows = stmt.query_map(params![pid.as_deref()], |r| {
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
    e.scope_note = if project_id.is_some() {
        "Based only on the selected project and its recorded components. Local software inventory is not automatically complete.".into()
    } else {
        "Based only on projects and components actually recorded in this installation. Local software inventory is not automatically complete.".into()
    };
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

/// Findings the user ignored for this vulnerability. `asset_hits_for_cve`
/// excludes ignored findings, but the explanation must still name the ignore
/// decision instead of wrongly claiming that nothing matches (B5).
fn ignored_hits_for_cve(c: &rusqlite::Connection, vuln: &str) -> Result<Vec<AssetHit>> {
    let mut stmt = c.prepare(
        "SELECT f.id, p.id, p.name, f.component_id, comp.name, comp.version, f.status, f.severity, f.engine, f.fix_versions, f.verified_at IS NOT NULL
         FROM findings f JOIN projects p ON p.id = f.project_id JOIN components comp ON comp.id = f.component_id
         WHERE (f.cve_id = ?1 OR f.vuln_id = ?1) AND f.status = 'ignored' ORDER BY f.severity, p.name LIMIT 200",
    )?;
    let rows = stmt
        .query_map(params![vuln], |r| {
            Ok(AssetHit {
                finding_id: r.get(0)?,
                project_id: r.get(1)?,
                project_name: r.get(2)?,
                component_id: r.get(3)?,
                component_name: r.get(4)?,
                component_version: r.get(5)?,
                status: r.get(6)?,
                severity: r.get::<_, String>(7)?,
                engine: r.get::<_, String>(8)?,
                fix_versions: json_vec(r.get(9)?),
                verified: r.get::<_, i64>(10)? != 0,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Reason and date of the recorded ignore decision for this vulnerability
/// (the project-level ignore API stores them in `ignored_vulns`).
fn ignore_reason_and_date(c: &rusqlite::Connection, vuln: &str) -> Option<(String, String)> {
    let mut stmt = c.prepare(
        "SELECT reason, created_at FROM ignored_vulns
         WHERE vuln_id = ?1 OR vuln_id IN (SELECT vuln_id FROM findings WHERE cve_id = ?1 OR vuln_id = ?1)
         ORDER BY created_at LIMIT 1",
    ).ok()?;
    match stmt.query_row(params![vuln], |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, String>(1)?))) {
        Ok((reason, date)) => Some((reason.filter(|r| !r.trim().is_empty()).unwrap_or_else(|| "no reason recorded".into()), date.chars().take(10).collect())),
        Err(_) => None,
    }
}

/// Evaluate the same finding/CVE candidate set as `suggested_fix`, including
/// open siblings and the CVE branch when a full finding is available. The
/// fallback still validates every raw candidate instead of reviving a raw
/// first-fix fallback for incomplete rows.
fn fix_evaluation_for_hit(
    db: &Db,
    hit: &AssetHit,
    cve: &Cve,
) -> Result<crate::version::FixTargetEvaluation> {
    if let Some(finding) = crate::findings::get_finding(db, &hit.finding_id)? {
        return crate::findings::suggested_fix_evaluation_with_db(db, &finding);
    }
    let per_finding = vec![(hit.fix_versions.clone(), cve.fix_versions.clone())];
    Ok(crate::findings::conservative_fix_target_evaluation(
        hit.component_version.as_deref(),
        &per_finding,
    ))
}

/// Only syntactically valid, non-placeholder values may be displayed as a
/// known fix list. In particular, `latest`, arbitrary scanner prose and a
/// malformed sibling must never become a recommendation.
/// Distinguish genuinely ambiguous fix data from a simply empty/placeholder
/// fix list when selecting the legacy recommendation kind.
fn fix_evaluation_is_unknown(
    evaluation: Option<&crate::version::FixTargetEvaluation>,
    installed: Option<&str>,
    raw_versions: &[String],
) -> bool {
    if !matches!(evaluation, Some(crate::version::FixTargetEvaluation::Unknown)) {
        return false;
    }
    let installed_unknown = installed
        .map(|version| !crate::version::is_version_like(version))
        .unwrap_or(true);
    installed_unknown || raw_versions.iter().any(|raw| {
        let value = raw.trim();
        !value.is_empty() && value != "*"
    })
}

fn valid_fix_display(versions: &[String]) -> Option<Vec<String>> {
    let values: Vec<String> = versions
        .iter()
        .filter(|raw| {
            let value = raw.trim();
            !value.is_empty() && value != "*"
        })
        .cloned()
        .collect();
    if values.is_empty() || values.iter().any(|value| !crate::version::is_semver(value)) {
        None
    } else {
        Some(values)
    }
}

/// Plain-language risk explanation for a CVE, built only from evidence held
/// in the local database.
pub fn explain(db: &Db, cve_id: &str) -> Result<Explanation> {
    let cve = crate::cve::cve_detail(db, cve_id)?;
    let (hits, ignored, ignore_meta) = {
        let c = db.lock();
        let hits = crate::feed::asset_hits_for_cve(&c, cve_id)?;
        let ignored = ignored_hits_for_cve(&c, cve_id)?;
        let meta = ignore_reason_and_date(&c, cve_id);
        (hits, ignored, meta)
    };
    let cve = cve.unwrap_or_else(|| Cve { id: cve_id.to_string(), severity: "unknown".into(), ..Default::default() });
    let mut s: Vec<String> = Vec::new();
    let mut signals: Vec<(String, String)> = Vec::new();
    let active: Vec<&AssetHit> = hits.iter().filter(|h| h.status == "open" || h.status == "in_progress" || h.status == "resolved").collect();
    let verified_only = !hits.is_empty() && active.is_empty();
    let ignored_only = hits.is_empty() && !ignored.is_empty();
    let ignore_clause = match &ignore_meta {
        Some((reason, date)) if !date.is_empty() => format!(" on {date} ({reason})"),
        Some((reason, _)) => format!(" ({reason})"),
        None => " (no reason recorded)".to_string(),
    };
    let title = cve.title.clone().or_else(|| cve.summary.clone()).unwrap_or_else(|| cve.id.clone());

    if cve.id.starts_with("GHSA-") || cve.id.starts_with("PYSEC-") || cve.id.starts_with("RUSTSEC-") || cve.id.starts_with("GO-") {
        s.push("This advisory has no CVE identifier assigned. It is tracked by its advisory ID.".into());
    }
    if active.is_empty() {
        if verified_only {
            s.push("No current component in your projects is affected. The previously matched finding was verified as remediated.".into());
        } else if ignored_only {
            let projects: Vec<String> = {
                let mut v: Vec<String> = ignored.iter().map(|h| h.project_name.clone()).collect();
                v.dedup();
                v
            };
            let first = &ignored[0];
            s.push(format!(
                "You ignored this advisory{} — treated as accepted risk.",
                ignore_clause
            ));
            s.push(format!(
                "This advisory still matches {} ({}) in {} of your projects.",
                first.component_name,
                first.component_version.clone().unwrap_or_else(|| "version unknown".into()),
                projects.len()
            ));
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
        let verified = active.iter().any(|h| h.status == "resolved" && h.verified);
        let resolved_unverified = active.iter().any(|h| h.status == "resolved" && !h.verified);
        let open = active.iter().any(|h| h.status == "open" || h.status == "in_progress");
        if verified { s.push("At least one finding is remediated and verified by rescan.".into()); }
        if resolved_unverified { s.push("At least one finding is marked resolved but has not been verified by a rescan yet.".into()); }
        if open { s.push(format!("{} finding{} still open or in progress.", active.iter().filter(|a| a.status != "resolved").count(), if active.len() == 1 { "" } else { "s" })); }
    }
    let installed_version = active.first().and_then(|h| h.component_version.clone());
    let fix_evaluation = if let Some(first) = active.first() {
        Some(fix_evaluation_for_hit(db, first, &cve)?)
    } else {
        None
    };
    let applicable_fix = match fix_evaluation.as_ref() {
        Some(crate::version::FixTargetEvaluation::Target(target)) => Some(target.clone()),
        _ => None,
    };
    let active_fix_values: Vec<String> = active.first()
        .map(|hit| hit.fix_versions.iter().chain(cve.fix_versions.iter()).cloned().collect())
        .unwrap_or_else(|| cve.fix_versions.clone());
    let known_fix_values = match fix_evaluation.as_ref() {
        Some(crate::version::FixTargetEvaluation::Unknown) => None,
        Some(_) => valid_fix_display(&active_fix_values),
        None => valid_fix_display(&cve.fix_versions),
    };
    let fix_list = known_fix_values.as_ref()
        .map(|values| values.iter().take(4).cloned().collect::<Vec<_>>().join(", "))
        .unwrap_or_default();
    let fix_known = known_fix_values.as_ref().is_some_and(|values| !values.is_empty());
    if !active.is_empty() {
        match fix_evaluation.as_ref().expect("active hit has an evaluation") {
            crate::version::FixTargetEvaluation::Target(f) => {
                let mut others: Vec<String> = known_fix_values.clone().unwrap_or_default()
                    .into_iter().filter(|x| x.as_str() != f.as_str()).collect();
                others.sort_by(|a, b| crate::version::compare(a, b));
                others.dedup();
                let mut t = format!("A fix version is known: {f} — the smallest applicable upgrade from installed version {}.", installed_version.clone().unwrap_or_else(|| "unknown".into()));
                if !others.is_empty() { t.push_str(&format!(" Other fixed branches: {}.", others.join(", "))); }
                s.push(t);
            }
            crate::version::FixTargetEvaluation::NoApplicableFix => {
                s.push(format!("No applicable upgrade target was selected from the recorded fix versions for installed version {}.", installed_version.clone().unwrap_or_else(|| "unknown".into())));
            }
            crate::version::FixTargetEvaluation::Unknown => {
                let installed_unknown = installed_version.as_deref()
                    .map(|version| !crate::version::is_version_like(version))
                    .unwrap_or(true);
                if installed_unknown {
                    s.push("Fix version is unknown because the installed version is missing or malformed.".into());
                } else if active_fix_values.iter().all(|raw| raw.trim().is_empty() || raw.trim() == "*") {
                    s.push("No fix version is recorded yet.".into());
                } else {
                    s.push("Fix version is unknown because the recorded candidates are missing, malformed, or ambiguous.".into());
                }
            }
        }
    } else if fix_known {
        s.push(format!("A fix version is known: {fix_list}."));
    }
    if cve.kev {
        s.push(format!("CISA lists it in the Known Exploited Vulnerabilities catalogue{} — exploitation in the wild is known.", cve.kev_date_added.as_ref().map(|d| format!(" (added {d})")).unwrap_or_default()));
    }
    if let Some(e) = cve.epss_score {
        // Root cause of the "percentile 0" finding (F1): `epss_percentile` is
        // only ever written by the FIRST.org daily dump (sources/epss.rs).
        // Scanner/OSV ingest fills `epss_score` WITHOUT a percentile, so until
        // the next dump re-scores the advisory the column is NULL — rendering
        // NULL as "percentile 0" would claim the bottom of the scale next to
        // a real probability. The percentile clause is only printed when the
        // field is actually present; otherwise it is left out (not guessed).
        match cve.epss_percentile {
            Some(p) => s.push(format!("EPSS estimates a {:.1}% probability of exploitation in the next 30 days (percentile {:.0}).", e * 100.0, p * 100.0)),
            None => s.push(format!("EPSS estimates a {:.1}% probability of exploitation in the next 30 days.", e * 100.0)),
        }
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
    signals.push(("Affected assets".into(), if active.is_empty() { if verified_only { "verified remediated".into() } else if ignored_only { "ignored (accepted risk)".into() } else { "none".into() } } else { format!("{} finding(s) in {}", active.len(), {
        let mut v: Vec<String> = active.iter().map(|h| h.project_name.clone()).collect(); v.dedup(); v.join(", ")
    }) }));
    signals.push(("Fix".into(), if let Some(target) = &applicable_fix {
        target.clone()
    } else if !active.is_empty() {
        "unknown".into()
    } else if fix_known {
        known_fix_values.as_ref().map(|values| values.iter().take(3).cloned().collect::<Vec<_>>().join(", ")).unwrap_or_else(|| "—".into())
    } else {
        "—".into()
    }));

    let fix_unknown = fix_evaluation_is_unknown(fix_evaluation.as_ref(), installed_version.as_deref(), &active_fix_values);
    let recommendation = if !active.is_empty() && active.iter().any(|h| h.status != "resolved") {
        if let Some(f) = applicable_fix.clone() {
            format!("Update {} ({}) to {} or later, then run a rescan to verify.", active[0].component_name, active[0].component_version.clone().unwrap_or_default(), f)
        } else if cve.kev && fix_unknown {
            "Fix status is unknown. Treat as urgent: apply vendor workarounds, restrict exposure and re-check for an update.".into()
        } else if cve.kev {
            "No fix is recorded. Treat as urgent: apply vendor workarounds, restrict exposure and re-check for an update.".into()
        } else { "Check the vendor advisory and package registry for a fixed version, then rescan.".into() }
    } else if verified_only {
        "No action required. The fix was verified.".into()
    } else if ignored_only {
        format!("No action required — ignored by you{}.", ignore_clause)
    } else {
        "No action required for your recorded assets.".into()
    };

    let risk_level = if active.is_empty() { "none".into() } else if cve.kev || cve.severity == "critical" { "urgent".into() } else if cve.severity == "high" { "high".into() } else { "moderate".into() };
    Ok(Explanation { headline: format!("{} · {}", cve.id, title), sentences: s, signals, recommendation, risk_level })
}

/// Structured, language-neutral parts of the risk explanation (Yuki#1-Rest):
/// the finding-detail API carries them next to the finished English sentences
/// of [`explain`] (which stay unchanged for the CLI), so the UI can compose
/// the "Why it matters" text itself in the user's language.
/// `recommendation_kind` names which recommendation branch of [`explain`]
/// applies: `update`, `no_fix_urgent`, `check_advisory`, `no_action_verified`,
/// `no_action_ignored` or `no_action`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ExplainParts {
    /// Component the explanation names (first active hit, else the still-matching ignored one).
    pub affected_component: Option<String>,
    /// Installed version of that component.
    pub installed_version: Option<String>,
    /// Smallest applicable upgrade target the recommendation names (None when
    /// no active hit or no known fix) — mirrors the `fix_target` of [`explain`].
    pub fix_version: Option<String>,
    pub kev_added_at: Option<String>,
    pub epss_score: Option<f64>,
    /// Only true when the EPSS percentile field is actually present — the UI
    /// must not render a percentile that was never recorded (F1 convention).
    pub epss_percentile_present: bool,
    pub recommendation_kind: String,
}

/// Structured counterpart of [`explain`] for language-composing UIs. Reads the
/// same local evidence; never invents values the database does not hold.
pub fn explain_parts(db: &Db, cve_id: &str) -> Result<ExplainParts> {
    let cve = crate::cve::cve_detail(db, cve_id)?;
    let (hits, ignored) = {
        let c = db.lock();
        let hits = crate::feed::asset_hits_for_cve(&c, cve_id)?;
        let ignored = ignored_hits_for_cve(&c, cve_id)?;
        (hits, ignored)
    };
    let cve = cve.unwrap_or_default();
    let active: Vec<&AssetHit> = hits.iter().filter(|h| h.status == "open" || h.status == "in_progress" || h.status == "resolved").collect();
    let verified_only = !hits.is_empty() && active.is_empty();
    let ignored_only = hits.is_empty() && !ignored.is_empty();
    // the component the explanation text names: first active hit, else the
    // still-matching ignored one
    let named = active.first().copied().or_else(|| ignored.first());
    let installed_version = named.and_then(|h| h.component_version.clone());
    let fix_evaluation = if let Some(first) = active.first() {
        Some(fix_evaluation_for_hit(db, first, &cve)?)
    } else {
        None
    };
    // The structured recommendation uses exactly the same conservative target
    // as the prose explanation; raw first-fix fallback values are not targets.
    let fix_target = match fix_evaluation.as_ref() {
        Some(crate::version::FixTargetEvaluation::Target(target)) => Some(target.clone()),
        _ => None,
    };
    let raw_fix_values: Vec<String> = active.first()
        .map(|hit| hit.fix_versions.iter().chain(cve.fix_versions.iter()).cloned().collect())
        .unwrap_or_default();
    let fix_unknown = fix_evaluation_is_unknown(fix_evaluation.as_ref(), installed_version.as_deref(), &raw_fix_values);
    let recommendation_kind = if !active.is_empty() && active.iter().any(|h| h.status != "resolved") {
        if fix_target.is_some() { "update" } else if fix_unknown { "check_advisory" } else if cve.kev { "no_fix_urgent" } else { "check_advisory" }
    } else if verified_only {
        "no_action_verified"
    } else if ignored_only {
        "no_action_ignored"
    } else {
        "no_action"
    };
    Ok(ExplainParts {
        affected_component: named.map(|h| h.component_name.clone()),
        installed_version,
        fix_version: fix_target,
        kev_added_at: cve.kev_date_added.clone(),
        epss_score: cve.epss_score,
        epss_percentile_present: cve.epss_percentile.is_some(),
        recommendation_kind: recommendation_kind.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use rusqlite::params;

    fn seed_asset(db: &Db, component: &str, version: &str) {
        let ts = crate::db::now();
        let c = db.lock();
        c.execute("INSERT INTO projects (id, name, kind, source_type, created_at, updated_at) VALUES ('p1','Alpha','repo','local',?1,?1)", params![ts]).unwrap();
        c.execute("INSERT INTO components (id, project_id, name, version, ecosystem, created_at, updated_at) VALUES ('c1','p1',?1,?2,'cargo',?3,?3)", params![component, version, ts]).unwrap();
    }

    fn seed_finding(db: &Db, id: &str, vid: &str, status: &str, fixes: &str, verified_at: Option<&str>) {
        let ts = crate::db::now();
        let c = db.lock();
        c.execute(
            "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at, verified_at)
             VALUES (?1,'p1','c1',?2,?2,'test','high',?3,?4,?5,?5,?5,?6)",
            params![id, vid, status, fixes, ts, verified_at],
        ).unwrap();
    }

    /// B5 red test: a finding the user ignored (with reason) must be explained
    /// as an accepted risk naming the ignore decision — never as "none match".
    #[test]
    fn ignored_finding_is_named_as_accepted_risk_not_no_match() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "zbus_names", "4.3.5");
        seed_finding(&db, "f1", "RUSTSEC-2026-0543", "ignored", "[]", None);
        {
            let c = db.lock();
            c.execute("INSERT INTO ignored_vulns (project_id, vuln_id, reason, created_at) VALUES ('p1','RUSTSEC-2026-0543','not network-exposed','2026-09-14T08:00:00.000Z')", []).unwrap();
        }
        let e = explain(&db, "RUSTSEC-2026-0543").unwrap();
        let joined = e.sentences.join("\n");
        assert!(joined.contains("You ignored this advisory on 2026-09-14 (not network-exposed) — treated as accepted risk"), "must name date before reason, got: {joined}");
        assert!(joined.contains("treated as accepted risk"), "must state accepted risk, got: {joined}");
        assert!(joined.contains("zbus_names") && joined.contains("4.3.5"), "must state the still-matching component, got: {joined}");
        assert!(!joined.contains("None of the components recorded in your projects currently match"), "B5: must never claim no match, got: {joined}");
        assert!(!e.recommendation.contains("No action required for your recorded assets."), "B5: must not use the no-match recommendation, got: {}", e.recommendation);
        assert!(e.recommendation.starts_with("No action required — ignored by you on"), "got: {}", e.recommendation);
    }

    /// F1 must keep its verified form: open finding, no verification claims.
    #[test]
    fn open_finding_keeps_the_verified_explanation_form() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "zbus_names", "4.3.5");
        seed_finding(&db, "f1", "CVE-2026-0001", "open", "[\"6.4.6\"]", None);
        let e = explain(&db, "CVE-2026-0001").unwrap();
        let joined = e.sentences.join("\n");
        assert!(joined.contains("This vulnerability affects zbus_names (4.3.5)"), "got: {joined}");
        assert!(joined.contains("1 finding still open or in progress."), "got: {joined}");
        assert_eq!(e.recommendation, "Update zbus_names (4.3.5) to 6.4.6 or later, then run a rescan to verify.", "got: {}", e.recommendation);
        assert!(!joined.contains("verified by rescan"), "open + never verified must carry no verification sentence, got: {joined}");
    }

    fn seed_cve(db: &Db, id: &str, fix_versions: &str) {
        let ts = crate::db::now();
        let c = db.lock();
        c.execute("INSERT INTO cves (id, severity, fix_versions, created_at, updated_at) VALUES (?1,'high',?2,?3,?3)", params![id, fix_versions, ts]).unwrap();
    }

    /// S18: the sentence must lead with the smallest applicable branch and
    /// label the rest, and the recommendation must agree with it.
    #[test]
    fn fix_versions_are_consolidated_to_the_smallest_applicable_branch() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "zbus_names", "5.4.21");
        seed_finding(&db, "f1", "CVE-2026-0002", "open", "[\"6.4.6\"]", None);
        seed_cve(&db, "CVE-2026-0002", "[\"8.3.7\",\"8.2.5\",\"8.1.7\",\"7.3.8\",\"6.4.6\"]");
        let e = explain(&db, "CVE-2026-0002").unwrap();
        let fix_sentence = e.sentences.iter().find(|s| s.contains("fix version")).expect("a fix sentence exists").clone();
        assert!(fix_sentence.starts_with("A fix version is known: 6.4.6"), "must lead with the applicable branch, got: {fix_sentence}");
        assert!(fix_sentence.contains("smallest applicable upgrade from installed version 5.4.21"), "got: {fix_sentence}");
        assert!(fix_sentence.contains("Other fixed branches: 7.3.8, 8.1.7, 8.2.5, 8.3.7."), "got: {fix_sentence}");
        assert!(fix_sentence.find("6.4.6").unwrap() < fix_sentence.find("8.3.7").unwrap(), "applicable branch before the rest");
        assert_eq!(e.recommendation, "Update zbus_names (5.4.21) to 6.4.6 or later, then run a rescan to verify.", "got: {}", e.recommendation);
    }

    /// S10 (lib side): resolved without a verifying rescan must not claim
    /// "verified by rescan" — it must say the verification is missing.
    #[test]
    fn resolved_without_verification_is_labelled_not_verified() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "lodash", "4.17.20");
        seed_finding(&db, "f1", "CVE-2026-0003", "resolved", "[\"4.17.21\"]", None);
        let e = explain(&db, "CVE-2026-0003").unwrap();
        let joined = e.sentences.join("\n");
        assert!(!joined.contains("verified by rescan"), "resolved-unverified must not claim verification, got: {joined}");
        assert!(joined.contains("not been verified"), "must state the missing verification, got: {joined}");
    }

    /// F3 must keep its verified form.
    #[test]
    fn verified_finding_keeps_the_verified_explanation_form() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "lodash", "4.17.21");
        seed_finding(&db, "f1", "CVE-2026-0004", "verified", "[\"4.17.21\"]", Some("2026-09-14T08:00:00.000Z"));
        let e = explain(&db, "CVE-2026-0004").unwrap();
        let joined = e.sentences.join("\n");
        assert!(joined.contains("The previously matched finding was verified as remediated."), "got: {joined}");
        assert_eq!(e.recommendation, "No action required. The fix was verified.");
    }

    /// F5 must keep its no-match form (a CVE with no findings at all).
    #[test]
    fn no_findings_keeps_the_no_match_form() {
        let db = Db::open_in_memory().unwrap();
        let e = explain(&db, "CVE-2026-9999").unwrap();
        assert!(e.sentences.iter().any(|s| s == "None of the components recorded in your projects currently match this vulnerability."));
        assert_eq!(e.recommendation, "No action required for your recorded assets.");
    }

    /// F1: the EPSS sentence must never print "percentile 0" for a missing
/// percentile. A CVE row scored by scanner/OSV ingest carries `epss_score`
/// without `epss_percentile` (only the FIRST.org daily dump writes the
/// percentile) — until then the clause is omitted, not guessed as 0.
#[test]
fn epss_sentence_omits_percentile_when_field_is_null() {
    let db = Db::open_in_memory().unwrap();
    seed_asset(&db, "zbus_names", "4.3.5");
    seed_finding(&db, "f1", "CVE-2026-0101", "open", "[]", None);
    let ts = crate::db::now();
    {
        let c = db.lock();
        // scanner-shaped CVE row: epss_score set, epss_percentile NULL
        c.execute("INSERT INTO cves (id, severity, epss_score, epss_percentile, created_at, updated_at) VALUES ('CVE-2026-0101','high',0.56,NULL,?1,?1)", params![ts]).unwrap();
    }
    let e = explain(&db, "CVE-2026-0101").unwrap();
    let epss_sentence = e.sentences.iter().find(|s| s.contains("EPSS estimates")).expect("an EPSS sentence exists").clone();
    assert!(epss_sentence.contains("56.0%"), "the probability must be printed, got: {epss_sentence}");
    assert!(!epss_sentence.contains("percentile"), "no percentile clause when the field is NULL, got: {epss_sentence}");

    // the daily-dump row (percentile present) keeps the clause
    {
        let c = db.lock();
        c.execute("UPDATE cves SET epss_percentile = 0.93 WHERE id = 'CVE-2026-0101'", []).unwrap();
    }
    let e = explain(&db, "CVE-2026-0101").unwrap();
    let epss_sentence = e.sentences.iter().find(|s| s.contains("EPSS estimates")).expect("an EPSS sentence exists").clone();
    assert!(epss_sentence.contains("(percentile 93)"), "a real percentile is printed, got: {epss_sentence}");
}

/// B5 guard: ignored findings must not override an active one — the open
    /// form stays authoritative when both exist.
    /// Yuki#1-Rest: the structured explanation parts mirror the evidence the
    /// finished sentences are built from — and never invent a percentile.
    #[test]
    fn explain_parts_carry_structured_fields_not_invented_values() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "zbus_names", "4.3.5");
        seed_finding(&db, "f1", "CVE-2026-0201", "open", "[\"6.4.6\"]", None);
        let ts = crate::db::now();
        {
            let c = db.lock();
            // scanner-shaped CVE row: epss_score set, epss_percentile NULL, KEV dated
            c.execute("INSERT INTO cves (id, severity, epss_score, epss_percentile, kev, kev_date_added, fix_versions, created_at, updated_at) VALUES ('CVE-2026-0201','high',0.56,NULL,1,'2026-09-01','[\"6.4.6\"]',?1,?1)", params![ts]).unwrap();
        }
        let p = explain_parts(&db, "CVE-2026-0201").unwrap();
        assert_eq!(p.affected_component.as_deref(), Some("zbus_names"));
        assert_eq!(p.installed_version.as_deref(), Some("4.3.5"));
        assert_eq!(p.fix_version.as_deref(), Some("6.4.6"), "the smallest applicable upgrade target");
        assert_eq!(p.kev_added_at.as_deref(), Some("2026-09-01"));
        assert_eq!(p.epss_score, Some(0.56));
        assert!(!p.epss_percentile_present, "a NULL percentile must stay absent, not read as 0");
        assert_eq!(p.recommendation_kind, "update");

        // once the daily dump writes the percentile, the flag flips
        {
            let c = db.lock();
            c.execute("UPDATE cves SET epss_percentile = 0.93 WHERE id = 'CVE-2026-0201'", []).unwrap();
        }
        assert!(explain_parts(&db, "CVE-2026-0201").unwrap().epss_percentile_present);

        // ignored-only advisory: the parts name the ignored component and the branch
        seed_finding(&db, "f2", "RUSTSEC-2026-0543", "ignored", "[]", None);
        let p = explain_parts(&db, "RUSTSEC-2026-0543").unwrap();
        assert_eq!(p.recommendation_kind, "no_action_ignored");
        assert_eq!(p.affected_component.as_deref(), Some("zbus_names"));

        // no findings at all
        let p = explain_parts(&db, "CVE-2026-9999").unwrap();
        assert_eq!(p.recommendation_kind, "no_action");
        assert_eq!(p.affected_component, None);
        assert_eq!(p.fix_version, None);
    }

    #[test]
    fn malformed_fix_data_never_becomes_a_recommendation() {
        for (installed, fixes) in [("1.0.0", "[\"latest\"]"), ("1.0.0junk", "[\"2.0.0\"]")] {
            let db = Db::open_in_memory().unwrap();
            seed_asset(&db, "demo", installed);
            seed_finding(&db, "f1", "CVE-malformed", "open", fixes, None);
            let explanation = explain(&db, "CVE-malformed").unwrap();
            let parts = explain_parts(&db, "CVE-malformed").unwrap();
            let finding = crate::findings::get_finding(&db, "f1").unwrap().unwrap();
            assert_eq!(crate::findings::suggested_fix_with_db(&db, &finding).unwrap(), None);
            assert_eq!(parts.fix_version, None, "malformed input must not produce a structured target");
            assert!(!explanation.recommendation.contains("Update"), "got: {}", explanation.recommendation);
            assert!(!explanation.recommendation.contains("latest"));
            assert!(!explanation.sentences.join("\n").contains("scanner reports fix version"));
            if installed == "1.0.0junk" {
                assert!(explanation.sentences.join("\n").contains("installed version is missing or malformed"));
            }
        }
    }

    #[test]
    fn unknown_fix_with_kev_is_not_reported_as_a_proven_no_fix() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "demo", "1.0.0");
        seed_finding(&db, "f1", "CVE-kev-unknown", "open", "[\"latest\"]", None);
        seed_cve(&db, "CVE-kev-unknown", "[\"latest\"]");
        db.lock().execute("UPDATE cves SET kev = 1 WHERE id = 'CVE-kev-unknown'", []).unwrap();
        let explanation = explain(&db, "CVE-kev-unknown").unwrap();
        let parts = explain_parts(&db, "CVE-kev-unknown").unwrap();
        assert!(explanation.recommendation.contains("Fix status is unknown"), "{}", explanation.recommendation);
        assert!(!explanation.recommendation.contains("No fix is recorded"));
        assert_eq!(parts.recommendation_kind, "check_advisory");
    }

    #[test]
    fn malformed_sibling_candidate_makes_the_shared_target_unknown() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "demo", "1.0.0");
        seed_finding(&db, "f1", "CVE-one", "open", "[\"2.0.0\"]", None);
        seed_finding(&db, "f2", "CVE-two", "open", "[\"latest\"]", None);
        let finding = crate::findings::get_finding(&db, "f1").unwrap().unwrap();
        assert_eq!(crate::findings::suggested_fix_with_db(&db, &finding).unwrap(), None);
        let explanation = explain(&db, "CVE-one").unwrap();
        let parts = explain_parts(&db, "CVE-one").unwrap();
        assert_eq!(parts.fix_version, None);
        assert!(!explanation.recommendation.contains("Update"), "got: {}", explanation.recommendation);
        assert!(!explanation.sentences.join("\n").contains("A fix version is known"));
    }

    #[test]
    fn ignored_findings_do_not_override_active_ones() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "zbus_names", "4.3.5");
        seed_finding(&db, "f1", "CVE-2026-0005", "open", "[\"6.4.6\"]", None);
        {
            // second engine so the (project, component, vuln, engine) unique
            // key allows a parallel ignored finding for the same advisory
            let ts = crate::db::now();
            let c = db.lock();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f2','p1','c1','CVE-2026-0005','CVE-2026-0005','test2','high','ignored','[]',?1,?1,?1)", params![ts]).unwrap();
            c.execute("INSERT INTO ignored_vulns (project_id, vuln_id, reason, created_at) VALUES ('p1','CVE-2026-0005','duplicate tracking','2026-09-10T08:00:00.000Z')", []).unwrap();
        }
        let e = explain(&db, "CVE-2026-0005").unwrap();
        let joined = e.sentences.join("\n");
        assert!(joined.contains("This vulnerability affects zbus_names (4.3.5)"), "got: {joined}");
        assert!(!joined.contains("You ignored this advisory"), "ignored branch must not fire next to an active finding, got: {joined}");
    }

    /// B5 robustness: an ignored finding without an ignored_vulns row (ignore
    /// set only via status change) still names the ignore state, with a
    /// "(no reason recorded)" clause and the finding's own date.
    #[test]
    fn ignored_finding_without_ignore_record_falls_back_to_no_reason() {
        let db = Db::open_in_memory().unwrap();
        seed_asset(&db, "zbus_names", "4.3.5");
        seed_finding(&db, "f1", "RUSTSEC-2026-0544", "ignored", "[]", None);
        let e = explain(&db, "RUSTSEC-2026-0544").unwrap();
        let joined = e.sentences.join("\n");
        assert!(joined.contains("You ignored this advisory") && joined.contains("treated as accepted risk"), "got: {joined}");
        assert!(joined.contains("(no reason recorded)"), "got: {joined}");
        assert!(e.recommendation.starts_with("No action required — ignored by you"), "got: {}", e.recommendation);
    }
}
