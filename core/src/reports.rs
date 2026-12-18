//! Report generation: HTML, JSON, CSV and PDF (local, no external service).

use crate::db::{now, Db};
use crate::models::*;
use anyhow::{anyhow, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, Default)]
pub struct ReportData {
    pub title: String,
    pub generated_at: String,
    pub version: String,
    pub scope: String,
    pub exposure: crate::exposure::Exposure,
    pub findings: Vec<Finding>,
    pub feed_highlights: Vec<FeedItem>,
    pub cves: Vec<Cve>,
    pub projects: Vec<Project>,
}

pub fn scopes() -> Vec<(&'static str, &'static str)> {
    vec![
        ("exposure", "My Exposure — overview"),
        ("projects", "Projects & assets"),
        ("findings", "All findings"),
        ("remediation", "Remediation & verification"),
        ("intelligence", "Global intelligence"),
        ("full", "Full report"),
    ]
}

pub fn build(db: &Db, scope: &str, project_id: Option<&str>) -> Result<ReportData> {
    let mut projects = if let Some(pid) = project_id {
        crate::projects::get_project(db, pid)?.into_iter().collect()
    } else {
        crate::projects::list_projects(db)?
    };
    let title = match scope {
        "exposure" => "My Exposure",
        "projects" => "Projects & assets",
        "findings" => "Open findings",
        "remediation" => "Remediation & verification",
        "intelligence" => "Global vulnerability intelligence",
        "feed" => "Live feed export",
        _ => "EPHEMORA TRACE — Full report",
    };
    let scope_desc = format!(
        "{}{}",
        if project_id.is_some() { "Single project" } else { "All recorded projects" },
        if project_id.is_some() { format!(" · {}", projects.first().map(|p| p.name.clone()).unwrap_or_default()) } else { String::new() }
    );
    let mut findings = crate::findings::list_findings(db, &crate::findings::FindingQuery { project_id: project_id.map(|s| s.to_string()), ..Default::default() })?;
    if scope == "findings" { findings.retain(|f| matches!(f.status.as_str(), "open" | "in_progress")); }
    if scope == "exposure" { findings.retain(|f| matches!(f.status.as_str(), "open" | "in_progress")); }
    let (feed, _) = crate::feed::list_feed(db, &crate::feed::FeedQuery { per_page: Some(if scope == "feed" { 1000 } else { 40 }), ..Default::default() })?;
    let feed_highlights: Vec<FeedItem> = if scope == "feed" || scope == "intelligence" || scope == "full" {
        feed
    } else {
        feed.into_iter().filter(|f| !f.affected_assets.is_empty() && f.read_at.is_none()).take(15).collect()
    };
    if scope == "feed" {
        // A feed export is just the feed rows — no findings, CVEs or project appendix.
        findings.clear();
        projects.clear();
    }
    let mut cve_ids: Vec<String> = findings.iter().filter_map(|f| f.cve_id.clone()).collect();
    if scope != "feed" { for f in &feed_highlights { if let Some(c) = &f.cve_id { cve_ids.push(c.clone()); } } }
    cve_ids.sort();
    cve_ids.dedup();
    let mut cves = Vec::new();
    for id in cve_ids.iter().take(200) { if let Ok(Some(c)) = crate::cve::cve_detail(db, id) { cves.push(c); } }
    Ok(ReportData {
        title: title.to_string(),
        generated_at: now(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        scope: scope_desc,
        exposure: crate::exposure::exposure(db)?,
        findings,
        feed_highlights,
        cves,
        projects,
    })
}

pub fn to_json_text(data: &ReportData) -> String {
    serde_json::to_string_pretty(data).unwrap_or_else(|_| "{}".into())
}

fn csv_escape(s: &str) -> String {
    // Formula-injection guard FIRST: CSV quoting alone does not stop
    // spreadsheet apps from evaluating a cell whose value starts with these
    // characters. Feed titles/summaries are external data — a hostile advisory
    // must not be able to plant a formula into an exported CSV. A leading
    // apostrophe forces text interpretation.
    let guarded = if matches!(s.chars().next(), Some('=' | '+' | '-' | '@' | '\t' | '\r')) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if guarded.contains(',') || guarded.contains('"') || guarded.contains('\n') || guarded.contains('\r') {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

pub fn findings_csv(data: &ReportData) -> String {
    let mut out = String::from("finding_id,status,severity,score,epss,kev,cve_id,vuln_id,engine,project,component,installed_version,fix_versions,fix_state,priority,task_id,first_seen,last_seen,resolved_at,verified_at,verified_in_scan,notes\n");
    for f in &data.findings {
        let row = [
            f.id.clone(), f.status.clone(), f.severity.clone(), f.score.map(|s| format!("{s:.1}")).unwrap_or_default(),
            f.epss.map(|s| format!("{s:.4}")).unwrap_or_default(), f.kev.to_string(),
            f.cve_id.clone().unwrap_or_default(), f.vuln_id.clone(), f.engine.clone(), f.project_name.clone(), f.component_name.clone(),
            f.component_version.clone().unwrap_or_default(), f.fix_versions.join(" | "), f.fix_state.clone().unwrap_or_default(),
            f.priority.clone(), f.task_id.clone().unwrap_or_default(), f.first_seen.clone(), f.last_seen.clone(), f.resolved_at.clone().unwrap_or_default(),
            f.verified_at.clone().unwrap_or_default(), f.verified_in_scan.clone().map(|s| s.chars().take(8).collect()).unwrap_or_default(),
            f.notes.clone().unwrap_or_default().replace('\n', " "),
        ];
        out.push_str(&row.iter().map(|c| csv_escape(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

pub fn feed_csv(data: &ReportData) -> String {
    let mut out = String::from("detected_at,published_at,event_type,source,cve_id,severity,cvss,epss,kev,title,products,affects_my_assets,link\n");
    for f in &data.feed_highlights {
        let assets = f.affected_assets.iter().map(|a| format!("{} ({})", a.project_name, a.component.clone().unwrap_or_default())).collect::<Vec<_>>().join(" | ");
        let row = [f.detected_at.clone(), f.published_at.clone().unwrap_or_default(), f.event_type.clone(), f.source.clone(), f.cve_id.clone().or(f.other_id.clone()).unwrap_or_default(), f.severity.clone().unwrap_or_default(), f.cvss_score.map(|v| format!("{v:.1}")).unwrap_or_default(), f.epss_score.map(|v| format!("{v:.4}")).unwrap_or_default(), f.kev.to_string(), f.title.clone(), f.affected_products.join(" | "), assets, f.original_link.clone().unwrap_or_default()];
        out.push_str(&row.iter().map(|c| csv_escape(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

/// Exposure scope CSV: the posture summary plus one row per project — the CSV
/// counterpart of the KPI row and the "Projects" table in the HTML report.
pub fn exposure_csv(data: &ReportData) -> String {
    let e = &data.exposure;
    let mut out = String::from("metric,value\n");
    let kpis: [(&str, i64); 12] = [
        ("projects_total", e.projects_total),
        ("components_total", e.components_total),
        ("affected_assets", e.affected_assets),
        ("critical_findings", e.critical_findings),
        ("high_findings", e.high_findings),
        ("medium_findings", e.medium_findings),
        ("low_findings", e.low_findings),
        ("open_findings", e.open_findings),
        ("in_progress_findings", e.in_progress_findings),
        ("resolved_unverified", e.resolved_unverified),
        ("verified_findings", e.verified_findings),
        ("kev_findings", e.kev_findings),
    ];
    for (k, v) in kpis {
        out.push_str(&format!("{k},{v}\n"));
    }
    out.push('\n');
    out.push_str("project,source_type,components,critical,high,medium,low,open\n");
    for p in &e.projects {
        let row = [p.name.clone(), p.source_type.clone(), p.components.to_string(), p.critical.to_string(), p.high.to_string(), p.medium.to_string(), p.low.to_string(), p.open_total.to_string()];
        out.push_str(&row.iter().map(|c| csv_escape(c)).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

pub fn to_html(data: &ReportData) -> String {
    let e = &data.exposure;
    let mut h = String::new();
    h.push_str(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>EPHEMORA TRACE report</title><style>
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;color:#17191d;background:#f4f4f1;margin:0;line-height:1.5}
.page{max-width:960px;margin:0 auto;padding:48px 40px;background:#fff}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-0.4px} h2{font-size:16px;margin:36px 0 10px;border-bottom:1px solid #d8d9d4;padding-bottom:6px}
.meta{color:#666;font-size:12px} .kpis{display:flex;gap:28px;margin:20px 0;flex-wrap:wrap} .kpi b{display:block;font-size:26px;font-weight:600} .kpi span{font-size:12px;color:#666}
table{width:100%;border-collapse:collapse;font-size:12px} th{text-align:left;font-weight:600;color:#555;border-bottom:1px solid #b9bbb5;padding:6px 8px;background:#fafaf8} td{padding:6px 8px;border-bottom:1px solid #ebebe7;vertical-align:top}
.badge{display:inline-block;padding:1px 7px;border-radius:3px;font-size:10.5px;font-weight:600;border:1px solid #a9aaa5;color:#222;background:#fff}
.sev-critical{background:#1f1f1f;color:#fff;border-color:#1f1f1f} .sev-high{background:#4a4a4a;color:#fff;border-color:#4a4a4a} .sev-medium{background:#8a8a86;color:#fff;border-color:#8a8a86}
.note{background:#f3f3ef;border-left:3px solid #555;padding:10px 14px;font-size:12.5px;margin:16px 0}
.group{page-break-inside:avoid;margin-bottom:18px} .small{font-size:11px;color:#666} a{color:#17191d}
</style></head><body><div class="page">"#);

    h.push_str(&format!(
        "<h1>{}</h1><div class=\"meta\">EPHEMORA TRACE {} · generated {} · {}</div>",
        esc(&data.title), data.version, esc(&data.generated_at), esc(&data.scope)
    ));
    h.push_str(&format!(
        "<div class=\"kpis\"><div class=\"kpi\"><b>{}</b><span>Projects</span></div><div class=\"kpi\"><b>{}</b><span>Components recorded</span></div><div class=\"kpi\"><b>{}</b><span>Affected assets</span></div><div class=\"kpi\"><b>{}</b><span>Critical findings</span></div><div class=\"kpi\"><b>{}</b><span>Open findings</span></div><div class=\"kpi\"><b>{}</b><span>Verified remediations</span></div></div>",
        e.projects_total, e.components_total, e.affected_assets, e.critical_findings, e.open_findings, e.verified_findings
    ));
    h.push_str("<div class=\"note\"><b>Scope.</b> This report reflects only the projects, components and findings recorded in this local EPHEMORA TRACE installation. It does not claim a complete inventory of your software. Local software inventory is not automatically complete.</div>");

    if data.title.contains("Exposure") || data.title.contains("Full") || data.title.contains("Projects") {
        h.push_str("<h2>Projects</h2><table><tr><th>Project</th><th>Source</th><th>Components</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Open</th></tr>");
        for p in &e.projects {
            h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", esc(&p.name), esc(&p.source_type), p.components, p.critical, p.high, p.medium, p.low, p.open_total));
        }
        h.push_str("</table>");
    }
    if !data.findings.is_empty() {
        h.push_str("<h2>Findings</h2><table><tr><th>Severity</th><th>Vulnerability</th><th>Project / component</th><th>Engine</th><th>Status</th><th>Fix</th><th>Verification</th></tr>");
        for f in &data.findings {
            let ver = match (&f.verified_at, &f.verified_in_scan) {
                (Some(at), Some(scan)) => format!("verified {} · scan {}", esc(&at.chars().take(16).collect::<String>()), esc(&scan.chars().take(18).collect::<String>())),
                _ if f.status == "resolved" => "resolved — not verified".into(),
                _ => "".into(),
            };
            let also: Vec<String> = f.aliases.iter().filter(|a| a.as_str() != f.vuln_id.as_str()).cloned().collect();
            h.push_str(&format!(
                "<tr><td><span class=\"badge sev-{}\">{}</span></td><td><b>{}</b>{}{}<div class=\"small\">{}</div></td><td>{}<br><span class=\"small\">{} {}</span></td><td>{}</td><td>{}</td><td>{}</td><td class=\"small\">{}</td></tr>",
                esc(&f.severity), esc(crate::models::severity_display(&f.severity)), esc(f.cve_id.as_deref().unwrap_or(&f.vuln_id)),
                if f.cve_id.is_some() && f.cve_id.as_deref() != Some(f.vuln_id.as_str()) { format!(" <span class=\"small\">({})</span>", esc(&f.vuln_id)) } else { String::new() },
                if also.is_empty() { String::new() } else { format!(" <span class=\"small\">also {}</span>", esc(&also.join(", "))) },
                esc(&f.id),
                esc(&f.project_name), esc(&f.component_name), esc(f.component_version.as_deref().unwrap_or("")), esc(&f.engine), esc(&f.status),
                esc(&f.fix_versions.join(", ")), ver
            ));
        }
        h.push_str("</table>");
    }
    if !data.feed_highlights.is_empty() {
        h.push_str("<h2>Intelligence highlights</h2><table><tr><th>Detected</th><th>Type</th><th>Severity</th><th>Vulnerability</th><th>Affects</th></tr>");
        for fi in &data.feed_highlights {
            let affects: Vec<String> = fi.affected_assets.iter().map(|a| format!("{} · {}", a.project_name, a.component.clone().unwrap_or_default())).collect();
            h.push_str(&format!(
                "<tr><td class=\"small\">{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"small\">{}</td></tr>",
                esc(&fi.detected_at[..fi.detected_at.len().min(16)]), esc(&fi.event_type), esc(fi.severity.as_deref().unwrap_or("")), esc(&fi.title), esc(&affects.join("; "))
            ));
        }
        h.push_str("</table>");
    }
    if !data.cves.is_empty() {
        h.push_str("<h2>Vulnerability analysis</h2>");
        for c in data.cves.iter().take(40) {
            let title = c.title.clone().or_else(|| c.summary.clone()).unwrap_or_default();
            let summary = c.summary.clone().unwrap_or_default();
            h.push_str(&format!(
                "<div class=\"group\"><b>{}</b> <span class=\"badge sev-{}\">{}</span> {} {}{} {}{}<div class=\"small\" style=\"margin-top:4px\">{}</div></div>",
                esc(&c.id), esc(&c.severity), esc(&c.severity),
                c.cvss31_score.map(|s| format!("CVSS {s:.1}")).unwrap_or_default(),
                if c.kev { " · CISA KEV" } else { "" },
                c.epss_score.map(|s| format!(" · EPSS {:.2}%", s * 100.0)).unwrap_or_default(),
                if c.fix_versions.is_empty() { String::new() } else { format!(" · Fix: {}", esc(&c.fix_versions.join(", "))) },
                if c.local_match { " · Affects your assets" } else { "" },
                esc(&summary.chars().take(420).collect::<String>())
            ));
            let _ = title;
        }
    }
    h.push_str(&format!("<p class=\"small\" style=\"margin-top:40px\">Generated locally by EPHEMORA TRACE {}. Sources: NVD, CISA KEV, EPSS, OSV, GitHub Advisories, vendor references and local scanners (Syft, Grype, Trivy, OSV-Scanner). Reported by engines: {}. No data leaves this machine.</p>", data.version, engines_summary(data)));
    h.push_str("</div></body></html>");
    h
}

fn engines_summary(data: &ReportData) -> String {
    let mut m: std::collections::BTreeMap<String, usize> = Default::default();
    for f in &data.findings { *m.entry(f.engine.clone()).or_default() += 1; }
    m.into_iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ")
}

/// Minimal, dependency-free PDF writer (text pages, Helvetica). Good enough
/// for a readable, printable summary; machine-readable data belongs in JSON/CSV.
pub fn to_pdf(data: &ReportData) -> Vec<u8> {
    let mut lines: Vec<(u8, String)> = Vec::new(); // (font size, text)
    let push = |lines: &mut Vec<(u8, String)>, s: &str| {
        for raw in wrap(s, 96) { lines.push((9, raw)); }
    };
    lines.push((18, data.title.clone()));
    push(&mut lines, &format!("EPHEMORA TRACE {}  ·  generated {}", data.version, &data.generated_at[..data.generated_at.len().min(19)]));
    push(&mut lines, &format!("Scope: {}", data.scope));
    lines.push((8, String::new()));
    let e = &data.exposure;
    push(&mut lines, &format!("Projects: {}   Components recorded: {}   Affected assets: {}   Critical: {}   High: {}   Open: {}", e.projects_total, e.components_total, e.affected_assets, e.critical_findings, e.high_findings, e.open_findings));
    push(&mut lines, &format!("Verified remediations: {}   Resolved (unverified): {}   CISA KEV findings open: {}", e.verified_findings, e.resolved_unverified, e.kev_findings));
    push(&mut lines, "Scope note: reflects only projects, components and findings recorded in this local installation. Local software inventory is not automatically complete.");
    lines.push((7, String::new()));

    if !e.projects.is_empty() {
        merge_title(&mut lines, "Projects");
        for p in &e.projects {
            push(&mut lines, &format!("{}  [{}]  {} components  —  Critical {}, High {}, Medium {}, Low {}, Open {}", p.name, p.source_type, p.components, p.critical, p.high, p.medium, p.low, p.open_total));
        }
    }
    if !e.top_risks.is_empty() {
        merge_title(&mut lines, "Top risks");
        for r in e.top_risks.iter().take(12) {
            push(&mut lines, &format!("{}  [{}]  {} · {} {}  —  {}", r.cve_id, r.severity.to_uppercase(), r.project_name, r.component, if r.kev { "· KEV" } else { "" }, trunc_text(&r.title.replace('\n', " "), 80)));
        }
    }
    if !data.findings.is_empty() {
        merge_title(&mut lines, &format!("Findings ({})", data.findings.len()));
        for f in data.findings.iter().take(160) {
            let ver = if f.verified_at.is_some() { "verified" } else if f.status == "resolved" { "resolved, unverified" } else { f.status.as_str() };
            push(&mut lines, &format!("[{}] {}  {} {}  ({}) — {} · {} · engine {}", f.severity.to_uppercase(), f.cve_id.as_deref().unwrap_or(&f.vuln_id), f.project_name, f.component_name, f.component_version.clone().unwrap_or_default(), ver, f.fix_versions.first().map(|x| format!("fix {x}")).unwrap_or_else(|| "no fix recorded".into()), f.engine));
        }
    }
    if !data.cves.is_empty() {
        merge_title(&mut lines, &format!("Vulnerability intelligence ({})", data.cves.len()));
        for c in data.cves.iter().take(120) {
            let score = c.cvss31_score.or(c.cvss40_score).map(|s| format!("CVSS {s:.1}")).unwrap_or_else(|| "CVSS n/a".into());
            let mut tags = vec![c.severity.clone(), score];
            if c.kev { tags.push("CISA KEV".into()); }
            if let Some(ep) = c.epss_score { tags.push(format!("EPSS {:.0}%", ep * 100.0)); }
            push(&mut lines, &format!("{}  [{}]  {}", c.id, tags.join(", "), trunc_text(&c.title.clone().unwrap_or_default().replace('\n', " "), 90)));
        }
    }
    if !data.feed_highlights.is_empty() {
        merge_title(&mut lines, &format!("Latest feed ({})", data.feed_highlights.len()));
        for f in data.feed_highlights.iter().take(60) {
            push(&mut lines, &format!("[{}] {}  {}  {}", f.severity.clone().unwrap_or_default().to_uppercase(), f.cve_id.clone().unwrap_or_else(|| "-".into()), f.source, trunc_text(&f.title.replace('\n', " "), 90)));
        }
    }
    push(&mut lines, "");
    push(&mut lines, "Generated locally by EPHEMORA TRACE. No data leaves this machine.");
    build_pdf(&lines)
}

fn trunc_text(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { s.chars().take(max.saturating_sub(1)).collect::<String>() + "…" }
}

fn merge_title(lines: &mut Vec<(u8, String)>, t: &str) { lines.push((12, String::new())); lines.push((12, t.to_string())); }

fn wrap_simple(s: &str, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    for para in s.split('\n') {
        let mut cur = String::new();
        for w in para.split_whitespace() {
            if cur.len() + w.len() + 1 > width && !cur.is_empty() { out.push(cur.clone()); cur.clear(); }
            if !cur.is_empty() { cur.push(' '); }
            cur.push_str(w);
        }
        out.push(cur);
    }
    out
}

fn wrap(s: &str, width: usize) -> Vec<String> { wrap_simple(s, width) }

fn pdf_escape(s: &str) -> String {
    // PDF WinAnsi: replace characters outside Latin-1 with approximations
    let mut out = String::new();
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            c if (c as u32) < 256 => out.push(c),
            '—' | '–' => out.push('-'),
            '→' => out.push_str("->"),
            '·' => out.push('-'),
            '≥' => out.push_str(">="),
            c => out.push(if c.is_ascii() { c } else { '?' }),
        }
    }
    out
}

fn build_pdf(lines: &[(u8, String)]) -> Vec<u8> {
    let page_h = 792.0_f64;
    let margin = 48.0_f64;
    // paginate
    let mut pages: Vec<Vec<(u8, String, f64)>> = vec![vec![]];
    let mut y = page_h - margin;
    for (size, text) in lines {
        let lh = *size as f64 * 1.35;
        if y - lh < margin {
            pages.push(vec![]);
            y = page_h - margin;
        }
        y -= lh;
        pages.last_mut().unwrap().push((*size, text.clone(), y));
    }
    let mut objects: Vec<Vec<u8>> = Vec::new();
    // 1 catalog, 2 pages, 3 font, then per page: page obj + content obj
    let n_pages = pages.len();
    let mut page_ids = Vec::new();
    let font_id = 3;
    let first_page = 4;
    for i in 0..n_pages {
        page_ids.push(first_page + i * 2);
    }
    let mut catalog = b"<< /Type /Catalog /Pages 2 0 R >>".to_vec();
    let kids: Vec<String> = page_ids.iter().map(|id| format!("{id} 0 R")).collect();
    let pages_obj = format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids.join(" "), n_pages).into_bytes();
    let font = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec();
    objects.push(catalog.clone());
    objects.push(pages_obj);
    objects.push(font);
    let _ = &mut catalog;
    for (pi, plines) in pages.iter().enumerate() {
        let content_id = first_page + pi * 2 + 1;
        let mut stream = String::from("BT\n");
        for (size, text, yy) in plines {
            stream.push_str(&format!("/F1 {} Tf 1 0 0 1 {:.1} {:.1} Tm ({}) Tj\n", size, margin, yy, pdf_escape(text)));
        }
        stream.push_str("ET\n");
        let page = format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 {}] /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>", page_h as i32).into_bytes();
        objects.push(page);
        objects.push(format!("<< /Length {} >>\nstream\n{}endstream", stream.len(), stream).into_bytes());
    }
    // assemble
    let mut out: Vec<u8> = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::new();
    for (i, obj) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(obj);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for off in offsets { out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes()); }
    out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n", objects.len() + 1, xref_at).as_bytes());
    out
}

/// Scopes accepted by `export` (the named scopes plus the pure feed export).
pub fn export_scopes() -> &'static [&'static str] {
    &["exposure", "projects", "findings", "remediation", "intelligence", "full", "feed"]
}

pub fn export(db: &Db, scope: &str, format: &str, project_id: Option<&str>) -> Result<(String, Vec<u8>, &'static str)> {
    // Friendly aliases kept for API consumers and the e2e suite: "assets" and
    // "tasks" are the intuitive names for the projects/remediation scopes.
    let scope = match scope {
        "assets" => "projects",
        "tasks" => "remediation",
        other => other,
    };
    // Unknown scope used to fall through to a full report silently — reject it
    // instead so a typo'd scope never masks as a valid export (the format is
    // validated below in the same style).
    if !export_scopes().contains(&scope) {
        return Err(anyhow!("unsupported report scope {scope}: use exposure, projects, findings, remediation, intelligence, full or feed"));
    }
    let data = build(db, scope, project_id)?;
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let base = format!("ephemora-trace-{scope}-{stamp}");
    match format {
        "html" => Ok((format!("{base}.html"), to_html(&data).into_bytes(), "text/html")),
        "json" => Ok((format!("{base}.json"), to_json_text(&data).into_bytes(), "application/json")),
        "csv" => {
            // Each scope writes only its own data, mirroring the HTML/JSON
            // sections: feed → feed rows, exposure → posture summary and
            // project rows, everything else → the findings table.
            let body = match scope {
                "feed" => feed_csv(&data),
                "exposure" => exposure_csv(&data),
                _ => findings_csv(&data),
            };
            Ok((format!("{base}.csv"), body.into_bytes(), "text/csv"))
        }
        "feed_csv" => Ok((format!("{base}-feed.csv"), feed_csv(&data).into_bytes(), "text/csv")),
        "pdf" => Ok((format!("{base}.pdf"), to_pdf(&data), "application/pdf")),
        other => Err(anyhow!("unsupported report format {other}: use html, json, csv, feed_csv or pdf")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{new_id, Db};
    use rusqlite::params;

    const CVE_ID: &str = "CVE-2099-7777";
    const FINDING_ID: &str = "finding-report-0001";

    /// Seed one project with one component, one CVE, one open finding and one
    /// unread feed item for that CVE. Returns the TempDir (must stay alive).
    fn seed() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let ts = crate::db::now();
        let project = crate::projects::create_project(
            &db,
            &crate::projects::NewProject {
                name: "Report Demo Project".into(),
                source_type: "sbom".into(),
                source_uri: Some("mem://report-demo".into()),
                local_path: None,
                description: Some("seeded for report tests".into()),
                tags: vec!["test".into()],
                ..Default::default()
            },
        )
        .unwrap();
        let comp_id = new_id();
        let comps = vec![Component {
            id: comp_id.clone(),
            project_id: project.id.clone(),
            name: "openssl".into(),
            version: Some("3.0.0".into()),
            ecosystem: "generic".into(),
            purl: Some("pkg:generic/openssl@3.0.0".into()),
            ..Default::default()
        }];
        crate::projects::store_inventory(&db, &project.id, None, &comps, &[], Some("test")).unwrap();

        crate::cve::upsert_cve(
            &db,
            &Cve {
                id: CVE_ID.into(),
                status: "Analyzed".into(),
                title: Some("ReportTest Title XSS".into()),
                summary: Some("A seeded vulnerability used to verify report contents.".into()),
                severity: "critical".into(),
                cvss31_score: Some(9.8),
                epss_score: Some(0.42),
                kev: true,
                fix_versions: vec!["3.0.9".into()],
                affected_products: vec![AffectedProduct {
                    vendor: "openssl".into(),
                    product: "openssl".into(),
                    versions: "< 3.0.9".into(),
                    cpe: None,
                    ecosystem: Some("generic".into()),
                }],
                created_at: ts.clone(),
                updated_at: ts.clone(),
                ..Default::default()
            },
        )
        .unwrap();

        {
            let c = db.lock();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, score, epss, kev, status, fix_versions, first_seen, last_seen, status_changed_at)
                 VALUES (?1, ?2, ?3, ?4, ?4, 'osv', 'critical', 9.8, 0.42, 1, 'open', '[\"3.0.9\"]', ?5, ?5, ?5)",
                params![FINDING_ID, project.id, comp_id, CVE_ID, ts],
            )
            .unwrap();
        }
        crate::findings::log_event(&db.lock(), FINDING_ID, "created", "seeded finding", "test").unwrap();

        let item = crate::feed::NewFeedItem {
            event_type: "new_cve".into(),
            source: "NVD".into(),
            source_id: "report-test-1".into(),
            cve_id: Some(CVE_ID.into()),
            title: "ReportTest Feed Headline".into(),
            summary: "seeded feed item".into(),
            severity: Some("critical".into()),
            affected_products: vec!["openssl/openssl".into()],
            original_link: Some("https://example.invalid/advisory".into()),
            ..Default::default()
        };
        assert!(crate::feed::insert_feed_item(&db.lock(), &item).unwrap());
        (dir, db)
    }

    fn pdf_page_count(pdf: &[u8]) -> usize {
        pdf.windows(11).filter(|w| *w == b"/Type /Page").count()
    }

    #[test]
    fn build_populates_report_data_for_every_scope() {
        let (_dir, db) = seed();
        for (scope, _) in scopes() {
            let data = build(&db, scope, None).unwrap();
            if scope != "remediation" {
                assert_eq!(data.findings.len(), 1, "scope {scope} should include the seeded finding");
                assert_eq!(data.cves.len(), 1, "scope {scope} should resolve the CVE");
                assert_eq!(data.cves[0].id, CVE_ID);
                assert_eq!(data.feed_highlights.len(), 1, "scope {scope} should include the feed item");
            }
            assert_eq!(data.exposure.projects_total, 1);
            assert_eq!(data.exposure.components_total, 1);
            assert_eq!(data.exposure.critical_findings, 1);
            assert_eq!(data.exposure.open_findings, 1);
            assert_eq!(data.exposure.kev_findings, 1);
        }
        // "feed" is a pure feed export: rows only, no findings/CVEs/projects.
        let feed = build(&db, "feed", None).unwrap();
        assert!(feed.findings.is_empty());
        assert!(feed.projects.is_empty());
        assert!(feed.cves.is_empty());
        assert_eq!(feed.feed_highlights.len(), 1);
        // "findings"/"exposure" only keep open/in-progress findings.
        let f = build(&db, "findings", None).unwrap();
        assert_eq!(f.title, "Open findings");
        // project filter
        let all = crate::projects::list_projects(&db).unwrap();
        let scoped = build(&db, "full", Some(&all[0].id)).unwrap();
        assert_eq!(scoped.projects.len(), 1);
        assert!(scoped.scope.starts_with("Single project"));
        assert_eq!(scoped.findings.len(), 1);
        // unknown project id → no findings
        let none = build(&db, "full", Some("does-not-exist")).unwrap();
        assert!(none.findings.is_empty());
    }

    #[test]
    fn export_html_contains_all_seeded_entities() {
        let (_dir, db) = seed();
        for (scope, _) in scopes() {
            let (name, bytes, mime) = export(&db, scope, "html", None).unwrap();
            assert!(name.ends_with(".html"), "unexpected file name {name}");
            assert_eq!(mime, "text/html");
            let html = String::from_utf8(bytes).unwrap();
            assert!(html.contains("<html"), "scope {scope}: no <html");
            assert!(html.contains("</html>"), "scope {scope}: no </html");
            assert!(html.contains("Report Demo Project"), "scope {scope}: project name missing");
            // Vulnerability-analysis section (CVE id + summary) only appears for scopes that carry CVEs.
            if scope != "feed" {
                assert!(html.contains("Vulnerability analysis"), "scope {scope}: CVE section missing");
                assert!(html.contains(CVE_ID), "scope {scope}: CVE id missing");
                assert!(html.contains("seeded vulnerability used to verify report contents"), "scope {scope}: CVE summary missing");
            }
            assert!(html.contains("ReportTest Feed Headline"), "scope {scope}: feed title missing");
            if scope == "feed" {
                assert!(!html.contains("Vulnerability analysis"), "feed scope must not embed CVE analysis");
                assert!(!html.contains(FINDING_ID), "feed scope must not embed findings");
            } else {
                assert!(html.contains(FINDING_ID), "scope {scope}: finding id missing");
            }
        }
    }

    #[test]
    fn export_json_is_valid_and_roundtrips() {
        let (_dir, db) = seed();
        let (name, bytes, mime) = export(&db, "full", "json", None).unwrap();
        assert!(name.ends_with(".json"));
        assert_eq!(mime, "application/json");
        let text = String::from_utf8(bytes.clone()).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["findings"].as_array().unwrap().len(), 1);
        assert_eq!(v["findings"][0]["id"], FINDING_ID);
        assert_eq!(v["cves"][0]["id"], CVE_ID);
        assert_eq!(v["feed_highlights"][0]["title"], "ReportTest Feed Headline");
        assert_eq!(v["projects"][0]["name"], "Report Demo Project");
        assert!(text.contains(CVE_ID));
    }

    #[test]
    fn export_csv_has_expected_header_and_rows() {
        let (_dir, db) = seed();
        let findings_header = "finding_id,status,severity,score,epss,kev,cve_id,vuln_id,engine,project,component,installed_version,fix_versions,fix_state,priority,task_id,first_seen,last_seen,resolved_at,verified_at,verified_in_scan,notes";
        let feed_header = "detected_at,published_at,event_type,source,cve_id,severity,cvss,epss,kev,title,products,affects_my_assets,link";

        let (name, bytes, mime) = export(&db, "full", "csv", None).unwrap();
        assert!(name.ends_with(".csv"));
        assert_eq!(mime, "text/csv");
        let csv = String::from_utf8(bytes).unwrap();
        let mut lines = csv.lines();
        assert_eq!(lines.next().unwrap(), findings_header);
        let row = lines.next().expect("finding row missing");
        assert!(row.starts_with(&format!("{FINDING_ID},open,critical,9.8,0.4200,true,{CVE_ID},")));
        assert!(row.contains("Report Demo Project"));
        assert!(row.contains("openssl"));
        assert_eq!(lines.count(), 0, "expected exactly one finding row");

        // The feed scope exports the feed CSV even when asked for "csv".
        let (_n, bytes, _m) = export(&db, "feed", "csv", None).unwrap();
        let csv = String::from_utf8(bytes).unwrap();
        let mut lines = csv.lines();
        assert_eq!(lines.next().unwrap(), feed_header);
        let row = lines.next().expect("feed row missing");
        assert!(row.contains("new_cve,NVD,"));
        assert!(row.contains("ReportTest Feed Headline"));
        assert_eq!(lines.count(), 0);

        // feed_csv works for every scope and still carries the header.
        let (name, bytes, _m) = export(&db, "full", "feed_csv", None).unwrap();
        assert!(name.ends_with("-feed.csv"));
        let csv = String::from_utf8(bytes).unwrap();
        assert_eq!(csv.lines().next().unwrap(), feed_header);
        assert!(csv.contains("ReportTest Feed Headline"));
    }

    #[test]
    fn export_csv_differs_per_scope() {
        let (_dir, db) = seed();
        let mut bodies: Vec<(&str, String)> = Vec::new();
        for scope in ["exposure", "findings", "feed"] {
            let (name, bytes, mime) = export(&db, scope, "csv", None).unwrap();
            assert!(name.ends_with(".csv"), "unexpected file name {name}");
            assert_eq!(mime, "text/csv");
            let csv = String::from_utf8(bytes).unwrap();
            match scope {
                "exposure" => {
                    assert!(csv.starts_with("metric,value\n"), "exposure CSV must start with the posture summary");
                    assert!(csv.contains("projects_total,1"), "exposure CSV: posture summary missing");
                    assert!(csv.contains("project,source_type,components,critical,high,medium,low,open"), "exposure CSV: project table missing");
                    assert!(csv.contains("Report Demo Project"), "exposure CSV: project row missing");
                    assert!(!csv.contains("finding_id,"), "exposure CSV must not carry the findings table");
                    assert!(!csv.contains("detected_at,"), "exposure CSV must not carry feed rows");
                }
                "findings" => {
                    assert!(csv.starts_with("finding_id,"), "findings CSV must carry the findings table");
                    assert!(csv.contains(FINDING_ID), "findings CSV: seeded finding missing");
                    assert!(!csv.contains("detected_at,"), "findings CSV must not carry feed rows");
                }
                "feed" => {
                    assert!(csv.starts_with("detected_at,"), "feed CSV must carry feed rows");
                    assert!(csv.contains("ReportTest Feed Headline"), "feed CSV: seeded feed item missing");
                    assert!(!csv.contains("finding_id,"), "feed CSV must not carry the findings table");
                }
                _ => unreachable!(),
            }
            bodies.push((scope, csv));
        }
        // The three scope outputs must differ from each other.
        for i in 0..bodies.len() {
            for j in i + 1..bodies.len() {
                assert_ne!(bodies[i].1, bodies[j].1, "scopes {} and {} produced identical CSV", bodies[i].0, bodies[j].0);
            }
        }
    }

    #[test]
    fn export_accepts_assets_and_tasks_aliases_rejects_typos() {
        let (_dir, db) = seed();
        // The intuitive aliases for projects/remediation keep working: the
        // normalized scope drives the export filename base…
        let (assets_base, assets_json, _) = export(&db, "assets", "json", None).unwrap();
        assert!(assets_base.starts_with("ephemora-trace-projects-"), "assets must alias projects, got {assets_base}");
        assert!(!assets_json.is_empty());
        let (tasks_base, tasks_csv, _) = export(&db, "tasks", "csv", None).unwrap();
        assert!(tasks_base.starts_with("ephemora-trace-remediation-"), "tasks must alias remediation, got {tasks_base}");
        assert!(!tasks_csv.is_empty());
        // …while a genuinely unknown scope still fails loudly.
        assert!(export(&db, "assetz", "json", None).is_err());
        assert!(export(&db, "taskz", "csv", None).is_err());
    }

    #[test]
    fn export_pdf_is_a_real_paginated_document() {
        let (_dir, db) = seed();
        for (scope, _) in scopes() {
            let (name, bytes, mime) = export(&db, scope, "pdf", None).unwrap();
            assert!(name.ends_with(".pdf"), "unexpected file name {name}");
            assert_eq!(mime, "application/pdf");
            assert!(bytes.starts_with(b"%PDF-"), "scope {scope}: missing %PDF header");
            assert!(bytes.ends_with(b"%%EOF\n"), "scope {scope}: missing EOF marker");
            // Realistic size for a populated report (far beyond a header stub).
            assert!(bytes.len() > 2000, "scope {scope}: PDF too small ({} bytes)", bytes.len());
            // At least one /Type /Page object, and the trailer reports the page count.
            assert!(pdf_page_count(&bytes) >= 1, "scope {scope}: no /Type /Page object");
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains("/Type /Catalog"), "scope {scope}: no catalog");
            assert!(text.contains("/Count "), "scope {scope}: no page count");
            // Content stream is uncompressed text → seeded entities are present.
            assert!(text.contains(CVE_ID), "scope {scope}: CVE id not in PDF");
            assert!(text.contains("ReportTest Title XSS"), "scope {scope}: CVE title not in PDF");
            assert!(text.contains("ReportTest Feed Headline"), "scope {scope}: feed title not in PDF");
            assert!(text.contains("Report Demo Project"), "scope {scope}: project name not in PDF");
        }
    }

    #[test]
    fn unsupported_format_and_empty_db_still_produce_valid_output() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let err = export(&db, "full", "docx", None).unwrap_err().to_string();
        assert!(err.contains("unsupported report format docx"), "unexpected error: {err}");

        // Fresh, empty database: every format must still render.
        let (_, html, _) = export(&db, "exposure", "html", None).unwrap();
        assert!(String::from_utf8(html).unwrap().contains("<html"));
        let (_, json, _) = export(&db, "exposure", "json", None).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(v["findings"].as_array().unwrap().len(), 0);
        let (_, pdf, _) = export(&db, "exposure", "pdf", None).unwrap();
        assert!(pdf.starts_with(b"%PDF-"));
        assert!(pdf_page_count(&pdf) >= 1);
    }

    #[test]
    fn html_escapes_user_controlled_text() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let project = crate::projects::create_project(
            &db,
            &crate::projects::NewProject {
                name: "<script>alert(1)</script>".into(),
                source_type: "sbom".into(),
                source_uri: Some("mem://xss".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let data = build(&db, "exposure", Some(&project.id)).unwrap();
        let html = to_html(&data);
        assert!(!html.contains("<script>alert(1)</script>"), "raw HTML injected into report");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    /// A hostile feed title (external data) must not turn into a live formula
    /// when the exported CSV is opened in a spreadsheet app.
    #[test]
    fn csv_escape_neutralizes_formula_prefixes() {
        for input in [
            "=HYPERLINK(\"https://evil.example\",\"pwn\")",
            "+SUM(A1:A9)",
            "-2+3|cmd",
            "@SUM(1)",
            "=1 + 1",
        ] {
            let out = csv_escape(input);
            // The parsed cell value (CSV quotes stripped) must start with the
            // text-forcing apostrophe, never with the formula character.
            let cell = out.strip_prefix('"').unwrap_or(&out);
            assert!(cell.starts_with('\''), "input {input:?} → {out:?}");
        }
        // Plain values pass through unchanged.
        assert_eq!(csv_escape("plain value"), "plain value");
        // Values with a comma get quoted as before.
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
    }

    /// The HTML findings table must escape the verification column too —
    /// verified_in_scan and the verified timestamp are data, not markup.
    #[test]
    fn html_escapes_verified_scan_ids() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        let ts = crate::db::now();
        let project = crate::projects::create_project(&db, &crate::projects::NewProject {
            name: "verify-esc".into(), source_type: "local".into(), ..Default::default()
        }).unwrap();
        let comp_id = new_id();
        crate::projects::store_inventory(&db, &project.id, None, &vec![Component {
            id: comp_id.clone(), project_id: project.id.clone(), name: "c".into(), ecosystem: "npm".into(), ..Default::default()
        }], &[], Some("test")).unwrap();
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, verified_at, verified_in_scan, first_seen, last_seen, status_changed_at)
                 VALUES ('f-esc', ?1, ?2, 'GHSA-x', 'test', 'high', 'resolved', ?3, '<b>not-markup</b>', ?3, ?3, ?3)",
                params![project.id, comp_id, ts],
            ).unwrap();
        }
        let data = build(&db, "remediation", None).unwrap();
        let html = to_html(&data);
        assert!(!html.contains("<b>not-markup</b>"), "verified_in_scan leaked as HTML");
        assert!(html.contains("&lt;b&gt;not-markup&lt;/b&gt;"), "expected escaped scan id");
    }
}
