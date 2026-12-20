//! Report generation: HTML, JSON, CSV and PDF (local, no external service).

use crate::db::{now, Db};
use crate::time_util::{format_compact_utc, now_utc, parse_date};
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
    /// Prose language of the human-readable exports (HTML/PDF). Convention:
    /// "Sprache folgt der App-Sprache" — `build()` reads the stored `ui_lang`
    /// setting (written by the frontend on every language switch,
    /// src/lib/i18n.tsx → PATCH /api/settings) via `Db::get_setting`, so no
    /// parameter pass-through at the call sites is needed.
    /// JA: the HTML export prints full Japanese; the PDF uses the documented
    /// EN fallback of `pdf_lang()` and says so in its header.
    pub lang: ReportLang,
}

/// Report-specific JSON projection. Projects use an explicit allowlist DTO;
/// nested finding/feed/CVE values are recursively scrubbed by
/// `sanitize_export_value` before they reach the serialized output.
#[derive(Serialize)]
struct ReportExportDto<'a> {
    title: &'a str,
    generated_at: &'a str,
    version: &'a str,
    scope: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    exposure: Option<&'a crate::exposure::Exposure>,
    findings: &'a [Finding],
    feed_highlights: &'a [FeedItem],
    cves: &'a [Cve],
    projects: Vec<ProjectExportDto>,
    lang: ReportLang,
}

fn is_feed_report(data: &ReportData) -> bool {
    data.title == "Live feed export"
}

/// Report prose language (Petra#3/#4 rest + JA HTML roadmap). EN, DE and JA
/// are fully supported for the HTML export (UTF-8 — Japanese glyphs render
/// fine). The PDF writer is WinAnsi-only and Japanese glyphs would degrade
/// to '?' (byte contract: `pdf_escape_emits_winansi_single_bytes`), so the
/// PDF deliberately keeps an EN fallback for JA — see `pdf_lang()`; both
/// documents then carry an honest language note. Unknown/missing `ui_lang`
/// values fall back to EN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ReportLang {
    #[default]
    En,
    De,
    Ja,
}

impl ReportLang {
    /// The app language stored in settings (`ui_lang`), EN fallback for
    /// missing/unknown values.
    fn from_setting(db: &Db) -> ReportLang {
        match db
            .get_setting("ui_lang")
            .and_then(|v| v.as_str().map(|s| s.to_string()))
            .as_deref()
        {
            Some("de") => ReportLang::De,
            Some("ja") => ReportLang::Ja,
            // "en" and any missing/unknown value → EN.
            _ => ReportLang::En,
        }
    }

    /// Language the PDF export actually prints in. The embedded Helvetica
    /// font is WinAnsi-only: Japanese has no glyphs and would degrade to
    /// '?' (pdf_escape). So JA intentionally falls back to EN in the PDF
    /// (roadmap: "PDF bleibt EN-Fallback bei JA") — the PDF header then
    /// carries the note "Japanese PDF not supported — English edition; use
    /// the HTML report for Japanese", while the HTML export prints full JA.
    /// EN and DE pass through unchanged, so PDF/HTML prose stays in parity.
    fn pdf_lang(self) -> ReportLang {
        match self {
            ReportLang::Ja => ReportLang::En,
            other => other,
        }
    }

    /// HTML report chrome: KPI labels, table headers, section titles, notes
    /// and footer. EN and DE keep the long-standing EN wording of the HTML
    /// export (the DE milestone Petra#3 localized only the action block;
    /// localizing the remaining DE chrome is a separate follow-up). JA
    /// translates the full chrome, so a Japanese HTML report is fully
    /// Japanese. Report titles and the scope descriptor stay EN on purpose:
    /// they are scope identifiers, and the PDF header reuses them — under
    /// the JA→EN fallback they must remain WinAnsi-safe.
    fn chrome(self, en: &'static str, ja: &'static str) -> &'static str {
        match self {
            ReportLang::Ja => ja,
            _ => en,
        }
    }

    // ----- Block texts (Petra#3/#4/#9 + JA roadmap): EN / DE / JA -----
    // JA wording reuses the app's own UI terminology (src/lib/i18n.tsx ja
    // dictionary: 検出結果 = findings, プロジェクト = projects, 重大 = critical).

    /// Actions block title: "Recommended actions" / "Empfohlene Maßnahmen" / "推奨アクション".
    fn actions_title(self) -> &'static str {
        match self {
            ReportLang::En => "Recommended actions",
            ReportLang::De => "Empfohlene Maßnahmen",
            ReportLang::Ja => "推奨アクション",
        }
    }
    /// KEV legend at its first occurrence in the PDF header (Petra#4).
    /// JA arm for completeness — the PDF itself uses `pdf_lang()` (EN for JA).
    fn kev_legend(self) -> &'static str {
        match self {
            ReportLang::En => "Legend: KEV = CISA Known Exploited Vulnerability — actively exploited",
            ReportLang::De => "Legende: KEV = CISA Known Exploited Vulnerability — wird aktiv ausgenutzt",
            ReportLang::Ja => "凡例： KEV = CISA Known Exploited Vulnerability — 積極的に悪用されている脆弱性",
        }
    }
    /// "wird aktiv ausgenutzt (CISA KEV)" hint on an action detail line.
    fn kev_active_hint(self) -> &'static str {
        match self {
            ReportLang::En => "actively exploited (CISA KEV)",
            ReportLang::De => "wird aktiv ausgenutzt (CISA KEV)",
            ReportLang::Ja => "積極的に悪用されています（CISA KEV）",
        }
    }
    /// "{n} von {m} offenen Funden sind mit einem Update behebbar".
    fn coverage_line(self, fixable: usize, open_total: usize) -> String {
        match self {
            ReportLang::En => format!("{fixable} of {open_total} open findings can be fixed with an update"),
            ReportLang::De => format!("{fixable} von {open_total} offenen Funden sind mit einem Update behebbar"),
            ReportLang::Ja => format!("{fixable} / {open_total} 件の未解決の検出結果はアップデートで修正可能です"),
        }
    }
    /// Action: update to a released version.
    fn action_update(self, component: &str, project: &str, version: &str) -> String {
        match self {
            ReportLang::En => format!("Update {component} in {project} to {version}"),
            ReportLang::De => format!("{component} in {project} auf {version} aktualisieren"),
            ReportLang::Ja => format!("{project} の {component} を {version} にアップデート"),
        }
    }
    /// Action: no released version — review instead of promising an update.
    fn action_review(self, component: &str, project: &str) -> String {
        match self {
            ReportLang::En => format!("Review {component} in {project} — no published fix version yet"),
            ReportLang::De => format!("{component} in {project} prüfen — noch keine veröffentlichte Fix-Version"),
            ReportLang::Ja => format!("{project} の {component} を確認してください — まだ公開された修正バージョンがありません"),
        }
    }
    /// Honest placeholder when the fix reference is a VCS revision (Petra#9).
    fn fix_unreleased(self) -> &'static str {
        match self {
            ReportLang::En => "Fix per developer build (not yet released as a version)",
            ReportLang::De => "Fix per Entwicklerstand (noch nicht als Version veröffentlicht)",
            ReportLang::Ja => "開発者ビルドによる修正（バージョンとして未リリース）",
        }
    }
    /// "no fix recorded" / "kein Fix erfasst".
    fn no_fix_recorded(self) -> &'static str {
        match self {
            ReportLang::En => "no fix recorded",
            ReportLang::De => "kein Fix erfasst",
            ReportLang::Ja => "修正情報が記録されていません",
        }
    }
    /// Prefix for a released fix version: "fix 3.0.9" / "Fix 3.0.9" / "修正 3.0.9".
    fn fix_prefix(self) -> &'static str {
        match self {
            ReportLang::En => "fix",
            ReportLang::De => "Fix",
            ReportLang::Ja => "修正",
        }
    }
    /// Label of the fix value in the CVE block/row: "Fix:" / "修正：".
    /// EN and DE are identical; the value itself always comes from
    /// `fix_value_display` (same honesty rule, Petra#9) in both exports —
    /// this is what keeps the PDF/HTML fix-version parity intact.
    fn fix_label(self) -> &'static str {
        match self {
            ReportLang::Ja => "修正：",
            _ => "Fix:",
        }
    }
    /// Empty-remediation honest state, PDF running text (Petra#3).
    /// JA arm for completeness — the PDF itself uses `pdf_lang()` (EN for JA).
    fn empty_remediation_pdf(self) -> &'static str {
        match self {
            ReportLang::En => "No findings are recorded for this report scope, so there is nothing to remediate yet. This means missing scan data, not a verified error-free state — start a scan to fill this report.",
            ReportLang::De => "Für diesen Berichtsumfang sind keine Findings erfasst, daher gibt es noch nichts zu beheben. Das bedeutet fehlende Scan-Daten, nicht einen geprüften fehlerfreien Zustand — starte einen Scan, um diesen Bericht zu füllen.",
            ReportLang::Ja => "このレポートの対象範囲に検出結果が記録されていないため、まだ修復すべき項目はありません。これはエラーがないことが検証された状態ではなく、スキャンデータが不足していることを意味します。スキャンを実行してこのレポートを埋めてください。",
        }
    }
    /// Empty-remediation honest state, HTML note title (Petra#3).
    fn empty_remediation_html_title(self) -> &'static str {
        match self {
            ReportLang::En => "Nothing to remediate.",
            ReportLang::De => "Nichts zu beheben.",
            ReportLang::Ja => "修復すべき項目はありません。",
        }
    }
    /// Empty-remediation honest state, HTML note body (Petra#3).
    fn empty_remediation_html_body(self) -> &'static str {
        match self {
            ReportLang::En => "No findings are recorded for this report scope — this means missing scan data, not a verified error-free state. Start a scan to fill this report.",
            ReportLang::De => "Für diesen Berichtsumfang sind keine Findings erfasst — das bedeutet fehlende Scan-Daten, nicht einen geprüften fehlerfreien Zustand. Starte einen Scan, um diesen Bericht zu füllen.",
            ReportLang::Ja => "このレポートの対象範囲に検出結果が記録されていません — エラーがないことが検証された状態ではなく、スキャンデータが不足していることを意味します。スキャンを実行してこのレポートを埋めてください。",
        }
    }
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

fn load_feed_for_report(db: &Db, project_id: Option<&str>, paginate: bool) -> Result<Vec<FeedItem>> {
    let project_id = project_id.map(str::to_string);
    if !paginate {
        let (feed, _) = crate::feed::list_feed(db, &crate::feed::FeedQuery {
            project_id,
            per_page: Some(40),
            ..Default::default()
        })?;
        return Ok(feed);
    }

    // list_feed deliberately caps one page at 200 rows. Iterate pages so a
    // feed export does not silently lose everything after the first page.
    let mut feed = Vec::new();
    let mut page = 1i64;
    loop {
        let (items, total) = crate::feed::list_feed(db, &crate::feed::FeedQuery {
            project_id: project_id.clone(),
            page: Some(page),
            per_page: Some(200),
            ..Default::default()
        })?;
        let count = items.len() as i64;
        feed.extend(items);
        if count == 0 || feed.len() as i64 >= total {
            break;
        }
        page = page.checked_add(1).ok_or_else(|| anyhow!("feed pagination overflow"))?;
    }
    Ok(feed)
}

pub fn build(db: &Db, scope: &str, project_id: Option<&str>) -> Result<ReportData> {
    let mut projects = if let Some(pid) = project_id {
        let project = crate::projects::get_project(db, pid)?
            .ok_or_else(|| anyhow!("project not found: {pid}"))?;
        vec![project]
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
    let mut feed = load_feed_for_report(db, project_id, scope == "feed")?;
    if let Some(pid) = project_id {
        for item in &mut feed {
            item.affected_assets.retain(|asset| asset.project_id.as_deref() == Some(pid));
            // Feed payloads are arbitrary persisted JSON. Keep only the
            // project-filtered asset projection in a single-project report;
            // unrelated cached fields may mention other projects.
            if item.payload.is_some() {
                let assets = serde_json::to_value(&item.affected_assets)
                    .unwrap_or_else(|_| serde_json::Value::Array(Vec::new()));
                item.payload = Some(serde_json::json!({ "affected_assets": assets }));
            }
        }
    }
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
    for id in cve_ids.iter().take(200) {
        if let Ok(Some(mut c)) = crate::cve::cve_detail(db, id) {
            if let Some(pid) = project_id {
                // cve_detail is globally scoped and lives outside this task's
                // editable scope. Remove its cross-project detail collections
                // before placing the CVE in a single-project report.
                c.asset_hits.retain(|hit| hit.project_id.as_str() == pid);
                c.timeline.clear();
                c.local_match = !c.asset_hits.is_empty();
            }
            cves.push(c);
        }
    }
    let exposure = if scope == "feed" {
        crate::exposure::Exposure::default()
    } else if let Some(pid) = project_id {
        crate::exposure::exposure_for_project(db, pid)?
    } else {
        crate::exposure::exposure(db)?
    };
    Ok(ReportData {
        title: title.to_string(),
        generated_at: now(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        scope: scope_desc,
        exposure,
        findings,
        feed_highlights,
        cves,
        projects,
        lang: ReportLang::from_setting(db),
    })
}

pub fn to_json_text(data: &ReportData) -> String {
    let dto = ReportExportDto {
        title: &data.title,
        generated_at: &data.generated_at,
        version: &data.version,
        scope: &data.scope,
        exposure: (!is_feed_report(data)).then_some(&data.exposure),
        findings: &data.findings,
        feed_highlights: &data.feed_highlights,
        cves: &data.cves,
        projects: data.projects.iter().map(ProjectExportDto::from).collect(),
        lang: data.lang,
    };
    let value = serde_json::to_value(dto).unwrap_or_else(|_| serde_json::Value::Object(Default::default()));
    let value = crate::models::sanitize_export_value(value);
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into())
}

fn csv_escape(s: &str) -> String {
    // Formula-injection guard FIRST: CSV quoting alone does not stop
    // spreadsheet apps from evaluating a cell whose value starts with these
    // characters. Feed titles/summaries are external data — a hostile advisory
    // must not be able to plant a formula into an exported CSV. A leading
    // apostrophe forces text interpretation.
    let cleaned_start = s.trim_start_matches(|c: char| c.is_whitespace() || c.is_control());
    let guarded = if matches!(cleaned_start.chars().next(), Some('=' | '+' | '-' | '@' | '\t' | '\r' | '\n')) {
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
            if f.notes.is_some() { "[redacted]".into() } else { String::new() },
        ];
        out.push_str(&row.iter().map(|c| csv_escape(&crate::models::redact_export_text(c))).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

pub fn feed_csv(data: &ReportData) -> String {
    let mut out = String::from("detected_at,published_at,event_type,source,cve_id,severity,cvss,epss,kev,title,products,affects_my_assets,link\n");
    for f in &data.feed_highlights {
        let assets = f.affected_assets.iter().map(|a| format!("{} ({})", a.project_name, a.component.clone().unwrap_or_default())).collect::<Vec<_>>().join(" | ");
        let row = [f.detected_at.clone(), f.published_at.clone().unwrap_or_default(), f.event_type.clone(), f.source.clone(), f.cve_id.clone().or(f.other_id.clone()).unwrap_or_default(), f.severity.clone().unwrap_or_default(), f.cvss_score.map(|v| format!("{v:.1}")).unwrap_or_default(), f.epss_score.map(|v| format!("{v:.4}")).unwrap_or_default(), f.kev.to_string(), f.title.clone(), f.affected_products.join(" | "), assets, f.original_link.clone().unwrap_or_default()];
        out.push_str(&row.iter().map(|c| csv_escape(&crate::models::redact_export_text(c))).collect::<Vec<_>>().join(","));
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
        out.push_str(&row.iter().map(|c| csv_escape(&crate::models::redact_export_text(c))).collect::<Vec<_>>().join(","));
        out.push('\n');
    }
    out
}

fn esc(s: &str) -> String {
    let redacted = crate::models::redact_export_text(s);
    redacted.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

pub fn to_html(data: &ReportData) -> String {
    let e = &data.exposure;
    let lang = data.lang;
    let mut h = String::new();
    let html_lang = match lang {
        ReportLang::En => "en",
        ReportLang::De => "de",
        ReportLang::Ja => "ja",
    };
    h.push_str(&format!("<!doctype html><html lang=\"{html_lang}\">"));
    h.push_str(r#"<head><meta charset="utf-8"><title>EPHEMORA TRACE report</title><style>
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
        "<h1>{}</h1><div class=\"meta\">EPHEMORA TRACE {} · {} {} · {}</div>",
        esc(&data.title), esc(&data.version), lang.chrome("generated", "生成"), esc(&data.generated_at), esc(&data.scope)
    ));
    if !is_feed_report(data) {
    h.push_str(&format!(
        "<div class=\"kpis\"><div class=\"kpi\"><b>{}</b><span>{}</span></div><div class=\"kpi\"><b>{}</b><span>{}</span></div><div class=\"kpi\"><b>{}</b><span>{}</span></div><div class=\"kpi\"><b>{}</b><span>{}</span></div><div class=\"kpi\"><b>{}</b><span>{}</span></div><div class=\"kpi\"><b>{}</b><span>{}</span></div></div>",
        e.projects_total, lang.chrome("Projects", "プロジェクト"),
        e.components_total, lang.chrome("Components recorded", "記録されたコンポーネント"),
        e.affected_assets, lang.chrome("Affected assets", "影響を受けるアセット"),
        e.critical_findings, lang.chrome("Critical findings", "重大な検出結果"),
        e.open_findings, lang.chrome("Open findings", "未解決の検出結果"),
        e.verified_findings, lang.chrome("Verified remediations", "検証済み修正")
    ));
    h.push_str(&format!(
        "<div class=\"note\"><b>{}</b> {}</div>",
        lang.chrome("Scope.", "対象範囲。"),
        lang.chrome(
            "This report reflects only the projects, components and findings recorded in this local EPHEMORA TRACE installation. It does not claim a complete inventory of your software. Local software inventory is not automatically complete.",
            "このレポートは、ローカルの EPHEMORA TRACE インストールに記録されているプロジェクト、コンポーネント、検出結果のみを反映します。インストールされているソフトウェアの完全なインベントリを主張するものではありません。ローカルのソフトウェアインベントリは自動的に完全になるわけではありません。"
        )
    ));
    }

    // Petra#3: the same "was tun wir dagegen?" block as in the PDF exposure
    // summary, so both exports of a scope carry the recommendations.
    if data.title.contains("Exposure") || data.title.contains("Full") {
        let plan = action_plan(data, lang);
        if !plan.actions.is_empty() {
            h.push_str(&format!("<h2>{}</h2><ol>", esc(data.lang.actions_title())));
            for (action, detail) in &plan.actions {
                h.push_str(&format!("<li><b>{}</b><div class=\"small\">{}</div></li>", esc(action), esc(detail)));
            }
            h.push_str("</ol>");
            h.push_str(&format!("<p class=\"small\">{}</p>", esc(&data.lang.coverage_line(plan.fixable, plan.open_total))));
        }
    }
    // Petra#3: an empty remediation report says honestly why it is empty.
    if data.title.contains("Remediation") && data.findings.is_empty() {
        h.push_str(&format!("<div class=\"note\"><b>{}</b> {}</div>", esc(data.lang.empty_remediation_html_title()), esc(data.lang.empty_remediation_html_body())));
    }

    if data.title.contains("Exposure") || data.title.contains("Full") || data.title.contains("Projects") {
        h.push_str(&format!(
            "<h2>{}</h2><table><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr>",
            lang.chrome("Projects", "プロジェクト"),
            lang.chrome("Project", "プロジェクト"),
            lang.chrome("Source", "ソース"),
            lang.chrome("Components", "コンポーネント"),
            lang.chrome("Critical", "重大"),
            lang.chrome("High", "高"),
            lang.chrome("Medium", "中"),
            lang.chrome("Low", "低"),
            lang.chrome("Open", "未解決")
        ));
        for p in &e.projects {
            h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", esc(&p.name), esc(&p.source_type), p.components, p.critical, p.high, p.medium, p.low, p.open_total));
        }
        h.push_str("</table>");
    }
    if !data.findings.is_empty() {
        h.push_str(&format!(
            "<h2>{}</h2><table><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr>",
            lang.chrome("Findings", "検出結果"),
            lang.chrome("Severity", "重大度"),
            lang.chrome("Vulnerability", "脆弱性"),
            lang.chrome("Project / component", "プロジェクト / コンポーネント"),
            lang.chrome("Engine", "エンジン"),
            lang.chrome("Status", "ステータス"),
            lang.chrome("Fix", "修正"),
            lang.chrome("Verification", "検証")
        ));
        for f in &data.findings {
            let ver = match (&f.verified_at, &f.verified_in_scan) {
                (Some(at), Some(scan)) => format!("{} {} · {} {}", lang.chrome("verified", "検証済み"), esc(&at.chars().take(16).collect::<String>()), lang.chrome("scan", "スキャン"), esc(&scan.chars().take(18).collect::<String>())),
                _ if f.status == "resolved" => lang.chrome("resolved — not verified", "解決済み — 未検証").into(),
                _ => "".into(),
            };
            let also: Vec<String> = f.aliases.iter().filter(|a| a.as_str() != f.vuln_id.as_str()).cloned().collect();
            h.push_str(&format!(
                "<tr><td><span class=\"badge sev-{}\">{}</span></td><td><b>{}</b>{}{}<div class=\"small\">{}</div></td><td>{}<br><span class=\"small\">{} {}</span></td><td>{}</td><td>{}</td><td>{}</td><td class=\"small\">{}</td></tr>",
                esc(&f.severity), esc(crate::models::severity_display(&f.severity)), esc(f.cve_id.as_deref().unwrap_or(&f.vuln_id)),
                if f.cve_id.is_some() && f.cve_id.as_deref() != Some(f.vuln_id.as_str()) { format!(" <span class=\"small\">({})</span>", esc(&f.vuln_id)) } else { String::new() },
                if also.is_empty() { String::new() } else { format!(" <span class=\"small\">{} {}</span>", lang.chrome("also", "その他"), esc(&also.join(", "))) },
                esc(&f.id),
                esc(&f.project_name), esc(&f.component_name), esc(f.component_version.as_deref().unwrap_or("")), esc(&f.engine), esc(&f.status),
                esc(&fix_display(data.lang, &f.fix_versions)), ver
            ));
        }
        h.push_str("</table>");
    }
    if !data.feed_highlights.is_empty() {
        h.push_str(&format!(
            "<h2>{}</h2><table><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr>",
            lang.chrome("Intelligence highlights", "脅威情報のハイライト"),
            lang.chrome("Detected", "検出日時"),
            lang.chrome("Type", "種類"),
            lang.chrome("Severity", "重大度"),
            lang.chrome("Vulnerability", "脆弱性"),
            lang.chrome("Affects", "影響")
        ));
        for fi in &data.feed_highlights {
            let affects: Vec<String> = fi.affected_assets.iter().map(|a| format!("{} · {}", a.project_name, a.component.clone().unwrap_or_default())).collect();
            h.push_str(&format!(
                "<tr><td class=\"small\">{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"small\">{}</td></tr>",
                esc(&fi.detected_at.chars().take(16).collect::<String>()), esc(&fi.event_type), esc(fi.severity.as_deref().unwrap_or("")), esc(&fi.title), esc(&affects.join("; "))
            ));
        }
        h.push_str("</table>");
    }
    if !data.cves.is_empty() {
        h.push_str(&format!("<h2>{}</h2>", lang.chrome("Vulnerability analysis", "脆弱性分析")));
        for c in data.cves.iter().take(40) {
            let title = c.title.clone().or_else(|| c.summary.clone()).unwrap_or_default();
            let summary = c.summary.clone().unwrap_or_default();
            h.push_str(&format!(
                "<div class=\"group\"><b>{}</b> <span class=\"badge sev-{}\">{}</span> {} {}{} {}{}<div class=\"small\" style=\"margin-top:4px\">{}</div></div>",
                esc(&c.id), esc(&c.severity), esc(&c.severity),
                c.cvss31_score.map(|s| format!("CVSS {s:.1}")).unwrap_or_default(),
                if c.kev { " · CISA KEV" } else { "" },
                c.epss_score.map(|s| format!(" · EPSS {:.2}%", s * 100.0)).unwrap_or_default(),
                if c.fix_versions.is_empty() { String::new() } else { format!(" · {} {}", esc(lang.fix_label()), esc(&fix_value_display(lang, &c.fix_versions))) },
                if c.local_match { lang.chrome(" · Affects your assets", " · アセットに影響あり") } else { ""},
                esc(&summary.chars().take(420).collect::<String>())
            ));
            let _ = title;
        }
    }
    if lang == ReportLang::Ja {
        // Honest language note (roadmap): this HTML report is Japanese, the
        // PDF edition of the same report is English (WinAnsi-only writer) —
        // the PDF header carries the matching note.
        h.push_str("<p class=\"small\">Report language: 日本語 (HTML). The PDF edition is English — Japanese PDF not supported (WinAnsi font); use the HTML report for Japanese.</p>");
        h.push_str(&format!("<p class=\"small\" style=\"margin-top:40px\">EPHEMORA TRACE {} によってローカルで生成されました。情報源： NVD、CISA KEV、EPSS、OSV、GitHub Advisories、ベンダーの参考資料、ローカルスキャナー（Syft、Grype、Trivy、OSV-Scanner）。検出エンジン： {}。レポートはローカルで生成されました。設定されたフィード、スキャナー、AI、更新連携は、それぞれの外部エンドポイントと通信する場合があります。</p>", esc(&data.version), esc(&engines_summary(data))));
    } else {
        h.push_str(&format!("<p class=\"small\" style=\"margin-top:40px\">Generated locally by EPHEMORA TRACE {}. Sources: NVD, CISA KEV, EPSS, OSV, GitHub Advisories, vendor references and local scanners (Syft, Grype, Trivy, OSV-Scanner). Reported by engines: {}. The report was generated locally; configured feed, scanner, AI and update integrations may contact their documented external endpoints.</p>", esc(&data.version), esc(&engines_summary(data))));
    }
    h.push_str("</div></body></html>");
    h
}

fn engines_summary(data: &ReportData) -> String {
    let engine_identifier = |engine: &str| {
        let trimmed = engine.trim();
        let valid = !trimmed.is_empty()
            && trimmed.chars().count() <= 64
            && trimmed.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'));
        if valid { trimmed.to_string() } else { "unknown".into() }
    };
    let mut m: std::collections::BTreeMap<String, usize> = Default::default();
    for f in &data.findings { *m.entry(engine_identifier(&f.engine)).or_default() += 1; }
    m.into_iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ")
}

/// Minimal, dependency-free PDF writer (text pages, Helvetica). Good enough
/// for a readable, printable summary; machine-readable data belongs in JSON/CSV.
pub fn to_pdf(data: &ReportData) -> Vec<u8> {
    // JA→EN fallback (WinAnsi-only writer, see ReportLang::pdf_lang): all
    // PDF prose below uses this effective language, so no Japanese glyph can
    // leak into the PDF and degrade to '?'.
    let lang = data.lang.pdf_lang();
    let mut lines: Vec<(u8, String)> = Vec::new(); // (font size, text)
    let push = |lines: &mut Vec<(u8, String)>, s: &str| {
        for raw in wrap(&crate::models::redact_export_text(s), 96) { lines.push((9, raw)); }
    };
    lines.push((18, crate::models::redact_export_text(&data.title)));
    push(&mut lines, &format!("EPHEMORA TRACE {}  ·  generated {}", data.version, data.generated_at.chars().take(19).collect::<String>()));
    push(&mut lines, &format!("Scope: {}", data.scope));
    if data.lang == ReportLang::Ja {
        // Honest language note (roadmap "PDF bleibt EN-Fallback bei JA"):
        // the PDF of a Japanese report is the English edition — the HTML
        // export of the same data carries the full Japanese text and points
        // back to this fallback in its footer.
        push(&mut lines, "Japanese PDF not supported — English edition; use the HTML report for Japanese");
    }
    lines.push((8, String::new()));
    let e = &data.exposure;
    if !is_feed_report(data) {
    push(&mut lines, &format!("Projects: {}   Components recorded: {}   Affected assets: {}   Critical: {}   High: {}   Open: {}", e.projects_total, e.components_total, e.affected_assets, e.critical_findings, e.high_findings, e.open_findings));
    push(&mut lines, &format!("Verified remediations: {}   Resolved (unverified): {}   CISA KEV findings open: {}", e.verified_findings, e.resolved_unverified, e.kev_findings));
    // Petra#4: KEV is jargon — explain it where it first appears. The KPI line
    // above always mentions KEV, so the header legend is unconditional.
    push(&mut lines, lang.kev_legend());
    push(&mut lines, "Scope note: reflects only projects, components and findings recorded in this local installation. Local software inventory is not automatically complete.");
    }
    // Petra#3: the "was tun wir dagegen?" block of the exposure summary.
    let plan = action_plan(data, lang);
    if !plan.actions.is_empty() && (data.title.contains("Exposure") || data.title.contains("Full")) {
        merge_title(&mut lines, lang.actions_title());
        for (i, (action, detail)) in plan.actions.iter().enumerate() {
            push(&mut lines, &format!("{}. {}  ({})", i + 1, action, detail));
        }
        push(&mut lines, &lang.coverage_line(plan.fixable, plan.open_total));
    }
    // Petra#3: an empty remediation report must not stay silent — say honestly
    // what "empty" means instead of leaving a bare header page.
    if data.title.contains("Remediation") && data.findings.is_empty() {
        push(&mut lines, lang.empty_remediation_pdf());
    }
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
            push(&mut lines, &format!("[{}] {}  {} {}  ({}) — {} · {} · engine {}", f.severity.to_uppercase(), f.cve_id.as_deref().unwrap_or(&f.vuln_id), f.project_name, f.component_name, f.component_version.clone().unwrap_or_default(), ver, fix_display(lang, &f.fix_versions), f.engine));
        }
    }
    if !data.cves.is_empty() {
        merge_title(&mut lines, &format!("Vulnerability intelligence ({})", data.cves.len()));
        for c in data.cves.iter().take(120) {
            let score = c.cvss31_score.or(c.cvss40_score).map(|s| format!("CVSS {s:.1}")).unwrap_or_else(|| "CVSS n/a".into());
            let mut tags = vec![c.severity.clone(), score];
            if c.kev {
                tags.push("CISA KEV".into());
                if let Some(d) = &c.kev_due_date { tags.push(kev_due_text(d)); }
            }
            if let Some(ep) = c.epss_score { tags.push(format!("EPSS {:.0}%", ep * 100.0)); }
            // Fix-version parity with the HTML CVE block (roadmap): same
            // condition (only when fix references are recorded) and the same
            // fix_value_display honesty rule (Petra#9) — a released version
            // prints as such, VCS revisions never as raw hashes. Under the
            // JA→EN fallback the label/value are EN here and JA in HTML;
            // the version itself is identical in both exports.
            if !c.fix_versions.is_empty() {
                tags.push(format!("{} {}", lang.fix_label(), fix_value_display(lang, &c.fix_versions)));
            }
            push(&mut lines, &format!("{}  [{}]  {}", c.id, tags.join(", "), trunc_text(&c.title.clone().unwrap_or_default().replace('\n', " "), 90)));
        }
    }
    if !data.feed_highlights.is_empty() {
        merge_title(&mut lines, &format!("Latest feed ({})", data.feed_highlights.len()));
        for f in &data.feed_highlights {
            let affects = f.affected_assets.iter()
                .map(|a| format!("{} · {}", a.project_name, a.component.clone().unwrap_or_default()))
                .collect::<Vec<_>>().join("; ");
            push(&mut lines, &format!("[{}] {}  {}  {}  {}", f.severity.clone().unwrap_or_default().to_uppercase(), f.cve_id.clone().unwrap_or_else(|| "-".into()), f.source, trunc_text(&f.title.replace('\n', " "), 90), affects));
        }
    }
    push(&mut lines, "");
    push(&mut lines, "Generated locally by EPHEMORA TRACE. Configured feed, scanner, AI and update integrations may contact their documented external endpoints.");
    build_pdf(&lines)
}

fn trunc_text(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { s.chars().take(max.saturating_sub(1)).collect::<String>() + "…" }
}

/// True when a fix reference looks like a released version: a numeric dotted
/// form (SemVer-like, 1–4 parts, optional v-prefix / pre-release / build
/// suffix — e.g. "3.0.9", "v1.2.3-beta.1", "120.0.6099.129"). VCS revisions
/// (git hashes like "c45d7c49ea…"), branch names and other identifiers do not
/// count — the report shows an honest placeholder instead of the hash (Petra#9).
fn is_version_like(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() || s.len() > 32 {
        return false; // SHA-1/SHA-256 hashes exceed any sane version string
    }
    let core = if s.starts_with('v') || s.starts_with('V') { &s[1..] } else { s };
    let core = core.split(|c| c == '-' || c == '+').next().unwrap_or(core);
    if core.is_empty() {
        return false;
    }
    // A long all-hex run is a VCS revision even inside the length cap.
    if core.len() >= 16 && core.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    let parts: Vec<&str> = core.split('.').collect();
    (1..=4).contains(&parts.len()) && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

/// Display text for a finding's recorded fix versions: the first released
/// version when one is recorded, Petra#9's honest placeholder when all
/// recorded references are VCS revisions or other non-version identifiers,
/// and "no fix recorded" when nothing is known. The prose follows the report
/// language (Petra#3/#4 rest); CSV/JSON keep the raw stored values — only
/// human-readable views use this display logic. The "first version-like
/// entry" rule matches `action_plan` and the fixable count, so a list like
/// ["<git hash>", "2.20.0"] shows the released version instead of a
/// placeholder that would falsely claim nothing is released yet.
fn fix_display(lang: ReportLang, fix_versions: &[String]) -> String {
    match fix_versions.iter().find(|v| is_version_like(v)) {
        Some(v) => format!("{} {v}", lang.fix_prefix()),
        None => fix_value_display(lang, fix_versions),
    }
}

/// Bare display value of the recorded fix reference (no "fix" prefix) for
/// contexts that carry their own label (the HTML vulnerability-analysis
/// block): same honesty rule as `fix_display` (Petra#9) — a VCS revision
/// never shows as a raw hash; the placeholder appears only when no released
/// version is recorded at all.
fn fix_value_display(lang: ReportLang, fix_versions: &[String]) -> String {
    match fix_versions.iter().find(|v| is_version_like(v)) {
        Some(v) => v.clone(),
        None if fix_versions.is_empty() => lang.no_fix_recorded().into(),
        None => lang.fix_unreleased().into(),
    }
}

/// "due YYYY-MM-DD" plus an "(overdue Nd)" marker once the CISA KEV
/// remediation deadline has passed (Petra#5) — same date style as the CLI.
fn kev_due_text(due: &str) -> String {
    let day: String = due.chars().take(10).collect();
    let mut out = format!("due {day}");
    if let Ok(d) = parse_date(&day) {
        let overdue = (now_utc().date() - d).whole_days();
        if overdue > 0 {
            out.push_str(&format!(" (overdue {overdue}d)"));
        }
    }
    out
}

/// The "was tun wir dagegen?" payload for the exposure/full reports (Petra#3):
/// up to three concrete actions from the open findings (most urgent first per
/// the app's own risk model) plus the honest count of findings that a recorded
/// fix version makes updateable. Everything derives from stored data —
/// findings without a released version ask for review instead of promising
/// an update, and no number is invented.
/// `lang` is the prose language to render in: the HTML export passes
/// `data.lang`, the PDF export its effective `pdf_lang()` (EN for JA), so
/// both exports of one report never mix languages inside this block.
struct ActionPlan {
    /// (action label, detail) pairs, most urgent first.
    actions: Vec<(String, String)>,
    open_total: usize,
    fixable: usize,
}

fn action_plan(data: &ReportData, lang: ReportLang) -> ActionPlan {
    let mut ranked: Vec<&Finding> = data.findings.iter().filter(|f| matches!(f.status.as_str(), "open" | "in_progress")).collect();
    let fixable = ranked.iter().filter(|f| f.fix_versions.iter().any(|v| is_version_like(v))).count();
    ranked.sort_by(|a, b| {
        let ra = crate::exposure::risk_priority(a.score, a.epss, a.kev, &a.severity);
        let rb = crate::exposure::risk_priority(b.score, b.epss, b.kev, &b.severity);
        rb.partial_cmp(&ra).unwrap_or(std::cmp::Ordering::Equal)
    });
    let mut actions = Vec::new();
    for f in ranked.iter().take(3) {
        let id = f.cve_id.as_deref().unwrap_or(&f.vuln_id);
        let sev = match f.score {
            Some(s) => format!("{} {s:.1}", crate::models::severity_display(&f.severity)),
            None => crate::models::severity_display(&f.severity).to_string(),
        };
        let mut detail = format!("{id} · {sev}");
        if f.kev {
            // Petra#3: the "actively exploited" hint belongs on the action.
            detail.push_str(&format!(" · {}", lang.kev_active_hint()));
            if let Some(d) = f.cve_id.as_deref().and_then(|cid| data.cves.iter().find(|c| c.id == cid)).and_then(|c| c.kev_due_date.as_deref()) {
                detail.push_str(&format!(" · {}", kev_due_text(d)));
            }
        }
        let action = match f.fix_versions.iter().find(|v| is_version_like(v)) {
            Some(v) => lang.action_update(&f.component_name, &f.project_name, v),
            None => lang.action_review(&f.component_name, &f.project_name),
        };
        actions.push((action, detail));
    }
    ActionPlan { actions, open_total: ranked.len(), fixable }
}

fn merge_title(lines: &mut Vec<(u8, String)>, t: &str) { lines.push((12, String::new())); lines.push((12, crate::models::redact_export_text(t))); }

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

/// WinAnsiEncoding (= CP1252) byte for a character of the embedded Helvetica
/// font, or None when the font has no glyph for it. ASCII passes through;
/// the CP1252 0x80–0x9F specials (…, —, –, ", €) and the Latin-1 supplement
/// (é, ü, ·, ß) are single bytes in WinAnsi and must never be written in
/// their multi-byte UTF-8 form — viewers decode those bytes as two wrong
/// characters (a middot arrived as "Â·", Petra#1).
fn win_ansi_byte(ch: char) -> Option<u8> {
    match ch {
        c if (c as u32) < 0x80 => Some(c as u8),
        // The CP1252 slot table for 0x80–0x9F (0x81, 0x8D, 0x8F, 0x90 and
        // 0x9D are unassigned and stay unused).
        '\u{20AC}' => Some(0x80), // €
        '\u{201A}' => Some(0x82),
        '\u{0192}' => Some(0x83),
        '\u{201E}' => Some(0x84),
        '\u{2026}' => Some(0x85), // …
        '\u{2020}' => Some(0x86),
        '\u{2021}' => Some(0x87),
        '\u{02C6}' => Some(0x88),
        '\u{2030}' => Some(0x89),
        '\u{0160}' => Some(0x8A),
        '\u{2039}' => Some(0x8B),
        '\u{0152}' => Some(0x8C),
        '\u{017D}' => Some(0x8E),
        '\u{2018}' => Some(0x91),
        '\u{2019}' => Some(0x92),
        '\u{201C}' => Some(0x93),
        '\u{201D}' => Some(0x94),
        '\u{2022}' => Some(0x95),
        '\u{2013}' => Some(0x96), // –
        '\u{2014}' => Some(0x97), // —
        '\u{02DC}' => Some(0x98),
        '\u{2122}' => Some(0x99),
        '\u{0161}' => Some(0x9A),
        '\u{203A}' => Some(0x9B),
        '\u{0153}' => Some(0x9C),
        '\u{017E}' => Some(0x9E),
        '\u{0178}' => Some(0x9F),
        // Latin-1 supplement: byte-identical in CP1252.
        c if (0xA0..=0xFF).contains(&(c as u32)) => Some(c as u8),
        // C1 control codepoints have no printable WinAnsi glyph.
        _ => None,
    }
}

/// ASCII approximation for a character WinAnsi cannot show, if one exists.
fn ascii_fallback(ch: char) -> Option<&'static str> {
    match ch {
        '→' => Some("->"),
        '≥' => Some(">="),
        '≤' => Some("<="),
        _ => None,
    }
}

/// Encode one text line as a PDF string literal body under WinAnsiEncoding,
/// with PDF's \ ( ) escaped. Characters without a WinAnsi glyph fall back to
/// a short ASCII approximation or '?'. The result is always exactly one byte
/// per character — never UTF-8, which was the "Â·" mojibake (Petra#1).
fn pdf_escape(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.extend_from_slice(b"\\\\"),
            '(' => out.extend_from_slice(b"\\("),
            ')' => out.extend_from_slice(b"\\)"),
            c => match win_ansi_byte(c) {
                Some(b) => out.push(b),
                None => match ascii_fallback(c) {
                    Some(rep) => out.extend_from_slice(rep.as_bytes()),
                    None => out.push(b'?'),
                },
            },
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
        // The content stream is assembled as raw bytes: pdf_escape already
        // yields WinAnsi single bytes, and routing them through a UTF-8
        // String would re-encode them (the "Â·" mojibake this fixes).
        let mut stream: Vec<u8> = b"BT\n".to_vec();
        for (size, text, yy) in plines {
            stream.extend_from_slice(format!("/F1 {} Tf 1 0 0 1 {:.1} {:.1} Tm ", size, margin, yy).as_bytes());
            stream.push(b'(');
            stream.extend_from_slice(&pdf_escape(text));
            stream.extend_from_slice(b") Tj\n");
        }
        stream.extend_from_slice(b"ET\n");
        let page = format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 {}] /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>", page_h as i32).into_bytes();
        objects.push(page);
        let mut content = format!("<< /Length {} >>\nstream\n", stream.len()).into_bytes();
        content.extend_from_slice(&stream);
        content.extend_from_slice(b"endstream");
        objects.push(content);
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
    let stamp = format_compact_utc(now_utc());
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
        // Unknown project IDs fail closed instead of silently producing a
        // report with global feed/exposure data.
        let err = build(&db, "full", Some("does-not-exist")).unwrap_err().to_string();
        assert!(err.contains("project not found"), "unexpected error: {err}");
    }

    #[test]
    fn report_scoping_isolates_two_projects_across_formats() {
        let (_dir, db) = seed();
        let first = crate::projects::list_projects(&db).unwrap()
            .into_iter().find(|p| p.name == "Report Demo Project").unwrap();
        let second = crate::projects::create_project(&db, &crate::projects::NewProject {
            name: "Second Secret Project".into(),
            source_type: "sbom".into(),
            source_uri: Some("mem://second".into()),
            ..Default::default()
        }).unwrap();
        let second_component = new_id();
        let components = vec![Component {
            id: second_component.clone(), project_id: second.id.clone(),
            name: "second-component".into(), version: Some("1.0.0".into()),
            ecosystem: "generic".into(), ..Default::default()
        }];
        crate::projects::store_inventory(&db, &second.id, None, &components, &[], Some("test")).unwrap();
        let second_cve = "CVE-2099-8888";
        let ts = crate::db::now();
        crate::cve::upsert_cve(&db, &Cve {
            id: second_cve.into(), status: "Analyzed".into(),
            title: Some("Second project advisory".into()), severity: "high".into(),
            created_at: ts.clone(), updated_at: ts.clone(), ..Default::default()
        }).unwrap();
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('finding-second', ?1, ?2, ?3, ?3, 'test2', 'high', 'open', '[]', ?4, ?4, ?4)",
                params![second.id.clone(), second_component.clone(), second_cve, ts.clone()],
            ).unwrap();
            for (id, uri, path, description) in [
                (first.id.clone(), "https://user:secret-one@example.com/one.git?token=secret-one", "/private/one", "description-secret-one"),
                (second.id.clone(), "https://user:secret-two@example.com/two.git?token=secret-two", "/private/two", "description-secret-two"),
            ] {
                c.execute(
                    "UPDATE projects SET source_uri = ?2, local_path = ?3, description = ?4, exclude_patterns = ?5 WHERE id = ?1",
                    params![id, uri, path, description, "[\"/private/exclude\"]"],
                ).unwrap();
            }
        }
        let second_feed = crate::feed::NewFeedItem {
            event_type: "new_cve".into(), source: "NVD".into(), source_id: "report-test-2".into(),
            cve_id: Some(second_cve.into()), title: "Second Project Feed".into(),
            severity: Some("high".into()), ..Default::default()
        };
        assert!(crate::feed::insert_feed_item(&db.lock(), &second_feed).unwrap());

        let scoped = build(&db, "full", Some(&first.id)).unwrap();
        assert_eq!(scoped.projects.len(), 1);
        assert_eq!(scoped.projects[0].id, first.id);
        assert!(scoped.findings.iter().all(|f| f.project_id.as_str() == first.id.as_str()));
        assert!(scoped.feed_highlights.iter().all(|f| {
            f.affected_assets.iter().all(|a| a.project_id.as_deref() == Some(first.id.as_str()))
        }));
        assert_eq!(scoped.exposure.projects_total, 1);
        assert!(scoped.exposure.projects.iter().all(|p| p.project_id.as_str() == first.id.as_str()));
        assert!(scoped.cves.iter().all(|c| c.id == CVE_ID));
        assert!(scoped.cves.iter().all(|c| c.timeline.is_empty()));

        let forbidden = [
            "Second Secret Project", second_cve, "Second Project Feed",
            "secret-one", "secret-two", "/private/one", "/private/two",
            "description-secret-one", "description-secret-two", "/private/exclude",
        ];
        let json = to_json_text(&scoped);
        for value in forbidden {
            assert!(!json.contains(value), "scoped JSON leaked {value:?}: {json}");
        }
        for format in ["html", "pdf", "csv", "json"] {
            let (_, bytes, _) = export(&db, "full", format, Some(&first.id)).unwrap();
            let text = if format == "pdf" {
                pdf_visible_text(&bytes)
            } else {
                String::from_utf8(bytes).unwrap()
            };
            for value in forbidden {
                assert!(!text.contains(value), "scoped {format} leaked {value:?}: {text}");
            }
        }

        let feed = build(&db, "feed", Some(&first.id)).unwrap();
        assert_eq!(feed.feed_highlights.len(), 1);
        assert_eq!(feed.feed_highlights[0].title, "ReportTest Feed Headline");
        assert!(feed.findings.is_empty() && feed.projects.is_empty() && feed.cves.is_empty());
        let feed_json: serde_json::Value = serde_json::from_str(&to_json_text(&feed)).unwrap();
        assert!(feed_json.get("exposure").is_none());
    }

    #[test]
    fn feed_report_paginates_all_backend_pages_and_omits_exposure_json() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        for i in 0..205 {
            let item = crate::feed::NewFeedItem {
                event_type: "test".into(),
                source: "test".into(),
                source_id: format!("page-{i}"),
                title: format!("Feed {i}"),
                ..Default::default()
            };
            assert!(crate::feed::insert_feed_item(&db.lock(), &item).unwrap());
        }
        let data = build(&db, "feed", None).unwrap();
        assert_eq!(data.feed_highlights.len(), 205, "feed export lost rows after the first backend page");
        let csv = feed_csv(&data);
        assert_eq!(csv.lines().count(), 206, "feed CSV must contain the header and every paginated row");
        assert_eq!(data.exposure.projects_total, 0);
        assert!(!to_html(&data).contains("class=\"kpis\""), "feed HTML retained an exposure KPI block");
        assert!(!pdf_visible_text(&to_pdf(&data)).contains("Projects: 0"), "feed PDF retained exposure KPIs");
        let value: serde_json::Value = serde_json::from_str(&to_json_text(&data)).unwrap();
        assert!(value.get("exposure").is_none(), "feed JSON must not contain an exposure section");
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
    fn json_export_allowlists_two_projects_and_redacts_nested_secrets() {
        let uri_one = "https://user:secret-one@example.com/repo.git?token=query-secret-one";
        let uri_two = "https://user:secret-two@example.com/repo.git?token=query-secret-two";
        let path_one = "/Users/alice/private-one";
        let path_two = "/Users/bob/private-two";
        let data = ReportData {
            title: "Full report".into(),
            projects: vec![
                Project {
                    id: "p1".into(), name: "Project One".into(),
                    source_uri: Some(uri_one.into()), local_path: Some(path_one.into()),
                    description: Some("description-secret-one".into()),
                    exclude_patterns: vec!["/private/exclude-one".into()],
                    ..Default::default()
                },
                Project {
                    id: "p2".into(), name: "Project Two".into(),
                    source_uri: Some(uri_two.into()), local_path: Some(path_two.into()),
                    description: Some("description-secret-two".into()),
                    ..Default::default()
                },
            ],
            findings: vec![Finding {
                notes: Some("notes-secret".into()),
                location: Some("location-secret".into()),
                owner: Some("owner-secret".into()),
                ..Default::default()
            }],
            feed_highlights: vec![FeedItem {
                payload: Some(serde_json::json!({
                    "source_uri": uri_one,
                    "notes": "payload-notes-secret",
                    "nested": { "local_path": path_one },
                    "safe": "visible"
                })),
                ..Default::default()
            }],
            ..Default::default()
        };
        let text = to_json_text(&data);
        for secret in [
            uri_one, uri_two, path_one, path_two, "description-secret-one",
            "description-secret-two", "notes-secret", "location-secret",
            "owner-secret", "payload-notes-secret", "/private/exclude-one",
        ] {
            assert!(!text.contains(secret), "secret {secret:?} leaked into JSON: {text}");
        }
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        for project in value["projects"].as_array().unwrap() {
            for key in ["source_uri", "local_path", "description", "exclude_patterns"] {
                assert!(project.get(key).is_none(), "sensitive project key {key} survived");
            }
        }
        for key in ["notes", "location", "owner"] {
            assert!(value["findings"][0].get(key).is_none(), "sensitive finding key {key} survived");
        }
        assert!(value["feed_highlights"][0]["payload"].get("source_uri").is_none());
        assert!(value["feed_highlights"][0]["payload"].get("notes").is_none());
        assert_eq!(value["feed_highlights"][0]["payload"]["safe"], "visible");
        assert!(text.contains("Project One") && text.contains("Project Two"));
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
    fn html_escapes_version_and_validates_engine_identifiers() {
        let data = ReportData {
            version: "1\"><script>alert(1)</script>".into(),
            findings: vec![Finding {
                engine: "bad<engine>".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let html = to_html(&data);
        assert!(!html.contains("<script>"), "raw version markup survived: {html}");
        assert!(!html.contains("bad<engine>"), "raw engine markup survived: {html}");
        assert!(html.contains("&lt;script&gt;"), "escaped version markup missing");
        assert!(html.contains("unknown"), "invalid engine identifier was not normalized");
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
            " \t=HYPERLINK(\"https://evil.example\",\"pwn\")",
            "\n=1+1",
            "\r@SUM(1)",
            "\u{0000}+SUM(A1:A9)",
        ] {
            let out = csv_escape(input);
            // The parsed cell value (CSV quotes stripped) must start with the
            // text-forcing apostrophe, never with the formula character.
            let cell = out.strip_prefix('"').unwrap_or(&out);
            assert!(cell.starts_with('\''), "input {input:?} → {out:?}");
        }
        let quoted = csv_escape(" \t=1,\"x\"");
        assert!(quoted.starts_with("\"'"), "formula guard missing before quoted CSV: {quoted:?}");
        assert!(quoted.contains("\"\""), "CSV quotes were not preserved: {quoted:?}");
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

    /// Test-side inverse of the PDF writer's WinAnsi encoding: decode one
    /// content-stream byte back to its character (CP1252).
    fn win_ansi_char(b: u8) -> char {
        match b {
            0x80 => '\u{20AC}', 0x82 => '\u{201A}', 0x83 => '\u{0192}', 0x84 => '\u{201E}',
            0x85 => '\u{2026}', 0x86 => '\u{2020}', 0x87 => '\u{2021}', 0x88 => '\u{02C6}',
            0x89 => '\u{2030}', 0x8A => '\u{0160}', 0x8B => '\u{2039}', 0x8C => '\u{0152}',
            0x8E => '\u{017D}', 0x91 => '\u{2018}', 0x92 => '\u{2019}', 0x93 => '\u{201C}',
            0x94 => '\u{201D}', 0x95 => '\u{2022}', 0x96 => '\u{2013}', 0x97 => '\u{2014}',
            0x98 => '\u{02DC}', 0x99 => '\u{2122}', 0x9A => '\u{0161}', 0x9B => '\u{203A}',
            0x9C => '\u{0153}', 0x9E => '\u{017E}', 0x9F => '\u{0178}',
            other => other as char,
        }
    }

    /// The honest automated proof for this hand-rolled writer: it emits
    /// UNCOMPRESSED content streams, so a tiny extractor reads the visible
    /// text exactly the way a viewer's text extractor does — pull the bytes
    /// of every `(…) Tj` literal out of the streams and decode them as
    /// WinAnsi/CP1252 against the embedded Helvetica font's encoding.
    /// (Simplification: text containing the literal words "stream"/"endstream"
    /// is not expected in these tests.)
    fn pdf_visible_text(pdf: &[u8]) -> String {
        fn find(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
            hay.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|p| p + from)
        }
        let mut out = String::new();
        let mut search = 0;
        while let Some(pos) = find(pdf, search, b"stream\n") {
            let start = pos + b"stream\n".len();
            let end = find(pdf, start, b"endstream").unwrap_or(pdf.len());
            let seg = &pdf[start..end];
            // Collect (…) string literals; the writer escapes \ ( ) inside them.
            let mut i = 0;
            while i < seg.len() {
                if seg[i] == b'(' {
                    i += 1;
                    let mut buf: Vec<u8> = Vec::new();
                    while i < seg.len() && seg[i] != b')' {
                        if seg[i] == b'\\' && i + 1 < seg.len() {
                            i += 1;
                            buf.push(match seg[i] { b'n' => b'\n', b'r' => b'\r', b't' => b'\t', other => other });
                        } else {
                            buf.push(seg[i]);
                        }
                        i += 1;
                    }
                    for b in buf {
                        out.push(win_ansi_char(b));
                    }
                    out.push('\n');
                }
                i += 1;
            }
            search = end + 1;
        }
        // Normalize whitespace: push() wraps lines at 96 bytes, so assertions
        // must not depend on where the wrap cut a phrase.
        out.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    // ----- Petra#1: encoding / mojibake (byte contract + extraction) -----

    #[test]
    fn report_truncation_uses_characters_not_bytes() {
        let data = ReportData {
            generated_at: "123456789012345678é".into(),
            feed_highlights: vec![FeedItem {
                detected_at: "123456789012345é".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let html = to_html(&data);
        assert!(html.contains('é'), "character truncation lost the non-ASCII text");
        assert!(pdf_visible_text(&to_pdf(&data)).contains('é'), "PDF truncation lost the non-ASCII text");
    }

    #[test]
    fn pdf_escape_emits_winansi_single_bytes() {
        // Byte contract of the encoder: one WinAnsi byte per character, no
        // UTF-8 lead bytes, documented ASCII approximations for → and ≥.
        assert_eq!(pdf_escape("·éüß"), vec![0xB7, 0xE9, 0xFC, 0xDF]);
        assert_eq!(pdf_escape("—–…"), vec![0x97, 0x96, 0x85]);
        assert_eq!(pdf_escape("→≥"), b"->>=".to_vec());
        assert_eq!(pdf_escape("a(b)\\c"), b"a\\(b\\)\\\\c".to_vec());
        // Unknown glyphs fall back to '?' — never to raw multi-byte UTF-8.
        assert_eq!(pdf_escape("日本語"), vec![b'?', b'?', b'?']);
        // The new DE block texts (Petra#3/#4/#9) stay single-byte WinAnsi:
        // ä/ö/ü/ß are Latin-1 supplement, byte-identical in CP1252 — never
        // UTF-8 double-encoded (the "Â·" mojibake class, Petra#1).
        assert_eq!(pdf_escape("Maßnahmen"), vec![b'M', b'a', 0xDF, b'n', b'a', b'h', b'm', b'e', b'n']);
        assert_eq!(pdf_escape("veröffentlicht"), b"ver\xF6ffentlicht".to_vec());
        assert_eq!(pdf_escape("für"), b"f\xFCr".to_vec());
    }

    #[test]
    fn pdf_renders_special_characters_without_mojibake() {
        let data = ReportData {
            title: "Prüfung · spécial — Bericht".into(),
            generated_at: "2099-01-01T00:00:00.000Z".into(),
            version: "0.0.0".into(),
            scope: "Scopé → Tëst ≥ 5".into(),
            ..Default::default()
        };
        let pdf = to_pdf(&data);
        let text = pdf_visible_text(&pdf);
        // Round-trip: the characters a viewer should see are all there.
        assert!(text.contains("Prüfung · spécial — Bericht"), "decoded text: {text}");
        for probe in ["·", "é", "ü", "—"] {
            assert!(text.contains(probe), "character {probe:?} missing from decoded PDF text");
        }
        // Mojibake signatures must be gone: the old writer emitted UTF-8
        // pairs (0xC2 0xB7 for ·, 0xC3 0xA9 for é) that viewers decode as
        // "Â·" / "Ã©".
        assert!(!pdf.windows(2).any(|w| w == [0xC2, 0xB7]), "middot still double-encoded");
        assert!(!pdf.windows(2).any(|w| w == [0xC3, 0xA9]), "é still double-encoded");
        // '→'/'≥' have no WinAnsi glyph and are approximated as ASCII.
        assert!(text.contains("Scopé -> Tëst >= 5"), "ASCII approximations missing: {text}");
    }

    #[test]
    fn pdf_truncates_long_titles_with_ellipsis_not_question_mark() {
        // Petra#1b: "…via Unexpected memory ?" — the old writer replaced the
        // truncation ellipsis (U+2026) with '?'. It must now render as the
        // WinAnsi ellipsis glyph (0x85).
        let mut data = ReportData {
            title: "Truncation probe".into(),
            generated_at: "2099-01-01T00:00:00.000Z".into(),
            version: "0.0.0".into(),
            ..Default::default()
        };
        data.cves.push(Cve {
            id: "CVE-2099-0001".into(),
            severity: "high".into(),
            title: Some("Crash via Unexpected memory allocation when the scanner misses one long advisory title after another until truncation kicks in here".into()),
            ..Default::default()
        });
        let text = pdf_visible_text(&to_pdf(&data));
        assert!(text.contains('…'), "truncated title must end in an ellipsis glyph: {text}");
        assert!(!text.contains('?'), "the '?' fallback must not stand in for glyphs: {text}");
    }

    // ----- Petra#3/#4/#5/#9: report content -----

    #[test]
    fn exposure_pdf_recommends_actions_and_explains_kev() {
        let (_dir, db) = seed();
        // The German block texts are the DE version of the report prose — the
        // report language follows the stored app language (Petra#3/#4 rest).
        db.set_setting("ui_lang", &serde_json::json!("de")).unwrap();
        let (_, bytes, _) = export(&db, "exposure", "pdf", None).unwrap();
        let text = pdf_visible_text(&bytes);
        // Header legend explains KEV at its first occurrence (Petra#4).
        assert!(text.contains("Legende: KEV = CISA Known Exploited Vulnerability — wird aktiv ausgenutzt"));
        // "Was tun wir dagegen?" block (Petra#3).
        assert!(text.contains("Empfohlene Maßnahmen"), "actions block missing: {text}");
        assert!(text.contains("openssl in Report Demo Project auf 3.0.9 aktualisieren"), "action line missing: {text}");
        assert!(text.contains("wird aktiv ausgenutzt (CISA KEV)"), "KEV hint missing: {text}");
        assert!(text.contains("1 von 1 offenen Funden sind mit einem Update behebbar"), "coverage line missing: {text}");
    }

    #[test]
    fn html_exposure_report_has_the_same_actions_block() {
        let (_dir, db) = seed();
        db.set_setting("ui_lang", &serde_json::json!("de")).unwrap();
        let (_, bytes, _) = export(&db, "exposure", "html", None).unwrap();
        let html = String::from_utf8(bytes).unwrap();
        assert!(html.contains("Empfohlene Maßnahmen"));
        assert!(html.contains("openssl in Report Demo Project auf 3.0.9 aktualisieren"));
        assert!(html.contains("1 von 1 offenen Funden sind mit einem Update behebbar"));
    }

    #[test]
    fn pdf_shows_placeholder_instead_of_git_hash_fix_versions() {
        let (_dir, db) = seed();
        db.set_setting("ui_lang", &serde_json::json!("de")).unwrap();
        {
            let c = db.lock();
            c.execute(
                "UPDATE findings SET fix_versions = '[\"c45d7c49ea75133e52ab22a8e9e13173938e36ff\"]' WHERE id = ?1",
                params![FINDING_ID],
            )
            .unwrap();
        }
        let (_, bytes, _) = export(&db, "findings", "pdf", None).unwrap();
        let text = pdf_visible_text(&bytes);
        assert!(!text.contains("c45d7c49"), "raw hash leaked into the PDF: {text}");
        assert!(text.contains("Fix per Entwicklerstand (noch nicht als Version veröffentlicht)"), "placeholder missing: {text}");
        // A real version keeps printing as one.
        let (_d2, db2) = seed();
        let (_, b2, _) = export(&db2, "findings", "pdf", None).unwrap();
        assert!(pdf_visible_text(&b2).contains("fix 3.0.9"));
    }

    #[test]
    fn pdf_marks_overdue_kev_deadlines() {
        let (_dir, db) = seed();
        {
            let c = db.lock();
            c.execute("UPDATE cves SET kev_due_date = '2000-01-01' WHERE id = ?1", params![CVE_ID]).unwrap();
        }
        let (_, bytes, _) = export(&db, "exposure", "pdf", None).unwrap();
        let text = pdf_visible_text(&bytes);
        assert!(text.contains("due 2000-01-01 (overdue "), "overdue marker missing: {text}");
        // A future deadline carries no marker.
        {
            let c = db.lock();
            c.execute("UPDATE cves SET kev_due_date = '2099-12-31' WHERE id = ?1", params![CVE_ID]).unwrap();
        }
        let (_, bytes, _) = export(&db, "exposure", "pdf", None).unwrap();
        let text = pdf_visible_text(&bytes);
        assert!(text.contains("due 2099-12-31"), "future due date missing: {text}");
        assert!(!text.contains("overdue"), "future deadline must not be marked overdue");
    }

    #[test]
    fn empty_remediation_reports_explain_themselves() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        db.set_setting("ui_lang", &serde_json::json!("de")).unwrap();
        let (_, pdf, _) = export(&db, "remediation", "pdf", None).unwrap();
        let text = pdf_visible_text(&pdf);
        assert!(text.contains("keine Findings erfasst"), "honest empty-state missing in PDF: {text}");
        let (_, html, _) = export(&db, "remediation", "html", None).unwrap();
        assert!(String::from_utf8(html).unwrap().contains("keine Findings erfasst"), "honest empty-state missing in HTML");
    }

    #[test]
    fn version_like_distinguishes_versions_from_revisions() {
        for v in ["3.0.9", "1.2.3", "v1.2.3-beta.1", "120.0.6099.129", "2.0", "20240101"] {
            assert!(is_version_like(v), "{v} should count as a released version");
        }
        for v in ["c45d7c49ea75133e52ab22a8e9e13173938e36ff", "deadbeef", "0123456789abcdef0123", "next", "main", "", "HEAD", "release/1.2", "1..2", "v"] {
            assert!(!is_version_like(v), "{v} should NOT count as a released version");
        }
    }

    // ----- Petra#9 HTML parity + Petra#3/#4 report language (S6) -----

    /// Petra#9 rest: the HTML findings table must not show raw VCS revisions
    /// in the Fix column — the same is_version_like/fix_display logic as the
    /// PDF. CSV/JSON are machine-readable exports and keep the raw stored
    /// values; only human views get the honest display.
    #[test]
    fn html_shows_placeholder_instead_of_git_hash_fix_versions() {
        let (_dir, db) = seed();
        {
            let c = db.lock();
            c.execute(
                "UPDATE findings SET fix_versions = '[\"c45d7c49ea75133e52ab22a8e9e13173938e36ff\"]' WHERE id = ?1",
                params![FINDING_ID],
            )
            .unwrap();
        }
        // HTML (human view), EN default: honest placeholder, no raw hash.
        let (_, bytes, _) = export(&db, "findings", "html", None).unwrap();
        let html = String::from_utf8(bytes).unwrap();
        assert!(!html.contains("c45d7c49"), "raw hash leaked into the HTML: {html}");
        assert!(html.contains("Fix per developer build (not yet released as a version)"), "EN placeholder missing: {html}");
        // DE: the same placeholder as the German PDF (Petra#9 parity).
        db.set_setting("ui_lang", &serde_json::json!("de")).unwrap();
        let (_, bytes, _) = export(&db, "findings", "html", None).unwrap();
        let html = String::from_utf8(bytes).unwrap();
        assert!(!html.contains("c45d7c49"), "raw hash leaked into the HTML: {html}");
        assert!(html.contains("Fix per Entwicklerstand (noch nicht als Version veröffentlicht)"), "DE placeholder missing: {html}");
        // The PDF prints the exact same placeholder for the same data.
        let (_, bytes, _) = export(&db, "findings", "pdf", None).unwrap();
        let text = pdf_visible_text(&bytes);
        assert!(!text.contains("c45d7c49"), "raw hash leaked into the PDF: {text}");
        assert!(text.contains("Fix per Entwicklerstand (noch nicht als Version veröffentlicht)"), "DE PDF placeholder missing: {text}");
        // CSV/JSON (machine views): raw values stay raw.
        let (_, bytes, _) = export(&db, "findings", "csv", None).unwrap();
        assert!(String::from_utf8(bytes).unwrap().contains("c45d7c49ea75133e52ab22a8e9e13173938e36ff"), "CSV must keep the raw fix_versions");
        let (_, bytes, _) = export(&db, "findings", "json", None).unwrap();
        assert!(String::from_utf8(bytes).unwrap().contains("c45d7c49ea75133e52ab22a8e9e13173938e36ff"), "JSON must keep the raw fix_versions");
        // A real version still prints as one in HTML.
        let (_d2, db2) = seed();
        let (_, bytes, _) = export(&db2, "findings", "html", None).unwrap();
        assert!(String::from_utf8(bytes).unwrap().contains("fix 3.0.9"));
    }

    /// Konsistenz (S6): a fix list that leads with a VCS revision but also
    /// records a released version must show the version — matching
    /// `action_plan`'s "update to X" recommendation and the fixable count —
    /// instead of a placeholder that would falsely claim nothing is released
    /// yet. Hash-only lists still get the honest placeholder (Petra#9).
    #[test]
    fn fix_display_prefers_released_version_over_leading_hash() {
        let (_dir, db) = seed();
        {
            let c = db.lock();
            c.execute(
                "UPDATE findings SET fix_versions = '[\"c45d7c49ea75133e52ab22a8e9e13173938e36ff\", \"2.20.0\"]' WHERE id = ?1",
                params![FINDING_ID],
            )
            .unwrap();
        }
        for format in ["html", "pdf"] {
            let (_, bytes, _) = export(&db, "findings", format, None).unwrap();
            let text = if format == "pdf" { pdf_visible_text(&bytes) } else { String::from_utf8(bytes).unwrap() };
            assert!(!text.contains("c45d7c49"), "{format}: raw hash leaked: {text}");
            assert!(text.contains("fix 2.20.0"), "{format}: released version missing: {text}");
            assert!(!text.contains("developer build"), "{format}: placeholder must not claim 'not released': {text}");
        }
        // Hash-only lists still get the honest placeholder.
        {
            let c = db.lock();
            c.execute(
                "UPDATE findings SET fix_versions = '[\"c45d7c49ea75133e52ab22a8e9e13173938e36ff\"]' WHERE id = ?1",
                params![FINDING_ID],
            )
            .unwrap();
        }
        let (_, bytes, _) = export(&db, "findings", "html", None).unwrap();
        let html = String::from_utf8(bytes).unwrap();
        assert!(html.contains("Fix per developer build (not yet released as a version)"));
        assert!(!html.contains("c45d7c49"));
    }

    /// Petra#3/#4 rest + JA roadmap: the report prose follows the stored app
    /// language (`ui_lang`, written by the frontend on every switch). EN, DE
    /// and JA are supported for HTML; the PDF keeps its documented EN
    /// fallback for JA (WinAnsi-only writer) and announces it in the header —
    /// the JA HTML spotcheck and fallback behavior live in the tests below.
    #[test]
    fn report_language_follows_ui_lang_setting() {
        let (_dir, db) = seed();
        // No setting stored → EN fallback.
        let (_, bytes, _) = export(&db, "exposure", "pdf", None).unwrap();
        let text = pdf_visible_text(&bytes);
        assert!(text.contains("Recommended actions"), "EN actions title missing: {text}");
        assert!(text.contains("Legend: KEV = CISA Known Exploited Vulnerability — actively exploited"), "EN KEV legend missing: {text}");
        assert!(text.contains("Update openssl in Report Demo Project to 3.0.9"), "EN action line missing: {text}");
        assert!(text.contains("actively exploited (CISA KEV)"), "EN KEV hint missing: {text}");
        assert!(text.contains("1 of 1 open findings can be fixed with an update"), "EN coverage line missing: {text}");
        assert!(!text.contains("Empfohlene"), "DE text leaked into an EN report: {text}");

        // DE via the stored setting — PDF and HTML both follow it.
        db.set_setting("ui_lang", &serde_json::json!("de")).unwrap();
        let (_, bytes, _) = export(&db, "exposure", "pdf", None).unwrap();
        let text = pdf_visible_text(&bytes);
        assert!(text.contains("Empfohlene Maßnahmen"), "DE actions title missing: {text}");
        assert!(text.contains("Legende: KEV = CISA Known Exploited Vulnerability — wird aktiv ausgenutzt"), "DE KEV legend missing: {text}");
        assert!(text.contains("openssl in Report Demo Project auf 3.0.9 aktualisieren"), "DE action line missing: {text}");
        assert!(text.contains("wird aktiv ausgenutzt (CISA KEV)"), "DE KEV hint missing: {text}");
        assert!(text.contains("1 von 1 offenen Funden sind mit einem Update behebbar"), "DE coverage line missing: {text}");
        let (_, bytes, _) = export(&db, "exposure", "html", None).unwrap();
        let html = String::from_utf8(bytes).unwrap();
        assert!(html.contains("Empfohlene Maßnahmen"), "DE HTML actions title missing");
        assert!(html.contains("1 von 1 offenen Funden sind mit einem Update behebbar"), "DE HTML coverage line missing");

        // "ja", "fr" and unknown values → the PDF stays EN (the WinAnsi
        // writer cannot render JA; the JA HTML export is covered below).
        for lang in ["ja", "fr", ""] {
            db.set_setting("ui_lang", &serde_json::json!(lang)).unwrap();
            let (_, bytes, _) = export(&db, "exposure", "pdf", None).unwrap();
            let text = pdf_visible_text(&bytes);
            assert!(text.contains("Recommended actions"), "lang {lang:?} should fall back to EN: {text}");
            assert!(!text.contains("Empfohlene"), "lang {lang:?} must not produce DE text: {text}");
        }

        // The empty-remediation honest state follows the language too.
        let dir = tempfile::tempdir().unwrap();
        let db2 = Db::open(&dir.path().join("trace.db")).unwrap();
        let (_, pdf, _) = export(&db2, "remediation", "pdf", None).unwrap();
        assert!(pdf_visible_text(&pdf).contains("No findings are recorded for this report scope"), "EN empty-state missing");
        db2.set_setting("ui_lang", &serde_json::json!("de")).unwrap();
        let (_, pdf, _) = export(&db2, "remediation", "pdf", None).unwrap();
        assert!(pdf_visible_text(&pdf).contains("keine Findings erfasst"), "DE empty-state missing");
        let (_, html, _) = export(&db2, "remediation", "html", None).unwrap();
        let html = String::from_utf8(html).unwrap();
        assert!(html.contains("Nichts zu beheben."), "DE HTML empty-state title missing");
        assert!(html.contains("keine Findings erfasst"), "DE HTML empty-state body missing");
    }

    /// Konsistenz-Check: PDF and HTML must print the same numbers/texts for
    /// the same data — spot-checked on the seeded report in both languages,
    /// including the Petra#9 fix display.
    #[test]
    fn pdf_html_parity_spot_checks() {
        let (_dir, db) = seed();
        for lang in ["en", "de"] {
            db.set_setting("ui_lang", &serde_json::json!(lang)).unwrap();
            let (_, pdf_bytes, _) = export(&db, "exposure", "pdf", None).unwrap();
            let pdf_text = pdf_visible_text(&pdf_bytes);
            let (_, html_bytes, _) = export(&db, "exposure", "html", None).unwrap();
            let html = String::from_utf8(html_bytes).unwrap();
            let (actions_title, action_line, kev_hint, coverage, fix_probe) = match lang {
                "de" => (
                    "Empfohlene Maßnahmen",
                    "openssl in Report Demo Project auf 3.0.9 aktualisieren",
                    "wird aktiv ausgenutzt (CISA KEV)",
                    "1 von 1 offenen Funden sind mit einem Update behebbar",
                    "Fix 3.0.9",
                ),
                _ => (
                    "Recommended actions",
                    "Update openssl in Report Demo Project to 3.0.9",
                    "actively exploited (CISA KEV)",
                    "1 of 1 open findings can be fixed with an update",
                    "fix 3.0.9",
                ),
            };
            // Same block texts in both human-readable formats.
            for probe in [actions_title, action_line, kev_hint, coverage, fix_probe] {
                assert!(pdf_text.contains(probe), "lang {lang}: PDF missing {probe:?}");
                assert!(html.contains(probe), "lang {lang}: HTML missing {probe:?}");
            }
            // Same KPI numbers for the same data (seeded: one of everything).
            assert!(pdf_text.contains("Projects: 1"), "lang {lang}: PDF KPI missing: {pdf_text}");
            assert!(html.contains("<b>1</b><span>Projects</span>"), "lang {lang}: HTML KPI missing");
            assert!(pdf_text.contains("CISA KEV findings open: 1"), "lang {lang}: PDF KEV KPI missing");
            assert!(html.contains("CISA KEV"), "lang {lang}: HTML must name CISA KEV");
        }
    }

    // ----- JA roadmap: Japanese HTML, documented PDF fallback, fix parity -----

    /// JA-HTML-Spotcheck: with ui_lang=ja the HTML report renders the full
    /// Japanese prose — action block, KEV hint, coverage line, fix display,
    /// section chrome and the honest language note in the footer.
    #[test]
    fn html_report_japanese_spotcheck() {
        let (_dir, db) = seed();
        db.set_setting("ui_lang", &serde_json::json!("ja")).unwrap();
        let (_, bytes, _) = export(&db, "exposure", "html", None).unwrap();
        let html = String::from_utf8(bytes).unwrap();
        assert!(html.contains("<html lang=\"ja\">"), "html lang attribute must be ja");
        assert!(html.contains("推奨アクション"), "JA actions title missing: {html}");
        assert!(html.contains("Report Demo Project の openssl を 3.0.9 にアップデート"), "JA action line missing: {html}");
        assert!(html.contains("積極的に悪用されています（CISA KEV）"), "JA KEV hint missing: {html}");
        assert!(html.contains("1 / 1 件の未解決の検出結果はアップデートで修正可能です"), "JA coverage line missing: {html}");
        assert!(html.contains("修正 3.0.9"), "JA fix prefix missing in the findings table: {html}");
        assert!(html.contains("修正： 3.0.9"), "JA fix label missing in the CVE block: {html}");
        assert!(html.contains("検出結果"), "JA findings chrome missing: {html}");
        assert!(html.contains("プロジェクト"), "JA projects chrome missing: {html}");
        assert!(html.contains("脆弱性分析"), "JA CVE section title missing: {html}");
        assert!(html.contains("Report language: 日本語"), "JA language note missing in the footer: {html}");
        assert!(!html.contains("Recommended actions"), "EN actions title leaked into the JA HTML");
        assert!(!html.contains("Empfohlene"), "DE text leaked into the JA HTML");
    }

    /// JA→PDF-Fallback: the PDF writer is WinAnsi-only, so the PDF of a
    /// Japanese report stays English (documented fallback) and carries an
    /// honest header note — while the HTML export of the same data is JA.
    /// Both documents thus report their language honestly.
    #[test]
    fn pdf_japanese_report_falls_back_to_english_with_notice() {
        let (_dir, db) = seed();
        db.set_setting("ui_lang", &serde_json::json!("ja")).unwrap();
        let (_, bytes, _) = export(&db, "exposure", "pdf", None).unwrap();
        let text = pdf_visible_text(&bytes);
        assert!(text.contains("Japanese PDF not supported — English edition; use the HTML report for Japanese"), "PDF language note missing: {text}");
        assert!(text.contains("Recommended actions"), "PDF must stay EN for JA: {text}");
        assert!(text.contains("Update openssl in Report Demo Project to 3.0.9"), "EN action line missing: {text}");
        assert!(text.contains("1 of 1 open findings can be fixed with an update"), "EN coverage line missing: {text}");
        assert!(!text.contains("推奨"), "Japanese glyphs must not reach the PDF text: {text}");
        // No raw UTF-8 Japanese in the PDF bytes either (that would be
        // mojibake, not a readable fallback).
        assert!(!bytes.windows("推奨".len()).any(|w| w == "推奨".as_bytes()), "UTF-8 Japanese leaked into the PDF bytes");
        // The HTML export of the same data is Japanese and notes its language.
        let (_, html_bytes, _) = export(&db, "exposure", "html", None).unwrap();
        let html = String::from_utf8(html_bytes).unwrap();
        assert!(html.contains("推奨アクション"), "HTML must be JA while the PDF is EN");
        assert!(html.contains("Report language: 日本語"), "HTML language note missing");
        // Empty remediation report: JA HTML explains itself, EN PDF too.
        let dir = tempfile::tempdir().unwrap();
        let db2 = Db::open(&dir.path().join("trace.db")).unwrap();
        db2.set_setting("ui_lang", &serde_json::json!("ja")).unwrap();
        let (_, html, _) = export(&db2, "remediation", "html", None).unwrap();
        let html = String::from_utf8(html).unwrap();
        assert!(html.contains("修復すべき項目はありません。"), "JA empty-state title missing: {html}");
        assert!(html.contains("スキャンを実行してこのレポートを埋めてください"), "JA empty-state body missing: {html}");
        let (_, pdf, _) = export(&db2, "remediation", "pdf", None).unwrap();
        let text = pdf_visible_text(&pdf);
        assert!(text.contains("No findings are recorded for this report scope"), "PDF empty-state must stay EN for JA: {text}");
        assert!(text.contains("Japanese PDF not supported"), "PDF language note missing: {text}");
    }

    /// Fix-version parity (roadmap): the PDF "Vulnerability intelligence"
    /// section prints the same fix versions as the HTML CVE block — same
    /// condition (only when fix references are recorded) and the same
    /// fix_value_display honesty rule (Petra#9): a released version prints
    /// as such, VCS revisions never as raw hashes, an empty list prints no
    /// fix at all. Under JA the label language differs by design (HTML JA,
    /// PDF EN fallback) — the version itself is identical in both exports.
    #[test]
    fn pdf_prints_same_fix_versions_as_html_cve_block() {
        let (_dir, db) = seed();
        // Released version: both exports print the same value.
        let (_, html_bytes, _) = export(&db, "full", "html", None).unwrap();
        let html = String::from_utf8(html_bytes).unwrap();
        let (_, pdf_bytes, _) = export(&db, "full", "pdf", None).unwrap();
        let pdf_text = pdf_visible_text(&pdf_bytes);
        assert!(html.contains("Fix: 3.0.9"), "HTML CVE fix missing: {html}");
        assert!(pdf_text.contains("Fix: 3.0.9"), "PDF intelligence fix missing: {pdf_text}");
        // Hash-only references: both show the honest placeholder, no raw hash.
        {
            let c = db.lock();
            c.execute(
                "UPDATE cves SET fix_versions = '[\"c45d7c49ea75133e52ab22a8e9e13173938e36ff\"]' WHERE id = ?1",
                params![CVE_ID],
            )
            .unwrap();
        }
        let (_, html_bytes, _) = export(&db, "full", "html", None).unwrap();
        let html = String::from_utf8(html_bytes).unwrap();
        let (_, pdf_bytes, _) = export(&db, "full", "pdf", None).unwrap();
        let pdf_text = pdf_visible_text(&pdf_bytes);
        for (format, text) in [("html", html.as_str()), ("pdf", pdf_text.as_str())] {
            assert!(!text.contains("c45d7c49"), "{format}: raw hash leaked: {text}");
            assert!(text.contains("Fix per developer build (not yet released as a version)"), "{format}: EN placeholder missing: {text}");
        }
        // Empty fix list: both exports omit the fix value entirely.
        {
            let c = db.lock();
            c.execute("UPDATE cves SET fix_versions = '[]' WHERE id = ?1", params![CVE_ID]).unwrap();
            c.execute("UPDATE findings SET fix_versions = '[]' WHERE id = ?1", params![FINDING_ID]).unwrap();
        }
        let (_, html_bytes, _) = export(&db, "full", "html", None).unwrap();
        let html = String::from_utf8(html_bytes).unwrap();
        let (_, pdf_bytes, _) = export(&db, "full", "pdf", None).unwrap();
        let pdf_text = pdf_visible_text(&pdf_bytes);
        assert!(!html.contains("Fix: "), "HTML must omit the fix value for an empty list: {html}");
        assert!(!pdf_text.contains("Fix:"), "PDF must omit the fix value for an empty list: {pdf_text}");
        assert!(html.contains("no fix recorded"), "HTML findings table must show the honest 'no fix recorded': {html}");
        assert!(pdf_text.contains("no fix recorded"), "PDF findings row must show the honest 'no fix recorded': {pdf_text}");
        // JA: HTML prints the Japanese label, the PDF its EN fallback label —
        // the fix version itself is parity.
        let (_d2, db2) = seed();
        db2.set_setting("ui_lang", &serde_json::json!("ja")).unwrap();
        let (_, html_bytes, _) = export(&db2, "full", "html", None).unwrap();
        let html = String::from_utf8(html_bytes).unwrap();
        let (_, pdf_bytes, _) = export(&db2, "full", "pdf", None).unwrap();
        let pdf_text = pdf_visible_text(&pdf_bytes);
        assert!(html.contains("修正： 3.0.9"), "JA HTML CVE fix missing: {html}");
        assert!(pdf_text.contains("Fix: 3.0.9"), "JA PDF (EN fallback) CVE fix missing: {pdf_text}");
    }
}
