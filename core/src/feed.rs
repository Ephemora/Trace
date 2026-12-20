//! Feed ingestion, deduplication, asset correlation, notifications and reads.

use crate::db::{json_opt, json_vec, new_id, now, to_json, Db};
use crate::time_util::{format_rfc3339, now_utc};
use time::Duration;
use crate::util::bool_col;
use crate::models::*;
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FEED_COLS: &str = "f.id, f.event_type, f.source, f.source_id, f.source_url, f.cve_id, f.other_id, f.title, f.summary, f.technical_details, f.severity, f.cvss_score, f.epss_score, f.affected_products, f.original_link, f.published_at, f.detected_at, f.read_at, f.payload, f.kev";

pub fn feed_from_row(r: &Row) -> rusqlite::Result<FeedItem> {
    Ok(FeedItem {
        id: r.get(0)?,
        event_type: r.get(1)?,
        source: r.get(2)?,
        source_id: r.get(3)?,
        source_url: r.get(4)?,
        cve_id: r.get(5)?,
        other_id: r.get(6)?,
        title: r.get(7)?,
        summary: r.get(8)?,
        technical_details: r.get(9)?,
        severity: r.get(10)?,
        cvss_score: r.get(11)?,
        epss_score: r.get(12)?,
        affected_products: json_vec(r.get(13)?),
        original_link: r.get(14)?,
        published_at: r.get(15)?,
        detected_at: r.get(16)?,
        read_at: r.get(17)?,
        payload: json_opt(r.get(18)?),
        kev: bool_col(r, 19)?,
        affected_assets: Vec::new(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NewFeedItem {
    pub event_type: String,
    pub source: String,
    pub source_id: String,
    pub source_url: Option<String>,
    pub cve_id: Option<String>,
    pub other_id: Option<String>,
    pub title: String,
    pub summary: String,
    pub technical_details: Option<String>,
    pub severity: Option<String>,
    pub cvss_score: Option<f64>,
    pub epss_score: Option<f64>,
    pub affected_products: Vec<String>,
    pub original_link: Option<String>,
    pub published_at: Option<String>,
    pub payload: Option<Value>,
    pub kev: bool,
}

impl NewFeedItem {
    /// Deterministic unique key so repeated syncs never duplicate an event.
    fn dedup_key(&self) -> String {
        format!("{}:{}:{}", self.event_type, self.source, self.source_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyKind {
    NewCve,
    CveUpdate,
    Exploit,
    Kev,
    Epss,
    Advisory,
    Patch,
    AssetCritical,
    /// Non-critical asset hit (e.g. a `high` finding on a local asset).
    /// Same family as `AssetCritical`, but honestly labelled so that
    /// "Critical asset hit" stays reserved for real criticals (KEV / critical).
    AssetHit,
    Scan,
    System,
}

impl NotifyKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NotifyKind::NewCve => "new_cve",
            NotifyKind::CveUpdate => "cve_update",
            NotifyKind::Exploit => "exploit",
            NotifyKind::Kev => "kev",
            NotifyKind::Epss => "epss",
            NotifyKind::Advisory => "advisory",
            NotifyKind::Patch => "patch",
            NotifyKind::AssetCritical => "asset_critical",
            NotifyKind::AssetHit => "asset_hit",
            NotifyKind::Scan => "scan",
            NotifyKind::System => "system",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct IngestSummary {
    pub inserted: i64,
    pub skipped: i64,
    /// Number of feed items with at least one qualifying asset hit.
    pub asset_hits: i64,
    pub critical_hits: i64,
    /// Actual affected local assets across newly inserted feed items.
    pub affected_assets: i64,
}

/// Insert a feed event. Returns true when it was new.
pub fn insert_feed_item(c: &Connection, item: &NewFeedItem) -> Result<bool> {
    let _ = item.dedup_key();
    let id = new_id();
    let affected = to_json(&item.affected_products);
    let payload = item.payload.as_ref().map(|p| p.to_string());
    let n = c.execute(
        "INSERT OR IGNORE INTO feed_items (id, event_type, source, source_id, source_url, cve_id, other_id, title, summary, technical_details, severity, cvss_score, epss_score, affected_products, original_link, published_at, detected_at, payload, kev)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
        params![
            id, item.event_type, item.source, item.source_id, item.source_url, item.cve_id, item.other_id,
            item.title, item.summary, item.technical_details, item.severity, item.cvss_score, item.epss_score,
            affected, item.original_link, item.published_at, now(), payload, item.kev as i64
        ],
    )?;
    Ok(n > 0)
}

/// Assets currently affected by a CVE / vulnerability id (open or in progress, plus
/// resolved findings that are not yet verified so the user keeps context).
pub fn asset_hits_for_cve(c: &Connection, vuln: &str) -> Result<Vec<AssetHit>> {
    let mut stmt = c.prepare(
        "SELECT f.id, p.id, p.name, f.component_id, comp.name, comp.version, f.status, f.severity, f.engine, f.fix_versions, f.verified_at IS NOT NULL
         FROM findings f JOIN projects p ON p.id = f.project_id JOIN components comp ON comp.id = f.component_id
         WHERE (f.cve_id = ?1 OR f.vuln_id = ?1) AND f.status != 'ignored' ORDER BY f.severity, p.name LIMIT 200",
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
                verified: bool_col(r, 10)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn items_for_vuln(c: &Connection, cve_id: &str, other_id: Option<&str>) -> Vec<AffectedAsset> {
    let mut out = Vec::new();
    if let Ok(hits) = asset_hits_for_cve(c, cve_id) {
        for h in hits {
            out.push(AffectedAsset {
                project_id: Some(h.project_id),
                project_name: h.project_name,
                component: Some(h.component_name),
                version: h.component_version,
                severity: Some(h.severity),
            });
        }
    }
    if let Some(o) = other_id {
        if let Ok(hits) = asset_hits_for_cve(c, o) {
            for h in hits {
                out.push(AffectedAsset {
                    project_id: Some(h.project_id),
                    project_name: h.project_name,
                    component: Some(h.component_name),
                    version: h.component_version,
                    severity: Some(h.severity),
                });
            }
        }
    }
    let mut seen = Vec::new();
    out.retain(|a| {
        let k = format!("{:?}|{:?}|{:?}", a.project_id, a.component, a.version);
        if seen.contains(&k) { false } else { seen.push(k); true }
    });
    out
}

/// Ingest a batch of feed items within one transaction. Performs dedup,
/// asset correlation and (optionally) notification creation via `notify`.
pub fn ingest_batch(db: &Db, items: &[NewFeedItem], min_severity: &str) -> Result<IngestSummary> {
    let mut summary = IngestSummary::default();
    if items.is_empty() {
        return Ok(summary);
    }
    let min_rank = severity_rank(min_severity);
    let cooldown = db.setting_i64("notification_cooldown_minutes", 5);
    let notify_new = db.setting_bool("notify_new_feed_items", true);
    // Same master gate as scan.rs reconcile: ALL asset notifications (here only
    // the asset_critical family) follow `notify_asset_hits`, falling back to
    // the legacy `notify_critical_asset_hits` until the UI writes the new key.
    let notify_asset = db.setting_bool_fallback("notify_asset_hits", "notify_critical_asset_hits", true);
    let min_epss = db.setting_f64("notify_min_epss", 0.1);
    db.tx(|tx| {
        for it in items {
            let inserted = insert_feed_item(tx, it)?;
            if !inserted {
                summary.skipped += 1;
                continue;
            }
            summary.inserted += 1;
            let cve = it.cve_id.clone().or_else(|| it.other_id.clone());
            let assets = if let Some(v) = &cve { items_for_vuln(tx, v, it.other_id.as_deref()) } else { Vec::new() };
            summary.affected_assets += assets.len() as i64;
            let critical_hit = assets.iter().any(|a| severity_rank(a.severity.as_deref().unwrap_or("unknown")) >= min_rank);
            // A *real* critical hit: the feed item itself is critical, or any
            // affected local asset is. Anything below that is an ordinary asset
            // hit (AssetHit family) and must not be labelled asset_critical.
            let real_critical = severity_rank(it.severity.as_deref().unwrap_or("unknown")) >= severity_rank("critical")
                || assets.iter().any(|a| a.severity.as_deref() == Some("critical"));
            if critical_hit {
                summary.asset_hits += 1;
                if real_critical {
                    summary.critical_hits += 1;
                }
            }
            let sev = it.severity.clone().unwrap_or_else(|| "unknown".into());
            // Determine candidate notification
            let mut notif: Option<(String, String, Option<String>)> = None;
            if real_critical && notify_asset && !assets.is_empty() {
                let a = assets.first().unwrap();
                let body = format!(
                    "{} affects {} in {}{}",
                    cve.as_deref().unwrap_or("Vulnerability"),
                    a.component.as_deref().unwrap_or("a component"),
                    a.project_name,
                    a.version.as_ref().map(|v| format!(" ({v})")).unwrap_or_default()
                );
                let link = format!("/cves/{}", cve.clone().unwrap_or_default());
                notif = Some((NotifyKind::AssetCritical.as_str().into(), body, Some(link)));
            } else if notify_new && !assets.is_empty() {
                // Global feed notifications only for items that touch local assets
                // (avoids notification floods on NVD / OSV backfills).
                let kind = match it.event_type.as_str() {
                    "new_cve" => NotifyKind::NewCve,
                    "cve_update" => NotifyKind::CveUpdate,
                    "exploit" => NotifyKind::Exploit,
                    "kev" => NotifyKind::Kev,
                    "epss" | "epss_high" => NotifyKind::Epss,
                    "advisory" | "vendor_advisory" => NotifyKind::Advisory,
                    "patch" => NotifyKind::Patch,
                    _ => NotifyKind::NewCve,
                };
                let et = it.event_type.to_lowercase();
                let is_exploit = et.contains("exploit") || et == "kev" || it.kev;
                let is_epss = et == "epss" || et == "epss_high";
                let passes = if is_exploit {
                    true
                } else if is_epss {
                    it.epss_score.unwrap_or(0.0) >= min_epss
                } else {
                    severity_rank(&sev) >= severity_rank("high")
                };
                if passes {
                    let link = cve.as_ref().map(|v| format!("/cves/{v}"));
                    notif = Some((kind.as_str().into(), it.title.clone(), link));
                }
            }
            if let Some((kind, body, link)) = notif {
                // Cooldown: no repeated notification for the same CVE + kind within N minutes.
                let recent: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM notifications WHERE kind = ?1 AND cve_id = ?2 AND created_at > ?3",
                    params![kind, cve, format_rfc3339(now_utc() - Duration::minutes(cooldown.max(1)))],
                    |r| r.get(0),
                )?;
                if recent == 0 {
                    let item_id: Option<String> = tx.query_row("SELECT id FROM feed_items WHERE event_type = ?1 AND source = ?2 AND source_id = ?3", params![it.event_type, it.source, it.source_id], |r| r.get(0)).ok();
                let link = item_id.map(|id| format!("/feed?item={id}")).or(link);
                    let first_asset = assets.first();
                    let fields = NotificationFields {
                        project_id: first_asset.and_then(|a| a.project_id.clone()),
                        project_name: first_asset.map(|a| a.project_name.clone()),
                        engine: Some(it.source.clone()),
                        vuln_id: it.other_id.clone().or_else(|| it.cve_id.clone()),
                        counts: Some(serde_json::json!({
                            "feed_items": summary.inserted,
                            "skipped": summary.skipped,
                            "affected_assets": assets.len() as i64,
                            "asset_hits": summary.asset_hits,
                            "critical_hits": summary.critical_hits,
                        })),
                        ok: Some(true),
                    };
                    let counts = fields.counts.as_ref().map(|v| v.to_string());
                    let ok = fields.ok.map(|v| v as i64);
                    tx.execute(
                        "INSERT INTO notifications (kind, title, body, link, severity, cve_id, created_at, project_id, project_name, engine, vuln_id, counts, ok) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                        params![kind, it.title, body, link, sev, cve, now(), fields.project_id, fields.project_name, fields.engine, fields.vuln_id, counts, ok],
                    )?;
                }
            }
        }
        Ok(())
    })?;
    if summary.inserted > 0 {
        crate::tray::refresh_status_light(db);
    }
    Ok(summary)
}

/// Background correlation: once a scan creates findings for a CVE we already know,
/// attach affected assets to existing (unread) feed items that mention it.
pub fn attach_assets_to_existing_feed(tx: &Connection, cve_id: &str) -> Result<()> {
    let assets = items_for_vuln(tx, cve_id, None);
    let mut stmt = tx.prepare("SELECT id, payload FROM feed_items WHERE (cve_id = ?1) ORDER BY detected_at DESC LIMIT 50")?;
    let rows = stmt
        .query_map(params![cve_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, payload) in rows {
        let mut p: Value = payload.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Object(Default::default()));
        if !p.is_object() { p = Value::Object(Default::default()); }
        p["affected_assets"] = Value::Array(assets.iter().map(|a| Value::Object([
            ("project_id".into(), Value::String(a.project_id.clone().unwrap_or_default())),
            ("project_name".into(), Value::String(a.project_name.clone())),
            ("component".into(), Value::String(a.component.clone().unwrap_or_default())),
            ("version".into(), Value::String(a.version.clone().unwrap_or_default())),
            ("severity".into(), Value::String(a.severity.clone().unwrap_or_default())),
        ].into_iter().collect())).collect());
        tx.execute("UPDATE feed_items SET payload = ?2 WHERE id = ?1", params![id, p.to_string()])?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FeedQuery {
    /// `kind` is the documented API parameter name (docs/API.md); `event_type`
    /// is the internal field name — both are accepted.
    #[serde(alias = "kind")]
    pub event_type: Option<String>,
    pub source: Option<String>,
    pub severity: Option<String>,
    pub product: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub q: Option<String>,
    pub unread: Option<bool>,
    /// `affected` is the documented API parameter name (docs/API.md); both
    /// spellings are accepted.
    #[serde(alias = "affected")]
    pub affected_only: Option<bool>,
    /// Exclude registry/version-update noise in SQL, before pagination and counts.
    #[serde(alias = "hide_patches")]
    pub hide_patch_updates: Option<bool>,
    pub cve_id: Option<String>,
    /// Restrict feed items and their affected-asset projection to one project.
    /// The project must have a non-ignored finding correlated to the feed item.
    pub project_id: Option<String>,
    pub page: Option<i64>,
    pub per_page: Option<i64>,
    pub sort: Option<String>,
}

/// Map a UI source ID (src/pages/Feed.tsx sends `?source={s.id}`, the ids of
/// the `sources` table) to the display name(s) the writers store in
/// `feed_items.source`. One UI id can fan out to several stored names:
/// exploit_intel writes both "CISA VEX" and "Exploit Intelligence".
/// Unknown ids pass through unchanged so the SQL comparison (case-insensitive)
/// matches nothing instead of everything.
pub fn source_display_names(id: &str) -> Vec<String> {
    match id {
        "nvd" => vec!["NVD".into()],
        "cisa_kev" => vec!["CISA".into()],
        "epss" => vec!["EPSS".into()],
        "osv" => vec!["OSV".into()],
        // Canonical writer value plus the legacy display name used by older rows.
        "github_advisories" => vec!["GitHub Advisories".into(), "GitHub".into()],
        "nvd_keyword" => vec!["Vendor Advisory".into()],
        "exploit_intel" => vec!["CISA VEX".into(), "Exploit Intelligence".into()],
        "patch_updates" => vec!["Patch Updates".into()],
        other => vec![other.to_string()],
    }
}

fn query_where(q: &FeedQuery) -> (String, Vec<crate::db::SqlVal>) {
    let mut w: Vec<String> = Vec::new();
    let mut args: Vec<crate::db::SqlVal> = Vec::new();
    let multi = |v: &Option<String>| -> Vec<String> {
        v.as_ref().map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty() && x != "all").collect()).unwrap_or_default()
    };
    let types = multi(&q.event_type);
    if !types.is_empty() {
        w.push(format!("f.event_type IN ({})", vec!["?"; types.len()].join(",")));
        args.extend(types.into_iter().map(crate::db::SqlVal::S));
    }
    if q.hide_patch_updates == Some(true) {
        w.push("f.event_type NOT IN ('patch', 'patch_update')".into());
    }
    let sources = multi(&q.source);
    if !sources.is_empty() {
        // The UI sends source IDs but feed_items.source stores display names —
        // map ids to names first and compare case-insensitively so hand-typed
        // names (or a future stored-name change) still match.
        let names: Vec<String> = sources.iter().flat_map(|s| source_display_names(s)).collect();
        w.push(format!("LOWER(f.source) IN ({})", vec!["LOWER(?)"; names.len()].join(",")));
        args.extend(names.into_iter().map(|n| crate::db::SqlVal::S(n.to_lowercase())));
    }
    let sevs = multi(&q.severity);
    if !sevs.is_empty() {
        w.push(format!("f.severity IN ({})", vec!["?"; sevs.len()].join(",")));
        args.extend(sevs.into_iter().map(crate::db::SqlVal::S));
    }
    if let Some(p) = q.product.as_ref().filter(|p| !p.trim().is_empty()) {
        w.push("f.affected_products LIKE ?".into());
        args.push(crate::db::SqlVal::S(format!("%{}%", p.trim())));
    }
    if let Some(s) = q.since.as_ref().filter(|s| !s.is_empty()) {
        w.push("COALESCE(f.published_at, f.detected_at) >= ?".into());
        args.push(crate::db::SqlVal::S(s.clone()));
    }
    if let Some(s) = q.until.as_ref().filter(|s| !s.is_empty()) {
        w.push("COALESCE(f.published_at, f.detected_at) <= ?".into());
        args.push(crate::db::SqlVal::S(s.clone()));
    }
    if let Some(s) = q.q.as_ref().filter(|s| !s.trim().is_empty()) {
        let like = format!("%{}%", s.trim());
        // Ravi#10 backend: the free-text search also matches package and
        // component names. The feed item ↔ affected packages link is cleanly
        // queryable two ways: the local findings→components join (the CVE was
        // found on a local component) and the CVE catalogue's
        // `affected_products` (CVE→affected packages).
        w.push("(f.title LIKE ? OR f.summary LIKE ? OR f.technical_details LIKE ? OR f.cve_id LIKE ? OR f.other_id LIKE ? OR f.affected_products LIKE ?\
                OR EXISTS (SELECT 1 FROM findings fd JOIN components cp ON cp.id = fd.component_id WHERE (fd.cve_id = f.cve_id OR fd.vuln_id = f.cve_id OR fd.vuln_id = f.other_id) AND cp.name LIKE ?)\
                OR EXISTS (SELECT 1 FROM cves cv WHERE cv.id = f.cve_id AND cv.affected_products LIKE ?))".into());
        for _ in 0..8 { args.push(crate::db::SqlVal::S(like.clone())); }
    }
    if q.unread == Some(true) { w.push("f.read_at IS NULL".into()); }
    if q.affected_only == Some(true) { w.push("(SELECT COUNT(*) FROM findings fd WHERE (fd.cve_id = f.cve_id OR fd.vuln_id = f.cve_id OR fd.vuln_id = f.other_id) AND fd.status != 'ignored') > 0".into()); }
    if let Some(c) = q.cve_id.as_ref() { w.push("(f.cve_id = ? OR f.other_id = ?)".into()); args.push(crate::db::SqlVal::S(c.clone())); args.push(crate::db::SqlVal::S(c.clone())); }
    if let Some(pid) = q.project_id.as_ref().filter(|p| !p.trim().is_empty()) {
        // Match the same CVE/other-ID correlation used by items_for_vuln,
        // but only for findings belonging to the requested project.
        w.push("EXISTS (SELECT 1 FROM findings fp WHERE fp.project_id = ? AND fp.status != 'ignored' AND (fp.cve_id = f.cve_id OR fp.vuln_id = f.cve_id OR fp.cve_id = f.other_id OR fp.vuln_id = f.other_id))".into());
        args.push(crate::db::SqlVal::S(pid.clone()));
    }
    (if w.is_empty() { String::new() } else { format!("WHERE {}", w.join(" AND ")) }, args)
}

pub fn list_feed(db: &Db, q: &FeedQuery) -> Result<(Vec<FeedItem>, i64)> {
    let project_id = q.project_id.as_deref().filter(|p| !p.trim().is_empty()).map(str::to_string);
    if let Some(pid) = project_id.as_deref() {
        if crate::projects::get_project(db, pid)?.is_none() {
            return Err(anyhow::anyhow!("project not found: {pid}"));
        }
    }
    let c = db.lock();
    let (w, mut args) = query_where(q);
    let total: i64 = {
        let sql = format!("SELECT COUNT(*) FROM feed_items f {w}");
        c.query_row(&sql, rusqlite::params_from_iter(args.iter()), |r| r.get(0))?
    };
    let order = match q.sort.as_deref() {
        Some("published") => "ORDER BY COALESCE(f.published_at, f.detected_at) DESC, f.detected_at DESC",
        Some("severity") => "ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, COALESCE(f.published_at, f.detected_at) DESC",
        Some("published_asc") => "ORDER BY COALESCE(f.published_at, f.detected_at) ASC",
        _ => "ORDER BY f.detected_at DESC, f.id DESC",
    };
    let per_page = q.per_page.unwrap_or(40).clamp(1, 200);
    let page = q.page.unwrap_or(1).max(1);
    let sql = format!("SELECT {FEED_COLS} FROM feed_items f {w} {order} LIMIT ? OFFSET ?");
    args.push(crate::db::SqlVal::I(per_page));
    let offset = (page - 1).checked_mul(per_page).unwrap_or(i64::MAX);
    args.push(crate::db::SqlVal::I(offset));
    let mut stmt = c.prepare(&sql)?;
    let mut items = stmt.query_map(rusqlite::params_from_iter(args.iter()), feed_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    for it in &mut items {
        it.affected_assets = it
            .payload
            .as_ref()
            .and_then(|p| p.get("affected_assets"))
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
    }
    // Fresh correlation on the fly for items created before findings existed
    for it in &mut items {
        if it.affected_assets.is_empty() {
            if let Some(v) = it.cve_id.as_ref().or(it.other_id.as_ref()) {
                it.affected_assets = items_for_vuln(&c, v, it.other_id.as_deref());
            }
        }
    }
    if let Some(pid) = project_id.as_deref() {
        // Payloads are persisted JSON and may contain assets from other
        // projects. Recompute and overwrite the projection for scoped reads;
        // never expose the cached cross-project asset list.
        for it in &mut items {
            let correlation = it.cve_id.clone().or_else(|| it.other_id.clone());
            let other_id = it.other_id.clone();
            let assets = correlation
                .as_deref()
                .map(|v| items_for_vuln(&c, v, other_id.as_deref()))
                .unwrap_or_default();
            it.affected_assets = assets
                .into_iter()
                .filter(|a| a.project_id.as_deref() == Some(pid))
                .collect();
            let projected = serde_json::to_value(&it.affected_assets).unwrap_or(Value::Array(Vec::new()));
            if let Some(payload) = it.payload.as_mut() {
                if let Some(object) = payload.as_object_mut() {
                    object.insert("affected_assets".into(), projected);
                } else {
                    *payload = serde_json::json!({ "affected_assets": projected });
                }
            }
        }
    }
    Ok((items, total))
}

pub fn get_feed_item(db: &Db, id: &str) -> Result<Option<FeedItem>> {
    let c = db.lock();
    let sql = format!("SELECT {FEED_COLS} FROM feed_items f WHERE f.id = ?1");
    let item = c.query_row(&sql, params![id], feed_from_row).optional()?;
    Ok(item)
}

pub fn mark_feed_item_read(db: &Db, id: &str) -> Result<bool> {
    let c = db.lock();
    let updated = c.execute("UPDATE feed_items SET read_at = COALESCE(read_at, ?2) WHERE id = ?1", params![id, now()])?;
    Ok(updated > 0)
}

pub fn mark_all_feed_read(db: &Db, filter_cve: Option<&str>) -> Result<usize> {
    let c = db.lock();
    let n = if let Some(cve) = filter_cve {
        c.execute("UPDATE feed_items SET read_at = ?2 WHERE cve_id = ?1 AND read_at IS NULL", params![cve, now()])?
    } else {
        c.execute("UPDATE feed_items SET read_at = ?1 WHERE read_at IS NULL", params![now()])?
    };
    Ok(n)
}

pub fn delete_feed_item(db: &Db, id: &str) -> Result<bool> {
    let c = db.lock();
    let deleted = c.execute("DELETE FROM feed_items WHERE id = ?1", params![id])?;
    Ok(deleted > 0)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct FeedStats {
    pub total: i64,
    pub unread: i64,
    pub affected_unread: i64,
    pub critical_affected_unread: i64,
    pub by_type: Vec<(String, i64)>,
    pub by_source: Vec<(String, i64)>,
}

pub fn feed_stats(db: &Db) -> Result<FeedStats> {
    let c = db.lock();
    let mut s = FeedStats::default();
    s.total = c.query_row("SELECT COUNT(*) FROM feed_items", [], |r| r.get(0))?;
    s.unread = c.query_row("SELECT COUNT(*) FROM feed_items WHERE read_at IS NULL", [], |r| r.get(0))?;
    // Unread items that affect at least one asset in this installation
    let mut stmt = c.prepare(
        "SELECT f.event_type, f.cve_id, f.other_id, f.severity FROM feed_items f WHERE f.read_at IS NULL",
    )?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, Option<String>>(2)?, r.get::<_, Option<String>>(3)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut crit_sql = c.prepare("SELECT COUNT(*) FROM findings WHERE (cve_id = ?1 OR vuln_id = ?1 OR vuln_id = ?2) AND status IN ('open','in_progress') AND severity = 'critical'")?;
    for (ety, cve, other, _sev) in rows {
        let vuln = cve.clone().or_else(|| other.clone());
        let Some(v) = vuln else { continue };
        let hits: i64 = c.query_row(
            "SELECT COUNT(*) FROM findings WHERE (cve_id = ?1 OR vuln_id = ?1 OR (vuln_id = ?2 AND ?2 IS NOT NULL)) AND status != 'ignored'",
            params![cve, other],
            |r| r.get(0),
        )?;
        if hits > 0 {
            s.affected_unread += 1;
            let crit: i64 = crit_sql.query_row(params![v, other], |r| r.get(0))?;
            if crit > 0 || ety == "exploit" || ety == "kev" {
                s.critical_affected_unread += 1;
            }
        }
    }
    s.by_type = c
        .prepare("SELECT event_type, COUNT(*) FROM feed_items GROUP BY event_type ORDER BY COUNT(*) DESC")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    s.by_source = c
        .prepare("SELECT source, COUNT(*) FROM feed_items GROUP BY source ORDER BY COUNT(*) DESC")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(s)
}

pub fn list_notifications(db: &Db, unread_only: bool, limit: i64) -> Result<Vec<Notification>> {
    let c = db.lock();
    const COLS: &str = "id, kind, title, body, link, severity, cve_id, created_at, read_at, project_id, project_name, engine, vuln_id, counts, ok";
    let sql = if unread_only {
        format!("SELECT {COLS} FROM notifications WHERE read_at IS NULL ORDER BY id DESC LIMIT ?1")
    } else {
        format!("SELECT {COLS} FROM notifications ORDER BY id DESC LIMIT ?1")
    };
    let rows = c
        .prepare(&sql)?
        .query_map(params![limit], |r| {
            Ok(Notification {
                id: r.get(0)?, kind: r.get(1)?, title: r.get(2)?, body: r.get(3)?, link: r.get(4)?, severity: r.get(5)?,
                cve_id: r.get(6)?, created_at: r.get(7)?, read_at: r.get(8)?,
                project_id: r.get(9)?, project_name: r.get(10)?, engine: r.get(11)?, vuln_id: r.get(12)?,
                counts: json_opt(r.get(13)?), ok: r.get::<_, Option<i64>>(14)?.map(|v| v != 0),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Unread notifications strictly newer than a durable high-water mark.
/// Returned oldest-first so a desktop shell can show each item once and persist
/// the last successfully handled id without replaying history after restart.
pub fn list_notifications_after(db: &Db, after_id: i64, limit: i64) -> Result<Vec<Notification>> {
    let c = db.lock();
    const COLS: &str = "id, kind, title, body, link, severity, cve_id, created_at, read_at, project_id, project_name, engine, vuln_id, counts, ok";
    let rows = c
        .prepare(&format!("SELECT {COLS} FROM notifications WHERE read_at IS NULL AND id > ?1 ORDER BY id ASC LIMIT ?2"))?
        .query_map(params![after_id, limit], |r| {
            Ok(Notification {
                id: r.get(0)?, kind: r.get(1)?, title: r.get(2)?, body: r.get(3)?, link: r.get(4)?, severity: r.get(5)?,
                cve_id: r.get(6)?, created_at: r.get(7)?, read_at: r.get(8)?,
                project_id: r.get(9)?, project_name: r.get(10)?, engine: r.get(11)?, vuln_id: r.get(12)?,
                counts: json_opt(r.get(13)?), ok: r.get::<_, Option<i64>>(14)?.map(|v| v != 0),
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub const NOTIFICATION_HIGH_WATER_SETTING: &str = "native_notification_high_water_mark";

fn notification_from_row(r: &Row) -> rusqlite::Result<Notification> {
    Ok(Notification {
        id: r.get(0)?, kind: r.get(1)?, title: r.get(2)?, body: r.get(3)?, link: r.get(4)?, severity: r.get(5)?,
        cve_id: r.get(6)?, created_at: r.get(7)?, read_at: r.get(8)?,
        project_id: r.get(9)?, project_name: r.get(10)?, engine: r.get(11)?, vuln_id: r.get(12)?,
        counts: json_opt(r.get(13)?), ok: r.get::<_, Option<i64>>(14)?.map(|v| v != 0),
    })
}

fn read_cursor_tx(tx: &rusqlite::Transaction<'_>) -> Result<Option<i64>> {
    let raw: Option<String> = tx.query_row(
        "SELECT value FROM settings WHERE key = ?1",
        params![NOTIFICATION_HIGH_WATER_SETTING],
        |r| r.get(0),
    ).optional()?;
    let Some(raw) = raw else { return Ok(None) };
    let value: Value = serde_json::from_str(&raw)?;
    let id = value.as_i64().or_else(|| value.as_str().and_then(|s| s.parse::<i64>().ok()))
        .ok_or_else(|| anyhow::anyhow!("invalid notification high-water mark"))?;
    if id < 0 { return Err(anyhow::anyhow!("invalid notification high-water mark")); }
    Ok(Some(id))
}

fn write_cursor_tx(tx: &rusqlite::Transaction<'_>, id: i64) -> Result<()> {
    if id < 0 { return Err(anyhow::anyhow!("cannot persist a negative notification cursor")); }
    tx.execute(
        "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![NOTIFICATION_HIGH_WATER_SETTING, id.to_string()],
    )?;
    Ok(())
}

/// Checked durable cursor access for native/front-end integrations. A missing
/// cursor is zero, never `MAX(id)`, so existing unread history is not absorbed.
pub fn notification_high_water_mark(db: &Db) -> Result<i64> {
    let c = db.lock();
    let raw: Option<String> = c.query_row(
        "SELECT value FROM settings WHERE key = ?1",
        params![NOTIFICATION_HIGH_WATER_SETTING],
        |r| r.get(0),
    ).optional()?;
    let Some(raw) = raw else { return Ok(0) };
    let value: Value = serde_json::from_str(&raw)?;
    let id = value.as_i64().or_else(|| value.as_str().and_then(|s| s.parse::<i64>().ok()))
        .ok_or_else(|| anyhow::anyhow!("invalid notification high-water mark"))?;
    if id < 0 { return Err(anyhow::anyhow!("invalid notification high-water mark")); }
    Ok(id)
}

/// Deliver pending notifications oldest-first with a durable, multi-instance-
/// safe high-water mark. Each item gets its own Immediate transaction; the
/// callback runs before commit, so a DB or callback error leaves that item and
/// all later items pending. The callback must not call back into the same DB.
pub fn dispatch_notifications<F>(db: &Db, max_items: usize, mut show: F) -> Result<usize>
where
    F: FnMut(&Notification) -> Result<(), String>,
{
    const COLS: &str = "id, kind, title, body, link, severity, cve_id, created_at, read_at, project_id, project_name, engine, vuln_id, counts, ok";
    let mut shown = 0;
    for _ in 0..max_items.min(100) {
        let mut connection = db.lock();
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = read_cursor_tx(&tx)?;
        let cursor = existing.unwrap_or(0);
        if existing.is_none() { write_cursor_tx(&tx, cursor)?; }
        let notification = tx.query_row(
            &format!("SELECT {COLS} FROM notifications WHERE id > ?1 ORDER BY id ASC LIMIT 1"),
            params![cursor],
            notification_from_row,
        ).optional()?;
        let Some(notification) = notification else {
            tx.commit()?;
            break;
        };
        if notification.read_at.is_none() {
            show(&notification).map_err(|e| anyhow::anyhow!("native notification {} failed: {e}", notification.id))?;
        }
        write_cursor_tx(&tx, notification.id)?;
        tx.commit()?;
        if notification.read_at.is_none() { shown += 1; }
    }
    Ok(shown)
}

pub fn mark_notification_read(db: &Db, id: i64) -> Result<bool> {
    let c = db.lock();
    let updated = c.execute("UPDATE notifications SET read_at = COALESCE(read_at, ?2) WHERE id = ?1", params![id, now()])?;
    Ok(updated > 0)
}

pub fn mark_notification_unread(db: &Db, id: i64) -> Result<bool> {
    let c = db.lock();
    let updated = c.execute("UPDATE notifications SET read_at = NULL WHERE id = ?1", params![id])?;
    Ok(updated > 0)
}

pub fn mark_all_notifications_read(db: &Db) -> Result<usize> {
    let c = db.lock();
    let updated = c.execute("UPDATE notifications SET read_at = ?1 WHERE read_at IS NULL", params![now()])?;
    Ok(updated)
}

pub fn delete_notification(db: &Db, id: i64) -> Result<bool> {
    let c = db.lock();
    let deleted = c.execute("DELETE FROM notifications WHERE id = ?1", params![id])?;
    Ok(deleted > 0)
}

/// Structured context emitted alongside the legacy notification text. The
/// existing `push_notification` wrapper remains source-compatible for callers
/// that do not have this context; new emitters should use this value.
#[derive(Debug, Clone, Default)]
pub struct NotificationFields {
    pub project_id: Option<String>,
    pub project_name: Option<String>,
    pub engine: Option<String>,
    pub vuln_id: Option<String>,
    pub counts: Option<Value>,
    pub ok: Option<bool>,
}

pub fn push_notification_structured(
    db: &Db,
    kind: NotifyKind,
    title: &str,
    body: &str,
    link: Option<&str>,
    severity: Option<&str>,
    cve_id: Option<&str>,
    fields: &NotificationFields,
) -> Result<i64> {
    let c = db.lock();
    let counts = fields.counts.as_ref().map(|v| v.to_string());
    let ok = fields.ok.map(|v| v as i64);
    c.execute(
        "INSERT INTO notifications (kind, title, body, link, severity, cve_id, created_at, project_id, project_name, engine, vuln_id, counts, ok) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        params![kind.as_str(), title, body, link, severity, cve_id, now(), fields.project_id, fields.project_name, fields.engine, fields.vuln_id, counts, ok],
    )?;
    Ok(c.last_insert_rowid())
}

/// Backwards-compatible legacy emitter. It writes the same composed text as
/// before and leaves the new structured columns NULL.
pub fn push_notification(db: &Db, kind: NotifyKind, title: &str, body: &str, link: Option<&str>, severity: Option<&str>, cve_id: Option<&str>) -> Result<i64> {
    push_notification_structured(db, kind, title, body, link, severity, cve_id, &NotificationFields::default())
}

pub fn unread_notification_count(db: &Db) -> Result<i64> {
    let c = db.lock();
    Ok(c.query_row("SELECT COUNT(*) FROM notifications WHERE read_at IS NULL", [], |r| r.get(0))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use rusqlite::params;

    fn test_db() -> (tempfile::TempDir, Db) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("trace.db")).unwrap();
        (dir, db)
    }

    fn add_finding(db: &Db, cve: &str, severity: &str) {
        let c = db.lock();
        let ts = now();
        let pid = new_id();
        let cid = new_id();
        let fid = new_id();
        c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)", params![pid, "Demo", ts, ts]).unwrap();
        c.execute(
            "INSERT INTO components (id, project_id, name, version, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![cid, pid, "openssl", "3.0.0", ts, ts],
        )
        .unwrap();
        c.execute(
            "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, first_seen, last_seen, status_changed_at) VALUES (?1, ?2, ?3, ?4, ?5, 'osv', ?6, 'open', ?7, ?8, ?9)",
            params![fid, pid, cid, cve, cve, severity, ts, ts, ts],
        )
        .unwrap();
    }

    fn feed_count(db: &Db) -> i64 {
        db.lock().query_row("SELECT COUNT(*) FROM feed_items", [], |r| r.get(0)).unwrap()
    }

    fn notification_kinds(db: &Db) -> Vec<String> {
        list_notifications(db, false, 100).unwrap().into_iter().map(|n| n.kind).collect()
    }

    fn item(event_type: &str, cve: &str, severity: Option<&str>, epss: Option<f64>) -> NewFeedItem {
        NewFeedItem {
            event_type: event_type.into(),
            source: "test".into(),
            source_id: format!("{event_type}:{cve}:{}", new_id()),
            cve_id: Some(cve.into()),
            title: format!("{cve} {event_type}"),
            summary: "test".into(),
            severity: severity.map(|s| s.into()),
            epss_score: epss,
            ..Default::default()
        }
    }

    #[test]
    fn structured_notification_round_trip_keeps_legacy_text() {
        let (_dir, db) = test_db();
        let fields = NotificationFields {
            project_id: Some("p1".into()),
            project_name: Some("Demo".into()),
            engine: Some("osv-scanner".into()),
            vuln_id: Some("GHSA-1".into()),
            counts: Some(serde_json::json!({"findings": 2, "new": 1})),
            ok: Some(false),
        };
        let id = push_notification_structured(
            &db, NotifyKind::Scan, "legacy title", "legacy body", None, Some("high"),
            Some("CVE-2026-1"), &fields,
        ).unwrap();
        let rows = list_notifications(&db, false, 10).unwrap();
        let n = rows.iter().find(|n| n.id == id).unwrap();
        assert_eq!(n.title, "legacy title");
        assert_eq!(n.body, "legacy body");
        assert_eq!(n.project_name.as_deref(), Some("Demo"));
        assert_eq!(n.engine.as_deref(), Some("osv-scanner"));
        assert_eq!(n.vuln_id.as_deref(), Some("GHSA-1"));
        assert_eq!(n.cve_id.as_deref(), Some("CVE-2026-1"));
        assert_eq!(n.counts.as_ref().unwrap()["findings"], 2);
        assert_eq!(n.ok, Some(false));
    }

    #[test]
    fn patch_hiding_is_applied_before_feed_pagination_and_counts() {
        let (_dir, db) = test_db();
        ingest_batch(&db, &[
            item("patch", "CVE-PATCH", Some("high"), None),
            item("new_cve", "CVE-NEW", Some("high"), None),
        ], "high").unwrap();
        let query = FeedQuery { hide_patch_updates: Some(true), page: Some(1), per_page: Some(1), ..Default::default() };
        let (items, total) = list_feed(&db, &query).unwrap();
        assert_eq!(total, 1);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].event_type, "new_cve");
        let (_, total_second_page) = list_feed(&db, &FeedQuery { page: Some(2), ..query }).unwrap();
        assert_eq!(total_second_page, 1);
        let (empty, _) = list_feed(&db, &FeedQuery { page: Some(i64::MAX), per_page: Some(200), ..Default::default() }).unwrap();
        assert!(empty.is_empty(), "extreme page values must not overflow the offset");
    }

    #[test]
    fn notifications_after_uses_a_strict_persistent_cursor() {
        let (_dir, db) = test_db();
        let first = push_notification(&db, NotifyKind::Scan, "first", "one", None, None, None).unwrap();
        let second = push_notification(&db, NotifyKind::Scan, "second", "two", None, None, None).unwrap();
        let third = push_notification(&db, NotifyKind::Scan, "third", "three", None, None, None).unwrap();
        mark_notification_read(&db, second).unwrap();

        let visible = list_notifications_after(&db, 0, 10).unwrap();
        assert_eq!(visible.iter().map(|n| n.id).collect::<Vec<_>>(), vec![first, third]);
        let newer = list_notifications_after(&db, first, 10).unwrap();
        assert_eq!(newer.iter().map(|n| n.id).collect::<Vec<_>>(), vec![third]);
        assert!(list_notifications_after(&db, third, 10).unwrap().is_empty());
    }

    #[test]
    fn dispatch_notifications_preserves_cursor_on_show_failure() {
        let (_dir, db) = test_db();
        let first = push_notification(&db, NotifyKind::Scan, "first", "one", None, None, None).unwrap();
        let second = push_notification(&db, NotifyKind::Scan, "second", "two", None, None, None).unwrap();
        let mut attempts = Vec::new();
        let error = dispatch_notifications(&db, 10, |n| {
            attempts.push(n.id);
            if n.id == second { Err("simulated OS failure".into()) } else { Ok(()) }
        }).unwrap_err();
        assert!(error.to_string().contains("simulated OS failure"));
        assert_eq!(attempts, vec![first, second]);
        assert_eq!(notification_high_water_mark(&db).unwrap(), first);

        let mut retried = Vec::new();
        dispatch_notifications(&db, 10, |n| {
            retried.push(n.id);
            Ok(())
        }).unwrap();
        assert_eq!(retried, vec![second]);
        assert_eq!(notification_high_water_mark(&db).unwrap(), second);
    }

    #[test]
    fn dispatch_notifications_serializes_two_db_instances() {
        let (dir, first_db) = test_db();
        let first = push_notification(&first_db, NotifyKind::Scan, "first", "one", None, None, None).unwrap();
        let second = push_notification(&first_db, NotifyKind::Scan, "second", "two", None, None, None).unwrap();
        let second_db = Db::open(&dir.path().join("trace.db")).unwrap();
        let mut seen = Vec::new();
        dispatch_notifications(&first_db, 1, |n| { seen.push(n.id); Ok(()) }).unwrap();
        dispatch_notifications(&second_db, 1, |n| { seen.push(n.id); Ok(()) }).unwrap();
        assert_eq!(seen, vec![first, second]);
        assert_eq!(notification_high_water_mark(&second_db).unwrap(), second);
    }

    #[test]
    fn malformed_notification_cursor_is_an_error_not_zero() {
        let (_dir, db) = test_db();
        db.set_setting(NOTIFICATION_HIGH_WATER_SETTING, &Value::String("not-a-number".into())).unwrap();
        assert!(notification_high_water_mark(&db).is_err());
        assert!(dispatch_notifications(&db, 1, |_| Ok(())).is_err());
    }

    #[test]
    fn ingest_summary_counts_assets_separately_from_feed_items() {
        let (_dir, db) = test_db();
        add_finding(&db, "CVE-2026-3999", "high");
        add_finding(&db, "CVE-2026-3999", "high");
        let summary = ingest_batch(&db, &[item("new_cve", "CVE-2026-3999", Some("high"), None)], "high").unwrap();
        assert_eq!(summary.inserted, 1);
        assert_eq!(summary.asset_hits, 1, "one feed item with qualifying assets");
        assert_eq!(summary.affected_assets, 2, "two distinct local assets, not one per feed item");
    }

    #[test]
    fn new_cve_without_local_assets_creates_no_notification_but_stays_in_feed() {
        let (_dir, db) = test_db();
        let it = item("new_cve", "CVE-2026-1001", Some("critical"), None);
        let summary = ingest_batch(&db, &[it], "high").unwrap();
        assert_eq!(summary.inserted, 1);
        assert_eq!(feed_count(&db), 1);
        assert!(notification_kinds(&db).is_empty());
    }

    #[test]
    fn epss_event_respects_threshold_and_local_assets() {
        let (_dir, db) = test_db();
        // Default notify_min_epss is 0.1.
        add_finding(&db, "CVE-2026-2001", "high");
        let below = item("epss", "CVE-2026-2001", Some("medium"), Some(0.05));
        let summary = ingest_batch(&db, &[below], "critical").unwrap();
        assert_eq!(summary.inserted, 1);
        assert!(notification_kinds(&db).is_empty(), "below threshold must not notify");

        // Above threshold but no local asset: feed only.
        let no_asset = item("epss", "CVE-2026-2002", Some("medium"), Some(0.9));
        ingest_batch(&db, &[no_asset], "critical").unwrap();
        assert!(notification_kinds(&db).is_empty(), "no local asset must not notify");

        // Above threshold with local asset: notification.
        let with_asset = item("epss", "CVE-2026-2001", Some("medium"), Some(0.5));
        ingest_batch(&db, &[with_asset], "critical").unwrap();
        assert_eq!(notification_kinds(&db), vec!["epss".to_string()]);
        assert_eq!(feed_count(&db), 3);
    }

    #[test]
    fn item_affecting_local_finding_creates_notification() {
        let (_dir, db) = test_db();
        add_finding(&db, "CVE-2026-3001", "high");
        let it = item("new_cve", "CVE-2026-3001", Some("high"), None);
        let summary = ingest_batch(&db, &[it], "critical").unwrap();
        assert_eq!(summary.inserted, 1);
        assert_eq!(notification_kinds(&db), vec!["new_cve".to_string()]);
        let rows = list_notifications(&db, false, 10).unwrap();
        let n = &rows[0];
        assert_eq!(n.project_name.as_deref(), Some("Demo"));
        assert_eq!(n.engine.as_deref(), Some("test"));
        assert_eq!(n.vuln_id.as_deref(), Some("CVE-2026-3001"));
        assert_eq!(n.counts.as_ref().unwrap()["affected_assets"], 1);
        assert_eq!(n.ok, Some(true));
        assert!(!n.title.is_empty() && !n.body.is_empty(), "legacy text remains present");
    }

    #[test]
    fn critical_asset_hit_takes_priority_over_new_cve() {
        let (_dir, db) = test_db();
        add_finding(&db, "CVE-2026-3002", "critical");
        let it = item("new_cve", "CVE-2026-3002", Some("high"), None);
        ingest_batch(&db, &[it], "high").unwrap();
        assert_eq!(notification_kinds(&db), vec!["asset_critical".to_string()]);
    }

    #[test]
    fn cooldown_suppresses_duplicate_cve_and_kind() {
        let (_dir, db) = test_db();
        add_finding(&db, "CVE-2026-4001", "high");
        let first = item("new_cve", "CVE-2026-4001", Some("high"), None);
        let second = item("new_cve", "CVE-2026-4001", Some("high"), None);
        let summary = ingest_batch(&db, &[first, second], "critical").unwrap();
        assert_eq!(summary.inserted, 2);
        assert_eq!(feed_count(&db), 2);
        assert_eq!(notification_kinds(&db), vec!["new_cve".to_string()]);
    }

    /// A `high` asset hit is an ordinary asset hit: it must NOT be labelled
    /// `asset_critical` (that label is reserved for real criticals) and flows
    /// through the ordinary event-kind branch instead.
    #[test]
    fn high_asset_hit_is_not_labelled_asset_critical() {
        let (_dir, db) = test_db();
        add_finding(&db, "CVE-2026-5001", "high");
        let it = item("new_cve", "CVE-2026-5001", Some("high"), None);
        let summary = ingest_batch(&db, &[it], "high").unwrap();
        assert_eq!(summary.asset_hits, 1, "the high asset must count as an asset hit");
        assert_eq!(summary.critical_hits, 0, "high is not a critical hit");
        assert_eq!(
            notification_kinds(&db),
            vec!["new_cve".to_string()],
            "high asset hit must use the ordinary event kind, not asset_critical"
        );
    }

    /// A critical affected asset still produces `asset_critical`, even when the
    /// feed item itself carries a lower severity.
    #[test]
    fn critical_asset_hit_stays_asset_critical() {
        let (_dir, db) = test_db();
        add_finding(&db, "CVE-2026-5002", "critical");
        let it = item("new_cve", "CVE-2026-5002", Some("low"), None);
        let summary = ingest_batch(&db, &[it], "high").unwrap();
        assert_eq!(summary.critical_hits, 1);
        assert_eq!(notification_kinds(&db), vec!["asset_critical".to_string()]);
    }

    /// A critical CVE itself (item severity) is a real critical hit even when
    /// the affected local asset is below critical.
    #[test]
    fn critical_cve_on_noncritical_asset_is_asset_critical() {
        let (_dir, db) = test_db();
        add_finding(&db, "CVE-2026-5003", "medium");
        let it = item("new_cve", "CVE-2026-5003", Some("critical"), None);
        let summary = ingest_batch(&db, &[it], "high").unwrap();
        assert_eq!(summary.inserted, 1);
        assert_eq!(notification_kinds(&db), vec!["asset_critical".to_string()]);
    }
    /// The documented API parameter names `kind` and `affected` (docs/API.md)
    /// must deserialize into event_type / affected_only.
    #[test]
    fn feed_query_accepts_documented_kind_and_affected_aliases() {
        let uri: axum::http::Uri = "/api/feed?kind=advisory&affected=true".parse().unwrap();
        let q = axum::extract::Query::<FeedQuery>::try_from_uri(&uri).unwrap().0;
        assert_eq!(q.event_type.as_deref(), Some("advisory"), "kind alias must fill event_type");
        assert_eq!(q.affected_only, Some(true), "affected alias must fill affected_only");
        // the internal spellings keep working
        let uri: axum::http::Uri = "/api/feed?event_type=advisory&affected_only=true".parse().unwrap();
        let q = axum::extract::Query::<FeedQuery>::try_from_uri(&uri).unwrap().0;
        assert_eq!(q.event_type.as_deref(), Some("advisory"));
        assert_eq!(q.affected_only, Some(true));
    }

    /// End-to-end over list_feed: kind=... actually filters.
    #[test]
    fn feed_query_kind_alias_filters_feed() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let items = vec![
            NewFeedItem { event_type: "new_cve".into(), source: "NVD".into(), source_id: "a".into(), title: "a".into(), ..Default::default() },
            NewFeedItem { event_type: "advisory".into(), source: "OSV".into(), source_id: "b".into(), title: "b".into(), ..Default::default() },
        ];
        ingest_batch(&db, &items, "unknown").unwrap();
        let (all, total) = list_feed(&db, &FeedQuery::default()).unwrap();
        assert_eq!(total, 2);
        let q = FeedQuery { event_type: Some("advisory".into()), ..Default::default() };
        let (items, total) = list_feed(&db, &q).unwrap();
        assert_eq!(total, 1);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].event_type, "advisory");
        let _ = all;
    }

    /// Ravi#10 backend: the free-text `q` search also matches package and
    /// component names — the feed item ↔ affected packages link is cleanly
    /// queryable two ways: the local findings→components join (the CVE was
    /// found on a local component) and the CVE catalogue's `affected_products`
    /// (CVE→affected packages).
    #[test]
    fn feed_q_search_matches_package_and_component_names() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let ts = now();
        {
            let c = db.lock();
            // local asset: component "lodash" with a finding for CVE-2026-7001
            c.execute("INSERT INTO projects (id, name, created_at, updated_at) VALUES ('p1', 'Demo', ?1, ?1)", params![ts]).unwrap();
            c.execute("INSERT INTO components (id, project_id, name, version, created_at, updated_at) VALUES ('c1', 'p1', 'lodash', '4.17.20', ?1, ?1)", params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, first_seen, last_seen, status_changed_at) VALUES ('f1', 'p1', 'c1', 'CVE-2026-7001', 'CVE-2026-7001', 'osv', 'high', 'open', ?1, ?1, ?1)", params![ts]).unwrap();
            // catalogue: CVE-2026-7002 lists lodash among its affected products
            c.execute("INSERT INTO cves (id, affected_products, created_at, updated_at) VALUES ('CVE-2026-7002', '[\"lodash\"]', ?1, ?1)", params![ts]).unwrap();
        }
        let mk = |cve: &str, title: &str| NewFeedItem {
            event_type: "new_cve".into(), source: "NVD".into(), source_id: format!("{cve}:1"), cve_id: Some(cve.into()),
            title: title.into(), summary: "unrelated summary".into(), ..Default::default()
        };
        ingest_batch(&db, &[mk("CVE-2026-7001", "Advisory alpha"), mk("CVE-2026-7002", "Advisory beta")], "unknown").unwrap();
        let q = |s: &str| FeedQuery { q: Some(s.into()), ..Default::default() };
        // "lodash" matches both items: one via the local component link, one
        // via the catalogue's affected products — neither title nor the
        // item's own affected_products mention it
        let (items, total) = list_feed(&db, &q("lodash")).unwrap();
        assert_eq!(total, 2, "both CVEs affect lodash: {items:?}");
        // a package name nothing links to matches nothing
        let (_, total) = list_feed(&db, &q("nonexistent-package-xyz")).unwrap();
        assert_eq!(total, 0);
        // CVE id search still works as before
        let (_, total) = list_feed(&db, &q("CVE-2026-7001")).unwrap();
        assert_eq!(total, 1);
    }

    /// UI source IDs must filter on the display names the writers store in
    /// feed_items.source (verified per writer in core/src/sources/*.rs):
    /// every known ID matches its mapped name(s) — exploit_intel fans out to
    /// both "CISA VEX" and "Exploit Intelligence" —, an unknown ID matches
    /// nothing (not everything), and a stored display name itself keeps
    /// filtering case-insensitively.
    #[test]
    fn feed_source_filter_maps_ui_ids_to_stored_display_names() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        let mk = |event_type: &str, source: &str, sid: &str| NewFeedItem {
            event_type: event_type.into(), source: source.into(), source_id: sid.into(), title: sid.into(), ..Default::default()
        };
        let items = vec![
            mk("new_cve", "NVD", "n1"),
            mk("kev", "CISA", "k1"),
            mk("epss", "EPSS", "e1"),
            mk("advisory", "OSV", "o1"),
            mk("advisory", "GitHub Advisories", "g1"),
            mk("advisory", "GitHub", "g0"), // legacy writer value remains visible
            mk("vendor_advisory", "Vendor Advisory", "v1"),
            mk("exploit", "CISA VEX", "x1"),
            mk("exploit", "Exploit Intelligence", "x2"),
            mk("patch", "Patch Updates", "p1"),
        ];
        ingest_batch(&db, &items, "unknown").unwrap();
        let expect = |id: &str, count: i64| {
            let q = FeedQuery { source: Some(id.into()), ..Default::default() };
            let (items, total) = list_feed(&db, &q).unwrap();
            assert_eq!(total, count, "source={id} must match {count} item(s)");
            assert_eq!(items.len() as i64, count, "source={id} must return the rows, not just the count");
        };
        expect("nvd", 1);
        expect("cisa_kev", 1);
        expect("epss", 1);
        expect("osv", 1);
        expect("github_advisories", 2);
        expect("nvd_keyword", 1);
        expect("exploit_intel", 2); // fans out to both stored names
        expect("patch_updates", 1);
        // unknown UI ID → zero hits, never the full feed
        expect("does_not_exist", 0);
        // a stored display name itself keeps working, case-insensitively
        expect("NVD", 1);
        expect("nVd", 1);
        // multi-select combines ids
        {
            let q = FeedQuery { source: Some("nvd,cisa_kev".into()), ..Default::default() };
            let (_, total) = list_feed(&db, &q).unwrap();
            assert_eq!(total, 2, "comma-separated ids must union their mapped names");
        }
    }

    #[test]
    fn missing_feed_and_notification_writes_report_false() {
        let (_dir, db) = test_db();
        assert!(!mark_feed_item_read(&db, "missing-feed").unwrap());
        assert!(!delete_feed_item(&db, "missing-feed").unwrap());
        assert!(!mark_notification_read(&db, i64::MAX).unwrap());
        assert!(!mark_notification_unread(&db, i64::MAX).unwrap());
        assert!(!delete_notification(&db, i64::MAX).unwrap());
    }
}
