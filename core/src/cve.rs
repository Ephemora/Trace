//! CVE record helpers: upsert, merge from multiple sources, detail queries and timelines.

use crate::db::{json_vec, now, to_json, Db};
use crate::time_util::{format_rfc3339, now_utc};
use time::Duration;
use crate::util::bool_col;
use crate::feed::asset_hits_for_cve;
use crate::models::*;
use anyhow::Result;
use rusqlite::{params, OptionalExtension, Row};

pub const CVE_COLS: &str = "id, status, source_identifier, published, modified, title, summary, technical_details, severity, cvss31_score, cvss31_vector, cvss40_score, cvss40_vector, cvss2_score, cwes, epss_score, epss_percentile, epss_updated, kev, kev_date_added, kev_due_date, kev_ransomware, kev_required_action, has_exploit, exploit_maturity, affected_products, refs, fix_versions, workarounds, merged_ids, nvd_synced, osv_synced, local_match, created_at, updated_at";

pub fn cve_from_row(r: &Row) -> rusqlite::Result<Cve> {
    Ok(Cve {
        id: r.get(0)?,
        status: r.get(1)?,
        source_identifier: r.get(2)?,
        published: r.get(3)?,
        modified: r.get(4)?,
        title: r.get(5)?,
        summary: r.get(6)?,
        technical_details: r.get(7)?,
        severity: r.get(8)?,
        cvss31_score: r.get(9)?,
        cvss31_vector: r.get(10)?,
        cvss40_score: r.get(11)?,
        cvss40_vector: r.get(12)?,
        cvss2_score: r.get(13)?,
        cwes: json_vec(r.get(14)?),
        epss_score: r.get(15)?,
        epss_percentile: r.get(16)?,
        epss_updated: r.get(17)?,
        kev: bool_col(r, 18)?,
        kev_date_added: r.get(19)?,
        kev_due_date: r.get(20)?,
        kev_ransomware: r.get(21)?,
        kev_required_action: r.get(22)?,
        has_exploit: bool_col(r, 23)?,
        exploit_maturity: r.get(24)?,
        affected_products: json_vec(r.get(25)?),
        references: json_vec(r.get(26)?),
        fix_versions: json_vec(r.get(27)?),
        workarounds: json_vec(r.get(28)?),
        merged_ids: json_vec(r.get(29)?),
        nvd_synced: bool_col(r, 30)?,
        osv_synced: bool_col(r, 31)?,
        local_match: bool_col(r, 32)?,
        created_at: r.get(33)?,
        updated_at: r.get(34)?,
        ..Default::default()
    })
}

pub fn get_cve(db: &Db, id: &str) -> Result<Option<Cve>> {
    let c = db.lock();
    get_cve_conn(&c, id)
}

/// Same as `get_cve` but on an existing connection/transaction (no locking).
pub fn get_cve_conn(c: &rusqlite::Connection, id: &str) -> Result<Option<Cve>> {
    let sql = format!("SELECT {CVE_COLS} FROM cves WHERE id = ?1");
    Ok(c.query_row(&sql, params![id], cve_from_row).optional()?)
}

pub fn upsert_cve(db: &Db, cve: &Cve) -> Result<()> {
    let c = db.lock();
    write_cve(&c, cve)
}

pub fn write_cve(c: &rusqlite::Connection, cve: &Cve) -> Result<()> {
    // Derive the severity label from the best available CVSS score (v3.1 →
    // v4.0 → v2) when the record carries none, so severity filters and badges
    // always have a value. An empty severity with no score stays unset ("").
    let severity = if cve.severity.is_empty() { effective_severity(cve).0 } else { cve.severity.clone() };
    c.execute(
        "INSERT INTO cves (id, status, source_identifier, published, modified, title, summary, technical_details, severity, cvss31_score, cvss31_vector, cvss40_score, cvss40_vector, cvss2_score, cwes, epss_score, epss_percentile, epss_updated, kev, kev_date_added, kev_due_date, kev_ransomware, kev_required_action, has_exploit, exploit_maturity, affected_products, refs, fix_versions, workarounds, merged_ids, nvd_synced, osv_synced, local_match, created_at, updated_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35)
         ON CONFLICT(id) DO UPDATE SET status=excluded.status, source_identifier=excluded.source_identifier, published=excluded.published, modified=excluded.modified, title=excluded.title, summary=excluded.summary, technical_details=excluded.technical_details, severity=excluded.severity, cvss31_score=excluded.cvss31_score, cvss31_vector=excluded.cvss31_vector, cvss40_score=excluded.cvss40_score, cvss40_vector=excluded.cvss40_vector, cvss2_score=excluded.cvss2_score, cwes=excluded.cwes, epss_score=excluded.epss_score, epss_percentile=excluded.epss_percentile, epss_updated=excluded.epss_updated, kev=excluded.kev, kev_date_added=excluded.kev_date_added, kev_due_date=excluded.kev_due_date, kev_ransomware=excluded.kev_ransomware, kev_required_action=excluded.kev_required_action, has_exploit=excluded.has_exploit, exploit_maturity=excluded.exploit_maturity, affected_products=excluded.affected_products, refs=excluded.refs, fix_versions=excluded.fix_versions, workarounds=excluded.workarounds, merged_ids=excluded.merged_ids, nvd_synced=excluded.nvd_synced, osv_synced=excluded.osv_synced, local_match=excluded.local_match, updated_at=excluded.updated_at",
        params![
            cve.id, cve.status, cve.source_identifier, cve.published, cve.modified, cve.title, cve.summary,
            cve.technical_details, severity, cve.cvss31_score, cve.cvss31_vector, cve.cvss40_score, cve.cvss40_vector,
            cve.cvss2_score, to_json(&cve.cwes), cve.epss_score, cve.epss_percentile, cve.epss_updated,
            cve.kev as i64, cve.kev_date_added, cve.kev_due_date, cve.kev_ransomware, cve.kev_required_action,
            cve.has_exploit as i64, cve.exploit_maturity, to_json(&cve.affected_products), to_json(&cve.references),
            to_json(&cve.fix_versions), to_json(&cve.workarounds), to_json(&cve.merged_ids), cve.nvd_synced as i64,
            cve.osv_synced as i64, cve.local_match as i64, cve.created_at, cve.updated_at
        ],
    )?;
    Ok(())
}

/// Compute the single display severity. Prefers CVSS v3.1, then v4.0, then v2.
/// An unset ("") severity is derived from the best available score; with no
/// positive score it stays unset (""), while a stored "unknown" is kept.
pub fn effective_severity(cve: &Cve) -> (String, Option<f64>) {
    if !cve.severity.is_empty() && cve.severity != "unknown" {
        let score = cve.cvss31_score.or(cve.cvss40_score).or(cve.cvss2_score);
        return (cve.severity.clone(), score);
    }
    for s in [cve.cvss31_score, cve.cvss40_score, cve.cvss2_score].into_iter().flatten() {
        if s > 0.0 {
            return (severity_from_score(s).into(), Some(s));
        }
    }
    if cve.severity.is_empty() { (String::new(), None) } else { ("unknown".into(), None) }
}

pub fn uniq_push<T: PartialEq>(v: &mut Vec<T>, item: T) {
    if !v.contains(&item) {
        v.push(item);
    }
}

/// Merge `incoming` into `existing`: non-empty incoming fields win, but
/// enrichment (EPSS, KEV, OSV details) accumulates instead of overwriting.
pub fn merge_cve(existing: &mut Cve, incoming: &Cve) {
    if incoming.status != "Received" || existing.status == "Received" {
        existing.status = incoming.status.clone();
    }
    if incoming.source_identifier.is_some() { existing.source_identifier = incoming.source_identifier.clone(); }
    if incoming.published.is_some() { existing.published = incoming.published.clone(); }
    if incoming.modified.is_some() { existing.modified = incoming.modified.clone(); }
    if incoming.title.is_some() { existing.title = incoming.title.clone(); }
    if incoming.summary.is_some() && incoming.summary.as_deref() != Some("") { existing.summary = incoming.summary.clone(); }
    if incoming.technical_details.is_some() { existing.technical_details = incoming.technical_details.clone(); }
    if incoming.cvss31_score.is_some() { existing.cvss31_score = incoming.cvss31_score; existing.cvss31_vector = incoming.cvss31_vector.clone(); }
    if incoming.cvss40_score.is_some() { existing.cvss40_score = incoming.cvss40_score; existing.cvss40_vector = incoming.cvss40_vector.clone(); }
    if incoming.cvss2_score.is_some() { existing.cvss2_score = incoming.cvss2_score; }
    if incoming.epss_score.is_some() { existing.epss_score = incoming.epss_score; existing.epss_percentile = incoming.epss_percentile; existing.epss_updated = incoming.epss_updated.clone(); }
    if incoming.kev {
        existing.kev = true;
        if existing.kev_date_added.is_none() { existing.kev_date_added = incoming.kev_date_added.clone(); }
        if existing.kev_due_date.is_none() { existing.kev_due_date = incoming.kev_due_date.clone(); }
        if existing.kev_ransomware.is_none() { existing.kev_ransomware = incoming.kev_ransomware.clone(); }
        if existing.kev_required_action.is_none() { existing.kev_required_action = incoming.kev_required_action.clone(); }
    }
    if incoming.has_exploit { existing.has_exploit = true; }
    if incoming.exploit_maturity.is_some() { existing.exploit_maturity = incoming.exploit_maturity.clone(); }
    for cwe in &incoming.cwes { uniq_push(&mut existing.cwes, cwe.clone()); }
    for p in &incoming.affected_products {
        if !existing.affected_products.contains(p) { existing.affected_products.push(p.clone()); }
    }
    if existing.affected_products.len() > 60 { existing.affected_products.truncate(60); }
    for r in &incoming.references {
        if !existing.references.iter().any(|x| x.url == r.url) { existing.references.push(r.clone()); }
    }
    if existing.references.len() > 80 { existing.references.truncate(80); }
    for f in &incoming.fix_versions { uniq_push(&mut existing.fix_versions, f.clone()); }
    for w in &incoming.workarounds { uniq_push(&mut existing.workarounds, w.clone()); }
    for m in &incoming.merged_ids { uniq_push(&mut existing.merged_ids, m.clone()); }
    existing.nvd_synced |= incoming.nvd_synced;
    existing.osv_synced |= incoming.osv_synced;
    existing.local_match |= incoming.local_match;
    let (sev, _) = effective_severity(existing);
    existing.severity = sev;
}

/// Split "GHSA-xxxx-xxxx-xxxx CVE-2024-1234" style titles into (title, cve id).
pub fn looks_like_cve(s: &str) -> bool {
    normalize_cve_id(s).is_some()
}

pub fn normalize_cve_id(s: &str) -> Option<String> {
    let up = s.trim().to_uppercase();
    let re = regex::Regex::new(r"^CVE-\d{4}-\d{4,}$").ok()?;
    if re.is_match(&up) { Some(up) } else { None }
}

pub fn cve_detail(db: &Db, id: &str) -> Result<Option<Cve>> {
    let Some(mut cve) = get_cve(db, id)? else { return Ok(None) };
    let c = db.lock();
    let mut stmt = c.prepare(
        "SELECT id, event_type, source, source_id, source_url, cve_id, other_id, title, summary, technical_details, severity, cvss_score, epss_score, affected_products, original_link, published_at, detected_at, read_at, payload, kev FROM feed_items WHERE cve_id = ?1 ORDER BY detected_at DESC LIMIT 200",
    )?;
    let items = stmt.query_map(params![id], crate::feed::feed_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    cve.timeline = items;
    cve.asset_hits = asset_hits_for_cve(&c, id)?;
    let mut astmt = c.prepare("SELECT id, source, cve_id, title, severity, url, published_at, updated_at, body, package_ranges FROM advisories WHERE cve_id = ?1 ORDER BY published_at DESC LIMIT 50")?;
    cve.advisories = astmt.query_map(params![id], |r| {
        Ok(Advisory {
            id: r.get(0)?, source: r.get(1)?, cve_id: r.get(2)?, title: r.get(3)?, severity: r.get(4)?, url: r.get(5)?,
            published_at: r.get(6)?, updated_at: r.get(7)?, body: r.get(8)?, package_ranges: json_vec(r.get(9)?),
        })
    })?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(cve))
}

#[derive(Debug, Clone, serde::Deserialize, Default)]
pub struct CveQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub kev: Option<bool>,
    #[serde(default)]
    pub exploit: Option<bool>,
    #[serde(default)]
    pub mine: Option<bool>,
    #[serde(default)]
    pub min_epss: Option<f64>,
    #[serde(default)]
    pub days: Option<i64>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub per_page: Option<i64>,
}

pub fn list_cves(db: &Db, q: &CveQuery) -> Result<(Vec<Cve>, i64)> {
    let c = db.lock();
    let mut where_sql: Vec<String> = Vec::new();
    let mut args: Vec<crate::db::SqlVal> = Vec::new();
    if let Some(s) = q.q.as_ref().filter(|s| !s.trim().is_empty()) {
        let like = format!("%{}%", s.trim());
        where_sql.push("(c.id LIKE ? OR c.title LIKE ? OR c.summary LIKE ? OR c.affected_products LIKE ? OR c.merged_ids LIKE ?)".into());
        for _ in 0..5 { args.push(crate::db::SqlVal::S(like.clone())); }
    }
    if let Some(s) = q.severity.as_ref().filter(|s| !s.is_empty() && *s != "all") {
        where_sql.push("c.severity = ?".into());
        args.push(crate::db::SqlVal::S(s.clone()));
    }
    if q.kev == Some(true) { where_sql.push("c.kev = 1".into()); }
    if q.exploit == Some(true) { where_sql.push("c.has_exploit = 1".into()); }
    if q.mine == Some(true) { where_sql.push("c.local_match = 1".into()); }
    if let Some(e) = q.min_epss { where_sql.push("c.epss_score >= ?".into()); args.push(crate::db::SqlVal::F(e)); }
    if let Some(d) = q.days { where_sql.push("c.published >= ?".into()); args.push(crate::db::SqlVal::S(format_rfc3339(now_utc() - Duration::days(d)))); }
    let w = if where_sql.is_empty() { String::new() } else { format!("WHERE {}", where_sql.join(" AND ")) };
    let order = match q.sort.as_deref() {
        Some("epss") => "ORDER BY c.epss_score DESC NULLS LAST",
        Some("severity") => "ORDER BY CASE c.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, c.published DESC",
        Some("modified") => "ORDER BY c.modified DESC",
        _ => "ORDER BY c.published DESC",
    };
    let per_page = q.per_page.unwrap_or(50).clamp(1, 500);
    let page = q.page.unwrap_or(1).max(1);
    let total: i64 = {
        let sql = format!("SELECT COUNT(*) FROM cves c {w}");
        let mut stmt = c.prepare(&sql)?;
        stmt.query_row(rusqlite::params_from_iter(args.iter()), |r| r.get(0))?
    };
    let sql = format!("SELECT {CVE_COLS} FROM cves c {w} {order} LIMIT ? OFFSET ?");
    args.push(crate::db::SqlVal::I(per_page as i64));
    args.push(crate::db::SqlVal::I((page - 1) * per_page as i64));
    let mut stmt = c.prepare(&sql)?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(args.iter()), cve_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok((rows, total))
}

fn cols_prefixed(prefix: &str) -> String {
    CVE_COLS.split(", ").map(|c| format!("{prefix}.{c}")).collect::<Vec<_>>().join(", ")
}

/// True when `needle_lower` occurs in `hay_lower` at a word boundary: the
/// characters directly before and after the hit are non-alphanumeric or the
/// string start/end. Both inputs must already be lowercased.
fn word_boundary_contains(hay_lower: &str, needle_lower: &str) -> bool {
    let hay = hay_lower.as_bytes();
    let mut from = 0;
    while from + needle_lower.len() <= hay.len() {
        let Some(rel) = hay_lower[from..].find(needle_lower) else { break };
        let pos = from + rel;
        let end = pos + needle_lower.len();
        let before_ok = pos == 0 || !hay[pos - 1].is_ascii_alphanumeric();
        let after_ok = end == hay.len() || !hay[end].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        from = end;
    }
    false
}

/// Relevance tier of a LIKE-match for the search term: 3 = the CVE id equals
/// the term or starts with it, 2 = word-boundary hit in title or summary,
/// 1 = substring match anywhere else (products, merged ids, mid-word hits).
fn search_relevance(cve: &Cve, term_lower: &str) -> u8 {
    let id = cve.id.to_lowercase();
    if id == term_lower || id.starts_with(term_lower) {
        return 3;
    }
    for text in [cve.title.as_deref(), cve.summary.as_deref()].into_iter().flatten() {
        if word_boundary_contains(&text.to_lowercase(), term_lower) {
            return 2;
        }
    }
    1
}

/// Search CVEs by free text (ID, title, summary, vendor/product or project/component name).
pub fn search_cves(db: &Db, q: &str, limit: i64) -> Result<Vec<Cve>> {
    let c = db.lock();
    let term = q.trim();
    let like = format!("%{term}%");
    let _ = cols_prefixed;
    let sql = format!(
        "SELECT {CVE_COLS} FROM cves c WHERE c.id LIKE ?1 OR c.title LIKE ?1 OR c.summary LIKE ?1 OR c.affected_products LIKE ?1 OR c.merged_ids LIKE ?1 ORDER BY c.published DESC LIMIT ?2"
    );
    // Ranking happens in Rust after the LIKE fetch: pull a wider candidate pool
    // (limit*5), score it (id hit > word-boundary hit > substring) and cut back
    // to the requested limit. An empty term is browse mode and keeps the plain
    // newest-first listing without scoring.
    let fetch = if term.is_empty() { limit } else { limit.saturating_mul(5) };
    let rows = c.prepare(&sql)?.query_map(params![like, fetch], cve_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    if term.is_empty() {
        return Ok(rows);
    }
    let term_lower = term.to_lowercase();
    let mut scored: Vec<(u8, Cve)> = rows.into_iter().map(|r| (search_relevance(&r, &term_lower), r)).collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.published.cmp(&a.1.published)));
    scored.truncate(limit.max(0) as usize);
    Ok(scored.into_iter().map(|(_, c)| c).collect())
}

pub fn mark_cve_local_match(db: &Db, cve_ids: &[String]) -> Result<()> {
    let c = db.lock();
    let mut stmt = c.prepare("UPDATE cves SET local_match = 1 WHERE id = ?1 AND local_match = 0")?;
    for id in cve_ids {
        stmt.execute(params![id])?;
    }
    Ok(())
}

pub fn mark_feed_read_for_cve(db: &Db, cve_id: &str) -> Result<()> {
    let c = db.lock();
    c.execute("UPDATE feed_items SET read_at = ?2 WHERE cve_id = ?1 AND read_at IS NULL", params![cve_id, now()])?;
    Ok(())
}

/// Timeline of a vulnerability that is known only by GHSA/OSV id (no CVE alias yet).
pub fn other_timeline(db: &Db, other_id: &str) -> Result<Cve> {
    let c = db.lock();
    let mut cve = Cve { id: other_id.to_string(), severity: "unknown".into(), ..Default::default() };
    let mut stmt = c.prepare(
        "SELECT id, event_type, source, source_id, source_url, cve_id, other_id, title, summary, technical_details, severity, cvss_score, epss_score, affected_products, original_link, published_at, detected_at, read_at, payload, kev FROM feed_items WHERE other_id = ?1 OR cve_id = ?1 ORDER BY detected_at DESC",
    )?;
    cve.timeline = stmt.query_map(params![other_id], crate::feed::feed_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    if let Some(first) = cve.timeline.first() {
        cve.title = Some(first.title.clone());
        cve.summary = Some(first.summary.clone());
        if let Some(s) = &first.severity { cve.severity = s.clone(); }
        cve.cvss31_score = first.cvss_score;
        cve.published = first.published_at.clone();
    }
    cve.asset_hits = asset_hits_for_cve(&c, other_id)?;
    drop(stmt);
    drop(c);
    Ok(cve)
}

#[cfg(test)]
mod tests {
    use crate::models::Cve;

    #[test]
    fn effective_severity_derives_when_unset() {
        let mut cve = Cve { id: "CVE-2024-1234".into(), ..Default::default() };
        // unset + v3.1 score → derived
        cve.cvss31_score = Some(9.8);
        assert_eq!(super::effective_severity(&cve).0, "critical");
        // stored "unknown" + score → derived as well
        cve.severity = "unknown".into();
        assert_eq!(super::effective_severity(&cve).0, "critical");
        // preference v3.1 over v4.0 over v2
        cve.cvss31_score = Some(5.5);
        cve.cvss40_score = Some(9.1);
        cve.cvss2_score = Some(10.0);
        assert_eq!(super::effective_severity(&cve).0, "medium");
        // fallback to v4.0 when v3.1 missing
        cve.cvss31_score = None;
        assert_eq!(super::effective_severity(&cve).0, "critical");
        cve.cvss40_score = None;
        assert_eq!(super::effective_severity(&cve).0, "critical"); // from v2 10.0
        // zero score carries no band: unset stays unset
        cve.severity = String::new();
        cve.cvss2_score = Some(0.0);
        assert_eq!(super::effective_severity(&cve).0, "");
        // no score at all: unset stays unset, "unknown" stays "unknown"
        cve.cvss2_score = None;
        assert_eq!(super::effective_severity(&cve).0, "");
        cve.severity = "unknown".into();
        assert_eq!(super::effective_severity(&cve).0, "unknown");
    }

    #[test]
    fn search_with_empty_term_returns_recent_cves() {
        let db = crate::db::Db::open_in_memory().unwrap();
        let c = db.lock();
        for (i, (id, published)) in [("CVE-2026-0001", "2026-12-01"), ("CVE-2026-0002", "2026-12-10"), ("CVE-2026-0003", "2026-12-05")].iter().enumerate() {
            let mut cve = Cve { id: id.to_string(), ..Default::default() };
            cve.title = Some(format!("Test advisory {i}"));
            cve.summary = Some(format!("seeded for empty-term search {i}"));
            cve.published = Some(published.to_string());
            super::write_cve(&c, &cve).unwrap();
        }
        drop(c);
        // Empty term = browse mode: newest first, nothing filtered out.
        let rows = super::search_cves(&db, "", 10).unwrap();
        assert_eq!(rows.len(), 3, "empty term must return the catalogue, not an empty page");
        assert_eq!(rows[0].id, "CVE-2026-0002", "ordered by published DESC");
        // A real term still filters.
        let hits = super::search_cves(&db, "advisory 0", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "CVE-2026-0001");
    }

    #[test]
    fn search_ranks_word_and_id_hits_above_substring_noise() {
        let db = crate::db::Db::open_in_memory().unwrap();
        let c = db.lock();
        let seeds = [
            // Word hit via a hyphen boundary ("vite-" at string start).
            ("CVE-2026-3009", "vite-plugin-legacy regex DoS", "Old advisory without the searched term.", "2026-11-25"),
            // Pure substring noise: "vite" only inside "invited".
            ("CVE-2026-3010", "Worklenz invited-member leak", "Members were invited to a shared workspace.", "2026-11-30"),
            ("CVE-2026-3011", "VoidAuth invitation bypass", "An invited account keeps its access.", "2026-11-29"),
            // Real word-boundary hits in title / summary.
            ("CVE-2026-3012", "Vite dev server file disclosure", "The Vite dev middleware serves arbitrary files.", "2026-11-20"),
            ("CVE-2026-3013", "NocoDB build pipeline", "Ships an affected Vite version in its bundle.", "2026-11-19"),
            // Mentions another seed's id in its title (word hit, but newest of all).
            ("CVE-2026-3015", "Mentions CVE-2026-3012 in its references", "Cross-reference only.", "2026-12-31"),
            // Matched by exact CVE id only — not by title/summary text.
            ("CVE-2026-4014", "Unrelated advisory", "Does not mention the search term at all.", "2026-10-01"),
        ];
        for (id, title, summary, published) in seeds {
            let mut cve = Cve { id: id.to_string(), ..Default::default() };
            cve.title = Some(title.to_string());
            cve.summary = Some(summary.to_string());
            cve.published = Some(published.to_string());
            super::write_cve(&c, &cve).unwrap();
        }
        drop(c);

        // "vite": word hits first (published DESC), substring noise trails.
        let ids: Vec<String> = super::search_cves(&db, "vite", 10).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(&ids[..3], &["CVE-2026-3009", "CVE-2026-3012", "CVE-2026-3013"], "word hits (published DESC) first");
        assert_eq!(&ids[3..], &["CVE-2026-3010", "CVE-2026-3011"], "invited substring noise only at the back");

        // A tight limit keeps the noise out of the result page entirely.
        let ids2: Vec<String> = super::search_cves(&db, "vite", 2).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(ids2, vec!["CVE-2026-3009", "CVE-2026-3012"], "noise must not flood a limited page");

        // Exact id hit (case-insensitive) outranks a newer word hit on the same term.
        let ids3: Vec<String> = super::search_cves(&db, "cve-2026-3012", 10).unwrap().into_iter().map(|r| r.id).collect();
        assert_eq!(ids3, vec!["CVE-2026-3012", "CVE-2026-3015"], "id hit ranks above the newer title mention");

        // An id-only term returns exactly that CVE.
        let by_id = super::search_cves(&db, "cve-2026-4014", 10).unwrap();
        assert_eq!(by_id.len(), 1);
        assert_eq!(by_id[0].id, "CVE-2026-4014");
    }

    #[test]
    fn legacy_text_booleans_do_not_break_reads() {
        // SQLite does not enforce column types: a database written by an older
        // build may hold kev/has_exploit as TEXT. One such row must not fail
        // the whole search or detail read (regression: "Invalid column type
        // Text at index 18, name: kev" turned /api/cves/search into a 500).
        let db = crate::db::Db::open_in_memory().unwrap();
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO cves (id, status, published, modified, title, severity, kev, has_exploit, nvd_synced, osv_synced, local_match, created_at, updated_at)
                 VALUES ('CVE-2026-9001', 'analyzed', '2026-12-01', '2026-12-02', 'Legacy row', 'high', '1', 'true', '0', 'f', 'no', '2026-12-01', '2026-12-01')",
                [],
            ).unwrap();
            let got = super::get_cve_conn(&c, "CVE-2026-9001").unwrap().expect("row exists");
            assert!(got.kev, "TEXT '1' reads as true");
            assert!(got.has_exploit, "TEXT 'true' reads as true");
            assert!(!got.nvd_synced && !got.osv_synced && !got.local_match, "unknown TEXT reads as false");
        }

        let hits = super::search_cves(&db, "CVE-2026-9001", 10).unwrap();
        assert_eq!(hits.len(), 1, "search must survive the TEXT row");
        assert!(hits[0].kev);
    }
}
