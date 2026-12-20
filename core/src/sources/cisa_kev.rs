//! CISA Known Exploited Vulnerabilities catalogue adapter.

use crate::cve::{get_cve, merge_cve, upsert_cve};
use crate::db::{now, Db};
use crate::time_util::{format_date, now_utc};
use crate::feed::{ingest_batch, NewFeedItem};
use crate::models::Cve;
use anyhow::{anyhow, Result};
use serde_json::json;
use super::SourceSyncResult;

pub const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

pub async fn sync_structured(db: &Db, client: &reqwest::Client) -> Result<SourceSyncResult> {
    let res = client.get(KEV_URL).timeout(std::time::Duration::from_secs(90)).send().await?;
    if !res.status().is_success() {
        return Err(anyhow!("CISA KEV HTTP {}", res.status()));
    }
    let body: serde_json::Value = crate::util::json_capped(res, crate::util::MAX_FEED_BODY_BYTES).await?;
    let catalog_version = body.get("catalogVersion").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let date_released = body.get("dateReleased").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let vulns = body.get("vulnerabilities").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let state = db.get_source_state("cisa_kev");
    let had_state = state.get("initialized").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut items: Vec<NewFeedItem> = Vec::new();
    let mut fetched = 0i64;

    for v in &vulns {
        let id = v.get("cveID").and_then(|s| s.as_str()).unwrap_or("").to_uppercase();
        if id.is_empty() { continue; }
        fetched += 1;
        let date_added = v.get("dateAdded").and_then(|s| s.as_str()).unwrap_or("").to_string();
        let entry_ok = v.get("dateAdded").is_some() && v.get("shortDescription").is_some();
        if !entry_ok { continue; }
        let existing = get_cve(db, &id)?;
        let already_kev = existing.as_ref().map(|c| c.kev).unwrap_or(false);
        let mut cve = existing.clone().unwrap_or_else(|| Cve { id: id.clone(), created_at: now(), updated_at: now(), ..Default::default() });
        let was_new = existing.is_none();
        if !cve.kev || cve.kev_date_added.is_none() {
            let inc = Cve {
                id: id.clone(),
                kev: true,
                kev_date_added: Some(date_added.clone()),
                kev_due_date: v.get("dueDate").and_then(|s| s.as_str()).map(|s| s.to_string()),
                kev_ransomware: v.get("knownRansomwareCampaignUse").and_then(|s| s.as_str()).map(|s| s.to_string()),
                kev_required_action: v.get("requiredAction").and_then(|s| s.as_str()).map(|s| s.to_string()),
                has_exploit: true,
                exploit_maturity: Some("Known exploited (CISA KEV)".into()),
                title: cve.title.clone().or_else(|| v.get("vulnerabilityName").and_then(|s| s.as_str()).map(|s| s.to_string())),
                summary: cve.summary.clone().or_else(|| v.get("shortDescription").and_then(|s| s.as_str()).map(|s| s.to_string())),
                technical_details: cve.technical_details.clone().or_else(|| v.get("shortDescription").and_then(|s| s.as_str()).map(|s| s.to_string())),
                created_at: cve.created_at.clone(),
                updated_at: now(),
                ..Default::default()
            };
            merge_cve(&mut cve, &inc);
            if let Some(vendor) = v.get("vendorProject").and_then(|s| s.as_str()) {
                if let Some(product) = v.get("product").and_then(|s| s.as_str()) {
                    let prod = crate::models::AffectedProduct { vendor: vendor.to_string(), product: product.to_string(), versions: "unknown".into(), cpe: None, ecosystem: None };
                    if !cve.affected_products.contains(&prod) { cve.affected_products.insert(0, prod); }
                }
            }
            if let Some(url) = v.get("notes").and_then(|s| s.as_str()) {
                for u in url.split(" ; ").map(|s| s.trim()).filter(|s| s.starts_with("http")) {
                    let r = crate::models::Reference { url: u.to_string(), tags: vec!["KEV notes".into()], source: Some("CISA".into()) };
                    if !cve.references.iter().any(|x| x.url == r.url) { cve.references.push(r); }
                }
            }
            cve.updated_at = now();
            upsert_cve(db, &cve)?;
            let announce = if !had_state {
                // Initial run: announce entries added within the last 30 days only.
                date_added.as_str() >= format_date((now_utc() - time::Duration::days(30)).date()).as_str()
            } else {
                !already_kev
            };
            if announce && !was_new {
                items.push(NewFeedItem {
                    event_type: "kev".into(),
                    source: "CISA".into(),
                    source_id: format!("{id}:kev:{date_added}"),
                    source_url: Some("https://www.cisa.gov/known-exploited-vulnerabilities-catalog".into()),
                    cve_id: Some(id.clone()),
                    other_id: None,
                    title: format!("{} — added to CISA KEV: {}", id, v.get("vulnerabilityName").and_then(|s| s.as_str()).unwrap_or("Known exploited vulnerability")),
                    summary: v.get("shortDescription").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                    technical_details: v.get("requiredAction").and_then(|s| s.as_str()).map(|s| format!("Required action: {s}")),
                    severity: Some(cve.severity.clone()),
                    cvss_score: cve.cvss31_score.or(cve.cvss40_score),
                    epss_score: cve.epss_score,
                    affected_products: cve.affected_products.iter().take(6).map(|p| format!("{} {}", p.vendor, p.product)).collect(),
                    original_link: Some(format!("https://nvd.nist.gov/vuln/detail/{id}")),
                    published_at: Some(format!("{date_added}T00:00:00Z")),
                    payload: Some(json!({"dateAdded": date_added, "dueDate": v.get("dueDate"), "ransomware": v.get("knownRansomwareCampaignUse")})),
                    kev: true,
                });
            }
        }
    }
    let summary = ingest_batch(db, &items, "high")?;
    let st = json!({"initialized": true, "catalog_version": catalog_version, "date_released": date_released, "count": vulns.len()});
    db.set_source_state("cisa_kev", &st)?;
    Ok(SourceSyncResult::from_ingest(fetched, &summary, format!("KEV catalogue {} ({} entries), {} new KEV announcements", catalog_version, vulns.len(), summary.inserted), false))
}

pub async fn sync(db: &Db, client: &reqwest::Client) -> Result<(i64, i64, String)> {
    Ok(sync_structured(db, client).await?.into_legacy())
}
