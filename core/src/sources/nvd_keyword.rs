//! Vendor advisory detector. Mirrors NVD's update stream and classifies entries
//! whose references carry vendor advisory tags (plus CISA VEX for advisories
//! published by state authorities).

use crate::cve::{get_cve, merge_cve, upsert_cve};
use crate::db::{now, parse_dt, Db};
use crate::feed::{ingest_batch, NewFeedItem};
use crate::util::truncate;
use anyhow::{anyhow, Result};
use crate::time_util::now_utc;
use time::Duration;
use serde_json::{json, Value};

use super::nvd::{format_nvd_time, parse_nvd_cve};
use super::SourceSyncResult;

pub async fn sync_structured(db: &Db, client: &reqwest::Client) -> Result<SourceSyncResult> {
    let state = db.get_source_state("nvd_keyword");
    let now_dt = now_utc();
    let last = state.get("last").and_then(|v| v.as_str()).and_then(parse_dt).unwrap_or(now_dt - Duration::hours(24));
    let start = (last - Duration::minutes(2)).max(now_dt - Duration::days(7));
    let params = vec![
        ("lastModStartDate", format_nvd_time(start)),
        ("lastModEndDate", format_nvd_time(now_dt)),
        ("resultsPerPage", "2000".to_string()),
    ];
    let res = client
        .get("https://services.nvd.nist.gov/rest/json/cves/2.0")
        .timeout(std::time::Duration::from_secs(90))
        .query(&params)
        .send()
        .await?;
    if !res.status().is_success() {
        return Err(anyhow!("NVD (vendor advisories) HTTP {}", res.status()));
    }
    let body: Value = crate::util::json_capped(res, crate::util::MAX_FEED_BODY_BYTES).await?;
    let vulns = body.get("vulnerabilities").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut items: Vec<NewFeedItem> = Vec::new();
    let mut vendors_found = 0i64;
    for v in &vulns {
        let Some(cid) = v.pointer("/cve/id").and_then(|i| i.as_str()).map(|s| s.to_uppercase()) else { continue };
        // Vendor reference tags come straight from NVD's reference metadata.
        let refs = v.pointer("/cve/references").and_then(|r| r.as_array()).cloned().unwrap_or_default();
        let vendor_ref = refs.iter().find(|r| {
            r.get("tags").and_then(|t| t.as_array()).map(|t| t.iter().any(|x| x.as_str() == Some("Vendor Advisory"))).unwrap_or(false)
        }).and_then(|r| r.get("url").and_then(|u| u.as_str()).map(|s| s.to_string()));
        let Some(url) = vendor_ref else { continue };
        vendors_found += 1;
        let Some((mut cve, _, _)) = parse_nvd_cve(v) else { continue };
        let existing = get_cve(db, &cid)?;
        let is_new = existing.is_none();
        let mut merged = existing.unwrap_or_else(|| cve.clone());
        cve.created_at = merged.created_at.clone();
        merge_cve(&mut merged, &cve);
        upsert_cve(db, &merged)?;
        let Some(cve) = Some(merged) else { continue };
        let host = url.split('/').nth(2).unwrap_or("vendor").to_string();
        let product = cve.affected_products.first().map(|p| format!("{} {}", p.vendor, p.product)).unwrap_or_else(|| "see advisory".into());
        items.push(NewFeedItem {
            event_type: if is_new { "vendor_advisory".into() } else { "vendor_advisory".into() },
            source: "Vendor Advisory".into(),
            source_id: format!("{cid}:{}", cve.modified.clone().unwrap_or_default()),
            source_url: Some(url.clone()),
            cve_id: Some(cid.clone()),
            other_id: None,
            title: format!("{cid} — vendor advisory from {host} ({product})"),
            summary: format!("{} Published by the vendor: {}", truncate(cve.summary.as_deref().unwrap_or(""), 220), url),
            technical_details: cve.technical_details.clone(),
            severity: Some(cve.severity.clone()),
            cvss_score: cve.cvss31_score.or(cve.cvss40_score),
            epss_score: cve.epss_score,
            affected_products: cve.affected_products.iter().take(5).map(|p| format!("{} {}", p.vendor, p.product)).collect(),
            original_link: Some(url.clone()),
            published_at: cve.published.clone(),
            payload: Some(json!({"vendor_host": host, "advisory_url": url})),
            ..Default::default()
        });
    }
    let summary = ingest_batch(db, &items, "high")?;
    db.set_source_state("nvd_keyword", &json!({"last": format_nvd_time(now_dt - Duration::seconds(60))}))?;
    let _ = now();
    Ok(SourceSyncResult::from_ingest(vulns.len() as i64, &summary, format!("{} vendor-tagged advisories seen, {} feed items", vendors_found, summary.inserted), false))
}

/// Legacy tuple API retained for callers outside the engine.
pub async fn sync(db: &Db, client: &reqwest::Client) -> Result<(i64, i64, String)> {
    Ok(sync_structured(db, client).await?.into_legacy())
}
