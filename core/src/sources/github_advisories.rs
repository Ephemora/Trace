//! GitHub Security Advisories adapter (global GitHub Advisory Database REST API).

use crate::cve::{merge_cve, normalize_cve_id, upsert_cve, get_cve};
use crate::db::{now, to_json, Db};
use crate::time_util::{format_datetime_seconds_utc, format_rfc3339, now_utc};
use crate::feed::{ingest_batch, NewFeedItem};
use crate::models::*;
use crate::util::{clean_text, truncate};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use super::SourceSyncResult;

pub async fn sync_structured(db: &Db, client: &reqwest::Client) -> Result<SourceSyncResult> {
    let state = db.get_source_state("github_advisories");
    let mut since = state.get("last_updated").and_then(|v| v.as_str()).map(|s| s.to_string());
    let had_state = state.get("initialized").and_then(|v| v.as_bool()).unwrap_or(false);
    if !had_state && since.is_none() {
        since = Some(format_datetime_seconds_utc(now_utc() - time::Duration::hours(48)));
    }
    let mut fetched = 0i64;
    let mut items: Vec<NewFeedItem> = Vec::new();
    let mut max_updated = since.clone();
    let mut page = 1;
    loop {
        let url = format!(
            "https://api.github.com/advisories?per_page=100&sort=updated&direction=asc&page={page}&modified={}",
            urlencoding::encode(&since.clone().unwrap_or_else(|| "2020-01-01T00:00:00Z".into()))
        );
        let mut req = client
            .get(&url)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("User-Agent", "ephemora-trace");
        // Optional: a personal access token lifts the anonymous rate limit (60/h).
        // Env var first, then the `github_token` setting (Settings → System),
        // so the desktop app can hold the token without env plumbing.
        let token = std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.trim().is_empty())
            .or_else(|| db.get_setting("github_token").and_then(|v| v.as_str().map(|s| s.to_string())).filter(|t| !t.trim().is_empty()));
        if let Some(token) = token {
            req = req.header("Authorization", format!("Bearer {}", token.trim()));
        }
        let res = req.send().await?;
        if res.status().as_u16() == 404 {
            // GitHub returns 404 for an empty filtered result set
            break;
        }
        if !res.status().is_success() {
            return Err(anyhow!("GitHub advisories HTTP {} (rate limit? remaining={})", res.status(), res.headers().get("x-ratelimit-remaining").and_then(|v| v.to_str().ok()).unwrap_or("?")));
        }
        let remaining = res.headers().get("x-ratelimit-remaining").and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<i64>().ok()).unwrap_or(100);
        let arr: Vec<Value> = crate::util::json_capped(res, crate::util::MAX_FEED_BODY_BYTES)
            .await
            .and_then(|v| serde_json::from_value::<Vec<Value>>(v).map_err(|e| anyhow::anyhow!("GitHub advisories: expected a JSON array: {e}")))?;
        if arr.is_empty() { break; }
        for a in &arr {
            fetched += 1;
            let ghsa = a.get("ghsa_id").and_then(|s| s.as_str()).unwrap_or("").to_string();
            if ghsa.is_empty() { continue; }
            let cve = a.get("cve_id").and_then(|s| s.as_str()).and_then(normalize_cve_id);
            let updated = a.get("updated_at").and_then(|s| s.as_str()).unwrap_or("").to_string();
            let published = a.get("published_at").and_then(|s| s.as_str()).map(|s| s.to_string());
            max_updated = Some(updated.clone());
            let (advisory, ghsa_affected) = parse_ghsa(a, &ghsa, cve.as_deref(), &updated);
            let src_id = format!("{ghsa}:{updated}");
            let mut advisory2 = advisory.clone();
            advisory2.id = src_id.clone();
            let c = db.lock();
            c.execute(
                "INSERT INTO advisories (id, source, cve_id, title, severity, url, published_at, updated_at, body, package_ranges)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
                 ON CONFLICT(id) DO UPDATE SET title=excluded.title, severity=excluded.severity, body=excluded.body, package_ranges=excluded.package_ranges",
                rusqlite::params![advisory2.id, advisory2.source, advisory2.cve_id, advisory2.title, advisory2.severity, advisory2.url, advisory2.published_at, advisory2.updated_at, advisory2.body, to_json(&advisory2.package_ranges)],
            )?;
            drop(c);
            let sev = advisory.severity.clone().unwrap_or_else(|| "unknown".into());
            let products: Vec<String> = advisory.package_ranges.iter().take(6).map(|p| p.split('@').next().unwrap_or(p).to_string()).collect();
            let link = advisory.url.clone().unwrap_or_else(|| format!("https://github.com/advisories/{ghsa}"));
            let dup_of_cve = state.get("known").and_then(|k| k.get(&ghsa)).is_some();
            if !dup_of_cve {
                items.push(NewFeedItem {
                    event_type: "vendor_advisory".into(), source: "GitHub Advisories".into(), source_id: src_id.clone(), source_url: Some(link.clone()),
                    cve_id: cve.clone(), other_id: Some(ghsa.clone()),
                    title: format!("{} — {}", cve.clone().unwrap_or_else(|| ghsa.clone()), truncate(advisory.title.trim(), 130)),
                    summary: truncate(&advisory.body.clone().unwrap_or_default(), 500), technical_details: advisory.body.clone(),
                    severity: Some(sev.clone()), cvss_score: a.get("cvss").and_then(|c| c.get("score")).and_then(|s| s.as_f64()),
                    epss_score: None, affected_products: products.clone(), original_link: Some(link.clone()), published_at: published.clone(),
                    payload: Some(json!({"ghsa": ghsa, "cwe_ids": a.get("cwes"), "severity": sev})), ..Default::default()
                });
            } else if !a.get("withdrawn_at").and_then(|w| w.as_str()).map(|w| w.len() > 3).unwrap_or(false) {
                items.push(NewFeedItem {
                    event_type: "cve_update".into(), source: "GitHub Advisories".into(), source_id: src_id.clone(), source_url: Some(link.clone()),
                    cve_id: cve.clone(), other_id: Some(ghsa.clone()),
                    title: format!("{} — advisory updated on GitHub", cve.clone().unwrap_or_else(|| ghsa.clone())),
                    summary: truncate(&advisory.body.clone().unwrap_or_default(), 300), severity: Some(sev.clone()),
                    affected_products: products.clone(), original_link: Some(link.clone()), published_at: Some(format_rfc3339(now_utc())),
                    ..Default::default()
                });
            }
            // Merge into CVE store when a CVE id exists
            if let Some(cid) = &cve {
                let inc = Cve {
                    id: cid.clone(),
                    title: Some(advisory.title.clone()),
                    summary: Some(truncate(&advisory.title, 240)),
                    technical_details: advisory.body.clone().map(|b| truncate(&b, 4000)),
                    severity: advisory.severity.clone().unwrap_or_else(|| "unknown".into()),
                    cvss31_score: if a.get("cvss_severities").and_then(|c| c.get("cvss_v3")).and_then(|c| c.get("score")).is_some() {
                        a.get("cvss_severities").and_then(|c| c.get("cvss_v3")).and_then(|c| c.get("score")).and_then(|s| s.as_f64())
                    } else if a.pointer("/cvss/score").is_some() && a.get("cvss").and_then(|c| c.get("vector_string")).and_then(|v| v.as_str()).map(|v| v.starts_with("CVSS:3")).unwrap_or(false) { a.pointer("/cvss/score").and_then(|s| s.as_f64()) } else { None },
                    cvss31_vector: a.pointer("/cvss_severities/cvss_v3/vector_string").and_then(|v| v.as_str()).map(|s| s.to_string())
                        .or_else(|| a.pointer("/cvss/vector_string").and_then(|v| v.as_str()).filter(|v| v.starts_with("CVSS:3")).map(|s| s.to_string())),
                    cvss40_score: a.pointer("/cvss_severities/cvss_v4/score").and_then(|s| s.as_f64()),
                    cvss40_vector: a.pointer("/cvss_severities/cvss_v4/vector_string").and_then(|v| v.as_str()).map(|s| s.to_string()),
                    cwes: a.get("cwes").and_then(|c| c.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default(),
                    affected_products: ghsa_affected,
                    fix_versions: advisory.package_ranges.iter().filter_map(|p| p.split(" @ ").nth(1).map(|s| s.to_string())).collect(),
                    merged_ids: vec![ghsa.clone()],
                    published: published.clone(),
                    modified: Some(updated.clone()),
                    created_at: now(), updated_at: now(), ..Default::default()
                };
                if let Ok(existing) = get_cve(db, cid) {
                    let mut merged = existing.unwrap_or_else(|| inc.clone());
                    merge_cve(&mut merged, &inc);
                    let (s, _) = crate::cve::effective_severity(&merged);
                    merged.severity = s;
                    merged.updated_at = now();
                    upsert_cve(db, &merged)?;
                }
            }
        }
        if arr.len() < 100 || page >= 5 || remaining < 5 { break; }
        page += 1;
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    }
    let summary = ingest_batch(db, &items, "high")?;
    let mut known = state.get("known").and_then(|k| k.as_object()).cloned().unwrap_or_default();
    for it in &items { if let Some(g) = it.payload.as_ref().and_then(|p| p.get("ghsa")).and_then(|g| g.as_str()) { known.insert(g.to_string(), Value::Bool(true)); } }
    if known.len() > 4000 { known = known.into_iter().rev().take(4000).collect(); }
    let st = json!({"initialized": true, "last_updated": max_updated, "known": Value::Object(known)});
    db.set_source_state("github_advisories", &st)?;
    Ok(SourceSyncResult::from_ingest(fetched, &summary, format!("{} advisories scanned, {} new items", fetched, summary.inserted), false))
}

pub async fn sync(db: &Db, client: &reqwest::Client) -> Result<(i64, i64, String)> {
    Ok(sync_structured(db, client).await?.into_legacy())
}

fn parse_ghsa(a: &Value, ghsa: &str, cve: Option<&str>, updated: &str) -> (Advisory, Vec<AffectedProduct>) {
    let title = a.get("summary").and_then(|s| s.as_str()).unwrap_or(ghsa).to_string();
    let body = clean_text(a.get("description").and_then(|s| s.as_str()).unwrap_or(""));
    let mut affected: Vec<AffectedProduct> = Vec::new();
    let mut ranges: Vec<String> = Vec::new();
    if let Some(vs) = a.get("vulnerabilities").and_then(|v| v.as_array()) {
        for v in vs {
            let pkg = v.get("package").cloned().unwrap_or(Value::Null);
            let name = pkg.get("name").and_then(|s| s.as_str()).unwrap_or("").to_string();
            let eco = pkg.get("ecosystem").and_then(|s| s.as_str()).unwrap_or("").to_string();
            let range = v.get("vulnerable_version_range").and_then(|s| s.as_str()).unwrap_or("").to_string();
            let fixed = v.get("first_patched_version").and_then(|s| s.as_str()).map(|s| s.to_string());
            if name.is_empty() { continue; }
            let label = match &fixed { Some(f) => format!("{} ({}) @ {f}", name, eco), None => format!("{} ({})", name, eco) };
            if !ranges.contains(&label) { ranges.push(label); }
            let vendor = name.split('/').next().unwrap_or(&name).to_string();
            affected.push(AffectedProduct { vendor, product: name, versions: range, cpe: None, ecosystem: Some(crate::sources::osv::ecosystem_from_osv(&eco)) });
        }
    }
    (
        Advisory {
            id: ghsa.to_string(),
            source: "GitHub Advisories".into(),
            cve_id: cve.map(|s| s.to_string()),
            title,
            severity: a.get("severity").and_then(|s| s.as_str()).map(|s| severity_from_label(s).to_string()),
            url: a.get("html_url").and_then(|s| s.as_str()).map(|s| s.to_string()),
            published_at: a.get("published_at").and_then(|s| s.as_str()).map(|s| s.to_string()),
            updated_at: Some(updated.to_string()),
            body: Some(truncate(&body, 6000)),
            package_ranges: ranges,
        },
        affected,
    )
}
