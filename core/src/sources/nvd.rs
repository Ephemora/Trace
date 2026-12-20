//! NVD CVE 2.0 API adapter.
//! Supports incremental windows (lastModified / pubStartDate+pubEndDate) and
//! initial backfill of recently published CVEs. NVD rate limits without an API
//! key; we stay conservative (6 s) and back off on errors.

use super::{SourceSyncResult, SyncOutcome};
use crate::cve::{effective_severity, get_cve, merge_cve, upsert_cve};
use crate::db::{add_minutes, now, parse_dt, Db};
use crate::feed::{ingest_batch, NewFeedItem};
use crate::models::*;
use crate::util::truncate;
use anyhow::{anyhow, Result};
use crate::time_util::{format_rfc3339_millis_utc, now_utc};
use time::{Duration, OffsetDateTime};
use serde_json::{json, Value};
use std::collections::HashMap;

pub struct NvdConfig {
    pub max_pages: usize,
    pub page_size: usize,
    pub delay_ms: u64,
    pub window_hours: i64,
}

impl NvdConfig {
    pub fn from_db(_db: &Db) -> Self {
        NvdConfig {
            max_pages: 3,
            page_size: 2000,
            delay_ms: 6200,
            window_hours: 3,
        }
    }
}

fn fix_fmt(s: String) -> String {
    // Ensure a trailing Z for UTC timestamps.
    s.trim_end_matches('+').to_string()
}

pub fn format_nvd_time(dt: OffsetDateTime) -> String {
    format_rfc3339_millis_utc(dt)
}

async fn fetch_page(client: &reqwest::Client, params: &[(&str, String)], api_key: Option<&str>) -> Result<Value> {
    let mut attempts = 0;
    loop {
        attempts += 1;
        let mut req = client
            .get("https://services.nvd.nist.gov/rest/json/cves/2.0")
            .timeout(std::time::Duration::from_secs(90))
            .query(params);
        if let Some(k) = api_key {
            req = req.header("apiKey", k);
        }
        let res = req.send().await;
        match res {
            Ok(r) if r.status().as_u16() == 429 || r.status().as_u16() == 503 => {
                if attempts >= 3 {
                    return Err(anyhow!("NVD rate limit ({})", r.status()));
                }
                tokio::time::sleep(std::time::Duration::from_secs(20 * attempts)).await;
            }
            Ok(r) if !r.status().is_success() => {
                let status = r.status();
                // Error bodies are only echoed (truncated) into the log — read them
                // capped so a hostile response cannot balloon memory here either.
                let body = crate::util::read_body_capped(r, 64 * 1024).await.unwrap_or_default();
                let body = String::from_utf8_lossy(&body);
                return Err(anyhow!("NVD HTTP {}: {}", status, truncate(&body, 200)));
            }
            Ok(r) => return Ok(crate::util::json_capped(r, crate::util::MAX_FEED_BODY_BYTES).await?),
            Err(e) => {
                if attempts >= 3 {
                    return Err(anyhow!("NVD request failed: {e}"));
                }
                tokio::time::sleep(std::time::Duration::from_secs(5 * attempts)).await;
            }
        }
    }
}

/// Convert one NVD CVE object into our CVE model plus identifying metadata.
pub fn parse_nvd_cve(v: &Value) -> Option<(Cve, bool, bool)> {
    let c = v.get("cve")?;
    let id = c.get("id")?.as_str()?.to_uppercase();
    let mut cve = Cve { id: id.clone(), created_at: now(), updated_at: now(), nvd_synced: true, ..Default::default() };
    cve.status = c.get("vulnStatus").and_then(|s| s.as_str()).unwrap_or("Received").to_string();
    cve.source_identifier = c.get("sourceIdentifier").and_then(|s| s.as_str()).map(|s| s.to_string());
    cve.published = c.get("published").and_then(|s| s.as_str()).map(|s| s.to_string());
    cve.modified = c.get("lastModified").and_then(|s| s.as_str()).map(|s| s.to_string());

    // Descriptions
    let mut en: Option<String> = None;
    let mut first: Option<String> = None;
    if let Some(arr) = c.get("descriptions").and_then(|d| d.as_array()) {
        for d in arr {
            let val = d.get("value").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if first.is_none() && !val.is_empty() { first = Some(val.clone()); }
            if d.get("lang").and_then(|l| l.as_str()) == Some("en") && !val.is_empty() {
                en = Some(val.clone());
                break;
            }
        }
    }
    let desc = en.or(first).unwrap_or_default();
    if desc.to_lowercase().contains("rejected reason") || desc.to_lowercase().contains("** reject **") {
        cve.status = "Rejected".into();
    }
    cve.summary = Some(truncate(&desc, 2200));
    cve.technical_details = Some(desc.clone());

    // Metrics
    let metrics = c.get("metrics").cloned().unwrap_or(Value::Null);
    let pick = |key: &str| -> Vec<Value> {
        metrics.get(key).and_then(|v| v.as_array()).cloned().unwrap_or_default()
    };
    let choose_primary = |arr: Vec<Value>| -> Option<Value> {
        if arr.is_empty() { return None; }
        arr.iter().find(|m| m.get("type").and_then(|t| t.as_str()) == Some("Primary")).cloned().or_else(|| arr.first().cloned())
    };
    let mut cwes: Vec<String> = Vec::new();
    if let Some(m) = choose_primary(pick("cvssMetricV31")) {
        cve.cvss31_score = m.pointer("/cvssData/baseScore").and_then(|x| x.as_f64());
        cve.cvss31_vector = m.pointer("/cvssData/vectorString").and_then(|x| x.as_str()).map(|s| s.to_string());
    }
    if let Some(m) = choose_primary(pick("cvssMetricV40")) {
        cve.cvss40_score = m.pointer("/cvssData/baseScore").and_then(|x| x.as_f64());
        cve.cvss40_vector = m.pointer("/cvssData/vectorString").and_then(|x| x.as_str()).map(|s| s.to_string());
    }
    if cve.cvss31_score.is_none() {
        if let Some(m) = choose_primary(pick("cvssMetricV30")) {
            cve.cvss31_score = m.pointer("/cvssData/baseScore").and_then(|x| x.as_f64());
            cve.cvss31_vector = m.pointer("/cvssData/vectorString").and_then(|x| x.as_str()).map(|s| s.to_string());
        }
    }
    if cve.cvss40_score.is_none() {
        if let Some(m) = pick("cvssMetricV40").first() {
            cve.cvss40_score = m.pointer("/cvssData/baseScore").and_then(|x| x.as_f64());
            cve.cvss40_vector = m.pointer("/cvssData/vectorString").and_then(|x| x.as_str()).map(|s| s.to_string());
        }
    }
    if cve.cvss31_score.is_none() {
        if let Some(m) = pick("cvssMetricV31").first() {
            cve.cvss31_score = m.pointer("/cvssData/baseScore").and_then(|x| x.as_f64());
            cve.cvss31_vector = m.pointer("/cvssData/vectorString").and_then(|x| x.as_str()).map(|s| s.to_string());
        }
    }
    if let Some(m) = choose_primary(pick("cvssMetricV2")) {
        cve.cvss2_score = m.pointer("/cvssData/baseScore").and_then(|x| x.as_f64());
    }
    let (sev, _) = effective_severity(&cve);
    cve.severity = sev;

    if let Some(w) = c.get("weaknesses").and_then(|w| w.as_array()) {
        for item in w {
            if let Some(ds) = item.get("description").and_then(|d| d.as_array()) {
                for d in ds {
                    if let Some(val) = d.get("value").and_then(|v| v.as_str()) {
                        if val.starts_with("CWE-") && !cwes.contains(&val.to_string()) {
                            cwes.push(val.to_string());
                        }
                    }
                }
            }
        }
    }
    cve.cwes = cwes;

    // Configurations → affected products
    let mut products: Vec<AffectedProduct> = Vec::new();
    let mut seen_keys: Vec<String> = Vec::new();
    let mut kev_tag = false;
    let mut exploit_tag = false;
    let mut fix_versions: Vec<String> = Vec::new();
    if let Some(cfgs) = c.get("configurations").and_then(|c| c.as_array()) {
        for cfg in cfgs {
            if let Some(nodes) = cfg.get("nodes").and_then(|n| n.as_array()) {
                for node in nodes {
                    if let Some(matches) = node.get("cpeMatch").and_then(|m| m.as_array()) {
                        for m in matches {
                            if m.get("vulnerable").and_then(|v| v.as_bool()) != Some(true) { continue; }
                            let criteria = m.get("criteria").and_then(|c| c.as_str()).unwrap_or("");
                            let parts: Vec<&str> = criteria.split(':').collect();
                            if parts.len() < 5 { continue; }
                            let vendor = parts[3].replace('\\', "");
                            let product = parts[4].replace('\\', "");
                            let ver_start = m.get("versionStartIncluding").and_then(|v| v.as_str());
                            let ver_end_inc = m.get("versionEndIncluding").and_then(|v| v.as_str());
                            let ver_end_exc = m.get("versionEndExcluding").and_then(|v| v.as_str());
                            let versions = if ver_start.is_some() || ver_end_inc.is_some() || ver_end_exc.is_some() {
                                let mut s = Vec::new();
                                if let Some(a) = ver_start { s.push(format!(">= {a}")); }
                                if let Some(a) = ver_end_inc { s.push(format!("<= {a}")); }
                                if let Some(a) = ver_end_exc { s.push(format!("< {a}")); }
                                if let Some(a) = ver_end_exc { if !fix_versions.contains(&a.to_string()) { fix_versions.push(a.to_string()); } }
                                s.join(", ")
                            } else {
                                parts.get(5).unwrap_or(&"*").to_string()
                            };
                            let key = format!("{vendor}:{product}:{versions}");
                            let mut merged = false;
                            for p in products.iter_mut() {
                                if p.vendor == vendor && p.product == product {
                                    if !p.versions.split("; ").any(|x| x == versions) {
                                        p.versions = format!("{}; {}", p.versions, versions);
                                    }
                                    merged = true;
                                    break;
                                }
                            }
                            if !merged && !seen_keys.contains(&key) {
                                seen_keys.push(key);
                                products.push(AffectedProduct { vendor: vendor.clone(), product: product.clone(), versions, cpe: Some(criteria.to_string()), ecosystem: None });
                            }
                        }
                    }
                }
            }
        }
    }
    cve.affected_products = products;
    if cve.affected_products.len() > 40 { cve.affected_products.truncate(40); }

    // References
    let mut refs: Vec<Reference> = Vec::new();
    if let Some(rs) = c.get("references").and_then(|r| r.as_array()) {
        for r in rs {
            let url = r.get("url").and_then(|u| u.as_str()).unwrap_or("").to_string();
            let tags: Vec<String> = r.get("tags").and_then(|t| t.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
            if tags.iter().any(|t| t == "US Government Resource") && url.to_lowercase().contains("cisa.gov") { kev_tag = true; }
            if tags.iter().any(|t| t == "Exploit") { exploit_tag = true; }
            if tags.iter().any(|t| t == "Patch" || t == "Mitigation" || t == "Vendor Advisory") {
                refs.push(Reference { url, tags, source: Some("NVD".into()) });
            } else if refs.len() < 60 {
                refs.push(Reference { url, tags, source: Some("NVD".into()) });
            }
        }
    }
    cve.references = refs;
    if exploit_tag { cve.has_exploit = true; cve.exploit_maturity = Some("Weaponized (NVD exploit reference)".into()); }
    cve.fix_versions = fix_versions;

    Some((cve, kev_tag, exploit_tag))
}

fn contains_ci(hay: &str, needle: &str) -> bool { hay.to_lowercase().contains(&needle.to_lowercase()) }

pub async fn sync_structured(db: &Db, client: &reqwest::Client) -> Result<SourceSyncResult> {
    let cfg = NvdConfig::from_db(db);
    let api_key = db.get_setting("nvd_api_key").and_then(|v| v.as_str().map(|s| s.to_string())).filter(|s| !s.is_empty());
    let state = db.get_source_state("nvd");
    let now_dt = now_utc();
    let first_run = state.get("last_mod").and_then(|v| v.as_str()).is_none();
    // On the very first run the backfill covers at least the time since the
    // engine was installed, so nothing published before install is missed.
    let installed_at = db.setting_str("installed_at", "");
    let since_install_days = parse_dt(&installed_at).map(|d| (now_dt - d).whole_days() + 1).unwrap_or(1);
    let base_backfill = db.setting_i64("initial_backfill_days", 7);
    let backfill_days = if installed_at.is_empty() {
        base_backfill
    } else if first_run {
        // full history since the engine was installed, capped at 60 days per pass
        (since_install_days + 1).clamp(base_backfill, 60)
    } else {
        base_backfill // used as the window length for missed publications when offline
    };

    #[derive(Clone)]
    enum Window { Modified(String, String), Published(String, String) }
    let continue_mod = state.get("mod_open").and_then(|v| v.as_bool()).unwrap_or(false);
    let continue_pub = state.get("pub_open").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut windows: Vec<Window> = Vec::new();
    if first_run {
        // Backfill of recently published CVEs in daily slices, then the incremental window.
        let start = now_dt - Duration::days(backfill_days);
        let mut cur = start;
        while cur < now_dt {
            let end = (cur + Duration::days(1)).min(now_dt);
            windows.push(Window::Published(format_nvd_time(cur), format_nvd_time(end)));
            cur = end;
        }
    } else if continue_pub {
        let start = parse_dt(state["pub_cursor_start"].as_str().unwrap_or("")).unwrap_or(now_dt - Duration::days(1));
        windows.push(Window::Published(format_nvd_time(start), format_nvd_time(now_dt)));
    } else {
        // Missed publications (offline, engine not running) + overlap with last good run.
        let last_pub = parse_dt(state["last_pub"].as_str().unwrap_or("")).unwrap_or(now_dt - Duration::hours(cfg.window_hours));
        let last_mod = parse_dt(state["last_mod"].as_str().unwrap_or("")).unwrap_or(now_dt - Duration::hours(cfg.window_hours));
        let pub_start = std::cmp::min(last_pub - Duration::minutes(2), now_dt - Duration::days(backfill_days.min(1)));
        windows.push(Window::Published(format_nvd_time(pub_start), format_nvd_time(now_dt)));
        let mod_start = last_mod - Duration::minutes(2);
        let mod_end = now_dt;
        windows.push(Window::Modified(format_nvd_time(std::cmp::min(mod_start, mod_end - Duration::hours(cfg.window_hours))), format_nvd_time(mod_end)));
    }
    if continue_mod && !first_run {
        // a previously interrupted modified window is resumed with its stored cursor
        windows.insert(0, Window::Modified(state["mod_cursor_start"].as_str().unwrap_or("").to_string(), state["mod_cursor_end"].as_str().unwrap_or("").to_string()));
    }
    let mut fetched = 0i64;
    let mut inserted = 0i64;
    let mut new_items: Vec<NewFeedItem> = Vec::new();
    let mut last_error_window: Option<(Window, String)> = None;
    let mut any_success = false;
    let mut mod_done_all = true;
    let mut pub_done_all = true;
    let mut r_st;
    let mut r_sig;
    let mut r_idx;
    let mut r_end;
    let mut budget = cfg.max_pages;
    let mut window_open_left = false;

    for (wi, window) in windows.iter().enumerate() {
        if wi > 0 { tokio::time::sleep(std::time::Duration::from_millis(cfg.delay_ms)).await; }
        let win_sig = match window { Window::Modified(a, b) => format!("M|{a}|{b}"), Window::Published(a, b) => format!("P|{a}|{b}") };
        r_st = state.clone();
        r_sig = state["resume_sig"].as_str().map(|s| s.to_string()).unwrap_or_default();
        r_idx = state["resume_idx"].as_u64().unwrap_or(0) as usize;
        r_end = match window { Window::Modified(_, b) => b.clone(), Window::Published(_, b) => b.clone() };
        let mut start_index = if r_sig == win_sig { r_idx } else { 0 };
        let mut pages = 0;
        loop {
            pages += 1;
            let params = match window {
                Window::Modified(a, b) => vec![("lastModStartDate", a.clone()), ("lastModEndDate", b.clone()), ("resultsPerPage", cfg.page_size.to_string()), ("startIndex", start_index.to_string())],
                Window::Published(a, b) => vec![("pubStartDate", a.clone()), ("pubEndDate", b.clone()), ("resultsPerPage", cfg.page_size.to_string()), ("startIndex", start_index.to_string())],
            };
            let page = match fetch_page(client, &params, api_key.as_deref()).await {
                Ok(p) => p,
                Err(e) => {
                    last_error_window = Some((window.clone(), format!("{e:#}")));
                    break;
                }
            };
            any_success = true;
            let total = page.get("totalResults").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let per_page = page.get("resultsPerPage").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let vulns = page.get("vulnerabilities").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            fetched += vulns.len() as i64;
            let mut batch_new = 0i64;
            for v in &vulns {
                if let Some((mut cve, kev_tag, exploit_tag)) = parse_nvd_cve(v) {
                    let existing = get_cve(db, &cve.id)?;
                    let old = existing.clone();
                    let mut merged = existing.unwrap_or_else(|| cve.clone());
                    if old.is_none() { cve.created_at = now(); }
                    cve.created_at = merged.created_at.clone();
                    cve.updated_at = now();
                    merge_cve(&mut merged, &cve);
                    merged.updated_at = now();
                    upsert_cve(db, &merged)?;
                    let products: Vec<String> = merged.affected_products.iter().take(6).map(|p| format!("{} {}", p.vendor, p.product)).collect();
                    let sev = merged.severity.clone();
                    let link = format!("https://nvd.nist.gov/vuln/detail/{}", merged.id);
                    let title = truncate(merged.summary.as_deref().unwrap_or(&merged.id), 140);
                    match old {
                        None => {
                            batch_new += 1;
                            new_items.push(NewFeedItem {
                                event_type: "new_cve".into(), source: "NVD".into(), source_id: merged.id.clone(),
                                source_url: Some(link.clone()), cve_id: Some(merged.id.clone()), other_id: None,
                                title: format!("{} — {}", merged.id, title), summary: merged.summary.clone().unwrap_or_default(),
                                technical_details: merged.technical_details.clone(), severity: Some(sev.clone()),
                                cvss_score: merged.cvss31_score.or(merged.cvss40_score), epss_score: merged.epss_score,
                                affected_products: products.clone(), original_link: Some(link.clone()),
                                published_at: merged.published.clone(), payload: Some(json!({"cvss_vector": merged.cvss31_vector})), kev: merged.kev, ..Default::default()
                            });
                            if kev_tag && !merged.kev {
                                new_items.push(NewFeedItem {
                                    event_type: "kev".into(), source: "NVD".into(), source_id: format!("{}:kev-ref", merged.id),
                                    source_url: Some("https://www.cisa.gov/known-exploited-vulnerabilities-catalog".into()), cve_id: Some(merged.id.clone()),
                                    title: format!("{} — CISA KEV reference found in NVD", merged.id), summary: "NVD lists a US Government (CISA) resource for this CVE.".into(),
                                    severity: Some(sev.clone()), affected_products: products.clone(), original_link: Some(link.clone()), published_at: merged.published.clone(), kev: true, ..Default::default()
                                });
                            }
                            if exploit_tag {
                                new_items.push(NewFeedItem {
                                    event_type: "exploit".into(), source: "NVD".into(), source_id: format!("{}:exploit-ref", merged.id),
                                    source_url: Some(link.clone()), cve_id: Some(merged.id.clone()),
                                    title: format!("{} — exploit reference published", merged.id), summary: "NVD tagged this CVE with an Exploit reference.".into(),
                                    severity: Some(sev.clone()), affected_products: products.clone(), original_link: Some(link.clone()), published_at: merged.published.clone(), ..Default::default()
                                });
                            }
                        }
                        Some(old) => {
                            let changed_status = old.status != merged.status;
                            let changed_summary = old.summary != merged.summary;
                            let changed_cvss = old.cvss31_score != merged.cvss31_score || old.cvss40_score != merged.cvss40_score;
                            let changed_sev = old.severity != merged.severity;
                            let changed_products = old.affected_products != merged.affected_products;
                            let changed_refs = merged.references.len() != old.references.len();
                            if changed_status || changed_summary || changed_cvss || changed_sev || changed_products || changed_refs {
                                let mut changes = Vec::new();
                                if changed_status { changes.push("status".to_string()); }
                                if changed_cvss { changes.push(format!("CVSS {} → {}", old.cvss31_score.or(old.cvss40_score).map(|s| format!("{s:.1}")).unwrap_or("–".into()), merged.cvss31_score.or(merged.cvss40_score).map(|s| format!("{s:.1}")).unwrap_or("–".into()))); }
                                if changed_sev { changes.push(format!("severity {} → {}", old.severity, merged.severity)); }
                                if changed_summary { changes.push("description".into()); }
                                if changed_products { changes.push("affected products".into()); }
                                if changed_refs { changes.push("references".into()); }
                                let mod_key = merged.modified.clone().unwrap_or_default();
                                new_items.push(NewFeedItem {
                                    event_type: "cve_update".into(), source: "NVD".into(), source_id: format!("{}:{}", merged.id, mod_key),
                                    source_url: Some(link.clone()), cve_id: Some(merged.id.clone()),
                                    title: format!("{} updated — {}", merged.id, changes.join(", ")),
                                    summary: truncate(merged.summary.as_deref().unwrap_or(""), 400),
                                    severity: Some(sev.clone()), cvss_score: merged.cvss31_score.or(merged.cvss40_score),
                                    affected_products: products.clone(), original_link: Some(link.clone()), published_at: Some(crate::db::now()),
                                    payload: Some(json!({"changes": changes, "previous": {"status": old.status, "severity": old.severity, "cvss": old.cvss31_score.or(old.cvss40_score), "summary": truncate(old.summary.as_deref().unwrap_or(""), 400)}})),
                                    ..Default::default()
                                });
                            }
                            // A rejected CVE may be a duplicate of the one that replaced it.
                            if changed_status && merged.status == "Rejected" {
                                push_rejected_duplicate(db, &mut new_items, &merged, &products, &link, &sev);
                            }
                        }
                    }
                }
            }
            inserted += batch_new;
            start_index += per_page.max(vulns.len().max(1));
            tokio::time::sleep(std::time::Duration::from_millis(cfg.delay_ms)).await;
            if start_index >= total || vulns.is_empty() { break; }
            if pages >= cfg.max_pages || budget <= 0 {
                // Window is larger than this run's request budget: remember exactly
                // where to resume so the next run continues the cursor.
                if !r_st.is_object() { r_st = json!({}); }
                r_st["resume_sig"] = json!(win_sig);
                r_st["resume_idx"] = json!(start_index);
                r_st["resume_end"] = json!(r_end);
                match window {
                    Window::Modified(a, b) => { r_st["mod_open"] = json!(true); r_st["mod_cursor_start"] = json!(a); r_st["mod_cursor_end"] = json!(b); }
                    Window::Published(a, _b) => { r_st["pub_open"] = json!(true); r_st["pub_cursor_start"] = json!(a); }
                }
                db.set_source_state("nvd", &r_st)?;
                r_sig = win_sig.clone();
                window_open_left = true;
                break;
            }
        }
        budget = budget.saturating_sub(pages);
        let sig_now = db.get_source_state("nvd")["resume_sig"].as_str().map(|s| s.to_string()).unwrap_or_default();
        let finished_all = sig_now != win_sig;
        if finished_all {
            match window {
                Window::Modified(..) => { mod_done_all = true; }
                Window::Published(..) => { pub_done_all = true; }
            }
        }
        if wi + 1 < windows.len() && budget > 0 { tokio::time::sleep(std::time::Duration::from_millis(cfg.delay_ms)).await; }
    }
    if budget <= 0 && !window_open_left { mod_done_all = false; pub_done_all = false; }

    if !any_success {
        return Err(anyhow!(last_error_window.map(|(_, e)| e).unwrap_or_else(|| "NVD sync failed".into())));
    }
    let summary = ingest_batch(db, &new_items, "high")?;
    let mut st = state.clone();
    if !st.is_object() { st = json!({}); }
    let adv = now_dt - Duration::seconds(120);
    if mod_done_all { st["last_mod"] = json!(format_nvd_time(adv)); st["mod_open"] = json!(false); }
    if pub_done_all { st["last_pub"] = json!(format_nvd_time(adv)); st["pub_open"] = json!(false); }
    st["last_backfill_days"] = json!(backfill_days);
    st["last_error"] = match &last_error_window { Some((_, e)) => json!(e), None => Value::Null };
    db.set_source_state("nvd", &st)?;
    let mut detail = format!("{} CVEs seen, {} new feed items ({} after dedup)", fetched, summary.inserted, summary.skipped);
    if let Some((_, e)) = &last_error_window { detail.push_str(&format!(" · partial: {e}")); }
    let partial = last_error_window.is_some();
    Ok(SourceSyncResult::from_ingest(fetched, &summary, detail, partial))
}

/// Legacy tuple API retained for callers outside the engine.
pub async fn sync(db: &Db, client: &reqwest::Client) -> Result<(i64, i64, String)> {
    Ok(sync_structured(db, client).await?.into_legacy())
}

fn push_rejected_duplicate(db: &Db, out: &mut Vec<NewFeedItem>, rejected: &Cve, products: &[String], link: &str, sev: &str) {
    // Try to find the replacement/reason in the description ("Rejected reason: ... Duplicate of CVE-...")
    let text = rejected.technical_details.clone().unwrap_or_default();
    let re = regex::Regex::new(r"(CVE-\d{4}-\d{4,})").ok();
    if let Some(caps) = re {
        if let Some(m) = caps.captures(&text) {
            let other = m.get(1).map(|m| m.as_str().to_string()).unwrap_or_default();
            if other != rejected.id {
                out.push(NewFeedItem {
                    event_type: "patch".into(), source: "NVD".into(), source_id: format!("{}:replaced-by:{}", rejected.id, other),
                    source_url: Some(link.to_string()), cve_id: Some(rejected.id.clone()),
                    title: format!("{} was rejected as a duplicate of {} — prefer {}", rejected.id, other, other),
                    summary: truncate(&text, 300), severity: Some(sev.to_string()), affected_products: products.to_vec(),
                    original_link: Some(link.to_string()), payload: Some(json!({"prefer": other})), ..Default::default()
                });
                // If we already hold the preferred CVE, merge merged_ids so both resolve.
                if let (Ok(Some(rep)), Ok(Some(dup))) = (get_cve(db, &other), get_cve(db, &rejected.id)) {
                    let mut rep2 = rep;
                    let mut d2 = dup;
                    merge_cve(&mut rep2, &d2);
                    crate::cve::uniq_push(&mut rep2.merged_ids, d2.id.clone());
                    d2.merged_ids.clear();
                    let _ = upsert_cve(db, &rep2);
                }
            }
        }
    }
}

/// Sync one specific CVE (used for enrichment of local findings).
pub async fn fetch_cve(client: &reqwest::Client, cve_id: &str, api_key: Option<&str>) -> Result<Option<Cve>> {
    let params = vec![("cveId", cve_id.to_string())];
    let page = fetch_page(client, &params, api_key).await.map_err(|e| anyhow!(e))?;
    let vulns = page.get("vulnerabilities").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut map: HashMap<String, Cve> = HashMap::new();
    if let Some(v) = vulns.first() {
        if let Some((cve, _, _)) = parse_nvd_cve(v) {
            map.insert(cve.id.clone(), cve);
        }
    }
    Ok(map.remove(&cve_id.to_uppercase()).or_else(|| map.into_values().next()))
}

/// Enrich CVEs involved in local findings that NVD does not know yet (and mark
/// assets on feed items once findings exist).
pub async fn enrich_local_cves(db: &Db, client: &reqwest::Client, limit: usize) -> Result<usize> {
    let ids: Vec<String> = db.tx(|tx| {
        let mut stmt = tx.prepare(
            "SELECT DISTINCT cve_id FROM findings WHERE cve_id IS NOT NULL AND status != 'ignored' AND cve_id NOT IN (SELECT id FROM cves WHERE nvd_synced = 1) LIMIT ?1",
        )?;
        let rows = stmt.query_map(rusqlite::params![limit as i64], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(rows)
    })?;
    if ids.is_empty() { return Ok(0); }
    let api_key = db.get_setting("nvd_api_key").and_then(|v| v.as_str().map(|s| s.to_string())).filter(|s| !s.is_empty());
    let mut n = 0;
    let mut items: Vec<NewFeedItem> = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        if i > 0 { tokio::time::sleep(std::time::Duration::from_millis(6200)).await; }
        match fetch_cve(client, id, api_key.as_deref()).await {
            Ok(Some(mut cve)) => {
                let existing = get_cve(db, id)?;
                let mut merged = existing.unwrap_or_else(|| cve.clone());
                cve.created_at = merged.created_at.clone();
                merge_cve(&mut merged, &cve);
                merged.local_match = true;
                upsert_cve(db, &merged)?;
                n += 1;
                let products: Vec<String> = merged.affected_products.iter().take(6).map(|p| format!("{} {}", p.vendor, p.product)).collect();
                let link = format!("https://nvd.nist.gov/vuln/detail/{}", merged.id);
                items.push(NewFeedItem {
                    event_type: "cve_update".into(), source: "NVD".into(), source_id: format!("{}:local-enrich:{}", merged.id, merged.modified.clone().unwrap_or_default()),
                    source_url: Some(link.clone()), cve_id: Some(merged.id.clone()),
                    title: format!("{} — analysis added for a component in your projects", merged.id),
                    summary: truncate(merged.summary.as_deref().unwrap_or(""), 400), severity: Some(merged.severity.clone()),
                    cvss_score: merged.cvss31_score.or(merged.cvss40_score), epss_score: merged.epss_score,
                    affected_products: products, original_link: Some(link), published_at: Some(now()),
                    ..Default::default()
                });
            }
            Ok(None) => {}
            Err(e) => db.log("warn", &format!("nvd enrich {id}: {e:#}")),
        }
    }
    let summary = ingest_batch(db, &items, "high")?;
    let _ = summary;
    db.tx(|tx| {
        let ids: Vec<String> = tx.prepare("SELECT DISTINCT cve_id FROM findings WHERE cve_id IS NOT NULL AND status != 'ignored'")?
            .query_map([], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        for id in ids { crate::feed::attach_assets_to_existing_feed(tx, &id)?; }
        Ok(())
    })?;
    // keep cooldown semantics: no extra notifications for enrichment (they are cve_update with existing CVE)
    let _ = contains_ci;
    let _ = add_minutes;
    Ok(n)
}

#[allow(dead_code)]
pub fn outcome(source: &str) -> SyncOutcome { SyncOutcome { source: source.into(), ..Default::default() } }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvd_timestamps_keep_milliseconds() {
        let dt = crate::time_util::parse_rfc3339("2026-01-02T03:04:05.006007008Z").unwrap();
        assert_eq!(format_nvd_time(dt), "2026-01-02T03:04:05.006Z");
    }
}
