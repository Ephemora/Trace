//! OSV.dev adapter.
//! 1. Re-checks every package version tracked in the local inventory against
//!    OSV (querybatch) and announces newly published or changed advisories.
//! 2. Polls OSV's per-ecosystem advisory stream (/v1/poll) for the most recent
//!    advisories in the ecosystems this installation actually uses.

use crate::cve::{effective_severity, get_cve, merge_cve, normalize_cve_id, upsert_cve};
use crate::db::{now, Db};
use crate::feed::{ingest_batch, NewFeedItem};
use crate::models::*;
use crate::util::{clean_text, truncate};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};

use super::nvd::format_nvd_time;
use super::SourceSyncResult;

pub struct OsvVuln {
    pub id: String,
    pub aliases: Vec<String>,
    pub cve: Option<String>,
    pub summary: String,
    pub details: String,
    pub severity: String,
    pub score: Option<f64>,
    pub cvss31_vector: Option<String>,
    pub cvss40_vector: Option<String>,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub cwes: Vec<String>,
    pub refs: Vec<Reference>,
    pub affected: Vec<AffectedProduct>,
    pub fixed: Vec<String>,
    pub workaround: Option<String>,
    pub package_names: Vec<String>,
    pub ecosystems: Vec<String>,
}

pub fn ecosystem_from_osv(e: &str) -> String {
    match e {
        "npm" => "npm".into(),
        "PyPI" => "pypi".into(),
        "crates.io" => "cargo".into(),
        "Go" => "go".into(),
        "Maven" => "maven".into(),
        "NuGet" => "nuget".into(),
        "RubyGems" => "gem".into(),
        "Packagist" => "composer".into(),
        "Hex" => "hex".into(),
        "Pub" => "pub".into(),
        "Debian" | "Ubuntu" | "Alpine" | "Rocky Linux" | "Red Hat" | "SUSE" | "Wolfi" | "Chainguard" => "os".into(),
        other => other.to_lowercase(),
    }
}

pub fn parse_osv(v: &Value) -> Option<OsvVuln> {
    let id = v.get("id")?.as_str()?.to_string();
    let aliases: Vec<String> = v.get("aliases").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let cve = aliases.iter().find(|a| a.starts_with("CVE-")).cloned().or_else(|| normalize_cve_id(&id));
    let summary = v.get("summary").and_then(|s| s.as_str()).unwrap_or("").to_string();
    let details = clean_text(v.get("details").and_then(|s| s.as_str()).unwrap_or(""));
    let mut cvss31_score = None;
    let mut cvss40_score = None;
    let mut cvss31_vector = None;
    let mut cvss40_vector = None;
    if let Some(sev) = v.get("severity").and_then(|s| s.as_array()) {
        for s in sev {
            let ty = s.get("type").and_then(|t| t.as_str()).unwrap_or("");
            let score = s.get("score").and_then(|t| t.as_str()).unwrap_or("");
            if ty == "CVSS_V3" && cvss31_vector.is_none() {
                cvss31_vector = Some(score.to_string());
                cvss31_score = crate::cvss::score_v3(score);
            } else if ty == "CVSS_V4" && cvss40_vector.is_none() {
                cvss40_vector = Some(score.to_string());
                cvss40_score = crate::cvss::score_v4(score);
            }
        }
    }
    let mut severity = "unknown".to_string();
    if let Some(s) = v.pointer("/database_specific/severity").and_then(|s| s.as_str()) {
        severity = severity_from_label(s).to_string();
    }
    if severity == "unknown" {
        if let Some(sc) = cvss31_score.or(cvss40_score) {
            severity = severity_from_score(sc).to_string();
        }
    }
    let cwes: Vec<String> = v.pointer("/database_specific/cwe_ids").and_then(|c| c.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect()).unwrap_or_default();
    let mut refs: Vec<Reference> = Vec::new();
    if let Some(rs) = v.get("references").and_then(|r| r.as_array()) {
        for r in rs {
            let url = r.get("url").and_then(|u| u.as_str()).unwrap_or("").to_string();
            if url.is_empty() { continue; }
            let ty = r.get("type").and_then(|t| t.as_str()).unwrap_or("REFERENCE").to_string();
            if !refs.iter().any(|x| x.url == url) {
                refs.push(Reference { url: url.clone(), tags: vec![ty.clone()], source: Some("OSV".into()) });
            }
            if ty == "EVIDENCE" && url.contains("github.com") && (url.contains("/commit/") || url.contains("/pull/")) && !url.to_lowercase().contains("advisories") {
                // Patches are collected as fix evidence below
            }
        }
    }
    let mut affected: Vec<AffectedProduct> = Vec::new();
    let mut fixed: Vec<String> = Vec::new();
    let mut package_names: Vec<String> = Vec::new();
    let mut ecosystems: Vec<String> = Vec::new();
    if let Some(arr) = v.get("affected").and_then(|a| a.as_array()) {
        for a in arr {
            let pkg = a.get("package").cloned().unwrap_or(Value::Null);
            let name = pkg.get("name").and_then(|n| n.as_str()).unwrap_or("").to_string();
            let eco = pkg.get("ecosystem").and_then(|n| n.as_str()).unwrap_or("").to_string();
            if name.is_empty() { continue; }
            if !package_names.contains(&name) { package_names.push(name.clone()); }
            let e = ecosystem_from_osv(&eco);
            if !ecosystems.contains(&e) { ecosystems.push(e.clone()); }
            let mut versions_ranges: Vec<String> = Vec::new();
            if let Some(ranges) = a.get("ranges").and_then(|r| r.as_array()) {
                for r in ranges {
                    let ty = r.get("type").and_then(|t| t.as_str()).unwrap_or("ECOSYSTEM");
                    let events = r.get("events").and_then(|e| e.as_array()).cloned().unwrap_or_default();
                    for ev in &events {
                        if let Some(f) = ev.get("fixed").and_then(|f| f.as_str()) {
                            if !fixed.contains(&f.to_string()) { fixed.push(f.to_string()); }
                            let intro = events.iter().find_map(|x| x.get("introduced").and_then(|i| i.as_str()));
                            let rng = match intro {
                                Some("0") | Some("") | None => format!("< {f}"),
                                Some(i) => format!(">= {i}, < {f}"),
                            };
                            versions_ranges.push(rng);
                        } else if let Some(l) = ev.get("last_affected").and_then(|l| l.as_str()) {
                            versions_ranges.push(format!("<= {l}"));
                        } else if ev.get("limit").is_some() {
                            versions_ranges.push("all versions of the listed range".into());
                        }
                    }
                    let _ = ty;
                }
            }
            if versions_ranges.is_empty() {
                if let Some(vers) = a.get("versions").and_then(|x| x.as_array()) {
                    let vs: Vec<String> = vers.iter().take(5).filter_map(|x| x.as_str().map(|s| s.to_string())).collect();
                    if !vs.is_empty() { versions_ranges.push(vs.join(", ")); }
                }
            }
            let versions = if versions_ranges.is_empty() { "unspecified".to_string() } else { versions_ranges.join("; ") };
            let vendor = name.split('/').next().unwrap_or(&name).to_string();
            affected.push(AffectedProduct { vendor, product: name.clone(), versions, cpe: None, ecosystem: Some(e) });
        }
    }
    // dedupe affected
    let mut seen = Vec::new();
    affected.retain(|a| { let k = format!("{}|{}|{}", a.vendor, a.product, a.versions); if seen.contains(&k) { false } else { seen.push(k); true } });
    let workaround = v.get("database_specific").and_then(|d| d.get("workarounds")).and_then(|w| w.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect::<Vec<_>>()).filter(|v| !v.is_empty()).map(|v| v.join("\n"));
    let _ = effective_severity;
    Some(OsvVuln {
        id,
        aliases,
        cve,
        summary,
        details,
        severity,
        score: cvss31_score.or(cvss40_score),
        cvss31_vector,
        cvss40_vector,
        published: v.get("published").and_then(|s| s.as_str()).map(|s| s.to_string()),
        modified: v.get("modified").and_then(|s| s.as_str()).map(|s| s.to_string()),
        cwes,
        refs,
        affected,
        fixed,
        workaround,
        package_names,
        ecosystems,
    })
}

/// True when the incoming record's `modified` timestamp is at least as new as
/// the one stored on the CVE row. Timestamps across feeds are not always full
/// RFC 3339, so parse when both parse and fall back to a string comparison
/// (OSV/NVD stamps are UTC and zero-padded; within one format lexicographic
/// order matches chronological order). A missing stored stamp never blocks a
/// refresh; a missing incoming stamp cannot prove freshness.
fn record_not_older(incoming: Option<&str>, stored: Option<&str>) -> bool {
    let Some(incoming) = incoming.map(str::trim).filter(|s| !s.is_empty()) else { return false };
    let Some(stored) = stored.map(str::trim).filter(|s| !s.is_empty()) else { return true };
    match (chrono::DateTime::parse_from_rfc3339(incoming), chrono::DateTime::parse_from_rfc3339(stored)) {
        (Ok(a), Ok(b)) => a >= b,
        _ => incoming >= stored,
    }
}

pub fn upsert_osv_cve(db: &Db, v: &OsvVuln) -> Result<()> {
    let primary = v.cve.clone().unwrap_or_else(|| v.id.clone());
    let existing = get_cve(db, &primary)?;
    let mut inc = Cve {
        id: primary.clone(),
        title: if v.summary.is_empty() { None } else { Some(v.summary.clone()) },
        summary: if v.summary.is_empty() { None } else { Some(truncate(&v.summary, 1000)) },
        technical_details: if v.details.is_empty() { None } else { Some(truncate(&v.details, 6000)) },
        published: v.published.clone(),
        modified: v.modified.clone(),
        severity: v.severity.clone(),
        cvss31_score: if v.cvss31_vector.is_some() { v.score } else { None },
        cvss31_vector: v.cvss31_vector.clone(),
        cvss40_score: if let Some(vec) = &v.cvss40_vector { crate::cvss::score_v4(vec) } else { None },
        cvss40_vector: v.cvss40_vector.clone(),
        cwes: v.cwes.clone(),
        affected_products: v.affected.clone(),
        references: v.refs.clone(),
        fix_versions: v.fixed.clone(),
        workarounds: v.workaround.clone().into_iter().collect(),
        merged_ids: if v.cve.is_some() { vec![v.id.clone()] } else { vec![] },
        osv_synced: true,
        created_at: now(),
        updated_at: now(),
        ..Default::default()
    };
    // Welle 3 branch-list consolidation — an OSV record carries the COMPLETE
    // current fix-branch list of its affected ranges, so the stored list is
    // refreshed per source record instead of unioned forever (CVE-2026-39365
    // kept the dead 6.4.2 branch because every re-sync unioned):
    // - same record, not older (re-published feed record): REPLACE below —
    //   branches the source dropped are dead; alternatives it still lists
    //   (backports of other majors, other minor lines) survive.
    // - same record, older snapshot (typical: osv-scanner replaying a lagging
    //   local DB through scan::ingest_osv_output): SKIP the incoming fix list
    //   — never roll back, never re-add dropped branches; stored modified stays.
    // - different record (new source aliasing the same CVE): UNION — branch
    //   lists of different records/sources complement each other.
    let same_record = existing.as_ref().map_or(false, |e| e.merged_ids.iter().any(|m| m == &v.id) || e.id == v.id);
    let fresh_refresh = same_record && record_not_older(v.modified.as_deref(), existing.as_ref().and_then(|e| e.modified.as_deref()));
    if same_record && !fresh_refresh {
        inc.fix_versions.clear();
        inc.modified = None;
    }
    let mut merged = existing.unwrap_or_else(|| inc.clone());
    if v.cve.is_some() { crate::cve::uniq_push(&mut merged.merged_ids, v.id.clone()); }
    merge_cve(&mut merged, &inc);
    if fresh_refresh { merged.fix_versions = v.fixed.clone(); }
    merged.updated_at = now();
    upsert_cve(db, &merged)?;
    Ok(())
}

async fn get_vuln(client: &reqwest::Client, id: &str) -> Result<OsvVuln> {
    let res = client.get(format!("https://api.osv.dev/v1/vulns/{id}")).send().await?;
    if !res.status().is_success() {
        return Err(anyhow!("OSV vuln {id}: HTTP {}", res.status()));
    }
    let v: Value = crate::util::json_capped(res, crate::util::MAX_API_BODY_BYTES).await?;
    parse_osv(&v).ok_or_else(|| anyhow!("OSV vuln {id}: unparsable"))
}

pub async fn sync_structured(db: &Db, client: &reqwest::Client) -> Result<SourceSyncResult> {
    let state = db.get_source_state("osv");
    let known: std::collections::HashMap<String, String> = state
        .get("known")
        .and_then(|k| k.as_object())
        .map(|o| o.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
        .unwrap_or_default();
    let had_state = state.get("initialized").and_then(|v| v.as_bool()).unwrap_or(false);

    // 1. Packages tracked locally
    let pkgs: Vec<(String, String, String)> = db.tx(|tx| {
        let mut stmt = tx.prepare("SELECT DISTINCT ecosystem, name, version FROM components WHERE version IS NOT NULL AND version != '' AND is_container = 0 LIMIT 3000")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })?;
    let osv_eco = |e: &str| -> Option<&'static str> {
        match e {
            "npm" => Some("npm"), "pypi" => Some("PyPI"), "cargo" => Some("crates.io"), "go" => Some("Go"), "maven" => Some("Maven"),
            "nuget" => Some("NuGet"), "gem" => Some("RubyGems"), "composer" => Some("Packagist"), "hex" => Some("Hex"),
            "apk" => Some("Alpine"), "deb" => Some("Debian"), "rpm" => {
                Some("Debian") // unknown distro: best effort, OSV-Scanner covers OS packages precisely
            }
            _ => None,
        }
    };
    let mut queries: Vec<(String, Value)> = Vec::new();
    for (eco, name, ver) in &pkgs {
        let Some(e) = osv_eco(eco) else { continue };
        if eco == "rpm" { continue; }
        queries.push((format!("{name}@{ver}"), json!({"package": {"ecosystem": e, "name": name}, "version": ver})));
    }
    let mut found_ids: Vec<(String, String, String)> = Vec::new(); // id, modified, query key
    for chunk in queries.chunks(500) {
        let body = json!({"queries": chunk.iter().map(|(_, q)| q.clone()).collect::<Vec<_>>()});
        let res = client.post("https://api.osv.dev/v1/querybatch").json(&body).timeout(std::time::Duration::from_secs(90)).send().await?;
        if !res.status().is_success() { return Err(anyhow!("OSV querybatch HTTP {}", res.status())); }
        let out: Value = crate::util::json_capped(res, crate::util::MAX_FEED_BODY_BYTES).await?;
        if let Some(results) = out.get("results").and_then(|r| r.as_array()) {
            for (i, r) in results.iter().enumerate() {
                let key = &chunk[i].0;
                if let Some(vulns) = r.get("vulns").and_then(|v| v.as_array()) {
                    for v in vulns {
                        if let (Some(id), Some(m)) = (v.get("id").and_then(|x| x.as_str()), v.get("modified").and_then(|x| x.as_str())) {
                            found_ids.push((id.to_string(), m.to_string(), key.clone()));
                        }
                    }
                }
            }
        }
    }
    let mut new_or_changed: Vec<(String, String)> = Vec::new();
    for (id, modified, _) in &found_ids {
        if known.get(id).map(|k| k != modified).unwrap_or(true) && !new_or_changed.iter().any(|(x, _)| x == id) {
            new_or_changed.push((id.clone(), modified.clone()));
        }
    }
    let mut items: Vec<NewFeedItem> = Vec::new();
    let mut fetched = 0i64;
    let mut partial = false;
    let mut track_known: Vec<(String, String)> = found_ids.iter().map(|(id, m, _)| (id.clone(), m.clone())).collect();
    let mut discovered: Vec<OsvVuln> = Vec::new();
    for (id, _m) in new_or_changed.iter().take(80) {
        match get_vuln(client, id).await {
            Ok(v) => { fetched += 1; discovered.push(v); }
            Err(e) => { partial = true; db.log("warn", &format!("osv: {e:#}")); },
        }
    }
    for v in &discovered {
        upsert_osv_cve(db, v)?;
        let cve = v.cve.clone();
        let product_list: Vec<String> = v.affected.iter().take(6).map(|a| format!("{} {}", a.vendor, a.product)).collect();
        let link = if let Some(c) = &cve { format!("https://nvd.nist.gov/vuln/detail/{c}") } else { format!("https://osv.dev/vulnerability/{}", v.id) };
        let is_new = !known.contains_key(&v.id);
        items.push(NewFeedItem {
            event_type: "advisory".into(), source: "OSV".into(), source_id: format!("{}:{}", v.id, v.modified.clone().unwrap_or_default()),
            source_url: Some(format!("https://osv.dev/vulnerability/{}", v.id)), cve_id: cve.clone(), other_id: Some(v.id.clone()),
            title: format!("{} — {} (affects your dependencies)", if let Some(c) = &cve { format!("{c} / {}", v.id) } else { v.id.clone() }, truncate(if v.summary.is_empty() { &v.id } else { &v.summary }, 110)),
            summary: truncate(if v.summary.is_empty() { &v.details } else { &v.summary }, 500),
            technical_details: Some(truncate(&v.details, 4000)), severity: Some(v.severity.clone()), cvss_score: v.score,
            affected_products: product_list, original_link: Some(link), published_at: v.modified.clone(),
            payload: Some(json!({"fixed": v.fixed, "ecosystems": v.ecosystems, "new": is_new})), ..Default::default()
        });
    }

    // 2. Advisory stream for ecosystems in use
    let ecos: Vec<String> = db.tx(|tx| {
        let mut stmt = tx.prepare("SELECT DISTINCT ecosystem FROM components")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(rows)
    })?;
    let mut stream_ecos: Vec<&'static str> = Vec::new();
    for e in &ecos {
        if let Some(x) = osv_eco(e) { if !stream_ecos.contains(&x) && x != "Debian" { stream_ecos.push(x); } }
    }
    if stream_ecos.is_empty() { stream_ecos = vec!["npm", "PyPI", "Go"]; }
    let last_poll = state.get("last_poll").and_then(|v| v.as_str()).and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&chrono::Utc));
    let window_end = chrono::Utc::now() - chrono::Duration::minutes(2);
    let poll_start = last_poll.unwrap_or_else(|| window_end - chrono::Duration::hours(if had_state { 2 } else { 6 }));
    if window_end > poll_start {
        for eco in &stream_ecos {
            let after = format_nvd_time(poll_start).replace(".000Z", "Z");
            let url = format!("https://api.osv.dev/v1/poll?ecosystem={}&after={}", urlencoding::encode(eco), urlencoding::encode(&after));
            let res = client.get(&url).timeout(std::time::Duration::from_secs(60)).send().await;
            let Ok(res) = res else { partial = true; continue; };
            if !res.status().is_success() { partial = true; continue; }
            let mut text = match crate::util::read_body_capped(res, crate::util::MAX_FEED_BODY_BYTES).await {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(_) => { partial = true; String::new() }
            };
            // /v1/poll returns newline-delimited JSON objects.
            for line in text.split('\n') {
                let line = line.trim();
                if line.is_empty() { continue; }
                let Ok(val) = serde_json::from_str::<Value>(line) else { partial = true; continue; };
                let modified = val.get("modified").and_then(|m| m.as_str()).unwrap_or("").to_string();
                if let Some(v) = parse_osv(&val) {
                    fetched += 1;
                    track_known.push((v.id.clone(), modified.clone()));
                    upsert_osv_cve(db, &v)?;
                    let cve = v.cve.clone();
                    let product_list: Vec<String> = v.affected.iter().take(6).map(|a| format!("{} {}", a.vendor, a.product)).collect();
                    let link = if let Some(c) = &cve { format!("https://nvd.nist.gov/vuln/detail/{c}") } else { format!("https://osv.dev/vulnerability/{}", v.id) };
                    let title = if cve.is_some() { format!("{} — {}", v.id, truncate(if v.summary.is_empty() { &v.id } else { &v.summary }, 120)) } else { format!("{} — {}", v.id, truncate(if v.summary.is_empty() { &v.id } else { &v.summary }, 120)) };
                    items.push(NewFeedItem {
                        event_type: "advisory".into(), source: "OSV".into(), source_id: format!("{}:{}", v.id, modified),
                        source_url: Some(format!("https://osv.dev/vulnerability/{}", v.id)), cve_id: cve.clone(), other_id: Some(v.id.clone()),
                        title, summary: truncate(if v.summary.is_empty() { &v.details } else { &v.summary }, 500),
                        technical_details: Some(truncate(&v.details, 4000)), severity: Some(v.severity.clone()), cvss_score: v.score,
                        affected_products: product_list, original_link: Some(link), published_at: Some(modified.clone()),
                        payload: Some(json!({"fixed": v.fixed, "ecosystems": v.ecosystems, "stream": eco})), ..Default::default()
                    });
                }
            }
            text.clear();
        }
    }
    let summary = ingest_batch(db, &items, "high")?;
    // Persist known advisory ids (bounded)
    let mut known_map = state.get("known").and_then(|k| k.as_object()).cloned().unwrap_or_default();
    known_map.clear();
    track_known.sort_by(|a, b| a.0.cmp(&b.0));
    track_known.dedup_by(|a, b| a.0 == b.0);
    for (id, m) in track_known.into_iter().rev().take(5000) {
        known_map.insert(id, Value::String(m));
    }
    let st = json!({"initialized": true, "known": Value::Object(known_map), "last_poll": format_nvd_time(poll_start.max(window_end))});
    db.set_source_state("osv", &st)?;
    Ok(SourceSyncResult::from_ingest(fetched, &summary, format!("{} advisories checked against {} packages, {} new items", fetched, pkgs.len(), summary.inserted), partial))
}

pub async fn sync(db: &Db, client: &reqwest::Client) -> Result<(i64, i64, String)> {
    Ok(sync_structured(db, client).await?.into_legacy())
}

/// Ad-hoc: refresh advisories for one component (used by patches). Returns OSV vuln ids.
pub async fn advisories_for_package(client: &reqwest::Client, ecosystem: &str, name: &str, version: &str) -> Vec<String> {
    let eco = match ecosystem {
        "npm" => "npm", "pypi" => "PyPI", "cargo" => "crates.io", "go" => "Go", "maven" => "Maven", "nuget" => "NuGet", "gem" => "RubyGems", _ => return vec![],
    };
    let body = json!({"query": {"package": {"ecosystem": eco, "name": name}, "version": version}});
    let Ok(res) = client.post("https://api.osv.dev/v1/query").json(&body).send().await else { return vec![] };
    let Ok(v) = crate::util::json_capped(res, crate::util::MAX_API_BODY_BYTES).await else { return vec![] };
    v.get("vulns").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|x| x.get("id").and_then(|i| i.as_str()).map(|s| s.to_string())).collect()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;

    /// Real OSV record shape (npm advisory, ECOSYSTEM range with
    /// introduced/fixed events) as delivered by /v1/vulns, /v1/poll and the
    /// osv-scanner output that `scan::ingest_osv_output` replays. `fixed`
    /// carries the record's COMPLETE fix-branch list — exactly what
    /// `parse_osv` flattens into `OsvVuln::fixed`.
    fn osv_record(id: &str, cve_alias: Option<&str>, modified: &str, fixed: &[&str]) -> Value {
        let mut events = vec![json!({"introduced": "5.0.0"})];
        for f in fixed { events.push(json!({"fixed": f})); }
        let mut rec = json!({
            "id": id,
            "modified": modified,
            "summary": "Vite dev server file disclosure",
            "details": "The dev server serves files outside the root.",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [{
                "package": {"name": "vite", "ecosystem": "npm"},
                "ranges": [{"type": "ECOSYSTEM", "events": events}]
            }],
            "references": [{"type": "WEB", "url": "https://example.com/advisory"}],
            "database_specific": {"severity": "MODERATE"}
        });
        if let Some(cve) = cve_alias {
            rec["aliases"] = json!([cve]);
        }
        rec
    }

    fn sync_record(db: &Db, rec: &Value) {
        let v = parse_osv(rec).expect("fixture must parse as an OSV record");
        upsert_osv_cve(db, &v).unwrap();
    }

    fn row(db: &Db, id: &str) -> crate::models::Cve {
        crate::cve::get_cve(db, id).unwrap().expect("cve row exists")
    }

    /// Welle 3 branch-list consolidation: re-publishing the SAME OSV record
    /// (modified bumped) with a new branch list must REPLACE the stored list.
    /// The source dropped the 6.4.2 branch — union would keep it forever as a
    /// dead branch (evidence: CVE-2026-39365 stored ["8.0.5","7.3.2","6.4.2"]
    /// while upstream moved the branch to 6.4.4/6.4.6, and every explanation
    /// kept showing 6.4.2).
    #[test]
    fn refresh_replaces_superseded_branch_list() {
        let db = Db::open_in_memory().unwrap();
        sync_record(&db, &osv_record("GHSA-4w7w-66w2-5vf9", Some("CVE-2026-39365"), "2026-09-10T03:50:42Z", &["6.4.2"]));
        assert_eq!(row(&db, "CVE-2026-39365").fix_versions, vec!["6.4.2"]);
        sync_record(&db, &osv_record("GHSA-4w7w-66w2-5vf9", Some("CVE-2026-39365"), "2026-12-17T10:00:00Z", &["6.4.4", "6.4.6"]));
        let fixes = row(&db, "CVE-2026-39365").fix_versions;
        assert_eq!(fixes, vec!["6.4.4", "6.4.6"], "same-record refresh must replace the stored branch list");
        assert!(!fixes.contains(&"6.4.2".to_string()), "branch the source dropped must not survive");
    }

    /// Counter-case: alternative branches (other minor lines / backports) are
    /// legitimate. As long as the source still lists both, a refresh keeps
    /// both — consolidation must stay faithful to the source, never invent
    /// version heuristics that drop listed branches.
    #[test]
    fn refresh_keeps_alternative_branches_the_source_still_lists() {
        let db = Db::open_in_memory().unwrap();
        sync_record(&db, &osv_record("GHSA-alt-branch-0001", Some("CVE-2026-3901"), "2026-09-10T03:50:42Z", &["6.3.0", "6.4.6"]));
        sync_record(&db, &osv_record("GHSA-alt-branch-0001", Some("CVE-2026-3901"), "2026-12-17T10:00:00Z", &["6.3.0", "6.4.6"]));
        assert_eq!(row(&db, "CVE-2026-3901").fix_versions, vec!["6.3.0", "6.4.6"], "branches the source still lists stay");
    }

    /// A DIFFERENT OSV record aliasing the same CVE is a different source:
    /// its first ingest unions its branches into the stored list (multi-
    /// package CVEs complement each other; provenance per branch would need a
    /// schema change — out of scope here).
    #[test]
    fn new_record_unions_into_existing_cve() {
        let db = Db::open_in_memory().unwrap();
        sync_record(&db, &osv_record("GHSA-record-one-001", Some("CVE-2026-3902"), "2026-09-10T03:50:42Z", &["6.4.4"]));
        sync_record(&db, &osv_record("GHSA-record-two-002", Some("CVE-2026-3902"), "2026-09-11T03:50:42Z", &["2.1.0"]));
        assert_eq!(row(&db, "CVE-2026-3902").fix_versions, vec!["6.4.4", "2.1.0"], "new record = new source: union");
    }

    /// A STALE snapshot of an already-merged record (typical: osv-scanner
    /// replaying an older local DB through scan::ingest_osv_output) must
    /// neither roll the stored list back nor re-add branches the source has
    /// since dropped. Metadata stays at the newer state too.
    #[test]
    fn stale_snapshot_neither_rolls_back_nor_readds_dropped_branches() {
        let db = Db::open_in_memory().unwrap();
        sync_record(&db, &osv_record("GHSA-stale-0001", Some("CVE-2026-3903"), "2026-09-10T03:50:42Z", &["6.4.2"]));
        sync_record(&db, &osv_record("GHSA-stale-0001", Some("CVE-2026-3903"), "2026-12-17T10:00:00Z", &["6.4.4", "6.4.6"]));
        // Stale replay: old modified timestamp, old branch list.
        sync_record(&db, &osv_record("GHSA-stale-0001", Some("CVE-2026-3903"), "2026-09-10T03:50:42Z", &["6.4.2"]));
        let cve = row(&db, "CVE-2026-3903");
        assert_eq!(cve.fix_versions, vec!["6.4.4", "6.4.6"], "stale snapshot must not re-add the dropped branch");
        assert_eq!(cve.modified.as_deref(), Some("2026-12-17T10:00:00Z"), "stale snapshot must not roll back the stored modified");
    }

    /// Records without a CVE alias are stored under their own id
    /// (merged_ids stays empty) — the same-record detection must still fire
    /// via `existing.id == record id`, or their refreshes would union forever.
    #[test]
    fn self_id_record_refresh_replaces() {
        let db = Db::open_in_memory().unwrap();
        sync_record(&db, &osv_record("GHSA-no-alias-0001", None, "2026-09-10T03:50:42Z", &["1.0.0"]));
        assert_eq!(row(&db, "GHSA-no-alias-0001").fix_versions, vec!["1.0.0"]);
        sync_record(&db, &osv_record("GHSA-no-alias-0001", None, "2026-12-17T10:00:00Z", &["1.0.4", "2.0.0"]));
        assert_eq!(row(&db, "GHSA-no-alias-0001").fix_versions, vec!["1.0.4", "2.0.0"], "self-id refresh must replace, not union");
    }
}


