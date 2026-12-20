//! Patch & version updates: checks the newest published version of every
//! package in the inventory against the public registries and announces new
//! fix releases for components that have open findings.

use crate::db::Db;
use crate::feed::{ingest_batch, NewFeedItem};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::HashMap;
use super::SourceSyncResult;

/// Registry lookup with the same fail-closed source gate as a full sync.
/// Keeping the database argument here prevents internal callers from turning
/// this helper into an ungated network entry point.
pub(crate) async fn latest_version_pub(db: &Db, client: &reqwest::Client, eco: &str, name: &str) -> Result<Option<String>, String> {
    super::source_gate(db, "patch_updates")?;
    Ok(latest_version(client, eco, name).await)
}

async fn latest_version(client: &reqwest::Client, eco: &str, name: &str) -> Option<String> {
    let v = latest_version_raw(client, eco, name).await?;
    // Registry placeholders for removed/malicious packages (e.g. npm "0.0.1-security")
    // are not real releases and must never be announced as updates.
    let low = v.to_lowercase();
    if low.ends_with("-security") || low.contains("-security.") || low.ends_with("-malware") { return None; }
    Some(v)
}

async fn latest_version_raw(client: &reqwest::Client, eco: &str, name: &str) -> Option<String> {
    let timeout = std::time::Duration::from_secs(20);
    match eco {
        "npm" => {
            let path = if name.starts_with('@') { name.replacen('/', "%2f", 1) } else { urlencoding::encode(name).to_string() };
            let url = format!("https://registry.npmjs.org/{path}/latest");
            let resp = client.get(url).timeout(timeout).send().await.ok()?;
            let r: Value = crate::util::json_capped(resp, crate::util::MAX_API_BODY_BYTES).await.ok()?;
            r.get("version").and_then(|v| v.as_str()).map(|s| s.to_string())
        }
        "pypi" => {
            let resp = client.get(format!("https://pypi.org/pypi/{name}/json")).timeout(timeout).send().await.ok()?;
            let r: Value = crate::util::json_capped(resp, crate::util::MAX_API_BODY_BYTES).await.ok()?;
            r.pointer("/info/version").and_then(|v| v.as_str()).map(|s| s.to_string())
        }
        "cargo" => {
            let resp = client.get(format!("https://crates.io/api/v1/crates/{name}")).header("User-Agent", "EphemoraTrace/0.1 (local-first vulnerability intelligence)").timeout(timeout).send().await.ok()?;
            let r: Value = crate::util::json_capped(resp, crate::util::MAX_API_BODY_BYTES).await.ok()?;
            r.pointer("/crate/max_stable_version").and_then(|v| v.as_str()).map(|s| s.to_string()).or_else(|| r.pointer("/crate/newest_version").and_then(|v| v.as_str()).map(|s| s.to_string()))
        }
        "go" => {
            let resp = client.get(format!("https://proxy.golang.org/{name}/@latest")).timeout(timeout).send().await.ok()?;
            let r: Value = crate::util::json_capped(resp, crate::util::MAX_API_BODY_BYTES).await.ok()?;
            r.get("Version").and_then(|v| v.as_str()).map(|s| s.to_string())
        }
        "gem" => {
            let resp = client.get(format!("https://rubygems.org/api/v1/gems/{name}.json")).timeout(timeout).send().await.ok()?;
            let r: Value = crate::util::json_capped(resp, crate::util::MAX_API_BODY_BYTES).await.ok()?;
            r.get("version").and_then(|v| v.as_str()).map(|s| s.to_string())
        }
        "nuget" => {
            let resp = client.get(format!("https://api.nuget.org/v3-flatcontainer/{}/index.json", name.to_lowercase())).timeout(timeout).send().await.ok()?;
            let r: Value = crate::util::json_capped(resp, crate::util::MAX_API_BODY_BYTES).await.ok()?;
            r.get("versions").and_then(|v| v.as_array()).and_then(|a| a.last()).and_then(|v| v.as_str()).map(|s| s.to_string())
        }
        "maven" => {
            let url = format!("https://search.maven.org/solrsearch/select?q=g:%22{0}%22+AND+a:%22{1}%22&rows=1&wt=json", name.split(':').next().unwrap_or(name), name.split(':').nth(1).unwrap_or(name));
            let resp = client.get(url).timeout(timeout).send().await.ok()?;
            let r: Value = crate::util::json_capped(resp, crate::util::MAX_API_BODY_BYTES).await.ok()?;
            r.pointer("/response/docs/0/latestVersion").and_then(|v| v.as_str()).map(|s| s.to_string())
        }
        _ => None,
    }
}

pub async fn sync_structured(db: &Db, client: &reqwest::Client) -> Result<SourceSyncResult> {
    // Direct legacy callers must not bypass the central source gate either.
    super::source_gate(db, "patch_updates").map_err(|e| anyhow::anyhow!(e))?;
    let state = db.get_source_state("patch_updates");
    let mut announced: HashMap<String, String> = state
        .get("announced")
        .and_then(|a| a.as_object())
        .map(|o| o.iter().filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string()))).collect())
        .unwrap_or_default();
    // Components that have at least one open finding, or all components on first pass.
    let first = state.get("initialized").and_then(|v| v.as_bool()).unwrap_or(false) == false;
    let rows: Vec<(String, String, String, String, Option<String>, i64)> = db.tx(|tx| {
        let sql = if first {
            "SELECT c.id, c.ecosystem, c.name, COALESCE(c.version,''), c.latest_version, 0 FROM components c WHERE c.is_container = 0 AND c.version IS NOT NULL LIMIT 400"
        } else {
            "SELECT c.id, c.ecosystem, c.name, COALESCE(c.version,''), c.latest_version, (SELECT COUNT(*) FROM findings f WHERE f.component_id = c.id AND f.status IN ('open','in_progress')) FROM components c WHERE c.is_container = 0 AND c.version IS NOT NULL AND EXISTS (SELECT 1 FROM findings f WHERE f.component_id = c.id AND f.status IN ('open','in_progress')) LIMIT 400"
        };
        let mut stmt = tx.prepare(sql)?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })?;
    let mut cache: HashMap<(String, String), Option<String>> = HashMap::new();
    let mut items = Vec::new();
    let mut fetched = 0i64;
    let mut partial = false;
    for (cid, eco, name, version, prev_latest, open_findings) in &rows {
        let key = (eco.clone(), name.clone());
        if !cache.contains_key(&key) {
            let v = latest_version_pub(db, client, eco, name).await.map_err(|e| anyhow::anyhow!(e))?;
            cache.insert(key.clone(), v);
        }
        let Some(latest) = cache.get(&key).cloned().flatten() else { partial = true; continue; };
        fetched += 1;
        if prev_latest.as_deref() != Some(latest.as_str()) {
            let c = db.lock();
            let _ = c.execute("UPDATE components SET latest_version = ?2, latest_check_at = ?3 WHERE id = ?1", rusqlite::params![cid, latest, crate::db::now()]);
        }
        if *open_findings > 0 && version != &latest && !crate::version::same_version(version, &latest) {
            let akey = format!("{eco}:{name}");
            if announced.get(&akey).map(|s| s != &latest).unwrap_or(true) {
                // Ask OSV which fixed versions are known for this package; prefer the smallest fix.
                // These are registry/network requests too and must not bypass
                // a source gate changed after the registry lookup.
                super::source_gate(db, "patch_updates").map_err(|e| anyhow::anyhow!(e))?;
                let ids = crate::sources::osv::advisories_for_package(client, eco, name, version).await;
                let mut fixes: Vec<String> = Vec::new();
                for id in ids.iter().take(5) {
                    super::source_gate(db, "patch_updates").map_err(|e| anyhow::anyhow!(e))?;
                    match client.get(format!("https://api.osv.dev/v1/vulns/{id}")).send().await {
                        Ok(res) => match res.json::<Value>().await {
                            Ok(v) => {
                                if let Some(parsed) = crate::sources::osv::parse_osv(&v) {
                                    for f in parsed.fixed { if !fixes.contains(&f) { fixes.push(f); } }
                                }
                            }
                            Err(_) => partial = true,
                        },
                        Err(_) => partial = true,
                    }
                }
                let product = name.clone();
                items.push(NewFeedItem {
                    event_type: "patch".into(), source: "Patch Updates".into(), source_id: format!("{akey}:{latest}"),
                    source_url: None, cve_id: None, other_id: None,
                    title: format!("{name}: new version {latest} available (installed {version})"),
                    summary: format!("Your projects use {name} {version} with open findings. The newest published version is {latest}{}.", if fixes.is_empty() { String::new() } else { format!("; known fixed versions: {}", fixes.join(", ")) }),
                    technical_details: None, severity: None, cvss_score: None, epss_score: None,
                    affected_products: vec![format!("{eco} {product}")], original_link: None, published_at: None,
                    payload: Some(json!({"ecosystem": eco, "name": name, "installed": version, "latest": latest, "fix_versions": fixes, "component_id": cid})),
                    ..Default::default()
                });
                announced.insert(akey, latest.clone());
            }
        }
    }
    let summary = ingest_batch(db, &items, "medium")?;
    if announced.len() > 2000 { announced = announced.into_iter().take(2000).collect(); }
    let st = json!({"initialized": true, "announced": Value::Object(announced.into_iter().map(|(k, v)| (k, Value::String(v))).collect())});
    db.set_source_state("patch_updates", &st)?;
    Ok(SourceSyncResult::from_ingest(fetched, &summary, format!("{} components checked, {} new releases for vulnerable components", fetched, summary.inserted), partial))
}

pub async fn sync(db: &Db, client: &reqwest::Client) -> Result<(i64, i64, String)> {
    Ok(sync_structured(db, client).await?.into_legacy())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn direct_sync_cannot_bypass_the_patch_source_gate() {
        let db = Db::open_in_memory().unwrap();
        db.lock().execute("UPDATE sources SET enabled = 0 WHERE id = 'patch_updates'", []).unwrap();
        let client = reqwest::Client::new();
        let error = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            sync_structured(&db, &client),
        ).await.expect("disabled source must fail before network I/O").unwrap_err();
        assert!(error.to_string().contains("disabled"), "{error}");
    }
}
