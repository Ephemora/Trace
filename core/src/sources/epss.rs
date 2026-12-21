//! EPSS adapter: score already-known CVEs from FIRST's official daily bulk dump
//! (`epss_scores-current.csv.gz`, ~250k CVEs, one download).
//!
//! Why not the per-CVE API? The `cve=` query parameter accepts only ONE value —
//! every `cve=` after the first is ignored by api.first.org, so the previous
//! batching (`cve=A&cve=B&…` with 100 entries) silently scored exactly one CVE
//! per request and left most of the database unscored. The bulk dump covers
//! every CVE in a single ~25 MB download; only local CVEs are updated, unknown
//! rows from the dump are ignored (we do not want 250k stub records).

use crate::db::Db;
use crate::feed::NewFeedItem;
use anyhow::{bail, Context, Result};
use serde_json::json;
use std::collections::HashSet;
use std::io::Read;
use std::time::Duration;
use super::SourceSyncResult;

/// Official FIRST/.cyentia daily bulk dump (gzip CSV).
const DUMP_URL: &str = "https://epss.cyentia.com/epss_scores-current.csv.gz";

/// Safety cap for the decompressed dump (~40 MB covers all known sizes).
const MAX_DECOMPRESSED: u64 = 64 * 1024 * 1024;

/// Emit a feed event only when the score moves by at least this much.
const EVENT_THRESHOLD: f64 = 0.005;

pub async fn sync(db: &Db, client: &reqwest::Client) -> Result<(i64, i64, String)> {
    Ok(sync_structured(db, client).await?.into_legacy())
}

pub async fn sync_structured(db: &Db, client: &reqwest::Client) -> Result<SourceSyncResult> {
    sync_structured_with_url(db, client, DUMP_URL).await
}

/// Legacy tuple API with an injectable dump URL (tests point it at a local
/// mock server).
pub async fn sync_with_url(db: &Db, client: &reqwest::Client, url: &str) -> Result<(i64, i64, String)> {
    Ok(sync_structured_with_url(db, client, url).await?.into_legacy())
}

/// Sync implementation with an injectable dump URL and structured counters.
pub async fn sync_structured_with_url(db: &Db, client: &reqwest::Client, url: &str) -> Result<SourceSyncResult> {
    // Local CVE ids: the update set. The dump lists every CVE ever published;
    // we must not import all of them.
    let local: HashSet<String> = {
        let c = db.lock();
        let mut stmt = c.prepare("SELECT id FROM cves WHERE id LIKE 'CVE-%'")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        rows.into_iter().collect()
    };
    if local.is_empty() {
        return Ok(SourceSyncResult { detail: "No known CVEs yet".into(), ..Default::default() });
    }

    // Use a client that follows redirects — FIRST.org may redirect the bulk dump URL
    let redirect_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .context("build EPSS redirect client")?;

    let res = redirect_client
        .get(url)
        .timeout(Duration::from_secs(300))
        .send()
        .await
        .context("download EPSS bulk dump")?;
    if !res.status().is_success() {
        bail!("EPSS bulk dump HTTP {}", res.status());
    }
    let gz = res.bytes().await?;
    let mut decoder = flate2::read::GzDecoder::new(&gz[..]).take(MAX_DECOMPRESSED);
    let mut text = String::new();
    decoder
        .read_to_string(&mut text)
        .context("decompress EPSS bulk dump (size cap exceeded or corrupt gzip)")?;

    // Format: two `#`-comment metadata lines (model version, score date), one
    // header line ("cve,epss,percentile"), then plain rows — no quoting.
    let mut score_date = String::new();
    let mut updates: Vec<(String, f64, Option<f64>)> = Vec::new();
    for line in text.lines() {
        if line.starts_with("#score_date:") {
            score_date = line.trim_start_matches("#score_date:").trim().to_string();
            continue;
        }
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if line.starts_with("cve,") {
            continue; // header
        }
        let mut parts = line.split(',');
        let id = parts.next().unwrap_or("").trim().to_uppercase();
        if !local.contains(&id) {
            continue;
        }
        let Some(epss) = parts.next().and_then(|v| v.trim().parse::<f64>().ok()) else { continue };
        let percentile = parts.next().and_then(|v| v.trim().parse::<f64>().ok());
        updates.push((id, epss, percentile));
    }

    let date = if score_date.is_empty() { None } else { Some(score_date) };
    let mut events: Vec<NewFeedItem> = Vec::new();
    let mut scored = 0usize;
    for (id, epss, percentile) in &updates {
        scored += 1;
        let existing = crate::cve::get_cve(db, id)?;
        match existing {
            None => {} // dump row for a CVE we do not track — ignore
            Some(mut cve) => {
                let old = cve.epss_score;
                let changed = old.is_none() || (epss - old.unwrap_or(0.0)).abs() >= EVENT_THRESHOLD;
                cve.epss_score = Some(*epss);
                cve.epss_percentile = *percentile;
                cve.epss_updated = date.clone();
                cve.updated_at = crate::db::now();
                crate::cve::upsert_cve(db, &cve)?;
                if changed && old.is_some() {
                    let label = format!("EPSS {} → {:.4}", old.map(|x| format!("{x:.4}")).unwrap_or_else(|| "–".into()), epss);
                    // S2 (B-Follow-up): same convention as the merged exposure
                    // fix (F1, exposure.rs) — the percentile clause is only
                    // printed when the dump row actually carried a percentile;
                    // otherwise it is left out, never guessed as 0.
                    let summary = match percentile {
                        Some(p) => format!("EPSS is now {epss:.4} (percentile {p:.4})."),
                        None => format!("EPSS is now {epss:.4}."),
                    };
                    events.push(NewFeedItem {
                        event_type: "epss".into(),
                        source: "EPSS".into(),
                        source_id: format!("{id}:epss:{epss:.4}"),
                        source_url: Some("https://www.first.org/epss".into()),
                        cve_id: Some(id.clone()),
                        other_id: None,
                        title: format!("{id} — Exploit Prediction {label}"),
                        summary,
                        severity: None,
                        cvss_score: None,
                        epss_score: Some(*epss),
                        affected_products: Vec::new(),
                        original_link: None,
                        published_at: None,
                        payload: Some(json!({"changed": label, "percentile": percentile})),
                        ..Default::default()
                    });
                }
            }
        }
    }

    let summary = crate::feed::ingest_batch(db, &events, "medium")?;
    Ok(SourceSyncResult::from_ingest(
        scored as i64,
        &summary,
        format!("{} local CVEs scored from the daily dump, {} EPSS change events", scored, summary.inserted),
        false,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Cve;
    use flate2::write::GzEncoder;
    use std::io::Write;

    /// Serve a gzip CSV dump with the exact header layout of the real file.
    async fn spawn_dump(rows: &[&str], score_date: &str) -> String {
        let mut csv = format!("#model_version:v2023.03.01\n#score_date:{score_date}\ncve,epss,percentile\n");
        for r in rows {
            csv.push_str(r);
            csv.push('\n');
        }
        let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(csv.as_bytes()).unwrap();
        let gz = enc.finish().unwrap();
        let app = axum::Router::new().route(
            "/epss_scores-current.csv.gz",
            axum::routing::get(move || {
                let body = gz.clone();
                async move { ([(axum::http::header::CONTENT_TYPE, "application/gzip")], body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/epss_scores-current.csv.gz")
    }

    fn seed(db: &Db, id: &str, old_epss: Option<f64>) {
        let ts = crate::db::now();
        crate::cve::upsert_cve(
            db,
            &Cve {
                id: id.into(),
                title: Some(format!("test {id}")),
                severity: "high".into(),
                epss_score: old_epss,
                epss_updated: old_epss.map(|_| "2020-01-01".into()),
                created_at: ts.clone(),
                updated_at: ts,
                ..Default::default()
            },
        )
        .unwrap();
    }

    #[tokio::test]
    async fn scores_local_cves_and_ignores_unknown_dump_rows() {
        let db = Db::open_in_memory().unwrap();
        seed(&db, "CVE-2026-1111", None);
        seed(&db, "CVE-2026-2222", Some(0.10));
        seed(&db, "GHSA-not-a-cve", None); // not in update set (id filter)
        let url = spawn_dump(
            &[
                "CVE-2026-1111,0.420000000,0.900000000",
                "CVE-2026-2222,0.100000000,0.500000000", // unchanged → no event
                "CVE-1999-0001,0.990000000,0.999000000", // not local → ignored
            ],
            "2026-12-17",
        )
        .await;
        let client = reqwest::Client::new();
        let (scored, inserted, summary) = sync_with_url(&db, &client, &url).await.unwrap();
        assert_eq!(scored, 2, "only local CVE rows count as scored");
        assert_eq!(inserted, 0, "first-time scores must not spam feed events");
        assert!(summary.contains("2 local CVEs scored"), "{summary}");
        let c1 = crate::cve::get_cve(&db, "CVE-2026-1111").unwrap().unwrap();
        assert_eq!(c1.epss_score, Some(0.42));
        assert_eq!(c1.epss_percentile, Some(0.9));
        assert_eq!(c1.epss_updated.as_deref(), Some("2026-12-17"));
        // GHSA id untouched
        let g = crate::cve::get_cve(&db, "GHSA-not-a-cve").unwrap().unwrap();
        assert!(g.epss_score.is_none());
    }

    #[tokio::test]
    async fn material_score_change_emits_one_feed_event() {
        let db = Db::open_in_memory().unwrap();
        seed(&db, "CVE-2026-1111", Some(0.10));
        let url = spawn_dump(&["CVE-2026-1111,0.500000000,0.900000000"], "2026-12-17").await;
        let (_, inserted, _) = sync_with_url(&db, &reqwest::Client::new(), &url).await.unwrap();
        assert_eq!(inserted, 1, "0.10 → 0.50 is a material change");
        // tiny change below the threshold → no second event
        let url = spawn_dump(&["CVE-2026-1111,0.504000000,0.900000000"], "2026-12-17").await;
        let (_, inserted, _) = sync_with_url(&db, &reqwest::Client::new(), &url).await.unwrap();
        assert_eq!(inserted, 0, "0.004 delta is below the event threshold");
    }

    /// S2 (B-Follow-up): a dump row WITHOUT a percentile column must not
    /// produce a feed text claiming "percentile 0.0000" — the clause is
    /// omitted, same convention as the merged exposure fix (F1).
    #[tokio::test]
    async fn feed_event_omits_percentile_clause_when_dump_row_has_none() {
        let db = Db::open_in_memory().unwrap();
        seed(&db, "CVE-2026-1111", Some(0.10));
        // two-field row: no percentile column at all
        let url = spawn_dump(&["CVE-2026-1111,0.500000000"], "2026-12-17").await;
        let (_, inserted, _) = sync_with_url(&db, &reqwest::Client::new(), &url).await.unwrap();
        assert_eq!(inserted, 1, "0.10 → 0.50 is a material change");
        let summary: String = {
            let c = db.lock();
            c.query_row("SELECT summary FROM feed_items WHERE cve_id = 'CVE-2026-1111'", [], |r| r.get(0)).unwrap()
        };
        assert!(summary.contains("EPSS is now 0.5000"), "the score must be printed, got: {summary}");
        assert!(!summary.contains("percentile"), "no percentile clause when the dump row has none, got: {summary}");
        let cve = crate::cve::get_cve(&db, "CVE-2026-1111").unwrap().unwrap();
        assert_eq!(cve.epss_percentile, None, "the missing percentile stays missing");
    }

    #[tokio::test]
    async fn empty_database_and_http_errors_are_clean() {
        let client = reqwest::Client::new();
        // No CVEs yet → clean no-op without any request (unreachable URL is never touched).
        let db2 = Db::open_in_memory().unwrap();
        let (scored, inserted, summary) = sync_with_url(&db2, &client, "http://127.0.0.1:1/dump.gz").await.unwrap();
        assert_eq!((scored, inserted), (0, 0));
        assert_eq!(summary, "No known CVEs yet");

        // CVEs present but the dump is unreachable → readable error, no panic.
        let db = Db::open_in_memory().unwrap();
        seed(&db, "CVE-2026-1111", None);
        let err = format!("{:#}", sync_with_url(&db, &client, "http://127.0.0.1:1/dump.gz").await.unwrap_err());
        assert!(!err.is_empty(), "error must be readable");
    }
}
