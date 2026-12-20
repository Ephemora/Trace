//! Small utilities: concurrency limiting, HTTP client construction.

use anyhow::{Context, Result};
use futures::stream::{FuturesUnordered, StreamExt};
use std::future::Future;
use std::time::Duration;

/// Hard cap for feed-catalogue responses (NVD pages, CISA KEV, OSV batches …).
/// Generous: the largest legitimate body (KEV catalogue, NVD 2000-result pages)
/// stays far below it, while a hostile or broken server cannot exhaust memory.
pub const MAX_FEED_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Hard cap for per-item registry metadata and other small API responses.
pub const MAX_API_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Read a response body with a hard size limit: the Content-Length header is
/// checked up front and the stream is cut off as soon as the limit is exceeded,
/// so `json::<Value>()`-style full buffering cannot be turned into a
/// memory-exhaustion DoS by a huge (or endless) response body.
pub async fn read_body_capped(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        anyhow::ensure!(len <= max_bytes as u64, "response too large: {len} bytes (limit {max_bytes})");
    }
    let mut out: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.context("read response body")? {
        anyhow::ensure!(out.len() + chunk.len() <= max_bytes, "response exceeds the {max_bytes} byte limit");
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Parse a JSON response body with a hard size limit (see `read_body_capped`).
pub async fn json_capped(resp: reqwest::Response, max_bytes: usize) -> Result<serde_json::Value> {
    let bytes = read_body_capped(resp, max_bytes).await?;
    serde_json::from_slice(&bytes).context("parse JSON response")
}

/// Tolerant read of a 0/1 boolean column. SQLite does not enforce column
/// types, so a database written by an older build may store such a value as
/// TEXT; a strict integer read then fails the entire query on that one row.
/// Accepts the common textual spellings instead of failing.
pub fn bool_col(r: &rusqlite::Row<'_>, idx: usize) -> rusqlite::Result<bool> {
    match r.get::<_, i64>(idx) {
        Ok(v) => Ok(v != 0),
        Err(rusqlite::Error::InvalidColumnType(_, _, rusqlite::types::Type::Text)) => {
            let s: String = r.get(idx)?;
            Ok(matches!(
                s.to_ascii_lowercase().as_str(),
                "1" | "true" | "t" | "yes" | "y"
            ))
        }
        Err(e) => Err(e),
    }
}

pub fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(format!("EphemoraTrace/{} (+local-first vulnerability intelligence)", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
        // Feed/NVD clients carry optional credentials. Never follow a redirect
        // to another host (or scheme) with those credentials attached.
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("build http client")
}

/// Run up to `limit` futures concurrently. Results are returned in completion order.
pub async fn map_concurrent<F, Fut, T>(items: Vec<T>, limit: usize, f: F) -> Vec<Fut::Output>
where
    F: Fn(T) -> Fut + Clone,
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
    T: Send + 'static,
{
    let mut iter = items.into_iter();
    let mut set = FuturesUnordered::new();
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(limit.max(1)));
    let mut out = Vec::new();
    loop {
        while set.len() < limit.max(1) {
            match iter.next() {
                Some(item) => {
                    let f = f.clone();
                    let sem = sem.clone();
                    set.push(async move {
                        let _permit = sem.acquire_owned().await;
                        f(item).await
                    });
                }
                None => break,
            }
        }
        match set.next().await {
            Some(r) => out.push(r),
            None => break,
        }
    }
    out
}

pub fn days_ago_days_seconds(days: i64) -> i64 {
    days * 86_400
}

pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn clean_text(s: &str) -> String {
    let normalized = s.replace("\r\n", "\n");
    normalized.trim().to_string()
}
