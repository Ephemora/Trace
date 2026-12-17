//! Small utilities: concurrency limiting, HTTP client construction.

use anyhow::{Context, Result};
use futures::stream::{FuturesUnordered, StreamExt};
use std::future::Future;
use std::time::Duration;

pub fn http_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(format!("EphemoraTrace/{} (+local-first vulnerability intelligence)", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(60))
        .connect_timeout(Duration::from_secs(15))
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
