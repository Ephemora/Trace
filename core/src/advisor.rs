//! Minimal client for OpenAI-compatible `/chat/completions` endpoints — the
//! same wire format is spoken by Ollama, LM Studio, Mistral, OpenAI and vLLM,
//! so one client covers all of them.
//!
//! Privacy: nothing is sent anywhere unless the user explicitly enables and
//! configures the AI (Settings → AI). The API key is only ever sent as a
//! Bearer request header and never appears in logs or error messages.

use crate::db::Db;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::time::Duration;

/// Timeout for one `advise` round trip.
const TIMEOUT: Duration = Duration::from_secs(120);

/// Hard cap for AI endpoint response bodies (chat answers, model lists).
/// Generous for any real completion; keeps a hostile endpoint from streaming
/// unbounded bytes into memory.
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Connection settings for an OpenAI-compatible chat endpoint.
/// `base_url` without trailing slash, e.g. `http://127.0.0.1:11434` (Ollama).
#[derive(Clone)]
pub struct AiConfig {
    pub base_url: String,
    pub model: String,
    /// Optional; when absent no Authorization header is sent (Ollama & co.).
    pub api_key: Option<String>,
}

impl std::fmt::Debug for AiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the key, not even in debug output.
        f.debug_struct("AiConfig")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "***".to_string()))
            .finish()
    }
}

/// Build the candidate request URLs for an OpenAI-compatible chat endpoint.
/// `{base}/chat/completions` is tried first; when the base does not already end
/// in `/v1`, `{base}/v1/chat/completions` is used as a fallback on 404 — so both
/// `http://host:8000` and `http://host:8000/v1` work for llama.cpp, vLLM, LM
/// Studio and Ollama (whose OpenAI route lives under `/v1`).
fn chat_urls(base: &str) -> Vec<String> {
    let b = base.trim().trim_end_matches('/');
    let mut urls = vec![format!("{b}/chat/completions")];
    if !b.ends_with("/v1") {
        urls.push(format!("{b}/v1/chat/completions"));
    }
    urls
}

/// Send the pack as the system prompt and the user prompt as the user message;
/// return `choices[0].message.content`.
pub async fn advise(cfg: &AiConfig, pack: &str, user_prompt: &str) -> Result<String> {
    let base = cfg.base_url.trim().trim_end_matches('/');
    anyhow::ensure!(!base.is_empty(), "AI base URL is not configured — set it under Settings → AI.");
    anyhow::ensure!(!cfg.model.trim().is_empty(), "No AI model configured — choose one under Settings → AI.");
    let client = reqwest::Client::builder()
        .user_agent(format!("EphemoraTrace/{} (+ai advisor)", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15))
        .timeout(TIMEOUT)
        .build()
        .context("build AI http client")?;
    let body = json!({
        "model": cfg.model.trim(),
        "messages": [
            {"role": "system", "content": pack},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.2,
        "stream": false,
    });
    // Try `{base}/chat/completions`, then (when the base has no `/v1` suffix)
    // `{base}/v1/chat/completions` — only an HTTP 404 moves to the next candidate.
    let urls = chat_urls(base);
    let mut last_err: Option<anyhow::Error> = None;
    for (i, url) in urls.iter().enumerate() {
        let mut req = client.post(url).json(&body);
        // Attach credentials only when a key is configured; without one (Ollama) no
        // Authorization header is sent at all.
        if let Some(key) = cfg.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            req = req.bearer_auth(key);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => return Err(anyhow!("AI request to {url} failed: {e}")),
        };
        let status = resp.status();
        // Cap the body read: a hostile endpoint must not be able to exhaust
        // memory before the response is even inspected.
        let text = crate::util::read_body_capped(resp, MAX_RESPONSE_BODY_BYTES)
            .await
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        if status == reqwest::StatusCode::NOT_FOUND && i + 1 < urls.len() {
            last_err = Some(anyhow!("AI endpoint answered HTTP 404 for {url}"));
            continue;
        }
        if !status.is_success() {
            return Err(anyhow!("AI endpoint answered HTTP {status}: {}", excerpt(&text)));
        }
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| anyhow!("AI endpoint returned invalid JSON: {e}"))?;
        let content = v
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .map(str::to_string)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("AI endpoint returned no answer (choices[0].message.content missing): {}", excerpt(&text)))?;
        return Ok(content);
    }
    Err(last_err.unwrap_or_else(|| anyhow!("AI endpoint returned no answer")))
}

/// One model-server entry as reported by `/models` (OpenAI shape: `data[].id`;
/// llama.cpp native shape: `models[].name`).
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub ok: bool,
    pub models: Vec<String>,
    /// The base URL that actually worked (trailing slash trimmed).
    pub effective_base: String,
    pub latency_ms: u128,
    pub error: Option<String>,
}

/// Probe an OpenAI-compatible endpoint: `GET {base}/models`, with the same
/// `/v1` fallback as `advise`. Never sends or returns the API key; a failure is
/// reported as a readable message, never as a panic.
pub async fn probe_endpoint(base_url: &str, api_key: Option<&str>) -> ProbeResult {
    let t0 = std::time::Instant::now();
    let base = base_url.trim().trim_end_matches('/').to_string();
    let finish = |ok: bool, models: Vec<String>, effective: String, error: Option<String>| ProbeResult {
        ok,
        models,
        effective_base: effective,
        latency_ms: t0.elapsed().as_millis(),
        error,
    };
    if base.is_empty() {
        return finish(false, vec![], String::new(), Some("No base URL given.".into()));
    }
    let client = match reqwest::Client::builder()
        .user_agent(format!("EphemoraTrace/{} (+ai probe)", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(10))
        // M-03: never follow redirects — a probe target could otherwise bounce
        // the request (and its Bearer key) past the scheme/host gate.
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => return finish(false, vec![], base, Some(format!("Could not build HTTP client: {e}"))),
    };
    let urls: Vec<String> = {
        let mut v = vec![format!("{base}/models")];
        if !base.ends_with("/v1") {
            v.push(format!("{base}/v1/models"));
        }
        v
    };
    let mut last_status = String::new();
    for (i, url) in urls.iter().enumerate() {
        let mut req = client.get(url);
        if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
            req = req.bearer_auth(key);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                return finish(false, vec![], base.clone(), Some(format!("Cannot reach {base}: {e}")));
            }
        };
        let status = resp.status();
        // Cap the body read: a hostile endpoint must not be able to exhaust
        // memory before the response is even inspected.
        let text = crate::util::read_body_capped(resp, MAX_RESPONSE_BODY_BYTES)
            .await
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        if status == reqwest::StatusCode::NOT_FOUND && i + 1 < urls.len() {
            last_status = "404".into();
            continue;
        }
        if !status.is_success() {
            let via = if last_status == "404" { " (also tried /v1/models)" } else { "" };
            return finish(
                false,
                vec![],
                base.clone(),
                Some(format!("Model list answered HTTP {status}{via}: {}", excerpt(&text))),
            );
        }
        let v: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => return finish(false, vec![], base, Some(format!("Model list returned invalid JSON: {e}"))),
        };
        let models: Vec<String> = v
            .pointer("/data")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| {
                v.get("models")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|m| m.get("name").and_then(Value::as_str).map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default()
            });
        let effective = url.trim_end_matches("/models").to_string();
        return finish(true, models, effective, None);
    }
    finish(false, vec![], base, Some("Model list not found.".into()))
}

/// Preset user prompts ("impact", "plan", "ticket"); anything else is passed
/// through verbatim as a custom instruction. `text` is optional extra context
/// appended to the prompt.
pub fn build_user_prompt(prompt: Option<&str>, text: Option<&str>) -> String {
    let preset = |p: &str| match p {
        "impact" => "Explain the real-world impact of this finding for the affected component: what could an attacker do, how exploitable is it (EPSS, KEV, exploit maturity), which data or functions are at risk, and how urgent is it compared to routine patch work?".to_string(),
        "plan" => "Draft a concrete remediation plan for this finding: the exact version to update to, ordered steps to apply and verify the fix, how to confirm the vulnerability is gone after a rescan, and what to do if the upgrade is currently not possible.".to_string(),
        "ticket" => "Draft a concise remediation ticket for this finding: a short title, a description with the key facts, step-by-step instructions, and acceptance criteria a reviewer can check.".to_string(),
        other => other.to_string(),
    };
    let mut out = preset(prompt.map(str::trim).filter(|p| !p.is_empty()).unwrap_or("impact"));
    if let Some(t) = text.map(str::trim).filter(|t| !t.is_empty()) {
        out.push_str("\n\nAdditional context from the user:\n");
        out.push_str(t);
    }
    out
}

/// Read the AI settings written by Settings → AI. The caller (API route / CLI)
/// owns the `ai_enabled` check so its exact user-facing message stays in one place.
pub fn ai_config_from_settings(db: &Db) -> Result<AiConfig> {
    let mut base_url = db.setting_str("ai_base_url", "").trim().trim_end_matches('/').to_string();
    if base_url.is_empty() {
        // Local Ollama default — its OpenAI-compatible route lives under `/v1`.
        base_url = "http://127.0.0.1:11434/v1".into();
    }
    let model = db.setting_str("ai_model", "").trim().to_string();
    anyhow::ensure!(!model.is_empty(), "No AI model configured — choose one under Settings → AI (CLI: ephemora settings set ai_model <model>).");
    let api_key = db
        .get_setting("ai_api_key")
        .and_then(|v| v.as_str().map(str::to_string))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(AiConfig { base_url, model, api_key })
}

/// Mask a secret for display: only the last 4 characters stay readable.
pub fn mask_secret(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 4 {
        "••••".into()
    } else {
        format!("••••{}", chars[chars.len() - 4..].iter().collect::<String>())
    }
}

/// First ~300 characters of a response body, whitespace-collapsed, for error
/// messages. Kept short so error paths stay clean and cheap to log.
fn excerpt(s: &str) -> String {
    let flat = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= 300 {
        flat
    } else {
        format!("{}…", flat.chars().take(300).collect::<String>())
    }
}

#[cfg(test)]
pub(crate) mod fakeai {
    //! Tiny in-process OpenAI-compatible server for tests (also used by the
    //! api.rs route tests). Binds 127.0.0.1:0, so it never collides.

    use axum::http::{header, HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Response};
    use axum::{Json, Router};
    use serde_json::{json, Value};
    use std::sync::Arc;

    pub(crate) struct FakeAi {
        addr: String,
        requests: Arc<tokio::sync::Mutex<Vec<Value>>>,
        auths: Arc<tokio::sync::Mutex<Vec<Option<String>>>>,
    }

    impl FakeAi {
        pub fn base_url(&self) -> String {
            format!("http://{}", self.addr)
        }
        pub async fn requests(&self) -> Vec<Value> {
            self.requests.lock().await.clone()
        }
        pub async fn last_auth(&self) -> Option<String> {
            self.auths.lock().await.last().cloned().flatten()
        }
    }

    /// Spawn a fake `/chat/completions` endpoint that records every request and
    /// answers `status` with a one-choice completion carrying `content`.
    pub(crate) async fn spawn(status: StatusCode, content: &'static str) -> FakeAi {
        let requests: Arc<tokio::sync::Mutex<Vec<Value>>> = Arc::default();
        let auths: Arc<tokio::sync::Mutex<Vec<Option<String>>>> = Arc::default();
        let (rq, au) = (requests.clone(), auths.clone());
        let app = Router::new().route(
            "/chat/completions",
            axum::routing::post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let (rq, au) = (rq.clone(), au.clone());
                async move {
                    rq.lock().await.push(body);
                    au.lock().await.push(headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string));
                    let completion = json!({"choices": [{"message": {"role": "assistant", "content": content}}]});
                    let resp: Response = if status.is_success() { Json(completion).into_response() } else { (status, Json(json!({"error": {"message": content}}))).into_response() };
                    resp
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind fake AI server");
        let addr = listener.local_addr().expect("fake AI server addr").to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.expect("fake AI server") });
        FakeAi { addr, requests, auths }
    }

    /// Spawn a fake server that only serves `/v1/...` (llama.cpp / vLLM style):
    /// `/chat/completions` answers 404, `/v1/chat/completions` succeeds, and
    /// `/v1/models` lists one model — for the `/v1` fallback tests.
    pub(crate) async fn spawn_v1_only(content: &'static str) -> FakeAi {
        let requests: Arc<tokio::sync::Mutex<Vec<Value>>> = Arc::default();
        let auths: Arc<tokio::sync::Mutex<Vec<Option<String>>>> = Arc::default();
        let (rq, au) = (requests.clone(), auths.clone());
        let app = Router::new()
            .route(
                "/chat/completions",
                axum::routing::post(|| async { (StatusCode::NOT_FOUND, Json(json!({"error": {"message": "not found"}}))) }),
            )
            .route(
                "/v1/chat/completions",
                axum::routing::post(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let (rq, au) = (rq.clone(), au.clone());
                    async move {
                        rq.lock().await.push(body);
                        au.lock().await.push(headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).map(str::to_string));
                        Json(json!({"choices": [{"message": {"role": "assistant", "content": content}}]}))
                    }
                }),
            )
            .route(
                "/v1/models",
                axum::routing::get(|| async { Json(json!({"object": "list", "data": [{"id": "Qwen4-35B-A3B", "object": "model"}]})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind fake v1 AI server");
        let addr = listener.local_addr().expect("fake v1 AI server addr").to_string();
        tokio::spawn(async move { axum::serve(listener, app).await.expect("fake v1 AI server") });
        FakeAi { addr, requests, auths }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn advise_reads_answer_and_sends_pack_as_system_prompt() {
        let fake = fakeai::spawn(StatusCode::OK, "FAKE ADVISOR ANSWER").await;
        let cfg = AiConfig { base_url: fake.base_url(), model: "test-model".into(), api_key: Some("sk-test-1234".into()) };
        let answer = advise(&cfg, "PACK MARKER the finding is openssl", "USER PROMPT MARKER").await.unwrap();
        assert_eq!(answer, "FAKE ADVISOR ANSWER");
        let req = fake.requests().await;
        assert_eq!(req.len(), 1);
        let req = &req[0];
        assert_eq!(req["model"], "test-model");
        assert_eq!(req["messages"][0]["role"], "system");
        assert!(req["messages"][0]["content"].as_str().unwrap().contains("PACK MARKER"), "pack must reach the system prompt");
        assert_eq!(req["messages"][1]["role"], "user");
        assert_eq!(req["messages"][1]["content"], "USER PROMPT MARKER");
        assert_eq!(req["temperature"], 0.2);
        assert_eq!(req["stream"], false);
        // configured key → Bearer header
        assert_eq!(fake.last_auth().await.as_deref(), Some("Bearer sk-test-1234"));
    }

    #[tokio::test]
    async fn advise_without_key_sends_no_authorization_header() {
        let fake = fakeai::spawn(StatusCode::OK, "ok").await;
        let cfg = AiConfig { base_url: fake.base_url(), model: "m".into(), api_key: None };
        advise(&cfg, "pack", "prompt").await.unwrap();
        assert!(fake.last_auth().await.is_none(), "no Authorization header without a key");
        // a blank key is treated like no key
        let cfg = AiConfig { base_url: fake.base_url(), model: "m".into(), api_key: Some("   ".into()) };
        advise(&cfg, "pack", "prompt").await.unwrap();
        assert!(fake.last_auth().await.is_none());
    }

    #[tokio::test]
    async fn advise_reports_http_errors_cleanly_without_leaking_secrets() {
        let fake = fakeai::spawn(StatusCode::INTERNAL_SERVER_ERROR, "model exploded").await;
        let cfg = AiConfig { base_url: fake.base_url(), model: "m".into(), api_key: Some("sk-supersecret-9876".into()) };
        let err = advise(&cfg, "pack", "prompt").await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("500") && msg.contains("model exploded"), "error must name status and body: {msg}");
        assert!(!msg.contains("sk-supersecret"), "api_key must never leak into errors: {msg}");
    }

    #[tokio::test]
    async fn advise_tolerates_trailing_slash_but_rejects_missing_model() {
        let fake = fakeai::spawn(StatusCode::OK, "ok").await;
        let cfg = AiConfig { base_url: format!("{}/", fake.base_url()), model: "m".into(), api_key: None };
        advise(&cfg, "pack", "prompt").await.unwrap();
        assert_eq!(fake.requests().await.len(), 1, "trailing slash must not break the URL");
        // empty model → clean configuration error, no request leaves
        let cfg = AiConfig { base_url: fake.base_url(), model: "  ".into(), api_key: None };
        let err = format!("{:#}", advise(&cfg, "pack", "prompt").await.unwrap_err());
        assert!(err.contains("No AI model configured"), "{err}");
        assert_eq!(fake.requests().await.len(), 1);
    }

    #[test]
    fn chat_urls_candidates_cover_bare_and_v1_bases() {
        assert_eq!(chat_urls("http://h:8000"), vec!["http://h:8000/chat/completions".to_string(), "http://h:8000/v1/chat/completions".to_string()]);
        // base already ends in /v1 → only the direct candidate
        assert_eq!(chat_urls("http://h:8000/v1/"), vec!["http://h:8000/v1/chat/completions".to_string()]);
        assert_eq!(chat_urls("  https://api.openai.com/v1  "), vec!["https://api.openai.com/v1/chat/completions".to_string()]);
    }

    #[tokio::test]
    async fn advise_falls_back_to_v1_path_on_404() {
        let fake = fakeai::spawn_v1_only("V1 FALLBACK ANSWER").await;
        // Base WITHOUT /v1: first candidate 404s, the /v1 candidate must answer.
        let cfg = AiConfig { base_url: fake.base_url(), model: "m".into(), api_key: None };
        let answer = advise(&cfg, "pack", "prompt").await.unwrap();
        assert_eq!(answer, "V1 FALLBACK ANSWER");
        assert_eq!(fake.requests().await.len(), 1, "exactly one successful request must be recorded");
        // Base WITH /v1: direct hit, same result.
        let cfg = AiConfig { base_url: format!("{}/v1", fake.base_url()), model: "m".into(), api_key: None };
        assert_eq!(advise(&cfg, "pack", "prompt").await.unwrap(), "V1 FALLBACK ANSWER");
    }

    #[tokio::test]
    async fn probe_endpoint_lists_models_with_v1_fallback() {
        let fake = fakeai::spawn_v1_only("").await;
        // Bare base → /models 404s, /v1/models answers.
        let res = probe_endpoint(&fake.base_url(), None).await;
        assert!(res.ok, "probe must succeed via /v1 fallback: {:?}", res.error);
        assert_eq!(res.models, vec!["Qwen4-35B-A3B".to_string()]);
        assert!(res.effective_base.ends_with("/v1"), "effective base must record the working prefix: {}", res.effective_base);
        assert!(res.error.is_none());
        // Base with /v1 → direct hit.
        let res = probe_endpoint(&format!("{}/v1", fake.base_url()), None).await;
        assert!(res.ok && res.effective_base.ends_with("/v1"), "{res:?}");
        assert!(res.latency_ms < 10_000);
    }

    #[tokio::test]
    async fn probe_endpoint_reports_connection_errors_readably() {
        // Port 1 on localhost is closed in practice → readable error, no panic.
        let res = probe_endpoint("http://127.0.0.1:1", None).await;
        assert!(!res.ok);
        assert!(res.models.is_empty());
        let err = res.error.unwrap_or_default();
        assert!(err.contains("Cannot reach"), "error must be readable: {err}");
    }

    #[test]
    fn build_user_prompt_presets_and_custom() {
        assert!(build_user_prompt(Some("impact"), None).starts_with("Explain the real-world impact"));
        assert!(build_user_prompt(Some("plan"), None).starts_with("Draft a concrete remediation plan"));
        assert!(build_user_prompt(Some("ticket"), None).starts_with("Draft a concise remediation ticket"));
        // empty/None falls back to the impact preset
        assert_eq!(build_user_prompt(None, None), build_user_prompt(Some("impact"), None));
        assert_eq!(build_user_prompt(Some("  "), None), build_user_prompt(Some("impact"), None));
        // anything else is a custom instruction, passed through
        assert_eq!(build_user_prompt(Some("Why should I care?"), None), "Why should I care?");
        // optional extra context is appended
        let with_text = build_user_prompt(Some("impact"), Some("We run a public SaaS."));
        assert!(with_text.contains("Additional context from the user:\nWe run a public SaaS."));
    }

    #[test]
    fn mask_secret_keeps_only_last_four() {
        assert_eq!(mask_secret("sk-abcdef1234567890"), "••••7890");
        assert_eq!(mask_secret("abcd"), "••••");
        assert_eq!(mask_secret("ab"), "••••");
        assert_eq!(mask_secret(""), "");
        assert_eq!(mask_secret("  sk-key-9999  "), "••••9999");
    }

    #[test]
    fn debug_never_prints_the_key() {
        let cfg = AiConfig { base_url: "http://127.0.0.1:11434".into(), model: "llama3".into(), api_key: Some("sk-supersecret-9876".into()) };
        assert!(!format!("{cfg:?}").contains("sk-supersecret"));
    }

    #[test]
    fn ai_config_from_settings_defaults_and_errors() {
        let db = crate::db::Db::open_in_memory().unwrap();
        // no model → clean error
        assert!(format!("{:#}", ai_config_from_settings(&db).unwrap_err()).contains("No AI model configured"));
        db.set_setting("ai_model", &json!("llama3.1")).unwrap();
        // empty base_url → Ollama default, trailing slash stripped
        db.set_setting("ai_base_url", &json!("http://127.0.0.1:9999/")).unwrap();
        let cfg = ai_config_from_settings(&db).unwrap();
        assert_eq!(cfg.base_url, "http://127.0.0.1:9999");
        assert_eq!(cfg.model, "llama3.1");
        assert!(cfg.api_key.is_none());
        db.set_setting("ai_api_key", &json!(" sk-supersecret-9876 ")).unwrap();
        let cfg = ai_config_from_settings(&db).unwrap();
        assert_eq!(cfg.api_key.as_deref(), Some("sk-supersecret-9876"));
        // blank base_url falls back to the local Ollama default (OpenAI route under /v1)
        db.set_setting("ai_base_url", &json!("")).unwrap();
        assert_eq!(ai_config_from_settings(&db).unwrap().base_url, "http://127.0.0.1:11434/v1");
    }
}
