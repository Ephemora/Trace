//! Local HTTP API (bound to 127.0.0.1). Shared by the desktop app's webview,
//! the local API toggle, the CLI in server mode and the GitHub Action helper.

use crate::db::Db;
use crate::time_util::{format_rfc3339, now_utc, parse_date};
use crate::engine::Engine;
use crate::models::*;
use crate::feed::FeedQuery;
use crate::findings::FindingQuery;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use rusqlite::OptionalExtension;
use std::sync::Arc;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;

/// Hard cap for request bodies (settings/notes/task payloads are KB-scale).
/// Without this a 1-MB body would be accepted and persisted verbatim.
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Header the UI sends with every API request. `X-Ephemora-Token` carries the
/// per-process session token (desktop shell / `serve`); in CLI-server mode
/// (`trace serve`) the static `api_token` setting is used instead.
pub const TOKEN_HEADER: &str = "x-ephemora-token";

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Db>,
    pub engine: Option<Engine>,
    /// Random per-process token handed to the webview through the injected
    /// initialization script. `None` disables the token check (tests only).
    pub token: Option<String>,
}

impl AppState {
    pub fn new(db: Arc<Db>, engine: Option<Engine>, token: Option<String>) -> Self {
        Self { db, engine, token }
    }
}

/// Origins allowed to make cross-origin calls to the API: the Tauri webview
/// (`tauri://localhost`, `http://tauri.localhost`), the Vite dev server and
/// the server itself (relative paths / `curl`). Single source of truth for
/// both the allowlist and the 403 explanation (F8).
pub const ALLOWED_ORIGINS: &[&str] = &[
    "http://127.0.0.1:5178", "http://localhost:5178",
    "http://127.0.0.1:47820", "http://localhost:47820",
    "tauri://localhost", "http://tauri.localhost", "https://tauri.localhost",
];

fn origin_allowed(origin: &str) -> bool {
    ALLOWED_ORIGINS.contains(&origin)
}

#[derive(Clone, Copy)]
struct GatePolicy {
    allow_missing_token: bool,
    allow_legacy_non_browser: bool,
}

impl GatePolicy {
    fn production() -> Self {
        Self { allow_missing_token: false, allow_legacy_non_browser: false }
    }

    #[cfg(test)]
    fn tests() -> Self {
        Self { allow_missing_token: true, allow_legacy_non_browser: true }
    }
}

#[derive(Clone)]
struct GateState {
    app: AppState,
    policy: GatePolicy,
}

/// The tokens a request may present (currently the per-process token injected
/// into the webview / printed by `trace serve`).
fn expected_tokens(st: &AppState) -> Vec<String> {
    st.token.iter().filter(|t| !t.is_empty()).cloned().collect()
}

/// Constant-time byte equality for token comparison. The early return on a
/// length mismatch only leaks the length (both sides are fixed-width UUID/hex
/// strings anyway); the content comparison never short-circuits, so a local
/// process cannot measure its way to the token byte by byte.
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Settings keys that hold credentials. GET /api/settings masks them
/// (`••••` + last 4 characters) and PATCH never lets the masked placeholder
/// overwrite the stored value.
const SECRET_SETTINGS: &[&str] = &["ai_api_key", "nvd_api_key", "github_token", "api_token"];

fn is_secret_setting(key: &str) -> bool {
    SECRET_SETTINGS.contains(&key)
}

/// The masked-placeholder prefix produced by `advisor::mask_secret`.
const SECRET_MASK_PREFIX: &str = "••••";

fn query_token_value(query: Option<&str>) -> Option<&str> {
    query.and_then(|q| q.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == "token").map(|(_, v)| v))
}

/// Query credentials are only usable for the two browser workflows that
/// cannot set a custom header: SSE and GET downloads. Mutations always require
/// the header, regardless of a valid-looking query token.
fn query_token_route_allowed(method: &Method, path: &str) -> bool {
    if method != Method::GET { return false; }
    let route = path.strip_prefix("/api").unwrap_or(path);
    route == "/events"
        || route.starts_with("/reports/")
        || (route.starts_with("/projects/") && route.ends_with("/sbom"))
}

fn token_ok(st: &AppState, headers: &HeaderMap, query: Option<&str>, allow_query: bool, allow_missing: bool) -> bool {
    let Some(configured) = st.token.as_deref() else { return allow_missing; };
    // An explicitly configured but empty token is never a disabled check.
    if configured.trim().is_empty() { return false; }
    let token = headers
        .get(TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .or_else(|| if allow_query { query_token_value(query) } else { None });
    let Some(got) = token else { return false };
    if got.is_empty() { return false; }
    expected_tokens(st).iter().any(|t| ct_eq(t, got))
}

fn single_header_value<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else { return Ok(None); };
    if values.next().is_some() { return Err(()); }
    first.to_str().map(Some).map_err(|_| ())
}

fn explicit_non_browser(headers: &HeaderMap) -> bool {
    if matches!(single_header_value(headers, "sec-fetch-site"), Ok(Some(site)) if site.eq_ignore_ascii_case("none")) {
        return true;
    }
    let Some(user_agent) = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()) else { return false; };
    let user_agent = user_agent.to_ascii_lowercase();
    ["curl/", "wget/", "httpie/", "ephemoratrace/", "trace/"]
        .iter()
        .any(|prefix| user_agent.starts_with(prefix))
}

fn origin_ok_with_policy(headers: &HeaderMap, allow_legacy_non_browser: bool) -> bool {
    let origin = match single_header_value(headers, "origin") {
        Ok(value) => value,
        Err(()) => return false,
    };
    let site = match single_header_value(headers, "sec-fetch-site") {
        Ok(value) => value,
        Err(()) => return false,
    };
    if let Some(origin) = origin {
        // An Origin is always authoritative for the allowlist, regardless of
        // Sec-Fetch-Site. Contradictory or unknown metadata is rejected too.
        if !origin_allowed(origin) { return false; }
        if let Some(site) = site {
            if site.eq_ignore_ascii_case("none") { return false; }
            if !["same-origin", "same-site", "cross-site"]
                .iter()
                .any(|allowed| site.eq_ignore_ascii_case(allowed))
            {
                return false;
            }
        }
        return true;
    }
    let Some(site) = site else {
        // Only an explicitly identified non-browser client may omit both
        // browser metadata headers. The test router has a separate compatibility
        // policy; production never falls back to an empty-header allow rule.
        return allow_legacy_non_browser || explicit_non_browser(headers);
    };
    // `none` is the explicit non-browser fetch-metadata signal. Browser
    // metadata without Origin cannot be attributed and is therefore rejected.
    site.eq_ignore_ascii_case("none")
}

fn origin_ok(headers: &HeaderMap, _query: Option<&str>) -> bool {
    origin_ok_with_policy(headers, false)
}

async fn gate(State(gate): State<GateState>, req: Request, next: Next) -> Response {
    // CORS preflight requests carry no credentials; the CorsLayer decides whether
    // the origin is allowed (it answers 200 with or without the allow-origin header).
    if req.method() == Method::OPTIONS {
        return next.run(req).await;
    }
    let GateState { app: st, policy } = gate;
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let allow_query_token = query_token_route_allowed(&method, &path);
    let (parts, body) = req.into_parts();
    let origin_allowed = if policy.allow_legacy_non_browser {
        origin_ok_with_policy(&parts.headers, true)
    } else {
        origin_ok(&parts.headers, parts.uri.query())
    };
    if !origin_allowed {
        // F8 (Diana#11/Lena#3): the 403 body explains itself and names the
        // allowed UI origins, so the UI can build a real message from it.
        // The gate logic itself is unchanged — only the body got clearer.
        return ApiError(StatusCode::FORBIDDEN, format!(
            "cross-origin request rejected — allowed UI origins: 127.0.0.1:5178, 127.0.0.1:47820, desktop app (allowlist: {})",
            ALLOWED_ORIGINS.join(", ")
        )).into_response();
    }
    if !token_ok(&st, &parts.headers, parts.uri.query(), allow_query_token, policy.allow_missing_token) {
        return ApiError(StatusCode::UNAUTHORIZED, "Missing or invalid API token. Use the desktop app or configure a non-empty token for `trace serve`.".into()).into_response();
    }
    next.run(Request::from_parts(parts, body)).await
}

type ApiResult = Result<Json<Value>, ApiError>;

pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let message = crate::advisor::redact_sensitive_text(&self.1, &[]);
        (self.0, Json(json!({"error": message}))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}"))
    }
}

fn bad<T: std::fmt::Display>(msg: T) -> ApiError {
    let message = crate::advisor::redact_sensitive_text(&format!("{msg:#}"), &[]);
    ApiError(StatusCode::BAD_REQUEST, message)
}

fn bad_with_db<T: std::fmt::Display>(db: &Db, msg: T) -> ApiError {
    let message = crate::advisor::redact_sensitive_with_settings(db, &format!("{msg:#}"));
    ApiError(StatusCode::BAD_REQUEST, message)
}

fn ok(v: impl serde::Serialize) -> ApiResult {
    let value = serde_json::to_value(v).unwrap_or(Value::Null);
    Ok(Json(crate::advisor::sanitize_json_urls(value)))
}

/// B15: axum's default response for unmatched routes is a 404 with an EMPTY
/// body, but docs/API.md promises `{"error": "message"}` for every non-2xx.
/// The fallback keeps unknown /api paths on the same contract as the resource
/// 404s ("project not found" & co). The `gate` layer below wraps the fallback
/// too, so the token/origin checks still run before it.
async fn unknown_path() -> ApiError {
    ApiError(StatusCode::NOT_FOUND, "unknown API path".into())
}

/// Follow-up on the B15 fallback: axum answers a method the path does not
/// know (PATCH on a GET-only route) with 405 and an EMPTY body — the same
/// contract gap `unknown_path` closed for 404s. This layer rewrites every 405
/// to the documented `{"error": …}` body while keeping axum's `Allow` header,
/// so clients still learn which methods the path accepts. No handler returns
/// 405 itself, so replacing the body is safe.
async fn method_not_allowed_body(req: Request, next: Next) -> Response {
    let res = next.run(req).await;
    if res.status() != StatusCode::METHOD_NOT_ALLOWED { return res; }
    let allow = res.headers().get(header::ALLOW).cloned();
    let mut out = ApiError(StatusCode::METHOD_NOT_ALLOWED, "method not allowed".into()).into_response();
    if let Some(allow) = allow { out.headers_mut().insert(header::ALLOW, allow); }
    out
}

pub fn router(state: AppState) -> Router {
    router_inner(state, GatePolicy::production())
}

#[cfg(test)]
pub fn test_router(state: AppState) -> Router {
    router_inner(state, GatePolicy::tests())
}

fn router_inner(state: AppState, policy: GatePolicy) -> Router {
    let api = Router::new()
        .route("/status", get(status))
        .route("/events", get(events))
        .route("/bootstrap", get(bootstrap))
        .route("/exposure", get(exposure))
        // feed
        .route("/feed", get(list_feed))
        .route("/feed/stats", get(feed_stats))
        .route("/feed/read-all", post(feed_read_all))
        .route("/feed/{id}/read", post(feed_read))
        .route("/feed/{id}", get(feed_item).delete(feed_delete))
        // cves
        .route("/cves/search", get(cve_search))
        .route("/cves/{id}", get(cve_detail))
        .route("/cves/{id}/explain", get(cve_explain))
        // notifications
        .route("/notifications", get(notifications))
        .route("/notifications/read-all", post(notifications_read_all))
        .route("/notifications/{id}/read", post(notification_read))
        .route("/notifications/{id}/unread", post(notification_unread))
        .route("/notifications/{id}", axum::routing::delete(notification_delete))
        // watchlists
        .route("/watchlists", get(watchlists).post(watchlist_create))
        .route("/watchlists/{id}", axum::routing::delete(watchlist_delete).get(watchlist_feed))
        .route("/watchlists/{id}/items", post(watchlist_add))
        .route("/watch-items/{id}", axum::routing::delete(watch_item_delete))
        // projects
        .route("/projects", get(projects).post(project_create))
        .route("/projects/{id}", get(project_detail).patch(project_update).delete(project_delete))
        .route("/projects/{id}/scan", post(project_scan))
        .route("/projects/{id}/schedule", axum::routing::put(project_schedule))
        .route("/projects/{id}/graph", get(project_graph))
        .route("/projects/{id}/sbom", get(project_sbom))
        .route("/projects/{id}/components", get(project_components))
        .route("/projects/{id}/verification", get(project_verification))
        .route("/projects/{id}/ignore", post(project_ignore))
        // P2.14: what changed between two scans of one project
        .route("/projects/{id}/scan-diff", get(project_scan_diff))
        // P1.7: tamper-evidence over the project's audit trail
        .route("/projects/{id}/audit-verify", get(project_audit_verify))
        // components
        .route("/components", get(components))
        .route("/components/{id}", get(component_detail))
        .route("/components/{id}/fix", post(component_fix))
        // findings / remediation
        .route("/findings", get(findings))
        // Durable audit snapshots; unlike finding_events this survives deletes.
        .route("/audit", get(audit))
        .route("/findings/{id}", get(finding_detail).patch(finding_update))
        .route("/findings/{id}/comment", post(finding_comment))
        .route("/findings/{id}/verify", post(finding_verify))
        .route("/findings/{id}/aipack", get(finding_aipack))
        .route("/findings/{id}/ai-advise", post(finding_ai_advise))
        .route("/ai/test", post(ai_test))
        .route("/remediation-events", get(remediation_events))
        .route("/tasks", get(tasks).post(task_create))
        .route("/tasks/{id}", get(task_detail).patch(task_update).delete(task_delete))
        // scans
        .route("/scans", get(scans))
        .route("/scans/{id}", get(scan_detail))
        .route("/scans/{id}/cancel", post(scan_cancel))
        // the web UI calls POST /scans/cancel (no id) to stop the running scan
        .route("/scans/cancel", post(scan_cancel_any))
        // sources & engine
        .route("/sources", get(sources))
        .route("/sources/{id}", axum::routing::patch(source_update))
        .route("/sources/{id}/sync", post(source_sync))
        .route("/sources/sync-all", post(sources_sync_all))
        .route("/log", get(log))
        .route("/tools", get(tools))
        .route("/settings", get(settings_get).patch(settings_patch))
        .route("/update-check", get(update_check))
        .route("/engine/tick", post(engine_tick))
        .route("/engine/check", post(engine_check))
        // reports
        .route("/reports/{scope}/{format}", get(report_export))
        // B15: unknown paths answer 404 with the documented {"error": …} body
        // (axum's default would be an empty body).
        .fallback(unknown_path);
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin, _| origin.to_str().map(origin_allowed).unwrap_or(false)))
        .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::PUT, Method::DELETE, Method::OPTIONS])
        .allow_headers([header::CONTENT_TYPE, header::ACCEPT, header::HeaderName::from_static(TOKEN_HEADER)]);
    // Gate runs outside the sub-router so a rejected request never reaches a handler;
    // the CORS layer wraps it so preflight answers carry the allowed methods/headers.
    // The body limit sits on the gated router: oversized bodies are rejected before
    // any handler (or JSON extractor) buffers them.
    // Follow-up on B15: method-not-allowed answers carry the documented error
    // body too (innermost layer, so the gate's token/origin checks still run
    // before a 405 is even possible to reach).
    let gated = api
        .layer(middleware::from_fn(method_not_allowed_body))
        .layer(middleware::from_fn_with_state(GateState { app: state.clone(), policy }, gate))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES));
    Router::new()
        .nest("/api", gated)
        .layer(cors)
        .with_state(state)
}

pub fn loopback_bind_addr(addr: &str) -> anyhow::Result<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let addrs = addr.to_socket_addrs().map_err(|e| anyhow::anyhow!("invalid API bind address: {e}"))?;
    for candidate in addrs {
        if candidate.ip().is_loopback() { return Ok(candidate); }
    }
    anyhow::bail!("API bind address must resolve to a loopback interface; refusing non-loopback exposure")
}

fn ensure_loopback_addr(addr: std::net::SocketAddr) -> anyhow::Result<()> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        anyhow::bail!("API bind address must be a loopback interface; refusing non-loopback exposure")
    }
}

/// Serve an already bound Tokio listener. The listener keeps ownership of the
/// reserved socket; no second bind or port reservation is performed.
fn require_production_token(state: &AppState) -> anyhow::Result<()> {
    if state.token.as_deref().map(str::trim).filter(|token| !token.is_empty()).is_none() {
        anyhow::bail!("API token must be configured and non-empty in production");
    }
    Ok(())
}

pub async fn serve_listener(listener: tokio::net::TcpListener, state: AppState) -> anyhow::Result<()> {
    let bind_addr = listener.local_addr()?;
    ensure_loopback_addr(bind_addr)?;
    require_production_token(&state)?;
    tracing::info!("EPHEMORA TRACE API listening on http://{bind_addr}");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

/// Serve an already bound standard-library listener without a port race.
///
/// The caller transfers ownership of `listener`; this function validates its
/// local address, switches it to nonblocking mode and converts it to Tokio.
/// Native startup can therefore pass its reserved `std::net::TcpListener`
/// directly instead of dropping it and rebinding the same port.
pub async fn serve_bound_listener(listener: std::net::TcpListener, state: AppState) -> anyhow::Result<()> {
    let bind_addr = listener.local_addr()?;
    ensure_loopback_addr(bind_addr)?;
    listener.set_nonblocking(true)?;
    let listener = tokio::net::TcpListener::from_std(listener)?;
    serve_listener(listener, state).await
}

pub async fn serve(addr: &str, state: AppState) -> anyhow::Result<()> {
    // Resolve and validate before binding: 0.0.0.0, :: and non-loopback DNS
    // results are rejected rather than briefly exposing the API.
    let bind_addr = loopback_bind_addr(addr)?;
    require_production_token(&state)?;
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    serve_listener(listener, state).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_state(token: Option<&str>) -> AppState {
        let dir = std::env::temp_dir().join(format!("ephemora-api-test-{}", crate::db::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(Db::open(&dir.join("trace.db")).unwrap());
        AppState { db, engine: None, token: token.map(|t| t.to_string()) }
    }

    fn ok_token() -> (&'static str, &'static str) { (TOKEN_HEADER, "secret-token") }

    #[test]
    fn origin_allowlist() {
        assert!(origin_allowed("http://127.0.0.1:5178"));
        assert!(origin_allowed("tauri://localhost"));
        assert!(origin_allowed("http://tauri.localhost"));
        assert!(!origin_allowed("https://evil.example"));
        assert!(!origin_allowed("http://127.0.0.1:8080"));
        assert!(!origin_allowed("null"));
    }

    #[tokio::test]
    async fn rejects_missing_token() {
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(HttpRequest::builder().uri("/api/status").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn accepts_valid_token() {
        let app = test_router(test_state(Some("secret-token")));
        let (k, v) = ok_token();
        let res = app.oneshot(HttpRequest::builder().uri("/api/status").header(k, v).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(res.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }

    #[tokio::test]
    async fn production_router_requires_a_nonempty_token() {
        for state in [test_state(None), test_state(Some("")), test_state(Some("   "))] {
            let app = router(state);
            let res = app.oneshot(
                HttpRequest::builder()
                    .uri("/api/status")
                    .header("sec-fetch-site", "none")
                    .body(Body::empty())
                    .unwrap(),
            ).await.unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }
        let app = router(test_state(Some("secret-token")));
        let res = app.oneshot(
            HttpRequest::builder()
                .uri("/api/status")
                .header(TOKEN_HEADER, "secret-token")
                .header("sec-fetch-site", "none")
                .body(Body::empty())
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[test]
    fn production_serve_validation_rejects_missing_or_empty_tokens() {
        for state in [test_state(None), test_state(Some("")), test_state(Some("   "))] {
            assert!(require_production_token(&state).is_err());
        }
        assert!(require_production_token(&test_state(Some("secret-token"))).is_ok());
    }

    #[tokio::test]
    async fn rejects_wrong_token() {
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(HttpRequest::builder().uri("/api/status").header(TOKEN_HEADER, "nope").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn accepts_query_token_for_sse() {
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(HttpRequest::builder().uri("/api/events?token=secret-token").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn query_token_is_not_accepted_for_regular_routes() {
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(HttpRequest::builder().uri("/api/status?token=secret-token").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn query_token_does_not_bypass_cross_origin_mutation_gate() {
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(
            HttpRequest::builder()
                .method(Method::POST)
                .uri("/api/settings?token=secret-token")
                .header("sec-fetch-site", "cross-site")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn api_token_rotation_is_rejected_without_changing_running_token() {
        let app = test_router(test_state(Some("old-token")));
        let res = app.clone().oneshot(
            HttpRequest::builder()
                .method(Method::PATCH)
                .uri("/api/settings")
                .header(TOKEN_HEADER, "old-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"api_token":"new-token"}"#))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        let old = app.clone().oneshot(HttpRequest::builder().uri("/api/status").header(TOKEN_HEADER, "old-token").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(old.status(), StatusCode::OK);
        let new = app.oneshot(HttpRequest::builder().uri("/api/status").header(TOKEN_HEADER, "new-token").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(new.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn loopback_bind_addresses_are_enforced() {
        assert!(loopback_bind_addr("127.0.0.1:0").is_ok());
        assert!(loopback_bind_addr("localhost:0").is_ok());
        assert!(loopback_bind_addr("0.0.0.0:0").is_err());
        assert!(loopback_bind_addr("[::]:0").is_err());
    }

    #[tokio::test]
    async fn bound_listener_handoff_serves_the_reserved_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_bound_listener(listener, test_state(Some("secret-token"))));
        let result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            stream.write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\nX-Ephemora-Token: secret-token\r\nSec-Fetch-Site: none\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.unwrap();
            String::from_utf8_lossy(&response).to_string()
        }).await.expect("reserved listener must serve without a second bind");
        assert!(result.starts_with("HTTP/1.1 200"), "{result}");
        server.abort();
    }

    #[tokio::test]
    async fn bound_listener_rejects_a_non_loopback_socket() {
        let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let error = serve_bound_listener(listener, test_state(None)).await.unwrap_err();
        assert!(error.to_string().contains("loopback"), "{error}");
    }

    #[tokio::test]
    async fn bootstrap_reports_the_cache_data_dir_for_a_custom_db() {
        let st = test_state(None);
        let expected = crate::paths::data_dir().to_string_lossy().to_string();
        let app = test_router(st);
        let res = app.oneshot(HttpRequest::builder().uri("/api/bootstrap").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["data_dir"], json!(expected));
        assert!(body["db_path"].as_str().unwrap_or_default().ends_with("trace.db"));
    }

    #[test]
    fn update_urls_require_https_and_same_host_downloads() {
        assert!(update_url_allowed("https://example.com/manifest.json"));
        assert!(!update_url_allowed("http://example.com/manifest.json"));
        assert!(!update_url_allowed("https://user:secret@example.com/manifest.json"));
        assert!(!update_url_allowed("https://user@example.com/manifest.json"));
        assert!(!update_url_allowed("https://@example.com/manifest.json"));
        assert!(!update_url_allowed("https:////@example.com/manifest.json"));
        assert!(!update_url_allowed("https://example.com:443@evil.example/manifest.json"));
        assert!(!update_url_allowed("https://"));
        assert!(!update_url_allowed("blob:https://example.com/id"));
        assert!(!update_url_allowed("/update-check"));
        let manifest = reqwest::Url::parse("https://example.com/manifest.json").unwrap();
        assert!(update_download_url_allowed("https://example.com/download", &manifest));
        assert!(update_download_url_allowed("https://example.com:443/download", &manifest));
        assert!(!update_download_url_allowed("https://evil.example/download", &manifest));
        assert!(!update_download_url_allowed("https://example.com:444/download", &manifest));
        assert!(!update_download_url_allowed("http://example.com/download", &manifest));
        assert!(!update_download_url_allowed("https://example.com/download?api_key=secret", &manifest));
        let credential_manifest = reqwest::Url::parse("https://example.com/manifest.json#token=secret").unwrap();
        assert!(!update_download_url_allowed("https://example.com/download", &credential_manifest));
    }

    #[test]
    fn update_urls_reject_credential_bearing_query_and_fragment() {
        let urls = [
            "https://example.com/manifest.json?api_key=secret",
            "https://example.com/manifest.json?token=secret",
            "https://example.com/manifest.json?access_token=secret",
            "https://example.com/manifest.json?authorization=secret",
            "https://example.com/manifest.json?API%5FKEY=secret",
            "https://example.com/manifest.json?api-key=secret",
            "https://example.com/manifest.json?apiKey=secret",
            "https://example.com/manifest.json?sessionToken=secret",
            "https://example.com/manifest.json?api%252Fkey=secret",
            "https://example.com/manifest.json?foo=bar;api_key=secret",
            "https://example.com/manifest.json?foo=bar%26api_key%3Dsecret",
            "https://example.com/manifest.json?foo=bar%2526api_key%253Dsecret",
            "https://example.com/manifest.json?foo=bar/api_key:secret",
            "https://example.com/manifest.json?api_key%3Dsecret",
            "https://example.com/manifest.json#api_key=secret",
            "https://example.com/manifest.json#?token=secret",
            "https://example.com/manifest.json#ACCESS_TOKEN=secret",
            "https://example.com/manifest.json#/manifest?api_key=secret",
            "https://example.com/manifest.json#foo=bar?api_key=secret",
            "https://example.com/manifest.json#api_key:secret",
            "https://example.com/manifest.json#foo=bar/api_key=secret",
            "https://example.com/manifest.json#foo=bar/api_key:secret",
            "https://example.com/manifest.json#/foo/api/key=secret",
            "https://example.com/manifest.json#/foo/api/key:secret",
        ];
        for raw in urls {
            assert!(!update_url_allowed(raw), "{raw}");
        }
    }

    #[test]
    fn update_urls_allow_non_credential_query_and_fragment() {
        let urls = [
            "https://example.com/manifest.json?channel=stable&lang=de",
            "https://example.com/manifest.json#release",
            "https://example.com/manifest.json?next=/docs/token",
            "https://example.com/manifest.json?next=/docs/token:foo",
            "https://example.com/manifest.json?monkey=value",
            "https://example.com/manifest.json?keyboard=value",
            "https://example.com/manifest.json?tokenizer=value",
            "https://example.com/manifest.json?secretary=value",
            "https://example.com/manifest.json?passwordless=value",
            "https://example.com/manifest.json?foo=100%25",
            "https://example.com/manifest.json?foo=100%2525",
            "https://example.com/manifest.json#/docs/token",
            "https://example.com/manifest.json#release?foo=bar",
        ];
        for raw in urls {
            assert!(update_url_allowed(raw), "{raw}");
        }
    }

    #[tokio::test]
    async fn missing_feed_and_notification_mutations_are_404() {
        let app = test_router(test_state(None));
        for request in [
            HttpRequest::builder().method(Method::POST).uri("/api/feed/missing/read").body(Body::empty()).unwrap(),
            HttpRequest::builder().method(Method::DELETE).uri("/api/feed/missing").body(Body::empty()).unwrap(),
            HttpRequest::builder().method(Method::POST).uri("/api/notifications/999999/read").body(Body::empty()).unwrap(),
            HttpRequest::builder().method(Method::DELETE).uri("/api/notifications/999999").body(Body::empty()).unwrap(),
        ] {
            let res = app.clone().oneshot(request).await.unwrap();
            assert_eq!(res.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn rejects_cross_site_requests() {
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(
            HttpRequest::builder().uri("/api/status").header(TOKEN_HEADER, "secret-token")
                .header("sec-fetch-site", "cross-site").header(header::ORIGIN, "https://evil.example")
                .body(Body::empty()).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn allows_dev_origin_with_token() {
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(
            HttpRequest::builder().uri("/api/status").header(TOKEN_HEADER, "secret-token")
                .header("sec-fetch-site", "same-origin").header(header::ORIGIN, "http://127.0.0.1:5178")
                .body(Body::empty()).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), "http://127.0.0.1:5178");
    }

    #[tokio::test]
    async fn preflight_from_unknown_origin_is_rejected() {
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(
            HttpRequest::builder().method(Method::OPTIONS).uri("/api/status")
                .header(header::ORIGIN, "https://evil.example")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .body(Body::empty()).unwrap(),
        ).await.unwrap();
        assert!(res.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }

    /// Dev/test mode: no token configured → loopback + origin check still apply.
    #[tokio::test]
    async fn token_less_state_allows_local_requests() {
        let app = test_router(test_state(None));
        let res = app.oneshot(HttpRequest::builder().uri("/api/status").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    // ---------------- origin_ok unit tests (CORS gate) ----------------

    fn headers_with(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(header::HeaderName::from_static(k), header::HeaderValue::from_static(v));
        }
        h
    }

    /// (a) UI port 5178 → API port 47820: same host, different port → "same-site";
    /// the Origin is on the allowlist, so the request must pass.
    #[test]
    fn origin_ok_same_site_allowed_origin() {
        let h = headers_with(&[("sec-fetch-site", "same-site"), ("origin", "http://127.0.0.1:5178")]);
        assert!(origin_ok(&h, None));
    }

    /// (b) same-site browser request from an unknown origin stays rejected.
    #[test]
    fn origin_ok_same_site_unknown_origin() {
        let h = headers_with(&[("sec-fetch-site", "same-site"), ("origin", "http://evil.example")]);
        assert!(!origin_ok(&h, None));
    }

    /// (c) Tauri webview: cross-site fetch, allowlisted origin → accepted.
    #[test]
    fn origin_ok_cross_site_tauri_origin() {
        let h = headers_with(&[("sec-fetch-site", "cross-site"), ("origin", "tauri://localhost")]);
        assert!(origin_ok(&h, None));
    }

    /// (d) browser metadata without Origin cannot be attributed.
    #[test]
    fn origin_ok_same_origin_without_origin_rejected() {
        let h = headers_with(&[("sec-fetch-site", "same-origin")]);
        assert!(!origin_ok(&h, None));
    }

    /// (e) empty metadata is not an implicit non-browser allow rule.
    #[test]
    fn origin_ok_no_headers_rejected_without_non_browser_signal() {
        let h = headers_with(&[]);
        assert!(!origin_ok(&h, None));
    }

    #[test]
    fn origin_ok_explicit_non_browser_and_conflicting_metadata() {
        let non_browser = headers_with(&[("sec-fetch-site", "none")]);
        assert!(origin_ok(&non_browser, None));
        let curl = headers_with(&[("user-agent", "curl/8.0")]);
        assert!(origin_ok(&curl, None));
        let startup_probe = headers_with(&[("user-agent", "trace/startup-probe")]);
        assert!(origin_ok(&startup_probe, None));
        let generic = headers_with(&[("user-agent", "Mozilla/5.0")]);
        assert!(!origin_ok(&generic, None));

        let conflict = headers_with(&[("sec-fetch-site", "none"), ("origin", "tauri://localhost")]);
        assert!(!origin_ok(&conflict, None));
        let unknown = headers_with(&[("sec-fetch-site", "garbage"), ("origin", "tauri://localhost")]);
        assert!(!origin_ok(&unknown, None));
        let evil = headers_with(&[("sec-fetch-site", "same-origin"), ("origin", "https://evil.example")]);
        assert!(!origin_ok(&evil, None));
    }

    /// Browser request without an Origin header cannot be attributed → rejected.
    #[test]
    fn origin_ok_same_site_without_origin_rejected() {
        let h = headers_with(&[("sec-fetch-site", "same-site")]);
        assert!(!origin_ok(&h, None));
    }

    // ---------------- AI pack & advisor routes ----------------

    /// Seed one project with one component, one CVE and one open finding.
    fn seed_finding(db: &Arc<Db>) -> String {
        let ts = crate::db::now();
        let p = crate::projects::create_project(db, &crate::projects::NewProject {
            name: "AI Route Project".into(),
            source_type: "local".into(),
            source_uri: None,
            local_path: None,
            description: None,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
        let comp_id = crate::db::new_id();
        let comps = vec![Component {
            id: comp_id.clone(),
            project_id: p.id.clone(),
            name: "left-pad".into(),
            version: Some("1.3.0".into()),
            ecosystem: "npm".into(),
            latest_version: Some("1.3.17".into()),
            ..Default::default()
        }];
        crate::projects::store_inventory(db, &p.id, None, &comps, &[], Some("test")).unwrap();
        crate::cve::upsert_cve(
            db,
            &Cve {
                id: "CVE-2026-31337".into(),
                title: Some("AI route test vulnerability".into()),
                summary: Some("Seeded for the aipack/ai-advise route tests.".into()),
                severity: "high".into(),
                cvss31_score: Some(8.1),
                epss_score: Some(0.31),
                kev: true,
                cwes: vec!["CWE-79".into()],
                technical_details: Some("Some seeded technical details.".into()),
                fix_versions: vec!["1.3.17".into()],
                created_at: ts.clone(),
                updated_at: ts.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        let fid = crate::db::new_id();
        {
            let c = db.lock();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, score, epss, kev, status, fix_versions, fix_state, matched_rule, first_seen, last_seen, status_changed_at)
                 VALUES (?1, ?2, ?3, 'GHSA-route-test-1', 'CVE-2026-31337', 'osv', 'high', 8.1, 0.31, 1, 'open', '[\"1.3.17\"]', 'fixed', 'ecosystem:npm', ?4, ?4, ?4)",
                rusqlite::params![fid, p.id, comp_id, ts],
            )
            .unwrap();
        }
        fid
    }

    async fn body_json(res: axum::response::Response) -> Value {
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// S17 + P2.17: POST /api/projects/{id}/ignore must become part of the
    /// audit trail — one `ignored` event per matched finding with reason,
    /// vuln_id and (when set) the governance dates — and must store
    /// review_by/expires_at on the ignored_vulns row. Malformed or
    /// non-future dates are 400s that leave nothing behind.
    #[tokio::test]
    async fn project_ignore_writes_audit_event_and_governance_dates() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let pid = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap().project_id;
        let ignore = |vuln_body: String| {
            let app = test_router(st.clone());
            let uri = format!("/api/projects/{pid}/ignore");
            async move {
                app.oneshot(
                    HttpRequest::builder().method("POST").uri(uri)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(vuln_body)).unwrap(),
                ).await.unwrap()
            }
        };
        let event_count = |st: &AppState| -> i64 {
            let c = st.db.lock();
            c.query_row("SELECT COUNT(*) FROM finding_events WHERE finding_id = ?1", rusqlite::params![fid], |r| r.get(0)).unwrap()
        };

        // valid ignore with reason + governance dates → 200 and one event
        let future = crate::time_util::format_date((now_utc() + time::Duration::days(30)).date());
        let res = ignore(format!(r#"{{"vuln_id":"GHSA-route-test-1","reason":"not reachable in this deployment","review_by":"2026-01-31","expires_at":"{future}"}}"#)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["ignored"], 1, "the seeded finding matches by vuln_id");
        {
            let c = st.db.lock();
            let (status, review_by, expires_at): (String, Option<String>, Option<String>) = c.query_row(
                "SELECT f.status, v.review_by, v.expires_at FROM findings f JOIN ignored_vulns v ON v.project_id = f.project_id AND v.vuln_id = f.vuln_id WHERE f.id = ?1",
                rusqlite::params![fid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
            assert_eq!(status, "ignored");
            assert_eq!(review_by.as_deref(), Some("2026-01-31"), "review_by stored on the ignored_vulns row");
            assert_eq!(expires_at.as_deref(), Some(future.as_str()), "expires_at stored on the ignored_vulns row");
            let (action, detail): (String, String) = c.query_row(
                "SELECT action, detail FROM finding_events WHERE finding_id = ?1 ORDER BY id",
                rusqlite::params![fid], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            assert_eq!(action, "ignored", "S17: the ignore decision lands in the finding's event log");
            for needle in ["GHSA-route-test-1", "not reachable in this deployment", "review by 2026-01-31", &format!("expires {future}")] {
                assert!(detail.contains(needle), "event detail must mention {needle:?} — got: {detail}");
            }
        }

        // re-ignore the same advisory without governance: a fresh event is
        // appended and the row is replaced (omitted fields are cleared)
        let res = ignore(r#"{"vuln_id":"GHSA-route-test-1","reason":""}"#.into()).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(event_count(&st), 2, "each ignore call appends one event per matched finding");
        {
            let c = st.db.lock();
            let (action, detail): (String, String) = c.query_row(
                "SELECT action, detail FROM finding_events WHERE finding_id = ?1 ORDER BY id DESC LIMIT 1",
                rusqlite::params![fid], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
            assert_eq!(action, "ignored");
            assert!(detail.contains("no reason recorded"), "empty reason is recorded as such: {detail}");
            assert!(!detail.contains("review by") && !detail.contains("expires"), "unset governance fields stay out of the detail");
            let review_by: Option<String> = c.query_row("SELECT review_by FROM ignored_vulns WHERE vuln_id = 'GHSA-route-test-1'", [], |r| r.get(0)).unwrap();
            assert_eq!(review_by, None, "re-ignore without governance fields clears them");
        }

        // ignoring via the CVE id matches the finding through cve_id and lands an event too
        let res = ignore(r#"{"vuln_id":"CVE-2026-31337","reason":"duplicate of the GHSA entry"}"#.into()).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(event_count(&st), 3, "cve_id match appends an event as well");
        let rows_before: i64 = { let c = st.db.lock(); c.query_row("SELECT COUNT(*) FROM ignored_vulns", [], |r| r.get(0)).unwrap() };
        assert_eq!(rows_before, 2, "each distinct advisory id gets its own ignored_vulns row");

        // 400 contract: malformed ISO dates and a non-future expiry
        for bad_body in [
            r#"{"vuln_id":"GHSA-route-test-1","expires_at":"2026-13-01"}"#,
            r#"{"vuln_id":"GHSA-route-test-1","expires_at":"not-a-date"}"#,
            r#"{"vuln_id":"GHSA-route-test-1","expires_at":"2020-01-01"}"#, // past → 400
            r#"{"vuln_id":"GHSA-route-test-1","review_by":"31.01.2026"}"#,
        ] {
            let before = event_count(&st);
            let res = ignore(bad_body.into()).await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "expected 400 for {bad_body}");
            let msg = body_json(res).await["error"].as_str().unwrap_or_default().to_string();
            assert!(msg.contains("ISO date") || msg.contains("future"), "clear error text, got: {msg}");
            assert_eq!(event_count(&st), before, "a rejected ignore must not write an event");
        }
        // a rejected ignore must not touch the ignored_vulns rows either
        let rows_after: i64 = { let c = st.db.lock(); c.query_row("SELECT COUNT(*) FROM ignored_vulns", [], |r| r.get(0)).unwrap() };
        assert_eq!(rows_after, rows_before, "rejected ignores leave ignored_vulns untouched");
    }

    /// P1.7: GET /api/projects/{id}/audit-verify reports {ok, checked,
    /// broken_at} over the project's hash-chained audit trail — honest trails
    /// verify (legacy rows pass unchecked), tampering reports the offending
    /// row id, other projects stay green, unknown projects 404, and a POST on
    /// the GET-only route is a 405 with the documented error body.
    #[tokio::test]
    async fn audit_verify_reports_ok_checked_and_broken_links() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let pid = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap().project_id;
        // a legacy-style event first (raw insert like scan.rs / pre-P1.7 rows:
        // no hash columns → outside the chain), then two chained API events
        {
            let c = st.db.lock();
            c.execute("INSERT INTO finding_events (finding_id, action, detail, actor, created_at) VALUES (?1, 'detected', 'legacy', 'engine', ?2)",
                rusqlite::params![fid, crate::db::now()]).unwrap();
        }
        crate::findings::update_finding_actor(&st.db, &fid, &crate::findings::FindingPatch { priority: Some("high".into()), ..Default::default() }, crate::findings::ACTOR_API).unwrap();
        crate::findings::annotate_actor(&st.db, &fid, "triaged", crate::findings::ACTOR_API).unwrap();
        // a second project with an empty trail
        let other = crate::projects::create_project(&st.db, &crate::projects::NewProject { name: "other".into(), ..Default::default() }).unwrap();

        let get = |pid: String| {
            let app = test_router(st.clone());
            async move {
                app.oneshot(HttpRequest::builder().uri(format!("/api/projects/{pid}/audit-verify")).body(Body::empty()).unwrap()).await.unwrap()
            }
        };
        // honest trail: ok, 2 chained events checked, broken_at null
        let body = body_json(get(pid.clone()).await).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["checked"], 2, "only chained (hashed) events count — the legacy row passes unchecked");
        assert_eq!(body["broken_at"], Value::Null);

        // 404 for unknown projects (same contract as scan-diff/ignore)
        let res = get("does-not-exist".into()).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        assert!(body_json(res).await["error"].is_string());

        // 405 for POST on the GET-only route, with the documented body
        let res = test_router(st.clone()).oneshot(
            HttpRequest::builder().method("POST").uri(format!("/api/projects/{pid}/audit-verify")).body(Body::empty()).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(body_json(res).await["error"].is_string(), "405 carries the documented error body");

        // tampering with a chained event's detail breaks the trail at that row
        let comment_id: i64 = { let c = st.db.lock(); c.query_row("SELECT id FROM finding_events WHERE finding_id = ?1 AND action = 'comment'", rusqlite::params![fid], |r| r.get(0)).unwrap() };
        { let c = st.db.lock(); c.execute("UPDATE finding_events SET detail = 'forged' WHERE id = ?1", rusqlite::params![comment_id]).unwrap(); }
        let body = body_json(get(pid.clone()).await).await;
        assert_eq!(body["ok"], false, "a rewritten detail must be reported");
        assert_eq!(body["broken_at"], comment_id);
        // the untouched project still verifies — the break is scoped
        let body = body_json(get(other.id).await).await;
        assert_eq!(body["ok"], Value::Bool(true));
        assert_eq!(body["checked"], Value::from(0));
        assert_eq!(body["broken_at"], Value::Null);
    }

    /// Yuki#1-Rest (S2): GET /api/findings/{id} carries the structured
    /// `explain_parts` next to the finished `explanation` sentences, so the
    /// UI can compose the "Why it matters" text in its own language.
    #[tokio::test]
    async fn finding_detail_carries_structured_explain_parts() {
        let st = test_state(None);
        let fid = seed_finding(&st.db); // left-pad 1.3.0 / CVE-2026-31337, fix 1.3.17, epss 0.31, KEV
        let app = test_router(st.clone());
        let res = app.oneshot(HttpRequest::builder().uri(format!("/api/findings/{fid}")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        // the finished text stays unchanged for the CLI
        assert!(body["explanation"]["sentences"].is_array(), "the sentence text remains");
        let parts = &body["explain_parts"];
        assert_eq!(parts["affected_component"], "left-pad");
        assert_eq!(parts["installed_version"], "1.3.0");
        assert_eq!(parts["fix_version"], "1.3.17", "the smallest applicable upgrade target");
        assert_eq!(parts["epss_score"], 0.31);
        assert_eq!(parts["epss_percentile_present"], false, "no percentile recorded → absent, never 0");
        assert_eq!(parts["recommendation_kind"], "update");
        assert!(parts["kev_added_at"].is_null(), "KEV listed without a date → null");
    }

    #[tokio::test]
    async fn finding_detail_serializes_unknown_evidence_as_null() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let finding = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap();
        let ev = crate::evidence::FindingEvidence {
            finding_id: finding.id.clone(),
            project_id: Some(finding.project_id.clone()),
            component_id: Some(finding.component_id.clone()),
            cve_id: finding.cve_id.clone(),
            raw_vid: finding.vuln_id.clone(),
            before_fix_ok: None,
            after_fix_ok: None,
            ..Default::default()
        };
        {
            let c = st.db.lock();
            crate::evidence::save(&c, &ev).unwrap();
        }
        let res = test_router(st.clone()).oneshot(
            HttpRequest::builder().uri(format!("/api/findings/{fid}")).body(Body::empty()).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert!(body["evidence"]["before_fix_ok"].is_null(), "{body}");
        assert!(body["evidence"]["after_fix_ok"].is_null(), "{body}");
    }

    /// P1.7-B: GET /api/findings/{id} carries the structured ignore info from
    /// the finding's `ignored_vulns` row (reason, review_by, expires_at,
    /// ignored_at) or `ignore: null`; the vuln_id-keyed row wins over the
    /// cve_id-keyed one, and removing the row clears the field.
    #[tokio::test]
    async fn finding_detail_carries_ignore_info_or_null() {
        let st = test_state(None);
        let fid = seed_finding(&st.db); // vuln_id GHSA-route-test-1 / cve_id CVE-2026-31337
        let pid = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap().project_id;
        let get_detail = {
            let st = st.clone();
            let uri = format!("/api/findings/{fid}");
            move || {
                let app = test_router(st.clone());
                let uri = uri.clone();
                async move {
                    app.oneshot(HttpRequest::builder().uri(uri).body(Body::empty()).unwrap()).await.unwrap()
                }
            }
        };
        let post_ignore = {
            let st = st.clone();
            let uri = format!("/api/projects/{pid}/ignore");
            move |body: String| {
                let app = test_router(st.clone());
                let uri = uri.clone();
                async move {
                    app.oneshot(HttpRequest::builder().method("POST").uri(uri)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body)).unwrap()).await.unwrap()
                }
            }
        };

        // not ignored → null
        let body = body_json(get_detail().await).await;
        assert!(body["ignore"].is_null(), "no ignore row → ignore: null");

        // ignore via the cve_id with governance → the fields come through
        let future = crate::time_util::format_date((now_utc() + time::Duration::days(30)).date());
        let res = post_ignore(format!(r#"{{"vuln_id":"CVE-2026-31337","reason":"not reachable","review_by":"2026-01-31","expires_at":"{future}"}}"#)).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(get_detail().await).await;
        assert_eq!(body["ignore"]["reason"], "not reachable");
        assert_eq!(body["ignore"]["review_by"], "2026-01-31");
        assert_eq!(body["ignore"]["expires_at"], future.as_str());
        assert!(!body["ignore"]["ignored_at"].as_str().unwrap_or_default().is_empty(), "ignored_at = the row's created_at");

        // ignoring via the vuln_id as well: the vuln_id-keyed row wins
        let res = post_ignore(r#"{"vuln_id":"GHSA-route-test-1","reason":"via ghsa"}"#.into()).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(get_detail().await).await;
        assert_eq!(body["ignore"]["reason"], "via ghsa");
        assert!(body["ignore"]["review_by"].is_null(), "a row without governance carries nulls, not \"\"");
        // the events list carries the decision with the api actor
        assert!(
            body["events"].as_array().unwrap().iter().any(|e| e["action"] == "ignored" && e["actor"] == "api"),
            "the ignored event records the api actor"
        );

        // removing the ignore row clears the field again
        { let c = st.db.lock(); c.execute("DELETE FROM ignored_vulns", []).unwrap(); }
        let body = body_json(get_detail().await).await;
        assert!(body["ignore"].is_null());
    }

    #[tokio::test]
    async fn finding_detail_exposes_ignore_justification_on_finding() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let finding = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap();
        let pid = finding.project_id.clone();
        let res = test_router(st.clone()).oneshot(
            HttpRequest::builder().method("POST").uri(format!("/api/projects/{pid}/ignore"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"vuln_id":"CVE-2026-31337","reason":"not reachable","justification":"code_not_reachable"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let res = test_router(st.clone()).oneshot(
            HttpRequest::builder().uri(format!("/api/findings/{fid}")).body(Body::empty()).unwrap(),
        ).await.unwrap();
        let body = body_json(res).await;
        assert_eq!(body["finding"]["ignore_justification"], "code_not_reachable");
        assert_eq!(body["ignore"]["justification"], "code_not_reachable");

        // Un-ignoring leaves the governance row for history, but the detail
        // field must become null again rather than exposing a stale decision.
        let res = test_router(st.clone()).oneshot(
            HttpRequest::builder().method("PATCH").uri(format!("/api/findings/{fid}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"status":"open"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let res = test_router(st.clone()).oneshot(
            HttpRequest::builder().uri(format!("/api/findings/{fid}")).body(Body::empty()).unwrap(),
        ).await.unwrap();
        let body = body_json(res).await;
        assert!(body["finding"]["ignore_justification"].is_null());
    }

    /// The structured remediation/verification contract on the finding
    /// detail endpoint: version flags, score source, CVSS vector, CWEs,
    /// published date, corroborated_by, and component context. Fields without
    /// metadata or another recorded source stay null.
    #[tokio::test]
    async fn finding_detail_carries_structured_remediation_contract() {
        let st = test_state(None);
        let fid = seed_finding(&st.db); // left-pad 1.3.0 / CVE-2026-31337, fix 1.3.17, cvss31 8.1, epss 0.31, KEV
        let app = test_router(st.clone());
        let res = app.oneshot(HttpRequest::builder().uri(format!("/api/findings/{fid}")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        let finding = &body["finding"];

        // Version flags: installed 1.3.0 < fix 1.3.17 → still affected, fix not satisfied
        assert_eq!(finding["affects_installed_version"], true, "1.3.0 < 1.3.17 → affected");
        assert_eq!(finding["installed_satisfies_fix"], false, "1.3.0 does not satisfy fix 1.3.17");

        // Score source: cvss31 is the most specific source
        assert_eq!(finding["score_source"], "cvss31");

        // Published date and CWEs come from the CVE row
        assert!(finding["published"].is_null(), "seeded CVE has no published date → null");
        assert_eq!(finding["cwes"], serde_json::json!(["CWE-79"]));

        // CVSS vector: seeded CVE has no vector → null
        assert!(finding["cvss_vector"].is_null());

        // Fields with no stored source stay null — never invented
        assert!(finding["affected_range"].is_null());
        assert!(finding["location"].is_null());
        assert!(finding["owner"].is_null());
        assert!(finding["managed_by"].is_null());
        assert!(finding["upgrade_blocked"].is_null());
        assert!(finding["remediation_constraint"].is_null());
        assert!(finding["usage_signal"].is_null());

        // corroborated_by: matched_rule is "ecosystem:npm" (no other engine) → empty
        assert_eq!(finding["corroborated_by"], serde_json::json!([]));

        // Component context: no siblings or usage/reachability metadata in
        // the seed → null
        assert!(finding["component_context"].is_null());
    }

    /// Generic component metadata and the scanner's explicit affected range
    /// are exposed through the existing detail response without changing its
    /// shape or requiring a frontend migration.
    #[tokio::test]
    async fn finding_detail_applies_generic_component_metadata() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let finding = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap();
        let component_id = finding.component_id.clone();
        crate::findings::replace_component_metadata(&st.db, &component_id, &serde_json::json!({
            "install_path": "/opt/example/lib",
            "owner": "root:wheel",
            "managed_by": "system",
            "usage_signal": "internal-only",
            "reachability": "internet-facing",
            "upgrade_blocked": true
        })).unwrap();
        {
            let c = st.db.lock();
            c.execute(
                "UPDATE findings SET matched_rule = ?2 WHERE id = ?1",
                rusqlite::params![fid, "affected by < 1.3.17 · matcher test"],
            ).unwrap();
        }
        let app = test_router(st.clone());
        let res = app.oneshot(HttpRequest::builder().uri(format!("/api/findings/{fid}")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        let finding = &body["finding"];
        assert_eq!(finding["affected_range"], "< 1.3.17");
        assert_eq!(finding["location"], "/opt/example/lib");
        assert_eq!(finding["owner"], "root:wheel");
        assert_eq!(finding["managed_by"], "system");
        assert_eq!(finding["remediation_constraint"], "system-managed");
        assert_eq!(finding["usage_signal"], "internal-only");
        assert_eq!(finding["upgrade_blocked"], true);
        let ctx = &finding["component_context"];
        assert!(!ctx.is_null(), "usage metadata creates a context without siblings");
        assert_eq!(ctx["usage_signal"], "internal-only", "nested usage mirrors the top-level value");
        assert_eq!(ctx["reachability"], "internet-facing", "reachability comes only from its explicit key");
        assert_eq!(ctx["sibling_open_findings"], serde_json::json!([]));
        assert_eq!(ctx["consolidated_min_fix"], "1.3.17", "the current finding is included even without siblings");
    }

    /// Component context with siblings: two open findings on the same
    /// component produce a sibling list and a consolidated minimum fix that
    /// covers every sibling (the covering max of per-finding fixes).
    #[tokio::test]
    async fn finding_detail_carries_component_context_with_siblings() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let finding = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap();
        let comp_id = finding.component_id.clone();
        let pid = finding.project_id.clone();
        let ts = crate::db::now();
        // Add a sibling open finding on the same component with a higher fix
        {
            let c = st.db.lock();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, cve_id, engine, severity, status, fix_versions, first_seen, last_seen, status_changed_at) \
                 VALUES ('f-sibling', ?1, ?2, 'GHSA-sibling-1', 'CVE-2026-sibling', 'osv', 'critical', 'open', '[\"1.3.20\"]', ?3, ?3, ?3)",
                rusqlite::params![pid, comp_id, ts],
            ).unwrap();
        }
        let app = test_router(st.clone());
        let res = app.oneshot(HttpRequest::builder().uri(format!("/api/findings/{fid}")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        let ctx = &body["finding"]["component_context"];
        assert!(!ctx.is_null(), "component context exists when siblings are present");
        assert_eq!(ctx["component_name"], "left-pad");
        assert_eq!(ctx["installed_version"], "1.3.0");
        let siblings = ctx["sibling_open_findings"].as_array().unwrap();
        assert_eq!(siblings.len(), 1, "one sibling open finding");
        assert_eq!(siblings[0]["id"], "f-sibling");
        assert_eq!(siblings[0]["fix_versions"], serde_json::json!(["1.3.20"]));
        // Consolidated min fix: main needs 1.3.17, sibling needs 1.3.20 → covering max is 1.3.20
        assert_eq!(ctx["consolidated_min_fix"], "1.3.20", "smallest version covering every sibling");
        assert!(ctx["usage_signal"].is_null(), "nested usage is serialized as null without metadata");
        assert!(ctx["reachability"].is_null(), "nested reachability is serialized as null without metadata");
    }

    #[tokio::test]
    async fn audit_endpoint_returns_snapshots_after_finding_delete() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let finding = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap();
        let project_id = finding.project_id.clone();
        {
            let c = st.db.lock();
            crate::findings::write_audit(
                &c,
                &crate::findings::AuditSnapshot::from_finding(&finding),
                "excluded_scope_drop",
                "engine",
                Some("component left the inventory"),
            ).unwrap();
            c.execute("DELETE FROM findings WHERE id = ?1", rusqlite::params![fid]).unwrap();
        }
        let app = test_router(st.clone());
        let res = app.oneshot(
            HttpRequest::builder()
                .uri(format!("/api/audit?project={project_id}&limit=1&offset=0"))
                .body(Body::empty()).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["total"], 1);
        let item = &body["items"][0];
        assert_eq!(item["action"], "excluded_scope_drop");
        assert_eq!(item["actor"], "engine");
        assert_eq!(item["cve_id"], "CVE-2026-31337");
        assert_eq!(item["component"], "left-pad");
        assert_eq!(item["version"], "1.3.0");
        assert_eq!(item["severity"], "high");
        assert_eq!(item["project_id"], project_id.as_str());
        assert_eq!(item["project_name"], "AI Route Project");
        assert!(item["detail"].as_str().unwrap().contains("component left"));
    }

    /// WP4: PATCH /api/projects/{id} accepts exclude patterns, stores them
    /// normalized, caps the list and rejects invalid input with a 400.
    #[tokio::test]
    async fn project_patch_normalizes_validates_and_caps_exclude_patterns() {
        let st = test_state(None);
        let p = crate::projects::create_project(&st.db, &crate::projects::NewProject {
            name: "scoped".into(), ..Default::default()
        }).unwrap();

        let patch = |st: AppState, pid: String, body: String| {
            let app = test_router(st);
            async move {
                app.oneshot(
                    HttpRequest::builder().method("PATCH").uri(format!("/api/projects/{pid}"))
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body)).unwrap(),
                ).await.unwrap()
            }
        };

        // valid: stored normalized (trim, dedupe, empty dropped)
        let res = patch(st.clone(), p.id.clone(), r#"{"exclude_patterns":["  examples ", "", "examples/", "docs/**"]}"#.into()).await;
        assert_eq!(res.status(), StatusCode::OK);
        let stored = crate::projects::get_project(&st.db, &p.id).unwrap().unwrap();
        assert_eq!(stored.exclude_patterns, vec!["examples".to_string(), "docs/**".to_string()], "API stores the normalized list");

        // a pattern over 200 characters is a 400, never silently truncated
        let long = "x".repeat(201);
        let res = patch(st.clone(), p.id.clone(), format!(r#"{{"exclude_patterns":["{long}"]}}"#)).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // a pattern the glob crate cannot compile is a 400 too
        let res = patch(st.clone(), p.id.clone(), r#"{"exclude_patterns":["["]}"#.into()).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // rejected patches changed nothing
        let stored = crate::projects::get_project(&st.db, &p.id).unwrap().unwrap();
        assert_eq!(stored.exclude_patterns.len(), 2);

        // the list is capped at 64 entries
        let many: Vec<String> = (0..70).map(|i| format!("dir{i}")).collect();
        let res = patch(st.clone(), p.id.clone(), serde_json::to_string(&serde_json::json!({ "exclude_patterns": many })).unwrap()).await;
        assert_eq!(res.status(), StatusCode::OK);
        let stored = crate::projects::get_project(&st.db, &p.id).unwrap().unwrap();
        assert_eq!(stored.exclude_patterns.len(), 64, "cap at 64 patterns");
        assert_eq!(stored.exclude_patterns[0], "dir0", "the first patterns win");
    }

    #[tokio::test]
    async fn project_detail_returns_every_component_beyond_one_page() {
        // Regression: project_detail once requested per_page 5000 while the
        // list clamped to 500, so the asset page counted a truncated page
        // (500 of N components). The handler must page through the full
        // inventory instead of silently hiding everything past one page.
        let st = test_state(None);
        let p = crate::projects::create_project(&st.db, &crate::projects::NewProject {
            name: "Big Inventory".into(),
            source_type: "local".into(),
            source_uri: None,
            local_path: None,
            description: None,
            tags: vec![],
            ..Default::default()
        })
        .unwrap();
        let comps: Vec<Component> = (0..600)
            .map(|i| Component {
                id: crate::db::new_id(),
                project_id: p.id.clone(),
                name: format!("pkg-{:04}", i),
                version: Some("1.0.0".into()),
                ecosystem: "npm".into(),
                ..Default::default()
            })
            .collect();
        crate::projects::store_inventory(&st.db, &p.id, None, &comps, &[], Some("test")).unwrap();
        let app = test_router(st);
        let res = app
            .oneshot(HttpRequest::builder().uri(format!("/api/projects/{}", p.id)).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let v = body_json(res).await;
        let listed = v["components"].as_array().expect("components array").len();
        assert_eq!(listed, 600, "project_detail must return every component, not one clamped page");
    }

    #[tokio::test]
    async fn finding_aipack_route_returns_markdown_pack() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let app = test_router(st);
        let res = app.oneshot(HttpRequest::builder().uri(format!("/api/findings/{fid}/aipack")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        let pack = body["pack"].as_str().expect("pack field").to_string();
        for required in ["## Finding", "## Component", "## Vulnerability", "CVE-2026-31337", "left-pad", "1.3.0", crate::aipack::PACK_TASKS] {
            assert!(pack.contains(required), "pack missing {required:?}\n---\n{pack}");
        }
    }

    #[tokio::test]
    async fn finding_aipack_unknown_id_is_404() {
        let app = test_router(test_state(None));
        let res = app.oneshot(HttpRequest::builder().uri("/api/findings/does-not-exist/aipack").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }

    /// POST /api/projects with source_type "machine" creates the "This
    /// computer" project with the default name; a second POST is idempotent
    /// and returns the same project. The response format stays identical to
    /// the regular project-create response.
    #[tokio::test]
    async fn project_create_machine_is_idempotent_with_default_name() {
        let st = test_state(None);
        let post_machine = || {
            let app = test_router(st.clone());
            async {
                app.oneshot(
                    HttpRequest::builder().method("POST").uri("/api/projects")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"source_type":"machine"}"#)).unwrap(),
                ).await.unwrap()
            }
        };
        let res = post_machine().await;
        assert_eq!(res.status(), StatusCode::OK);
        let first = body_json(res).await;
        assert_eq!(first["source_type"], "machine");
        assert_eq!(first["kind"], "machine");
        let name = first["name"].as_str().unwrap_or_default();
        assert!(name.starts_with("This computer — "), "default name expected, got {name:?}");
        // idempotent: same project on repeat
        let res2 = post_machine().await;
        assert_eq!(res2.status(), StatusCode::OK);
        let second = body_json(res2).await;
        assert_eq!(second["id"], first["id"], "machine project must be idempotent");
        assert_eq!(second["name"], first["name"]);
        // and a normal local project can still be created next to it
        let app = test_router(st);
        let res3 = app.oneshot(
            HttpRequest::builder().method("POST").uri("/api/projects")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"webapp","source_type":"local"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res3.status(), StatusCode::OK);
        let third = body_json(res3).await;
        assert_ne!(third["id"], first["id"]);
    }

    #[tokio::test]
    async fn ai_advise_without_configuration_is_400_with_clear_text() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let app = test_router(st);
        let res = app.oneshot(
            HttpRequest::builder().method("POST").uri(format!("/api/findings/{fid}/ai-advise"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"prompt":"impact"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body = body_json(res).await;
        let msg = body["error"].as_str().unwrap_or_default();
        assert!(msg.contains("AI is not configured — enable it under Settings → AI and choose a model."), "unexpected error: {msg}");
    }

    #[tokio::test]
    async fn settings_get_masks_ai_api_key() {
        let st = test_state(None);
        st.db.set_setting("ai_api_key", &json!("sk-supersecret-9876")).unwrap();
        let app = test_router(st);
        let res = app.oneshot(HttpRequest::builder().uri("/api/settings").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        let masked = body["ai_api_key"].as_str().expect("ai_api_key present");
        assert_eq!(masked, "••••9876");
        assert!(!masked.contains("supersecret"), "key must never be returned in cleartext");
    }

    /// Every credential setting is masked, not only ai_api_key: the NVD key,
    /// the GitHub token and the `serve`-mode API token must never leave the
    /// settings endpoint in cleartext.
    #[tokio::test]
    async fn settings_get_masks_all_secret_settings() {
        let st = test_state(None);
        let secrets = [
            ("nvd_api_key", "nvd-key-abcd1234"),
            ("github_token", "ghp_supersecrettoken99"),
            ("api_token", "0123456789abcdef0123456789abcdef"),
        ];
        for (k, v) in secrets {
            st.db.set_setting(k, &json!(v)).unwrap();
        }
        let app = test_router(st);
        let res = app.oneshot(HttpRequest::builder().uri("/api/settings").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        for (key, value) in secrets {
            let masked = body[key].as_str().unwrap_or_else(|| panic!("{key} missing from settings"));
            assert_eq!(masked, format!("••••{}", &value[value.len() - 4..]), "{key} mask shape");
            assert!(!masked.contains(&value[..value.len() - 4]), "{key} head must stay masked");
        }
    }

    /// PATCHing a secret with the masked placeholder (the value a client got
    /// from GET) must not overwrite the stored credential, and a real value
    /// must be echoed back masked, never in cleartext.
    #[tokio::test]
    async fn settings_patch_skips_masked_placeholder_and_masks_echo() {
        let st = test_state(None);
        st.db.set_setting("nvd_api_key", &json!("real-nvd-key-7777")).unwrap();
        let db = st.db.clone();
        let app = test_router(st);
        // 1. The masked placeholder is treated as "unchanged": the stored key survives.
        let res = app.clone().oneshot(
            HttpRequest::builder().method("PATCH").uri("/api/settings")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"nvd_api_key": "••••7777"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert!(body.get("nvd_api_key").is_none(), "masked placeholder must not be echoed back");
        assert_eq!(db.get_setting("nvd_api_key"), Some(json!("real-nvd-key-7777")));
        // 2. A real value is stored and the response carries only the mask.
        let res = app.oneshot(
            HttpRequest::builder().method("PATCH").uri("/api/settings")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"nvd_api_key": "brand-new-key-4321"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["nvd_api_key"], json!("••••4321"));
        assert!(!body["nvd_api_key"].as_str().unwrap().contains("brand-new"));
        assert_eq!(db.get_setting("nvd_api_key"), Some(json!("brand-new-key-4321")));
    }

    #[tokio::test]
    async fn settings_patch_validates_urls_and_redacts_credential_values() {
        let st = test_state(None);
        let app = test_router(st.clone());
        for (key, value) in [
            ("ai_base_url", "https://user:secret@example.com/v1"),
            ("update_manifest_url", "https://example.com/manifest.json?token=secret"),
        ] {
            let before = st.db.get_setting(key);
            let res = app.clone().oneshot(
                HttpRequest::builder()
                    .method(Method::PATCH)
                    .uri("/api/settings")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&json!({ (key): value })).unwrap()))
                    .unwrap(),
            ).await.unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{key} must be rejected");
            assert_eq!(st.db.get_setting(key), before, "rejected URL must not be written");
        }
        let res = app.oneshot(
            HttpRequest::builder()
                .method(Method::PATCH)
                .uri("/api/settings")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&json!({
                    "ai_base_url": "http://127.0.0.1:11434/v1",
                    "update_manifest_url": "https://example.com/manifest.json"
                })).unwrap()))
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn settings_patch_maps_ui_scanner_switches_and_rejects_non_booleans() {
        let st = test_state(None);
        let db = st.db.clone();
        let app = test_router(st);
        for (key, engine) in [
            ("syft_enabled", "syft"),
            ("grype_enabled", "grype"),
            ("trivy_enabled", "trivy"),
            ("osv-scanner_enabled", "osv"),
        ] {
            let res = app.clone().oneshot(
                HttpRequest::builder().method(Method::PATCH).uri("/api/settings")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&json!({(key): false})).unwrap())).unwrap(),
            ).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{key} must use the backend scanner contract");
            assert!(!crate::scanners::engine_on(&db, engine), "{key} must disable {engine}");
        }
        let res = app.oneshot(
            HttpRequest::builder().method(Method::PATCH).uri("/api/settings")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"syft_enabled":"false"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(!crate::scanners::engine_on(&db, "syft"), "a rejected patch must not change the switch");
    }

    /// Constant-time token equality: same content → equal, any byte difference
    /// → unequal, length mismatch → unequal (checked up front, content-independent).
    #[test]
    fn ct_eq_compares_without_short_circuit() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "ab"));
        assert!(!ct_eq("", "a"));
        assert!(ct_eq("", ""));
    }

    /// GET/PATCH settings must never crash — unknown keys are stored verbatim
    /// and a raw non-JSON value in the table is surfaced as a string, not a 500.
    #[tokio::test]
    async fn settings_get_and_patch_survive_unknown_keys_and_corrupt_values() {
        let st = test_state(None);
        {
            let c = st.db.lock();
            c.execute("INSERT INTO settings (key, value) VALUES ('raw_corrupt', 'not-json{')", []).unwrap();
        }
        let app = test_router(st);
        let res = app.oneshot(HttpRequest::builder().uri("/api/settings").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["raw_corrupt"], json!("not-json{"), "corrupt value surfaces as string");
        assert!(body.get("status").is_none(), "internal status key stays masked");
        // unknown keys are accepted by PATCH and echoed back
        let app2 = test_router(test_state(None));
        let res2 = app2.oneshot(
            HttpRequest::builder().method("PATCH").uri("/api/settings")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"some_unknown_key": "yes", "notify_scan_complete": "true"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res2.status(), StatusCode::OK);
        let body2 = body_json(res2).await;
        assert_eq!(body2["some_unknown_key"], json!("yes"));
        assert_eq!(body2["notify_scan_complete"], json!("true"));
    }

    #[tokio::test]
    async fn ai_advise_uses_configured_endpoint_and_reports_sent_to() {
        let fake = crate::advisor::fakeai::spawn(StatusCode::OK, "FAKE API ANSWER").await;
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        st.db.set_setting("ai_enabled", &json!(true)).unwrap();
        st.db.set_setting("ai_base_url", &json!(fake.base_url())).unwrap();
        st.db.set_setting("ai_model", &json!("test-model")).unwrap();
        let app = test_router(st);
        let res = app.oneshot(
            HttpRequest::builder().method("POST").uri(format!("/api/findings/{fid}/ai-advise"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"prompt":"plan"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["answer"], "FAKE API ANSWER");
        assert_eq!(body["sent_to"], format!("test-model @ {}", fake.base_url()));
        // the pack reached the endpoint as the system prompt
        let req = fake.requests().await;
        assert_eq!(req.len(), 1);
        assert_eq!(req[0]["model"], "test-model");
        assert!(req[0]["messages"][0]["content"].as_str().unwrap().contains("CVE-2026-31337"));
        assert!(req[0]["messages"][1]["content"].as_str().unwrap().starts_with("Draft a concrete remediation plan"));
    }

    #[tokio::test]
    async fn finding_patch_notes_null_clears_the_note() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let app = test_router(st);
        // set a note
        let res = app.clone().oneshot(
            HttpRequest::builder().method("PATCH").uri(format!("/api/findings/{fid}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"notes":"hello from the test"}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["notes"], "hello from the test");
        // null clears it (the UI sends null when the note is emptied)
        let res = app.oneshot(
            HttpRequest::builder().method("PATCH").uri(format!("/api/findings/{fid}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"notes":null}"#)).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert!(body["notes"].is_null(), "notes should be cleared, got {:?}", body["notes"]);
    }

    /// F8: the 403 body explains itself and names the allowed UI origins —
    /// the gate logic itself is unchanged (allowlisted origins still pass).
    #[tokio::test]
    async fn cross_origin_403_body_explains_allowed_ui_origins() {
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(
            HttpRequest::builder().uri("/api/status").header(TOKEN_HEADER, "secret-token")
                .header("sec-fetch-site", "cross-site").header(header::ORIGIN, "https://evil.example")
                .body(Body::empty()).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let body = body_json(res).await;
        let msg = body["error"].as_str().unwrap_or_default();
        assert!(msg.contains("cross-origin request rejected"), "got: {msg}");
        assert!(msg.contains("allowed UI origins: 127.0.0.1:5178, 127.0.0.1:47820, desktop app"), "got: {msg}");
        // guard: the gate logic is untouched — an allowlisted origin passes
        let app = test_router(test_state(Some("secret-token")));
        let res = app.oneshot(
            HttpRequest::builder().uri("/api/status").header(TOKEN_HEADER, "secret-token")
                .header("sec-fetch-site", "same-origin").header(header::ORIGIN, "http://127.0.0.1:5178")
                .body(Body::empty()).unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
    }

    /// F3: bogus status/severity filters are a 400 naming the allowed values
    /// — never a silent 200 []. Valid values (comma lists, `active`, `all`)
    /// keep passing.
    #[tokio::test]
    async fn findings_reject_bogus_filters_with_400() {
        let st = test_state(None);
        seed_finding(&st.db);
        for (uri, param) in [
            ("/api/findings?status=bogus", "status"),
            ("/api/findings?severity=bogus", "severity"),
            ("/api/findings?status=open,bogus", "status"),
        ] {
            let app = test_router(st.clone());
            let res = app.oneshot(HttpRequest::builder().uri(uri).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{uri} must be a 400");
            let body = body_json(res).await;
            let msg = body["error"].as_str().unwrap_or_default();
            assert!(msg.contains("invalid") && msg.contains(param) && msg.contains("allowed"), "{uri}: clear error expected, got: {msg}");
        }
        for uri in ["/api/findings?status=open", "/api/findings?status=open,verified", "/api/findings?status=active", "/api/findings?status=all", "/api/findings?severity=high", "/api/findings?severity=critical,high", "/api/findings?severity=all"] {
            let app = test_router(st.clone());
            let res = app.oneshot(HttpRequest::builder().uri(uri).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{uri} must stay valid");
        }
    }

    /// F4: audit-verify reports total_events/unchained so a green checked:0
    /// is not read as "everything verified".
    #[tokio::test]
    async fn audit_verify_reports_total_and_unchained() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let pid = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap().project_id;
        {
            let c = st.db.lock();
            c.execute("INSERT INTO finding_events (finding_id, action, detail, actor, created_at) VALUES (?1, 'detected', 'legacy', 'engine', ?2)", rusqlite::params![fid, crate::db::now()]).unwrap();
        }
        crate::findings::update_finding_actor(&st.db, &fid, &crate::findings::FindingPatch { priority: Some("high".into()), ..Default::default() }, crate::findings::ACTOR_API).unwrap();
        let app = test_router(st);
        let res = app.oneshot(HttpRequest::builder().uri(format!("/api/projects/{pid}/audit-verify")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["checked"], 1, "one chained event");
        assert_eq!(body["unchained"], 1, "the legacy engine row is outside the chain");
        assert_eq!(body["total_events"], 2, "checked + unchained == total_events");
    }

    /// F6: a verification attempt leaves an audit trail — `verification_started`
    /// at the click and an outcome event, even when the rescan does not
    /// confirm a fix.
    #[tokio::test]
    async fn finding_verify_writes_audit_events() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let app = test_router(st.clone());
        let res = app.oneshot(HttpRequest::builder().method("POST").uri(format!("/api/findings/{fid}/verify")).body(Body::empty()).unwrap()).await.unwrap();
        // the rescan either completes (finding still open → verification_failed)
        // or fails (→ verification_failed); both leave the trail
        assert!(res.status() == StatusCode::OK || res.status() == StatusCode::INTERNAL_SERVER_ERROR, "unexpected status {}", res.status());
        let events: Vec<(String, String, String)> = {
            let c = st.db.lock();
            let mut stmt = c.prepare("SELECT action, actor, COALESCE(detail,'') FROM finding_events WHERE finding_id = ?1 ORDER BY id").unwrap();
            stmt.query_map(rusqlite::params![fid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        assert!(events.iter().any(|(a, actor, _)| a == "verification_started" && actor == "api"), "verification_started with actor api expected, got: {events:?}");
        assert!(events.iter().any(|(a, actor, d)| a == "verification_failed" && actor == "api" && d.contains("scan")), "an outcome event naming the scan expected, got: {events:?}");
    }

    #[tokio::test]
    async fn project_scan_paused_entry_point_uses_network_policy() {
        let base = test_state(None);
        let engine = Engine::new(base.db.clone()).unwrap();
        let st = AppState { db: base.db.clone(), engine: Some(engine), token: None };
        let p = crate::projects::create_project(&st.db, &crate::projects::NewProject {
            name: "paused api git".into(),
            source_type: "git".into(),
            source_uri: Some("not-a-url".into()),
            ..Default::default()
        }).unwrap();
        st.db.set_setting("service_paused", &json!(true)).unwrap();
        let app = test_router(st.clone());
        let res = app.oneshot(
            HttpRequest::builder()
                .method("POST")
                .uri(format!("/api/projects/{}/scan", p.id))
                .body(Body::empty())
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // The route starts a task; wait for its persisted terminal state.
        let mut terminal = None;
        for _ in 0..200 {
            let row = {
                let c = st.db.lock();
                c.query_row(
                    "SELECT status, error FROM scan_runs WHERE project_id = ?1 ORDER BY started_at DESC LIMIT 1",
                    rusqlite::params![p.id.as_str()],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
                ).optional().unwrap()
            };
            if let Some((status, error)) = row {
                if status != "running" {
                    terminal = Some((status, error));
                    break;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let (status, error) = terminal.expect("paused API scan must finish");
        assert_eq!(status, "failed");
        let error = error.unwrap_or_default();
        assert!(error.contains("Network access is disabled"), "paused API scan must use the network policy: {error}");
        assert!(!error.contains("git clone"), "the Git process must not be reached: {error}");
    }

    #[tokio::test]
    async fn finding_verify_paused_entry_point_uses_network_policy() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let pid = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap().project_id;
        {
            let c = st.db.lock();
            c.execute(
                "UPDATE projects SET source_type = 'git', source_uri = 'not-a-url', local_path = NULL WHERE id = ?1",
                rusqlite::params![pid.as_str()],
            ).unwrap();
        }
        st.db.set_setting("service_paused", &json!(true)).unwrap();
        let app = test_router(st.clone());
        let res = app.oneshot(
            HttpRequest::builder()
                .method("POST")
                .uri(format!("/api/findings/{fid}/verify"))
                .body(Body::empty())
                .unwrap(),
        ).await.unwrap();
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = body_json(res).await;
        let msg = body["error"].as_str().unwrap_or_default();
        assert!(msg.contains("Network access is disabled"), "paused verification must use the network policy: {msg}");
        assert!(!msg.contains("git clone"), "the Git process must not be reached: {msg}");
    }

    /// F5 end-to-end: the VEX export carries the ignore governance dates as
    /// properties and keeps a reasoned ignore at not_affected.
    #[tokio::test]
    async fn vex_export_carries_ignore_governance() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let pid = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap().project_id;
        // record an SBOM so the route serves at all
        {
            let c = st.db.lock();
            c.execute("INSERT INTO sboms (project_id, sbom, component_count, generated_by, generated_at) VALUES (?1,'{\"bomFormat\":\"CycloneDX\"}',1,'test',?2)", rusqlite::params![pid, crate::db::now()]).unwrap();
        }
        let future = crate::time_util::format_date((now_utc() + time::Duration::days(30)).date());
        let app = test_router(st.clone());
        let res = app.oneshot(HttpRequest::builder().method("POST").uri(format!("/api/projects/{pid}/ignore"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(r#"{{"vuln_id":"GHSA-route-test-1","reason":"not reachable","review_by":"2027-01-31","expires_at":"{future}"}}"#)))
            .unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let app = test_router(st.clone());
        let res = app.oneshot(HttpRequest::builder().uri(format!("/api/projects/{pid}/sbom?format=vex")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        let v = doc["vulnerabilities"].as_array().unwrap().iter().find(|v| v["id"] == "CVE-2026-31337").expect("the finding's CVE in the VEX");
        assert_eq!(v["analysis"]["state"], "not_affected");
        let props = v["properties"].as_array().unwrap();
        assert!(props.iter().any(|p| p["name"] == "ephemora:review-by" && p["value"] == "2027-01-31"), "review-by property: {props:?}");
        assert!(props.iter().any(|p| p["name"] == "ephemora:expires" && p["value"] == future), "expires property: {props:?}");
    }

    /// Diana#7: the governance ignore accepts an optional CycloneDX
    /// `analysis.justification` — validated against the CycloneDX 1.5
    /// enumeration (400 otherwise, nothing written) — and the VEX export sets
    /// `analysis.justification` when present. Note: `vulnerable_code_not_in_execute_path`
    /// is NOT a CycloneDX value in any spec version (the equivalent is
    /// `code_not_reachable`), so it is correctly rejected.
    #[tokio::test]
    async fn vex_ignore_justification_validated_and_exported() {
        let st = test_state(None);
        let fid = seed_finding(&st.db);
        let pid = crate::findings::get_finding(&st.db, &fid).unwrap().unwrap().project_id;
        // record an SBOM so the route serves at all
        {
            let c = st.db.lock();
            c.execute("INSERT INTO sboms (project_id, sbom, component_count, generated_by, generated_at) VALUES (?1,'{\"bomFormat\":\"CycloneDX\"}',1,'test',?2)", rusqlite::params![pid, crate::db::now()]).unwrap();
        }
        let post_ignore = |body: String| {
            let app = test_router(st.clone());
            let uri = format!("/api/projects/{pid}/ignore");
            async move {
                app.oneshot(HttpRequest::builder().method("POST").uri(uri)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body)).unwrap()).await.unwrap()
            }
        };
        // invalid values are 400 and leave nothing behind
        for bad in ["not_a_real_value", "vulnerable_code_not_in_execute_path"] {
            let res = post_ignore(format!(r#"{{"vuln_id":"GHSA-route-test-1","justification":"{bad}"}}"#)).await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "justification {bad:?} must be rejected: not a CycloneDX 1.5 value");
            let n: i64 = { let c = st.db.lock(); c.query_row("SELECT COUNT(*) FROM ignored_vulns", [], |r| r.get(0)).unwrap() };
            assert_eq!(n, 0, "a rejected ignore must not write ignored_vulns");
        }
        // a valid CycloneDX 1.5 justification is accepted and stored
        let res = post_ignore(r#"{"vuln_id":"GHSA-route-test-1","justification":"code_not_present"}"#.into()).await;
        assert_eq!(res.status(), StatusCode::OK);
        {
            let c = st.db.lock();
            let j: Option<String> = c.query_row("SELECT justification FROM ignored_vulns WHERE vuln_id = 'GHSA-route-test-1'", [], |r| r.get(0)).unwrap();
            assert_eq!(j.as_deref(), Some("code_not_present"));
        }
        // the VEX export carries analysis.justification and not_affected
        let app = test_router(st.clone());
        let res = app.oneshot(HttpRequest::builder().uri(format!("/api/projects/{pid}/sbom?format=vex")).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let doc: Value = serde_json::from_slice(&bytes).unwrap();
        let v = doc["vulnerabilities"].as_array().unwrap().iter().find(|v| v["id"] == "CVE-2026-31337").expect("the finding's CVE in the VEX");
        assert_eq!(v["analysis"]["state"], "not_affected");
        assert_eq!(v["analysis"]["justification"], "code_not_present");
    }
}

fn need_engine(st: &AppState) -> Result<&Engine, ApiError> {
    st.engine.as_ref().ok_or_else(|| ApiError(StatusCode::SERVICE_UNAVAILABLE, "Background engine not available in this mode".into()))
}

// ---------------- system ----------------

async fn status(State(st): State<AppState>) -> ApiResult {
    match &st.engine {
        Some(e) => ok(e.refresh_status()),
        None => ok(crate::tray::read_status(&st.db)),
    }
}

/// Server-sent events: engines emit kinds ("feed", "projects", "findings", "settings", "status").
async fn events(State(st): State<AppState>) -> Response {
    use axum::response::sse::{Event, KeepAlive, Sse};
    use std::convert::Infallible;
    use std::time::Duration;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(64);
    match st.engine.clone() {
        Some(engine) => {
            tokio::spawn(async move {
                let mut sub = engine.events.subscribe();
                let mut idle = tokio::time::interval(Duration::from_secs(25));
                idle.tick().await;
                // greet immediately so clients can tell the stream is live
                if tx.send(Ok(Event::default().data("ping"))).await.is_err() { return; }
                loop {
                    tokio::select! {
                        ev = sub.recv() => match ev {
                            Ok(kind) => { if tx.send(Ok(Event::default().data(kind))).await.is_err() { break; } }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => { if tx.send(Ok(Event::default().data("feed"))).await.is_err() { break; } }
                            Err(_) => break,
                        },
                        _ = idle.tick() => { if tx.send(Ok(Event::default().data("ping"))).await.is_err() { break; } }
                    }
                }
            });
        }
        None => { tokio::spawn(async move { loop { tokio::time::sleep(Duration::from_secs(3600)).await; if tx.is_closed() { break; } } }); }
    }
    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(20)).text("keep-alive")).into_response()
}

async fn bootstrap(State(st): State<AppState>) -> ApiResult {
    let db = &st.db;
    let stt = match &st.engine { Some(e) => e.refresh_status(), None => crate::tray::read_status(db).as_object().cloned().map(Value::Object).map(|v| serde_json::from_value::<crate::engine::Status>(v).unwrap_or_default()).unwrap_or_default() };
    let sources = crate::engine::list_sources(db)?;
    let db_path = db.path().to_string_lossy().to_string();
    // The cache and CLI use the configured application data directory, not
    // the parent of an optional custom DB override.
    let data_dir = crate::paths::data_dir().to_string_lossy().to_string();
    ok(json!({
        "status": stt,
        "version": env!("CARGO_PKG_VERSION"),
        "sources": sources,
        "tools": crate::scanners::capability_report(db),
        "history": if let Some(e) = &st.engine { e.resource_history(60) } else { vec![] },
        "db_path": db_path,
        "data_dir": data_dir,
    }))
}

async fn exposure(State(st): State<AppState>) -> ApiResult {
    ok(crate::exposure::exposure(&st.db)?)
}

async fn tools(State(st): State<AppState>) -> ApiResult {
    ok(crate::scanners::capability_report(&st.db))
}

async fn log(State(st): State<AppState>, Query(q): Query<HashMap2>) -> ApiResult {
    let limit = q.limit.unwrap_or(200);
    ok(crate::log::recent(&st.db, limit)?)
}

#[derive(Debug, Deserialize, Default)]
pub struct HashMap2 {
    pub limit: Option<i64>,
}

/// Proxy the update-manifest fetch for the desktop webview: its CSP only allows
/// localhost connections, so a direct https:// manifest URL would silently fail
/// inside the packaged shell. The engine fetches the manifest configured in the
/// `update_manifest_url` setting (https only, 10 s timeout, 64 KiB cap) and hands
/// the JSON through. Any failure — unset URL, non-https, network error, bad JSON —
/// answers `{"available": false}` so the UI stays silent. Token-protected like the
/// rest of the API (the UI calls it through its authed request helper).
pub fn update_url_allowed(raw: &str) -> bool {
    let raw = raw.trim();
    let Ok(url) = reqwest::Url::parse(raw) else { return false; };
    url.scheme() == "https"
        && url.host_str().is_some()
        && !crate::advisor::url_has_forbidden_credentials(raw, &url)
}

fn update_download_url_allowed(raw: &str, manifest: &reqwest::Url) -> bool {
    let Ok(url) = reqwest::Url::parse(raw.trim()) else { return false; };
    update_url_allowed(raw)
        && !crate::advisor::url_has_forbidden_credentials(manifest.as_str(), manifest)
        && url.host_str() == manifest.host_str()
        && url.port_or_known_default() == manifest.port_or_known_default()
}

async fn update_check(State(st): State<AppState>) -> ApiResult {
    let unavailable = || ok(json!({ "available": false }));
    let url = st
        .db
        .get_setting("update_manifest_url")
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let url = url.trim().to_string();
    if url.is_empty() || !update_url_allowed(&url) {
        return unavailable();
    }
    let manifest_url = match reqwest::Url::parse(&url) {
        Ok(parsed) => parsed,
        Err(_) => return unavailable(),
    };
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build() {
        Ok(c) => c,
        Err(_) => return unavailable(),
    };
    let res = match client.get(&url).send().await {
        Ok(r) => r,
        Err(_) => return unavailable(),
    };
    if !res.status().is_success() {
        return unavailable();
    }
    // Cap during the read (not only afterwards): a hostile manifest server
    // must not be able to stream gigabytes into memory before the check runs.
    const MAX_MANIFEST_BYTES: usize = 64 * 1024;
    let body = match crate::util::read_body_capped(res, MAX_MANIFEST_BYTES).await {
        Ok(b) => b,
        Err(_) => return unavailable(),
    };
    match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => {
            if let Some(download) = v.get("url") {
                let Some(download) = download.as_str() else { return unavailable(); };
                if !update_download_url_allowed(download, &manifest_url) { return unavailable(); }
            }
            ok(v)
        }
        _ => unavailable(),
    }
}

async fn settings_get(State(st): State<AppState>) -> ApiResult {
    let c = st.db.lock();
    let mut m = serde_json::Map::new();
    for (k, v) in c.prepare("SELECT key, value FROM settings")?.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.filter_map(|x| x.ok()) {
        if k == "status" { continue; }
        let val = serde_json::from_str::<Value>(&v).unwrap_or(Value::String(v));
        // Never hand out secrets in cleartext, including legacy non-string
        // values; URL-valued settings are sanitized at the same boundary.
        let val = crate::advisor::sanitize_setting_value(&k, &val);
        m.insert(k, val);
    }
    ok(m)
}

async fn settings_patch(State(st): State<AppState>, Json(patch): Json<serde_json::Map<String, Value>>) -> ApiResult {
    // Validate scanner controls before applying any part of the patch. The
    // UI's <engine>_enabled keys and the canonical engines object therefore
    // share one strict boolean contract instead of accepting truthy strings.
    if patch.contains_key("engines") && patch.keys().any(|key| crate::settings::engine_for_setting(key).is_some()) {
        return Err(bad("engines and <engine>_enabled keys cannot be patched together; use one representation"));
    }
    let allow_remote_http = match patch.get(crate::advisor::AI_ALLOW_REMOTE_HTTP_SETTING) {
        Some(Value::Bool(value)) => *value,
        Some(_) => return Err(bad("ai_allow_remote_http must be a JSON boolean")),
        None => crate::advisor::ai_remote_http_allowed(&st.db),
    };
    for (key, value) in &patch {
        if is_secret_setting(key) && !value.is_string() {
            return Err(bad(format!("secret setting {key} must be a JSON string")));
        }
        if key == crate::advisor::AI_ALLOW_REMOTE_HTTP_SETTING && !value.is_boolean() {
            return Err(bad("ai_allow_remote_http must be a JSON boolean"));
        }
        if crate::settings::engine_for_setting(key).is_some() && !value.is_boolean() {
            return Err(bad(format!("scanner setting {key} must be a JSON boolean")));
        }
        if key == "engines" {
            crate::settings::validate_engines_value(value).map_err(bad)?;
        }
        if key == "data_dir" {
            let canonical = crate::paths::data_dir().to_string_lossy().to_string();
            if value.as_str() != Some(canonical.as_str()) {
                return Err(bad("data_dir is derived from EPHEMORA_DATA_DIR and cannot be changed independently of the cache location"));
            }
        }
        if matches!(key.as_str(), "ai_base_url" | "update_manifest_url") {
            let Some(raw) = value.as_str() else { return Err(bad(format!("{key} must be a URL string"))); };
            if key == "ai_base_url" {
                crate::advisor::target_allowed(raw, allow_remote_http).map_err(bad)?;
            } else if !update_url_allowed(raw) {
                return Err(bad("update_manifest_url must be an HTTPS URL without credentials"));
            }
        }
    }
    // AppState deliberately keeps its process token immutable. Reject a real
    // rotation instead of silently storing a token the running server does not
    // use; a masked placeholder is just the UI's unchanged-value marker.
    if patch.get("api_token").is_some_and(|v| {
        !v.as_str().map(|s| s.starts_with(SECRET_MASK_PREFIX)).unwrap_or(false)
    }) {
        return Err(ApiError(StatusCode::CONFLICT, "API token rotation requires a server restart; the running token was not changed.".into()));
    }
    let mut out = serde_json::Map::new();
    for (k, v) in patch {
        if k == "status" { continue; }
        if is_secret_setting(&k) {
            // A masked placeholder (the value the UI received from GET) must
            // never overwrite the stored secret — skip it as "unchanged".
            if v.as_str().map(|s| s.starts_with(SECRET_MASK_PREFIX)).unwrap_or(false) {
                continue;
            }
            st.db.set_setting(&k, &v)?;
            // The echo masks the freshly written value too: the PATCH response
            // must not become a channel that hands the credential back out.
            let masked = crate::advisor::sanitize_setting_value(&k, &v);
            out.insert(k, masked);
            continue;
        }
        st.db.set_setting(&k, &v)?;
        out.insert(k, v);
    }
    if let Some(e) = &st.engine { e.emit("settings"); }
    ok(out)
}

async fn engine_tick(State(st): State<AppState>) -> ApiResult {
    if let Some(e) = &st.engine { e.tick().await; }
    ok(json!({"ok": true}))
}

/// Manual "check now" for the UI: runs due feed sources synchronously (bounded
/// wait) and returns what was actually found — new items, affected assets,
/// sources not due yet (with minutes), already-running and timed-out sources —
/// so the app can answer "no new entries" instead of a vague "started".
async fn engine_check(State(st): State<AppState>) -> ApiResult {
    match &st.engine {
        Some(e) => {
            let r = e.check_now().await;
            ok(serde_json::to_value(&r).unwrap_or_else(|_| json!({"paused": r.paused})))
        }
        None => ok(json!({"paused": true})),
    }
}


// ---------------- feed & cves ----------------

async fn list_feed(State(st): State<AppState>, Query(mut q): Query<FeedQuery>) -> ApiResult {
    // Convenience: range=24h|7d|30d
    if let Some(r) = q.since.as_deref().and_then(parse_range) {
        q.since = Some(r);
    }
    let (items, total) = crate::feed::list_feed(&st.db, &q)?;
    ok(json!({"items": items, "total": total}))
}

fn parse_range(r: &str) -> Option<String> {
    let h: i64 = match r { "24h" => 24, "7d" => 24 * 7, "30d" => 24 * 30, "90d" => 24 * 90, _ => return None };
    Some(format_rfc3339(now_utc() - time::Duration::hours(h)))
}

async fn feed_stats(State(st): State<AppState>) -> ApiResult {
    ok(crate::feed::feed_stats(&st.db)?)
}

async fn feed_read(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    if !crate::feed::mark_feed_item_read(&st.db, &id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "feed item not found".into()));
    }
    if let Some(e) = &st.engine { e.refresh_status(); e.emit("feed"); }
    ok(json!({"ok": true}))
}

async fn feed_read_all(State(st): State<AppState>, Query(q): Query<CveQ>) -> ApiResult {
    let n = crate::feed::mark_all_feed_read(&st.db, q.cve_id.as_deref())?;
    if let Some(e) = &st.engine { e.refresh_status(); e.emit("feed"); }
    ok(json!({"ok": true, "updated": n}))
}

async fn feed_item(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let Some(mut it) = crate::feed::get_feed_item(&st.db, &id)? else { return Err(ApiError(StatusCode::NOT_FOUND, "feed item not found".into())) };
    if let Some(v) = it.cve_id.as_ref().or(it.other_id.as_ref()) {
        let c = st.db.lock();
        it.affected_assets = crate::feed::asset_hits_for_cve(&c, v)?.into_iter().map(|h| AffectedAsset { project_id: Some(h.project_id), project_name: h.project_name, component: Some(h.component_name), version: h.component_version, severity: Some(h.severity) }).collect();
    }
    let cve = match (it.cve_id.clone(), it.other_id.clone()) {
        (Some(c), _) => crate::cve::cve_detail(&st.db, &c)?.map(|c| json!({"id": c.id, "severity": c.severity, "cvss31_score": c.cvss31_score, "cvss40_score": c.cvss40_score, "epss_score": c.epss_score, "kev": c.kev, "fix_versions": c.fix_versions, "status": c.status})),
        (None, Some(o)) if crate::cve::get_cve(&st.db, &o)?.is_some() => crate::cve::cve_detail(&st.db, &o)?.map(|c| json!({"id": c.id, "severity": c.severity, "cvss31_score": c.cvss31_score, "cvss40_score": c.cvss40_score, "epss_score": c.epss_score, "kev": c.kev, "fix_versions": c.fix_versions})),
        _ => None,
    };
    ok(json!({"item": it, "cve": cve}))
}

async fn feed_delete(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    if !crate::feed::delete_feed_item(&st.db, &id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "feed item not found".into()));
    }
    ok(json!({"ok": true}))
}

#[derive(Debug, Deserialize, Default)]
pub struct CveQ {
    pub q: Option<String>,
    pub cve_id: Option<String>,
    pub limit: Option<i64>,
}

async fn cve_search(State(st): State<AppState>, Query(q): Query<CveQ>) -> ApiResult {
    match q.q.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(s) => ok(crate::cve::search_cves(&st.db, s, q.limit.unwrap_or(20).clamp(1, 100))?),
        // No query: return the most recent CVEs. The store is the catalogue —
        // an empty result on first visit reads as "broken", not as "search first".
        None => ok(crate::cve::search_cves(&st.db, "", q.limit.unwrap_or(50).clamp(1, 100))?),
    }
}

async fn cve_detail(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let id = id.to_uppercase();
    if let Some(c) = crate::cve::cve_detail(&st.db, &id)? { return ok(c); }
    // GHSA / other advisory id that has no CVE
    let c = crate::cve::other_timeline(&st.db, &id)?;
    if c.timeline.is_empty() { return Err(ApiError(StatusCode::NOT_FOUND, format!("{id} is not in the local store yet"))); }
    ok(c)
}

async fn cve_explain(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    ok(crate::exposure::explain(&st.db, &id.to_uppercase())?)
}

// ---------------- notifications ----------------

async fn notifications(State(st): State<AppState>, Query(q): Query<UnreadQ>) -> ApiResult {
    ok(crate::feed::list_notifications(&st.db, q.unread.unwrap_or(false), q.limit.unwrap_or(200))?)
}
#[derive(Debug, Deserialize, Default)]
pub struct UnreadQ { pub unread: Option<bool>, pub limit: Option<i64> }

async fn notification_read(State(st): State<AppState>, Path(id): Path<i64>) -> ApiResult {
    if !crate::feed::mark_notification_read(&st.db, id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "notification not found".into()));
    }
    if let Some(e) = &st.engine { e.refresh_status(); }
    ok(json!({"ok": true}))
}
async fn notification_unread(State(st): State<AppState>, Path(id): Path<i64>) -> ApiResult {
    if !crate::feed::mark_notification_unread(&st.db, id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "notification not found".into()));
    }
    if let Some(e) = &st.engine { e.refresh_status(); }
    ok(json!({"ok": true}))
}
async fn notification_delete(State(st): State<AppState>, Path(id): Path<i64>) -> ApiResult {
    if !crate::feed::delete_notification(&st.db, id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "notification not found".into()));
    }
    ok(json!({"ok": true}))
}
async fn notifications_read_all(State(st): State<AppState>) -> ApiResult {
    let updated = crate::feed::mark_all_notifications_read(&st.db)?;
    if let Some(e) = &st.engine { e.refresh_status(); }
    ok(json!({"ok": true, "updated": updated}))
}

// ---------------- watchlists ----------------

async fn watchlists(State(st): State<AppState>) -> ApiResult {
    ok(crate::watchlists::list_watchlists(&st.db)?)
}
#[derive(Deserialize)]
struct NameDesc { name: String, description: Option<String> }
async fn watchlist_create(State(st): State<AppState>, Json(b): Json<NameDesc>) -> ApiResult {
    // map_err(bad): "Name required" (blank name) must be a 400, not a 500.
    ok(crate::watchlists::create_watchlist(&st.db, &b.name, b.description.as_deref()).map_err(bad)?)
}
async fn watchlist_delete(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    crate::watchlists::delete_watchlist(&st.db, &id).map_err(bad)?;
    ok(json!({"ok": true}))
}
async fn watchlist_feed(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let items = crate::watchlists::watchlist_feed(&st.db, &id)?;
    let all = crate::watchlists::list_watchlists(&st.db)?;
    let list = all.into_iter().find(|l| l.id == id).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "watchlist not found".into()))?;
    ok(json!({"watchlist": list, "items": items}))
}
async fn watchlist_add(State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<WatchAdd>) -> ApiResult {
    ok(crate::watchlists::add_watch_item(&st.db, &id, &b.kind, &b.value, b.label.as_deref()).map_err(bad)?)
}
#[derive(Deserialize)]
struct WatchAdd { kind: String, value: String, label: Option<String> }
async fn watch_item_delete(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    crate::watchlists::remove_watch_item(&st.db, &id)?;
    ok(json!({"ok": true}))
}

// ---------------- projects ----------------

async fn projects(State(st): State<AppState>) -> ApiResult {
    ok(crate::projects::list_projects(&st.db)?)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ProjectCreate {
    name: String,
    source_type: Option<String>,
    source_uri: Option<String>,
    local_path: Option<String>,
    description: Option<String>,
    tags: Vec<String>,
    /// WP4: optional scan exclude patterns, normalized at creation.
    exclude_patterns: Vec<String>,
    scan: Option<bool>,
}

async fn project_create(State(st): State<AppState>, Json(b): Json<ProjectCreate>) -> ApiResult {
    // "machine" (This computer) is idempotent: at most one project per
    // database; a repeated POST returns the existing project. The name
    // defaults to "This computer — {hostname}".
    let p = if b.source_type.as_deref() == Some(crate::machine::SOURCE_TYPE) {
        crate::projects::ensure_machine_project(&st.db, &crate::machine::hostname()).map_err(bad)?.0
    } else {
        crate::projects::create_project(&st.db, &crate::projects::NewProject {
            name: b.name, source_type: b.source_type.unwrap_or_else(|| "local".into()), source_uri: b.source_uri, local_path: b.local_path, description: b.description, tags: b.tags, exclude_patterns: b.exclude_patterns,
        }).map_err(bad)?
    };
    if b.scan.unwrap_or(false) {
        if let Some(e) = &st.engine {
            let pid = p.id.clone();
            let eng = e.clone();
            tokio::spawn(async move { let _ = eng.run_scan_now(&pid, "initial", None).await; });
        }
    }
    if let Some(e) = &st.engine { e.emit("projects"); }
    ok(p)
}

async fn project_detail(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let Some(p) = crate::projects::get_project(&st.db, &id)? else { return Err(ApiError(StatusCode::NOT_FOUND, "project not found".into())) };
    let findings = crate::findings::list_findings(&st.db, &crate::findings::FindingQuery { project_id: Some(id.clone()), ..Default::default() })?;
    let runs = scans_for_project(&st.db, &id)?;
    // The asset page renders the whole inventory: page through until the
    // reported total is reached, so a per_page clamp can never silently hide
    // components — a project with more components than one page would
    // otherwise display a truncated count and list.
    let mut comps: Vec<Component> = Vec::new();
    let mut page = 1i64;
    loop {
        let (items, total) = crate::projects::list_components(&st.db, Some(&id), None, None, false, false, page, 500)?;
        if items.is_empty() { break; }
        let done = comps.len() + items.len() >= total as usize;
        comps.extend(items);
        if done { break; }
        page += 1;
    }
    // Live scan progress while a scan runs ({step, detail, updated_at} or null).
    let scan_progress = crate::db::get_scan_progress(&st.db, &id);
    ok(json!({"project": p, "findings": findings, "runs": runs, "components": comps, "scan_progress": scan_progress}))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ProjectPatch {
    name: Option<String>,
    description: Option<String>,
    local_path: Option<String>,
    source_uri: Option<String>,
    tags: Option<Vec<String>>,
    /// WP4: replace the project's scan exclude patterns. Normalized and
    /// validated (trim, dedupe, cap at 64 patterns of max 200 chars) before
    /// they are stored; an invalid list is a 400, never a silent fallback.
    exclude_patterns: Option<Vec<String>>,
}

async fn project_update(State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<ProjectPatch>) -> ApiResult {
    let exclude_patterns = match b.exclude_patterns {
        None => None,
        Some(list) => Some(crate::exclude::normalize_exclude_patterns(&list).map_err(bad)?),
    };
    crate::projects::update_project(&st.db, &id, b.name.as_deref(), b.description.as_deref(), b.local_path.as_deref(), b.source_uri.as_deref(), b.tags, exclude_patterns).map_err(bad)?;
    ok(json!({"ok": true}))
}

async fn project_delete(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    if !crate::projects::delete_project(&st.db, &id)? { return Err(ApiError(StatusCode::NOT_FOUND, "project not found".into())); }
    if let Some(e) = &st.engine { e.emit("projects"); }
    ok(json!({"ok": true}))
}

/// B11: the documented `trigger` query parameter of POST /projects/{id}/scan
/// was dropped — scan_runs.trigger stayed "manual" for every API-started scan.
/// Accepted: optional string, trimmed, 1–64 characters of [A-Za-z0-9._-];
/// absent or empty → "manual" (the previous behaviour, so the web UI's
/// body-less POST keeps working). Anything else is a 400 on the error
/// contract. First-party triggers: manual, initial, schedule, cli, verify.
/// A format rule instead of a value allowlist keeps parity with the CLI
/// (`trace scan --trigger`, free string).
fn valid_trigger(raw: Option<&str>) -> Result<String, ApiError> {
    const MAX_TRIGGER_LEN: usize = 64;
    let Some(t) = raw.map(str::trim).filter(|t| !t.is_empty()) else { return Ok("manual".into()) };
    if t.len() > MAX_TRIGGER_LEN {
        return Err(ApiError(StatusCode::BAD_REQUEST, format!("trigger is too long (max {MAX_TRIGGER_LEN} characters)")));
    }
    if !t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return Err(ApiError(StatusCode::BAD_REQUEST, format!("invalid trigger \"{t}\": use letters, digits, '.', '_' or '-' (e.g. manual, schedule, cli)")));
    }
    Ok(t.to_string())
}

#[derive(Deserialize, Default)]
struct ScanQ { trigger: Option<String> }

async fn project_scan(State(st): State<AppState>, Path(id): Path<String>, Query(q): Query<ScanQ>) -> ApiResult {
    // Validate the trigger before anything else: a malformed value is a 400
    // even when the engine is unavailable or the project does not exist.
    let trigger = valid_trigger(q.trigger.as_deref())?;
    let eng = need_engine(&st)?;
    if crate::projects::get_project(&st.db, &id)?.is_none() { return Err(ApiError(StatusCode::NOT_FOUND, "project not found".into())); }
    let key = format!("scan:{id}");
    if !eng.begin(&key).await { return Err(ApiError(StatusCode::CONFLICT, "A scan for this project is already running".into())); }
    eng.refresh_status();
    eng.emit("status");
    let eng2 = eng.clone();
    tokio::spawn(async move {
        let request = crate::scan::ScanRequest::for_entry_point(&eng2.db, trigger);
        let res = crate::scan::run_scan_with_owner(&eng2.db, &id, &request, eng2.instance_id(), std::process::id()).await;
        eng2.end(&key).await;
        eng2.refresh_status();
        eng2.emit("projects");
        eng2.emit("findings");
        eng2.emit("status");
        if let Err(e) = res { eng2.db.log("error", &format!("scan failed: {e:#}")); }
    });
    ok(json!({"started": true}))
}

async fn scan_status(db: &Db, id: &str) -> Result<Option<String>, ApiError> {
    let c = db.lock();
    Ok(c.query_row("SELECT status FROM scan_runs WHERE id = ?1", rusqlite::params![id], |r| r.get(0)).optional()?)
}

async fn cancel_scan_by_id(st: &AppState, id: &str) -> ApiResult {
    if scan_status(&st.db, id).await?.as_deref() != Some("running") {
        return Err(ApiError(StatusCode::NOT_FOUND, "running scan not found".into()));
    }
    if !crate::scanners::cancel_scan(id) {
        return Err(ApiError(StatusCode::CONFLICT, "scan is not registered in this API process".into()));
    }
    // Do not claim success merely because a flag was set. Wait for the run to
    // acknowledge cancellation and persist a terminal state.
    for _ in 0..40 {
        match scan_status(&st.db, id).await?.as_deref() {
            Some("running") => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            Some(_) => return ok(json!({"ok": true, "cancelled": true, "scan_id": id})),
            None => return Err(ApiError(StatusCode::NOT_FOUND, "scan disappeared during cancellation".into())),
        }
    }
    Err(ApiError(StatusCode::CONFLICT, "cancellation requested but the scan has not stopped yet".into()))
}

/// Cancel exactly the scan with the given id.
async fn scan_cancel(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    cancel_scan_by_id(&st, &id).await
}

/// Backwards-compatible no-id route: it is safe only when exactly one run is
/// active. With parallel scans it asks for an explicit id instead of cancelling
/// an unrelated scan.
async fn scan_cancel_any(State(st): State<AppState>) -> ApiResult {
    let ids = {
        let c = st.db.lock();
        let mut statement = c.prepare("SELECT id FROM scan_runs WHERE status = 'running'")?;
        let rows = statement.query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    match ids.len() {
        0 => Err(ApiError(StatusCode::NOT_FOUND, "no running scan found".into())),
        1 => cancel_scan_by_id(&st, &ids[0]).await,
        _ => Err(ApiError(StatusCode::CONFLICT, "multiple scans are running; specify a scan id".into())),
    }
}

async fn project_schedule(State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<ScheduleBody>) -> ApiResult {
    // 404 (not a 500 from a FK violation) when the project does not exist.
    if crate::projects::get_project(&st.db, &id)?.is_none() { return Err(ApiError(StatusCode::NOT_FOUND, "project not found".into())); }
    crate::projects::set_schedule(&st.db, &id, b.enabled, b.interval_minutes.unwrap_or(60))?;
    ok(json!({"ok": true}))
}
#[derive(Deserialize)]
struct ScheduleBody { enabled: bool, interval_minutes: Option<i64> }

async fn project_graph(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    // dependency_graph returns a bare anyhow error for unknown projects —
    // that must surface as 404, never as a 500.
    if crate::projects::get_project(&st.db, &id)?.is_none() { return Err(ApiError(StatusCode::NOT_FOUND, "project not found".into())); }
    Ok(Json(crate::projects::dependency_graph(&st.db, &id)?))
}

async fn project_sbom(State(st): State<AppState>, Path(id): Path<String>, Query(q): Query<FormatQ>) -> Response {
    // All responses of this route use the documented JSON error contract
    // (B14/B15 consistency): the previous plain-text 404/400/500 bodies did not.
    let Some(p) = crate::projects::get_project(&st.db, &id).ok().flatten() else { return ApiError(StatusCode::NOT_FOUND, "project not found".into()).into_response() };
    // B14: the docs promise the recorded SBOM "of the last scan". A project
    // with no recorded SBOM — never scanned, or its scans never got as far as
    // storing the inventory — has no last-scan state to serve: answer 404
    // {"error": "no scan recorded yet"} instead of 200 with an empty BOM.
    // The gate checks the `sboms` row (written by every inventory-storing
    // scan via store_inventory), not scan_runs: a failed first scan must not
    // resurrect the empty-200 behaviour.
    let has_sbom = {
        let c = st.db.lock();
        c.query_row("SELECT 1 FROM sboms WHERE project_id = ?1", rusqlite::params![id], |_| Ok(()))
            .optional()
    };
    match has_sbom {
        Ok(Some(_)) => {}
        Ok(None) => return ApiError(StatusCode::NOT_FOUND, "no scan recorded yet".into()).into_response(),
        Err(e) => return ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
    let comps: Vec<crate::models::Component> = {
        let c = st.db.lock();
        let sql = format!("{} WHERE c.project_id = ?1", crate::projects::COMPONENT_SELECT);
        let res = c.prepare(&sql).and_then(|mut s| s.query_map(rusqlite::params![id], crate::projects::component_from_row).map(|r| r.filter_map(|x| x.ok()).collect::<Vec<_>>()));
        match res { Ok(v) => v, Err(e) => return ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response() }
    };
    let edges: Vec<(String, String)> = {
        let c = st.db.lock();
        let res = c.prepare("SELECT from_comp, to_comp FROM component_edges WHERE project_id = ?1").and_then(|mut s| s.query_map(rusqlite::params![id], |r| Ok((r.get(0)?, r.get(1)?))).map(|r| r.filter_map(|x| x.ok()).collect::<Vec<_>>()));
        res.unwrap_or_default()
    };
    let findings = crate::findings::list_findings(&st.db, &crate::findings::FindingQuery { project_id: Some(id.clone()), ..Default::default() }).unwrap_or_default();
    let (name, bytes, ct) = match q.format.as_deref().unwrap_or("cyclonedx") {
        "cyclonedx" | "cdx" => (format!("{}-sbom.cdx.json", slug(&p.name)), serde_json::to_string_pretty(&crate::scanners::sbom::export_cyclonedx(&p, &comps, &edges, &findings)).unwrap().into_bytes(), "application/json"),
        "spdx" => (format!("{}-sbom.spdx.json", slug(&p.name)), serde_json::to_string_pretty(&crate::scanners::sbom::export_spdx(&p, &comps)).unwrap().into_bytes(), "application/json"),
        "vex" => {
            // P2.16 + F5 (Diana): the ignore governance (reason AND the
            // review/expiry dates) feeds the VEX — a not_affected claim needs
            // a reason, and the dates ride along as ephemora:review-by /
            // ephemora:expires properties.
            let reasons: std::collections::HashMap<String, crate::scanners::sbom::VexIgnore> = {
                let c = st.db.lock();
                c.prepare("SELECT vuln_id, reason, review_by, expires_at, justification FROM ignored_vulns WHERE project_id = ?1")
                    .and_then(|mut s| s.query_map(rusqlite::params![id], |r| Ok((r.get::<_, String>(0)?, crate::scanners::sbom::VexIgnore { reason: r.get(1)?, review_by: r.get(2)?, expires_at: r.get(3)?, justification: r.get(4)? }))).map(|rows| rows.filter_map(|x| x.ok()).collect()))
                    .unwrap_or_default()
            };
            (format!("{}-vex.json", slug(&p.name)), serde_json::to_string_pretty(&crate::scanners::sbom::export_vex(&p, &comps, &findings, &reasons)).unwrap().into_bytes(), "application/json")
        }
        "raw" => { let raw = crate::projects::get_sbom(&st.db, &id).ok().flatten().map(|s| s.0).unwrap_or_else(|| "{}".into()); (format!("{}-sbom.raw.cdx.json", slug(&p.name)), raw.into_bytes(), "application/json") }
        other => return ApiError(StatusCode::BAD_REQUEST, format!("unsupported format {other}: cyclonedx, spdx, vex or raw")).into_response(),
    };
    download(&name, bytes, ct)
}

pub fn slug(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect::<String>().trim_matches('-').to_string()
}

fn download(name: &str, bytes: Vec<u8>, ct: &'static str) -> Response {
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ct));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) { h.insert(header::CONTENT_DISPOSITION, v); }
    (StatusCode::OK, h, bytes).into_response()
}

#[derive(Deserialize, Default)]
struct FormatQ { format: Option<String> }

#[derive(Deserialize, Default)]
#[serde(default)]
struct ComponentQ { project_id: Option<String>, q: Option<String>, ecosystem: Option<String>, vulnerable_only: Option<bool>, outdated_only: Option<bool>, page: Option<i64>, per_page: Option<i64> }

async fn components(State(st): State<AppState>, Query(q): Query<ComponentQ>) -> ApiResult {
    let (items, total) = crate::projects::list_components(&st.db, q.project_id.as_deref(), q.q.as_deref(), q.ecosystem.as_deref(), q.vulnerable_only.unwrap_or(false), q.outdated_only.unwrap_or(false), q.page.unwrap_or(1), q.per_page.unwrap_or(100))?;
    ok(json!({"items": items, "total": total}))
}

async fn project_components(State(st): State<AppState>, Path(id): Path<String>, Query(q): Query<ComponentQ>) -> ApiResult {
    let (items, total) = crate::projects::list_components(&st.db, Some(&id), q.q.as_deref(), q.ecosystem.as_deref(), q.vulnerable_only.unwrap_or(false), q.outdated_only.unwrap_or(false), q.page.unwrap_or(1), q.per_page.unwrap_or(100))?;
    ok(json!({"items": items, "total": total}))
}

async fn component_detail(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let Some((comp, findings)) = crate::projects::component_detail(&st.db, &id)? else { return Err(ApiError(StatusCode::NOT_FOUND, "component not found".into())) };
    let neighbors = { let c = st.db.lock(); component_neighbors(&c, &comp) };
    ok(json!({"component": comp, "findings": findings, "depends_on": neighbors.0, "required_by": neighbors.1}))
}

fn component_neighbors(c: &rusqlite::Connection, comp: &crate::models::Component) -> (Vec<Value>, Vec<Value>) {
    let deps = c.prepare("SELECT co.id, co.name, co.version FROM component_edges e JOIN components co ON co.id = e.to_comp WHERE e.project_id = ?1 AND e.from_comp = ?2").ok().and_then(|mut s| s.query_map(rusqlite::params![comp.project_id, comp.id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "version": r.get::<_, Option<String>>(2)?}))).ok().map(|r| r.filter_map(|x| x.ok()).collect())).unwrap_or_default();
    let rev = c.prepare("SELECT co.id, co.name, co.version FROM component_edges e JOIN components co ON co.id = e.from_comp WHERE e.project_id = ?1 AND e.to_comp = ?2").ok().and_then(|mut s| s.query_map(rusqlite::params![comp.project_id, comp.id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?, "version": r.get::<_, Option<String>>(2)?}))).ok().map(|r| r.filter_map(|x| x.ok()).collect())).unwrap_or_default();
    (deps, rev)
}

#[derive(Deserialize, Default)]
struct FixBody { version: Option<String>, apply: Option<bool> }

/// Tom#5 backend: the exact version pin of `name` in a range-based manifest,
/// if the manifest pins one (the manifests the fixers refuse to rewrite).
/// Supported:
/// - npm `package.json`: a plain semver spec in a dependency section is an
///   exact pin; ranges (`^`, `~`, `*`, `latest`, `workspace:`, …) are not.
/// - cargo `Cargo.toml`: only `=x` is an exact pin (a plain `x` is a caret
///   range), inside [dependencies]/[dev-dependencies]/[build-dependencies].
/// - pypi `pyproject.toml`: PEP 621 requirement strings `name==x` are exact
///   pins (poetry-style plain specs are caret ranges).
/// Returns the spec including its pin operator (`=x` / `==x` / plain semver).
fn manifest_pin_spec(ecosystem: &str, fname: &str, content: &str, name: &str) -> Option<String> {
    match (ecosystem, fname) {
        ("npm", "package.json") => {
            let v: serde_json::Value = serde_json::from_str(content).ok()?;
            let exact = regex::Regex::new(r"^\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?$").ok()?;
            for section in ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"] {
                if let Some(spec) = v.get(section).and_then(|s| s.get(name)).and_then(|s| s.as_str()) {
                    if exact.is_match(spec) { return Some(spec.to_string()); }
                }
            }
            None
        }
        ("cargo", "cargo.toml") => {
            let mut in_deps = false;
            for line in content.lines() {
                let t = line.trim();
                if t.starts_with('[') {
                    in_deps = matches!(t, "[dependencies]" | "[dev-dependencies]" | "[build-dependencies]");
                    continue;
                }
                if !in_deps { continue; }
                let Some((k, val)) = t.split_once('=') else { continue };
                if k.trim().trim_matches('"') != name { continue; }
                let spec = val.trim().trim_matches('"').trim_matches('\'');
                // cargo's only exact-pin syntax is "=x"; a plain spec is a caret range
                if spec.starts_with('=') { return Some(spec.to_string()); }
            }
            None
        }
        ("pypi", "pyproject.toml") => {
            // PEP 621 requirement strings ("name==x", extras allowed); the
            // name is matched pypi-normalized (case/`-`/`_` insensitive).
            let pat: String = name.to_lowercase().replace('_', "-").chars()
                .map(|c| if c == '-' { "[-_]".to_string() } else { c.to_string() }).collect();
            let re = regex::Regex::new(&format!(r#"(?i)["']\s*{pat}\s*==\s*([0-9][0-9A-Za-z.\-_+]*)["']"#)).ok()?;
            let caps = re.captures(content)?;
            Some(format!("=={}", &caps[1]))
        }
        _ => None,
    }
}

/// Read the exact pin of `name` from one range-based manifest (Tom#5
/// backend). Same containment as the fixers (M-01): a symlinked manifest or
/// one resolving outside the canonical project root is never read.
fn read_manifest_pin(root: &std::path::Path, manifest: &std::path::Path, ecosystem: &str, name: &str) -> Option<String> {
    let meta = std::fs::symlink_metadata(manifest).ok()?;
    if meta.file_type().is_symlink() { return None; }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon = std::fs::canonicalize(manifest).ok()?;
    if !canon.starts_with(&canon_root) { return None; }
    let content = std::fs::read_to_string(&canon).ok()?;
    let fname = manifest.file_name()?.to_str()?.to_lowercase();
    manifest_pin_spec(ecosystem, &fname, &content, name)
}

/// POST /components/{id}/fix — compute the fix for one component.
///
/// M-02 apply gate: without `apply: true` in the body this is a pure preview —
/// nothing is written, and the response lists the files that WOULD change
/// (`updated_files`), the command and the manual hints, with `dry_run: true`
/// and `applied: false`. Only `apply: true` edits lockfiles.
///
/// M-01 path containment: the project root is canonicalized once and every
/// fix (preview or apply) resolves its manifest against that canonical folder;
/// symlinked or outside-project files are reported in `skipped`, never written.
///
/// Version rule: a client-supplied `version` must parse as a semantic version
/// AND be a real upgrade over the installed version — downgrades and free
/// strings are rejected with 400. Without `version`, the target is the
/// smallest single upgrade that covers EVERY finding on the component: per
/// finding the smallest applicable fix above the installed one (explanation
/// engine's `version::pick_applicable_fix`, fed by
/// `findings::fix_candidates`), then the highest of those per-finding fixes —
/// the same rule as the CLI (B9; a union-min would pick one stale branch fix,
/// e.g. vite 5.4.21 → 6.4.2 instead of the covering 6.4.6).
async fn component_fix(State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<FixBody>) -> ApiResult {
    let Some((comp, findings)) = crate::projects::component_active_detail(&st.db, &id)? else { return Err(ApiError(StatusCode::NOT_FOUND, "component not found".into())); };
    // Conservative contract: only open/in_progress findings influence the
    // fix target. resolved/ignored/verified findings must NOT narrow or
    // redirect the target — they are already handled or accepted.
    let active_findings: Vec<_> = findings.iter()
        .filter(|f| matches!(f.status.as_str(), "open" | "in_progress"))
        .cloned()
        .collect();
    let version = match b.version.as_deref().filter(|s| !s.is_empty()) {
        Some(v) => {
            if !crate::version::is_semver(v) {
                return Err(bad("Invalid version: expected a strict semantic version like 4.17.21 — free text is never written into lockfiles."));
            }
            if let Some(installed) = comp.version.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if crate::version::compare(v, installed) == std::cmp::Ordering::Less {
                    return Err(bad("Refusing downgrade: the target is older than the installed version."));
                }
            }
            v.to_string()
        }
        None => {
            let installed = comp.version.clone().unwrap_or_default();
            // Use the conservative target rule: every open/in_progress finding
            // must be covered by the target, and a finding with unknown or
            // malformed fix candidates makes the target unknown (None) rather
            // than being silently discarded. Legacy filter logic that drops
            // malformed candidates is never used.
            let per_finding = crate::findings::fix_candidates(&st.db, &active_findings);
            let pick = crate::version::component_fix_target_conservative(
                if installed.trim().is_empty() { None } else { Some(installed.as_str()) },
                &per_finding,
            );
            let Some(v) = pick else {
                return Err(bad("No fix version is recorded for this component that safely upgrades every open finding. Unknown or malformed fix candidates make the target ambiguous — check the vendor advisory."));
            };
            v
        }
    };
    // Both client-supplied and automatically selected targets cross the same
    // validation boundary. In particular, an external OSV/Trivy value can never
    // bypass validation by arriving through the automatic branch.
    if let Err(message) = crate::version::validate_fix_target(&version, comp.version.as_deref()) {
        return Err(bad(message));
    }
    let version = crate::version::normalize_fix_target(&comp.ecosystem, &version).map_err(bad)?;
    let root = {
        let c = st.db.lock();
        c.query_row("SELECT local_path FROM projects WHERE id = ?1", rusqlite::params![comp.project_id], |r| r.get::<_, Option<String>>(0)).ok().flatten()
    };
    // M-01: canonicalize the project root once — the walk below only ever sees
    // paths under the canonical folder, and every fix re-checks containment.
    let root = root.filter(|r| std::path::Path::new(r).is_dir()).and_then(|r| std::fs::canonicalize(r).ok());
    let apply = b.apply.unwrap_or(false);
    let mut updated_files: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    // Tom#5 backend: the range-based manifests whose exact pin of the
    // component we can read. `find_manifests` prefers lockfiles over manifests
    // in the same directory, so a package.json next to its lockfile is NOT in
    // the list — the pin read must still see it, so the siblings of every
    // returned manifest are probed for the ecosystem's range-based manifest.
    let range_manifest_names: &[&str] = match comp.ecosystem.as_str() {
        "npm" => &["package.json"],
        "cargo" => &["cargo.toml"],
        "pypi" => &["pyproject.toml"],
        _ => &[],
    };
    let mut pin_candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(root) = &root {
        let manifests = crate::scan::find_manifests(root);
        for m in &manifests {
            pin_candidates.push(m.clone());
            if let Some(dir) = m.parent() {
                if let Ok(rd) = std::fs::read_dir(dir) {
                    for e in rd.flatten() {
                        let fname = e.file_name().to_string_lossy().to_lowercase();
                        if range_manifest_names.contains(&fname.as_str()) {
                            let p = e.path();
                            if !pin_candidates.contains(&p) { pin_candidates.push(p); }
                        }
                    }
                }
            }
        }
        for m in manifests {
            let res = if apply {
                crate::fixers::apply_fix(root, &m, &comp.ecosystem, &comp.name, comp.purl.as_deref(), &version)
            } else {
                crate::fixers::preview_fix(root, &m, &comp.ecosystem, &comp.name, comp.purl.as_deref(), &version)
            };
            if let Ok(res) = res {
                if res.changed { updated_files.push(res.path); }
                // B9 preview: manual hints only for manifests of the component's
                // own ecosystem (a Cargo.toml hint is noise for an npm finding);
                // apply stays unchanged and keeps the raw skips.
                if apply || crate::fixers::manifest_matches_ecosystem(&m, &comp.ecosystem) {
                    for s in res.skipped { skipped.push(s); }
                }
            }
        }
    }
    // Command injection guard: the component name comes from scanner/SBOM
    // data and is untrusted. Validate it before interpolating into a copyable
    // package-manager command; if the name contains shell metacharacters,
    // omit the command rather than emitting an injectable one.
    let command = crate::version::build_package_manager_command(&comp.ecosystem, &comp.name, &version);
    // Tom#5 backend: the explicit pin verdict. `manifest_pins` lists every
    // exact pin of the component found in a range-based manifest of its
    // ecosystem (path + spec as written); `manifest_pins_old_version` is true
    // when one of them pins the INSTALLED (old) version — the next package
    // manager run would reinstall it and silently revert the fix. A range
    // spec or a pin already at the target version is not "the old version".
    let mut manifest_pins: Vec<Value> = Vec::new();
    if let Some(root) = &root {
        for m in &pin_candidates {
            if let Some(spec) = read_manifest_pin(root, m, &comp.ecosystem, &comp.name) {
                manifest_pins.push(json!({"path": m.to_string_lossy().to_string(), "spec": spec}));
            }
        }
    }
    let pin_version = |spec: &str| spec.trim().trim_start_matches('=').trim().to_string();
    let installed = comp.version.clone().unwrap_or_default();
    let manifest_pins_old_version = {
        let inst = installed.trim();
        !inst.is_empty() && version.trim() != inst
            && manifest_pins.iter().any(|p| p["spec"].as_str().map(|s| pin_version(s) == inst).unwrap_or(false))
    };
    ok(json!({"version": version, "updated_files": updated_files, "skipped": skipped, "command": command, "manual": updated_files.is_empty(), "dry_run": !apply, "applied": apply, "manifest_pins_old_version": manifest_pins_old_version, "manifest_pins": manifest_pins}))
}

// ---------------- durable finding audit ----------------

#[derive(Debug, Deserialize, Default)]
struct AuditQ {
    /// Project id, unique id prefix or exact (case-insensitive) name.
    project: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

fn resolve_audit_project(db: &Db, arg: &str) -> Result<String, ApiError> {
    let arg = arg.trim();
    if arg.is_empty() { return Err(bad("project must not be empty")); }
    let internal = |e: anyhow::Error| ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
    if crate::projects::get_project(db, arg).map_err(internal)?.is_some() {
        return Ok(arg.to_string());
    }
    let projects = crate::projects::list_projects(db).map_err(internal)?;
    let prefix: Vec<_> = projects.iter().filter(|p| p.id.starts_with(arg)).collect();
    match prefix.len() {
        1 => return Ok(prefix[0].id.clone()),
        0 => {}
        _ => {
            let listed = prefix.iter().take(5).map(|p| format!("{} ({})", &p.id[..p.id.len().min(8)], p.name)).collect::<Vec<_>>().join(", ");
            return Err(bad(format!("ambiguous project id '{arg}' — matches {} projects: {listed}", prefix.len())));
        }
    }
    let by_name: Vec<_> = projects.iter().filter(|p| p.name.trim().eq_ignore_ascii_case(arg)).collect();
    match by_name.len() {
        1 => Ok(by_name[0].id.clone()),
        0 => Err(ApiError(StatusCode::NOT_FOUND, format!("project not found: {arg}"))),
        _ => Err(bad(format!("ambiguous project name '{arg}' — matches {} projects", by_name.len()))),
    }
}

/// GET /api/audit?project=&limit=&offset= — denormalised snapshots, never a
/// join against findings, so deleted findings remain visible.
async fn audit(State(st): State<AppState>, Query(q): Query<AuditQ>) -> ApiResult {
    let limit = q.limit.unwrap_or(100);
    let offset = q.offset.unwrap_or(0);
    if limit < 0 || offset < 0 {
        return Err(bad("limit and offset must be non-negative"));
    }
    let project = match q.project.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(arg) => Some(resolve_audit_project(&st.db, arg)?),
        None => None,
    };
    let (items, total) = crate::findings::list_audit(&st.db, project.as_deref(), limit, offset)?;
    ok(json!({"items": items, "total": total}))
}

// ---------------- findings ----------------

/// Valid `status` filter values — the same vocabulary as the CLI's
/// `finding list --status` (including `active` and `all`).
const FINDING_STATUS_FILTER: &[&str] = &["open", "in_progress", "resolved", "verified", "ignored", "active", "all"];
/// Valid `severity` filter values — the same as the CLI's `--severity`.
const FINDING_SEVERITY_FILTER: &[&str] = &["critical", "high", "medium", "low", "unknown", "all"];

/// F3 (Ana): mirror of the CLI's enum-filter check — every comma-separated
/// part must be one of the allowed values. A bogus filter is a 400 naming
/// the allowed values, never a silent `200 []`.
fn validate_finding_filter(value: &str, allowed: &[&str], param: &str) -> Result<(), ApiError> {
    let bad: Vec<&str> = value.split(',').filter(|p| !p.is_empty() && !allowed.contains(p)).collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(ApiError(StatusCode::BAD_REQUEST, format!("invalid {param} value '{}' (allowed: {})", bad.join(", "), allowed.join(", "))))
    }
}

async fn findings(State(st): State<AppState>, Query(q): Query<FindingQuery>) -> ApiResult {
    // Validate before querying: a typo'd filter must fail loudly (CLI parity),
    // not degrade into an empty result that reads as "nothing found".
    if let Some(s) = &q.status { validate_finding_filter(s, FINDING_STATUS_FILTER, "status")?; }
    if let Some(s) = &q.severity { validate_finding_filter(s, FINDING_SEVERITY_FILTER, "severity")?; }
    ok(crate::findings::list_findings(&st.db, &q)?)
}

async fn finding_detail(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let Some(mut f) = crate::findings::get_finding(&st.db, &id)? else { return Err(ApiError(StatusCode::NOT_FOUND, "finding not found".into())) };
    let events = crate::findings::finding_events(&st.db, &id)?;
    let evidence = crate::evidence::load(&st.db, &id);
    let cve = match &f.cve_id { Some(c) => crate::cve::cve_detail(&st.db, c)?, None => crate::cve::get_cve(&st.db, &f.vuln_id)? };
    let explain = crate::exposure::explain(&st.db, f.cve_id.as_deref().unwrap_or(&f.vuln_id))?;
    // Yuki#1-Rest (S2): structured, language-neutral explanation parts so the
    // UI can compose the "Why it matters" text itself; `explanation` (the
    // finished English sentences) stays unchanged for the CLI.
    let explain_parts = crate::exposure::explain_parts(&st.db, f.cve_id.as_deref().unwrap_or(&f.vuln_id))?;
    // P1.7-B: the ignore decision's governance data, straight from the
    // `ignored_vulns` row (`null` when the advisory is not ignored).
    let ignore = crate::findings::ignore_info(&st.db, &f.project_id, &f.vuln_id, f.cve_id.as_deref())?;
    // Cross-contract: the detail's Finding object carries the justification
    // directly, not only nested inside the legacy `ignore` object. An
    // un-ignored finding must not expose a stale governance row.
    f.ignore_justification = if f.status == "ignored" {
        ignore.as_ref().and_then(|i| i.justification.clone())
    } else {
        None
    };
    // Structured remediation/verification contract: derive every field from
    // data already stored in the database. Generic component metadata and
    // explicitly labelled SBOM properties fill location/owner/management/
    // reachability fields; unknown or ambiguous values remain null.
    // Version flags use the STRICT derivation: a fix version that is not
    // strict SemVer (e.g. "latest", trailing junk, non-numeric segments)
    // yields null (unknown), never a false Some(true)/Some(false).
    let (affects, satisfies) = crate::version::derive_version_flags_strict(&f.ecosystem, f.component_version.as_deref(), &f.fix_versions);
    f.affects_installed_version = affects;
    f.installed_satisfies_fix = satisfies;
    f.corroborated_by = crate::findings::derive_corroborated_by(&f);
    crate::findings::apply_component_metadata(&st.db, &mut f);
    if let Some(ref cve_row) = cve {
        f.published = cve_row.published.clone();
        f.cwes = cve_row.cwes.clone();
    }
    f.score_source = crate::findings::derive_score_source(&f, cve.as_ref());
    f.cvss_vector = crate::findings::derive_cvss_vector(cve.as_ref());
    f.component_context = crate::findings::build_component_context(&st.db, &f)?;
    let suggested_fix = crate::findings::suggested_fix_with_db(&st.db, &f).map_err(bad)?;
    ok(json!({"finding": f, "events": events, "evidence": evidence, "cve": cve, "explanation": explain, "explain_parts": explain_parts, "suggested_fix": suggested_fix, "ignore": ignore}))
}

async fn finding_update(State(st): State<AppState>, Path(id): Path<String>, Json(patch): Json<crate::findings::FindingPatch>) -> ApiResult {
    // P1.7: API mutations carry the `api` actor into the audit trail.
    let f = crate::findings::update_finding_actor(&st.db, &id, &patch, crate::findings::ACTOR_API).map_err(bad)?;
    if let Some(e) = &st.engine { e.refresh_status(); e.emit("findings"); }
    ok(f)
}

#[derive(Deserialize)]
struct CommentBody { text: String }
async fn finding_comment(State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<CommentBody>) -> ApiResult {
    crate::findings::annotate_actor(&st.db, &id, &b.text, crate::findings::ACTOR_API).map_err(bad)?;
    ok(json!({"ok": true}))
}

/// F6 (Diana): a verification attempt must leave an audit trail even when
/// nothing changes — before this fix a click on Verify wrote no event at
/// all. `verification_started` marks the click (actor `api`); the outcome
/// lands as the engine's `verified` event (which now carries the scan
/// reference, see scan.rs) or as `verification_failed` with the run id.
/// The legacy event is only written while the finding still exists — a finding
/// removed by the rescan itself (exclude pattern) has its events cascaded.
/// The durable audit snapshot is written in both cases from the pre-rescan
/// finding, so verification outcomes survive that deletion too.
fn log_verify_event(db: &Db, finding_id: &str, action: &str, detail: &str, snapshot: &Finding) {
    let exists = crate::findings::get_finding(db, finding_id).ok().flatten().is_some();
    let c = db.lock();
    if exists {
        let _ = crate::findings::log_event(&c, finding_id, action, detail, crate::findings::ACTOR_API);
    }
    let _ = crate::findings::write_audit(&c, &crate::findings::AuditSnapshot::from_finding(snapshot), action, crate::findings::ACTOR_API, Some(detail));
}

async fn finding_verify(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let Some(f) = crate::findings::get_finding(&st.db, &id)? else { return Err(ApiError(StatusCode::NOT_FOUND, "finding not found".into())) };
    if f.verified_at.is_some() {
        let c = st.db.lock();
        let _ = crate::findings::write_audit(&c, &crate::findings::AuditSnapshot::from_finding(&f), "verification_already_verified", crate::findings::ACTOR_API, Some("Verification already confirmed; no rescan needed"));
        drop(c);
        return ok(json!({"verified": true, "evidence": crate::evidence::load(&st.db, &id), "note": "Already verified"}));
    }
    let pid = f.project_id.clone();
    log_verify_event(&st.db, &id, "verification_started", &format!("Verification rescan of project {pid} started (trigger: verify)"), &f);
    // Run a synchronous rescan under the same network policy as every other
    // entry point and report the outcome.
    let request = crate::scan::ScanRequest::for_entry_point(&st.db, "verify");
    let res = crate::scan::run_scan(&st.db, &pid, &request).await;
    match res {
        Ok(run) => {
            let after = crate::findings::get_finding(&st.db, &id)?;
            let verified = after.as_ref().map(|f| f.verified_at.is_some()).unwrap_or(false);
            if !verified {
                // the rescan ran but did not confirm a fix — an honest negative
                // with the scan reference, so the attempt is auditable
                let detail = match &after {
                    Some(f) => format!("Verification rescan {} finished (status {}) — the finding is still {}; no fix was confirmed", run.id, run.status, f.status),
                    None => format!("Verification rescan {} finished (status {}) — the finding no longer exists", run.id, run.status),
                };
                log_verify_event(&st.db, &id, "verification_failed", &detail, after.as_ref().unwrap_or(&f));
            }
            // verified: the scan engine already wrote the `verified` event
            // carrying this run's reference — nothing to duplicate here
            ok(json!({"verified": verified, "finding": after, "evidence": crate::evidence::load(&st.db, &id), "run": run}))
        }
        Err(e) => {
            log_verify_event(&st.db, &id, "verification_failed", &format!("Verification rescan failed: {e:#}"), &f);
            Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("Rescan for verification failed: {e:#}")))
        }
    }
}

async fn remediation_events(State(st): State<AppState>, Query(q): Query<HashMap2>) -> ApiResult {
    ok(crate::findings::recent_events(&st.db, q.limit.unwrap_or(80))?)
}

// ---------------- AI pack & advisor ----------------

/// Canonical AI context pack (Markdown) for one finding — pure local data.
async fn finding_aipack(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    if crate::findings::get_finding(&st.db, &id)?.is_none() { return Err(ApiError(StatusCode::NOT_FOUND, "finding not found".into())); }
    ok(json!({ "pack": crate::aipack::finding_pack(&st.db, &id)? }))
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct AiAdviseBody { prompt: Option<String>, text: Option<String> }

/// Ask the configured AI (Settings → AI) about a finding. Nothing leaves the
/// machine unless the user explicitly enabled the AI (`ai_enabled` = true).
async fn finding_ai_advise(State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<AiAdviseBody>) -> ApiResult {
    if !st.db.setting_bool("ai_enabled", false) {
        return Err(bad("AI is not configured — enable it under Settings → AI and choose a model."));
    }
    if crate::findings::get_finding(&st.db, &id)?.is_none() { return Err(ApiError(StatusCode::NOT_FOUND, "finding not found".into())); }
    let pack = crate::aipack::finding_pack(&st.db, &id)?;
    let user_prompt = crate::advisor::build_user_prompt(b.prompt.as_deref(), b.text.as_deref());
    let cfg = crate::advisor::ai_config_from_settings(&st.db).map_err(|e| bad_with_db(&st.db, e))?;
    let allow_remote_http = crate::advisor::ai_remote_http_allowed(&st.db);
    let answer = crate::advisor::advise_with_policy(&cfg, &pack, &user_prompt, allow_remote_http)
        .await
        .map_err(|e| bad_with_db(&st.db, e))?;
    let answer = crate::advisor::redact_sensitive_with_settings(&st.db, &answer);
    let sent_to = crate::advisor::sanitize_url_for_display(&cfg.base_url);
    ok(json!({ "answer": answer, "sent_to": format!("{} @ {}", cfg.model, sent_to) }))
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct AiTestBody { base_url: Option<String>, model: Option<String>, api_key: Option<String> }

/// M-03: loopback hosts the connection test may probe over plain http while
/// `ai_enabled` is false — the local model servers (Ollama, LM Studio, …).
/// IPv6 hosts arrive bracketed ("[::1]") from the URL parser.
/// Keep the route-level wrapper for compatibility with existing callers and
/// tests; the actual policy is shared with Advise and the CLI.
fn ai_test_target_allowed(db: &Db, base: &str) -> Result<(), String> {
    crate::advisor::target_allowed(base, crate::advisor::ai_remote_http_allowed(db))
}

/// Probe an AI endpoint for the Settings → AI "Test connection" button. Tests
/// exactly what is passed in; empty fields fall back to the stored settings (and
/// then to the built-in Ollama default). Never echoes the API key. This route
/// does NOT require `ai_enabled` — it is the tool to check a configuration
/// before enabling it.
///
/// M-03: the probe only ever sends an `api_key` that was supplied in the
/// request body for this test — the stored `ai_api_key` is never attached to a
/// request-provided target — and the target URL is gated by
/// `ai_test_target_allowed` (https anywhere, http only on loopback unless
/// `ai_enabled`).
async fn ai_test(State(st): State<AppState>, body: Option<Json<AiTestBody>>) -> ApiResult {
    let b = body.map(|Json(b)| b).unwrap_or_default();
    let base = b.base_url.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| s.to_string())
        .unwrap_or_else(|| st.db.setting_str("ai_base_url", ""));
    let base = if base.is_empty() { "http://127.0.0.1:11434/v1".to_string() } else { base };
    let model = b.model.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| s.to_string())
        .unwrap_or_else(|| st.db.setting_str("ai_model", ""));
    ai_test_target_allowed(&st.db, &base).map_err(bad)?;
    // M-03: only a key explicitly supplied for this test is sent as Bearer —
    // the stored `ai_api_key` is never forwarded anywhere from this endpoint.
    let key = b.api_key.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| s.to_string());
    let allow_remote_http = crate::advisor::ai_remote_http_allowed(&st.db);
    let res = crate::advisor::probe_endpoint_with_policy(&base, key.as_deref(), allow_remote_http).await;
    let model_known = if model.is_empty() { None } else { Some(res.models.iter().any(|m| m.as_str() == model)) };
    let error = res.error.map(|error| crate::advisor::redact_sensitive_with_settings(&st.db, &error));
    ok(json!({
        "ok": res.ok,
        "models": res.models,
        "base_url": res.effective_base,
        "latency_ms": res.latency_ms as u64,
        "model_known": model_known,
        "error": error,
    }))
}

async fn tasks(State(st): State<AppState>) -> ApiResult {
    ok(crate::findings::list_tasks(&st.db)?)
}
async fn task_create(State(st): State<AppState>, Json(b): Json<crate::findings::NewTask>) -> ApiResult {
    // P1.7: API mutations carry the `api` actor into the audit trail.
    ok(crate::findings::create_task_actor(&st.db, &b, crate::findings::ACTOR_API).map_err(bad)?)
}
async fn task_detail(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    match crate::findings::get_task(&st.db, &id)? { Some(t) => ok(t), None => Err(ApiError(StatusCode::NOT_FOUND, "task not found".into())) }
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct TaskPatch { title: Option<String>, description: Option<String>, owner: Option<String>, due_date: Option<String>, status: Option<String>, priority: Option<String> }
async fn task_update(State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<TaskPatch>) -> ApiResult {
    crate::findings::update_task(&st.db, &id, b.title.as_deref(), b.description.as_deref(), b.owner.as_deref(), b.due_date.as_deref(), b.status.as_deref(), b.priority.as_deref()).map_err(bad)?;
    ok(json!({"ok": true}))
}
async fn task_delete(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    crate::findings::delete_task(&st.db, &id)?;
    ok(json!({"ok": true}))
}

// ---------------- scans ----------------

fn scans_for_project(db: &Db, pid: &str) -> Result<Vec<ScanRun>, rusqlite::Error> {
    let c = db.lock();
    let rows = c.prepare("SELECT r.id, r.project_id, p.name, r.status, r.trigger, r.engines, r.components, r.findings_total, r.findings_new, r.resolved_now, r.verified_now, r.reopened, r.error, r.started_at, r.finished_at, r.duration_ms FROM scan_runs r JOIN projects p ON p.id = r.project_id WHERE r.project_id = ?1 ORDER BY r.started_at DESC LIMIT 100")?
        .query_map(rusqlite::params![pid], scan_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn scan_from_row(r: &rusqlite::Row) -> rusqlite::Result<ScanRun> {
    let engines: String = r.get(5)?;
    Ok(ScanRun {
        id: r.get(0)?, project_id: r.get(1)?, project_name: r.get(2)?, status: r.get(3)?, trigger: r.get(4)?, engines: serde_json::from_str(&engines).unwrap_or_default(),
        components: r.get(6)?, findings_total: r.get(7)?, findings_new: r.get(8)?, resolved_now: r.get(9)?, verified_now: r.get(10)?, reopened: r.get(11)?,
        error: r.get(12)?, started_at: r.get(13)?, finished_at: r.get(14)?, duration_ms: r.get(15)?,
    })
}

async fn scans(State(st): State<AppState>, Query(q): Query<ProjQ>) -> ApiResult {
    let c = st.db.lock();
    let rows: Vec<ScanRun> = match q.project_id.as_deref() {
        Some(pid) => c.prepare("SELECT r.id, r.project_id, p.name, r.status, r.trigger, r.engines, r.components, r.findings_total, r.findings_new, r.resolved_now, r.verified_now, r.reopened, r.error, r.started_at, r.finished_at, r.duration_ms FROM scan_runs r JOIN projects p ON p.id = r.project_id WHERE r.project_id = ?1 ORDER BY r.started_at DESC LIMIT 200")?.query_map(rusqlite::params![pid], scan_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?,
        None => c.prepare("SELECT r.id, r.project_id, p.name, r.status, r.trigger, r.engines, r.components, r.findings_total, r.findings_new, r.resolved_now, r.verified_now, r.reopened, r.error, r.started_at, r.finished_at, r.duration_ms FROM scan_runs r JOIN projects p ON p.id = r.project_id ORDER BY r.started_at DESC LIMIT 200")?.query_map([], scan_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?,
    };
    ok(rows)
}
#[derive(Deserialize, Default)]
struct ProjQ { project_id: Option<String> }

async fn scan_detail(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let c = st.db.lock();
    let run = c.query_row("SELECT r.id, r.project_id, p.name, r.status, r.trigger, r.engines, r.components, r.findings_total, r.findings_new, r.resolved_now, r.verified_now, r.reopened, r.error, r.started_at, r.finished_at, r.duration_ms FROM scan_runs r JOIN projects p ON p.id = r.project_id WHERE r.id = ?1", rusqlite::params![id], scan_from_row).ok();
    match run { Some(r) => ok(r), None => Err(ApiError(StatusCode::NOT_FOUND, "scan not found".into())) }
}

// ---------------- scan diff (P2.14) ----------------

#[derive(Deserialize, Default)]
struct ScanDiffQ { from: Option<String>, to: Option<String> }

/// GET /api/projects/{id}/scan-diff?from=<scan_id|timestamp>&to=<scan_id|timestamp>
///
/// What changed between two scans of ONE project. The endpoints accept either
/// a scan run id of this project or an ISO timestamp (the latest finished run
/// that started at or before it is used).
///
/// A finding is "present in a run's results" when it existed and was not
/// resolved by the time the run finished. Presence is reconstructed from the
/// `finding_events` audit trail, not the current row: rows keep only the LAST
/// resolve/reopen cycle (a resolve → reopen → resolve sequence overwrites
/// `resolved_at`/`resolved_in_scan`), while every scan transition is logged as
/// an event (`resolved`, `reopened`, `verified`, `detected`). The row's
/// `resolved_at` is the fallback for findings without events. "Still reported
/// …" is the vendor-verified variant scan.rs writes when the vendor still
/// lists the installed version as affected — the engine still reports it, so
/// it stays present; any other `verified` event is a confirmed fix.
///
/// Buckets (mutually exclusive): `new` = first seen after `from` finished and
/// present in `to`; `resolved` = present in `from`, gone in `to` (resolved by
/// `to` itself or by a scan in between); `changed` = present in `to` (after
/// `from`) with a state change in the window — a status transition while
/// present in both, or a resolve → reopen cycle that brought it back;
/// `changed[]` entries carry the window's `finding_events` as the
/// what-changed evidence. Severity/score refreshes are no status transitions.
/// `counts.by_severity` counts each bucket per stored severity.
async fn project_scan_diff(State(st): State<AppState>, Path(id): Path<String>, Query(q): Query<ScanDiffQ>) -> ApiResult {
    // 404 (not a 500 from a FK violation) when the project does not exist.
    if crate::projects::get_project(&st.db, &id)?.is_none() { return Err(ApiError(StatusCode::NOT_FOUND, "project not found".into())); }
    let from = q.from.clone().ok_or_else(|| bad("missing query parameter from=<scan_id|timestamp>"))?;
    let to = q.to.clone().ok_or_else(|| bad("missing query parameter to=<scan_id|timestamp>"))?;
    let (a, b) = { let c = st.db.lock(); (resolve_diff_run(&c, &id, &from, "from")?, resolve_diff_run(&c, &id, &to, "to")?) };
    if a.id == b.id { return Err(bad("from and to must resolve to different scan runs")); }
    if a.started_at > b.started_at { return Err(bad("from must be the earlier scan run")); }
    let findings = crate::findings::list_findings(&st.db, &FindingQuery { project_id: Some(id.clone()), ..Default::default() })?;
    // All timestamps here are `db::now()` RFC3339-millis-UTC strings, so plain
    // string comparison orders them correctly.
    let a_end = a.finished_at.clone().unwrap_or_else(|| a.started_at.clone());
    let b_end = b.finished_at.clone().unwrap_or_else(|| b.started_at.clone());
    let events: std::collections::HashMap<String, Vec<(String, String, String, String)>> = {
        let c = st.db.lock();
        let mut stmt = c.prepare("SELECT e.finding_id, e.created_at, e.action, e.actor, COALESCE(e.detail, '') FROM finding_events e JOIN findings f ON f.id = e.finding_id WHERE f.project_id = ?1 ORDER BY e.created_at")?;
        let rows = stmt.query_map(rusqlite::params![id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?)))?;
        let mut map: std::collections::HashMap<String, Vec<(String, String, String, String)>> = Default::default();
        for row in rows {
            let (fid, at, action, actor, detail) = row?;
            map.entry(fid).or_default().push((at, action, actor, detail));
        }
        map
    };
    let present_at = |f: &Finding, end: &str| -> bool {
        if f.first_seen.as_str() > end { return false; }
        match events.get(f.id.as_str()) {
            None => f.resolved_at.as_deref().map_or(true, |r| r > end),
            Some(evs) => {
                let mut present = true;
                for (at, action, _, detail) in evs {
                    if at.as_str() > end { break; }
                    match action.as_str() {
                        "resolved" => present = false,
                        "reopened" | "detected" => present = true,
                        "verified" => present = detail.starts_with("Still reported"),
                        _ => {} // ignored/unignored/status/priority/… never change scan presence
                    }
                }
                present
            }
        }
    };
    let mut new: Vec<&Finding> = Vec::new();
    let mut resolved: Vec<&Finding> = Vec::new();
    let mut changed: Vec<&Finding> = Vec::new();
    let mut unchanged = 0i64;
    for f in &findings {
        let was = present_at(f, &a_end);
        let is = present_at(f, &b_end);
        if is && f.first_seen.as_str() > a_end.as_str() { new.push(f); }
        else if was && !is { resolved.push(f); }
        else if is && (!was || (f.status_changed_at.as_str() > a_end.as_str() && f.status_changed_at.as_str() <= b_end.as_str())) { changed.push(f); }
        else if was && is { unchanged += 1; }
        // absent in both runs' results → not part of this diff
    }
    let changed_out: Vec<Value> = changed.iter().map(|f| {
        let evs: Vec<Value> = events.get(f.id.as_str()).map(|list| list.iter()
            .filter(|(at, _, _, _)| at.as_str() > a_end.as_str() && at.as_str() <= b_end.as_str())
            .map(|(at, action, actor, detail)| json!({"action": action, "actor": actor, "detail": if detail.is_empty() { Value::Null } else { Value::String(detail.clone()) }, "created_at": at}))
            .collect()).unwrap_or_default();
        json!({"finding": f, "status_changed_at": f.status_changed_at, "events": evs})
    }).collect();
    let counts = |list: &[&Finding]| {
        let mut m = std::collections::HashMap::new();
        for f in list { *m.entry(f.severity.clone()).or_insert(0i64) += 1; }
        m
    };
    let (new_by_sev, resolved_by_sev, changed_by_sev) = (counts(&new), counts(&resolved), counts(&changed));
    let by_severity: Value = Value::Object(SEVERITIES.iter().map(|sev| {
        let key = sev.to_string();
        (key.clone(), json!({"new": new_by_sev.get(&key).copied().unwrap_or(0), "resolved": resolved_by_sev.get(&key).copied().unwrap_or(0), "changed": changed_by_sev.get(&key).copied().unwrap_or(0)}))
    }).collect());
    ok(json!({
        "project_id": id,
        "runs": {"from": a, "to": b},
        "new": new,
        "resolved": resolved,
        "changed": changed_out,
        "counts": {"new": new.len(), "resolved": resolved.len(), "changed": changed.len(), "unchanged": unchanged, "by_severity": by_severity},
    }))
}

/// GET /api/projects/{id}/audit-verify
///
/// P1.7 tamper-evidence: recompute the per-finding hash chain over the
/// project's `finding_events` and report the first broken link. Events
/// without a hash — the legacy prefix written before P1.7 and engine events
/// written directly by scan.rs — are outside the chain and pass unchecked
/// (see `findings::verify_event_chain` for the exact contract).
async fn project_audit_verify(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    // 404 (not an empty result) when the project does not exist.
    if crate::projects::get_project(&st.db, &id)?.is_none() { return Err(ApiError(StatusCode::NOT_FOUND, "project not found".into())); }
    let v = crate::findings::verify_event_chain(&st.db, Some(&id))?;
    // F4 (Ben): total_events/unchained make the scope visible — a green
    // `checked: 0` now says how many events exist and how many sit outside
    // the chain, so scripts see that nothing was verified rather than
    // reading `ok` into empty space. `ok` semantics unchanged.
    ok(json!({"ok": v.ok, "checked": v.checked, "broken_at": v.broken_at, "total_events": v.total_events, "unchained": v.unchained}))
}

/// Resolve one diff endpoint: an exact scan id of this project wins,
/// otherwise the value is an ISO timestamp and the latest finished run that
/// started at or before it is used. Anything else is a 400.
fn resolve_diff_run(c: &rusqlite::Connection, project_id: &str, value: &str, which: &str) -> Result<ScanRun, ApiError> {
    const SELECT: &str = "SELECT r.id, r.project_id, p.name, r.status, r.trigger, r.engines, r.components, r.findings_total, r.findings_new, r.resolved_now, r.verified_now, r.reopened, r.error, r.started_at, r.finished_at, r.duration_ms FROM scan_runs r JOIN projects p ON p.id = r.project_id";
    match c.query_row(&format!("{SELECT} WHERE r.project_id = ?1 AND r.id = ?2"), rusqlite::params![project_id, value], scan_from_row).optional() {
        Ok(Some(run)) => {
            if run.finished_at.is_none() { return Err(bad(format!("{which} scan {value} has not finished yet"))); }
            return Ok(run);
        }
        Ok(None) => {}
        Err(e) => return Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
    let Some(ts) = crate::db::parse_dt(value) else {
        return Err(bad(format!("{which} must be a scan id of this project or an ISO timestamp, got {value:?}")));
    };
    let runs: Vec<ScanRun> = c.prepare(&format!("{SELECT} WHERE r.project_id = ?1 ORDER BY r.started_at ASC"))?.query_map(rusqlite::params![project_id], scan_from_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    let mut best: Option<ScanRun> = None;
    for run in runs {
        // A run that never finished has no completed snapshot to diff against.
        if run.finished_at.is_none() { continue; }
        match crate::db::parse_dt(&run.started_at) {
            Some(start) if start <= ts => best = Some(run),
            _ => {}
        }
    }
    best.ok_or_else(|| bad(format!("no finished scan of this project at or before {value:?} for {which}")))
}

async fn project_verification(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let findings = crate::findings::list_findings(&st.db, &crate::findings::FindingQuery { project_id: Some(id.clone()), ..Default::default() })?;
    let out: Vec<Value> = findings.iter().map(|f| json!({"finding": f, "evidence": crate::evidence::load(&st.db, &f.id)})).collect();
    ok(json!({"items": out}))
}

/// Diana#7: the CycloneDX 1.5 `analysis.justification` enumeration — the only
/// values a conformant VEX may carry. (The often-quoted
/// `vulnerable_code_not_in_execute_path` is NOT a CycloneDX value in any
/// spec version; the equivalent is `code_not_reachable`.)
pub const VEX_JUSTIFICATION_VALUES: &[&str] = &[
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
];

#[derive(Deserialize)]
struct IgnoreBody {
    vuln_id: String,
    reason: Option<String>,
    /// P2.17 governance: optional review date, plain ISO date (YYYY-MM-DD).
    #[serde(default)]
    review_by: Option<String>,
    /// P2.17 governance: optional expiry date, ISO date, must be in the future.
    #[serde(default)]
    expires_at: Option<String>,
    /// Diana#7: optional CycloneDX `analysis.justification` enum value
    /// (validated against the CycloneDX 1.5 enumeration, 400 otherwise).
    #[serde(default)]
    justification: Option<String>,
}

/// Validate one governance date of the ignore body: exactly `YYYY-MM-DD` and a
/// real calendar date. `expires_at` must additionally lie in the future —
/// an expiry in the past would be dead on arrival.
fn validate_ignore_date(value: &str, field: &str, require_future: bool) -> Result<(), ApiError> {
    let bad = |msg: String| ApiError(StatusCode::BAD_REQUEST, msg);
    if value.len() != 10 || value.as_bytes()[4] != b'-' || value.as_bytes()[7] != b'-' {
        return Err(bad(format!("{field} must be an ISO date (YYYY-MM-DD), got {value:?}")));
    }
    let date = parse_date(value)
        .map_err(|_| bad(format!("{field} must be an ISO date (YYYY-MM-DD), got {value:?}")))?;
    if require_future && date <= now_utc().date() {
        return Err(bad(format!("{field} must be a date in the future, got {value}")));
    }
    Ok(())
}

async fn project_ignore(State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<IgnoreBody>) -> ApiResult {
    // 404 (not a 500 from a FK violation) when the project does not exist.
    if crate::projects::get_project(&st.db, &id)?.is_none() { return Err(ApiError(StatusCode::NOT_FOUND, "project not found".into())); }
    // P2.17: governance dates are validated before anything is written — a
    // rejected ignore must leave ignored_vulns, findings and the event log untouched.
    if let Some(v) = &b.review_by { validate_ignore_date(v, "review_by", false)?; }
    if let Some(v) = &b.expires_at { validate_ignore_date(v, "expires_at", true)?; }
    // Diana#7: the optional CycloneDX justification is validated against the
    // CycloneDX 1.5 enumeration before anything is written — a rejected
    // ignore leaves ignored_vulns, findings and the event log untouched.
    // Blank means "not set" (stored NULL), exactly like an empty reason.
    let justification = b.justification.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(j) = justification {
        if !VEX_JUSTIFICATION_VALUES.contains(&j) {
            return Err(ApiError(StatusCode::BAD_REQUEST, format!("invalid justification {j:?}: allowed CycloneDX 1.5 values: {}", VEX_JUSTIFICATION_VALUES.join(", "))));
        }
    }
    // S17: the ignore decision becomes part of the finding's audit trail — one
    // `ignored` event per matched finding, with the reason (and the governance
    // dates when set). Everything runs in one transaction so the ignored_vulns
    // row, the finding statuses and the events cannot end up half-applied.
    let n = st.db.tx(|tx| {
        tx.execute("INSERT OR REPLACE INTO ignored_vulns (project_id, vuln_id, reason, created_at, review_by, expires_at, justification) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![id, b.vuln_id, b.reason, crate::db::now(), b.review_by, b.expires_at, justification])?;
        let mut stmt = tx.prepare("SELECT id FROM findings WHERE project_id = ?1 AND (vuln_id = ?2 OR cve_id = ?2)")?;
        let ids: Vec<String> = stmt.query_map(rusqlite::params![id, b.vuln_id], |r| r.get(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        drop(stmt);
        let n = tx.execute("UPDATE findings SET status = 'ignored', status_changed_at = ?3 WHERE project_id = ?1 AND (vuln_id = ?2 OR cve_id = ?2)", rusqlite::params![id, b.vuln_id, crate::db::now()])?;
        let reason = b.reason.as_deref().map(str::trim).filter(|r| !r.is_empty()).unwrap_or("no reason recorded");
        let mut detail = format!("Ignored by user (vuln_id: {}; reason: {})", b.vuln_id, reason);
        if let Some(rb) = &b.review_by { detail.push_str(&format!("; review by {rb}")); }
        if let Some(ea) = &b.expires_at { detail.push_str(&format!("; expires {ea}")); }
        for fid in &ids {
            crate::findings::log_event(tx, fid, "ignored", &detail, crate::findings::ACTOR_API)?;
            crate::findings::audit_for_finding(tx, fid, "ignored", crate::findings::ACTOR_API, Some(&detail))?;
        }
        Ok(n)
    })?;
    ok(json!({"ignored": n}))
}

// ---------------- sources ----------------

async fn sources(State(st): State<AppState>) -> ApiResult {
    ok(crate::engine::list_sources(&st.db)?)
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SourcePatch { enabled: Option<bool>, interval_minutes: Option<i64> }
async fn source_update(State(st): State<AppState>, Path(id): Path<String>, Json(b): Json<SourcePatch>) -> ApiResult {
    // Unknown source id → 404 instead of a silent 200 that changed nothing.
    if crate::engine::list_sources(&st.db)?.iter().all(|s| s.id != id) {
        return Err(ApiError(StatusCode::NOT_FOUND, format!("source {id} not found")));
    }
    crate::engine::update_source(&st.db, &id, b.enabled, b.interval_minutes)?;
    ok(json!({"ok": true}))
}

async fn sources_sync_all(State(st): State<AppState>) -> ApiResult {
    let eng = need_engine(&st)?;
    if crate::sources::service_paused(&st.db).unwrap_or(true) {
        return Err(ApiError(StatusCode::CONFLICT, "source sync is paused because the service is paused or its gate is unreadable".into()));
    }
    let eng2 = eng.clone();
    tokio::spawn(async move {
        let ids: Vec<String> = crate::engine::list_sources(&eng2.db).map(|v| v.into_iter().filter(|s| s.enabled).map(|s| s.id).collect()).unwrap_or_default();
        for id in ids { eng2.run_source(&id, true).await; }
    });
    ok(json!({"started": true}))
}

async fn source_sync(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult {
    let eng = need_engine(&st)?;
    // Unknown source id → 404 instead of "started: true" followed by a logged error.
    if crate::engine::list_sources(&st.db)?.iter().all(|s| s.id != id) {
        return Err(ApiError(StatusCode::NOT_FOUND, format!("source {id} not found")));
    }
    if let Err(message) = crate::sources::source_gate(&st.db, &id) {
        return Err(ApiError(StatusCode::CONFLICT, message));
    }
    // A sync that is already running must answer 409, not {"started": true}
    // while begin() silently rejects the request.
    let key = format!("source:{id}");
    if !eng.begin(&key).await {
        return Err(ApiError(StatusCode::CONFLICT, "sync already running".into()));
    }
    let eng2 = eng.clone();
    let id2 = id.clone();
    tokio::spawn(async move {
        eng2.run_source_locked(&id2).await;
        eng2.end(&key).await;
        eng2.emit("feed");
        eng2.emit("status");
    });
    ok(json!({"started": true}))
}

// ---------------- reports ----------------

async fn report_export(State(st): State<AppState>, Path((scope, format)): Path<(String, String)>, Query(q): Query<ProjQ>) -> Response {
    match crate::reports::export(&st.db, &scope, &format, q.project_id.as_deref()) {
        Ok((name, bytes, ct)) => download(&name, bytes, ct),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": format!("{e:#}")}))).into_response(),
    }
}

/// Checklist: the fix chain over HTTP — fix without prior scan, missing
/// lockfile and a double fix must all be clean, with no corrupt state.
#[cfg(test)]
mod fix_route_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use std::sync::Arc;
    use tower::ServiceExt;

    /// Local copy of the tests-module helper (that module is private).
    fn test_state(token: Option<&str>) -> AppState {
        let dir = std::env::temp_dir().join(format!("ephemora-api-fixtest-{}", crate::db::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(Db::open(&dir.join("trace.db")).unwrap());
        AppState { db, engine: None, token: token.map(|t| t.to_string()) }
    }

    async fn post_fix(app: axum::Router, id: &str, body: &str) -> (axum::http::StatusCode, Value) {
        let res = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri(format!("/api/components/{id}/fix"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let code = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// Project (with or without a real local dir), one npm component with fix
    /// versions, one open finding carrying fix_versions.
    fn seed(db: &Arc<Db>, with_lockfile: bool, with_fix: bool) -> (String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        if with_lockfile {
            std::fs::write(dir.path().join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}"#).unwrap();
        }
        let comp = seed_component_in(db, dir.path(), "lodash", "4.17.20", if with_fix { Some("4.17.21") } else { None });
        (comp, dir)
    }

    /// Register one project (local_path = `dir`) with one npm component
    /// `name` @ `version` and one open finding carrying `fixver`.
    fn seed_component_in(db: &Arc<Db>, dir: &std::path::Path, name: &str, version: &str, fixver: Option<&str>) -> String {
        let ts = crate::db::now();
        let p = crate::projects::create_project(db, &crate::projects::NewProject {
            name: "fix route project".into(),
            source_type: "local".into(),
            local_path: Some(dir.to_string_lossy().to_string()),
            ..Default::default()
        })
        .unwrap();
        let comp_id = crate::db::new_id();
        let comps = vec![Component {
            id: comp_id.clone(),
            project_id: p.id.clone(),
            name: name.into(),
            version: Some(version.into()),
            ecosystem: "npm".into(),
            ..Default::default()
        }];
        crate::projects::store_inventory(db, &p.id, None, &comps, &[], Some("test")).unwrap();
        let fixes = fixver.map(|v| format!("[\"{v}\"]")).unwrap_or_else(|| "[]".into());
        {
            let c = db.lock();
            c.execute(
                &format!("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES (?1, ?2, ?3, 'GHSA-fix-route-1', 'test', 'open', '{fixes}', ?4, ?4, ?4)"),
                rusqlite::params![crate::db::new_id(), p.id, comp_id, ts],
            )
            .unwrap();
        }
        comp_id
    }

    /// A fix for a component that was never recorded (no scan ever produced it)
    /// is a 404, never a panic or a 500.
    #[tokio::test]
    async fn fix_of_unknown_component_is_404() {
        let app = test_router(test_state(None));
        let (code, body) = post_fix(app, "no-such-component", "{}").await;
        assert_eq!(code, StatusCode::NOT_FOUND);
        assert!(body["error"].as_str().unwrap_or_default().contains("component not found"), "{body}");
    }

    /// Without a recorded fix version the route answers 400 with guidance.
    #[tokio::test]
    async fn fix_without_recorded_version_is_400() {
        let st = test_state(None);
        let (comp, _dir) = seed(&st.db, true, false);
        let app = test_router(st);
        let (code, body) = post_fix(app, &comp, "{}").await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(body["error"].as_str().unwrap_or_default().contains("No fix version is recorded"), "{body}");
    }

    /// Missing lockfile: the route stays 200, reports manual=true and an empty
    /// updated_files list, and writes nothing.
    #[tokio::test]
    async fn fix_with_missing_lockfile_reports_manual_cleanly() {
        let st = test_state(None);
        let (comp, dir) = seed(&st.db, false, true);
        let app = test_router(st);
        let (code, body) = post_fix(app, &comp, "{}").await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["manual"], json!(true));
        assert_eq!(body["updated_files"], json!([]));
        assert_eq!(body["version"], json!("4.17.21"));
        assert!(body["command"].as_str().unwrap_or_default().contains("npm install"));
        // nothing was written
        assert!(dir.path().read_dir().unwrap().next().is_none(), "no lockfile was created");
    }

    /// The same fix applied twice: the first apply rewrites the lockfile, the
    /// second is a clean no-op with unchanged file content.
    #[tokio::test]
    async fn fix_twice_is_idempotent() {
        let st = test_state(None);
        let (comp, dir) = seed(&st.db, true, true);
        let app = test_router(st);
        let (code1, body1) = post_fix(app.clone(), &comp, r#"{"apply":true}"#).await;
        assert_eq!(code1, StatusCode::OK, "{body1}");
        assert_eq!(body1["updated_files"].as_array().map(|a| a.len()), Some(1), "{body1}");
        let lockfile = dir.path().join("package-lock.json");
        let after_first = std::fs::read_to_string(&lockfile).unwrap();
        assert!(after_first.contains("4.17.21"));
        let (code2, body2) = post_fix(app, &comp, r#"{"apply":true}"#).await;
        assert_eq!(code2, StatusCode::OK, "{body2}");
        assert_eq!(body2["updated_files"], json!([]), "second fix must not rewrite");
        assert_eq!(std::fs::read_to_string(&lockfile).unwrap(), after_first, "file byte-identical after second fix");
    }

    /// M-02 apply gate: without `apply` (or with `apply: false`) the route is a
    /// pure preview — it names the lockfile that WOULD change, reports
    /// dry_run/applied accordingly, and writes nothing.
    #[tokio::test]
    async fn fix_preview_writes_nothing_and_lists_files_that_would_change() {
        let st = test_state(None);
        let (comp, dir) = seed(&st.db, true, true);
        let lockfile = dir.path().join("package-lock.json");
        let before = std::fs::read_to_string(&lockfile).unwrap();
        let app = test_router(st);
        for body in ["{}", r#"{"apply":false}"#] {
            let (code, body) = post_fix(app.clone(), &comp, body).await;
            assert_eq!(code, StatusCode::OK, "{body}");
            assert_eq!(body["applied"], json!(false), "preview must report applied=false: {body}");
            assert_eq!(body["dry_run"], json!(true), "preview must report dry_run=true: {body}");
            assert_eq!(body["version"], json!("4.17.21"));
            let files = body["updated_files"].as_array().expect("updated_files array");
            assert_eq!(files.len(), 1, "preview must name the file that would change: {body}");
            assert!(files[0].as_str().unwrap().ends_with("package-lock.json"), "{body}");
            assert_eq!(std::fs::read_to_string(&lockfile).unwrap(), before, "preview must not write the lockfile");
        }
    }

    /// B9: with several findings carrying different per-CVE fix versions, the
    /// preview targets the smallest upgrade covering EVERY finding — the
    /// highest per-finding applicable fix — never a union-min over all
    /// candidates (which would pick the stale lower branch fix).
    #[tokio::test]
    async fn fix_preview_targets_the_finding_covering_upgrade() {
        let st = test_state(None);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.19"}}}"#).unwrap();
        let comp = seed_component_in(&st.db, dir.path(), "lodash", "4.17.19", Some("4.17.21"));
        // second finding with a stale branch fix 4.17.20 (above the installed
        // 4.17.19, below the covering 4.17.21) — the union-min trap of B9
        let ts = crate::db::now();
        {
            let c = st.db.lock();
            c.execute("INSERT INTO cves (id, severity, fix_versions, created_at, updated_at) VALUES ('CVE-2026-b9test','high','[\"4.17.21\",\"4.17.20\"]',?1,?1)", rusqlite::params![ts]).unwrap();
            c.execute("INSERT INTO findings (id, project_id, component_id, cve_id, vuln_id, engine, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('f-b9-2', (SELECT project_id FROM components WHERE id = ?1), ?1, 'CVE-2026-b9test', 'GHSA-b9-2', 'test', 'open', '[\"4.17.20\"]', ?2, ?2, ?2)", rusqlite::params![comp, ts]).unwrap();
        }
        let app = test_router(st);
        let (code, body) = post_fix(app, &comp, "{}").await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["version"], json!("4.17.21"), "target must cover every finding, not the stale union-min 4.17.20: {body}");
    }

    /// Tom#5 backend: the preview reads range-based manifests and reports an
    /// explicit pin verdict — `manifest_pins_old_version` plus the pinned
    /// specs in `manifest_pins` — instead of the UI deriving the warning from
    /// `skipped` hints. A package.json next to its lockfile is exactly the
    /// case `find_manifests` filters out, so the pin read must see it.
    #[tokio::test]
    async fn fix_preview_reports_manifest_pin_of_old_version() {
        let st = test_state(None);
        let (comp, dir) = seed(&st.db, true, true); // lockfile @4.17.20, fix target 4.17.21
        // package.json pins lodash EXACTLY at the old installed version
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app","dependencies":{"lodash":"4.17.20"}}"#).unwrap();
        let app = test_router(st);
        let (code, body) = post_fix(app, &comp, "{}").await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["manifest_pins_old_version"], json!(true), "package.json pins the old version: {body}");
        let pins = body["manifest_pins"].as_array().expect("manifest_pins array");
        assert!(pins.iter().any(|p| p["spec"] == "4.17.20" && p["path"].as_str().unwrap_or("").ends_with("package.json")), "pin must name the file and spec: {body}");
    }

    /// Tom#5 backend: a range spec is NOT an exact pin (no warning), and an
    /// exact pin already at the TARGET version is not "the old version".
    #[tokio::test]
    async fn fix_preview_manifest_pin_false_for_range_or_fixed_pin() {
        let st = test_state(None);
        let (comp, dir) = seed(&st.db, true, true);
        let app = test_router(st);
        // range spec — npm would resolve within it, not pinned
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app","dependencies":{"lodash":"^4.17.20"}}"#).unwrap();
        let (code, body) = post_fix(app.clone(), &comp, "{}").await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["manifest_pins_old_version"], json!(false), "{body}");
        assert_eq!(body["manifest_pins"], json!([]), "{body}");
        // exact pin already at the target version — the manifest is fixed
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app","dependencies":{"lodash":"4.17.21"}}"#).unwrap();
        let (code, body) = post_fix(app, &comp, "{}").await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["manifest_pins_old_version"], json!(false), "{body}");
        let pins = body["manifest_pins"].as_array().expect("manifest_pins array");
        assert!(pins.iter().any(|p| p["spec"] == "4.17.21"), "the pin is still reported, just not as the old one: {body}");
    }

    /// Tom#5 backend parsing units: cargo's only exact-pin syntax is "=x"
    /// (a plain "x" is a caret range), pypi's PEP 621 exact pin is "name==x".
    #[test]
    fn manifest_pin_parsing_cargo_and_pypi() {
        let cargo = "[package]\nname = \"app\"\n\n[dependencies]\nserde = \"1.0\"\nlodash = \"=4.17.20\"\n";
        assert_eq!(manifest_pin_spec("cargo", "cargo.toml", cargo, "lodash").as_deref(), Some("=4.17.20"));
        assert_eq!(manifest_pin_spec("cargo", "cargo.toml", cargo, "serde"), None, "a plain cargo spec is a caret range, not an exact pin");
        let pypi = "[project]\ndependencies = [\"requests>=2.0\", \"lodash==4.17.20\"]\n";
        assert_eq!(manifest_pin_spec("pypi", "pyproject.toml", pypi, "lodash").as_deref(), Some("==4.17.20"));
        assert_eq!(manifest_pin_spec("pypi", "pyproject.toml", pypi, "requests"), None);
        // npm: plain semver is an exact pin, ranges are not
        let npm = r#"{"dependencies":{"lodash":"4.17.20","other":"^1.0.0"}}"#;
        assert_eq!(manifest_pin_spec("npm", "package.json", npm, "lodash").as_deref(), Some("4.17.20"));
        assert_eq!(manifest_pin_spec("npm", "package.json", npm, "other"), None);
    }

    /// B9: preview manual hints are scoped to the component's ecosystem — a
    /// Cargo.toml next to an npm component produces no hint. `--apply` (the
    /// apply gate) keeps the raw, unfiltered hints (unchanged behaviour).
    #[tokio::test]
    async fn fix_preview_hints_stay_within_the_component_ecosystem() {
        let st = test_state(None);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.20"}}}"#).unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"app\"\nversion = \"0.1.0\"\n").unwrap();
        let comp = seed_component_in(&st.db, dir.path(), "lodash", "4.17.20", Some("4.17.21"));
        let app = test_router(st);
        let (code, body) = post_fix(app.clone(), &comp, "{}").await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let skipped = body["skipped"].as_array().cloned().unwrap_or_default();
        assert!(!skipped.iter().any(|s| s.as_str().unwrap_or_default().contains("Cargo.toml")), "no cargo hint for an npm finding: {skipped:?}");
        let files = body["updated_files"].as_array().expect("updated_files array");
        assert_eq!(files.len(), 1, "only the lockfile that pins the component: {body}");
        // apply keeps the raw hints for the same tree (unchanged behaviour)
        let (code, body) = post_fix(app, &comp, r#"{"apply":true}"#).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        let skipped = body["skipped"].as_array().cloned().unwrap_or_default();
        assert!(skipped.iter().any(|s| s.as_str().unwrap_or_default().contains("Cargo.toml")), "apply keeps the raw cargo hint: {skipped:?}");
    }

    /// M-02: `apply: true` is the only way the route writes — the lockfile is
    /// rewritten in place and the response reports the applied state.
    #[tokio::test]
    async fn fix_apply_true_writes_the_lockfile() {
        let st = test_state(None);
        let (comp, dir) = seed(&st.db, true, true);
        let lockfile = dir.path().join("package-lock.json");
        let app = test_router(st);
        let (code, body) = post_fix(app, &comp, r#"{"apply":true}"#).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["applied"], json!(true));
        assert_eq!(body["dry_run"], json!(false));
        assert_eq!(body["updated_files"].as_array().map(|a| a.len()), Some(1), "{body}");
        let after = std::fs::read_to_string(&lockfile).unwrap();
        assert!(after.contains("4.17.21"), "apply must write the fixed version: {after}");
        assert!(!after.contains("4.17.20"));
    }

    /// M-02 version validation: a client-supplied version must be a semantic
    /// version and a real upgrade — downgrades and free strings are 400s and
    /// never touch the lockfile.
    #[tokio::test]
    async fn fix_rejects_downgrades_and_non_semver_versions() {
        let st = test_state(None);
        let (comp, dir) = seed(&st.db, true, true);
        let lockfile = dir.path().join("package-lock.json");
        let before = std::fs::read_to_string(&lockfile).unwrap();
        let app = test_router(st);
        for (payload, expect) in [
            (r#"{"version":"4.17.19","apply":true}"#, "downgrade"),
            (r#"{"version":"0.0.0-not-from-advisory","apply":true}"#, "downgrade"), // valid semver, but older than installed
            (r#"{"version":"not-a-version","apply":true}"#, "semantic version"),
            (r#"{"version":"latest","apply":true}"#, "semantic version"),
            (r#"{"version":"1.2.3; rm -rf /","apply":true}"#, "semantic version"),
            (r#"{"version":" 4.17.21 ","apply":true}"#, "semantic version"),
        ] {
            let (code, body) = post_fix(app.clone(), &comp, payload).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "{payload} must be rejected: {body}");
            let msg = body["error"].as_str().unwrap_or_default();
            assert!(msg.contains(expect), "{payload}: expected {expect:?} in {msg:?}");
        }
        assert_eq!(std::fs::read_to_string(&lockfile).unwrap(), before, "rejected versions must never touch the lockfile");
        // a real upgrade supplied by the client is still honored on apply
        let (code, body) = post_fix(app, &comp, r#"{"version":"4.17.21","apply":true}"#).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert!(std::fs::read_to_string(&lockfile).unwrap().contains("4.17.21"));
    }

    #[tokio::test]
    async fn fix_automatic_target_ignores_resolved_and_ignored_findings() {
        let st = test_state(None);
        let (comp, _dir) = seed(&st.db, true, true);
        let ts = crate::db::now();
        {
            let c = st.db.lock();
            for (id, status, fix) in [("resolved-high", "resolved", "9.9.9"), ("ignored-high", "ignored", "8.8.8")] {
                c.execute(
                    "INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES (?1,(SELECT project_id FROM components WHERE id=?2),?2,?3,'test',?4,?5,?6,?6,?6)",
                    rusqlite::params![id, comp, format!("GHSA-{id}"), status, fix, ts],
                ).unwrap();
            }
        }
        let app = test_router(st);
        let (code, body) = post_fix(app, &comp, "{}").await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["version"], json!("4.17.21"), "closed findings must not raise or redirect the automatic target: {body}");
    }

    #[tokio::test]
    async fn fix_active_finding_without_usable_fix_blocks_target() {
        let st = test_state(None);
        let (comp, _dir) = seed(&st.db, true, true);
        let ts = crate::db::now();
        {
            let c = st.db.lock();
            c.execute("UPDATE findings SET fix_versions='[]' WHERE component_id=?1", rusqlite::params![comp]).unwrap();
            c.execute(
                "INSERT INTO findings (id, project_id, component_id, vuln_id, engine, status, fix_versions, first_seen, last_seen, status_changed_at) VALUES ('resolved-fix',(SELECT project_id FROM components WHERE id=?1),?1,'GHSA-resolved-fix','test','resolved','[\"4.17.21\"]',?2,?2,?2)",
                rusqlite::params![comp, ts],
            ).unwrap();
        }
        let app = test_router(st);
        let (code, body) = post_fix(app, &comp, "{}").await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "an active finding without a fix must not be silently dropped: {body}");
        assert!(body["error"].as_str().unwrap_or_default().contains("No fix version is recorded"));
    }

    #[tokio::test]
    async fn fix_rejects_external_multiline_and_option_targets_in_automatic_branch() {
        let st = test_state(None);
        let (comp, dir) = seed(&st.db, true, true);
        let lockfile = dir.path().join("package-lock.json");
        let before = std::fs::read_to_string(&lockfile).unwrap();
        let malicious = vec!["4.17.21\ninjected==1", "--index-url=https://evil.example"];
        {
            let c = st.db.lock();
            c.execute(
                "UPDATE findings SET fix_versions = ?1 WHERE component_id = ?2",
                rusqlite::params![serde_json::to_string(&malicious).unwrap(), comp.clone()],
            ).unwrap();
        }
        let app = test_router(st);
        let (code, body) = post_fix(app, &comp, r#"{"apply":true}"#).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "external targets must not be auto-applied: {body}");
        assert_eq!(std::fs::read_to_string(&lockfile).unwrap(), before);
    }

    /// M-01 regression (audit repro): a project containing a symlink to a
    /// directory outside the project folder — whose lockfile pins another
    /// package — must not get that outside lockfile written, even on apply.
    #[tokio::test]
    #[cfg(unix)]
    async fn fix_never_reaches_outside_project_via_symlink() {
        let outside = tempfile::tempdir().unwrap();
        let outside_lock = outside.path().join("package-lock.json");
        const OUTSIDE_BEFORE: &str = r#"{"name":"outside","lockfileVersion":3,"packages":{"node_modules/left-pad":{"version":"1.3.0"}}}"#;
        std::fs::write(&outside_lock, OUTSIDE_BEFORE).unwrap();

        let st = test_state(None);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package-lock.json"), r#"{"name":"app","lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}"#).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        // the component only reachable through the symlink, as the old walk
        // would have inventoried it
        let comp = seed_component_in(&st.db, dir.path(), "left-pad", "1.3.0", Some("1.3.1"));
        let app = test_router(st);
        let (code, body) = post_fix(app, &comp, r#"{"apply":true}"#).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["updated_files"], json!([]), "the outside lockfile must not be rewritten: {body}");
        assert_eq!(std::fs::read_to_string(&outside_lock).unwrap(), OUTSIDE_BEFORE, "the lockfile outside the project folder must be byte-identical");
        // the project's own lockfile is equally untouched (left-pad is not in it)
        assert!(std::fs::read_to_string(dir.path().join("package-lock.json")).unwrap().contains("4.17.20"));
    }
}

/// Checklist: POST /api/sources/{id}/sync must answer 409 while a sync for the
/// same source is already running (never {"started": true} when begin() refused).
#[cfg(test)]
mod sync_route_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_state_with_engine(token: Option<&str>) -> (AppState, Arc<crate::engine::Engine>) {
        let dir = std::env::temp_dir().join(format!("ephemora-api-synctest-{}", crate::db::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(Db::open(&dir.join("trace.db")).unwrap());
        let eng = Arc::new(crate::engine::Engine::new(db.clone()).unwrap());
        (AppState { db, engine: Some(eng.as_ref().clone()), token: token.map(|t| t.to_string()) }, eng)
    }

    fn post_sync(id: &str) -> axum::http::Request<axum::body::Body> {
        HttpRequest::builder()
            .method("POST")
            .uri(format!("/api/sources/{id}/sync"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn source_sync_409_when_running_404_when_unknown_200_when_free() {
        let (st, eng) = test_state_with_engine(None); // auth is covered by its own tests
        // A source whose sync fails fast (connection refused on port 1, no network wait).
        {
            let c = st.db.lock();
            c.execute(
                "INSERT OR IGNORE INTO sources (id, name, url) VALUES ('sync-test', 'Sync Test', 'http://127.0.0.1:1/feed.xml')",
                [],
            )
            .unwrap();
        }
        let app = test_router(st);

        // Unknown source id -> 404 instead of {"started": true} + logged error.
        let res = app.clone().oneshot(post_sync("does-not-exist")).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        // Occupy the running flag manually -> handler must answer 409 with an error body.
        assert!(eng.begin("source:sync-test").await, "flag must be free before we occupy it");
        let res = app.clone().oneshot(post_sync("sync-test")).await.unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        assert!(body["error"].as_str().unwrap_or_default().contains("sync already running"), "{body}");
        eng.end("source:sync-test").await;

        // Flag free again -> the sync is accepted.
        let res = app.oneshot(post_sync("sync-test")).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        // Let the spawned (fast-failing) sync finish so end() runs before the test process ends.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(!eng.active_tasks().await.iter().any(|k| k == "source:sync-test"), "flag must be released after the sync");
    }
}

/// Checklist: POST /api/ai/test must never forward the stored `ai_api_key`
/// (only a key from the request body) and must gate the target URL
/// (https anywhere; plain http only on loopback unless `ai_enabled`) — M-03.
#[cfg(test)]
mod ai_test_route_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use std::sync::Arc;
    use tower::ServiceExt;

    fn test_state(token: Option<&str>) -> AppState {
        let dir = std::env::temp_dir().join(format!("ephemora-api-aitest-{}", crate::db::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(Db::open(&dir.join("trace.db")).unwrap());
        AppState { db, engine: None, token: token.map(|t| t.to_string()) }
    }

    async fn post_ai_test(app: axum::Router, body: &str) -> (axum::http::StatusCode, Value) {
        let res = app
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/ai/test")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let code = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    /// The target gate in isolation: https everywhere, plain http only on
    /// loopback (127.0.0.1 / localhost / ::1) without the separate
    /// `ai_allow_remote_http` opt-in; other schemes are never allowed.
    #[test]
    fn ai_test_target_gate_allows_https_and_loopback_http_only() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db")).unwrap();
        assert!(ai_test_target_allowed(&db, "https://api.openai.com/v1").is_ok(), "https must be testable without ai_enabled (cloud presets)");
        assert!(ai_test_target_allowed(&db, "http://127.0.0.1:11434/v1").is_ok(), "loopback http (Ollama default) must be testable");
        assert!(ai_test_target_allowed(&db, "http://LOCALHOST:1234/v1").is_ok(), "localhost is loopback, case-insensitive");
        assert!(ai_test_target_allowed(&db, "http://[::1]:8080/v1").is_ok(), "::1 is loopback");
        assert!(ai_test_target_allowed(&db, "http://203.0.113.7:8080/v1").is_err(), "remote plain http must be refused without ai_enabled");
        assert!(ai_test_target_allowed(&db, "http://intranet.example/v1").is_err(), "remote plain http must be refused without ai_enabled");
        assert!(ai_test_target_allowed(&db, "file:///etc/passwd").is_err(), "non-http(s) schemes must be refused");
        assert!(ai_test_target_allowed(&db, "ftp://host").is_err(), "non-http(s) schemes must be refused");
        assert!(ai_test_target_allowed(&db, "not a url at all").is_err(), "garbage must be refused");
        db.set_setting("ai_enabled", &json!(true)).unwrap();
        assert!(ai_test_target_allowed(&db, "http://203.0.113.7:8080/v1").is_err(), "ai_enabled alone must not unlock remote http");
        db.set_setting("ai_allow_remote_http", &json!(true)).unwrap();
        assert!(ai_test_target_allowed(&db, "http://203.0.113.7:8080/v1").is_ok(), "the separate explicit opt-in unlocks remote http");
        db.set_setting("ai_allow_remote_http", &json!("true")).unwrap();
        assert!(ai_test_target_allowed(&db, "http://203.0.113.7:8080/v1").is_err(), "a string is not a security opt-in");
        assert!(ai_test_target_allowed(&db, "ftp://host").is_err(), "remote HTTP opt-in must not unlock non-http(s) schemes");
    }

    /// A tiny one-shot HTTP listener that captures the Authorization header of
    /// the first request it receives and answers with a minimal /models list.
    fn capture_listener() -> (u16, Arc<std::sync::Mutex<Option<String>>>, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
        let captured2 = captured.clone();
        let handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            // read until the end of the request headers (no request body expected)
            loop {
                let n = sock.read(&mut chunk).unwrap_or(0);
                if n == 0 { break; }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 64 * 1024 { break; }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            let auth = req.lines().find(|l| l.to_ascii_lowercase().starts_with("authorization:")).map(|l| l.trim().to_string());
            *captured2.lock().unwrap() = auth;
            let body = br#"{"data":[{"id":"test-model"}]}"#;
            let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes());
            let _ = sock.write_all(body);
        });
        (port, captured, handle)
    }

    /// M-03 core regression: with a STORED `ai_api_key` in the settings, the
    /// probe must send only the key supplied in the request body — the stored
    /// one must never leave the machine via /ai/test.
    #[tokio::test]
    async fn ai_test_sends_only_the_body_supplied_key_never_the_stored_one() {
        let st = test_state(None);
        st.db.set_setting("ai_api_key", &json!("stored-secret-9876")).unwrap();
        let (port, captured, server) = capture_listener();
        let app = test_router(st);
        let (code, body) = post_ai_test(app, &format!(r#"{{"base_url":"http://127.0.0.1:{port}/v1","api_key":"body-supplied-key"}}"#)).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], json!(true), "the loopback http probe must be allowed without ai_enabled: {body}");
        assert_eq!(body["models"], json!(["test-model"]), "{body}");
        server.join().unwrap();
        let auth = captured.lock().unwrap().clone().expect("the probe must have sent a request");
        assert_eq!(auth.to_ascii_lowercase(), "authorization: bearer body-supplied-key", "only the body-supplied key may be sent as Bearer");
        assert!(!auth.contains("stored-secret"), "the stored ai_api_key must never be sent: {auth}");
    }

    /// M-03: without the separate remote-HTTP opt-in the test refuses
    /// non-loopback plain HTTP targets, even when `ai_enabled` is true.
    #[tokio::test]
    async fn ai_test_refuses_remote_plain_http_without_remote_http_opt_in() {
        let st = test_state(None);
        st.db.set_setting("ai_enabled", &json!(true)).unwrap();
        st.db.set_setting("ai_api_key", &json!("stored-secret-9876")).unwrap();
        let app = test_router(st);
        for target in ["http://203.0.113.7:8080/v1", "http://intranet.example/v1", "file:///etc/passwd"] {
            let (code, body) = post_ai_test(app.clone(), &format!(r#"{{"base_url":"{target}"}}"#)).await;
            assert_eq!(code, StatusCode::BAD_REQUEST, "{target} must be refused: {body}");
            let msg = body["error"].as_str().unwrap_or_default();
            assert!(msg.contains("refused"), "{target}: clear refusal expected, got {msg:?}");
        }
        // the advise path keeps its 400-without-ai_enabled behaviour (covered in
        // ai_advise_without_configuration_is_400_with_clear_text) — this route's
        // gate must not have changed that.
    }

    /// M-03: with the separate explicit remote-HTTP opt-in a remote plain HTTP
    /// target may be probed, and a stored key still never rides along.
    #[tokio::test]
    async fn ai_test_allows_remote_http_with_separate_opt_in_and_never_sends_stored_key() {
        let st = test_state(None);
        st.db.set_setting("ai_enabled", &json!(true)).unwrap();
        st.db.set_setting("ai_allow_remote_http", &json!(true)).unwrap();
        st.db.set_setting("ai_api_key", &json!("stored-secret-9876")).unwrap();
        let (port, captured, server) = capture_listener();
        let app = test_router(st);
        let (code, body) = post_ai_test(app, &format!(r#"{{"base_url":"http://127.0.0.1:{port}/v1","api_key":"typed-key"}}"#)).await;
        assert_eq!(code, StatusCode::OK, "{body}");
        assert_eq!(body["ok"], json!(true), "{body}");
        server.join().unwrap();
        let auth = captured.lock().unwrap().clone().unwrap_or_default();
        assert_eq!(auth.to_ascii_lowercase(), "authorization: bearer typed-key");
        assert!(!auth.contains("stored-secret"));
    }
}

/// API-contract regression tests (B15 / B14 / B11), written against the
/// documented contract in docs/API.md. The bug-shaped assertions failed
/// before the fix and pin the fixed behaviour afterwards; the guard tests
/// (resource 404 shape, scanned-project SBOM, trigger-less scan) existed
/// correctly before and must stay green.
#[cfg(test)]
mod contract_route_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request as HttpRequest;
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn body_json(res: axum::response::Response) -> Value {
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    fn get(uri: &str) -> HttpRequest<Body> {
        HttpRequest::builder().uri(uri).body(Body::empty()).unwrap()
    }

    fn post(uri: &str) -> HttpRequest<Body> {
        HttpRequest::builder().method("POST").uri(uri).body(Body::empty()).unwrap()
    }

    fn new_project(db: &Arc<Db>, name: &str) -> Project {
        crate::projects::create_project(db, &crate::projects::NewProject {
            name: name.into(),
            source_type: "local".into(),
            ..Default::default()
        })
        .unwrap()
    }

    fn test_state(token: Option<&str>) -> AppState {
        let dir = std::env::temp_dir().join(format!("ephemora-api-contract-base-{}", crate::db::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(Db::open(&dir.join("trace.db")).unwrap());
        AppState { db, engine: None, token: token.map(|t| t.to_string()) }
    }

    // ---------------- B15: unknown API paths speak the error contract ----------------

    /// B15: GET /api/doesnotexist answered 404 with an EMPTY body (axum's
    /// default). docs/API.md promises non-2xx with {"error": "message"} —
    /// path 404s must match the resource 404s.
    #[tokio::test]
    async fn unknown_api_path_returns_json_404() {
        let app = test_router(test_state(None));
        let res = app.oneshot(get("/api/doesnotexist")).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let body = body_json(res).await;
        assert_eq!(body["error"], json!("unknown API path"), "path 404 must carry the documented error body, got {body}");
    }

    /// B15: a deep unknown path below a routed prefix behaves the same.
    #[tokio::test]
    async fn unknown_api_path_below_prefix_returns_json_404() {
        let app = test_router(test_state(None));
        let res = app.oneshot(get("/api/feed/xyz/read/more")).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let body = body_json(res).await;
        assert!(body["error"].is_string(), "error body expected, got {body}");
    }

    /// Guard: resource 404s already used ApiError — the shared shape stays.
    #[tokio::test]
    async fn resource_404_unknown_project_keeps_json_shape() {
        let app = test_router(test_state(None));
        let res = app.oneshot(get("/api/projects/does-not-exist")).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        let body = body_json(res).await;
        assert_eq!(body["error"], json!("project not found"), "{body}");
    }

    // ---------------- B14: SBOM of a never-scanned project ----------------

    /// B14: GET /api/projects/{id}/sbom answered 200 with an empty BOM for a
    /// project that has never been scanned. The docs promise "the last scan" —
    /// without a recorded scan the route must answer 404 {"error": …}.
    #[tokio::test]
    async fn sbom_of_never_scanned_project_is_404() {
        let st = test_state(None);
        let p = new_project(&st.db, "Never scanned");
        let app = test_router(st);
        let res = app.oneshot(get(&format!("/api/projects/{}/sbom", p.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "no recorded scan yet");
        let body = body_json(res).await;
        assert_eq!(body["error"], json!("no scan recorded yet"), "{body}");
    }

    /// Guard: once a scan recorded an SBOM, every format keeps answering 200.
    #[tokio::test]
    async fn sbom_after_recorded_scan_is_200() {
        let st = test_state(None);
        let p = new_project(&st.db, "Scanned once");
        let comps = vec![Component {
            id: crate::db::new_id(),
            project_id: p.id.clone(),
            name: "left-pad".into(),
            version: Some("1.3.0".into()),
            ecosystem: "npm".into(),
            ..Default::default()
        }];
        crate::projects::store_inventory(&st.db, &p.id, Some("{\"bomFormat\":\"CycloneDX\",\"components\":[]}"), &comps, &[], Some("test")).unwrap();
        for fmt in ["", "?format=cyclonedx", "?format=spdx", "?format=raw"] {
            let app = test_router(st.clone());
            let res = app.oneshot(get(&format!("/api/projects/{}/sbom{fmt}", p.id))).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "format {fmt:?} must still serve after a recorded scan");
        }
    }

    // ---------------- P2.14: scan diff ----------------

    /// Seed two finished runs and findings around their windows: f1 unchanged
    /// (row fallback), f2 resolved in between (row fallback), f3 new in
    /// between, f4 vendor-verified during run B ("Still reported" → present,
    /// changed), f5 already resolved by run A itself (must NOT count as
    /// resolved), f6 resolved by run B per event log, f7 resolved and
    /// reopened inside the window (resolve → reopen → changed), plus the
    /// severity counts and the event evidence for the changed findings.
    fn seed_scan_diff(db: &Arc<Db>) -> (Project, String, String) {
        let p = new_project(db, "Diff target");
        let comps = vec![
            Component { id: "comp-vite".into(), project_id: p.id.clone(), name: "vite".into(), version: Some("5.4.21".into()), ecosystem: "npm".into(), ..Default::default() },
            Component { id: "comp-clean".into(), project_id: p.id.clone(), name: "clean".into(), version: Some("1.0.0".into()), ecosystem: "npm".into(), ..Default::default() },
        ];
        crate::projects::store_inventory(db, &p.id, Some("{\"bomFormat\":\"CycloneDX\",\"components\":[]}"), &comps, &[], Some("test")).unwrap();
        let run = |id: &str, started: &str, finished: &str| {
            let c = db.lock();
            c.execute("INSERT INTO scan_runs (id, project_id, status, trigger, engines, components, findings_total, findings_new, resolved_now, verified_now, reopened, started_at, finished_at) VALUES (?1,?2,'ok','manual','[]',2,2,0,0,0,0,?3,?4)",
                rusqlite::params![id, p.id, started, finished]).unwrap();
        };
        run("run-a", "2026-12-17T10:00:00.000Z", "2026-12-17T10:01:00.000Z");
        run("run-b", "2026-12-17T11:00:00.000Z", "2026-12-17T11:01:00.000Z");
        let finding = |id: &str, vuln: &str, sev: &str, status: &str, first: &str, changed_at: &str, resolved: Option<&str>| {
            let c = db.lock();
            c.execute("INSERT INTO findings (id, project_id, component_id, vuln_id, engine, severity, status, first_seen, last_seen, status_changed_at, resolved_at, verified_at, verified_in_scan) VALUES (?1,?2,'comp-vite',?3,'osv-scanner',?4,?5,?6,?7,?8,?9,?10,?11)",
                rusqlite::params![id, p.id, vuln, sev, status, first, changed_at, changed_at, resolved, if status == "verified" { Some(changed_at) } else { None }, if status == "verified" { Some("run-b") } else { None }]).unwrap();
        };
        let event = |fid: &str, action: &str, detail: &str, at: &str| {
            let c = db.lock();
            c.execute("INSERT INTO finding_events (finding_id, action, detail, actor, created_at) VALUES (?1, ?2, ?3, 'engine', ?4)",
                rusqlite::params![fid, action, detail, at]).unwrap();
        };
        finding("f1", "GHSA-unchanged", "low", "open", "2026-12-17T09:00:00.000Z", "2026-12-17T09:00:00.000Z", None);
        finding("f2", "GHSA-resolved", "high", "resolved", "2026-12-17T09:00:00.000Z", "2026-12-17T10:30:00.000Z", Some("2026-12-17T10:30:00.000Z"));
        finding("f3", "GHSA-new", "critical", "open", "2026-12-17T10:30:00.000Z", "2026-12-17T10:30:00.000Z", None);
        // vendor-verified (scan.rs "Still reported …"): still present, state changed
        finding("f4", "GHSA-verified", "medium", "verified", "2026-12-17T09:00:00.000Z", "2026-12-17T11:00:30.000Z", None);
        event("f4", "verified", "Still reported as high by osv-scanner — the vendor does not treat the installed version as fixed. Status set to verified (vendor states affected).", "2026-12-17T11:00:30.000Z");
        // resolved DURING run A: already gone in A's results — neither new,
        // nor resolved between A and B, nor unchanged.
        finding("f5", "GHSA-gone", "high", "resolved", "2026-12-17T09:00:00.000Z", "2026-12-17T10:00:30.000Z", Some("2026-12-17T10:00:30.000Z"));
        // resolved by run B per the event log (the row alone would lie)
        finding("f6", "GHSA-event-resolved", "high", "resolved", "2026-12-17T09:00:00.000Z", "2026-12-17T11:00:45.000Z", Some("2026-12-17T11:00:45.000Z"));
        event("f6", "resolved", "No longer reported by osv-scanner after rescan · installed Some(\"7.29.17\") satisfies fix 7.29.17", "2026-12-17T11:00:45.000Z");
        // resolve → reopen inside the window: back in B's results → changed
        finding("f7", "GHSA-reopened", "medium", "open", "2026-12-17T09:00:00.000Z", "2026-12-17T10:45:00.000Z", None);
        event("f7", "resolved", "No longer reported by osv-scanner after rescan. No recorded fix version is satisfied by installed version Some(\"5.4.21\").", "2026-12-17T10:30:00.000Z");
        event("f7", "reopened", "Still present in scan by osv-scanner", "2026-12-17T10:45:00.000Z");
        (p, "run-a".into(), "run-b".into())
    }

    #[tokio::test]
    async fn scan_diff_buckets_new_resolved_changed_with_severity_counts() {
        let st = test_state(None);
        let (p, a, b) = seed_scan_diff(&st.db);
        let app = test_router(st);
        let res = app.oneshot(get(&format!("/api/projects/{}/scan-diff?from={a}&to={b}", p.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["runs"]["from"]["id"], json!("run-a"));
        assert_eq!(body["runs"]["to"]["id"], json!("run-b"));
        let ids = |key: &str| {
            let mut v: Vec<String> = body[key].as_array().unwrap().iter().map(|f| f.get("finding").unwrap_or(f)["id"].as_str().unwrap().to_string()).collect();
            v.sort();
            v
        };
        assert_eq!(ids("new"), vec!["f3"], "first seen after run A → new");
        assert_eq!(ids("resolved"), vec!["f2", "f6"], "present in A, gone in B (row fallback and event log)");
        assert_eq!(ids("changed"), vec!["f4", "f7"], "vendor-verified while present, and the resolve → reopen cycle");
        let by_vuln = |key: &str, vuln: &str| body[key].as_array().unwrap().iter().find(|f| f.get("finding").unwrap_or(f)["vuln_id"] == json!(vuln)).unwrap().clone();
        let f4 = by_vuln("changed", "GHSA-verified");
        assert_eq!(f4["finding"]["status"], json!("verified"));
        assert_eq!(f4["events"].as_array().unwrap().len(), 1, "the window's finding_events come along as evidence");
        assert_eq!(f4["events"][0]["action"], json!("verified"));
        let f7 = by_vuln("changed", "GHSA-reopened");
        let actions: Vec<&str> = f7["events"].as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
        assert_eq!(actions, vec!["resolved", "reopened"], "the whole cycle is the what-changed evidence");
        // f5 (resolved by run A itself) must appear nowhere
        for key in ["new", "resolved", "changed"] {
            assert!(!ids(key).contains(&"f5".to_string()), "f5 must not be in {key}");
        }
        let counts = &body["counts"];
        assert_eq!(counts["new"], json!(1));
        assert_eq!(counts["resolved"], json!(2));
        assert_eq!(counts["changed"], json!(2));
        assert_eq!(counts["unchanged"], json!(1), "only f1 stays unchanged");
        assert_eq!(counts["by_severity"]["critical"]["new"], json!(1));
        assert_eq!(counts["by_severity"]["high"]["resolved"], json!(2));
        assert_eq!(counts["by_severity"]["medium"]["changed"], json!(2));
        assert_eq!(counts["by_severity"]["low"]["new"], json!(0));
    }

    /// Endpoints accept ISO timestamps (the finished run started at or before
    /// it) and reject bad input with the documented error contract.
    #[tokio::test]
    async fn scan_diff_accepts_timestamps_and_validates_input() {
        let st = test_state(None);
        let (p, a, _b) = seed_scan_diff(&st.db);
        let app = test_router(st);
        // timestamp after run-b started → resolves to run-b
        let res = app.oneshot(get(&format!("/api/projects/{}/scan-diff?from={a}&to=2026-12-17T11:30:00Z", p.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["runs"]["to"]["id"], json!("run-b"), "timestamp resolves to the latest finished run at or before it");
        // timestamp before any run → 400, not a silent empty diff
        let st2 = test_state(None);
        let (p2, _a2, _b2) = seed_scan_diff(&st2.db);
        let app = test_router(st2);
        let res = app.oneshot(get(&format!("/api/projects/{}/scan-diff?from=2026-01-01T00:00:00Z&to=2026-12-17T11:30:00Z", p2.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        assert!(body_json(res).await["error"].is_string());
        // garbage endpoint value
        let st3 = test_state(None);
        let (p3, a3, _b3) = seed_scan_diff(&st3.db);
        let app = test_router(st3);
        let res = app.oneshot(get(&format!("/api/projects/{}/scan-diff?from={a3}&to=nonsense", p3.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // same run on both sides
        let st4 = test_state(None);
        let (p4, _a4, _b4) = seed_scan_diff(&st4.db);
        let app = test_router(st4);
        let res = app.oneshot(get(&format!("/api/projects/{}/scan-diff?from=run-b&to=run-b", p4.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // missing parameter
        let st5 = test_state(None);
        let (p5, a5, _b5) = seed_scan_diff(&st5.db);
        let app = test_router(st5);
        let res = app.oneshot(get(&format!("/api/projects/{}/scan-diff?from={a5}", p5.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        // unknown project → 404
        let app = test_router(test_state(None));
        let res = app.oneshot(get("/api/projects/does-not-exist/scan-diff?from=run-a&to=run-b")).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        assert_eq!(body_json(res).await["error"], json!("project not found"));
    }

    // ---------------- Jonas follow-up: 405 speaks the error contract ----------------

    /// axum answers a method the path does not know with 405 and an EMPTY
    /// body. The fallback layer must return the documented {"error": …} body
    /// and keep the Allow header.
    #[tokio::test]
    async fn method_not_allowed_returns_json_body_and_allow_header() {
        let app = test_router(test_state(None));
        let req = HttpRequest::builder().method(Method::PATCH).uri("/api/status").body(Body::empty()).unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        let body = body_json(res).await;
        assert_eq!(body["error"], json!("method not allowed"), "405 must carry the documented error body, got {body}");
        // A POST on the GET-only scan-diff route hits the same layer.
        let app = test_router(test_state(None));
        let req = HttpRequest::builder().method(Method::POST).uri("/api/projects/p/scan-diff").body(Body::empty()).unwrap();
        let res = app.oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
        let body = body_json(res).await;
        assert_eq!(body["error"], json!("method not allowed"), "{body}");
    }

    // ---------------- B11: POST /projects/{id}/scan?trigger= ----------------

    fn state_with_engine() -> AppState {
        let dir = std::env::temp_dir().join(format!("ephemora-api-contract-{}", crate::db::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Arc::new(Db::open(&dir.join("trace.db")).unwrap());
        let eng = Arc::new(crate::engine::Engine::new(db.clone()).unwrap());
        AppState { db, engine: Some(eng.as_ref().clone()), token: None }
    }

    fn last_trigger(db: &Arc<Db>, project_id: &str) -> Option<String> {
        let c = db.lock();
        c.query_row(
            "SELECT trigger FROM scan_runs WHERE project_id = ?1 ORDER BY started_at DESC LIMIT 1",
            rusqlite::params![project_id],
            |r| r.get(0),
        )
        .ok()
    }

    async fn wait_for_run_trigger(db: &Arc<Db>, project_id: &str) -> String {
        for _ in 0..60 {
            if let Some(t) = last_trigger(db, project_id) { return t; }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("no scan_runs row recorded within 6 s");
    }

    /// B11: the documented `trigger` query parameter was ignored —
    /// scan_runs.trigger stayed "manual" for every API-started scan.
    #[tokio::test]
    async fn trigger_query_is_recorded_in_scan_run() {
        let st = state_with_engine();
        let p = new_project(&st.db, "Trigger project");
        let app = test_router(st.clone());
        let res = app.oneshot(post(&format!("/api/projects/{}/scan?trigger=api-test", p.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "scan must start");
        let t = wait_for_run_trigger(&st.db, &p.id).await;
        assert_eq!(t, "api-test", "query trigger must reach scan_runs.trigger, got {t:?}");
    }

    /// Guard (UI compatibility): a trigger-less POST keeps the old default.
    #[tokio::test]
    async fn absent_trigger_defaults_to_manual() {
        let st = state_with_engine();
        let p = new_project(&st.db, "Default trigger project");
        let app = test_router(st.clone());
        let res = app.oneshot(post(&format!("/api/projects/{}/scan", p.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let t = wait_for_run_trigger(&st.db, &p.id).await;
        assert_eq!(t, "manual", "absent trigger must keep the manual default, got {t:?}");
    }

    /// Validation: over the length cap → 400 with the error contract.
    #[tokio::test]
    async fn oversized_trigger_is_400() {
        let st = state_with_engine();
        let p = new_project(&st.db, "Long trigger project");
        let app = test_router(st);
        let long = "a".repeat(65);
        let res = app.oneshot(post(&format!("/api/projects/{}/scan?trigger={long}", p.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body = body_json(res).await;
        assert!(body["error"].as_str().unwrap_or_default().contains("too long"), "{body}");
    }

    /// Validation: characters outside the allowed set → 400.
    #[tokio::test]
    async fn invalid_trigger_charset_is_400() {
        let st = state_with_engine();
        let p = new_project(&st.db, "Bad trigger project");
        let app = test_router(st);
        let res = app.oneshot(post(&format!("/api/projects/{}/scan?trigger=no%20spaces", p.id))).await.unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let body = body_json(res).await;
        assert!(body["error"].as_str().unwrap_or_default().contains("trigger"), "{body}");
    }

    /// Validation rules of the trigger query value (B11). `map_err(|e| e.1)`
    /// because ApiError intentionally carries no Debug.
    #[test]
    fn valid_trigger_rules() {
        let t = |raw: Option<&str>| valid_trigger(raw).map_err(|e| e.1);
        assert_eq!(t(None).unwrap(), "manual");
        assert_eq!(t(Some("")).unwrap(), "manual");
        assert_eq!(t(Some("   ")).unwrap(), "manual");
        assert_eq!(t(Some("  api-test ")).unwrap(), "api-test");
        assert_eq!(t(Some("schedule")).unwrap(), "schedule");
        assert_eq!(t(Some("a.b_c-9")).unwrap(), "a.b_c-9");
        assert!(t(Some(&*"a".repeat(64))).is_ok(), "64 chars is the cap");
        assert!(t(Some(&*"a".repeat(65))).is_err(), "65 chars are rejected");
        assert!(t(Some("with space")).is_err());
        assert!(t(Some("slash/attack")).is_err());
        assert!(t(Some("unicode-ä")).is_err());
    }
}
