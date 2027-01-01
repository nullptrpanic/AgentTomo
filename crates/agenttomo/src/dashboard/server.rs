//! Hardened loopback Axum HTTP + SSE server for `agenttomo dashboard`.
//!
//! Trust & security invariants:
//! - [`DashboardBackend`] returns ONLY structured data; all HTML fragments
//!   (`turns_html` & `/api/samples/{idx}/detail`) are rendered locally here via
//!   `agenttomo-eval` so future remote backends can never inject untrusted HTML.
//! - SSE streams read from a coalescing `tokio::sync::watch` state receiver
//!   ($O(1)$ memory, zero lag/dropped terminal updates, prompt Ctrl+C shutdown).
//! - Fail-Closed `Host`, `Origin`/`Sec-Fetch-Site`, separated `api_token` vs
//!   `page_cookie_token`, and strict CSP.

use std::{
    convert::Infallible,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex as StdMutex, OnceLock},
    time::Duration,
};

use agenttomo_core::{fact::now_unix_secs, session::constant_time_eq};
use agenttomo_eval::{
    REPORT_CSS, REPORT_INTERACT_JS, build_single_agent_report, render_sample_body_html,
    render_single_agent_html, render_turn_timeline_html,
};
use agenttomo_http::{format_utc_filename_stamp, sanitize_filename_slug};
use axum::{
    Json, Router,
    extract::{Path, RawQuery, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{
        Html, IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;

use crate::backend::{
    BatchSnapshot, ChatSendRequest, CheckRequest, DashboardBackend, DashboardStateSnapshot,
    LiveKpiSummary, PreflightReport, PurposeView, RunSamplesRequest, SampleEntryView,
    TargetSummary,
};

const INDEX_HTML: &str = include_str!("assets/index.html");
const DASHBOARD_CSS: &str = include_str!("assets/app.css");
const APP_JS: &str = include_str!("assets/app.js");
const DASH_COOKIE_NAME: &str = "agenttomo_dash";
const CHAT_TIMELINE_DOM_PREFIX: usize = 100_000;
const CSP_POLICY: &str = "default-src 'self'; base-uri 'none'; form-action 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'";

pub struct AppState<B: DashboardBackend> {
    backend: Arc<B>,
    bound: SocketAddr,
    api_token: String,
    page_cookie_token: String,
    shutdown_rx: Option<watch::Receiver<bool>>,
    /// Local render cache `(chat_rev, rendered_html)` — keeps HTML rendering on the trusted UI boundary.
    chat_html_cache: StdMutex<(u64, Arc<str>)>,
}

/// Wire snapshot serialized to the browser (adds locally rendered `turns_html` without
/// sending duplicate full `turns` payloads over every SSE tick).
#[derive(Serialize)]
struct WireChatSnapshot<'a> {
    session_id: &'a str,
    running: bool,
    in_flight_prompt: &'a Option<String>,
    in_flight_started_at_ms: Option<u64>,
    total_turns: usize,
    total_tool_calls: usize,
    total_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    turns_html: Option<&'a str>,
}

#[derive(Serialize)]
struct WireStateSnapshot<'a> {
    rev: u64,
    chat_rev: u64,
    target: &'a TargetSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    business: Option<PurposeView>,
    chat: WireChatSnapshot<'a>,
    batch: &'a BatchSnapshot,
    kpis: &'a LiveKpiSummary,
    samples: &'a [SampleEntryView],
    last_check: &'a Option<PreflightReport>,
}

#[derive(Serialize)]
struct StateUpdate<'a> {
    event: &'static str,
    snapshot: WireStateSnapshot<'a>,
}

fn combined_css() -> &'static str {
    static CSS: OnceLock<String> = OnceLock::new();
    CSS.get_or_init(|| format!("{REPORT_CSS}\n\n{DASHBOARD_CSS}"))
}

fn combined_js() -> &'static str {
    static JS: OnceLock<String> = OnceLock::new();
    JS.get_or_init(|| format!("{REPORT_INTERACT_JS}\n\n{APP_JS}"))
}

fn render_chat_html_cached<B: DashboardBackend>(
    state: &AppState<B>,
    snap: &DashboardStateSnapshot,
) -> Arc<str> {
    let mut cache = state
        .chat_html_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if cache.0 == snap.chat_rev {
        return cache.1.clone();
    }
    let html: Arc<str> = if snap.chat.turns.is_empty() {
        String::new()
    } else {
        render_turn_timeline_html(CHAT_TIMELINE_DOM_PREFIX, &snap.chat.turns)
    }
    .into();
    *cache = (snap.chat_rev, html.clone());
    html
}

fn build_wire_snapshot<'a>(
    snap: &'a DashboardStateSnapshot,
    turns_html: Option<&'a str>,
    business: Option<PurposeView>,
) -> WireStateSnapshot<'a> {
    WireStateSnapshot {
        rev: snap.rev,
        chat_rev: snap.chat_rev,
        target: &snap.target,
        business,
        chat: WireChatSnapshot {
            session_id: &snap.chat.session_id,
            running: snap.chat.running,
            in_flight_prompt: &snap.chat.in_flight_prompt,
            in_flight_started_at_ms: snap.chat.in_flight_started_at_ms,
            total_turns: snap.chat.total_turns,
            total_tool_calls: snap.chat.total_tool_calls,
            total_tokens: snap.chat.total_tokens,
            turns_html,
        },
        batch: &snap.batch,
        kpis: &snap.kpis,
        samples: &snap.samples,
        last_check: &snap.last_check,
    }
}

pub fn router<B: DashboardBackend + 'static>(
    backend: Arc<B>,
    bound: SocketAddr,
    api_token: String,
) -> Router {
    build_router(
        backend,
        bound,
        api_token,
        Uuid::new_v4().simple().to_string(),
        None,
    )
}

pub fn router_with_shutdown<B: DashboardBackend + 'static>(
    backend: Arc<B>,
    bound: SocketAddr,
    api_token: String,
    page_cookie_token: String,
    shutdown_rx: watch::Receiver<bool>,
) -> Router {
    build_router(
        backend,
        bound,
        api_token,
        page_cookie_token,
        Some(shutdown_rx),
    )
}

fn build_router<B: DashboardBackend + 'static>(
    backend: Arc<B>,
    bound: SocketAddr,
    api_token: String,
    page_cookie_token: String,
    shutdown_rx: Option<watch::Receiver<bool>>,
) -> Router {
    let state = Arc::new(AppState {
        backend,
        bound,
        api_token,
        page_cookie_token,
        shutdown_rx,
        chat_html_cache: StdMutex::new((u64::MAX, Arc::from(""))),
    });
    Router::new()
        .route("/", get(index_handler::<B>))
        .route(
            "/assets/app.css",
            get(|| async { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], combined_css()) }),
        )
        .route(
            "/assets/app.js",
            get(|| async {
                ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8")], combined_js())
            }),
        )
        .route("/api/state", get(state_handler::<B>))
        .route("/api/events", get(events_handler::<B>))
        .route("/api/check", post(check_handler::<B>))
        .route("/api/purpose", post(purpose_handler::<B>))
        .route("/api/chat/send", post(chat_send_handler::<B>))
        .route("/api/chat/stop", post(chat_stop_handler::<B>))
        .route("/api/chat/session", post(chat_new_session_handler::<B>))
        .route("/api/chat/clear", post(chat_clear_handler::<B>))
        .route("/api/samples/run", post(samples_run_handler::<B>))
        .route("/api/samples/stop", post(samples_stop_handler::<B>))
        .route("/api/samples/{idx}/detail", get(sample_detail_handler::<B>))
        .route("/api/report.html", get(export_report_handler::<B>))
        .layer(middleware::from_fn_with_state(state.clone(), security_guard::<B>))
        .with_state(state)
}

async fn security_guard<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    let headers = req.headers();

    if let Err(resp) = check_host(headers, state.bound) {
        return resp;
    }
    if method == Method::POST
        && let Err(resp) = check_same_origin(headers, state.bound)
    {
        return resp;
    }

    let is_static = matches!(path.as_str(), "/assets/app.css" | "/assets/app.js");
    if !is_static {
        let allow_query = matches!(path.as_str(), "/" | "/api/events");
        let query_tok = allow_query.then(|| extract_query_token(req.uri().query())).flatten();
        let api_tok = extract_header_token(headers).or(query_tok.as_deref());

        let authorized = if let Some(t) = api_tok {
            constant_time_eq(t, &state.api_token)
        } else if path == "/" {
            extract_cookie_token(headers)
                .is_some_and(|c| constant_time_eq(c, &state.page_cookie_token))
        } else {
            false
        };

        if !authorized {
            let msg = if api_tok.is_some() || (path == "/" && extract_cookie_token(headers).is_some()) {
                "invalid dashboard access token"
            } else {
                "missing dashboard access token"
            };
            return err_resp(StatusCode::UNAUTHORIZED, msg);
        }
    }

    let resp = next.run(req).await;
    if path == "/api/report.html" && resp.status() == StatusCode::OK {
        resp
    } else {
        with_security_headers(resp)
    }
}

fn allowed_authorities(bound: SocketAddr) -> Vec<String> {
    let port = bound.port();
    let bound_host = if bound.is_ipv6() {
        format!("[{}]", bound.ip())
    } else {
        bound.ip().to_string()
    };
    let hosts = [bound_host, "127.0.0.1".to_owned(), "localhost".to_owned(), "[::1]".to_owned()];
    let mut out = Vec::with_capacity(hosts.len() * 2);
    for h in hosts {
        out.push(format!("{h}:{port}"));
        if port == 80 {
            out.push(h);
        }
    }
    out
}

fn check_host(headers: &HeaderMap, bound: SocketAddr) -> Result<(), Response> {
    let Some(raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return Err(err_resp(StatusCode::FORBIDDEN, "missing or invalid Host header"));
    };
    let host = raw.trim().to_ascii_lowercase();
    if allowed_authorities(bound).iter().any(|a| a == &host) {
        Ok(())
    } else {
        Err(err_resp(StatusCode::FORBIDDEN, "untrusted Host header"))
    }
}

fn check_same_origin(headers: &HeaderMap, bound: SocketAddr) -> Result<(), Response> {
    if let Some(raw_site) = headers.get("sec-fetch-site") {
        let Ok(site) = raw_site.to_str().map(str::trim) else {
            return Err(err_resp(StatusCode::FORBIDDEN, "malformed Sec-Fetch-Site header"));
        };
        if !matches!(site, "same-origin" | "none") {
            return Err(err_resp(StatusCode::FORBIDDEN, "cross-site request blocked"));
        }
    }
    if let Some(raw_origin) = headers.get(header::ORIGIN) {
        let Ok(origin) = raw_origin.to_str() else {
            return Err(err_resp(StatusCode::FORBIDDEN, "malformed Origin header"));
        };
        let o = origin.trim().to_ascii_lowercase();
        if !allowed_authorities(bound).iter().any(|a| format!("http://{a}") == o) {
            return Err(err_resp(StatusCode::FORBIDDEN, "cross-origin request blocked"));
        }
    }
    Ok(())
}

fn extract_header_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(v) = headers
        .get("x-agenttomo-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(v);
    }
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|a| a.trim().strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_query_token(query: Option<&str>) -> Option<String> {
    for pair in query?.split('&') {
        let mut kv = pair.splitn(2, '=');
        if kv.next() == Some("token") {
            let v = kv.next().unwrap_or("").trim();
            if !v.is_empty() {
                return Some(v.to_owned());
            }
        }
    }
    None
}

fn extract_cookie_token(headers: &HeaderMap) -> Option<&str> {
    for pair in headers.get(header::COOKIE)?.to_str().ok()?.split(';') {
        let mut kv = pair.trim().splitn(2, '=');
        if kv.next()?.trim() == DASH_COOKIE_NAME {
            let v = kv.next()?.trim();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CSP_POLICY));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn err_resp(status: StatusCode, msg: &str) -> Response {
    with_security_headers((status, Json(json!({ "error": msg }))).into_response())
}

fn io_err_resp(err: io::Error) -> Response {
    let status = match err.kind() {
        io::ErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
        io::ErrorKind::AlreadyExists => StatusCode::CONFLICT,
        io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    err_resp(status, &err.to_string())
}

async fn index_handler<B: DashboardBackend>(State(state): State<Arc<AppState<B>>>) -> Response {
    let mut resp = Html(INDEX_HTML).into_response();
    let cookie = format!(
        "{DASH_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/",
        state.page_cookie_token
    );
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn state_handler<B: DashboardBackend>(State(state): State<Arc<AppState<B>>>) -> Response {
    let mut rx = state.backend.subscribe_state();
    let (snap, business) = state.backend.read_state(&mut rx).await;
    let html = render_chat_html_cached(&state, &snap);
    Json(build_wire_snapshot(&snap, Some(&html), business)).into_response()
}

async fn events_handler<B: DashboardBackend + 'static>(
    State(state): State<Arc<AppState<B>>>,
    RawQuery(query): RawQuery,
) -> Response {
    // Opt-in only. Legacy subscribers still receive standalone snapshots.
    let compact = query
        .as_deref()
        .is_some_and(|q| q.split('&').any(|pair| pair == "compact=true"));
    let state_rx = state.backend.subscribe_state();
    let shutdown_rx = state.shutdown_rx.clone();
    let sse_stream = stream::unfold(
        (state, state_rx, shutdown_rx, None),
        move |(state, mut state_rx, mut shutdown_rx, last_chat_rev)| async move {
            if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return None;
            }
            if last_chat_rev.is_some() {
                tokio::select! {
                    biased;
                    _ = async {
                        match &mut shutdown_rx {
                            Some(rx) => { let _ = rx.wait_for(|stopping| *stopping).await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => return None,
                    changed = state_rx.changed() => {
                        if changed.is_err() {
                            return None;
                        }
                    }
                }
            }
            let (snap, business) = state.backend.read_state(&mut state_rx).await;
            let html = (!compact || last_chat_rev != Some(snap.chat_rev))
                .then(|| render_chat_html_cached(&state, &snap));
            let payload = serde_json::to_string(&StateUpdate {
                event: "state_updated",
                snapshot: build_wire_snapshot(&snap, html.as_deref(), business),
            })
            .unwrap_or_else(|_| "{}".to_owned());
            Some((
                Ok::<Event, Infallible>(Event::default().event("update").data(payload)),
                (state, state_rx, shutdown_rx, Some(snap.chat_rev)),
            ))
        },
    );
    Sse::new(sse_stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

#[derive(Default, Deserialize)]
struct WireCheckRequest {
    #[serde(flatten)]
    check: CheckRequest,
    recon: Option<bool>,
}

async fn check_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    body: Option<Json<WireCheckRequest>>,
) -> Response {
    let req = body.map(|Json(v)| v).unwrap_or_default();
    Json(
        state
            .backend
            .run_check_with_recon(req.check, req.recon)
            .await,
    )
    .into_response()
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum PurposeAction {
    Confirm { purpose: String },
    Reset,
}

async fn purpose_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    Json(action): Json<PurposeAction>,
) -> Response {
    let value = match action {
        PurposeAction::Confirm { purpose } => Some(purpose),
        PurposeAction::Reset => None,
    };
    match state.backend.set_purpose(value).await {
        Ok(confirmed) => Json(json!({ "confirmed": confirmed })).into_response(),
        Err(e) => io_err_resp(e),
    }
}

async fn chat_send_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    Json(req): Json<ChatSendRequest>,
) -> Response {
    match state.backend.chat_send(req).await {
        Ok(()) => (StatusCode::ACCEPTED, Json(json!({ "ok": true }))).into_response(),
        Err(e) => io_err_resp(e),
    }
}

async fn chat_stop_handler<B: DashboardBackend>(State(state): State<Arc<AppState<B>>>) -> Response {
    match state.backend.chat_stop().await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => io_err_resp(e),
    }
}

async fn chat_new_session_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
) -> Response {
    match state.backend.chat_new_session().await {
        Ok(session_id) => Json(json!({ "session_id": session_id })).into_response(),
        Err(e) => io_err_resp(e),
    }
}

async fn chat_clear_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
) -> Response {
    match state.backend.chat_clear().await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => io_err_resp(e),
    }
}

async fn samples_run_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    Json(req): Json<RunSamplesRequest>,
) -> Response {
    match state.backend.run_samples(req).await {
        Ok(count) => (StatusCode::ACCEPTED, Json(json!({ "ok": true, "count": count }))).into_response(),
        Err(e) => io_err_resp(e),
    }
}

async fn samples_stop_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
) -> Response {
    match state.backend.stop_samples().await {
        Ok(()) => Json(json!({ "ok": true })).into_response(),
        Err(e) => io_err_resp(e),
    }
}

async fn sample_detail_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    Path(idx): Path<usize>,
) -> Response {
    match state.backend.sample_report_item(idx).await {
        Ok(item) => {
            let html = render_sample_body_html(idx, &item);
            ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response()
        }
        Err(e) => io_err_resp(e),
    }
}

async fn export_report_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
) -> Response {
    match state.backend.export_report_data().await {
        Ok(data) => {
            let slug = sanitize_filename_slug(&data.meta.target_label);
            let stamp = format_utc_filename_stamp(now_unix_secs());
            let filename = format!("{slug}-{stamp}.html");
            let report = build_single_agent_report(data.meta, data.items);
            let html = render_single_agent_html(&report);
            let mut resp = ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response();
            if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
            }
            resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => io_err_resp(e),
    }
}
