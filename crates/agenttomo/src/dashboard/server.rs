//! Hardened loopback Axum HTTP + SSE server for `agenttomo dashboard`.
//!
//! Security invariants enforced centrally in [`security_guard`] (Fail-Closed):
//! - Validates `Host` against bound loopback authority (blocks DNS rebinding).
//! - Validates `Origin` & `Sec-Fetch-Site` on all mutating `POST` routes (blocks CSRF;
//!   malformed non-UTF-8 headers fail closed with `403`).
//! - Separates `api_token` (for `/api/*` and initial `GET /?token=`) from
//!   `page_cookie_token` (HttpOnly SameSite=Strict cookie accepted ONLY on `GET /` for
//!   F5 refresh, never usable on any `/api/*` endpoint).
//! - Propagates shutdown signal into SSE streams so Ctrl+C exits promptly.

use std::{
    convert::Infallible,
    io,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use agenttomo_core::session::constant_time_eq;
use agenttomo_eval::REPORT_CSS;
use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{
        Html, IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use futures_util::stream::{self, StreamExt};
use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;

use crate::backend::{
    ChatSendRequest, CheckRequest, DashboardBackend, DashboardEvent, RunSamplesRequest,
};

const INDEX_HTML: &str = include_str!("assets/index.html");
const DASHBOARD_CSS: &str = include_str!("assets/app.css");
const APP_JS: &str = include_str!("assets/app.js");
const DASH_COOKIE_NAME: &str = "agenttomo_dash";
const CSP_POLICY: &str = "default-src 'self'; base-uri 'none'; form-action 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'";

pub struct AppState<B: DashboardBackend> {
    backend: Arc<B>,
    bound: SocketAddr,
    api_token: String,
    page_cookie_token: String,
    shutdown_rx: watch::Receiver<bool>,
}

fn combined_css() -> &'static str {
    static CSS: OnceLock<String> = OnceLock::new();
    CSS.get_or_init(|| format!("{REPORT_CSS}\n\n{DASHBOARD_CSS}"))
}

pub fn router<B: DashboardBackend + 'static>(
    backend: Arc<B>,
    bound: SocketAddr,
    api_token: String,
) -> Router {
    let (_tx, rx) = watch::channel(false);
    router_with_shutdown(backend, bound, api_token, Uuid::new_v4().simple().to_string(), rx)
}

pub fn router_with_shutdown<B: DashboardBackend + 'static>(
    backend: Arc<B>,
    bound: SocketAddr,
    api_token: String,
    page_cookie_token: String,
    shutdown_rx: watch::Receiver<bool>,
) -> Router {
    let state = Arc::new(AppState {
        backend,
        bound,
        api_token,
        page_cookie_token,
        shutdown_rx,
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
                ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8")], APP_JS)
            }),
        )
        .route("/api/state", get(state_handler::<B>))
        .route("/api/events", get(events_handler::<B>))
        .route("/api/check", post(check_handler::<B>))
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
    // Issue dedicated `page_cookie_token` (NOT `api_token`) so same-host other-port
    // services can never receive the API bearer credential.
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
    Json(state.backend.snapshot().await).into_response()
}

async fn events_handler<B: DashboardBackend + 'static>(
    State(state): State<Arc<AppState<B>>>,
) -> Response {
    let rx = state.backend.subscribe();
    let shutdown_rx = state.shutdown_rx.clone();
    let initial_snap = state.backend.snapshot().await;
    let initial = stream::once(async move {
        let data = serde_json::to_string(&DashboardEvent::StateUpdated {
            snapshot: Box::new(initial_snap),
        })
        .unwrap_or_else(|_| "{}".to_owned());
        Ok::<Event, Infallible>(Event::default().event("update").data(data))
    });
    let live = stream::unfold((rx, shutdown_rx), |(mut rx, mut shutdown_rx)| async move {
        if *shutdown_rx.borrow() {
            return None;
        }
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return None;
                    }
                }
                recv = rx.recv() => match recv {
                    Ok(evt) => {
                        let data = serde_json::to_string(&evt).unwrap_or_else(|_| "{}".to_owned());
                        return Some((
                            Ok::<Event, Infallible>(Event::default().event("update").data(data)),
                            (rx, shutdown_rx),
                        ));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        }
    });
    Sse::new(initial.chain(live))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

async fn check_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    body: Option<Json<CheckRequest>>,
) -> Response {
    Json(state.backend.run_check(body.map(|Json(v)| v).unwrap_or_default()).await).into_response()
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
    match state.backend.sample_detail_html(idx).await {
        Ok(html) => ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response(),
        Err(e) => io_err_resp(e),
    }
}

async fn export_report_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
) -> Response {
    match state.backend.export_html_report().await {
        Ok((filename, html)) => {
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
