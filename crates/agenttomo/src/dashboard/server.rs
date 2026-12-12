//! Hardened loopback Axum HTTP + SSE server for `agenttomo dashboard`.
//!
//! Security invariants (Fail-Closed):
//! - Validates `Host` header against exact bound loopback port (prevents DNS rebinding).
//! - Validates 32-hex CSPRNG session token via constant-time comparison on all routes.
//! - Rejects cross-site `Origin` / `Sec-Fetch-Site` headers on all mutating `POST` routes.
//! - Sets strict CSP, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`.

use std::{convert::Infallible, io, net::SocketAddr, sync::Arc, time::Duration};

use agenttomo_core::session::constant_time_eq;
use axum::{
    Json, Router,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{
        Html, IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use futures_util::stream::{self, StreamExt};
use serde::Deserialize;
use serde_json::json;

use crate::backend::{
    ChatSendRequest, CheckRequest, DashboardBackend, DashboardEvent, RunSamplesRequest,
};

const INDEX_HTML: &str = include_str!("assets/index.html");
const APP_CSS: &str = include_str!("assets/app.css");
const APP_JS: &str = include_str!("assets/app.js");

const CSP_POLICY: &str = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'";

pub struct AppState<B: DashboardBackend> {
    backend: Arc<B>,
    bound: SocketAddr,
    token: String,
}

#[derive(Deserialize, Default)]
struct TokenQuery {
    token: Option<String>,
}

pub fn router<B: DashboardBackend + 'static>(
    backend: Arc<B>,
    bound: SocketAddr,
    token: String,
) -> Router {
    let state = Arc::new(AppState {
        backend,
        bound,
        token,
    });
    Router::new()
        .route("/", get(index_handler::<B>))
        .route("/assets/app.css", get(css_handler::<B>))
        .route("/assets/app.js", get(js_handler::<B>))
        .route("/api/state", get(state_handler::<B>))
        .route("/api/events", get(events_handler::<B>))
        .route("/api/check", post(check_handler::<B>))
        .route("/api/chat/send", post(chat_send_handler::<B>))
        .route("/api/chat/stop", post(chat_stop_handler::<B>))
        .route("/api/chat/session", post(chat_new_session_handler::<B>))
        .route("/api/chat/clear", post(chat_clear_handler::<B>))
        .route("/api/samples/run", post(samples_run_handler::<B>))
        .route("/api/samples/stop", post(samples_stop_handler::<B>))
        .route("/api/report.html", get(export_report_handler::<B>))
        .with_state(state)
}

fn check_host(headers: &HeaderMap, bound: SocketAddr) -> Result<(), Response> {
    let Some(raw) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return Err(err_resp(StatusCode::FORBIDDEN, "missing Host header"));
    };
    let host = raw.trim().to_ascii_lowercase();
    let port = bound.port();
    let allowed = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    if allowed.iter().any(|a| a == &host) {
        Ok(())
    } else {
        Err(err_resp(StatusCode::FORBIDDEN, "untrusted Host header"))
    }
}

fn check_same_origin(headers: &HeaderMap, bound: SocketAddr) -> Result<(), Response> {
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        && !matches!(site, "same-origin" | "none")
    {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "cross-site request blocked",
        ));
    }
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let o = origin.trim().to_ascii_lowercase();
        let port = bound.port();
        let allowed = [
            format!("http://127.0.0.1:{port}"),
            format!("http://localhost:{port}"),
            format!("http://[::1]:{port}"),
        ];
        if !allowed.iter().any(|a| a == &o) {
            return Err(err_resp(
                StatusCode::FORBIDDEN,
                "cross-origin request blocked",
            ));
        }
    }
    Ok(())
}

fn extract_token<'a>(headers: &'a HeaderMap, query: &'a TokenQuery, allow_query: bool) -> Option<&'a str> {
    if let Some(val) = headers
        .get("x-agenttomo-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(val);
    }
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(rest) = auth.trim().strip_prefix("Bearer ")
        && !rest.trim().is_empty()
    {
        return Some(rest.trim());
    }
    if allow_query {
        return query
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
    }
    None
}

const DASH_COOKIE_NAME: &str = "agenttomo_dash";

fn extract_cookie_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let mut parts = pair.trim().splitn(2, '=');
        let k = parts.next()?.trim();
        let v = parts.next()?.trim();
        if k == DASH_COOKIE_NAME && !v.is_empty() {
            return Some(v);
        }
    }
    None
}

fn guard_request<B: DashboardBackend>(
    state: &AppState<B>,
    method: Method,
    headers: &HeaderMap,
    query: &TokenQuery,
    allow_query_token: bool,
    allow_cookie_token: bool,
) -> Result<(), Response> {
    check_host(headers, state.bound)?;
    if method == Method::POST {
        check_same_origin(headers, state.bound)?;
    }
    let tok = extract_token(headers, query, allow_query_token)
        .or_else(|| allow_cookie_token.then(|| extract_cookie_token(headers)).flatten());
    let Some(tok) = tok else {
        return Err(err_resp(
            StatusCode::UNAUTHORIZED,
            "missing dashboard access token",
        ));
    };
    if !constant_time_eq(tok, &state.token) {
        return Err(err_resp(
            StatusCode::UNAUTHORIZED,
            "invalid dashboard access token",
        ));
    }
    Ok(())
}

fn with_security_headers(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_POLICY),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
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

async fn index_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::GET, &headers, &query, true, true) {
        return resp;
    }
    let mut resp = with_security_headers(Html(INDEX_HTML).into_response());
    let cookie = format!("{DASH_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/", state.token);
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn css_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_host(&headers, state.bound) {
        return resp;
    }
    with_security_headers(
        (
            [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
            APP_CSS,
        )
            .into_response(),
    )
}

async fn js_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_host(&headers, state.bound) {
        return resp;
    }
    with_security_headers(
        (
            [(
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            )],
            APP_JS,
        )
            .into_response(),
    )
}

async fn state_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::GET, &headers, &query, false, false) {
        return resp;
    }
    let snap = state.backend.snapshot().await;
    with_security_headers(Json(snap).into_response())
}

async fn events_handler<B: DashboardBackend + 'static>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::GET, &headers, &query, true, false) {
        return resp;
    }
    let rx = state.backend.subscribe();
    let initial_snap = state.backend.snapshot().await;
    let initial = stream::once(async move {
        let payload = serde_json::to_string(&DashboardEvent::StateUpdated {
            snapshot: Box::new(initial_snap),
        })
        .unwrap_or_else(|_| "{}".to_owned());
        Ok::<Event, Infallible>(Event::default().event("update").data(payload))
    });
    let live = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(evt) => {
                    let payload = serde_json::to_string(&evt).unwrap_or_else(|_| "{}".to_owned());
                    return Some((
                        Ok::<Event, Infallible>(Event::default().event("update").data(payload)),
                        rx,
                    ));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    let sse = Sse::new(initial.chain(live))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)));
    with_security_headers(sse.into_response())
}

async fn check_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
    body: Option<Json<CheckRequest>>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::POST, &headers, &query, false, false) {
        return resp;
    }
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let report = state.backend.run_check(req).await;
    with_security_headers(Json(report).into_response())
}

async fn chat_send_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
    Json(req): Json<ChatSendRequest>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::POST, &headers, &query, false, false) {
        return resp;
    }
    match state.backend.chat_send(req).await {
        Ok(()) => with_security_headers((StatusCode::ACCEPTED, Json(json!({ "ok": true }))).into_response()),
        Err(err) => io_err_resp(err),
    }
}

async fn chat_stop_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::POST, &headers, &query, false, false) {
        return resp;
    }
    match state.backend.chat_stop().await {
        Ok(()) => with_security_headers(Json(json!({ "ok": true })).into_response()),
        Err(err) => io_err_resp(err),
    }
}

async fn chat_new_session_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::POST, &headers, &query, false, false) {
        return resp;
    }
    match state.backend.chat_new_session().await {
        Ok(session_id) => with_security_headers(Json(json!({ "session_id": session_id })).into_response()),
        Err(err) => io_err_resp(err),
    }
}

async fn chat_clear_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::POST, &headers, &query, false, false) {
        return resp;
    }
    match state.backend.chat_clear().await {
        Ok(()) => with_security_headers(Json(json!({ "ok": true })).into_response()),
        Err(err) => io_err_resp(err),
    }
}

async fn samples_run_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
    body: Option<Json<RunSamplesRequest>>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::POST, &headers, &query, false, false) {
        return resp;
    }
    let req = body.map(|Json(v)| v).unwrap_or_default();
    match state.backend.run_samples(req).await {
        Ok(count) => with_security_headers(
            (StatusCode::ACCEPTED, Json(json!({ "ok": true, "count": count }))).into_response(),
        ),
        Err(err) => io_err_resp(err),
    }
}

async fn samples_stop_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::POST, &headers, &query, false, false) {
        return resp;
    }
    match state.backend.stop_samples().await {
        Ok(()) => with_security_headers(Json(json!({ "ok": true })).into_response()),
        Err(err) => io_err_resp(err),
    }
}

async fn export_report_handler<B: DashboardBackend>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(query): Query<TokenQuery>,
) -> Response {
    if let Err(resp) = guard_request(&state, Method::GET, &headers, &query, true, false) {
        return resp;
    }
    match state.backend.export_html_report().await {
        Ok((filename, html)) => {
            let disp = format!("attachment; filename=\"{filename}\"");
            let mut resp = (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                html,
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&disp) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, val);
            }
            // Exported report is a self-contained HTML artifact with its own inline CSP.
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(err) => io_err_resp(err),
    }
}
