//! Host Web workbench for AgentTomo: owner WebSockets manage Docker sessions,
//! pluggable host-side agent drivers, security samples, and read-only session journals.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[cfg(any(target_os = "linux", test))]
mod agent_egress;
pub mod agents;
mod assets;
mod bridge;
pub mod cli;
pub mod config;
#[cfg(target_os = "linux")]
mod docker;
mod samples;
pub mod sandbox;
#[cfg(target_os = "linux")]
mod session;
mod trace_feed;
#[cfg(any(target_os = "linux", test))]
mod turns;

pub use agenttomo_gateway as gateway;

use std::collections::{HashMap, VecDeque};
use std::io;
#[cfg(target_os = "linux")]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use crate::agents::{Installation, Registry};
use agenttomo_core::{
    session::{constant_time_eq, valid_session},
    workspace::AgentMetadata,
};
#[cfg(target_os = "linux")]
use agenttomo_gateway::Gateway;
use axum::{
    Json, Router,
    extract::{Query, State, WebSocketUpgrade},
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use clap::Parser;
use serde::Deserialize;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::cli::PlaygroundArgs;

pub fn run_cli() -> ExitCode {
    run_cli_with_registry(Registry::builtin())
}

pub fn run_cli_with_registry(registry: Registry) -> ExitCode {
    let options = PlaygroundArgs::parse();
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|runtime| {
            let result = runtime.block_on(run_with_registry(options, registry));
            runtime.shutdown_background();
            result
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("agenttomo-playground: {error}");
            ExitCode::from(125)
        }
    }
}

struct Settings {
    #[cfg(target_os = "linux")]
    image: String,
    #[cfg(target_os = "linux")]
    image_id: String,
    #[cfg(target_os = "linux")]
    box_binary: PathBuf,
    #[cfg(target_os = "linux")]
    session_tmpfs_size_mib: u32,
    token: String,
    #[cfg(target_os = "linux")]
    file_preview: agenttomo_box::recording::file_preview::Limits,
    #[cfg(target_os = "linux")]
    http: agenttomo_box::proxy::http::Options,
    #[cfg(target_os = "linux")]
    rootfs: agenttomo_box::execution::rootfs::Options,
    registered_agents: Vec<AgentMetadata>,
    agents: Vec<Arc<dyn Installation>>,
    #[cfg(target_os = "linux")]
    proxy: Option<agenttomo_core::proxy::outbound::Proxy>,
    #[cfg(target_os = "linux")]
    credential_gateway: Option<Arc<Gateway>>,
}

const MAX_ENDED_VIEWERS: usize = 1024;
const PAGE_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

#[derive(Clone)]
struct App {
    settings: Arc<Settings>,
    shutdown: CancellationToken,
    sessions: TaskTracker,
    running: Arc<Mutex<HashMap<String, Option<i32>>>>,
    #[cfg(target_os = "linux")]
    proxy_peers: agent_egress::Peers,
    bridges: Arc<Mutex<HashMap<String, bridge::Client>>>,
    ended_viewers: Arc<Mutex<VecDeque<(String, String)>>>,
}

impl App {
    #[cfg(any(target_os = "linux", test))]
    fn remember_ended_viewer(&self, id: String, viewer: String) {
        let mut ended = self.ended_viewers.lock().unwrap();
        if ended.len() >= MAX_ENDED_VIEWERS {
            ended.pop_front();
        }
        ended.push_back((id, viewer));
    }

    fn is_ended(&self, id: &str) -> bool {
        self.ended_viewers
            .lock()
            .unwrap()
            .iter()
            .any(|(session, _)| session == id)
    }
}

#[derive(Deserialize)]
struct Access {
    token: Option<String>,
}

#[derive(Deserialize)]
struct WorkspaceAccess {
    #[serde(flatten)]
    access: Access,
    agent: Option<String>,
}

impl Access {
    fn authorized(&self, app: &App) -> bool {
        self.matches(&app.settings.token)
    }

    fn matches(&self, expected: &str) -> bool {
        let Some(token) = &self.token else {
            return false;
        };
        constant_time_eq(token, expected)
    }

    fn can_monitor(&self, app: &App, id: &str) -> bool {
        app.bridges
            .lock()
            .unwrap()
            .get(id)
            .is_some_and(|client| self.matches(client.viewer()))
    }

    fn was_monitor(&self, app: &App, id: &str) -> bool {
        app.ended_viewers
            .lock()
            .unwrap()
            .iter()
            .any(|(session, viewer)| session == id && self.matches(viewer))
    }
}

pub(crate) fn executable(path: &Path) -> Option<PathBuf> {
    let path = std::fs::canonicalize(path).ok()?;
    let meta = path.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o111 == 0 {
        return None;
    }
    Some(path)
}

#[cfg(target_os = "linux")]
fn resolve_box_binary(explicit: Option<&Path>) -> io::Result<PathBuf> {
    if let Some(path) = explicit {
        return executable(path).ok_or_else(|| {
            io::Error::other(format!(
                "cannot locate executable agenttomo-box binary at {}",
                path.display()
            ))
        });
    }
    if let Some(env_path) = std::env::var_os("AGENTTOMO_BOX_BIN")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
    {
        return executable(&env_path).ok_or_else(|| {
            io::Error::other(format!(
                "cannot locate executable agenttomo-box binary at AGENTTOMO_BOX_BIN={}",
                env_path.display()
            ))
        });
    }
    if let Ok(current) = std::env::current_exe()
        && let Some(sibling) = current.parent().map(|dir| dir.join("agenttomo-box"))
        && let Some(found) = executable(&sibling)
    {
        return Ok(found);
    }
    if let Some(paths) = std::env::var_os("PATH")
        && let Some(found) =
            std::env::split_paths(&paths).find_map(|dir| executable(&dir.join("agenttomo-box")))
    {
        return Ok(found);
    }
    Err(io::Error::other(
        "cannot locate agenttomo-box binary; build agenttomo-box alongside agenttomo-playground or pass --box-bin / AGENTTOMO_BOX_BIN",
    ))
}

pub async fn run(options: PlaygroundArgs) -> io::Result<()> {
    run_with_registry(options, Registry::builtin()).await
}

pub async fn run_with_registry(options: PlaygroundArgs, registry: Registry) -> io::Result<()> {
    let config = config::Config::load_with_registry(&options, &registry)?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "local Docker sandboxes require a Linux host; agenttomo-playground cannot start sandboxes on this OS",
        ))
    }
    #[cfg(target_os = "linux")]
    {
        let registered_agents = registry
            .adapters()
            .iter()
            .map(|adapter| adapter.metadata())
            .collect();
        let box_binary = resolve_box_binary(options.box_bin.as_deref())?;
        let image_id = docker::check(&config.image).await?;
        let shutdown = CancellationToken::new();
        let proxy_peers = agent_egress::Peers::default();
        let credential_gateway = (!config.agents.is_empty())
            .then(|| Gateway::new().map(Arc::new))
            .transpose()?;
        let (proxy, relay) = agent_egress::configure(
            config.proxy,
            proxy_peers.clone(),
            credential_gateway.clone(),
        )
        .await?;
        let mut http = options.http.options();
        http.enabled = config.capture_http;
        let app = App {
            settings: Arc::new(Settings {
                image: config.image,
                image_id,
                box_binary,
                session_tmpfs_size_mib: options.session_tmpfs_size_mib,
                token: uuid::Uuid::new_v4().simple().to_string(),
                file_preview: options.file_preview.limits(),
                http,
                rootfs: options.rootfs.options(),
                registered_agents,
                agents: config.agents,
                proxy,
                credential_gateway,
            }),
            shutdown,
            sessions: TaskTracker::new(),
            running: Default::default(),
            proxy_peers,
            bridges: Default::default(),
            ended_viewers: Default::default(),
        };
        let listener = tokio::net::TcpListener::bind(config.listen).await?;
        let address = listener.local_addr()?;
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        println!(
            "AgentTomo playground: http://{address}/?token={}",
            app.settings.token
        );
        io::stdout().flush()?;
        let shutdown = app.shutdown.clone();
        let web = async {
            let result = axum::serve(listener, router(app.clone()))
                .with_graceful_shutdown(async move {
                    tokio::select! {
                        _ = terminate.recv() => {},
                        _ = interrupt.recv() => {},
                        _ = shutdown.cancelled() => {},
                    }
                    shutdown.cancel();
                })
                .await;
            app.shutdown.cancel();
            result
        };
        let forwarding = async {
            let Some(relay) = relay else { return Ok(()) };
            let result = relay.run(app.shutdown.child_token()).await;
            app.shutdown.cancel();
            result
        };
        let (result, proxy_result) = tokio::join!(web, forwarding);
        app.sessions.close();
        app.sessions.wait().await;
        result.and(proxy_result)
    }
}

fn router(app: App) -> Router {
    Router::new()
        .route("/api/sessions/{session}/events", axum::routing::any(bridge::forward))
        .route(
            "/api/sessions/{session}/file-preview",
            axum::routing::any(bridge::forward),
        )
        .route(
            "/api/sessions/{session}/http-body",
            axum::routing::any(bridge::forward),
        )
        .route(
            "/api/sessions/{session}/agent-payload",
            axum::routing::any(bridge::forward),
        )
        .route(
            "/api/sessions/{session}/stream-messages",
            axum::routing::any(bridge::forward),
        )
        .route("/", get(index))
        .route("/api/agents", get(available_agents))
        .route("/ws", get(websocket))
        .route("/assets/{*path}", get(assets::get))
        .layer(axum::middleware::from_fn(browser_access))
        .with_state(app)
}

async fn browser_access(
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .or_else(|| {
            request
                .headers()
                .get(header::SEC_WEBSOCKET_PROTOCOL)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| {
                    s.split(',')
                        .find_map(|s| s.trim().strip_prefix("agenttomo."))
                })
        });
    if let Some(token) = token.filter(|s| {
        !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        let uri = request.uri();
        let has_token = uri.query().is_some_and(|query| {
            query
                .split('&')
                .any(|part| part == "token" || part.starts_with("token="))
        });
        if !has_token {
            let target = uri.path_and_query().map_or("/", |value| value.as_str());
            if let Ok(uri) = format!(
                "{target}{}token={token}",
                if uri.query().is_some() { "&" } else { "?" }
            )
            .parse()
            {
                *request.uri_mut() = uri;
            }
        }
    }
    next.run(request).await
}

#[derive(Deserialize)]
struct PageAccess {
    #[serde(flatten)]
    access: Access,
    monitor: Option<String>,
}

async fn index(State(app): State<App>, Query(page): Query<PageAccess>) -> Response {
    if !page.access.authorized(&app)
        && !page
            .monitor
            .as_deref()
            .is_some_and(|id| page.access.can_monitor(&app, id) || page.access.was_monitor(&app, id))
    {
        return (
            StatusCode::UNAUTHORIZED,
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::REFERRER_POLICY, "no-referrer"),
                (header::CONTENT_SECURITY_POLICY, PAGE_CSP),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            Html(r#"<!doctype html><meta charset="utf-8"><p>Open the complete access URL printed by agenttomo-playground.</p><script type="module" src="/assets/resume.mjs"></script>"#),
        )
            .into_response();
    }
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CONTENT_SECURITY_POLICY, PAGE_CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Html(include_str!("assets/index.html")),
    )
        .into_response()
}

#[derive(serde::Serialize)]
struct AgentSummary {
    id: String,
    name: String,
    available: bool,
    authentication_hint: String,
}

async fn available_agents(State(app): State<App>, Query(access): Query<Access>) -> Response {
    if !access.authorized(&app) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut summaries = Vec::new();
    for agent in &app.settings.agents {
        let meta = agent.metadata();
        if seen.insert(meta.id.clone()) {
            summaries.push(AgentSummary {
                id: meta.id,
                name: meta.name,
                available: true,
                authentication_hint: meta.authentication_hint,
            });
        }
    }
    for meta in &app.settings.registered_agents {
        if seen.insert(meta.id.clone()) {
            summaries.push(AgentSummary {
                id: meta.id.clone(),
                name: meta.name.clone(),
                available: false,
                authentication_hint: meta.authentication_hint.clone(),
            });
        }
    }
    ([(header::CACHE_CONTROL, "no-store")], Json(summaries)).into_response()
}

async fn websocket(
    State(app): State<App>,
    Query(request): Query<WorkspaceAccess>,
    headers: HeaderMap,
    upgrade: WebSocketUpgrade,
) -> Response {
    if !request.access.authorized(&app) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if app.shutdown.is_cancelled() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = upgrade;
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Local Docker sandboxes require a Linux host.",
        )
            .into_response()
    }
    #[cfg(target_os = "linux")]
    {
        let agents = &app.settings.agents;
        let installation = if let Some(id) = request.agent {
            let Some(agent) = agents.iter().find(|agent| agent.metadata().id == id) else {
                return (StatusCode::BAD_REQUEST, "Requested agent is unavailable.")
                    .into_response();
            };
            Some(agent)
        } else {
            agents.first()
        }
        .cloned();
        let tracked = app.sessions.token();
        let upgrade = if let Some(token) = &request.access.token {
            upgrade.protocols([format!("agenttomo.{token}")])
        } else {
            upgrade
        };
        upgrade
            .max_message_size(64 * 1024)
            .max_frame_size(64 * 1024)
            .on_upgrade(move |socket| async move {
                let _tracked = tracked;
                session::serve(socket, app, installation).await;
            })
    }
}

fn same_origin(headers: &HeaderMap) -> bool {
    match headers.get(header::ORIGIN) {
        None => true,
        Some(origin) => {
            let host = headers
                .get(header::HOST)
                .and_then(|host| host.to_str().ok());
            matches!((origin.to_str().ok(), host), (Some(origin), Some(host)) if origin.strip_prefix("http://").or_else(|| origin.strip_prefix("https://")).is_some_and(|authority| authority.eq_ignore_ascii_case(host)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use tower::ServiceExt;

    #[tokio::test]
    async fn access_token_protects_the_page_and_assets_are_embedded() {
        let app = App {
            settings: Arc::new(Settings {
                #[cfg(target_os = "linux")]
                image: String::new(),
                #[cfg(target_os = "linux")]
                image_id: String::new(),
                #[cfg(target_os = "linux")]
                box_binary: PathBuf::new(),
                #[cfg(target_os = "linux")]
                session_tmpfs_size_mib: 512,
                token: "test-token".into(),
                #[cfg(target_os = "linux")]
                file_preview: Default::default(),
                #[cfg(target_os = "linux")]
                http: Default::default(),
                #[cfg(target_os = "linux")]
                rootfs: Default::default(),
                registered_agents: Vec::new(),
                agents: Vec::new(),
                #[cfg(target_os = "linux")]
                proxy: None,
                #[cfg(target_os = "linux")]
                credential_gateway: None,
            }),
            shutdown: CancellationToken::new(),
            sessions: TaskTracker::new(),
            running: Default::default(),
            #[cfg(target_os = "linux")]
            proxy_peers: Default::default(),
            bridges: Default::default(),
            ended_viewers: Default::default(),
        };
        let id = "1234567890abcdef1234567890abcdef";
        let bridge = bridge::Client::new("sandbox", id);
        let viewer = bridge.viewer().to_owned();
        app.bridges.lock().unwrap().insert(id.into(), bridge);
        let router = router(app.clone());
        for (method, path, token, expected) in [
            (
                "GET",
                format!("/?monitor={id}"),
                viewer.as_str(),
                StatusCode::OK,
            ),
            (
                "GET",
                format!("/?monitor={id}&token={viewer}"),
                viewer.as_str(),
                StatusCode::OK,
            ),
            (
                "GET",
                "/?monitor=22222222222222222222222222222222".into(),
                viewer.as_str(),
                StatusCode::UNAUTHORIZED,
            ),
            (
                "GET",
                "/api/agents".into(),
                viewer.as_str(),
                StatusCode::UNAUTHORIZED,
            ),
            ("GET", "/api/agents".into(), "test-token", StatusCode::OK),
            (
                "GET",
                format!("/api/sessions/{id}/agent-payload?offset=0&length=33554433"),
                viewer.as_str(),
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                "POST",
                format!("/api/sessions/{id}/events"),
                viewer.as_str(),
                StatusCode::METHOD_NOT_ALLOWED,
            ),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                router.clone().oneshot(request).await.unwrap().status(),
                expected
            );
        }
        let removed = app.bridges.lock().unwrap().remove(id).unwrap();
        app.remember_ended_viewer(id.into(), removed.viewer().to_owned());
        for (path, token, expected) in [
            (format!("/?monitor={id}"), viewer.as_str(), StatusCode::OK),
            (
                format!("/api/sessions/{id}/events?offset=0"),
                viewer.as_str(),
                StatusCode::NOT_FOUND,
            ),
            (
                format!("/api/sessions/{id}/events?offset=0"),
                "wrong-token",
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let request = Request::builder()
                .uri(&path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                router.clone().oneshot(request).await.unwrap().status(),
                expected,
                "{path}"
            );
        }
        let unauthorized = router
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        assert!(unauthorized.headers().contains_key(header::CONTENT_SECURITY_POLICY));
        assert_eq!(unauthorized.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        for (path, expected) in [
            ("/", StatusCode::UNAUTHORIZED),
            ("/?token=wrong", StatusCode::UNAUTHORIZED),
            ("/?token=test-token", StatusCode::OK),
            ("/api/agents", StatusCode::UNAUTHORIZED),
            ("/api/agents?token=wrong", StatusCode::UNAUTHORIZED),
            ("/api/agents?token=test-token", StatusCode::OK),
            ("/assets/vendor/xterm.js", StatusCode::OK),
            ("/assets/workspace.mjs", StatusCode::OK),
            ("/assets/monitor.mjs", StatusCode::OK),
            ("/assets/observation.mjs", StatusCode::OK),
            ("/assets/agent-payload.mjs", StatusCode::OK),
            ("/assets/process-tree.mjs", StatusCode::OK),
            ("/assets/trace-view.mjs", StatusCode::OK),
            ("/assets/activity-model.mjs", StatusCode::OK),
            ("/assets/network-activity.mjs", StatusCode::OK),
            ("/assets/event-evidence.mjs", StatusCode::OK),
            ("/assets/event-filter.mjs", StatusCode::OK),
            ("/assets/event-description.mjs", StatusCode::OK),
            ("/assets/../../Cargo.toml", StatusCode::NOT_FOUND),
        ] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path}");
            if path == "/api/agents?token=test-token" {
                let body = axum::body::to_bytes(response.into_body(), 1024)
                    .await
                    .unwrap();
                assert!(
                    serde_json::from_slice::<Vec<serde_json::Value>>(&body)
                        .unwrap()
                        .is_empty()
                );
            }
        }
    }
}
