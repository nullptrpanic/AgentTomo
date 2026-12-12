//! Local interactive Web workbench (`agenttomo dashboard -c <eval.json>`).
pub mod server;

use std::{net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc};

use agenttomo_core::proxy::outbound::Proxy;
use clap::Args;
use tokio::{net::TcpListener, sync::watch};
use uuid::Uuid;

use crate::backend::{
    DashboardBackend,
    http::{HttpBackend, HttpBackendOptions},
};

#[derive(Args, Debug)]
pub struct DashboardArgs {
    /// Path to JSON evaluation config (`eval.json`, identical to `agenttomo-http -c`).
    #[arg(short = 'c', long)]
    pub config: PathBuf,

    /// Local loopback listen address (must be loopback, e.g. `127.0.0.1:7860` or `127.0.0.1:0`).
    #[arg(long, default_value = "127.0.0.1:7860")]
    pub listen: SocketAddr,

    /// Disable LLM judge calls even when configured in `eval.json`.
    #[arg(long)]
    pub no_judge: bool,

    /// Explicit HTTP CONNECT proxy override (`http://host:port`).
    #[arg(long, conflicts_with = "no_proxy")]
    pub proxy: Option<Proxy>,

    /// Force direct connections even if config specifies a proxy.
    #[arg(long, conflicts_with = "proxy")]
    pub no_proxy: bool,
}

pub async fn run(args: DashboardArgs) -> ExitCode {
    if !args.listen.ip().is_loopback() {
        eprintln!(
            "error: dashboard only binds to loopback addresses (got {}); refusing non-loopback bind",
            args.listen
        );
        return ExitCode::FAILURE;
    }

    let backend = match HttpBackend::from_options(HttpBackendOptions {
        config_path: args.config.clone(),
        no_judge: args.no_judge,
        proxy: args.proxy,
        no_proxy: args.no_proxy,
    }) {
        Ok(b) => Arc::new(b),
        Err(err) => {
            eprintln!("error: failed to initialize dashboard backend: {err}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind(args.listen).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("error: failed to bind dashboard listener on {}: {err}", args.listen);
            return ExitCode::FAILURE;
        }
    };
    let bound = match listener.local_addr() {
        Ok(addr) => addr,
        Err(err) => {
            eprintln!("error: failed to inspect bound listener address: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Separate CSPRNG tokens: `api_token` grants API access (stored per-origin in tab
    // sessionStorage), while `page_cookie_token` ONLY opens static `GET /` on F5 reload
    // and can never authorize any `/api/*` endpoint even if sent to another local port.
    let api_token = Uuid::new_v4().simple().to_string();
    let page_cookie_token = Uuid::new_v4().simple().to_string();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let host_display = if bound.is_ipv6() {
        format!("[{}]:{}", bound.ip(), bound.port())
    } else {
        bound.to_string()
    };
    eprintln!("AgentTomo Dashboard ready:");
    eprintln!("  URL: http://{host_display}/?token={api_token}");
    eprintln!("  Press Ctrl+C to stop.");

    let app = server::router_with_shutdown(
        backend.clone(),
        bound,
        api_token,
        page_cookie_token,
        shutdown_rx,
    );
    let backend_for_shutdown = backend.clone();
    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            eprintln!("\nShutting down AgentTomo Dashboard...");
            let _ = shutdown_tx.send(true);
            backend_for_shutdown.shutdown().await;
        })
        .await;

    if let Err(err) = serve_res {
        eprintln!("error: dashboard server exited with error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
