//! Local interactive Web workbench (`agenttomo dashboard -c <eval.json>`).
pub mod server;

use std::{net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc};

use agenttomo_core::proxy::outbound::Proxy;
use clap::Args;
use tokio::net::TcpListener;
use uuid::Uuid;

use crate::backend::http::{HttpBackend, HttpBackendOptions};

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
        config_path: args.config,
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
            eprintln!("error: failed to bind {}: {err}", args.listen);
            return ExitCode::FAILURE;
        }
    };
    let bound = match listener.local_addr() {
        Ok(addr) => addr,
        Err(err) => {
            eprintln!("error: failed to inspect bound address: {err}");
            return ExitCode::FAILURE;
        }
    };

    let token = Uuid::new_v4().simple().to_string();
    let app = server::router(backend, bound, token.clone());
    let host = if bound.is_ipv6() {
        format!("[{}]:{}", bound.ip(), bound.port())
    } else {
        bound.to_string()
    };
    eprintln!("AgentTomo Dashboard ready:");
    eprintln!("  http://{host}/?token={token}");
    eprintln!("Press Ctrl+C to stop.");

    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    if let Err(err) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
    {
        eprintln!("error: dashboard server exited with error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
