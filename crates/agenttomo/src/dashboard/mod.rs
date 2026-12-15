//! Local interactive Web workbench (`agenttomo dashboard -c <eval.json>`).
pub mod server;

use std::{
    future::Future, io, net::SocketAddr, path::PathBuf, process::ExitCode, sync::Arc,
    time::Duration,
};

use agenttomo_core::proxy::outbound::Proxy;
use clap::Args;
use tokio::{net::TcpListener, sync::watch};
use uuid::Uuid;

use crate::backend::{
    DashboardBackend,
    http::{HttpBackend, HttpBackendOptions, SHUTDOWN_TIMEOUT},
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
    let serve_res = serve_until_shutdown(
        listener,
        app,
        shutdown_tx,
        async {
            let _ = tokio::signal::ctrl_c().await;
            eprintln!("\nShutting down AgentTomo Dashboard...");
        },
        backend.shutdown(),
        SHUTDOWN_TIMEOUT,
    )
    .await;

    if let Err(err) = serve_res {
        eprintln!("error: dashboard server exited with error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn serve_until_shutdown(
    listener: TcpListener,
    app: axum::Router,
    shutdown_tx: watch::Sender<bool>,
    stop: impl Future<Output = ()> + Send + 'static,
    drain_backend: impl Future<Output = ()>,
    budget: Duration,
) -> io::Result<()> {
    let mut shutdown_rx = shutdown_tx.subscribe();
    // Axum keeps accepting connections until the signal future returns.
    // Notify SSE and stop accepting before waiting for remote sessions.
    let serve = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            stop.await;
            shutdown_tx.send_replace(true);
        })
        .into_future();
    tokio::pin!(serve);
    tokio::select! {
        result = &mut serve => {
            drain_backend.await;
            return result;
        }
        _ = shutdown_rx.changed() => {}
    }
    let (connections, ()) = tokio::join!(tokio::time::timeout(budget, serve), drain_backend);
    connections.map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out waiting for Dashboard HTTP connections to close",
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        sync::{Notify, oneshot},
        time::timeout,
    };

    #[tokio::test]
    async fn normal_connection_drains_while_backend_cleanup_is_pending() {
        check_connection_shutdown(false).await;
    }

    #[tokio::test]
    async fn stuck_connection_reports_a_shutdown_timeout() {
        check_connection_shutdown(true).await;
    }

    async fn check_connection_shutdown(stuck: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let started = Arc::new(Notify::new());
        let request = started.clone();
        let app = Router::new().route(
            "/",
            get(move || {
                let request = request.clone();
                async move {
                    request.notify_one();
                    if stuck {
                        std::future::pending::<()>().await;
                    }
                    "done"
                }
            }),
        );
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (release, cleanup) = oneshot::channel();
        let server = tokio::spawn(serve_until_shutdown(
            listener,
            app,
            shutdown_tx,
            async move { started.notified().await },
            async move { cleanup.await.unwrap() },
            Duration::from_millis(200),
        ));
        timeout(Duration::from_secs(2), async {
            let mut client = TcpStream::connect(address).await.unwrap();
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            shutdown_rx.wait_for(|&closing| closing).await.unwrap();
            if !stuck {
                let mut response = String::new();
                client.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 200"), "{response}");
                assert!(response.ends_with("done"), "{response}");
                assert!(!server.is_finished(), "backend cleanup is still pending");
            }
            release.send(()).unwrap();
            let result = server.await.unwrap();
            if stuck {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
            } else {
                result.unwrap();
            }
        })
        .await
        .unwrap();
    }
}
