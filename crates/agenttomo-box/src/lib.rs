//! Linux sandbox runtime, process/file/network collectors, and container-side record server.
#![cfg(target_os = "linux")]
pub mod agent;
pub mod cli;
mod collectors;
pub mod execution;
pub mod network;
mod process;
pub mod proxy;
pub mod recording;
pub mod records;
mod syscall;
mod terminal;
mod timing;
mod tracing;

pub use agenttomo_core::proxy::outbound::Proxy;
use clap::Parser;
use std::process::ExitCode;
use std::sync::Arc;
use tokio::runtime::Builder;

/// Extensible runtime options for embedding `agenttomo-box` as a library.
///
/// Construct with [`CliOptions::default`] and chain `with_*` builders so future
/// extension points remain backwards-compatible for downstream crates.
#[derive(Clone)]
pub struct CliOptions {
    model_detector: Arc<dyn agent::ModelDetector>,
    proxy: Option<Proxy>,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            model_detector: agent::default_detector(),
            proxy: None,
        }
    }
}

impl CliOptions {
    /// Override or wrap the model-protocol recognition plugin used by HTTP capture.
    pub fn with_model_detector(mut self, detector: Arc<dyn agent::ModelDetector>) -> Self {
        self.model_detector = detector;
        self
    }

    pub fn model_detector(&self) -> &Arc<dyn agent::ModelDetector> {
        &self.model_detector
    }

    /// Configure a default upstream HTTP CONNECT proxy for `run` when neither
    /// `--proxy` nor `--no-proxy` is passed on the command line.
    pub fn with_proxy(mut self, proxy: Proxy) -> Self {
        self.proxy = Some(proxy);
        self
    }

    pub fn proxy(&self) -> Option<&Proxy> {
        self.proxy.as_ref()
    }
}

pub fn run_cli(options: CliOptions) -> ExitCode {
    let cli = cli::Cli::parse();
    if let cli::Command::Tracee {
        command,
        trust_ca,
        trust_overlay,
        root_session,
        sandbox_session,
        root_overlay_directory,
        rootfs,
    } = &cli.command
    {
        return ExitCode::from(execution::child::exec(
            command,
            *trust_ca,
            trust_overlay.as_deref(),
            *root_session,
            sandbox_session.as_deref(),
            root_overlay_directory.as_deref(),
            &rootfs.options(),
        ));
    }
    let result = Builder::new_current_thread()
        .enable_all()
        .build()
        .and_then(|runtime| {
            let result = runtime.block_on(async {
                match cli.command {
                    cli::Command::Run(run_args) => {
                        let proxy = if run_args.no_proxy {
                            None
                        } else {
                            run_args.proxy.or(options.proxy)
                        };
                        execution::run(
                            &run_args.command,
                            run_args.output_dir.as_deref(),
                            run_args.file_preview.limits(),
                            run_args.http.options(),
                            run_args.rootfs.options(),
                            proxy,
                        )
                        .await
                    }
                    cli::Command::Workspace => agent::workspace::run().await,
                    cli::Command::Records { session } => {
                        records::serve(&session).await.map(|()| 0)
                    }
                    cli::Command::Collector {
                        command,
                        output_dir,
                        terminal,
                        file_preview,
                        http,
                        rootfs,
                        session,
                        proxy,
                    } => {
                        let result = async {
                            let (proxy, workspace) = if let Some(id) = &session {
                                if output_dir
                                    != std::path::Path::new(records::sandbox::ROOT)
                                        .join(id)
                                        .join("run")
                                {
                                    return Err(std::io::Error::other(
                                        "invalid sandbox output directory",
                                    ));
                                }
                                records::sandbox::initialize(id).await?
                            } else {
                                (proxy, agent::workspace::load_spec()?)
                            };
                            execution::collector::run(
                                &command,
                                &output_dir,
                                execution::collector::Config {
                                    with_terminal: terminal,
                                    sandbox_session: session.clone(),
                                    preview_limits: file_preview.limits(),
                                    http: http.options(),
                                    rootfs: rootfs.options(),
                                    proxy,
                                    rules: agent::observation_rules(workspace.as_ref()),
                                    detector: options.model_detector,
                                },
                            )
                            .await?;
                            if let Some(id) = &session {
                                records::sandbox::completed(id).await?;
                            }
                            Ok::<_, std::io::Error>(())
                        }
                        .await;
                        if let Err(error) = &result {
                            let _ = execution::protocol::send(
                                &mut tokio::io::stdout(),
                                &execution::protocol::Message::Error(error.to_string()),
                            )
                            .await;
                        }
                        result.map(|()| 0)
                    }
                    cli::Command::Tracee { .. } => unreachable!("handled before runtime creation"),
                }
            });
            // CLI stdin can leave an uncancellable blocking read. Logs are already
            // flushed; do not hold the foreground open waiting for that read.
            runtime.shutdown_background();
            result
        });
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("agenttomo-box: {error}");
            ExitCode::from(125)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, Method, Uri};

    struct NeverDetect;
    impl agent::ModelDetector for NeverDetect {
        fn detect(&self, _: &agent::RequestHead<'_>) -> Option<Arc<dyn agent::ModelProtocol>> {
            None
        }
    }

    #[test]
    fn cli_options_defaults_to_builtin_detector_and_supports_override() {
        let uri: Uri = "/v1/responses".parse().unwrap();
        let headers = HeaderMap::new();
        let head = agent::RequestHead::new(&Method::POST, Some("api.openai.com"), &uri, &headers);

        let default_opts = CliOptions::default();
        assert_eq!(
            default_opts
                .model_detector()
                .detect(&head)
                .map(|p| p.id().to_owned())
                .as_deref(),
            Some("openai.responses")
        );

        let custom_opts = CliOptions::default().with_model_detector(Arc::new(NeverDetect));
        assert!(custom_opts.model_detector().detect(&head).is_none());
        assert!(default_opts.proxy().is_none());

        let proxy: Proxy = "http://127.0.0.1:8118".parse().unwrap();
        let proxied_opts = CliOptions::default().with_proxy(proxy.clone());
        assert_eq!(proxied_opts.proxy(), Some(&proxy));
    }
}
