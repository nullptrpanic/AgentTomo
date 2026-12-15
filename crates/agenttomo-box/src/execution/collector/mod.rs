//! Long-lived owner of tracing, recording, and the built-in proxy.

mod input;

use std::ffi::OsStr;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::pipe::Receiver;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::protocol::{self, Message};
use super::streams::{Output, Streams};
use crate::recording::Recording;
use crate::tracing::{self, Event};

nix::ioctl_read_bad!(bytes_available, nix::libc::FIONREAD, nix::libc::c_int);

pub(crate) struct Config {
    pub with_terminal: bool,
    pub sandbox_session: Option<String>,
    pub preview_limits: crate::recording::file_preview::Limits,
    pub http: crate::proxy::http::Options,
    pub rootfs: super::rootfs::Options,
    pub proxy: Option<crate::proxy::outbound::Proxy>,
    pub rules: crate::agent::ObservationRules,
    pub detector: Arc<dyn crate::agent::ModelDetector>,
}

pub(crate) async fn run(command: &OsStr, directory: &Path, config: Config) -> io::Result<()> {
    let parent_lost = signal(SignalKind::user_defined1())?;
    let (mut recording, input_log) = Recording::create(
        command,
        directory,
        config.preview_limits,
        config.http.enabled,
        config.rules.private_paths,
    )
    .await?;
    let collect_config = CollectConfig {
        with_terminal: config.with_terminal,
        sandbox_session: config.sandbox_session,
        capture_files: config.preview_limits.enabled(),
        http: config.http,
        rootfs: config.rootfs,
        proxy: config.proxy,
        runtime_executables: config.rules.runtime_executables,
        detector: config.detector,
    };
    let result = collect(
        command,
        input_log,
        &mut recording,
        parent_lost,
        collect_config,
    )
    .await;
    if let Err(error) = &result {
        let _ = recording.finish().await;
        let _ = recording.status("failed", Some(&error.to_string())).await;
    }
    result
}

struct CollectConfig {
    with_terminal: bool,
    sandbox_session: Option<String>,
    capture_files: bool,
    http: crate::proxy::http::Options,
    rootfs: super::rootfs::Options,
    proxy: Option<crate::proxy::outbound::Proxy>,
    runtime_executables: Vec<String>,
    detector: Arc<dyn crate::agent::ModelDetector>,
}

async fn collect(
    command: &OsStr,
    input_log: File,
    recording: &mut Recording,
    mut parent_lost: Signal,
    config: CollectConfig,
) -> io::Result<()> {
    let CollectConfig {
        with_terminal,
        sandbox_session,
        capture_files,
        http,
        rootfs,
        proxy,
        runtime_executables,
        detector,
    } = config;
    nix::sys::prctl::set_child_subreaper(true)?;
    let root = rootfs.enabled.then(super::rootfs::Root::new).transpose()?;
    let (observations, mut proxy_events) = mpsc::channel(256);
    let agents = crate::agent::Hub::with_runtimes(runtime_executables);
    let (agent_actions, actions) = mpsc::channel(64);
    let (workspace_events_tx, mut workspace_events_rx) =
        mpsc::channel::<agenttomo_core::workspace::WorkspaceEvent>(128);
    let reports = std::env::var_os("AGENTTOMO_WORKSPACE")
        .filter(|_| with_terminal)
        .map(|_| crate::collectors::file::report::Watch::default());
    let mut agent_task = reports.clone().map(|reports| {
        tokio::spawn(crate::agent::workspace::drive(
            actions,
            workspace_events_tx,
            observations.clone(),
            agents.clone(),
            reports,
        ))
    });
    let inspection = crate::proxy::http::Inspection::create_with_detector(
        recording.directory(),
        http,
        agents.clone(),
        detector,
    )
    .await?;
    let trust = inspection
        .as_ref()
        .map(|inspection| super::trust::Overlay::new(&inspection.authority.pem, !rootfs.enabled))
        .transpose()?;
    let registry = crate::network::association::Registry::with_agents(agents.clone());
    let associations = registry.clone();
    let (network, endpoints) = oneshot::channel::<crate::network::Endpoints>();
    let scope_finished = CancellationToken::new();
    let scope = scope_finished.clone();
    let clear_proxy_environment = proxy.is_some();
    let mut proxy_task = tokio::spawn(async move {
        let endpoints = endpoints.await.map_err(io::Error::other)?;
        tokio::try_join!(
            crate::proxy::tcp::run(
                endpoints.tcp,
                associations.clone(),
                observations.clone(),
                scope.clone(),
                inspection,
                proxy,
            ),
            crate::proxy::udp::run(endpoints.udp, associations, observations, scope),
        )?;
        Ok::<_, io::Error>(())
    });
    let (events_tx, mut events) = mpsc::channel(256);
    let thread = tracing::spawn(
        tracing::Launch {
            reports,
            command: command.to_owned(),
            with_terminal,
            sandbox_session,
            capture_files,
            clear_proxy_environment,
            trust_overlay: trust.as_ref().map(super::trust::Overlay::handoff),
            root_overlay: root.as_ref().map(|root| (root.path().to_owned(), rootfs)),
        },
        events_tx,
        registry,
        network,
        agents.clone(),
    )?;
    let (pid, streams) = match events.recv().await {
        Some(Event::Started { pid, streams }) => (pid, streams),
        Some(Event::Failed(error)) => return Err(io::Error::other(error)),
        _ => return Err(io::Error::other("tracer ended before starting the command")),
    };
    let Streams {
        input: stdin,
        mut stdout,
        mut stderr,
        terminal,
    } = Streams::new(streams)?;
    // This process's stdin is a private pipe; take sole ownership of fd 0.
    let input = Receiver::from_owned_fd(unsafe { OwnedFd::from_raw_fd(0) })?;
    let (stop_input, stopped) = oneshot::channel();
    let mut stop_input = Some(stop_input);
    let (ack, mut acknowledgements) = mpsc::channel(8);
    let mut input = tokio::spawn(input::record(
        input,
        stdin,
        terminal,
        input_log,
        stopped,
        agent_actions,
        ack,
    ));
    let mut frontend = Some(tokio::io::stdout());
    protocol::send(frontend.as_mut().unwrap(), &Message::Started { pid }).await?;
    let mut out_buffer = [0; 8192];
    let mut err_buffer = [0; 8192];
    let mut stdout_open = true;
    let mut stderr_open = stderr.is_some();
    let mut input_done = false;
    let mut root_exited = false;
    let mut tracing_done = false;
    let mut proxy_done = false;
    let mut proxy_exited = false;
    loop {
        if tracing_done && proxy_done && proxy_exited {
            break;
        }
        tokio::select! {
            result = async { match &mut agent_task { Some(task) => task.await, None => std::future::pending().await } } => {
                result.map_err(io::Error::other)??;
                agent_task = None;
            },
            Some(()) = acknowledgements.recv() => {
                if let Some(output) = frontend.as_mut() { protocol::send(output, &Message::InputAck).await?; }
            }
            Some(event) = workspace_events_rx.recv() => {
                if let Some(output) = frontend.as_mut() { protocol::send(output, &Message::Workspace(event)).await?; }
            }
            result = recording.writer_failure() => result?,
            event = events.recv(), if !tracing_done => match event {
                Some(Event::Process { kind, data }) => { recording.event("ptrace", kind, data).await?; },
                Some(Event::FileOpen(opened)) => { recording.file_open(opened).await?; },
                Some(Event::RootExit(code)) => {
                    if let Some(task) = agent_task.take() { task.abort(); }
                    // Drain a snapshot, not EOF or an unbounded busy pipe.
                    if let Some(stop) = stop_input.take() { let _ = stop.send(()); }
                    if !input_done { (&mut input).await.map_err(io::Error::other)??; input_done = true; }
                    drain(stdout.as_mut(), &mut recording.stdout, &mut frontend, true).await?;
                    if let Some(stderr) = stderr.as_mut() {
                        drain(stderr.as_mut(), &mut recording.stderr, &mut frontend, false).await?;
                    }
                    recording.root_exit(code).await?;
                    // This call runs on the worker's main OS thread, which
                    // inherited PDEATHSIG from the foreground's pre_exec.
                    nix::sys::prctl::set_pdeathsig(None)?;
                    if let Some(mut output) = frontend.take() {
                        protocol::send(&mut output, &Message::RootExit(code)).await?;
                    }
                    root_exited = true;
                }
                Some(Event::Finished) => { tracing_done = true; scope_finished.cancel(); },
                Some(Event::Failed(error)) => return Err(io::Error::other(error)),
                _ => return Err(io::Error::other("tracer closed without completing collection")),
            },
            event = proxy_events.recv(), if !proxy_done => match event {
                Some(event) => { recording.event(event.source, event.kind, event.data).await?; },
                None => proxy_done = true,
            },
            result = &mut proxy_task, if !proxy_exited => {
                finish_proxy(
                    result.map_err(io::Error::other).and_then(|r| r),
                    &mut proxy_events,
                    async |event| recording.event(event.source, event.kind, event.data).await,
                ).await?;
                proxy_exited = true;
            },
            count = stdout.read(&mut out_buffer), if stdout_open => {
                let count = count?;
                stdout_open = count != 0;
                record_output(&out_buffer[..count], &mut recording.stdout, &mut frontend, true).await?;
            }
            count = async { stderr.as_mut().expect("enabled stderr").read(&mut err_buffer).await }, if stderr_open => {
                let count = count?;
                stderr_open = count != 0;
                record_output(&err_buffer[..count], &mut recording.stderr, &mut frontend, false).await?;
            }
            result = &mut input, if !input_done => {
                input_done = true;
                result.map_err(io::Error::other)??;
            }
            _ = parent_lost.recv(), if !root_exited => {
                return Err(io::Error::other("foreground exited before root completion"));
            }
        }
    }
    if !root_exited {
        return Err(io::Error::other(
            "tracer finished without a root exit status",
        ));
    }
    drain(stdout.as_mut(), &mut recording.stdout, &mut frontend, true).await?;
    if let Some(stderr) = stderr.as_mut() {
        drain(stderr.as_mut(), &mut recording.stderr, &mut frontend, false).await?;
    }
    recording.finish().await?;
    // Finished is the final message; the join cannot wait on a live tracee.
    thread
        .join()
        .map_err(|_| io::Error::other("tracer thread panicked"))?;
    recording.status("complete", None).await
}

async fn finish_proxy(
    result: io::Result<()>,
    events: &mut mpsc::Receiver<crate::recording::Observation>,
    mut record: impl AsyncFnMut(crate::recording::Observation) -> io::Result<()>,
) -> io::Result<()> {
    if result.is_err() {
        // The producer may have queued a loss marker just before returning
        // an error. Other producers still own senders, so never wait for EOF.
        // A blocked recording sink must not replace or indefinitely delay
        // the original proxy failure.
        let pending = events.len();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            for _ in 0..pending {
                let Ok(event) = events.try_recv() else { break };
                if record(event).await.is_err() {
                    break;
                }
            }
        })
        .await;
    }
    result
}

async fn record_output(
    bytes: &[u8],
    log: &mut File,
    frontend: &mut Option<tokio::io::Stdout>,
    stdout: bool,
) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    log.write_all(bytes).await?;
    if let Some(output) = frontend.as_mut() {
        let message = if stdout {
            Message::Stdout(bytes.to_vec())
        } else {
            Message::Stderr(bytes.to_vec())
        };
        protocol::send(output, &message).await?;
    }
    Ok(())
}

async fn drain(
    pipe: &mut dyn Output,
    log: &mut File,
    frontend: &mut Option<tokio::io::Stdout>,
    stdout: bool,
) -> io::Result<()> {
    let mut queued = 0;
    // FIONREAD snapshots bytes in this pipe. This process is its sole reader.
    unsafe {
        bytes_available(pipe.as_raw_fd(), &mut queued)?;
    }
    let mut remaining = queued as usize;
    let mut buffer = [0; 8192];
    while remaining != 0 {
        let count = remaining.min(buffer.len());
        pipe.read_exact(&mut buffer[..count]).await?;
        record_output(&buffer[..count], log, frontend, stdout).await?;
        remaining -= count;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recording::Observation;
    use serde_json::json;

    #[tokio::test]
    async fn failed_proxy_drains_only_the_pending_snapshot_including_loss_marker() {
        let (tx, mut rx) = mpsc::channel(4);
        for kind in ["agent.message", "agent.capture.error"] {
            tx.try_send(Observation::new("tcp_proxy", kind, json!({})))
                .unwrap();
        }
        let mut recorded = Vec::new();
        let error = finish_proxy(
            Err(io::Error::other("semantic capture overloaded")),
            &mut rx,
            async |event| {
                recorded.push(event.kind.into_owned());
                tx.try_send(Observation::new("agent", "later", json!({})))
                    .unwrap();
                Ok(())
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "semantic capture overloaded");
        assert_eq!(recorded, ["agent.message", "agent.capture.error"]);
        assert_eq!(rx.len(), 2);
    }

    #[tokio::test]
    async fn failed_proxy_does_not_wait_forever_for_a_blocked_recording_sink() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(Observation::new(
            "tcp_proxy",
            "agent.capture.error",
            json!({}),
        ))
        .unwrap();
        let failure = finish_proxy(Err(io::Error::other("original")), &mut rx, async |_| {
            std::future::pending().await
        });
        let error = tokio::time::timeout(std::time::Duration::from_secs(3), failure)
            .await
            .unwrap()
            .unwrap_err();
        assert!(rx.is_empty());
        assert_eq!(error.to_string(), "original");
    }

    #[tokio::test]
    async fn proxy_failure_survives_a_failed_final_recording_attempt() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(Observation::new(
            "tcp_proxy",
            "agent.capture.error",
            json!({}),
        ))
        .unwrap();
        let error = finish_proxy(Err(io::Error::other("original")), &mut rx, async |_| {
            Err(io::Error::other("recording unavailable"))
        })
        .await
        .unwrap_err();
        assert!(rx.is_empty());
        assert_eq!(error.to_string(), "original");
    }
}
