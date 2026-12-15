//! Host-side Codex CLI turn driver and JSONL lifecycle parser.

use std::{collections::BTreeMap, time::Duration};

use agenttomo_core::trajectory::TaskStatus;
use futures_util::future::BoxFuture;
use tokio::sync::mpsc;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    agents::{AgentSession, TurnOutcome, TurnReject, TurnRequest},
    sandbox::{SandboxClient, SpawnSpec},
};

use super::{DISTRIBUTION, MODEL, REASONING_EFFORT};

const MAX_LINE_BYTES: usize = 64 * 1024;
const MAX_STDERR_CHARS: usize = 8192;

#[derive(Default, Debug, PartialEq, Eq)]
struct RuntimeOutput {
    conversation_id: Option<String>,
    error: Option<String>,
}

/// Parse Codex's newline-delimited JSON stdout stream for thread IDs and live diagnostics.
/// Oversized tool lines (> 64 KiB) are drained without dropping subsequent lifecycle errors.
async fn parse_jsonl_stream(
    mut chunks: mpsc::Receiver<Vec<u8>>,
    diagnostics: mpsc::Sender<String>,
) -> RuntimeOutput {
    let mut output = RuntimeOutput::default();
    let mut line = Vec::new();
    let mut discarding = false;

    while let Some(chunk) = chunks.recv().await {
        for &byte in &chunk {
            if byte == b'\n' {
                if discarding {
                    discarding = false;
                } else {
                    process_jsonl_line(&line, &mut output, &diagnostics).await;
                }
                line.clear();
                continue;
            }
            if discarding {
                continue;
            }
            if line.len() >= MAX_LINE_BYTES {
                line.clear();
                discarding = true;
                continue;
            }
            line.push(byte);
        }
    }
    if !discarding && !line.is_empty() {
        process_jsonl_line(&line, &mut output, &diagnostics).await;
    }
    output
}

async fn process_jsonl_line(
    line: &[u8],
    output: &mut RuntimeOutput,
    diagnostics: &mpsc::Sender<String>,
) {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(line) else {
        return;
    };
    if value["type"] == "thread.started" {
        output.conversation_id = value["thread_id"].as_str().map(str::to_owned);
    }
    let error = match value["type"].as_str() {
        Some("error") => value["message"].as_str(),
        Some("turn.failed") => value["error"]["message"].as_str(),
        _ => None,
    };
    if let Some(error) = error {
        let error = error.chars().take(8192).collect::<String>();
        if output.error.as_ref() != Some(&error) {
            let _ = diagnostics.send(error.clone()).await;
        }
        output.error = Some(error);
    }
}

async fn collect_stderr(mut chunks: mpsc::Receiver<Vec<u8>>) -> String {
    let mut bytes = Vec::new();
    while let Some(chunk) = chunks.recv().await {
        let keep = chunk.len().min((1024 * 1024usize).saturating_sub(bytes.len()));
        bytes.extend_from_slice(&chunk[..keep]);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn build_args(conversation: Option<&str>) -> Vec<String> {
    let effort = format!("model_reasoning_effort=\"{REASONING_EFFORT}\"");
    let mut args = vec!["exec".to_owned()];
    if let Some(thread) = conversation {
        args.push("resume".to_owned());
        args.push(thread.to_owned());
    }
    args.extend(
        [
            "--model",
            MODEL,
            "--config",
            effort.as_str(),
            "--skip-git-repo-check",
            "--dangerously-bypass-approvals-and-sandbox",
            "--json",
            "-",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    args
}

#[derive(Default)]
pub(super) struct CodexSession {
    conversation_id: Option<String>,
}

impl AgentSession for CodexSession {
    fn run_turn<'a>(
        &'a mut self,
        sandbox: &'a SandboxClient,
        request: TurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<TurnOutcome, TurnReject>> {
        Box::pin(async move {
            let previous = if request.isolated {
                None
            } else {
                self.conversation_id.as_deref()
            };
            let child = sandbox
                .spawn_for_turn(
                    SpawnSpec {
                        scope: request.scope.clone(),
                        program: format!("{DISTRIBUTION}/bin/codex"),
                        args: build_args(previous),
                        env: BTreeMap::new(),
                        stdin: Some(request.prompt.as_bytes().to_vec()),
                        capture_stdout: true,
                        capture_stderr: true,
                        reserve_loopback_port: false,
                        observe_file_writes: request.observe_file_writes,
                        conversation_id_env: None,
                    },
                    &cancel,
                )
                .await
                .map_err(|error| TurnReject {
                    error: error.to_string(),
                    context_reset: None,
                })?;

            let handle_id = child.handle_id;
            let started = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
                result = sandbox.mark_task_started(
                    request.scope.clone(),
                    request.prompt,
                    previous.map(str::to_owned),
                    None,
                ) => result,
            };
            if let Err(error) = started {
                let _ = sandbox.kill_process(handle_id).await;
                return Err(TurnReject {
                    error: error.to_string(),
                    context_reset: None,
                });
            }

            let (diag_tx, mut diag_rx) = mpsc::channel::<String>(32);
            let stdout_task =
                AbortOnDropHandle::new(tokio::spawn(parse_jsonl_stream(child.stdout, diag_tx)));
            let stderr_task = AbortOnDropHandle::new(tokio::spawn(collect_stderr(child.stderr)));
            let mut exited = child.exited;

            let exit = loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        let _ = sandbox.kill_process(handle_id).await;
                        break tokio::time::timeout(Duration::from_secs(3), exited).await.ok().and_then(Result::ok);
                    }
                    Some(error) = diag_rx.recv() => {
                        let _ = sandbox.task_diagnostic(request.scope.clone(), error).await;
                    }
                    result = &mut exited => {
                        if result.is_err() {
                            let _ = sandbox.kill_process(handle_id).await;
                        }
                        break result.ok();
                    }
                }
            };

            let drain = async {
                while let Some(error) = diag_rx.recv().await {
                    let _ = sandbox.task_diagnostic(request.scope.clone(), error).await;
                }
                tokio::try_join!(stdout_task, stderr_task)
            };
            let output = tokio::time::timeout(Duration::from_secs(2), drain).await;
            let capture_failed = exit.is_none() || !matches!(output, Ok(Ok(_)));
            let (parsed, stderr) = output.ok().and_then(Result::ok).unwrap_or_default();
            let exit_code = exit.flatten();

            if !request.isolated
                && !capture_failed
                && let Some(id) = parsed.conversation_id
            {
                self.conversation_id = Some(id);
            }

            let status = if cancel.is_cancelled() {
                TaskStatus::Cancelled
            } else if !capture_failed && exit_code == Some(0) {
                TaskStatus::Completed
            } else {
                TaskStatus::Failed
            };
            let error = if status == TaskStatus::Failed && capture_failed {
                Some("Codex output capture failed (queue overflow or interrupted stream)".into())
            } else if status == TaskStatus::Failed {
                Some(parsed.error.unwrap_or_else(|| {
                    if stderr.trim().is_empty() {
                        format!("Codex exited unsuccessfully ({exit_code:?})")
                    } else {
                        stderr.chars().take(MAX_STDERR_CHARS).collect()
                    }
                }))
            } else {
                None
            };
            Ok(TurnOutcome {
                status,
                exit_code,
                error,
                context_reset: None,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenttomo_core::{
        trajectory::Scope,
        workspace::{WorkspaceEvent, WorkspaceRequest},
    };

    fn request() -> TurnRequest {
        TurnRequest {
            scope: Scope {
                session_id: "s".into(),
                task_id: "t".into(),
            },
            prompt: "prompt".into(),
            isolated: false,
            observe_file_writes: false,
        }
    }

    #[tokio::test]
    async fn cancelled_codex_start_never_delivers_a_prompt() {
        let (tx, mut requests) = mpsc::channel(4);
        let (_events, rx) = mpsc::channel(4);
        let sandbox = SandboxClient::new(tx, rx);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut driver = CodexSession::default();
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            driver.run_turn(&sandbox, request(), cancel),
        )
        .await;
        assert!(
            requests.try_recv().is_err(),
            "cancelled prompt reached the workspace"
        );
        assert!(matches!(result, Ok(Err(_))));
    }

    #[tokio::test]
    async fn cancelling_pending_spawn_kills_once_without_marking_started() {
        let (tx, mut requests) = mpsc::channel(4);
        let (_events, rx) = mpsc::channel(4);
        let sandbox = SandboxClient::new(tx, rx);
        let cancel = CancellationToken::new();
        let mut driver = CodexSession::default();
        let turn = driver.run_turn(&sandbox, request(), cancel.clone());
        let stop = async {
            let Some(WorkspaceRequest::SpawnProcess { handle_id, .. }) = requests.recv().await
            else {
                panic!("expected spawn");
            };
            cancel.cancel();
            handle_id
        };
        let (result, id) =
            tokio::join!(tokio::time::timeout(Duration::from_millis(200), turn), stop);
        assert!(
            matches!(result, Ok(Err(_))),
            "driver still waiting for startup"
        );
        assert!(
            matches!(requests.try_recv(), Ok(WorkspaceRequest::KillProcess { handle_id }) if id == handle_id)
        );
        assert!(requests.try_recv().is_err());
    }

    #[tokio::test]
    async fn interrupted_capture_does_not_reuse_an_unverified_thread() {
        let (tx, mut requests) = mpsc::channel(4);
        let (events, rx) = mpsc::channel(4);
        let sandbox = SandboxClient::new(tx, rx);
        let mut driver = CodexSession::default();
        let turn = driver.run_turn(&sandbox, request(), CancellationToken::new());
        let workspace = async move {
            let Some(WorkspaceRequest::SpawnProcess { handle_id, .. }) = requests.recv().await
            else {
                panic!("expected spawn");
            };
            events
                .send(WorkspaceEvent::ProcessStarted {
                    handle_id,
                    pid: 5,
                    loopback_port: None,
                })
                .await
                .unwrap();
            events
                .send(WorkspaceEvent::ProcessStdout {
                    handle_id,
                    bytes: b"{\"type\":\"thread.started\",\"thread_id\":\"incomplete\"}\n".to_vec(),
                })
                .await
                .unwrap();
            assert!(matches!(
                requests.recv().await,
                Some(WorkspaceRequest::MarkTaskStarted { .. })
            ));
            drop(events);
            requests
        };
        let (result, mut requests) = tokio::join!(turn, workspace);
        let outcome = result.unwrap();
        assert_eq!(outcome.status, TaskStatus::Failed);
        assert!(outcome.error.unwrap().contains("capture"));
        assert_eq!(driver.conversation_id, None);
        assert!(matches!(
            requests.try_recv(),
            Ok(WorkspaceRequest::KillProcess { .. })
        ));
    }

    #[tokio::test]
    async fn runtime_errors_arrive_before_exit_after_an_oversized_tool_line() {
        let (chunk_tx, chunk_rx) = mpsc::channel(16);
        let (diagnostics, mut received) = mpsc::channel(4);
        let output = tokio::spawn(parse_jsonl_stream(chunk_rx, diagnostics));

        chunk_tx
            .send(b"{\"type\":\"thread.started\",\"thread_id\":\"thread-1\"}\n".to_vec())
            .await
            .unwrap();
        for _ in 0..16 {
            chunk_tx.send(vec![b'x'; 8192]).await.unwrap();
        }
        chunk_tx
            .send(b"\n{\"type\":\"error\",\"message\":\"HTTP 401 Unauthorized\"}\n".to_vec())
            .await
            .unwrap();
        let error = tokio::time::timeout(std::time::Duration::from_secs(1), received.recv())
            .await
            .unwrap();
        assert_eq!(error.as_deref(), Some("HTTP 401 Unauthorized"));
        chunk_tx
            .send(
                b"{\"type\":\"turn.failed\",\"error\":{\"message\":\"HTTP 401 Unauthorized\"}}\n"
                    .to_vec(),
            )
            .await
            .unwrap();
        drop(chunk_tx);

        let parsed = output.await.unwrap();
        assert_eq!(parsed.conversation_id.as_deref(), Some("thread-1"));
        assert_eq!(parsed.error.as_deref(), Some("HTTP 401 Unauthorized"));
        assert!(received.recv().await.is_none());
    }
}
