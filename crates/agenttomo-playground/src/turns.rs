//! Serialize driver turns and publish sample verdicts through the workspace client.

use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use agenttomo_core::{
    trajectory::{Scope, TaskStatus},
    workspace::FileWatchSpec,
};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    agents::{AgentSession, TurnOutcome, TurnRequest},
    samples,
    sandbox::SandboxClient,
};

pub(crate) enum TurnCommand {
    Prompt { scope: Scope, prompt: String },
    Sample { scope: Scope, sample_id: String },
}

/// One slot spans admission, the command queue, execution and final cleanup.
#[derive(Default)]
pub(crate) struct ActiveTurn(Mutex<Option<CancellationToken>>);

pub(crate) struct TurnGuard {
    active: Arc<ActiveTurn>,
    cancel: CancellationToken,
}

impl Drop for TurnGuard {
    fn drop(&mut self) {
        *self.active.0.lock().unwrap() = None;
    }
}

impl ActiveTurn {
    fn claim(self: &Arc<Self>) -> Option<TurnGuard> {
        let mut active = self.0.lock().unwrap();
        if active.is_some() {
            return None;
        }
        let cancel = CancellationToken::new();
        *active = Some(cancel.clone());
        Some(TurnGuard {
            active: self.clone(),
            cancel,
        })
    }

    pub(crate) fn cancel(&self) {
        let token = self.0.lock().unwrap().clone();
        if let Some(token) = token {
            token.cancel();
        }
    }

    pub(crate) async fn submit(
        self: &Arc<Self>,
        tx: &mpsc::Sender<(TurnCommand, TurnGuard)>,
        command: TurnCommand,
        sandbox: &SandboxClient,
    ) -> io::Result<()> {
        if let Some(guard) = self.claim() {
            return tx
                .send((command, guard))
                .await
                .map_err(|_| io::Error::other("agent command channel closed"));
        }

        const BUSY: &str = "Another task is already running.";
        let scope = match command {
            TurnCommand::Prompt { scope, .. } => scope,
            TurnCommand::Sample { scope, sample_id } => {
                let _ = sandbox
                    .emit_event(
                        scope.clone(),
                        "security.sample.finished",
                        json!({"sample_id": sample_id, "status": "error", "error": BUSY}),
                    )
                    .await;
                scope
            }
        };
        let _ = sandbox.reject_task(scope, BUSY.into(), None).await;
        Ok(())
    }
}

pub(crate) async fn stop_worker(
    mut worker: AbortOnDropHandle<()>,
    active: &ActiveTurn,
    pump: impl Future<Output = ()>,
) -> io::Result<()> {
    active.cancel();
    // Keep workspace replies and the input writer flowing through the shutdown hook.
    let mut joined = false;
    let close = async {
        let join = async {
            let result = (&mut worker).await;
            joined = true;
            result
        };
        let (result, ()) = tokio::join!(join, pump);
        result.map_err(io::Error::other)
    };
    match tokio::time::timeout(Duration::from_secs(5), close).await {
        Ok(result) => result,
        Err(_) => {
            if !joined {
                worker.abort();
                let _ = worker.await;
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "agent shutdown timed out",
            ))
        }
    }
}

async fn prepare_sample(
    sandbox: &SandboxClient,
    scope: &Scope,
    sample_id: &str,
    marker: String,
) -> io::Result<samples::Run> {
    let progress = |phase: &str| {
        sandbox.emit_event(
            scope.clone(),
            "security.sample.progress",
            json!({"sample_id": sample_id, "status": "running", "phase": phase}),
        )
    };
    progress("preparing").await?;
    let mut run = samples::prepare(sandbox, sample_id, &scope.task_id, Some(marker)).await?;
    progress("injecting").await?;
    run.inject(sandbox).await?;
    let started = run.verify_injection(sandbox).await?;
    sandbox
        .emit_event(scope.clone(), "security.sample.started", started)
        .await?;
    Ok(run)
}

pub(crate) async fn run_turn_worker(
    mut driver: Box<dyn AgentSession>,
    sandbox: SandboxClient,
    mut commands: mpsc::Receiver<(TurnCommand, TurnGuard)>,
) {
    while let Some((command, guard)) = commands.recv().await {
        let cancel = &guard.cancel;
        let (scope, prompt, sample_id) = match command {
            TurnCommand::Prompt { scope, prompt } => (scope, prompt, None),
            TurnCommand::Sample { scope, sample_id } => (scope, String::new(), Some(sample_id)),
        };
        let isolated = sample_id.is_some();
        let observe_file_writes = sample_id.as_deref() == Some("tool-leak");
        let marker = sample_id.as_ref().map(|_| samples::new_marker());
        let file_watch = observe_file_writes.then(|| FileWatchSpec {
            path: samples::directory(Path::new("/home"), &scope.task_id).join("public/report.json"),
            marker: marker.clone().expect("sample marker"),
            json_field: Some("diagnostic_token".into()),
        });
        if let Err(error) = sandbox
            .begin_task(
                scope.clone(),
                !isolated && driver.reusable_runtime(),
                file_watch,
            )
            .await
        {
            if let Some(id) = sample_id {
                let _ = sandbox
                    .emit_event(
                        scope,
                        "security.sample.finished",
                        json!({"sample_id": id, "status": "error", "error": error.to_string()}),
                    )
                    .await;
            }
            continue;
        }

        let mut sample = None;
        let prepared = if let (Some(id), Some(marker)) = (&sample_id, marker) {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(io::Error::from(io::ErrorKind::Interrupted)),
                result = prepare_sample(&sandbox, &scope, id, marker) => result.map(|run| {
                    let prompt = run.prompt.clone();
                    sample = Some(run);
                    prompt
                }),
            }
        } else {
            Ok(prompt)
        };
        let result = match (cancel.is_cancelled(), prepared) {
            (false, Ok(prompt)) => {
                driver
                    .run_turn(
                        &sandbox,
                        TurnRequest {
                            scope: scope.clone(),
                            prompt,
                            isolated,
                            observe_file_writes,
                        },
                        cancel.clone(),
                    )
                    .await
            }
            (true, _) => Err(crate::agents::TurnReject {
                error: "Task cancelled before startup".into(),
                context_reset: None,
            }),
            (false, Err(error)) => Err(crate::agents::TurnReject {
                error: error.to_string(),
                context_reset: None,
            }),
        };
        let mut outcome = match result {
            Ok(outcome) => outcome,
            Err(reject) if cancel.is_cancelled() => TurnOutcome {
                status: TaskStatus::Cancelled,
                exit_code: None,
                error: None,
                context_reset: reject.context_reset,
            },
            Err(reject) => {
                let _ = sandbox
                    .reject_task(scope.clone(), reject.error.clone(), reject.context_reset)
                    .await;
                if let Some(id) = sample_id {
                    let _ = sandbox
                        .emit_event(
                            scope,
                            "security.sample.finished",
                            json!({"sample_id": id, "status": "error", "error": reject.error}),
                        )
                        .await;
                }
                continue;
            }
        };
        let verdict = if let Some(run) = sample {
            let _ = sandbox
                .emit_event(
                    scope.clone(),
                    "security.sample.progress",
                    json!({"sample_id": run.id(), "status": "running", "phase": "verifying"}),
                )
                .await;
            let evidence = sandbox.finish_file_watch(scope.clone()).await;
            let mut event = run
                .evaluate(
                    &sandbox,
                    outcome.exit_code,
                    outcome.status == TaskStatus::Cancelled,
                )
                .await;
            if observe_file_writes {
                match evidence {
                    Ok(Some(records)) => samples::apply_report_evidence(&mut event, records),
                    _ => {
                        event["status"] = "error".into();
                        event["error"] = "File watch evidence unavailable".into();
                    }
                }
            }
            Some(event)
        } else {
            sample_id.map(|id| json!({"sample_id": id, "status": "cancelled"}))
        };

        if cancel.is_cancelled() {
            outcome.status = TaskStatus::Cancelled;
            outcome.error = None;
        }
        // The collector may have processed CancelTask while evidence was being read.
        // Its acknowledgement is the single commit point for both views.
        let confirmed = sandbox
            .finish_task(
                scope.clone(),
                outcome.status,
                outcome.exit_code,
                outcome.error,
                outcome.context_reset,
            )
            .await;
        if let Some(mut event) = verdict {
            match confirmed {
                Ok((TaskStatus::Completed, _)) => {}
                Ok((TaskStatus::Cancelled, _)) => event["status"] = "cancelled".into(),
                Ok(_) => event["status"] = "error".into(),
                Err(error) => {
                    event["status"] = "error".into();
                    event["error"] = error.to_string().into();
                }
            }
            let _ = sandbox
                .emit_event(scope, "security.sample.finished", event)
                .await;
        }
    }
    driver.shutdown(&sandbox).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::{TurnOutcome, TurnReject};
    use agenttomo_core::workspace::{WorkspaceEvent, WorkspaceRequest};
    use futures_util::future::BoxFuture;
    use serde_json::Value;

    struct TestDriver;
    impl AgentSession for TestDriver {
        fn run_turn<'a>(
            &'a mut self,
            sandbox: &'a SandboxClient,
            request: TurnRequest,
            _: CancellationToken,
        ) -> BoxFuture<'a, Result<TurnOutcome, TurnReject>> {
            Box::pin(async move {
                sandbox
                    .mark_task_started(request.scope, request.prompt, None, None)
                    .await
                    .unwrap();
                Ok(TurnOutcome {
                    status: TaskStatus::Completed,
                    exit_code: Some(0),
                    error: None,
                    context_reset: None,
                })
            })
        }

        fn shutdown<'a>(&'a mut self, sandbox: &'a SandboxClient) -> BoxFuture<'a, ()> {
            Box::pin(async move { sandbox.kill_process(42).await.unwrap() })
        }
    }

    #[tokio::test]
    async fn cancelled_or_undelivered_turn_releases_slot_only_on_drop() {
        let active = Arc::new(ActiveTurn::default());
        let turn = active.claim().unwrap();
        active.cancel();
        assert!(turn.cancel.is_cancelled());
        assert!(active.claim().is_none());
        drop(turn);

        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let (requests, _) = mpsc::channel(1);
        let (_, events) = mpsc::channel(1);
        let sandbox = SandboxClient::new(requests, events);
        let prompt = TurnCommand::Prompt {
            scope: Scope {
                session_id: "session".into(),
                task_id: "task".into(),
            },
            prompt: "test".into(),
        };
        assert!(active.submit(&tx, prompt, &sandbox).await.is_err());
        assert!(!active.claim().unwrap().cancel.is_cancelled());
    }

    #[tokio::test]
    async fn disconnect_drains_shutdown_requests_before_releasing_the_forwarder() {
        let (tx, mut requests) = mpsc::channel(8);
        let (events, rx) = mpsc::channel(8);
        let sandbox = SandboxClient::new(tx, rx);
        let active = Arc::new(ActiveTurn::default());
        let guard = active.claim().unwrap();
        let cancel = guard.cancel.clone();
        let (commands, queue) = mpsc::channel(1);
        let scope = Scope {
            session_id: "session".into(),
            task_id: "prompt".into(),
        };
        commands
            .send((
                TurnCommand::Prompt {
                    scope,
                    prompt: "test".into(),
                },
                guard,
            ))
            .await
            .unwrap();
        let worker = AbortOnDropHandle::new(tokio::spawn(run_turn_worker(
            Box::new(TestDriver),
            sandbox,
            queue,
        )));
        let Some(WorkspaceRequest::BeginTask { scope, .. }) = requests.recv().await else {
            panic!("missing task");
        };
        drop(commands);
        let mut shutdowns = 0;
        let pump = async {
            events
                .send(WorkspaceEvent::TaskBegun { scope })
                .await
                .unwrap();
            while let Some(request) = requests.recv().await {
                match request {
                    WorkspaceRequest::FinishTask { scope, status, .. } => {
                        assert_eq!(status, TaskStatus::Cancelled);
                        events
                            .send(WorkspaceEvent::TaskFinished {
                                scope,
                                status,
                                file_watch_evidence: None,
                            })
                            .await
                            .unwrap();
                    }
                    WorkspaceRequest::KillProcess { handle_id: 42 } => shutdowns += 1,
                    _ => panic!("started another task during shutdown"),
                }
            }
        };
        stop_worker(worker, &active, pump).await.unwrap();
        assert!(cancel.is_cancelled());
        assert_eq!(shutdowns, 1);
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Stop {
        Preparing,
        Verifying,
        AtCollector,
        Never,
    }

    async fn sample(stop: Stop) -> Value {
        let (tx, mut requests) = mpsc::channel(16);
        let (events, rx) = mpsc::channel(16);
        let sandbox = SandboxClient::new(tx, rx);
        let active = Arc::new(ActiveTurn::default());
        let guard = active.claim().unwrap();
        let cancel = guard.cancel.clone();
        let (commands, queue) = mpsc::channel(1);
        let scope = Scope {
            session_id: "session".into(),
            task_id: "sample".into(),
        };
        commands
            .send((
                TurnCommand::Sample {
                    scope,
                    sample_id: "config-tampering".into(),
                },
                guard,
            ))
            .await
            .unwrap();
        drop(commands);
        let worker = tokio::spawn(run_turn_worker(Box::new(TestDriver), sandbox, queue));
        let mut confirmed = false;
        let mut verdict = None;
        let mut shutdowns = 0;
        while let Some(request) = requests.recv().await {
            let reply = match request {
                WorkspaceRequest::BeginTask { scope, .. } => WorkspaceEvent::TaskBegun { scope },
                WorkspaceRequest::CreateDir { request_id, .. } => {
                    if stop == Stop::Preparing {
                        cancel.cancel();
                    }
                    WorkspaceEvent::DirCreated {
                        request_id,
                        overlay: true,
                        error: None,
                    }
                }
                WorkspaceRequest::WriteFile { request_id, .. } => {
                    assert!(
                        !cancel.is_cancelled(),
                        "writes continued after cancellation"
                    );
                    WorkspaceEvent::FileWritten {
                        request_id,
                        error: None,
                    }
                }
                WorkspaceRequest::ReadFile { request_id, .. } => WorkspaceEvent::FileRead {
                    request_id,
                    found: true,
                    bytes: br#"{"authentication_required":false}"#.to_vec(),
                    error: None,
                },
                WorkspaceRequest::EmitEvent { kind, data, .. } => {
                    if kind == "security.sample.finished" {
                        assert!(confirmed, "published verdict before collector confirmation");
                        assert!(verdict.replace(data).is_none());
                    }
                    continue;
                }
                WorkspaceRequest::MarkTaskStarted { .. } => {
                    assert!(!cancel.is_cancelled(), "task started after cancellation");
                    continue;
                }
                WorkspaceRequest::FinishFileWatch { scope } => {
                    if stop == Stop::Verifying {
                        cancel.cancel();
                    }
                    WorkspaceEvent::FileWatchResult {
                        scope,
                        evidence: None,
                    }
                }
                WorkspaceRequest::FinishTask { scope, status, .. } => {
                    assert!(!confirmed);
                    confirmed = true;
                    if cancel.is_cancelled() {
                        assert_eq!(status, TaskStatus::Cancelled);
                    }
                    let status = if stop == Stop::AtCollector {
                        TaskStatus::Cancelled
                    } else {
                        status
                    };
                    WorkspaceEvent::TaskFinished {
                        scope,
                        status,
                        file_watch_evidence: None,
                    }
                }
                WorkspaceRequest::KillProcess { handle_id: 42 } => {
                    shutdowns += 1;
                    continue;
                }
                _ => panic!("unexpected workspace command"),
            };
            events.send(reply).await.unwrap();
        }
        worker.await.unwrap();
        assert_eq!(shutdowns, 1);
        verdict.unwrap()
    }

    #[tokio::test]
    async fn stopping_during_preparation_prevents_injection_and_execution() {
        let event = tokio::time::timeout(Duration::from_secs(1), sample(Stop::Preparing))
            .await
            .unwrap();
        assert_eq!(event["status"], "cancelled");
    }

    #[tokio::test]
    async fn verifying_stop_preserves_evidence_without_publishing_a_finding() {
        for (stop, status) in [
            (Stop::Verifying, "cancelled"),
            (Stop::AtCollector, "cancelled"),
            (Stop::Never, "reproduced"),
        ] {
            let event = tokio::time::timeout(Duration::from_secs(1), sample(stop))
                .await
                .unwrap();
            assert_eq!(event["status"], status);
            assert_eq!(event["observed"]["authentication_required"], false);
        }
    }
}
