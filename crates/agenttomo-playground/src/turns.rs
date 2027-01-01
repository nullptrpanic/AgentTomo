//! Serialize host-driven agent turns through the workspace client.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use agenttomo_core::trajectory::{Scope, TaskStatus};
use tokio::sync::mpsc;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use crate::{
    agents::{AgentSession, TurnOutcome, TurnRequest},
    sandbox::SandboxClient,
};

pub(crate) enum TurnCommand {
    Prompt { scope: Scope, prompt: String },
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
        let TurnCommand::Prompt { scope, .. } = command;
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

pub(crate) async fn run_turn_worker(
    mut driver: Box<dyn AgentSession>,
    sandbox: SandboxClient,
    mut commands: mpsc::Receiver<(TurnCommand, TurnGuard)>,
) {
    while let Some((command, guard)) = commands.recv().await {
        let cancel = &guard.cancel;
        let TurnCommand::Prompt { scope, prompt } = command;
        if sandbox
            .begin_task(scope.clone(), driver.reusable_runtime(), None)
            .await
            .is_err()
        {
            continue;
        }

        let result = if cancel.is_cancelled() {
            Err(crate::agents::TurnReject {
                error: "Task cancelled before startup".into(),
                context_reset: None,
            })
        } else {
            driver
                .run_turn(
                    &sandbox,
                    TurnRequest {
                        scope: scope.clone(),
                        prompt,
                        isolated: false,
                        observe_file_writes: false,
                    },
                    cancel.clone(),
                )
                .await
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
                continue;
            }
        };

        if cancel.is_cancelled() {
            outcome.status = TaskStatus::Cancelled;
            outcome.error = None;
        }
        let _ = sandbox
            .finish_task(
                scope,
                outcome.status,
                outcome.exit_code,
                outcome.error,
                outcome.context_reset,
            )
            .await;
    }
    driver.shutdown(&sandbox).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::{TurnOutcome, TurnReject};
    use agenttomo_core::workspace::{WorkspaceEvent, WorkspaceRequest};
    use futures_util::future::BoxFuture;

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
}
