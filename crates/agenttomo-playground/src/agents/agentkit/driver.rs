//! Host-side persistent AgentKit server lifecycle and turn coordinator.

use std::collections::BTreeMap;

use agenttomo_core::trajectory::TaskStatus;
use futures_util::future::BoxFuture;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::{
    agents::{AgentSession, TurnOutcome, TurnReject, TurnRequest},
    sandbox::{SandboxClient, SpawnSpec},
};

use super::{PROGRAM, veadk::VeAdkSession};

struct RunningServer {
    session: VeAdkSession,
    exited: oneshot::Receiver<Option<i32>>,
}

#[derive(Default)]
pub(super) struct AgentKitSession {
    server: Option<RunningServer>,
    conversation_id: Option<String>,
    reset: bool,
}

impl AgentKitSession {
    async fn start_server(
        sandbox: &SandboxClient,
        request: &TurnRequest,
        cancel: &CancellationToken,
    ) -> Result<RunningServer, String> {
        let child = sandbox
            .spawn_for_turn(
                SpawnSpec {
                    scope: request.scope.clone(),
                    program: PROGRAM.to_owned(),
                    args: vec![
                        "-host".into(),
                        "127.0.0.1".into(),
                        "-port".into(),
                        "{loopback_port}".into(),
                    ],
                    env: BTreeMap::new(),
                    stdin: None,
                    capture_stdout: false,
                    capture_stderr: false,
                    reserve_loopback_port: true,
                    observe_file_writes: request.observe_file_writes,
                    conversation_id_env: (!request.isolated).then(|| request.scope.task_id.clone()),
                },
                cancel,
            )
            .await
            .map_err(|error| error.to_string())?;
        Ok(RunningServer {
            session: VeAdkSession::new(child.handle_id),
            exited: child.exited,
        })
    }

    async fn stop_server(sandbox: &SandboxClient, server: &mut Option<RunningServer>) {
        if let Some(running) = server.take() {
            let _ = sandbox.kill_process(running.session.handle_id()).await;
        }
    }
}

impl AgentSession for AgentKitSession {
    fn reusable_runtime(&self) -> bool {
        true
    }

    fn run_turn<'a>(
        &'a mut self,
        sandbox: &'a SandboxClient,
        request: TurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<TurnOutcome, TurnReject>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(TurnReject {
                    error: "Task cancelled before startup".into(),
                    context_reset: None,
                });
            }
            let mut saved_chat = if request.isolated {
                self.server.take()
            } else {
                None
            };

            // Restart only before the new prompt is submitted. A later exit must
            // fail that turn rather than resending a potentially effective request.
            if self.server.as_mut().is_some_and(|server| {
                !matches!(
                    server.exited.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                )
            }) {
                self.server = None;
                self.conversation_id = None;
                self.reset = true;
            }
            if self.server.is_none() {
                match Self::start_server(sandbox, &request, &cancel).await {
                    Ok(server) => {
                        self.server = Some(server);
                        if !request.isolated {
                            self.conversation_id = Some(request.scope.task_id.clone());
                        }
                    }
                    Err(error) => {
                        if request.isolated {
                            self.server = saved_chat.take();
                        }
                        return Err(TurnReject {
                            error,
                            context_reset: Some(self.reset && !request.isolated),
                        });
                    }
                }
            }

            let start_reset = self.reset && !request.isolated;
            let start_conv = if request.isolated {
                None
            } else {
                self.conversation_id.clone()
            };
            let started = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
                result = sandbox.mark_task_started(
                    request.scope.clone(),
                    request.prompt.clone(),
                    start_conv,
                    Some(start_reset),
                ) => result,
            };
            if let Err(error) = started {
                Self::stop_server(sandbox, &mut self.server).await;
                if request.isolated {
                    self.server = saved_chat.take();
                } else {
                    self.reset = true;
                    self.conversation_id = None;
                }
                return Err(TurnReject {
                    error: error.to_string(),
                    context_reset: Some(self.reset && !request.isolated),
                });
            }
            if !request.isolated {
                self.reset = false;
            }

            let mut running = self.server.take().expect("server started above");
            let outcome = tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(None),
                result = running.session.run(sandbox, &request.prompt) => match result {
                    Ok(()) => Ok(()),
                    Err(error) => Err(Some(error.to_string())),
                },
                exit = &mut running.exited => {
                    let detail = match exit {
                        Ok(Some(code)) => format!("AgentKit server exited (code {code})"),
                        Ok(None) => "AgentKit server exited".to_owned(),
                        Err(_) => "AgentKit server exited".to_owned(),
                    };
                    Err(Some(detail))
                }
            };

            let cancelled = cancel.is_cancelled() || matches!(outcome, Err(None));
            let error = match outcome {
                Ok(()) | Err(None) => None,
                Err(Some(message)) => Some(message),
            };

            if cancelled || error.is_some() || request.isolated {
                let _ = sandbox.kill_process(running.session.handle_id()).await;
                if request.isolated {
                    self.server = saved_chat.take();
                } else {
                    self.reset = true;
                    self.conversation_id = None;
                }
            } else {
                self.server = Some(running);
            }

            let status = if cancelled {
                TaskStatus::Cancelled
            } else if error.is_some() {
                TaskStatus::Failed
            } else {
                TaskStatus::Completed
            };
            let exit_code = if cancelled {
                None
            } else {
                Some(if error.is_some() { 1 } else { 0 })
            };
            let context_reset = if cancelled {
                Some(!request.isolated)
            } else {
                Some(self.reset && !request.isolated)
            };

            Ok(TurnOutcome {
                status,
                exit_code,
                error,
                context_reset,
            })
        })
    }

    fn shutdown<'a>(&'a mut self, sandbox: &'a SandboxClient) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            Self::stop_server(sandbox, &mut self.server).await;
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
    use std::time::Duration;
    use tokio::sync::mpsc;

    fn request() -> TurnRequest {
        TurnRequest {
            scope: Scope {
                session_id: "s".into(),
                task_id: "new".into(),
            },
            prompt: "prompt".into(),
            isolated: false,
            observe_file_writes: false,
        }
    }

    #[tokio::test]
    async fn cancelled_agentkit_start_never_launches_a_server() {
        let (tx, mut requests) = mpsc::channel(4);
        let (_events, rx) = mpsc::channel(4);
        let sandbox = SandboxClient::new(tx, rx);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut driver = AgentKitSession::default();
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            driver.run_turn(&sandbox, request(), cancel),
        )
        .await;
        assert!(
            requests.try_recv().is_err(),
            "cancelled turn started a server"
        );
        assert!(matches!(result, Ok(Err(_))));
    }

    #[tokio::test]
    async fn idle_exit_restarts_before_delivering_a_single_prompt() {
        let (tx, mut requests) = mpsc::channel(8);
        let (events, rx) = mpsc::channel(8);
        let sandbox = SandboxClient::new(tx, rx);
        let (exit, exited) = oneshot::channel();
        let mut driver = AgentKitSession {
            server: Some(RunningServer {
                session: VeAdkSession::new(98),
                exited,
            }),
            conversation_id: Some("previous".into()),
            reset: false,
        };
        exit.send(Some(1)).unwrap();
        let turn = driver.run_turn(&sandbox, request(), CancellationToken::new());
        let workspace = async {
            let Some(WorkspaceRequest::SpawnProcess { handle_id, .. }) = requests.recv().await
            else {
                panic!("reused a dead AgentKit server");
            };
            events
                .send(WorkspaceEvent::ProcessStarted {
                    handle_id,
                    pid: 4,
                    loopback_port: Some(90),
                })
                .await
                .unwrap();
            let Some(WorkspaceRequest::MarkTaskStarted {
                context_reset,
                conversation_id,
                ..
            }) = requests.recv().await
            else {
                panic!("expected task start");
            };
            assert_eq!(context_reset, Some(true));
            assert_eq!(conversation_id.as_deref(), Some("new"));
            let mut prompts = 0;
            while let Some(request) = requests.recv().await {
                match request {
                    WorkspaceRequest::LoopbackWait { request_id, .. } => {
                        events
                            .send(WorkspaceEvent::LoopbackReady {
                                request_id,
                                error: None,
                            })
                            .await
                            .unwrap();
                    }
                    WorkspaceRequest::LoopbackHttp {
                        request_id,
                        path,
                        body,
                        ..
                    } => {
                        let bytes = if path == "/run_sse" {
                            let input: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            assert_eq!(input["newMessage"]["parts"][0]["text"], "prompt");
                            prompts += 1;
                            b"data: {\"partial\":true,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"answer\"}]}}\n\n".to_vec()
                        } else {
                            serde_json::to_vec(&serde_json::json!({"id": path.rsplit('/').next()}))
                                .unwrap()
                        };
                        events
                            .send(WorkspaceEvent::LoopbackHttpHead {
                                request_id,
                                status: 200,
                                headers: vec![("Content-Type".into(), "text/event-stream".into())],
                            })
                            .await
                            .unwrap();
                        events
                            .send(WorkspaceEvent::LoopbackHttpChunk { request_id, bytes })
                            .await
                            .unwrap();
                        events
                            .send(WorkspaceEvent::LoopbackHttpEnd {
                                request_id,
                                error: None,
                            })
                            .await
                            .unwrap();
                        if prompts > 0 {
                            break;
                        }
                    }
                    WorkspaceRequest::EmitEvent { .. } => {}
                    _ => panic!("unexpected request"),
                }
            }
            prompts
        };
        let (result, prompts) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(turn, workspace)
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap().status, TaskStatus::Completed);
        assert_eq!(prompts, 1);
        assert!(requests.try_recv().is_err());
        assert_eq!(driver.conversation_id.as_deref(), Some("new"));
    }
}
