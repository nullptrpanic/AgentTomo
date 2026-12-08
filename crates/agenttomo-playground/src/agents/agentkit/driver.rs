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
    ) -> Result<RunningServer, String> {
        let child = sandbox
            .spawn_process(SpawnSpec {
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
            })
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
            let mut saved_chat = if request.isolated {
                self.server.take()
            } else {
                None
            };

            if self.server.is_none() {
                match Self::start_server(sandbox, &request).await {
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
                            context_reset: Some(self.reset),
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
            if let Err(error) = sandbox
                .mark_task_started(
                    request.scope.clone(),
                    request.prompt.clone(),
                    start_conv,
                    Some(start_reset),
                )
                .await
            {
                Self::stop_server(sandbox, &mut self.server).await;
                if request.isolated {
                    self.server = saved_chat.take();
                } else {
                    self.reset = true;
                    self.conversation_id = None;
                }
                return Err(TurnReject {
                    error: error.to_string(),
                    context_reset: Some(self.reset),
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
