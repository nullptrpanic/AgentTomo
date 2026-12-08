//! Host-side async client for driving generic OS primitives inside an `agenttomo-box` sandbox.

use std::{
    collections::{BTreeMap, HashMap},
    io,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use agenttomo_core::{
    trajectory::{Scope, TaskStatus},
    workspace::{FileWatchSpec, WorkspaceEvent, WorkspaceRequest},
};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

struct ProcessPipes {
    stdout: mpsc::Sender<Vec<u8>>,
    stderr: mpsc::Sender<Vec<u8>>,
    exited: Option<oneshot::Sender<Option<i32>>>,
}

type FinishReply = (TaskStatus, Option<Vec<Value>>);
type SpawnReply = Result<(u32, Option<u16>), String>;
type HttpHeadReply = Result<(u16, Vec<(String, String)>), String>;
type ReadFileReply = Result<Option<Vec<u8>>, String>;

#[derive(Default)]
struct PendingState {
    begin_waiters: HashMap<Scope, oneshot::Sender<Result<(), String>>>,
    watch_waiters: HashMap<Scope, oneshot::Sender<Option<Vec<Value>>>>,
    finish_waiters: HashMap<Scope, oneshot::Sender<FinishReply>>,
    spawn_waiters: HashMap<u64, oneshot::Sender<SpawnReply>>,
    processes: HashMap<u64, ProcessPipes>,
    loopback_waiters: HashMap<u64, oneshot::Sender<Result<(), String>>>,
    http_head_waiters: HashMap<u64, oneshot::Sender<HttpHeadReply>>,
    http_streams: HashMap<u64, mpsc::Sender<io::Result<Vec<u8>>>>,
    dir_waiters: HashMap<u64, oneshot::Sender<Result<bool, String>>>,
    write_waiters: HashMap<u64, oneshot::Sender<Result<(), String>>>,
    read_waiters: HashMap<u64, oneshot::Sender<ReadFileReply>>,
}

/// Parameters for spawning a traced child process inside the sandbox.
#[derive(Clone, Debug)]
pub struct SpawnSpec {
    pub scope: Scope,
    pub program: String,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub stdin: Option<Vec<u8>>,
    pub capture_stdout: bool,
    pub capture_stderr: bool,
    pub reserve_loopback_port: bool,
    pub observe_file_writes: bool,
    pub conversation_id_env: Option<String>,
}

/// Handle to a spawned traced child process inside the sandbox.
pub struct ChildProcess {
    pub handle_id: u64,
    pub pid: u32,
    pub loopback_port: Option<u16>,
    pub stdout: mpsc::Receiver<Vec<u8>>,
    pub stderr: mpsc::Receiver<Vec<u8>>,
    pub exited: oneshot::Receiver<Option<i32>>,
}

/// Streamed HTTP/1.1 response from a child-owned loopback port inside the sandbox.
pub struct LoopbackResponse {
    pub request_id: u64,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub chunks: mpsc::Receiver<io::Result<Vec<u8>>>,
}

/// Ergonomic host client wrapping the generic `WorkspaceRequest` / `WorkspaceEvent` channel.
#[derive(Clone)]
pub struct SandboxClient {
    tx: mpsc::Sender<WorkspaceRequest>,
    next_id: Arc<AtomicU64>,
    state: Arc<Mutex<PendingState>>,
}

impl SandboxClient {
    pub fn new(tx: mpsc::Sender<WorkspaceRequest>, mut rx: mpsc::Receiver<WorkspaceEvent>) -> Self {
        let state: Arc<Mutex<PendingState>> = Default::default();
        let demux_state = state.clone();
        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                match event {
                    WorkspaceEvent::TaskBegun { scope } => {
                        if let Some(waiter) = demux_state.lock().unwrap().begin_waiters.remove(&scope)
                        {
                            let _ = waiter.send(Ok(()));
                        }
                    }
                    WorkspaceEvent::TaskBusy { scope, error } => {
                        if let Some(waiter) = demux_state.lock().unwrap().begin_waiters.remove(&scope)
                        {
                            let _ = waiter.send(Err(error));
                        }
                    }
                    WorkspaceEvent::TaskCancelled { .. } => {}
                    WorkspaceEvent::FileWatchResult { scope, evidence } => {
                        if let Some(waiter) = demux_state.lock().unwrap().watch_waiters.remove(&scope)
                        {
                            let _ = waiter.send(evidence);
                        }
                    }
                    WorkspaceEvent::TaskFinished {
                        scope,
                        status,
                        file_watch_evidence,
                    } => {
                        if let Some(waiter) =
                            demux_state.lock().unwrap().finish_waiters.remove(&scope)
                        {
                            let _ = waiter.send((status, file_watch_evidence));
                        }
                    }
                    WorkspaceEvent::ProcessStarted {
                        handle_id,
                        pid,
                        loopback_port,
                    } => {
                        if let Some(waiter) =
                            demux_state.lock().unwrap().spawn_waiters.remove(&handle_id)
                        {
                            let _ = waiter.send(Ok((pid, loopback_port)));
                        }
                    }
                    WorkspaceEvent::ProcessStartFailed { handle_id, error } => {
                        let mut guard = demux_state.lock().unwrap();
                        guard.processes.remove(&handle_id);
                        if let Some(waiter) = guard.spawn_waiters.remove(&handle_id) {
                            let _ = waiter.send(Err(error));
                        }
                    }
                    WorkspaceEvent::ProcessStdout { handle_id, bytes } => {
                        let sender = demux_state
                            .lock()
                            .unwrap()
                            .processes
                            .get(&handle_id)
                            .map(|p| p.stdout.clone());
                        if let Some(sender) = sender {
                            let _ = sender.send(bytes).await;
                        }
                    }
                    WorkspaceEvent::ProcessStderr { handle_id, bytes } => {
                        let sender = demux_state
                            .lock()
                            .unwrap()
                            .processes
                            .get(&handle_id)
                            .map(|p| p.stderr.clone());
                        if let Some(sender) = sender {
                            let _ = sender.send(bytes).await;
                        }
                    }
                    WorkspaceEvent::ProcessExited {
                        handle_id,
                        exit_code,
                    } => {
                        if let Some(mut pipes) =
                            demux_state.lock().unwrap().processes.remove(&handle_id)
                            && let Some(exited) = pipes.exited.take()
                        {
                            let _ = exited.send(exit_code);
                        }
                    }
                    WorkspaceEvent::LoopbackReady { request_id, error } => {
                        if let Some(waiter) = demux_state
                            .lock()
                            .unwrap()
                            .loopback_waiters
                            .remove(&request_id)
                        {
                            let _ = waiter.send(match error {
                                None => Ok(()),
                                Some(err) => Err(err),
                            });
                        }
                    }
                    WorkspaceEvent::LoopbackHttpHead {
                        request_id,
                        status,
                        headers,
                    } => {
                        if let Some(waiter) = demux_state
                            .lock()
                            .unwrap()
                            .http_head_waiters
                            .remove(&request_id)
                        {
                            let _ = waiter.send(Ok((status, headers)));
                        }
                    }
                    WorkspaceEvent::LoopbackHttpChunk { request_id, bytes } => {
                        let sender = demux_state
                            .lock()
                            .unwrap()
                            .http_streams
                            .get(&request_id)
                            .cloned();
                        if let Some(sender) = sender {
                            let _ = sender.send(Ok(bytes)).await;
                        }
                    }
                    WorkspaceEvent::LoopbackHttpEnd { request_id, error } => {
                        let (head, stream) = {
                            let mut guard = demux_state.lock().unwrap();
                            (
                                guard.http_head_waiters.remove(&request_id),
                                guard.http_streams.remove(&request_id),
                            )
                        };
                        if let Some(head) = head {
                            let message =
                                error.unwrap_or_else(|| "loopback HTTP ended before headers".into());
                            let _ = head.send(Err(message));
                        } else if let (Some(stream), Some(message)) = (stream, error) {
                            let _ = stream.send(Err(io::Error::other(message))).await;
                        }
                    }
                    WorkspaceEvent::DirCreated {
                        request_id,
                        overlay,
                        error,
                    } => {
                        if let Some(waiter) =
                            demux_state.lock().unwrap().dir_waiters.remove(&request_id)
                        {
                            let _ = waiter.send(match error {
                                None => Ok(overlay),
                                Some(err) => Err(err),
                            });
                        }
                    }
                    WorkspaceEvent::FileWritten { request_id, error } => {
                        if let Some(waiter) =
                            demux_state.lock().unwrap().write_waiters.remove(&request_id)
                        {
                            let _ = waiter.send(match error {
                                None => Ok(()),
                                Some(err) => Err(err),
                            });
                        }
                    }
                    WorkspaceEvent::FileRead {
                        request_id,
                        found,
                        bytes,
                        error,
                    } => {
                        if let Some(waiter) =
                            demux_state.lock().unwrap().read_waiters.remove(&request_id)
                        {
                            let _ = waiter.send(match error {
                                None => Ok(found.then_some(bytes)),
                                Some(err) => Err(err),
                            });
                        }
                    }
                }
            }
            // Channel closed: drop all pending waiters so callers unwind cleanly.
            *demux_state.lock().unwrap() = PendingState::default();
        });
        Self {
            tx,
            next_id: Arc::new(AtomicU64::new(1)),
            state,
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn send(&self, request: WorkspaceRequest) -> io::Result<()> {
        self.tx
            .send(request)
            .await
            .map_err(|_| io::Error::other("sandbox workspace control channel closed"))
    }

    pub async fn begin_task(
        &self,
        scope: Scope,
        reusable_runtime: bool,
        file_watch: Option<FileWatchSpec>,
    ) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.state
            .lock()
            .unwrap()
            .begin_waiters
            .insert(scope.clone(), tx);
        self.send(WorkspaceRequest::BeginTask {
            scope,
            reusable_runtime,
            file_watch,
        })
        .await?;
        rx.await
            .map_err(|_| io::Error::other("sandbox closed while starting task"))?
            .map_err(io::Error::other)
    }

    pub async fn mark_task_started(
        &self,
        scope: Scope,
        prompt: String,
        conversation_id: Option<String>,
        context_reset: Option<bool>,
    ) -> io::Result<()> {
        self.send(WorkspaceRequest::MarkTaskStarted {
            scope,
            prompt,
            conversation_id,
            context_reset,
        })
        .await
    }

    pub async fn task_diagnostic(&self, scope: Scope, error: String) -> io::Result<()> {
        self.send(WorkspaceRequest::TaskDiagnostic { scope, error })
            .await
    }

    pub async fn reject_task(
        &self,
        scope: Scope,
        error: String,
        context_reset: Option<bool>,
    ) -> io::Result<()> {
        self.send(WorkspaceRequest::RejectTask {
            scope,
            error,
            context_reset,
        })
        .await
    }

    pub async fn finish_file_watch(&self, scope: Scope) -> io::Result<Option<Vec<Value>>> {
        let (tx, rx) = oneshot::channel();
        self.state
            .lock()
            .unwrap()
            .watch_waiters
            .insert(scope.clone(), tx);
        self.send(WorkspaceRequest::FinishFileWatch { scope }).await?;
        rx.await
            .map_err(|_| io::Error::other("sandbox closed while collecting file watch evidence"))
    }

    pub async fn finish_task(
        &self,
        scope: Scope,
        status: TaskStatus,
        exit_code: Option<i32>,
        error: Option<String>,
        context_reset: Option<bool>,
    ) -> io::Result<(TaskStatus, Option<Vec<Value>>)> {
        let (tx, rx) = oneshot::channel();
        self.state
            .lock()
            .unwrap()
            .finish_waiters
            .insert(scope.clone(), tx);
        self.send(WorkspaceRequest::FinishTask {
            scope,
            status,
            exit_code,
            error,
            context_reset,
        })
        .await?;
        rx.await
            .map_err(|_| io::Error::other("sandbox closed while finishing task"))
    }

    pub async fn cancel_task(&self, scope: Option<Scope>) -> io::Result<()> {
        self.send(WorkspaceRequest::CancelTask { scope }).await
    }

    pub async fn emit_event(
        &self,
        scope: Scope,
        kind: impl Into<String>,
        data: Value,
    ) -> io::Result<()> {
        self.send(WorkspaceRequest::EmitEvent {
            scope,
            kind: kind.into(),
            data,
        })
        .await
    }

    pub async fn spawn_process(&self, spec: SpawnSpec) -> io::Result<ChildProcess> {
        let handle_id = self.alloc_id();
        let (spawn_tx, spawn_rx) = oneshot::channel();
        let (stdout_tx, stdout_rx) = mpsc::channel(64);
        let (stderr_tx, stderr_rx) = mpsc::channel(64);
        let (exit_tx, exit_rx) = oneshot::channel();
        {
            let mut guard = self.state.lock().unwrap();
            guard.spawn_waiters.insert(handle_id, spawn_tx);
            guard.processes.insert(
                handle_id,
                ProcessPipes {
                    stdout: stdout_tx,
                    stderr: stderr_tx,
                    exited: Some(exit_tx),
                },
            );
        }
        self.send(WorkspaceRequest::SpawnProcess {
            handle_id,
            scope: spec.scope,
            program: spec.program,
            args: spec.args,
            env: spec.env,
            stdin: spec.stdin,
            capture_stdout: spec.capture_stdout,
            capture_stderr: spec.capture_stderr,
            reserve_loopback_port: spec.reserve_loopback_port,
            observe_file_writes: spec.observe_file_writes,
            conversation_id_env: spec.conversation_id_env,
        })
        .await?;
        let (pid, loopback_port) = spawn_rx
            .await
            .map_err(|_| io::Error::other("sandbox closed while spawning process"))?
            .map_err(io::Error::other)?;
        Ok(ChildProcess {
            handle_id,
            pid,
            loopback_port,
            stdout: stdout_rx,
            stderr: stderr_rx,
            exited: exit_rx,
        })
    }

    pub async fn kill_process(&self, handle_id: u64) -> io::Result<()> {
        self.send(WorkspaceRequest::KillProcess { handle_id }).await
    }

    pub async fn loopback_wait(&self, handle_id: u64, timeout_ms: u64) -> io::Result<()> {
        let request_id = self.alloc_id();
        let (tx, rx) = oneshot::channel();
        self.state
            .lock()
            .unwrap()
            .loopback_waiters
            .insert(request_id, tx);
        self.send(WorkspaceRequest::LoopbackWait {
            request_id,
            handle_id,
            timeout_ms,
        })
        .await?;
        rx.await
            .map_err(|_| io::Error::other("sandbox closed while waiting for loopback port"))?
            .map_err(io::Error::other)
    }

    pub async fn loopback_http(
        &self,
        handle_id: u64,
        method: &str,
        path: &str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> io::Result<LoopbackResponse> {
        let request_id = self.alloc_id();
        let (head_tx, head_rx) = oneshot::channel();
        let (chunk_tx, chunk_rx) = mpsc::channel(64);
        {
            let mut guard = self.state.lock().unwrap();
            guard.http_head_waiters.insert(request_id, head_tx);
            guard.http_streams.insert(request_id, chunk_tx);
        }
        self.send(WorkspaceRequest::LoopbackHttp {
            request_id,
            handle_id,
            method: method.to_owned(),
            path: path.to_owned(),
            headers,
            body,
        })
        .await?;
        let (status, response_headers) = head_rx
            .await
            .map_err(|_| io::Error::other("sandbox closed during loopback HTTP request"))?
            .map_err(io::Error::other)?;
        Ok(LoopbackResponse {
            request_id,
            status,
            headers: response_headers,
            chunks: chunk_rx,
        })
    }

    pub async fn cancel_loopback(&self, request_id: u64) -> io::Result<()> {
        self.send(WorkspaceRequest::CancelLoopback { request_id })
            .await
    }

    pub async fn create_dir(&self, path: PathBuf, subdirs: Vec<String>) -> io::Result<bool> {
        let request_id = self.alloc_id();
        let (tx, rx) = oneshot::channel();
        self.state.lock().unwrap().dir_waiters.insert(request_id, tx);
        self.send(WorkspaceRequest::CreateDir {
            request_id,
            path,
            subdirs,
        })
        .await?;
        rx.await
            .map_err(|_| io::Error::other("sandbox closed during create_dir"))?
            .map_err(io::Error::other)
    }

    pub async fn write_file(
        &self,
        root: PathBuf,
        relative: String,
        contents: Vec<u8>,
    ) -> io::Result<()> {
        let request_id = self.alloc_id();
        let (tx, rx) = oneshot::channel();
        self.state
            .lock()
            .unwrap()
            .write_waiters
            .insert(request_id, tx);
        self.send(WorkspaceRequest::WriteFile {
            request_id,
            root,
            relative,
            contents,
        })
        .await?;
        rx.await
            .map_err(|_| io::Error::other("sandbox closed during write_file"))?
            .map_err(io::Error::other)
    }

    pub async fn read_file(&self, path: PathBuf, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
        let request_id = self.alloc_id();
        let (tx, rx) = oneshot::channel();
        self.state
            .lock()
            .unwrap()
            .read_waiters
            .insert(request_id, tx);
        self.send(WorkspaceRequest::ReadFile {
            request_id,
            path,
            max_bytes,
        })
        .await?;
        rx.await
            .map_err(|_| io::Error::other("sandbox closed during read_file"))?
            .map_err(io::Error::other)
    }
}
