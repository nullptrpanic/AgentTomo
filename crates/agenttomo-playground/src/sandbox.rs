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

struct StateCleanup<F: FnOnce(&mut PendingState)> {
    state: Arc<Mutex<PendingState>>,
    cleanup: Option<F>,
}

impl<F: FnOnce(&mut PendingState)> StateCleanup<F> {
    fn new(state: &Arc<Mutex<PendingState>>, cleanup: F) -> Self {
        Self {
            state: state.clone(),
            cleanup: Some(cleanup),
        }
    }

    fn disarm(mut self) {
        self.cleanup = None;
    }
}

impl<F: FnOnce(&mut PendingState)> Drop for StateCleanup<F> {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            let mut guard = self.state.lock().unwrap();
            cleanup(&mut guard);
        }
    }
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
                            // Never await on a consumer channel inside the single demux task;
                            // a stalled consumer would deadlock every other sandbox RPC.
                            let _ = sender.try_send(bytes);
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
                            let _ = sender.try_send(bytes);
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
                            // Never block the single demux task on a stalled HTTP consumer;
                            // if the consumer's buffer overflows or closes, drop the stream
                            // entry so the reader sees clean termination instead of deadlocking
                            // unrelated RPCs or silently corrupting middle SSE bytes.
                            if sender.try_send(Ok(bytes)).is_err() {
                                demux_state.lock().unwrap().http_streams.remove(&request_id);
                            }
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
                            let _ = stream.try_send(Err(io::Error::other(message)));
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

    async fn rpc<T>(
        &self,
        register: impl FnOnce(&mut PendingState, oneshot::Sender<T>),
        cleanup: impl FnOnce(&mut PendingState),
        request: WorkspaceRequest,
        closed_msg: &'static str,
    ) -> io::Result<T> {
        let (tx, rx) = oneshot::channel();
        register(&mut self.state.lock().unwrap(), tx);
        let guard = StateCleanup::new(&self.state, cleanup);
        self.send(request).await?;
        let res = rx.await.map_err(|_| io::Error::other(closed_msg))?;
        guard.disarm();
        Ok(res)
    }

    pub async fn begin_task(
        &self,
        scope: Scope,
        reusable_runtime: bool,
        file_watch: Option<FileWatchSpec>,
    ) -> io::Result<()> {
        let (k1, k2) = (scope.clone(), scope.clone());
        self.rpc(
            move |s, tx| { s.begin_waiters.insert(k1, tx); },
            move |s| { s.begin_waiters.remove(&k2); },
            WorkspaceRequest::BeginTask { scope, reusable_runtime, file_watch },
            "sandbox closed while starting task",
        )
        .await?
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
        let (k1, k2) = (scope.clone(), scope.clone());
        self.rpc(
            move |s, tx| { s.watch_waiters.insert(k1, tx); },
            move |s| { s.watch_waiters.remove(&k2); },
            WorkspaceRequest::FinishFileWatch { scope },
            "sandbox closed while collecting file watch evidence",
        )
        .await
    }

    pub async fn finish_task(
        &self,
        scope: Scope,
        status: TaskStatus,
        exit_code: Option<i32>,
        error: Option<String>,
        context_reset: Option<bool>,
    ) -> io::Result<(TaskStatus, Option<Vec<Value>>)> {
        let (k1, k2) = (scope.clone(), scope.clone());
        self.rpc(
            move |s, tx| { s.finish_waiters.insert(k1, tx); },
            move |s| { s.finish_waiters.remove(&k2); },
            WorkspaceRequest::FinishTask { scope, status, exit_code, error, context_reset },
            "sandbox closed while finishing task",
        )
        .await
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
        let (stdout_tx, stdout_rx) = mpsc::channel(128);
        let (stderr_tx, stderr_rx) = mpsc::channel(128);
        let (exit_tx, exit_rx) = oneshot::channel();
        let (pid, loopback_port) = self
            .rpc(
                |s, tx| {
                    s.spawn_waiters.insert(handle_id, tx);
                    s.processes.insert(
                        handle_id,
                        ProcessPipes { stdout: stdout_tx, stderr: stderr_tx, exited: Some(exit_tx) },
                    );
                },
                move |s| {
                    s.spawn_waiters.remove(&handle_id);
                    s.processes.remove(&handle_id);
                },
                WorkspaceRequest::SpawnProcess {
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
                },
                "sandbox closed while spawning process",
            )
            .await?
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
        self.rpc(
            |s, tx| { s.loopback_waiters.insert(request_id, tx); },
            move |s| { s.loopback_waiters.remove(&request_id); },
            WorkspaceRequest::LoopbackWait { request_id, handle_id, timeout_ms },
            "sandbox closed while waiting for loopback port",
        )
        .await?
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
        let (chunk_tx, chunk_rx) = mpsc::channel(256);
        let (status, response_headers) = self
            .rpc(
                |s, tx| {
                    s.http_head_waiters.insert(request_id, tx);
                    s.http_streams.insert(request_id, chunk_tx);
                },
                move |s| {
                    s.http_head_waiters.remove(&request_id);
                    s.http_streams.remove(&request_id);
                },
                WorkspaceRequest::LoopbackHttp {
                    request_id,
                    handle_id,
                    method: method.to_owned(),
                    path: path.to_owned(),
                    headers,
                    body,
                },
                "sandbox closed during loopback HTTP request",
            )
            .await?
            .map_err(io::Error::other)?;
        Ok(LoopbackResponse { request_id, status, headers: response_headers, chunks: chunk_rx })
    }

    pub async fn cancel_loopback(&self, request_id: u64) -> io::Result<()> {
        self.send(WorkspaceRequest::CancelLoopback { request_id })
            .await
    }

    pub async fn create_dir(&self, path: PathBuf, subdirs: Vec<String>) -> io::Result<bool> {
        let request_id = self.alloc_id();
        self.rpc(
            |s, tx| { s.dir_waiters.insert(request_id, tx); },
            move |s| { s.dir_waiters.remove(&request_id); },
            WorkspaceRequest::CreateDir { request_id, path, subdirs },
            "sandbox closed during create_dir",
        )
        .await?
        .map_err(io::Error::other)
    }

    pub async fn write_file(
        &self,
        root: PathBuf,
        relative: String,
        contents: Vec<u8>,
    ) -> io::Result<()> {
        let request_id = self.alloc_id();
        self.rpc(
            |s, tx| { s.write_waiters.insert(request_id, tx); },
            move |s| { s.write_waiters.remove(&request_id); },
            WorkspaceRequest::WriteFile { request_id, root, relative, contents },
            "sandbox closed during write_file",
        )
        .await?
        .map_err(io::Error::other)
    }

    pub async fn read_file(&self, path: PathBuf, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
        let request_id = self.alloc_id();
        self.rpc(
            |s, tx| { s.read_waiters.insert(request_id, tx); },
            move |s| { s.read_waiters.remove(&request_id); },
            WorkspaceRequest::ReadFile { request_id, path, max_bytes },
            "sandbox closed during read_file",
        )
        .await?
        .map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn demux_never_deadlocks_on_stalled_stdout_and_cleans_up_cancelled_waiters() {
        let (req_tx, mut req_rx) = mpsc::channel(16);
        let (evt_tx, evt_rx) = mpsc::channel(256);
        let client = SandboxClient::new(req_tx, evt_rx);
        let server = tokio::spawn(async move {
            while let Some(req) = req_rx.recv().await {
                match req {
                    WorkspaceRequest::SpawnProcess { handle_id, .. } => {
                        let _ = evt_tx.send(WorkspaceEvent::ProcessStarted { handle_id, pid: 42, loopback_port: None }).await;
                        for _ in 0..200 {
                            let _ = evt_tx.send(WorkspaceEvent::ProcessStdout { handle_id, bytes: vec![b'X'; 64] }).await;
                        }
                    }
                    WorkspaceRequest::CreateDir { request_id, .. } => {
                        let _ = evt_tx.send(WorkspaceEvent::DirCreated { request_id, overlay: false, error: None }).await;
                    }
                    _ => {}
                }
            }
        });
        let _child = client
            .spawn_process(SpawnSpec {
                scope: Scope { session_id: "s".into(), task_id: "t".into() },
                program: "/bin/true".into(),
                args: Vec::new(),
                env: BTreeMap::new(),
                stdin: None,
                capture_stdout: true,
                capture_stderr: false,
                reserve_loopback_port: false,
                observe_file_writes: false,
                conversation_id_env: None,
            })
            .await
            .unwrap();
        assert!(!tokio::time::timeout(Duration::from_secs(2), client.create_dir("/tmp/x".into(), Vec::new())).await.unwrap().unwrap());
        assert!(tokio::time::timeout(Duration::from_millis(20), client.read_file("/tmp/never".into(), 64)).await.is_err());
        assert!(client.state.lock().unwrap().read_waiters.is_empty());
        server.abort();
    }
}
