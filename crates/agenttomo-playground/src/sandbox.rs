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
    trajectory::{Scope, TaskStatus, kind},
    workspace::{FileWatchSpec, WorkspaceEvent, WorkspaceRequest},
};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

struct ProcessPipes {
    stdout: mpsc::Sender<Vec<u8>>,
    stderr: mpsc::Sender<Vec<u8>>,
    exited: oneshot::Sender<Option<i32>>,
}

struct HttpStream {
    chunks: mpsc::Sender<io::Result<Vec<u8>>>,
    ended: oneshot::Sender<Option<String>>,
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
    http_streams: HashMap<u64, HttpStream>,
    dir_waiters: HashMap<u64, oneshot::Sender<Result<bool, String>>>,
    write_waiters: HashMap<u64, oneshot::Sender<Result<(), String>>>,
    read_waiters: HashMap<u64, oneshot::Sender<ReadFileReply>>,
}

impl PendingState {
    fn pipe_chunk(&mut self, handle_id: u64, stdout: bool, bytes: Vec<u8>) {
        let Some(pipes) = self.processes.get(&handle_id) else {
            return;
        };
        let sender = if stdout { &pipes.stdout } else { &pipes.stderr };
        // Never block the shared dispatcher or splice bytes across a gap.
        // The driver observes the closed exit channel and owns termination.
        if matches!(
            sender.try_send(bytes),
            Err(mpsc::error::TrySendError::Full(_))
        ) {
            self.processes.remove(&handle_id);
        }
    }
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
    /// Closed without a code if workspace IPC or output capture failed.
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
    disconnected: CancellationToken,
    next_id: Arc<AtomicU64>,
    state: Arc<Mutex<PendingState>>,
}

impl SandboxClient {
    pub fn new(tx: mpsc::Sender<WorkspaceRequest>, mut rx: mpsc::Receiver<WorkspaceEvent>) -> Self {
        let state: Arc<Mutex<PendingState>> = Default::default();
        let demux_state = state.clone();
        let disconnected = CancellationToken::new();
        let closed = disconnected.clone();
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
                        demux_state
                            .lock()
                            .unwrap()
                            .pipe_chunk(handle_id, true, bytes);
                    }
                    WorkspaceEvent::ProcessStderr { handle_id, bytes } => {
                        demux_state
                            .lock()
                            .unwrap()
                            .pipe_chunk(handle_id, false, bytes);
                    }
                    WorkspaceEvent::ProcessExited {
                        handle_id,
                        exit_code,
                    } => {
                        if let Some(pipes) =
                            demux_state.lock().unwrap().processes.remove(&handle_id)
                        {
                            let _ = pipes.exited.send(exit_code);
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
                        let mut state = demux_state.lock().unwrap();
                        if let Some(stream) = state.http_streams.get(&request_id)
                            && matches!(
                                stream.chunks.try_send(Ok(bytes)),
                                Err(mpsc::error::TrySendError::Full(_))
                            )
                        {
                            // Dropping the terminal sender signals overflow to the stream owner.
                            state.http_streams.remove(&request_id);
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
                        if let Some(stream) = stream {
                            let _ = stream.ended.send(error.clone());
                        }
                        if let Some(head) = head {
                            let message =
                                error.unwrap_or_else(|| "loopback HTTP ended before headers".into());
                            let _ = head.send(Err(message));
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
            // The request writer may outlive the event pump. Wake blocked sends
            // and reject new calls before draining the existing waiters.
            closed.cancel();
            let mut pending = std::mem::take(&mut *demux_state.lock().unwrap());
            for (_, stream) in pending.http_streams.drain() {
                let _ = stream
                    .ended
                    .send(Some("sandbox closed during loopback HTTP response".into()));
            }
        });
        Self {
            tx,
            disconnected,
            next_id: Arc::new(AtomicU64::new(1)),
            state,
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn send(&self, request: WorkspaceRequest) -> io::Result<()> {
        match self
            .disconnected
            .run_until_cancelled(self.tx.send(request))
            .await
        {
            Some(Ok(())) => Ok(()),
            _ => Err(io::Error::other("sandbox workspace control channel closed")),
        }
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
            scope: scope.clone(),
            prompt,
            conversation_id: conversation_id.clone(),
            context_reset,
        })
        .await?;
        if context_reset == Some(true) || conversation_id.is_some() {
            self.emit_event(
                scope,
                kind::TASK_DIAGNOSTIC,
                serde_json::json!({
                    "phase": "started",
                    "context_reset": context_reset.unwrap_or(false),
                    "conversation_id": conversation_id,
                }),
            )
            .await?;
        }
        Ok(())
    }

    async fn finish_context(&self, scope: &Scope, context_reset: Option<bool>) -> io::Result<()> {
        // Chat continuity is driver state. Keep it out of the shared typed task schema.
        if context_reset == Some(true) {
            self.emit_event(
                scope.clone(),
                kind::TASK_DIAGNOSTIC,
                serde_json::json!({
                    "phase": "finished", "context_reset": true,
                }),
            )
            .await?;
        }
        Ok(())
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
        self.finish_context(&scope, context_reset).await?;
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
        self.finish_context(&scope, context_reset).await?;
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
        self.spawn_with_id(self.alloc_id(), spec).await
    }

    pub(crate) async fn spawn_for_turn(
        &self,
        spec: SpawnSpec,
        cancel: &CancellationToken,
    ) -> io::Result<ChildProcess> {
        if cancel.is_cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let handle_id = self.alloc_id();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                // Spawn and kill use the same FIFO even if the start reply is still in flight.
                let _ = self.kill_process(handle_id).await;
                Err(io::Error::from(io::ErrorKind::Interrupted))
            }
            result = self.spawn_with_id(handle_id, spec) => result,
        }
    }

    async fn spawn_with_id(&self, handle_id: u64, spec: SpawnSpec) -> io::Result<ChildProcess> {
        let (stdout_tx, stdout_rx) = mpsc::channel(128);
        let (stderr_tx, stderr_rx) = mpsc::channel(128);
        let (exit_tx, exit_rx) = oneshot::channel();
        let (pid, loopback_port) = self
            .rpc(
                |s, tx| {
                    s.spawn_waiters.insert(handle_id, tx);
                    s.processes.insert(
                        handle_id,
                        ProcessPipes {
                            stdout: stdout_tx,
                            stderr: stderr_tx,
                            exited: exit_tx,
                        },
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
        let request = WorkspaceRequest::KillProcess { handle_id };
        // A one-way kill can still reach the writer after capture failed,
        // but shutdown must not wait for space once the reader is gone.
        if self.disconnected.is_cancelled() {
            return self.tx.try_send(request).map_err(io::Error::other);
        }
        self.send(request).await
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
        // Reserve one slot so even a stalled reader gets an error before EOF.
        let (chunk_tx, chunk_rx) = mpsc::channel(256 + 1);
        let terminal = chunk_tx
            .clone()
            .try_reserve_owned()
            .expect("fresh HTTP stream");
        let (ended, mut end) = oneshot::channel::<Option<String>>();
        let chunks = chunk_tx.clone();
        let state = self.state.clone();
        let control = self.tx.downgrade();
        let disconnected = self.disconnected.clone();
        tokio::spawn(async move {
            // Keep cleanup tied to the public receiver, including early returns after
            // headers. A normal End and an explicit cancel both disarm this watcher.
            tokio::select! {
                biased;
                result = &mut end => match result {
                    Ok(error) => {
                        if let Some(error) = error {
                            terminal.send(Err(io::Error::other(error)));
                        }
                        return;
                    }
                    Err(_) => {
                        terminal.send(Err(io::Error::other("loopback HTTP capture queue overflow")));
                    }
                },
                _ = chunks.closed() => {
                    if state.lock().unwrap().http_streams.remove(&request_id).is_none() {
                        return;
                    }
                }
            }
            drop(chunks);
            if let Some(control) = control.upgrade() {
                let cancel = control.send(WorkspaceRequest::CancelLoopback { request_id });
                let _ = disconnected.run_until_cancelled(cancel).await;
            }
        });
        let (status, response_headers) = self
            .rpc(
                |s, tx| {
                    s.http_head_waiters.insert(request_id, tx);
                    s.http_streams.insert(
                        request_id,
                        HttpStream {
                            chunks: chunk_tx,
                            ended,
                        },
                    );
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
        {
            let mut state = self.state.lock().unwrap();
            if let Some(stream) = state.http_streams.remove(&request_id) {
                let _ = stream
                    .ended
                    .send(Some("loopback HTTP request cancelled".into()));
                state.http_head_waiters.remove(&request_id);
            } else if state.loopback_waiters.remove(&request_id).is_none() {
                return Ok(());
            }
        }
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
    async fn context_hints_reach_the_journal_without_changing_typed_task_events() {
        let (req_tx, mut requests) = mpsc::channel(16);
        let (events, evt_rx) = mpsc::channel(16);
        let client = SandboxClient::new(req_tx, evt_rx);
        let scope = Scope {
            session_id: "s".into(),
            task_id: "t".into(),
        };
        client
            .mark_task_started(
                scope.clone(),
                "hello".into(),
                Some("new".into()),
                Some(true),
            )
            .await
            .unwrap();
        let finish =
            client.finish_task(scope.clone(), TaskStatus::Cancelled, None, None, Some(true));
        let journal = async {
            let mut notices = vec![];
            while let Some(request) = requests.recv().await {
                match request {
                    WorkspaceRequest::EmitEvent {
                        scope: target,
                        kind,
                        data,
                    } => {
                        assert_eq!(target, scope);
                        assert_eq!(kind, "agent.task.diagnostic");
                        assert!(data.get("error").is_none());
                        notices.push(data);
                    }
                    WorkspaceRequest::FinishTask { scope, status, .. } => {
                        events
                            .send(WorkspaceEvent::TaskFinished {
                                scope,
                                status,
                                file_watch_evidence: None,
                            })
                            .await
                            .unwrap();
                        break;
                    }
                    _ => {}
                }
            }
            notices
        };
        let (result, notices) = tokio::join!(finish, journal);
        assert_eq!(result.unwrap().0, TaskStatus::Cancelled);
        assert_eq!(notices.len(), 2);
        assert_eq!(notices[0]["phase"], "started");
        assert_eq!(notices[0]["conversation_id"], "new");
        assert_eq!(notices[1]["phase"], "finished");
        assert!(notices.iter().all(|notice| notice["context_reset"] == true));
        client
            .mark_task_started(scope, "isolated".into(), None, Some(false))
            .await
            .unwrap();
        assert!(matches!(
            requests.try_recv(),
            Ok(WorkspaceRequest::MarkTaskStarted { .. })
        ));
        assert!(requests.try_recv().is_err());
    }

    async fn open_response(
        client: &SandboxClient,
        requests: &mut mpsc::Receiver<WorkspaceRequest>,
        events: &mpsc::Sender<WorkspaceEvent>,
    ) -> LoopbackResponse {
        let open = client.loopback_http(1, "GET", "/", vec![], vec![]);
        let serve = async {
            let Some(WorkspaceRequest::LoopbackHttp { request_id, .. }) = requests.recv().await
            else {
                panic!("expected an HTTP request");
            };
            events
                .send(WorkspaceEvent::LoopbackHttpHead {
                    request_id,
                    status: 200,
                    headers: vec![],
                })
                .await
                .unwrap();
        };
        tokio::join!(open, serve).0.unwrap()
    }

    #[tokio::test]
    async fn full_http_queue_preserves_errors_without_blocking_unrelated_rpcs() {
        for (chunks, expected) in [(257, "overflow"), (256, "upstream failure")] {
            let (req_tx, mut requests) = mpsc::channel(16);
            let (events, evt_rx) = mpsc::channel(32);
            let client = SandboxClient::new(req_tx, evt_rx);
            let mut response = open_response(&client, &mut requests, &events).await;
            let request_id = response.request_id;
            for _ in 0..chunks {
                events
                    .send(WorkspaceEvent::LoopbackHttpChunk {
                        request_id,
                        bytes: vec![42],
                    })
                    .await
                    .unwrap();
            }
            events
                .send(WorkspaceEvent::LoopbackHttpEnd {
                    request_id,
                    error: Some("upstream failure".into()),
                })
                .await
                .unwrap();
            let read = client.read_file("/home/test".into(), 1);
            let serve = async {
                while let Some(request) = requests.recv().await {
                    if let WorkspaceRequest::ReadFile { request_id, .. } = request {
                        events
                            .send(WorkspaceEvent::FileRead {
                                request_id,
                                found: true,
                                bytes: vec![7],
                                error: None,
                            })
                            .await
                            .unwrap();
                        break;
                    }
                }
            };
            let result = tokio::time::timeout(Duration::from_secs(1), async {
                tokio::join!(read, serve).0
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(result, Some(vec![7]));
            for _ in 0..256 {
                assert_eq!(response.chunks.recv().await.unwrap().unwrap(), vec![42]);
            }
            let terminal = response.chunks.recv().await;
            assert!(
                matches!(terminal, Some(Err(ref error)) if error.to_string().contains(expected)),
                "truncated stream must fail with {expected}, got {terminal:?}"
            );
            assert!(response.chunks.recv().await.is_none());
        }
    }

    #[tokio::test]
    async fn abandoned_http_responses_release_their_registration_without_end() {
        let (req_tx, mut requests) = mpsc::channel(16);
        let (events, evt_rx) = mpsc::channel(32);
        let client = SandboxClient::new(req_tx, evt_rx);
        for explicit in [true, false, true, false] {
            let response = open_response(&client, &mut requests, &events).await;
            let id = response.request_id;
            if explicit {
                client.cancel_loopback(id).await.unwrap();
            }
            drop(response);
            let request = tokio::time::timeout(Duration::from_secs(1), requests.recv()).await;
            assert!(
                matches!(request, Ok(Some(WorkspaceRequest::CancelLoopback { request_id })) if request_id == id)
            );
            assert!(client.state.lock().unwrap().http_streams.is_empty());
        }
    }

    #[tokio::test]
    async fn lost_workspace_connection_cannot_complete_http_successfully() {
        let (req_tx, mut requests) = mpsc::channel(16);
        let (events, evt_rx) = mpsc::channel(32);
        let client = SandboxClient::new(req_tx, evt_rx);
        let mut response = open_response(&client, &mut requests, &events).await;
        drop(events);
        assert!(matches!(response.chunks.recv().await, Some(Err(_))));
        let read = client.read_file("/home/test".into(), 1);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), read).await,
            Ok(Err(_))
        ));
        assert!(
            requests.try_recv().is_err(),
            "do not send new work after disconnect"
        );
    }

    #[tokio::test]
    async fn losing_workspace_events_unblocks_a_full_control_queue() {
        let (req_tx, _requests) = mpsc::channel(1);
        let (events, evt_rx) = mpsc::channel(1);
        let client = SandboxClient::new(req_tx, evt_rx);
        client.kill_process(1).await.unwrap();
        let mut blocked = Box::pin(client.kill_process(2));
        assert!(futures_util::poll!(&mut blocked).is_pending());
        drop(events);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), blocked).await,
            Ok(Err(_))
        ));
    }

    #[tokio::test]
    async fn demux_never_deadlocks_on_stalled_stdout_and_cleans_up_cancelled_waiters() {
        let (req_tx, mut req_rx) = mpsc::channel(16);
        let (evt_tx, evt_rx) = mpsc::channel(256);
        let client = SandboxClient::new(req_tx, evt_rx);
        let server = tokio::spawn(async move {
            while let Some(req) = req_rx.recv().await {
                match req {
                    WorkspaceRequest::SpawnProcess { handle_id, .. } => {
                        let _ = evt_tx
                            .send(WorkspaceEvent::ProcessStarted {
                                handle_id,
                                pid: 42,
                                loopback_port: None,
                            })
                            .await;
                        for _ in 0..200 {
                            let _ = evt_tx
                                .send(WorkspaceEvent::ProcessStdout {
                                    handle_id,
                                    bytes: vec![b'X'; 64],
                                })
                                .await;
                        }
                        let _ = evt_tx
                            .send(WorkspaceEvent::ProcessExited {
                                handle_id,
                                exit_code: Some(0),
                            })
                            .await;
                    }
                    WorkspaceRequest::CreateDir { request_id, .. } => {
                        let _ = evt_tx
                            .send(WorkspaceEvent::DirCreated {
                                request_id,
                                overlay: false,
                                error: None,
                            })
                            .await;
                    }
                    _ => {}
                }
            }
        });
        let child = client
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
        assert!(
            !tokio::time::timeout(
                Duration::from_secs(2),
                client.create_dir("/tmp/x".into(), Vec::new())
            )
            .await
            .unwrap()
            .unwrap()
        );
        assert!(
            child.exited.await.is_err(),
            "an incomplete stdout stream cannot report successful completion"
        );
        assert!(
            tokio::time::timeout(
                Duration::from_millis(20),
                client.read_file("/tmp/never".into(), 64)
            )
            .await
            .is_err()
        );
        assert!(client.state.lock().unwrap().read_waiters.is_empty());
        server.abort();
    }
}
