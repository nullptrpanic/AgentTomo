//! Agent-agnostic traced sandbox supervisor (`__workspace`) and collector bridge (`drive`).
//!
//! Provides only generic OS primitives inside the traced namespace:
//! - interactive shell configured from `/records/control/workspace.json`,
//! - traced child process execution with raw stdout/stderr streaming and group kill,
//! - child-owned loopback HTTP/1.1 streaming (with `/proc` socket-ownership verification),
//! - symlink-safe file operations confined under `/home`.

mod fs;
mod loopback;

use super::Scope;
use crate::{execution::protocol, recording::Observation};
use agenttomo_core::{
    trajectory::{TaskFinished, TaskStarted, TaskStatus, kind},
    workspace::{WorkspaceEvent, WorkspaceRequest, WorkspaceSpec, validate_filename},
};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, SocketAddr, TcpListener},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    process::{Child, Command},
    sync::mpsc,
    task::JoinHandle,
};

pub const SOCKET: &str = "/records/control/workspace.sock";
const STREAM_CHUNK_BYTES: usize = 8192;
const MAX_STDERR_BYTES: usize = 1024 * 1024;

pub(crate) fn load_spec() -> io::Result<Option<WorkspaceSpec>> {
    match std::fs::read(crate::records::sandbox::WORKSPACE_SPEC) {
        Ok(bytes) => {
            let spec: WorkspaceSpec = serde_json::from_slice(&bytes)?;
            spec.validate(Path::new(crate::records::sandbox::ROOT))?;
            Ok(Some(spec))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub(super) fn configure_command(spec: &WorkspaceSpec, command: &mut Command) -> io::Result<()> {
    if !spec.prepend_path.is_empty() {
        let existing = std::env::var_os("PATH").unwrap_or_default();
        let joined = std::env::join_paths(
            spec.prepend_path
                .iter()
                .cloned()
                .chain(std::env::split_paths(&existing)),
        )
        .map_err(io::Error::other)?;
        command.env("PATH", joined);
    }
    command.envs(&spec.env);
    if let Some(env_file) = &spec.env_file {
        validate_filename(env_file)?;
        let environment: Vec<(String, String)> =
            serde_json::from_slice(&std::fs::read(spec.home.join(env_file))?)?;
        command.envs(environment);
    }
    Ok(())
}

#[derive(Clone)]
struct ChildInfo {
    scope: Scope,
    pid: u32,
    group: nix::unistd::Pid,
    loopback: Option<SocketAddr>,
}

fn kill_group(group: nix::unistd::Pid) {
    let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
}

fn spawn_traced(
    command: &mut Command,
    scope: &Scope,
    observe_file_writes: bool,
) -> io::Result<Child> {
    if observe_file_writes {
        let filter = crate::syscall::prepare(crate::collectors::file::report::EXTRA_SYSCALLS);
        // The prepared hook is allocation-free between fork and exec.
        unsafe {
            command.pre_exec(filter);
        }
    }
    command
        .env("AGENTTOMO_AGENT_ID", &scope.session_id)
        .env("AGENTTOMO_TASK_ID", &scope.task_id)
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
}

async fn stream_pipe(
    mut input: impl AsyncRead + Unpin,
    handle_id: u64,
    is_stdout: bool,
    max_total: Option<usize>,
    events: mpsc::Sender<WorkspaceEvent>,
) {
    let mut buffer = [0; STREAM_CHUNK_BYTES];
    let mut sent = 0usize;
    while let Ok(count) = input.read(&mut buffer).await {
        if count == 0 {
            break;
        }
        let emit = match max_total {
            Some(limit) => {
                let allowed = limit.saturating_sub(sent);
                sent += count.min(allowed);
                count.min(allowed)
            }
            None => count,
        };
        if emit == 0 {
            continue;
        }
        let event = if is_stdout {
            WorkspaceEvent::ProcessStdout {
                handle_id,
                bytes: buffer[..emit].to_vec(),
            }
        } else {
            WorkspaceEvent::ProcessStderr {
                handle_id,
                bytes: buffer[..emit].to_vec(),
            }
        };
        if events.send(event).await.is_err() {
            break;
        }
    }
}

pub async fn run() -> io::Result<u8> {
    let spec = load_spec()?
        .ok_or_else(|| io::Error::other("workspace requires an agent specification"))?;
    let listener = UnixListener::bind(SOCKET)?;
    std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o600))?;
    let parent = nix::unistd::getppid().as_raw();
    let connection = loop {
        let (peer, _) = listener.accept().await?;
        if peer.peer_cred()?.pid() == Some(parent) {
            break peer;
        }
    };
    drop(listener);
    let mut terminal = Command::new("/bin/bash");
    terminal.args(["--noprofile", "--norc", "-i"]);
    configure_command(&spec, &mut terminal)?;
    let mut terminal = terminal.kill_on_drop(true).spawn()?;

    let (read, mut write) = connection.into_split();
    let mut control = protocol::Reader::new(BufReader::new(read));
    let (out_tx, mut out_rx) = mpsc::channel::<WorkspaceEvent>(128);
    let children: Arc<Mutex<HashMap<u64, ChildInfo>>> = Default::default();
    let mut loopback_tasks: HashMap<u64, JoinHandle<()>> = HashMap::new();

    loop {
        tokio::select! {
            status = terminal.wait() => {
                let groups: Vec<_> = children.lock().unwrap().values().map(|c| c.group).collect();
                for group in groups {
                    kill_group(group);
                }
                for (_, task) in loopback_tasks.drain() {
                    task.abort();
                }
                return Ok(status?.code().unwrap_or(125) as u8);
            }
            Some(event) = out_rx.recv() => {
                protocol::send(&mut write, &event).await?;
            }
            request = control.receive::<WorkspaceRequest>() => {
                let request = match request {
                    Ok(request) => request,
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        let groups: Vec<_> = children.lock().unwrap().values().map(|c| c.group).collect();
                        for group in groups {
                            kill_group(group);
                        }
                        return Ok(0);
                    }
                    Err(error) => return Err(error),
                };
                match request {
                    WorkspaceRequest::SpawnProcess {
                        handle_id,
                        scope,
                        program,
                        args,
                        env,
                        stdin,
                        capture_stdout,
                        capture_stderr,
                        reserve_loopback_port,
                        observe_file_writes,
                        conversation_id_env,
                    } => {
                        let spawned = (|| -> io::Result<(Child, Option<SocketAddr>)> {
                            let loopback = if reserve_loopback_port {
                                Some(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?.local_addr()?)
                            } else {
                                None
                            };
                            let mut command = Command::new(&program);
                            configure_command(&spec, &mut command)?;
                            command.envs(&env);
                            for arg in &args {
                                if let Some(addr) = loopback {
                                    command.arg(arg.replace("{loopback_port}", &addr.port().to_string()));
                                } else {
                                    command.arg(arg);
                                }
                            }
                            if let Some(conv) = &conversation_id_env {
                                command.env("AGENTTOMO_CONVERSATION_ID", conv);
                            }
                            command
                                .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
                                .stdout(if capture_stdout { Stdio::piped() } else { Stdio::null() })
                                .stderr(if capture_stderr { Stdio::piped() } else { Stdio::null() });
                            let child = spawn_traced(&mut command, &scope, observe_file_writes)?;
                            Ok((child, loopback))
                        })();
                        match spawned {
                            Err(error) => {
                                let _ = out_tx
                                    .send(WorkspaceEvent::ProcessStartFailed {
                                        handle_id,
                                        error: error.to_string(),
                                    })
                                    .await;
                            }
                            Ok((mut child, loopback)) => {
                                let Some(pid) = child.id() else {
                                    let _ = out_tx
                                        .send(WorkspaceEvent::ProcessStartFailed {
                                            handle_id,
                                            error: "spawned process exited before reporting PID".into(),
                                        })
                                        .await;
                                    continue;
                                };
                                let group = nix::unistd::Pid::from_raw(pid as i32);
                                children.lock().unwrap().insert(
                                    handle_id,
                                    ChildInfo {
                                        scope,
                                        pid,
                                        group,
                                        loopback,
                                    },
                                );
                                if let Some(input_bytes) = stdin
                                    && let Some(mut child_stdin) = child.stdin.take()
                                {
                                    tokio::spawn(async move {
                                        let _ = child_stdin.write_all(&input_bytes).await;
                                        drop(child_stdin);
                                    });
                                }
                                let stdout_task = child.stdout.take().map(|stdout| {
                                    let tx = out_tx.clone();
                                    tokio::spawn(stream_pipe(stdout, handle_id, true, None, tx))
                                });
                                let stderr_task = child.stderr.take().map(|stderr| {
                                    let tx = out_tx.clone();
                                    tokio::spawn(stream_pipe(
                                        stderr,
                                        handle_id,
                                        false,
                                        Some(MAX_STDERR_BYTES),
                                        tx,
                                    ))
                                });
                                let _ = out_tx
                                    .send(WorkspaceEvent::ProcessStarted {
                                        handle_id,
                                        pid,
                                        loopback_port: loopback.map(|addr| addr.port()),
                                    })
                                    .await;
                                let registry = children.clone();
                                let tx = out_tx.clone();
                                tokio::spawn(async move {
                                    let code = child.wait().await.ok().and_then(|s| s.code());
                                    registry.lock().unwrap().remove(&handle_id);
                                    // Bound pipe draining even if a surviving descendant holds stdout/stderr.
                                    let drain = async {
                                        if let Some(task) = stdout_task {
                                            let _ = task.await;
                                        }
                                        if let Some(task) = stderr_task {
                                            let _ = task.await;
                                        }
                                    };
                                    let _ = tokio::time::timeout(Duration::from_secs(2), drain).await;
                                    let _ = tx
                                        .send(WorkspaceEvent::ProcessExited {
                                            handle_id,
                                            exit_code: code,
                                        })
                                        .await;
                                });
                            }
                        }
                    }
                    WorkspaceRequest::KillProcess { handle_id } => {
                        if let Some(info) = children.lock().unwrap().remove(&handle_id) {
                            kill_group(info.group);
                        }
                    }
                    WorkspaceRequest::CancelTask { scope } => {
                        let to_kill: Vec<_> = {
                            let mut map = children.lock().unwrap();
                            let keys: Vec<u64> = map
                                .iter()
                                .filter(|(_, info)| scope.is_none() || scope.as_ref() == Some(&info.scope))
                                .map(|(&id, _)| id)
                                .collect();
                            keys.into_iter().filter_map(|id| map.remove(&id)).collect()
                        };
                        for info in to_kill {
                            kill_group(info.group);
                        }
                        for (_, task) in loopback_tasks.drain() {
                            task.abort();
                        }
                    }
                    WorkspaceRequest::LoopbackWait {
                        request_id,
                        handle_id,
                        timeout_ms,
                    } => {
                        let target = children
                            .lock()
                            .unwrap()
                            .get(&handle_id)
                            .and_then(|info| info.loopback.map(|addr| (info.pid, addr.port())));
                        let tx = out_tx.clone();
                        let task = tokio::spawn(async move {
                            let error = match target {
                                Some((pid, port)) => {
                                    loopback::wait_listening(pid, port, timeout_ms)
                                        .await
                                        .err()
                                        .map(|e| e.to_string())
                                }
                                None => Some("process has no reserved loopback port".into()),
                            };
                            let _ = tx
                                .send(WorkspaceEvent::LoopbackReady { request_id, error })
                                .await;
                        });
                        loopback_tasks.retain(|_, handle| !handle.is_finished());
                        loopback_tasks.insert(request_id, task);
                    }
                    WorkspaceRequest::LoopbackHttp {
                        request_id,
                        handle_id,
                        method,
                        path,
                        headers,
                        body,
                    } => {
                        let target = children
                            .lock()
                            .unwrap()
                            .get(&handle_id)
                            .and_then(|info| info.loopback.map(|addr| (info.pid, addr)));
                        let tx = out_tx.clone();
                        let task = tokio::spawn(async move {
                            let error = match target {
                                Some((pid, addr)) => loopback::http_request(
                                    loopback::HttpRequest {
                                        address: addr,
                                        pid,
                                        method: &method,
                                        path: &path,
                                        headers: &headers,
                                        body,
                                        request_id,
                                    },
                                    &tx,
                                )
                                .await
                                .err()
                                .map(|e| e.to_string()),
                                None => Some("process has no reserved loopback port".into()),
                            };
                            let _ = tx
                                .send(WorkspaceEvent::LoopbackHttpEnd { request_id, error })
                                .await;
                        });
                        loopback_tasks.retain(|_, handle| !handle.is_finished());
                        loopback_tasks.insert(request_id, task);
                    }
                    WorkspaceRequest::CancelLoopback { request_id } => {
                        if let Some(task) = loopback_tasks.remove(&request_id) {
                            task.abort();
                        }
                    }
                    WorkspaceRequest::CreateDir {
                        request_id,
                        path,
                        subdirs,
                    } => {
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            let event = match fs::create_dir(&path, &subdirs).await {
                                Ok(overlay) => WorkspaceEvent::DirCreated {
                                    request_id,
                                    overlay,
                                    error: None,
                                },
                                Err(error) => WorkspaceEvent::DirCreated {
                                    request_id,
                                    overlay: false,
                                    error: Some(error.to_string()),
                                },
                            };
                            let _ = tx.send(event).await;
                        });
                    }
                    WorkspaceRequest::WriteFile {
                        request_id,
                        root,
                        relative,
                        contents,
                    } => {
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            let error = fs::write_file(&root, &relative, &contents)
                                .await
                                .err()
                                .map(|e| e.to_string());
                            let _ = tx
                                .send(WorkspaceEvent::FileWritten { request_id, error })
                                .await;
                        });
                    }
                    WorkspaceRequest::ReadFile {
                        request_id,
                        path,
                        max_bytes,
                    } => {
                        let tx = out_tx.clone();
                        tokio::spawn(async move {
                            let event = match fs::read_file(&path, max_bytes).await {
                                Ok(Some(bytes)) => WorkspaceEvent::FileRead {
                                    request_id,
                                    found: true,
                                    bytes,
                                    error: None,
                                },
                                Ok(None) => WorkspaceEvent::FileRead {
                                    request_id,
                                    found: false,
                                    bytes: Vec::new(),
                                    error: None,
                                },
                                Err(error) => WorkspaceEvent::FileRead {
                                    request_id,
                                    found: false,
                                    bytes: Vec::new(),
                                    error: Some(error.to_string()),
                                },
                            };
                            let _ = tx.send(event).await;
                        });
                    }
                    // Task lifecycle and journal emission are owned by the collector (`drive`).
                    WorkspaceRequest::BeginTask { .. }
                    | WorkspaceRequest::MarkTaskStarted { .. }
                    | WorkspaceRequest::TaskDiagnostic { .. }
                    | WorkspaceRequest::RejectTask { .. }
                    | WorkspaceRequest::FinishFileWatch { .. }
                    | WorkspaceRequest::FinishTask { .. }
                    | WorkspaceRequest::EmitEvent { .. } => {}
                }
            }
        }
    }
}

pub async fn connect() -> io::Result<UnixStream> {
    for _ in 0..300 {
        match UnixStream::connect(SOCKET).await {
            Ok(stream) => return Ok(stream),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                tokio::time::sleep(Duration::from_millis(100)).await
            }
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other(
        "workspace control channel did not become ready",
    ))
}

fn valid_custom_event_kind(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= 128
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

pub async fn drive(
    mut actions: mpsc::Receiver<WorkspaceRequest>,
    host_events: mpsc::Sender<WorkspaceEvent>,
    observations: mpsc::Sender<Observation>,
    agents: super::Hub,
    reports: crate::collectors::file::report::Watch,
) -> io::Result<()> {
    let stream = connect().await?;
    let (read, mut write) = stream.into_split();
    let mut read = protocol::Reader::new(BufReader::new(read));
    let mut running: Option<Scope> = None;
    let mut started = false;
    let mut cancelled = false;
    loop {
        tokio::select! {
            request = actions.recv() => match request {
                Some(request) => match request {
                    WorkspaceRequest::BeginTask { scope, reusable_runtime, file_watch } => {
                        if let Some(active) = &running {
                            if active != &scope {
                                let error = "Another task is already running.".to_owned();
                                observations.send(Observation::new(
                                    "agent_launcher",
                                    kind::TASK_REJECTED,
                                    serde_json::json!({
                                        "session_id": scope.session_id,
                                        "task_id": scope.task_id,
                                        "status": TaskStatus::Rejected,
                                        "error": error,
                                    }),
                                )).await.map_err(io::Error::other)?;
                                host_events.send(WorkspaceEvent::TaskBusy { scope, error }).await.map_err(io::Error::other)?;
                            }
                            continue;
                        }
                        running = Some(scope.clone());
                        started = false;
                        cancelled = false;
                        agents.begin_turn(&scope, reusable_runtime);
                        if let Some(watch) = file_watch {
                            reports.arm(&scope, watch.path, watch.marker, watch.json_field);
                        }
                        host_events.send(WorkspaceEvent::TaskBegun { scope }).await.map_err(io::Error::other)?;
                    }
                    WorkspaceRequest::MarkTaskStarted { scope, prompt, .. } => {
                        if running.as_ref() == Some(&scope) {
                            started = true;
                        }
                        let payload = serde_json::to_value(TaskStarted {
                            scope,
                            prompt,
                            turn_index: None,
                        })
                        .expect("TaskStarted serialization cannot fail");
                        observations.send(Observation::new("agent_launcher", kind::TASK_STARTED, payload)).await.map_err(io::Error::other)?;
                    }
                    WorkspaceRequest::TaskDiagnostic { scope, error } => {
                        observations.send(Observation::new(
                            "agent_launcher",
                            kind::TASK_DIAGNOSTIC,
                            serde_json::json!({
                                "session_id": scope.session_id,
                                "task_id": scope.task_id,
                                "error": error,
                            }),
                        )).await.map_err(io::Error::other)?;
                    }
                    WorkspaceRequest::RejectTask { scope, error, .. } => {
                        let was_cancelled = if !started && running.as_ref() == Some(&scope) {
                            agents.finish_turn(&scope);
                            reports.finish(&scope);
                            let was_cancelled = cancelled;
                            running = None;
                            cancelled = false;
                            was_cancelled
                        } else {
                            false
                        };
                        observations.send(Observation::new(
                            "agent_launcher",
                            kind::TASK_REJECTED,
                            serde_json::json!({
                                "session_id": scope.session_id,
                                "task_id": scope.task_id,
                                "status": if was_cancelled { TaskStatus::Cancelled } else { TaskStatus::Rejected },
                                "error": error,
                            }),
                        )).await.map_err(io::Error::other)?;
                    }
                    WorkspaceRequest::FinishFileWatch { scope } => {
                        let evidence = reports.finish(&scope);
                        host_events
                            .send(WorkspaceEvent::FileWatchResult { scope, evidence })
                            .await
                            .map_err(io::Error::other)?;
                    }
                    WorkspaceRequest::FinishTask { scope, status, error, .. } => {
                        let (was_cancelled, file_watch_evidence) = if running.as_ref() == Some(&scope) {
                            agents.finish_turn(&scope);
                            let evidence = reports.finish(&scope);
                            started = false;
                            let was_cancelled = cancelled;
                            running = None;
                            cancelled = false;
                            (was_cancelled, evidence)
                        } else {
                            (false, None)
                        };
                        let final_status = if was_cancelled {
                            TaskStatus::Cancelled
                        } else {
                            status
                        };
                        let payload = serde_json::to_value(TaskFinished {
                            scope: scope.clone(),
                            status: final_status,
                            error: if final_status == TaskStatus::Cancelled { None } else { error },
                        })
                        .expect("TaskFinished serialization cannot fail");
                        observations.send(Observation::new("agent_launcher", kind::TASK_FINISHED, payload)).await.map_err(io::Error::other)?;
                        host_events.send(WorkspaceEvent::TaskFinished {
                            scope,
                            status: final_status,
                            file_watch_evidence,
                        }).await.map_err(io::Error::other)?;
                    }
                    WorkspaceRequest::CancelTask { scope } => {
                        let Some(active) = running.clone() else {
                            continue;
                        };
                        if scope.is_some() && scope.as_ref() != Some(&active) {
                            continue;
                        }
                        cancelled = true;
                        if let Err(error) = agents.cancel(&active) {
                            observations.send(Observation::new(
                                "agent_launcher",
                                kind::CAPTURE_ERROR,
                                serde_json::json!({
                                    "session_id": active.session_id,
                                    "task_id": active.task_id,
                                    "error": format!("some task processes could not be stopped and remain traced: {error}"),
                                }),
                            )).await.map_err(io::Error::other)?;
                        }
                        protocol::send(&mut write, &WorkspaceRequest::CancelTask { scope: Some(active.clone()) }).await?;
                        host_events.send(WorkspaceEvent::TaskCancelled { scope: active }).await.map_err(io::Error::other)?;
                    }
                    WorkspaceRequest::EmitEvent { scope, kind, mut data } => {
                        if !valid_custom_event_kind(&kind) {
                            return Err(io::Error::other("invalid custom observation event kind"));
                        }
                        if let Some(obj) = data.as_object_mut() {
                            obj.insert("session_id".into(), scope.session_id.into());
                            obj.insert("task_id".into(), scope.task_id.into());
                            obj.insert("captured_unix_ns".into(), serde_json::json!(super::now()));
                        }
                        observations
                            .send(Observation::new("agent_launcher", kind, data))
                            .await
                            .map_err(io::Error::other)?;
                    }
                    // OS primitives run inside the traced `__workspace` child namespace.
                    forward @ (WorkspaceRequest::SpawnProcess { .. }
                    | WorkspaceRequest::KillProcess { .. }
                    | WorkspaceRequest::LoopbackWait { .. }
                    | WorkspaceRequest::LoopbackHttp { .. }
                    | WorkspaceRequest::CancelLoopback { .. }
                    | WorkspaceRequest::CreateDir { .. }
                    | WorkspaceRequest::WriteFile { .. }
                    | WorkspaceRequest::ReadFile { .. }) => {
                        protocol::send(&mut write, &forward).await?;
                    }
                },
                None => return Ok(()),
            },
            event = read.receive::<WorkspaceEvent>() => {
                let event = match event {
                    Ok(event) => event,
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                    Err(error) => return Err(error),
                };
                if host_events.send(event).await.is_err() {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenttomo_core::workspace::{AgentMetadata, ObservationRules};
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn configure_command_applies_env_and_staged_env_file() {
        let home = std::env::temp_dir().join(format!("agenttomo-ws-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join("env.json"),
            serde_json::to_vec(&vec![("FROM_ENV_FILE", "staged")]).unwrap(),
        )
        .unwrap();
        let spec = WorkspaceSpec {
            metadata: AgentMetadata {
                id: "example".into(),
                name: "Example Agent".into(),
                avatar: "E".into(),
                authentication_hint: "Example login".into(),
                supports_security_tests: false,
            },
            home: home.clone(),
            prepend_path: Vec::new(),
            env: BTreeMap::from([("EXAMPLE_CONFIGURED".into(), "yes".into())]),
            env_file: Some("env.json".into()),
            observation_rules: ObservationRules::default(),
        };
        let scope = Scope {
            session_id: "agent".into(),
            task_id: "task".into(),
        };
        let mut command = Command::new("/bin/sh");
        configure_command(&spec, &mut command).unwrap();
        command
            .args([
                "-c",
                "printf '%s:%s:%s:%s' \"$AGENTTOMO_TASK_ID\" \"$EXAMPLE_CONFIGURED\" \"$FROM_ENV_FILE\" \"$(cat)\"",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = spawn_traced(&mut command, &scope, false).unwrap();
        child.stdin.take().unwrap().write_all(b"hello").await.unwrap();
        let output = child.wait_with_output().await.unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"task:yes:staged:hello");
        let _ = std::fs::remove_dir_all(&home);
    }
}
