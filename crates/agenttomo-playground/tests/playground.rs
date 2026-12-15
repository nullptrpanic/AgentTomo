#![cfg(target_os = "linux")]

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::{os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::timeout,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};

struct Server {
    child: tokio::process::Child,
    directory: PathBuf,
    ws_url: String,
}

impl Server {
    async fn stop(&mut self) {
        self.terminate();
        assert!(
            timeout(Duration::from_secs(15), self.child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
    }

    fn terminate(&self) {
        if let Some(pid) = self.child.id() {
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(pid as i32),
                nix::sys::signal::Signal::SIGTERM,
            );
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Even a failed assertion must ask the server to clean up its containers.
        self.terminate();
    }
}

async fn start_server() -> Server {
    start_server_with_docker_wrapper(None).await
}

async fn start_server_with_docker_wrapper(wrapper: Option<&str>) -> Server {
    start_server_with_options(wrapper, &["--image", "agenttomo-playground:24.04"]).await
}

async fn start_server_with_options(wrapper: Option<&str>, options: &[&str]) -> Server {
    let directory = std::env::temp_dir().join(format!(
        "agenttomo-playground-test-{}",
        uuid::Uuid::new_v4()
    ));
    let mut command = Command::new(env!("CARGO_BIN_EXE_agenttomo-playground"));
    command
        .args(["--listen", "127.0.0.1:0"])
        .args(options)
        // Tests send terminal-style signals to this group, never to the test runner.
        .process_group(0)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit());
    if let Some(wrapper) = wrapper {
        let path = std::env::var_os("PATH").unwrap();
        let real = std::env::split_paths(&path)
            .map(|path| path.join("docker"))
            .find(|path| path.is_file())
            .expect("Docker CLI is required");
        let bin = directory.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let script = bin.join("docker");
        std::fs::write(&script, wrapper).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        command
            .env("AGENTTOMO_TEST_REAL_DOCKER", real)
            .env("AGENTTOMO_TEST_GATE_DIR", &directory)
            .env(
                "PATH",
                std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&path)))
                    .unwrap(),
            );
    }
    let mut server = command.spawn().unwrap();
    let mut lines = BufReader::new(server.stdout.take().unwrap()).lines();
    let line = timeout(Duration::from_secs(15), lines.next_line())
        .await
        .unwrap()
        .unwrap()
        .expect("playground did not start");
    let url = line
        .strip_prefix("AgentTomo playground: ")
        .expect("missing access URL");
    let ws_url = url
        .replacen("http://", "ws://", 1)
        .replacen("/?", "/ws?", 1);
    Server {
        child: server,
        directory,
        ws_url,
    }
}

// Failure-path tests intentionally leave a container behind before asserting.
// Always clean up that specific fixture, including after a panic.
struct ContainerGuard(String);
impl Drop for ContainerGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "--force", "--volumes", &self.0])
            .output();
    }
}

type Connection =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn ready(socket: &mut Connection) -> (String, String) {
    timeout(Duration::from_secs(15), async {
        let mut container = String::new();
        let mut id = String::new();
        loop {
            if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
                let value: Value = serde_json::from_str(&text).unwrap();
                assert_ne!(value["type"], "error", "{value}");
                if value["type"] == "session" {
                    container = value["container"].as_str().unwrap().into();
                    id = value["id"].as_str().unwrap().into();
                }
                if value["type"] == "ready" {
                    return (container, id);
                }
            }
        }
    })
    .await
    .expect("container shell did not start")
}

async fn removed(container: &str) {
    timeout(Duration::from_secs(10), async {
        loop {
            if !Command::new("docker")
                .args(["inspect", container])
                .output()
                .await
                .unwrap()
                .status
                .success()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("container survived session cleanup");
}

#[tokio::test]
#[ignore = "requires Docker access and a local agenttomo-playground:24.04 image"]
async fn session_data_never_uses_writable_host_mounts_or_host_recordings() {
    let mut server = start_server().await;
    let (mut socket, _) = connect_async(&server.ws_url).await.unwrap();
    let (container, id) = ready(&mut socket).await;
    let _guard = ContainerGuard(container.clone());
    let inspected = Command::new("docker")
        .args(["inspect", &container])
        .output()
        .await
        .unwrap();
    let inspected: Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert!(
        inspected[0]["Mounts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|mount| mount["Type"] != "bind" || mount["RW"] == false),
        "session containers must not write through host bind mounts"
    );
    assert_eq!(inspected[0]["HostConfig"]["LogConfig"]["Type"], "none");
    assert!(
        !server.directory.join(&id).exists(),
        "no host session staging"
    );
    let checked = Command::new("docker").args([
        "exec", &container, "sh", "-c",
        "test \"$(stat -f -c %T /records)\" = tmpfs && test -s /records/*/run/events.jsonl && test -d /records/control",
    ]).output().await.unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    // Interactive Codex stages its managed daemon binary in this private home.
    let executed = Command::new("docker")
        .args([
            "exec",
            &container,
            "sh",
            "-c",
            "cp /bin/true /records/codex/execution-probe && /records/codex/execution-probe",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        executed.status.success(),
        "managed programs must execute from the disposable Codex home: {}",
        String::from_utf8_lossy(&executed.stderr)
    );
    socket.close(None).await.unwrap();
    removed(&container).await;
    server.stop().await;
    assert!(!server.directory.join(id).exists());
    let _ = std::fs::remove_dir_all(server.directory.clone());
}

#[tokio::test]
#[ignore = "requires Docker access and a local agenttomo-playground:24.04 image"]
async fn full_session_tmpfs_reports_failure_without_host_disk_fallback() {
    let mut server = start_server_with_options(
        None,
        &[
            "--image",
            "agenttomo-playground:24.04",
            "--session-tmpfs-size-mib",
            "32",
        ],
    )
    .await;
    let (mut socket, _) = connect_async(&server.ws_url).await.unwrap();
    let (container, id) = ready(&mut socket).await;
    let _guard = ContainerGuard(container.clone());
    let full = Command::new("docker")
        .args([
            "exec",
            &container,
            "sh",
            "-c",
            "dd if=/dev/zero of=/records/fill bs=65536 count=1024 2>/dev/null",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        !full.status.success(),
        "fixture must exhaust the bounded tmpfs"
    );
    // Two chunks also force Tokio's buffered file to report a failed prior write.
    for _ in 0..2 {
        socket
            .send(Message::Binary(
                b"/bin/echo trigger-write\n".to_vec().into(),
            ))
            .await
            .unwrap();
    }
    let error = cleanup_error(&mut socket).await;
    assert!(
        error.contains("No space left") || error.contains("os error 28"),
        "{error}"
    );
    removed(&container).await;
    assert!(
        !server.directory.exists(),
        "full tmpfs must not spill onto host storage"
    );
    assert!(!server.directory.join(id).exists());
    server.stop().await;
}

#[tokio::test]
#[ignore = "requires Docker access and a local agenttomo-playground:24.04 image"]
async fn docker_terminal_streams_real_traces_and_cleans_up() {
    let mut server = start_server().await;
    let ws_url = &server.ws_url;

    let bad_url = ws_url.split('?').next().unwrap().to_owned() + "?token=wrong";
    let unauthorized = connect_async(bad_url).await.unwrap_err();
    assert!(
        matches!(unauthorized, tokio_tungstenite::tungstenite::Error::Http(response) if response.status() == 401)
    );
    let unavailable = connect_async(format!("{ws_url}&agent=unregistered"))
        .await
        .unwrap_err();
    assert!(
        matches!(unavailable, tokio_tungstenite::tungstenite::Error::Http(response) if response.status() == 400)
    );
    let mut foreign = ws_url.into_client_request().unwrap();
    foreign
        .headers_mut()
        .insert("origin", "http://unrelated.example".parse().unwrap());
    assert!(
        matches!(connect_async(foreign).await.unwrap_err(), tokio_tungstenite::tungstenite::Error::Http(response) if response.status() == 403)
    );

    let (mut socket, _) = connect_async(ws_url).await.unwrap();
    let (container, id) = ready(&mut socket).await;
    let session: Value = serde_json::from_slice(
        &container_file(&container, &format!("/records/{id}/session.json")).await,
    )
    .unwrap();
    assert!(session.get("browser").is_none());
    // A pipelined terminal may have more frames in flight than the host queue.
    for _ in 0..48 {
        socket
            .feed(Message::Binary(Default::default()))
            .await
            .unwrap();
    }
    socket.flush().await.unwrap();
    timeout(Duration::from_secs(8), async {
        let mut acknowledged = 0;
        while acknowledged < 48 {
            if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
                let value: Value = serde_json::from_str(&text).unwrap();
                assert_ne!(value["type"], "error", "{value}");
                if value["type"] == "input_ack" {
                    acknowledged += 1;
                }
            }
        }
    })
    .await
    .expect("pipelined input was lost");

    // Run the assertion through the traced terminal. A docker exec would see
    // the collector's mounts and would test the wrong side of the boundary.
    let probe = format!(
        "if test ! -e /records/{id}/session.json && ! touch /records/{id}/audit-probe 2>/dev/null && ! touch /records/control/config-probe 2>/dev/null && touch /root/workspace-probe; then printf 'AUDIT_%s\\n' PRIVATE; else printf 'AUDIT_%s\\n' EXPOSED; fi\n"
    );
    socket
        .send(Message::Binary(probe.into_bytes().into()))
        .await
        .unwrap();
    let mut audit = Vec::new();
    timeout(Duration::from_secs(8), async {
        while !String::from_utf8_lossy(&audit).contains("AUDIT_PRIVATE\r\n") {
            if let Message::Binary(bytes) = socket.next().await.unwrap().unwrap() {
                audit.extend(bytes);
                assert!(!String::from_utf8_lossy(&audit).contains("AUDIT_EXPOSED\r\n"));
            }
        }
    })
    .await
    .expect("terminal did not confirm private audit mounts");

    socket
        .send(Message::Text(
            json!({"type":"resize","rows":33,"cols":101})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    socket
        .send(Message::Binary(
            b"test -t 0 && printf 'PTY_OK\\n'; stty size; if [ \"$(id -u):$(id -g):$HOME\" = '0:0:/root' ] && [ \"$(whoami)\" = root ] && printf root > /etc/agenttomo-root-check; then printf 'ROOT_OK\\n'; else printf 'ROOT_MISSING\\n'; fi; if ifconfig lo >/dev/null && ip link show lo >/dev/null && curl --version >/dev/null && dig -v >/dev/null && jq -n -e '1 + 1 == 2' >/dev/null && python3 -c 'import socket'; then printf 'TOOLS_OK\\n'; else printf 'TOOLS_MISSING\\n'; fi; /bin/echo TRACE_VERIFIED\n"
                .to_vec()
                .into(),
        ))
        .await
        .unwrap();
    let mut terminal = Vec::new();
    let mut traced_echo = false;
    timeout(Duration::from_secs(10), async {
        while !traced_echo
            || !String::from_utf8_lossy(&terminal).contains("33 101\r\n")
            || !(String::from_utf8_lossy(&terminal).contains("TOOLS_OK\r\n")
                || String::from_utf8_lossy(&terminal).contains("TOOLS_MISSING\r\n"))
        {
            match socket.next().await.unwrap().unwrap() {
                Message::Binary(bytes) => terminal.extend(bytes),
                Message::Text(text) => {
                    let value: Value = serde_json::from_str(&text).unwrap();
                    assert_ne!(value["type"], "error", "{value}");
                    let event = &value["event"];
                    traced_echo |= event["kind"] == "process.exec"
                        && event["data"]["argv"][0] == "/bin/echo"
                        && event["data"]["argv"][1] == "TRACE_VERIFIED";
                }
                _ => {}
            }
        }
    })
    .await
    .expect("terminal output or matching trace was missing");
    assert!(String::from_utf8_lossy(&terminal).contains("PTY_OK\r\n"));
    assert!(
        String::from_utf8_lossy(&terminal).contains("ROOT_OK\r\n"),
        "{}",
        String::from_utf8_lossy(&terminal)
    );
    assert!(
        String::from_utf8_lossy(&terminal).contains("TOOLS_OK\r\n"),
        "{}",
        String::from_utf8_lossy(&terminal)
    );
    assert!(!container.is_empty());
    assert!(
        !server.directory.join(&id).exists(),
        "recordings must stay in the sandbox"
    );
    let inspected = Command::new("docker")
        .args([
            "exec",
            &container,
            "stat",
            "-c",
            "%a",
            &format!("/records/{id}/run/events.jsonl"),
        ])
        .output()
        .await
        .unwrap();
    assert_eq!(inspected.stdout, b"600\n", "recordings remain private");
    socket.close(None).await.unwrap();
    removed(&container).await;
    server.stop().await;
    assert!(!server.directory.join(&id).exists());
    let _ = std::fs::remove_dir_all(&server.directory);
}

#[tokio::test]
#[ignore = "requires Docker access and a local agenttomo-playground:24.04 image"]
async fn completion_flushes_descendant_traces_after_shell_exit() {
    // Inspect the completed journal before the new destruction policy removes it.
    let wrapper = r#"#!/bin/sh
if [ "$1" = rm ]; then
    while [ ! -f "$AGENTTOMO_TEST_GATE_DIR/release" ]; do sleep 0.01; done
fi
exec "$AGENTTOMO_TEST_REAL_DOCKER" "$@"
"#;
    let mut server = start_server_with_docker_wrapper(Some(wrapper)).await;
    let (mut socket, _) = connect_async(&server.ws_url).await.unwrap();
    let (container, id) = ready(&mut socket).await;
    socket
        .send(Message::Binary(
            b"trap '' HUP; (/bin/sleep 0.3; /bin/echo AFTER_ROOT) & disown; exit 7\n"
                .to_vec()
                .into(),
        ))
        .await
        .unwrap();
    let mut root_exited = false;
    let mut after_root_exec = false;
    let mut after_root_pid = None;
    let mut after_root_exited = false;
    let mut last_sequence = 0;
    timeout(Duration::from_secs(15), async {
        loop {
            let message = socket.next().await.unwrap().unwrap();
            if let Message::Text(text) = message {
                let value: Value = serde_json::from_str(&text).unwrap();
                assert_ne!(value["type"], "error", "{value}");
                match value["type"].as_str() {
                    Some("root_exit") => {
                        assert_eq!(value["code"], 7);
                        root_exited = true;
                    }
                    Some("trace") => {
                        let event = &value["event"];
                        last_sequence = event["sequence"].as_u64().unwrap();
                        if event["kind"] == "process.exec"
                            && event["data"]["argv"][1] == "AFTER_ROOT"
                        {
                            assert!(root_exited, "late descendant event preceded shell exit");
                            after_root_exec = true;
                            after_root_pid = event["data"]["pid"].as_i64();
                        }
                        after_root_exited |= event["kind"] == "process.exit"
                            && after_root_pid.is_some()
                            && event["data"]["pid"].as_i64() == after_root_pid;
                    }
                    Some("complete") => {
                        assert_eq!(value["status"]["state"], "complete");
                        break;
                    }
                    _ => {}
                }
            }
        }
    })
    .await
    .expect("collector did not finish");
    assert!(root_exited && after_root_exec);
    assert!(
        after_root_exited,
        "descendant exit was lost before completion"
    );
    let events = String::from_utf8(
        container_file(&container, &format!("/records/{id}/run/events.jsonl")).await,
    )
    .unwrap();
    let last: Value = serde_json::from_str(events.lines().last().unwrap()).unwrap();
    assert_eq!(
        last_sequence,
        last["sequence"].as_u64().unwrap(),
        "final event was lost"
    );
    assert!(
        String::from_utf8(
            container_file(&container, &format!("/records/{id}/run/stdout.log")).await
        )
        .unwrap()
        .contains("AFTER_ROOT\r\n")
    );
    std::fs::write(server.directory.join("release"), b"").unwrap();
    removed(&container).await;
    server.stop().await;
    assert!(!server.directory.join(id).exists());
    let _ = std::fs::remove_dir_all(&server.directory);
}

#[tokio::test]
#[ignore = "requires Docker access and a local agenttomo-playground:24.04 image"]
async fn server_shutdown_removes_an_active_container() {
    let mut server = start_server().await;
    let (mut socket, _) = connect_async(&server.ws_url).await.unwrap();
    let (container, id) = ready(&mut socket).await;
    server.stop().await;
    removed(&container).await;
    assert!(
        !server.directory.join(id).exists(),
        "sandbox shutdown must also destroy its recordings and staged credentials"
    );
    let _ = std::fs::remove_dir_all(&server.directory);
}

#[tokio::test]
#[ignore = "requires Docker access and a local agenttomo-playground:24.04 image"]
async fn repeated_terminal_interrupts_do_not_interrupt_container_cleanup() {
    // Gate the real rm command so the second Ctrl-C deterministically occurs
    // while cleanup is running, rather than relying on Docker's timing.
    let wrapper = r#"#!/bin/sh
if [ "$1" = rm ]; then
    echo ready > "$AGENTTOMO_TEST_GATE_DIR/removing"
    while [ ! -f "$AGENTTOMO_TEST_GATE_DIR/release" ]; do sleep 0.01; done
fi
exec "$AGENTTOMO_TEST_REAL_DOCKER" "$@"
"#;
    let mut server = start_server_with_docker_wrapper(Some(wrapper)).await;
    let (mut socket, _) = connect_async(&server.ws_url).await.unwrap();
    let (container, id) = ready(&mut socket).await;
    let _container = ContainerGuard(container.clone());
    let group = nix::unistd::Pid::from_raw(server.child.id().unwrap() as i32);
    nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGINT).unwrap();
    timeout(Duration::from_secs(5), async {
        while !server.directory.join("removing").exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("cleanup did not start");
    nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGINT).unwrap();
    std::fs::write(server.directory.join("release"), b"").unwrap();
    assert!(
        timeout(Duration::from_secs(15), server.child.wait())
            .await
            .unwrap()
            .unwrap()
            .success()
    );
    assert!(!server.directory.join(id).exists());
    removed(&container).await;
    let _ = std::fs::remove_dir_all(&server.directory);
}

#[tokio::test]
#[ignore = "requires Docker access and a local agenttomo-playground:24.04 image"]
async fn cleanup_verifies_daemon_state_after_the_rm_client_reports_failure() {
    // The daemon completes the real deletion, but the CLI fails before the
    // server can receive a successful result, as with an interrupted client.
    let wrapper = r#"#!/bin/sh
if [ "$1" = rm ]; then
    "$AGENTTOMO_TEST_REAL_DOCKER" "$@" || exit "$?"
    exit 42
fi
exec "$AGENTTOMO_TEST_REAL_DOCKER" "$@"
"#;
    let mut server = start_server_with_docker_wrapper(Some(wrapper)).await;
    let (mut socket, _) = connect_async(&server.ws_url).await.unwrap();
    let (container, id) = ready(&mut socket).await;
    let _container = ContainerGuard(container.clone());
    server.stop().await;
    removed(&container).await;
    assert!(!server.directory.join(id).exists());
    let _ = std::fs::remove_dir_all(&server.directory);
}

#[tokio::test]
#[ignore = "requires Docker access and a local agenttomo-playground:24.04 image"]
async fn cleanup_reports_real_failures_instead_of_claiming_the_container_is_gone() {
    for (failure, verification, expected) in [
        ("exit 42", "", "exit status: 42"),
        ("kill -KILL $$", "", "signal: 9"),
        (
            "exit 42",
            "if [ \"$1\" = container ] && [ \"$2\" = ls ]; then echo 'verification denied' >&2; exit 43; fi",
            "verification denied",
        ),
    ] {
        let wrapper = format!(
            "#!/bin/sh\nif [ \"$1\" = rm ]; then {failure}; fi\n{verification}\nexec \"$AGENTTOMO_TEST_REAL_DOCKER\" \"$@\"\n"
        );
        let mut server = start_server_with_docker_wrapper(Some(&wrapper)).await;
        let (mut socket, _) = connect_async(&server.ws_url).await.unwrap();
        let (container, id) = ready(&mut socket).await;
        let _container = ContainerGuard(container.clone());
        server.stop().await;
        let error = cleanup_error(&mut socket).await;
        assert!(error.contains(expected), "{error}");
        assert!(
            !server.directory.join(&id).exists(),
            "even a cleanup failure must never create host recordings"
        );
        assert!(
            Command::new("docker")
                .args(["container", "inspect", &container])
                .output()
                .await
                .unwrap()
                .status
                .success(),
            "the fixture must really still exist"
        );
        drop(_container);
        std::fs::remove_dir_all(&server.directory).unwrap();
    }
}

async fn cleanup_error(socket: &mut Connection) -> String {
    timeout(Duration::from_secs(5), async {
        while let Some(Ok(message)) = socket.next().await {
            if let Message::Text(text) = message {
                let message: Value = serde_json::from_str(&text).unwrap();
                if message["type"] == "error" {
                    return message["message"].as_str().unwrap().to_owned();
                }
            }
        }
        panic!("cleanup failure was not reported");
    })
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires Docker access and a local agenttomo-playground:24.04 image"]
async fn startup_failure_destroys_partial_recordings_and_configuration() {
    let wrapper = r#"#!/bin/sh
if [ "$1" = start ]; then echo 'fixture startup failure' >&2; exit 39; fi
exec "$AGENTTOMO_TEST_REAL_DOCKER" "$@"
"#;
    let mut server = start_server_with_docker_wrapper(Some(wrapper)).await;
    let (mut socket, _) = connect_async(&server.ws_url).await.unwrap();
    let id = loop {
        if let Message::Text(text) = socket.next().await.unwrap().unwrap() {
            let message: Value = serde_json::from_str(&text).unwrap();
            if message["type"] == "session" {
                break message["id"].as_str().unwrap().to_owned();
            }
        }
    };
    assert!(
        cleanup_error(&mut socket)
            .await
            .contains("fixture startup failure")
    );
    server.stop().await;
    removed(&format!("agenttomo-{id}")).await;
    assert!(!server.directory.join(id).exists());
    let _ = std::fs::remove_dir_all(&server.directory);
}

async fn container_file(container: &str, path: &str) -> Vec<u8> {
    let result = Command::new("docker")
        .args(["exec", container, "cat", path])
        .output()
        .await
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}
