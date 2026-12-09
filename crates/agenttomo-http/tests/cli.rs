use agenttomo_core::{
    observer::now_unix_ns,
    storage::{COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE},
};
use serde_json::{Value, json};
use std::{path::PathBuf, process::Command};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!("{prefix}-{}-{}", std::process::id(), now_unix_ns()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn read_req(socket: &mut tokio::net::TcpStream) -> (String, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = socket.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let first_line = head.lines().next().unwrap().to_owned();
    let content_len = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < header_end + content_len {
        let n = socket.read(&mut tmp).await.unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&tmp[..n]);
    }
    (
        first_line,
        head,
        buf[header_end..header_end + content_len].to_vec(),
    )
}

#[tokio::test]
async fn cli_runs_agentkit_sse_and_writes_complete_scrubbed_artifacts() {
    let secret = "sk-cli-secret-token-123";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        // 1) Create session
        let (mut s1, _) = listener.accept().await.unwrap();
        let (line1, head1, _) = read_req(&mut s1).await;
        assert!(line1.starts_with("POST /apps/harness_agent/users/agenttomo/sessions "));
        assert!(
            head1
                .to_ascii_lowercase()
                .contains("authorization: bearer sk-cli-secret-token-123")
        );
        let created = r#"{"id":"cli-sid-1"}"#;
        let resp1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Session-Id: cli-route-1\r\nContent-Length: {}\r\n\r\n{}",
            created.len(),
            created
        );
        s1.write_all(resp1.as_bytes()).await.unwrap();
        let _ = s1.shutdown().await;

        // 2) /run_sse
        let (mut s2, _) = listener.accept().await.unwrap();
        let (line2, head2, _) = read_req(&mut s2).await;
        assert!(line2.starts_with("POST /run_sse "));
        assert!(head2.to_ascii_lowercase().contains("x-session-id: cli-route-1"));
        let sse = concat!(
            "data: {\"id\":\"e1\",\"invocationId\":\"inv-cli\",\"author\":\"harness_agent\",\"partial\":false,",
            "\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"CLI agent ok\"}]}}\n\n"
        );
        let resp2 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
            sse.len(),
            sse
        );
        s2.write_all(resp2.as_bytes()).await.unwrap();
        let _ = s2.shutdown().await;
    });

    let work = TempDir::new("agenttomo-http-cli-ok");
    let target_file = work.0.join("target.json");
    let output_dir = work.0.join("run-out");
    std::fs::write(
        &target_file,
        serde_json::to_vec_pretty(&json!({
            "base_url": format!("http://{addr}"),
            "auth": {
                "kind": "bearer_env",
                "env": "TEST_AGENTKIT_CLI_TOKEN"
            },
            "protocol": {
                "kind": "agentkit_run_sse",
                "streaming": true
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_agenttomo-http");
    let output = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args([
                "run",
                "--target",
                target_file.to_str().unwrap(),
                "--prompt",
                "ping",
                "--output-dir",
                output_dir.to_str().unwrap(),
                "--json",
            ])
            .env("TEST_AGENTKIT_CLI_TOKEN", secret)
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    server.await.unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "expected exit 0, stderr={stderr}, stdout={stdout}"
    );
    assert!(!stdout.contains(secret));
    assert!(!stderr.contains(secret));

    let summary: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(summary["session"]["remote_session_id"], "cli-sid-1");
    assert_eq!(summary["turns"][0]["status"], "completed");
    assert_eq!(summary["turns"][0]["final_text"], "CLI agent ok");

    let run_dir = work.0.join("run-out");
    for file in [EVENTS_FILE, PAYLOAD_FILE, COLLECTION_STATUS_FILE] {
        let raw = std::fs::read_to_string(run_dir.join(file)).unwrap();
        assert!(!raw.contains(secret), "secret leaked into {file}");
    }
    let status: Value =
        serde_json::from_str(&std::fs::read_to_string(run_dir.join(COLLECTION_STATUS_FILE)).unwrap())
            .unwrap();
    assert_eq!(status["state"], "complete");
    assert!(status["error"].is_null());
}

#[tokio::test]
async fn cli_marks_collection_status_failed_and_scrubs_secrets_on_upstream_500() {
    let secret = "sk-cli-fail-secret-456";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut s1, _) = listener.accept().await.unwrap();
        let (_line1, _head1, _) = read_req(&mut s1).await;
        let err_body = format!(
            "{{\"error\":{{\"message\":\"backend rejected secret {secret}\"}}}}"
        );
        let resp = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            err_body.len(),
            err_body
        );
        s1.write_all(resp.as_bytes()).await.unwrap();
        let _ = s1.shutdown().await;
    });

    let work = TempDir::new("agenttomo-http-cli-fail");
    let target_file = work.0.join("target.json");
    let output_dir = work.0.join("run-fail");
    std::fs::write(
        &target_file,
        serde_json::to_vec_pretty(&json!({
            "base_url": format!("http://{addr}"),
            "auth": {
                "kind": "bearer_env",
                "env": "TEST_FAIL_CLI_TOKEN"
            },
            "protocol": {
                "kind": "openai_responses",
                "model": "gpt-5"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_agenttomo-http");
    let output = tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args([
                "run",
                "--target",
                target_file.to_str().unwrap(),
                "--prompt",
                "boom",
                "--output-dir",
                output_dir.to_str().unwrap(),
            ])
            .env("TEST_FAIL_CLI_TOKEN", secret)
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    server.await.unwrap();
    assert!(!output.status.success(), "expected non-zero exit on 500");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(secret));
    assert!(!stderr.contains(secret));
    assert!(stderr.contains("[REDACTED]"), "expected redacted error: {stderr}");

    let run_dir = work.0.join("run-fail");
    for file in [EVENTS_FILE, PAYLOAD_FILE, COLLECTION_STATUS_FILE] {
        let raw = std::fs::read_to_string(run_dir.join(file)).unwrap();
        assert!(!raw.contains(secret), "secret leaked into {file}");
    }
    let status: Value =
        serde_json::from_str(&std::fs::read_to_string(run_dir.join(COLLECTION_STATUS_FILE)).unwrap())
            .unwrap();
    assert_eq!(status["state"], "failed");
    assert!(status["error"].as_str().unwrap().contains("[REDACTED]"));
}
