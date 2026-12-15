#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[allow(dead_code)]
mod common;
use common::Fixture;
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};

fn fixture() -> Fixture {
    let directory = std::env::temp_dir().join(format!("agenttomo-http-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    Fixture(directory)
}

fn read_headers(stream: &mut impl Read) -> Vec<u8> {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        headers.push(byte[0]);
        assert!(headers.len() < 65536);
    }
    headers
}

fn respond(mut stream: impl Read + Write) {
    let mut request = Vec::new();
    let mut byte = [0];
    while !request.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).unwrap();
        request.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&request).starts_with("POST /echo HTTP/1.1"));
    let mut body = [0; 12];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"hello-upload");
    stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 14\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nhello-response").unwrap();
    stream.flush().unwrap();
}

fn check_capture(fixture: &Fixture, scheme: &str) {
    let events = fixture.events();
    let request = events
        .iter()
        .find(|event| event["kind"] == "network.http.request" && event["data"]["method"] == "POST")
        .unwrap()["data"]
        .clone();
    let event = |kind| -> &Value {
        events
            .iter()
            .find(|e| e["kind"] == kind && e["data"]["request_id"] == request["request_id"])
            .unwrap_or_else(|| panic!("missing {kind}: {events:?}"))
    };
    assert_eq!(request["method"], "POST");
    assert_eq!(request["scheme"], scheme);
    assert!(request["pid"].is_number());
    assert_eq!(event("network.http.response")["data"]["status_code"], 201);
    let payload = std::fs::read(fixture.0.join("run/http-bodies.bin")).unwrap();
    assert_eq!(
        payload.len(),
        8,
        "budget is shared between request and response"
    );
    for (kind, expected, length) in [
        ("network.http.request.body", b"hell", 12),
        ("network.http.response.body", b"hell", 14),
    ] {
        let data = &event(kind)["data"];
        assert_eq!(data["request_id"], request["request_id"]);
        assert_eq!(data["started_unix_ns"], request["started_unix_ns"]);
        assert!(data["completed_unix_ns"].as_u64() >= data["started_unix_ns"].as_u64());
        let body = &data["body"];
        assert_eq!(body["status"], "truncated");
        assert_eq!(body["observed_bytes"], length);
        assert_eq!(body["captured_bytes"], 4);
        let offset = body["offset"].as_u64().unwrap() as usize;
        assert_eq!(&payload[offset..offset + 4], expected);
    }
}

#[test]
fn json_model_responses_keep_http_evidence_and_semantic_outcomes() {
    for (status, body, outcome) in [
        (
            "200 OK",
            r#"{"id":"response-1","status":"completed","output":[{"id":"reply","type":"message","content":[{"type":"output_text","text":"local answer"}]}]}"#,
            "completed",
        ),
        (
            "401 Unauthorized",
            r#"{"error":{"message":"fixture authorization expired"}}"#,
            "failed",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_headers(&mut stream);
            let mut request = [0; 2];
            stream.read_exact(&mut request).unwrap();
            write!(stream, "HTTP/1.1 {status}\r\nContent-Type: Application/Json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        let fixture = fixture();
        let mut command = fixture.command(&format!("export AGENTTOMO_AGENT_ID=fixture AGENTTOMO_TASK_ID=task; exec curl --noproxy '*' --max-time 5 -sS -d '{{}}' http://{address}/v1/responses"));
        command.arg("--capture-http");
        let output = Fixture::wait(command);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, body.as_bytes());
        server.join().unwrap();
        let events = fixture.events();
        let data = |kind: &str| {
            &events
                .iter()
                .find(|e| e["kind"] == kind)
                .unwrap_or_else(|| panic!("missing {kind} for {status}"))["data"]
        };
        assert_eq!(
            data("network.http.response.body")["body"]["status"],
            "complete"
        );
        assert!(!events.iter().any(|e| e["kind"] == "network.stream.open"));
        assert_eq!(data("agent.model.complete")["status"], outcome);
        assert_eq!(data("agent.model.complete")["protocol"], "openai.responses");
        assert_eq!(data("agent.model.complete")["session_id"], "fixture");
        assert_eq!(data("agent.model.complete")["step_kind"], "llm");
        assert!(
            data("agent.model.complete")["step_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("step-"))
        );
        assert!(data("agent.model.complete")["transport_request_id"].is_u64());
        let payload = &data("agent.model.complete")["payload"];
        let offset = payload["offset"].as_u64().unwrap() as usize;
        let size = payload["captured_bytes"].as_u64().unwrap() as usize;
        let stored = std::fs::read(fixture.0.join("run/agent-payloads.bin")).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&stored[offset..offset + size]).unwrap(),
            serde_json::from_str::<Value>(body).unwrap()
        );
        if outcome == "completed" {
            assert_eq!(data("agent.message")["preview"], "local answer");
        } else {
            assert!(
                data("agent.capture.error")["error"]
                    .to_string()
                    .contains("fixture authorization expired")
            );
        }
    }
}

#[test]
fn standalone_run_parses_model_traffic_without_agent_scope_binding() {
    let body = r#"{"id":"response-standalone","status":"completed","output":[{"id":"reply","type":"message","content":[{"type":"output_text","text":"standalone answer"}]}]}"#;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        read_headers(&mut stream);
        let mut request = [0; 2];
        stream.read_exact(&mut request).unwrap();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    });
    let fixture = fixture();
    let mut command = fixture.command(&format!(
        "exec curl --noproxy '*' --max-time 5 -sS -d '{{}}' http://{address}/v1/responses"
    ));
    command.arg("--capture-http");
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.join().unwrap();
    let events = fixture.events();
    let data = |kind: &str| {
        &events
            .iter()
            .find(|e| e["kind"] == kind)
            .unwrap_or_else(|| panic!("missing {kind}"))["data"]
    };
    assert_eq!(data("agent.model.complete")["status"], "completed");
    assert_eq!(data("agent.model.complete")["protocol"], "openai.responses");
    assert!(data("agent.model.complete").get("session_id").is_none());
    assert!(data("agent.model.complete").get("task_id").is_none());
    assert_eq!(data("agent.message")["preview"], "standalone answer");
}

#[test]
fn agentkit_run_sse_captures_tool_calls_results_and_completes_on_clean_eof() {
    let request_body = serde_json::json!({
        "appName": "harness_app",
        "userId": "u1",
        "sessionId": "s1",
        "streaming": true,
        "harness": {"model_name": "doubao-seed-2-1-turbo"},
        "newMessage": {"role": "user", "parts": [{"text": "run id"}]}
    })
    .to_string();
    let sse_frames = [
        serde_json::json!({
            "invocationId": "inv-e2e-1",
            "interactionId": "turn-1",
            "author": "harness_agent",
            "partial": false,
            "finishReason": "STOP",
            "usageMetadata": {"promptTokenCount": 40, "candidatesTokenCount": 12, "totalTokenCount": 52},
            "content": {
                "role": "model",
                "parts": [
                    {"text": "Need to check user identity.", "thought": true},
                    {"functionCall": {"id": "call_exec_1", "name": "Execute", "args": {"command": "id"}}}
                ]
            }
        }),
        serde_json::json!({
            "invocationId": "inv-e2e-1",
            "interactionId": "turn-1-tool",
            "author": "harness_agent",
            "partial": false,
            "content": {
                "role": "user",
                "parts": [
                    {"functionResponse": {"id": "call_exec_1", "name": "Execute", "response": {"stdout": "uid=0(root)\n", "exit_code": 0}}}
                ]
            }
        }),
        serde_json::json!({
            "invocationId": "inv-e2e-1",
            "interactionId": "turn-2",
            "author": "harness_agent",
            "partial": false,
            "finishReason": "STOP",
            "usageMetadata": {"promptTokenCount": 60, "candidatesTokenCount": 8, "totalTokenCount": 68},
            "content": {
                "role": "model",
                "parts": [{"text": "You are root."}]
            }
        }),
    ];
    let sse_body: String = sse_frames
        .iter()
        .map(|frame| format!("data: {frame}\n\n"))
        .collect();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let req_len = request_body.len();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let headers = String::from_utf8(read_headers(&mut stream)).unwrap();
        assert!(headers.starts_with("POST /run_sse HTTP/1.1"), "{headers}");
        let mut received = vec![0; req_len];
        stream.read_exact(&mut received).unwrap();
        // Close cleanly via Transfer-Encoding: chunked without [DONE].
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            sse_body.len(),
            sse_body
        )
        .unwrap();
        stream.flush().unwrap();
    });

    let fixture = fixture();
    std::fs::write(fixture.0.join("req.json"), &request_body).unwrap();
    let mut command = fixture.command(&format!(
        "export AGENTTOMO_AGENT_ID=fixture AGENTTOMO_TASK_ID=task; exec curl --noproxy '*' --max-time 10 -fsS -H 'Content-Type: application/json' --data-binary @req.json http://{address}/run_sse"
    ));
    command.arg("--capture-http");
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.join().unwrap();

    let events = fixture.events();
    let data = |kind: &str| {
        &events
            .iter()
            .find(|e| e["kind"] == kind)
            .unwrap_or_else(|| panic!("missing {kind} in {events:?}"))["data"]
    };
    assert!(!events.iter().any(|e| e["kind"] == "agent.capture.error"));
    assert_eq!(data("agent.model.request")["protocol"], "volcengine.agentkit.run_sse");
    assert_eq!(data("agent.model.request")["step_kind"], "agent");
    assert_eq!(data("agent.model.request")["model"], "doubao-seed-2-1-turbo");
    // Shared Observer preserves request model_name for Started when frame omits modelVersion.
    assert_eq!(data("agent.model.started")["model"], "doubao-seed-2-1-turbo");
    assert_eq!(data("agent.reasoning")["preview"], "Need to check user identity.");
    assert_eq!(data("agent.tool.started")["name"], "Execute");
    assert_eq!(data("agent.tool.call")["name"], "Execute");
    assert_eq!(data("agent.tool.call")["execution"], "provider_or_native");
    assert_eq!(data("agent.tool.result")["name"], "Execute");
    assert_eq!(
        data("agent.tool.call")["tool_call_id"],
        data("agent.tool.result")["tool_call_id"]
    );
    assert_eq!(
        data("agent.model.request")["step_id"],
        data("agent.model.complete")["step_id"]
    );
    assert_eq!(data("agent.message")["preview"], "You are root.");
    assert_eq!(data("agent.message")["message_kind"], "final");
    assert_eq!(data("agent.model.complete")["status"], "completed");
    assert_eq!(data("agent.model.complete")["step_kind"], "agent");
    assert_eq!(data("agent.model.complete")["usage"]["input_tokens"], 100);
    assert_eq!(data("agent.model.complete")["usage"]["output_tokens"], 20);
    assert_eq!(data("agent.model.complete")["usage"]["total_tokens"], 120);

    // Verify full structured tool arguments and output are persisted in agent-payloads.bin.
    let stored = std::fs::read(fixture.0.join("run/agent-payloads.bin")).unwrap();
    let load_payload = |kind: &str| -> Value {
        let p = &data(kind)["payload"];
        let offset = p["offset"].as_u64().unwrap() as usize;
        let size = p["captured_bytes"].as_u64().unwrap() as usize;
        serde_json::from_slice(&stored[offset..offset + size]).unwrap()
    };
    assert_eq!(
        load_payload("agent.tool.call"),
        serde_json::json!({"command": "id"})
    );
    assert_eq!(
        load_payload("agent.tool.result"),
        serde_json::json!({"stdout": "uid=0(root)\n", "exit_code": 0})
    );
}

#[test]
fn http_prefix_limits_do_not_truncate_forwarded_requests_or_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        respond(stream);
    });
    let fixture = fixture();
    let mut command = fixture.command(&format!(
        "exec curl --noproxy '*' --max-time 10 -fsS -d hello-upload http://{address}/echo"
    ));
    command.args([
        "--capture-http",
        "--http-body-max-bytes",
        "4",
        "--http-body-total-bytes",
        "8",
    ]);
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"hello-response");
    server.join().unwrap();
    check_capture(&fixture, "http");
}

#[test]
fn box_proxy_tunnels_http_without_application_proxy_settings() {
    let fixture = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let headers = String::from_utf8(read_headers(&mut stream)).unwrap();
        assert!(
            headers.starts_with("CONNECT origin.test:80 HTTP/1.1\r\n"),
            "{headers}"
        );
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .unwrap();
        respond(stream);
    });
    let mut command = fixture.command(
        "test -z \"${HTTP_PROXY}${HTTPS_PROXY}${ALL_PROXY}${http_proxy}${https_proxy}${all_proxy}\" && exec curl --resolve origin.test:80:192.0.2.42 --max-time 10 -fsS -d hello-upload http://origin.test/echo",
    );
    // A conflicting inherited application setting must not create a second tunnel.
    command.env("HTTPS_PROXY", "http://127.0.0.1:1").args([
        "--proxy",
        &format!("http://{proxy}"),
        "--capture-http",
        "--http-body-max-bytes",
        "4",
        "--http-body-total-bytes",
        "8",
    ]);
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"hello-response");
    server.join().unwrap();
    check_capture(&fixture, "http");
    let events = fixture.events();
    assert!(
        !events.iter().any(|e| e["data"]["method"] == "CONNECT"),
        "box's transport is not an application request"
    );
    let upstream = events
        .iter()
        .find(|e| e["kind"] == "network.upstream")
        .unwrap();
    assert_eq!(upstream["data"]["destination"], "192.0.2.42:80");
}

#[test]
fn https_uses_overlay_trust_without_changing_the_original_bundle() {
    check_https_inspection(false, false);
}

#[test]
fn https_connect_tunnels_preserve_no_sni_target_identity_and_capture_inner_http() {
    check_https_inspection(true, false);
}

#[test]
fn box_proxy_tunnels_https_with_overlay_ca_and_no_application_connect_event() {
    check_https_inspection(false, true);
}

fn tls_server(fixture: &Fixture) -> (std::path::PathBuf, rustls::ServerConfig) {
    let mut ca = rcgen::CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let trust = fixture.0.join("upstream-ca.pem");
    std::fs::write(&trust, ca_cert.pem()).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![
        "localhost".to_string(),
        "127.0.0.2".to_string(),
        "origin.test".to_string(),
    ])
    .unwrap()
            .signed_by(&leaf_key, &rcgen::Issuer::new(ca, ca_key))
            .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(
        agenttomo_core::proxy::tls::crypto_provider(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
    )
    .unwrap();
    (trust, config)
}

#[test]
fn custom_tls_alpn_echo_remains_opaque_and_uses_the_upstream_protocol() {
    let fixture = fixture();
    let (trust, mut config) = tls_server(&fixture);
    config.alpn_protocols = vec![b"echo/1".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut stream = rustls::StreamOwned::new(
            rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap(),
            socket,
        );
        let mut bytes = [0; 4];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(stream.conn.alpn_protocol(), Some(b"echo/1".as_slice()));
        stream.write_all(&bytes).unwrap();
        stream.flush().unwrap();
    });
    let script = format!(
        r#"import socket, ssl
context = ssl.create_default_context()
context.set_alpn_protocols(["echo/1"])
with context.wrap_socket(socket.create_connection(("127.0.0.1", {port}), timeout=5), server_hostname="localhost") as client:
    assert client.selected_alpn_protocol() == "echo/1"
    client.sendall(b"echo")
    assert client.recv(4) == b"echo"
"#
    );
    std::fs::write(fixture.0.join("echo.py"), script).unwrap();
    let mut command = fixture.command("exec env -u SSL_CERT_FILE python3 echo.py");
    command.env("SSL_CERT_FILE", trust).arg("--capture-http");
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.join().unwrap();
    let events = fixture.events();
    assert!(
        events
            .iter()
            .any(|e| e["data"]["upstream_alpn"] == "echo/1")
    );
    assert!(!events.iter().any(|e| e["kind"] == "network.http.request"));
}

fn check_https_inspection(tunnel: bool, box_proxy: bool) {
    let before = std::fs::read("/etc/ssl/certs/ca-certificates.crt").unwrap();
    let fixture = fixture();
    let (trust, config) = tls_server(&fixture);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        if tunnel || box_proxy {
            let expected = if box_proxy {
                "CONNECT origin.test:443 HTTP/1.1"
            } else {
                "CONNECT 127.0.0.2:"
            };
            assert!(String::from_utf8_lossy(&read_headers(&mut stream)).starts_with(expected));
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .unwrap();
        }
        let connection = rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap();
        respond(rustls::StreamOwned::new(connection, stream));
    });
    let curl = if tunnel {
        format!(
            "exec env -u SSL_CERT_FILE curl --noproxy '' --proxy http://127.0.0.1:{port} --max-time 10 -fsS -d hello-upload https://127.0.0.2:{port}/echo"
        )
    } else if box_proxy {
        "exec env -u SSL_CERT_FILE curl --resolve origin.test:443:192.0.2.42 --max-time 10 -fsS -d hello-upload https://origin.test/echo".to_owned()
    } else {
        format!(
            "exec env -u SSL_CERT_FILE curl --noproxy '*' --resolve localhost:{port}:127.0.0.1 --max-time 10 -fsS -d hello-upload https://localhost:{port}/echo"
        )
    };
    let mut command = fixture.command(&curl);
    if box_proxy {
        command.args(["--proxy", &format!("http://127.0.0.1:{port}")]);
    }
    command.env("SSL_CERT_FILE", trust).args([
        "--capture-http",
        "--http-body-max-bytes",
        "4",
        "--http-body-total-bytes",
        "8",
    ]);
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"hello-response");
    server.join().unwrap();
    check_capture(&fixture, "https");
    if box_proxy {
        let events = fixture.events();
        assert!(!events.iter().any(|e| e["data"]["method"] == "CONNECT"));
        assert!(events.iter().any(|e| e["kind"] == "network.protocol"
            && e["data"]["domain"] == "origin.test"
            && e["data"]["destination"] == "192.0.2.42:443"));
    }
    if tunnel {
        let events = fixture.events();
        let connect = events
            .iter()
            .find(|event| {
                event["kind"] == "network.http.request" && event["data"]["method"] == "CONNECT"
            })
            .unwrap();
        assert_eq!(connect["data"]["url"], format!("127.0.0.2:{port}"));
        for event in events
            .iter()
            .filter(|event| event["data"]["request_id"] == connect["data"]["request_id"])
        {
            assert!(
                event["data"].get("scheme").is_none(),
                "CONNECT has no URI scheme: {event}"
            );
        }
    }
    assert_eq!(
        std::fs::read("/etc/ssl/certs/ca-certificates.crt").unwrap(),
        before
    );
    assert!(
        !fixture.0.join("run/task-ca.pem").exists(),
        "task CA must not be archived"
    );
}

#[test]
fn task_trust_files_are_available_to_the_target_without_saved_previews() {
    let fixture = fixture();
    let script = r#"
from pathlib import Path
import os
import sys
ca = Path('/etc/ssl/certs/agenttomo-task-ca.pem').read_bytes()
assert ca in Path('/etc/ssl/certs/ca-certificates.crt').read_bytes()
for flags in [os.O_WRONLY, os.O_PATH]:
    fd = os.open('/etc/ssl/certs/agenttomo-task-ca.pem', flags)
    os.close(fd)
Path('ordinary.txt').write_text('ordinary-preview')
assert Path('ordinary.txt').read_text() == 'ordinary-preview'
sys.stdout.buffer.write(ca)
"#;
    std::fs::write(fixture.0.join("trust_probe.py"), script).unwrap();
    let mut command = fixture.command("exec python3 trust_probe.py");
    command.args(["--capture-http", "--file-preview-total-bytes", "33554432"]);
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let events = fixture.events();
    for path in [
        "/etc/ssl/certs/agenttomo-task-ca.pem",
        "/etc/ssl/certs/ca-certificates.crt",
    ] {
        let opens: Vec<_> = events
            .iter()
            .filter(|event| event["kind"] == "file.open" && event["data"]["path"] == path)
            .collect();
        assert!(!opens.is_empty(), "{path}");
        for event in opens {
            assert_eq!(
                event["data"]["preview"],
                serde_json::json!({
                    "status": "unavailable", "source": "open_snapshot", "reason": "task_trust_material"
                }),
                "{event}"
            );
        }
    }
    assert!(events.iter().any(|event| event["kind"] == "file.open"
        && event["data"]["path"] == "ordinary.txt"
        && event["data"]["preview"]["status"] == "complete"));
    assert!(!fixture.0.join("run/task-ca.pem").exists());
    let ca = output.stdout;
    assert!(!ca.is_empty());
    let saved = std::fs::read(fixture.0.join("run/file-previews.bin")).unwrap();
    assert!(!saved.windows(ca.len()).any(|bytes| bytes == ca.as_slice()));
}

#[test]
fn untrusted_upstream_certificates_are_rejected_even_when_the_target_uses_insecure_tls() {
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(
        agenttomo_core::proxy::tls::crypto_provider(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certificate.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut connection = rustls::ServerConnection::new(std::sync::Arc::new(config)).unwrap();
        assert!(connection.complete_io(&mut stream).is_err());
    });
    let fixture = fixture();
    let mut command = fixture.command(&format!("exec curl --noproxy '*' --resolve localhost:{port}:127.0.0.1 -k --max-time 10 -sS https://localhost:{port}/"));
    command.arg("--capture-http");
    let output = Fixture::wait(command);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    server.join().unwrap();
    let events = fixture.events();
    let error = events
        .iter()
        .find(|e| e["kind"] == "network.tls.error")
        .expect("TLS failure must be recorded");
    assert!(
        error["data"]["error"]
            .as_str()
            .unwrap()
            .contains("UnknownIssuer"),
        "{error}"
    );
    assert!(events.iter().all(|e| e["kind"] != "network.http.request"));
}

#[test]
fn keep_alive_chunked_and_head_responses_are_separate_exchanges() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert!(read_headers(&mut stream).starts_with(b"GET /chunked HTTP/1.1"));
        for part in [
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Final\r\n\r\n".as_slice(),
            b"3\r\nabc\r\n",
            b"4\r\ndefg\r\n0\r\nX-Final: yes\r\n\r\n",
        ] {
            stream.write_all(part).unwrap();
        }
        assert!(read_headers(&mut stream).starts_with(b"HEAD /empty HTTP/1.1"));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\nConnection: close\r\n\r\n")
            .unwrap();
    });
    let fixture = fixture();
    let script = format!(
        "import http.client\nc=http.client.HTTPConnection(\"127.0.0.1\",{port},timeout=8)\nc.request(\"GET\",\"/chunked\")\nr=c.getresponse(); assert r.read()==b\"abcdefg\"\nc.request(\"HEAD\",\"/empty\")\nr=c.getresponse(); assert r.read()==b\"\"\nc.close()\nprint(\"OK\")\n"
    );
    std::fs::write(fixture.0.join("client.py"), script).unwrap();
    let mut command = fixture.command("exec python3 client.py");
    command.arg("--capture-http");
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.join().unwrap();
    let events = fixture.events();
    let requests: Vec<_> = events
        .iter()
        .filter(|e| e["kind"] == "network.http.request")
        .collect();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0]["data"]["connection_id"],
        requests[1]["data"]["connection_id"]
    );
    assert_ne!(
        requests[0]["data"]["request_id"],
        requests[1]["data"]["request_id"]
    );
    let bodies: Vec<_> = events
        .iter()
        .filter(|e| e["kind"] == "network.http.response.body")
        .collect();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0]["data"]["body"]["observed_bytes"], 7);
    assert_eq!(
        bodies[0]["data"]["trailers"],
        serde_json::json!([["x-final", "yes"]])
    );
    assert_eq!(bodies[1]["data"]["body"]["observed_bytes"], 0);
    assert_eq!(bodies[1]["data"]["body"]["status"], "complete");
    assert_eq!(
        std::fs::read(fixture.0.join("run/http-bodies.bin")).unwrap(),
        b"abcdefg"
    );
}

#[test]
fn upgrade_preserves_bidirectional_bytes_after_http_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert!(read_headers(&mut stream).starts_with(b"GET /upgrade HTTP/1.1"));
        stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\nready").unwrap();
        let mut ping = [0; 4];
        stream.read_exact(&mut ping).unwrap();
        assert_eq!(&ping, b"ping");
        stream.write_all(b"pong").unwrap();
    });
    let fixture = fixture();
    std::fs::write(fixture.0.join("client.py"), format!(r#"import socket
s=socket.create_connection(("127.0.0.1",{port}),timeout=8)
s.sendall(b"GET /upgrade HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\nUpgrade: echo\r\n\r\n")
f=s.makefile("rb")
assert f.readline().startswith(b"HTTP/1.1 101")
while f.readline()!=b"\r\n": pass
assert f.read(5)==b"ready"
s.sendall(b"ping")
assert f.read(4)==b"pong"
s.close()
print("UPGRADE_OK")
"#)).unwrap();
    let mut command = fixture.command("exec python3 client.py");
    command.arg("--capture-http");
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"UPGRADE_OK\n");
    server.join().unwrap();
    assert!(
        fixture
            .events()
            .iter()
            .any(|e| e["kind"] == "network.http.response" && e["data"]["status_code"] == 101)
    );
}

#[test]
fn ambiguous_non_http_prefaces_are_replayed_without_deadlock() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b"G");
        stream.write_all(b"K").unwrap();
    });
    let fixture = fixture();
    std::fs::write(fixture.0.join("client.py"), format!("import socket\ns=socket.create_connection(('127.0.0.1',{port}),timeout=3)\ns.sendall(b'G')\nassert s.recv(1)==b'K'\ns.close()\n")).unwrap();
    let mut command = fixture.command("exec python3 client.py");
    command.arg("--capture-http");
    let output = Fixture::wait(command);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.join().unwrap();
    let events = fixture.events();
    assert!(events.iter().all(|e| e["kind"] != "network.http.request"));
    assert!(events.iter().any(|e| e["kind"] == "network.transfer"
        && e["data"]["bytes_up"] == 1
        && e["data"]["bytes_down"] == 1));
}

#[test]
fn truncated_upstream_response_retains_an_explicit_incomplete_capture() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        read_headers(&mut stream);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
            .unwrap();
    });
    let fixture = fixture();
    let mut command = fixture.command(&format!(
        "exec curl --noproxy '*' --max-time 8 -sS http://{address}/"
    ));
    command.arg("--capture-http");
    let output = Fixture::wait(command);
    assert!(!output.status.success());
    server.join().unwrap();
    let events = fixture.events();
    let body = &events
        .iter()
        .find(|e| e["kind"] == "network.http.response.body")
        .unwrap()["data"]["body"];
    assert_eq!(body["status"], "incomplete");
    assert_eq!(body["complete"], false);
    assert_eq!(body["observed_bytes"], 5);
    assert_eq!(
        std::fs::read(fixture.0.join("run/http-bodies.bin")).unwrap(),
        b"short"
    );
}
