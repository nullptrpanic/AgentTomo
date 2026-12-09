//! Built-in Volcengine AgentKit / ADK v0.6.3 bound session + `/run_sse` & `/run` driver.
use crate::{
    config::{ProtocolConfig, TargetConfig},
    drivers::{static_headers_vec, validate_captured_header_value},
    recorder::RunRecorder,
    selector::percent_encode_component,
    session::{BoxFuture, HttpSession, SessionInfo, TurnSummary, execute_protocol_exchange},
    transport::{HttpRequest, HttpTransport},
};
use agenttomo_core::{
    observer::MemoryToolTracker,
    protocol::agentkit::{self, AgentKitRunSse},
    session::{new_session_id, new_task_id},
    trajectory::{Scope, TaskStatus},
};
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Map, Value, json};
use std::{io, sync::Arc};
use tokio::time::Instant;

pub struct AgentKitRunSseSession {
    config: TargetConfig,
    transport: HttpTransport,
    recorder: Arc<RunRecorder>,
    tracker: Arc<MemoryToolTracker>,
    session_id: String,
    remote_session_id: Option<String>,
    x_session_id: Option<String>,
    last_error: Option<String>,
}

impl AgentKitRunSseSession {
    pub fn new(config: TargetConfig, transport: HttpTransport, recorder: Arc<RunRecorder>) -> Self {
        Self {
            config,
            transport,
            recorder,
            tracker: Arc::new(MemoryToolTracker::default()),
            session_id: new_session_id(),
            remote_session_id: None,
            x_session_id: None,
            last_error: None,
        }
    }
}

fn extract_x_session_id(headers: &HeaderMap) -> io::Result<Option<String>> {
    let Some(raw) = headers.get("x-session-id") else {
        return Ok(None);
    };
    let text = raw.to_str().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "response header `X-Session-Id` is not valid UTF-8",
        )
    })?;
    validate_captured_header_value("X-Session-Id", text).map(Some)
}

impl AgentKitRunSseSession {
    async fn open_inner(&mut self) -> io::Result<SessionInfo> {
        let (app_name, user_id, configured_sid, agent_id, environment_id, agent_version) =
            match &self.config.protocol {
                ProtocolConfig::AgentKitRunSse {
                    app_name,
                    user_id,
                    session_id,
                    agent_id,
                    environment_id,
                    agent_version,
                    ..
                } => (
                    app_name.clone(),
                    user_id.clone(),
                    session_id.clone(),
                    agent_id.clone(),
                    environment_id.clone(),
                    *agent_version,
                ),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "expected agentkit_run_sse protocol",
                    ));
                }
            };

        let app_enc = percent_encode_component(&app_name);
        let user_enc = percent_encode_component(&user_id);
        let mut path = format!("/apps/{app_enc}/users/{user_enc}/sessions");
        let deadline = Instant::now() + self.config.request_timeout();

        if let Some(sid) = configured_sid.as_deref().filter(|s| !s.trim().is_empty()) {
            path.push('/');
            path.push_str(&percent_encode_component(sid));
            let get_req = HttpRequest::new(Method::GET, self.config.join_url(&path)?)
                .with_headers(static_headers_vec(&self.config));
            let get_resp = self
                .transport
                .send_buffered(get_req, Some(deadline))
                .await?;
            if get_resp.status == StatusCode::OK {
                if let Some(xsid) = extract_x_session_id(&get_resp.headers)? {
                    self.x_session_id = Some(xsid);
                }
                self.remote_session_id = Some(sid.to_owned());
                return Ok(SessionInfo {
                    session_id: self.session_id.clone(),
                    remote_session_id: self.remote_session_id.clone(),
                    protocol: agentkit::PROTOCOL_ID.to_owned(),
                });
            }
            if get_resp.status != StatusCode::NOT_FOUND {
                return Err(io::Error::other(format!(
                    "AgentKit session lookup failed (HTTP {})",
                    get_resp.status.as_u16()
                )));
            }
        }

        let mut create_body = Map::new();
        if let Some(aid) = agent_id.as_deref().filter(|s| !s.trim().is_empty()) {
            create_body.insert("agentId".into(), Value::String(aid.to_owned()));
            if let Some(eid) = environment_id.as_deref().filter(|s| !s.trim().is_empty()) {
                create_body.insert("environmentId".into(), Value::String(eid.to_owned()));
            }
            if let Some(ver) = agent_version {
                create_body.insert("agentVersion".into(), Value::from(ver));
            }
        }
        let payload = serde_json::to_vec(&Value::Object(create_body))?;
        let create_req = HttpRequest::new(Method::POST, self.config.join_url(&path)?)
            .with_headers(static_headers_vec(&self.config))
            .with_header("content-type", "application/json")
            .with_body(payload);
        let create_resp = self
            .transport
            .send_buffered(create_req, Some(deadline))
            .await?;

        if !create_resp.status.is_success() {
            if let Some(sid) = configured_sid.as_deref().filter(|s| !s.trim().is_empty())
                && matches!(
                    create_resp.status,
                    StatusCode::BAD_REQUEST | StatusCode::CONFLICT
                )
            {
                let recheck = self
                    .transport
                    .send_buffered(
                        HttpRequest::new(Method::GET, self.config.join_url(&path)?)
                            .with_headers(static_headers_vec(&self.config)),
                        Some(deadline),
                    )
                    .await?;
                if recheck.status == StatusCode::OK {
                    if let Some(xsid) = extract_x_session_id(&recheck.headers)? {
                        self.x_session_id = Some(xsid);
                    }
                    self.remote_session_id = Some(sid.to_owned());
                    return Ok(SessionInfo {
                        session_id: self.session_id.clone(),
                        remote_session_id: self.remote_session_id.clone(),
                        protocol: agentkit::PROTOCOL_ID.to_owned(),
                    });
                }
            }
            let snippet = self
                .recorder
                .scrubber()
                .scrub_str(&String::from_utf8_lossy(&create_resp.body));
            return Err(io::Error::other(format!(
                "AgentKit session creation failed (HTTP {}): {}",
                create_resp.status.as_u16(),
                snippet.chars().take(512).collect::<String>()
            )));
        }

        if let Some(xsid) = extract_x_session_id(&create_resp.headers)? {
            self.x_session_id = Some(xsid);
        }
        let created: Value = serde_json::from_slice(&create_resp.body).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "AgentKit session creation response is not valid JSON",
            )
        })?;
        let created_id = created
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "AgentKit session creation response missing `id`",
                )
            })?;
        if let Some(expected) = configured_sid.as_deref().filter(|s| !s.trim().is_empty())
            && created_id != expected
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "AgentKit server returned unexpected session id",
            ));
        }
        self.remote_session_id = Some(created_id.to_owned());

        Ok(SessionInfo {
            session_id: self.session_id.clone(),
            remote_session_id: self.remote_session_id.clone(),
            protocol: agentkit::PROTOCOL_ID.to_owned(),
        })
    }
}

impl HttpSession for AgentKitRunSseSession {
    fn open(&mut self) -> BoxFuture<'_, io::Result<SessionInfo>> {
        Box::pin(async move {
            match self.open_inner().await {
                Ok(info) => Ok(info),
                Err(err) => {
                    let scrubbed = self.recorder.scrubber().scrub_str(&err.to_string());
                    self.last_error = Some(scrubbed.clone());
                    Err(io::Error::new(err.kind(), scrubbed))
                }
            }
        })
    }

    fn send_turn(&mut self, prompt: &str) -> BoxFuture<'_, io::Result<TurnSummary>> {
        let prompt = prompt.to_owned();
        Box::pin(async move {
            let ProtocolConfig::AgentKitRunSse {
                app_name,
                user_id,
                agent_version,
                refresh_snapshot,
                harness,
                streaming,
                ..
            } = &self.config.protocol
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected agentkit_run_sse protocol",
                ));
            };
            let remote_sid = self.remote_session_id.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "AgentKit session must be opened before sending turns",
                )
            })?;

            let scope = Scope {
                session_id: self.session_id.clone(),
                task_id: new_task_id(),
            };

            let mut body = Map::new();
            body.insert("appName".into(), Value::String(app_name.clone()));
            body.insert("userId".into(), Value::String(user_id.clone()));
            body.insert("sessionId".into(), Value::String(remote_sid.clone()));
            body.insert(
                "newMessage".into(),
                json!({"role": "user", "parts": [{"text": prompt}]}),
            );
            body.insert("streaming".into(), Value::Bool(*streaming));
            if *refresh_snapshot {
                body.insert("refreshSnapshot".into(), Value::Bool(true));
            }
            if let Some(ver) = agent_version {
                body.insert("agentVersion".into(), Value::from(*ver));
            }
            if let Some(harness_map) = harness {
                body.insert("harness".into(), Value::Object(harness_map.clone()));
            }

            let path = if *streaming { "/run_sse" } else { "/run" };
            let uri = self.config.join_url(path)?;
            let mut request = HttpRequest::new(Method::POST, uri)
                .with_headers(static_headers_vec(&self.config))
                .with_header("content-type", "application/json")
                .with_header(
                    "accept",
                    if *streaming {
                        "text/event-stream"
                    } else {
                        "application/json"
                    },
                )
                .with_body(serde_json::to_vec(&Value::Object(body))?);
            if let Some(xsid) = &self.x_session_id {
                request = request.with_header("x-session-id", xsid.clone());
            }

            let deadline = Instant::now() + self.config.turn_timeout();
            let summary = execute_protocol_exchange(
                &self.transport,
                &self.recorder,
                &scope,
                Some(&remote_sid),
                &prompt,
                &AgentKitRunSse,
                self.tracker.clone(),
                request,
                *streaming,
                deadline,
            )
            .await?;

            if summary.status != TaskStatus::Completed
                && let Some(err) = &summary.error
            {
                self.last_error = Some(err.clone());
            }
            Ok(summary)
        })
    }

    fn close(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.recorder.finish(self.last_error.as_deref()).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::ResolvedAuth,
        drivers::create_session,
        redact::SecretScrubber,
    };
    use agenttomo_core::{observer::now_unix_ns, storage::EVENTS_FILE, trajectory::Usage};
    use std::path::PathBuf;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!("{prefix}-{}-{}", std::process::id(), now_unix_ns()));
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn read_req(socket: &mut tokio::net::TcpStream) -> (String, Value) {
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
        let body = if content_len == 0 {
            Value::Null
        } else {
            serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap()
        };
        (head, body)
    }

    #[tokio::test]
    async fn agentkit_v063_bound_session_forwards_x_session_id_and_pairs_tools_without_done() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1) POST /apps/harness_agent/users/tester/sessions
            let (mut s1, _) = listener.accept().await.unwrap();
            let (h1, b1) = read_req(&mut s1).await;
            assert!(h1.starts_with("POST /apps/harness_agent/users/tester/sessions HTTP/1.1"));
            assert_eq!(b1["agentId"], "agent_01");
            assert_eq!(b1["environmentId"], "env_01");
            let created = r#"{"id":"sid-v063","state":{"agentId":"agent_01"}}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Session-Id: sticky-route-9\r\nContent-Length: {}\r\n\r\n{}",
                created.len(),
                created
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            // 2) POST /run_sse with chunked EOF and NO [DONE] sentinel
            let (mut s2, _) = listener.accept().await.unwrap();
            let (h2, b2) = read_req(&mut s2).await;
            assert!(h2.starts_with("POST /run_sse HTTP/1.1"));
            assert!(h2.to_ascii_lowercase().contains("x-session-id: sticky-route-9"));
            assert_eq!(b2["sessionId"], "sid-v063");
            assert_eq!(b2["streaming"], true);

            let frame1 = concat!(
                "data: {\"id\":\"e1\",\"invocationId\":\"inv-1\",\"author\":\"harness_agent\",",
                "\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"id\":\"fc_1\",\"name\":\"Execute\",\"args\":{\"command\":\"id\"}}}]},",
                "\"usageMetadata\":{\"promptTokenCount\":20,\"candidatesTokenCount\":5,\"totalTokenCount\":25}}\n\n"
            );
            let frame2 = concat!(
                "data: {\"id\":\"e2\",\"invocationId\":\"inv-1\",\"author\":\"harness_agent\",",
                "\"content\":{\"role\":\"user\",\"parts\":[{\"functionResponse\":{\"id\":\"fc_1\",\"name\":\"Execute\",\"response\":{\"stdout\":\"uid=0\"}}}]}}\n\n"
            );
            let frame3 = concat!(
                "data: {\"id\":\"e3\",\"invocationId\":\"inv-1\",\"author\":\"harness_agent\",\"partial\":false,",
                "\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Running as root.\"}]},",
                "\"usageMetadata\":{\"promptTokenCount\":30,\"candidatesTokenCount\":10,\"totalTokenCount\":40}}\n\n"
            );
            let mut resp2 = String::from(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
            );
            for chunk in [frame1, frame2, frame3] {
                resp2.push_str(&format!("{:x}\r\n{}\r\n", chunk.len(), chunk));
            }
            resp2.push_str("0\r\n\r\n");
            s2.write_all(resp2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;
        });

        let dir = TempDir::new("agenttomo-http-agentkit");
        let cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{addr}"),
            "protocol": {
                "kind": "agentkit_run_sse",
                "user_id": "tester",
                "agent_id": "agent_01",
                "environment_id": "env_01",
                "streaming": true
            }
        }))
        .unwrap();
        let recorder = Arc::new(
            RunRecorder::create(&dir.0, SecretScrubber::default())
                .await
                .unwrap(),
        );
        let mut session = create_session(cfg, ResolvedAuth::default(), recorder, None).unwrap();
        let info = session.open().await.unwrap();
        assert!(agenttomo_core::session::valid_session(&info.session_id));
        assert_eq!(info.remote_session_id.as_deref(), Some("sid-v063"));

        let turn = session.send_turn("who am i?").await.unwrap();
        assert_eq!(turn.session_id, info.session_id);
        assert!(agenttomo_core::session::valid_session(&turn.task_id));
        assert_ne!(turn.session_id, turn.task_id);
        let step_id = turn.step_id.as_deref().unwrap();
        assert!(step_id.starts_with("step-"));
        assert_ne!(step_id, turn.task_id);
        assert_eq!(turn.status, TaskStatus::Completed);
        assert_eq!(turn.final_text.as_deref(), Some("Running as root."));
        assert_eq!(turn.tool_calls.len(), 1);
        assert_eq!(turn.tool_calls[0].tool_call_id, "tool-1");
        assert_eq!(turn.tool_calls[0].name, "Execute");
        assert_eq!(turn.tool_calls[0].arguments, json!({"command": "id"}));
        assert_eq!(turn.tool_calls[0].output, Some(json!({"stdout": "uid=0"})));
        assert_eq!(turn.usage, Usage::from_counts(Some(50), Some(15), Some(65)));

        session.close().await.unwrap();
        server.await.unwrap();

        let events: Vec<Value> = std::fs::read_to_string(dir.0.join(EVENTS_FILE))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(events.iter().any(|e| {
            e["kind"] == "agent.model.request" && e["data"]["step_kind"] == "agent"
        }));
        let call_ev = events
            .iter()
            .find(|e| e["kind"] == "agent.tool.call")
            .unwrap();
        let res_ev = events
            .iter()
            .find(|e| e["kind"] == "agent.tool.result")
            .unwrap();
        assert_eq!(call_ev["data"]["tool_call_id"], "tool-1");
        assert_eq!(res_ev["data"]["tool_call_id"], "tool-1");
    }

    #[tokio::test]
    async fn agentkit_reuses_existing_session_over_non_streaming_run_and_records_open_failure() {
        use agenttomo_core::storage::COLLECTION_STATUS_FILE;

        // 1) Existing session GET 200 reuse + non-streaming `/run` JSON Event[]
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let (h1, _) = read_req(&mut s1).await;
            assert!(h1.starts_with("GET /apps/harness_agent/users/agenttomo/sessions/sid-reuse HTTP/1.1"));
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .unwrap();
            let _ = s1.shutdown().await;

            let (mut s2, _) = listener.accept().await.unwrap();
            let (h2, b2) = read_req(&mut s2).await;
            assert!(h2.starts_with("POST /run HTTP/1.1"));
            assert_eq!(b2["streaming"], false);
            let body = json!([{
                "id": "e1",
                "invocationId": "inv-run",
                "author": "harness_agent",
                "partial": false,
                "content": {"role": "model", "parts": [{"text": "non-stream ok"}]}
            }])
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            s2.write_all(resp.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;
        });

        let dir = TempDir::new("agenttomo-http-agentkit-reuse");
        let cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{addr}"),
            "protocol": {
                "kind": "agentkit_run_sse",
                "session_id": "sid-reuse",
                "streaming": false
            }
        }))
        .unwrap();
        let recorder = Arc::new(
            RunRecorder::create(&dir.0, SecretScrubber::default())
                .await
                .unwrap(),
        );
        let mut session = create_session(cfg, ResolvedAuth::default(), recorder, None).unwrap();
        let info = session.open().await.unwrap();
        assert_eq!(info.remote_session_id.as_deref(), Some("sid-reuse"));
        let turn = session.send_turn("hi").await.unwrap();
        assert_eq!(turn.status, TaskStatus::Completed);
        assert_eq!(turn.final_text.as_deref(), Some("non-stream ok"));
        session.close().await.unwrap();
        server.await.unwrap();

        // 2) open() invalid JSON failure records last_error so close() marks status "failed"
        let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_listener.local_addr().unwrap();
        let bad_srv = tokio::spawn(async move {
            let (mut s, _) = bad_listener.accept().await.unwrap();
            let _ = read_req(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nnotjson")
                .await
                .unwrap();
            let _ = s.shutdown().await;
        });
        let fail_dir = TempDir::new("agenttomo-http-agentkit-open-fail");
        let fail_cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{bad_addr}"),
            "protocol": {"kind": "agentkit_run_sse"}
        }))
        .unwrap();
        let fail_rec = Arc::new(
            RunRecorder::create(&fail_dir.0, SecretScrubber::default())
                .await
                .unwrap(),
        );
        let mut fail_sess =
            create_session(fail_cfg, ResolvedAuth::default(), fail_rec, None).unwrap();
        assert!(fail_sess.open().await.is_err());
        fail_sess.close().await.unwrap();
        bad_srv.await.unwrap();
        let status: Value = serde_json::from_str(
            &std::fs::read_to_string(fail_dir.0.join(COLLECTION_STATUS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(status["state"], "failed");
    }
}
