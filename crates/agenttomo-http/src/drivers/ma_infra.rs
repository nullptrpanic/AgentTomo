//! Volcengine ManagedAgent Infra (`ma_infra`) async polling provider (thin adapter):
//! `POST /v1/sessions` -> `POST /v1/sessions/{id}/events` -> paginated
//! `GET /v1/sessions/{id}/events?limit=100&order=asc&after_id=...` -> `POST /archive`.
use crate::{
    config::{
        DEFAULT_MA_EVENTS_PAGE_LIMIT, DEFAULT_RETRY_MAX_BACKOFF_MS, MaInfraParams,
        PROVIDER_MA_INFRA, TargetConfig,
    },
    redact::SecretScrubber,
    selector::percent_encode_component,
    session::{HttpSession, SessionInfo, TargetProvider, TaskOutcome},
    transport::{BufferedResponse, HttpRequest, HttpTransport, parse_retry_after},
};
use agenttomo_core::{
    limits::HTTP_ERROR_SNIPPET_MAX_CHARS, protocol::ModelStatus, session::new_session_id,
};
use http::{Method, StatusCode};
use serde_json::{Map, Value, json};
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::time::{Instant, sleep};
use uuid::Uuid;

mod events;
use events::{Cursor, Turn};

pub const PROTOCOL_ID: &str = "volcengine.ma_infra";

pub struct MaInfraProvider {
    config: TargetConfig,
    params: MaInfraParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
    fixed_session_used: AtomicBool,
}

/// A cancelled baseline GET has not consumed the caller's remote session.
struct FixedSessionClaim<'a> {
    used: &'a AtomicBool,
    committed: bool,
}

impl Drop for FixedSessionClaim<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.used.store(false, Ordering::Release);
        }
    }
}

impl MaInfraProvider {
    pub fn new(
        config: TargetConfig,
        params: MaInfraParams,
        transport: HttpTransport,
        scrubber: SecretScrubber,
    ) -> Self {
        Self {
            config,
            params,
            transport,
            scrubber,
            fixed_session_used: AtomicBool::new(false),
        }
    }

    pub(crate) fn fixed_session_used(&self) -> bool {
        self.fixed_session_used.load(Ordering::Acquire)
    }
}

impl TargetProvider for MaInfraProvider {
    type Session = MaInfraSession;

    fn kind(&self) -> &'static str {
        PROVIDER_MA_INFRA
    }

    fn supports_isolated_sessions(&self) -> bool {
        self.params.fixed_session_id().is_none()
    }

    async fn open_session(&self) -> io::Result<Self::Session> {
        let mut session = MaInfraSession {
            config: self.config.clone(),
            params: self.params.clone(),
            transport: self.transport.clone(),
            scrubber: self.scrubber.clone(),
            info: SessionInfo {
                session_id: new_session_id(),
                remote_session_id: None,
                protocol: PROTOCOL_ID.to_owned(),
            },
            remote_session_id: String::new(),
            cursor: Cursor::default(),
            turn_seq: 0,
            closed: false,
        };

        let deadline = Instant::now() + self.config.request_timeout();
        if let Some(sid) = self.params.fixed_session_id() {
            // Fixed remote session_id cannot open a second isolated session (Fail-Closed).
            if self.fixed_session_used.swap(true, Ordering::AcqRel) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "ma_infra with fixed `session_id` cannot open a fresh isolated session",
                ));
            }
            let mut claim = FixedSessionClaim {
                used: &self.fixed_session_used,
                committed: false,
            };
            session.record_baseline_events(sid, deadline).await?;
            claim.committed = true;
            session.remote_session_id = sid.to_owned();
            session.info.remote_session_id = Some(sid.to_owned());
            return Ok(session);
        }

        let agent = self
            .params
            .agent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing `agent_id`"))?;
        let env_id = self
            .params
            .environment_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing `environment_id`")
            })?;

        let mut body = Map::new();
        body.insert("agent".into(), Value::String(agent.to_owned()));
        body.insert("environment_id".into(), Value::String(env_id.to_owned()));
        body.insert("title".into(), Value::String(self.params.title.clone()));
        if let Some(tpl) = self
            .params
            .runtime_template_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            body.insert("runtime_template_id".into(), Value::String(tpl.to_owned()));
        }

        let req = HttpRequest::new(Method::POST, self.config.join_url("/v1/sessions")?)
            .with_headers(self.config.static_headers())
            .with_header("anthropic-beta", self.params.beta_header.clone())
            .with_header("content-type", "application/json")
            .with_header("idempotency-key", Uuid::new_v4().simple().to_string())
            .with_body(serde_json::to_vec(&Value::Object(body))?);
        let resp = self
            .transport
            .send_buffered(req, Some(deadline))
            .await
            .map_err(|e| io::Error::new(e.kind(), self.scrubber.scrub_str(&e.to_string())))?;
        crate::session::check_session_response(&resp, "MA session creation", &self.scrubber)?;
        let created: Value = serde_json::from_slice(&resp.body).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "MA session creation response is not valid JSON",
            )
        })?;
        let created_id = created
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "MA session creation response missing `id`",
                )
            })?
            .to_owned();

        session.remote_session_id = created_id.clone();
        session.info.remote_session_id = Some(created_id);
        Ok(session)
    }
}

pub struct MaInfraSession {
    config: TargetConfig,
    params: MaInfraParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
    info: SessionInfo,
    remote_session_id: String,
    cursor: Cursor,
    turn_seq: u64,
    closed: bool,
}

impl MaInfraSession {
    fn events_request(&self, sid: &str) -> io::Result<HttpRequest> {
        let sid_enc = percent_encode_component(sid);
        let mut path =
            format!("/v1/sessions/{sid_enc}/events?limit={DEFAULT_MA_EVENTS_PAGE_LIMIT}&order=asc");
        if let Some(cursor) = self.cursor.after_id.as_deref().filter(|s| !s.is_empty()) {
            path.push_str("&after_id=");
            path.push_str(&percent_encode_component(cursor));
        }
        Ok(HttpRequest::new(Method::GET, self.config.join_url(&path)?)
            .with_headers(self.config.static_headers())
            .with_header("anthropic-beta", self.params.beta_header.clone()))
    }

    async fn record_baseline_events(&mut self, sid: &str, deadline: Instant) -> io::Result<()> {
        loop {
            let req = self.events_request(sid)?;
            let resp = self
                .transport
                .send_buffered(req, Some(deadline))
                .await
                .map_err(|e| io::Error::new(e.kind(), self.scrubber.scrub_str(&e.to_string())))?;
            crate::session::check_session_response(
                &resp,
                "MA session baseline event fetch",
                &self.scrubber,
            )?;
            let page: Value = serde_json::from_slice(&resp.body).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "MA events response is not valid JSON",
                )
            })?;
            if !self.cursor.read(&page, None).more {
                break;
            }
        }
        Ok(())
    }

    async fn poll_until_idle(
        &mut self,
        mut turn: Turn,
        deadline: Instant,
        mut cancel: crate::CancelSignal,
    ) -> io::Result<TaskOutcome> {
        let mut last_transient_err = None;
        let base_backoff = Duration::from_millis(self.params.poll_interval_ms);
        let max_backoff = Duration::from_millis(self.params.max_poll_interval_ms);
        let mut current_backoff = base_backoff;

        while !turn.done() && Instant::now() < deadline {
            let mut saw_progress = false;
            let mut transient_failure = false;
            let mut retry_after_hint: Option<Duration> = None;

            loop {
                let poll_req = self.events_request(&self.remote_session_id)?;
                let poll = self
                    .transport
                    .send_buffered_no_retry(poll_req, Some(deadline));
                let Some(result) = cancel.until_cancelled(poll).await else {
                    return Ok(TaskOutcome::cancelled(turn.events));
                };
                let resp = match result {
                    Ok(resp) => resp,
                    Err(error) => {
                        if matches!(
                            crate::transport::response_status(&error),
                            Some(300..=428 | 430..=499)
                        ) {
                            return Ok(TaskOutcome::failed_exchange(
                                turn.events,
                                &error,
                                &self.scrubber,
                                turn.usage,
                            ));
                        }
                        last_transient_err = Some(self.scrubber.scrub_str(&error.to_string()));
                        transient_failure = true;
                        break;
                    }
                };

                if resp.status.is_client_error() && resp.status != StatusCode::TOO_MANY_REQUESTS {
                    turn.http_error("poll", &resp);
                    break;
                }

                if !resp.status.is_success() {
                    retry_after_hint = parse_retry_after(&resp.headers)
                        .map(|d| d.min(Duration::from_millis(DEFAULT_RETRY_MAX_BACKOFF_MS)));
                    last_transient_err = Some(format!(
                        "MA event poll transient HTTP {}",
                        resp.status.as_u16()
                    ));
                    transient_failure = true;
                    break;
                }

                let page: Value = match serde_json::from_slice(&resp.body) {
                    Ok(v) => v,
                    Err(_) => {
                        last_transient_err = Some("MA event poll returned invalid JSON".to_owned());
                        transient_failure = true;
                        break;
                    }
                };
                let page = self.cursor.read(&page, Some(&mut turn));
                saw_progress |= page.progress;
                if turn.done() || !page.more {
                    break;
                }
            }

            if turn.done() {
                break;
            }

            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if saw_progress && !transient_failure {
                current_backoff = base_backoff;
            }
            let wait = retry_after_hint
                .map_or(current_backoff, |ra| ra.max(current_backoff))
                .min(deadline.saturating_duration_since(now));
            if cancel.until_cancelled(sleep(wait)).await.is_none() {
                return Ok(TaskOutcome::cancelled(turn.events));
            }
            if !saw_progress || transient_failure {
                current_backoff = (current_backoff.saturating_mul(2)).min(max_backoff);
            }
        }

        if !turn.done() {
            let err_msg = last_transient_err
                .map(|e| format!("timed out waiting for MA session idle (last error: {e})"))
                .unwrap_or_else(|| "timed out waiting for MA session idle".to_owned());
            turn.fail(ModelStatus::Incomplete, err_msg, None, None);
        }
        Ok(TaskOutcome::from_model_events(turn.events, None))
    }
}

impl HttpSession for MaInfraSession {
    fn info(&self) -> &SessionInfo {
        &self.info
    }

    async fn send_turn(&mut self, prompt: &str) -> io::Result<TaskOutcome> {
        self.send_turn_cancellable(prompt, crate::CancelSignal::never())
            .await
    }

    async fn send_turn_cancellable(
        &mut self,
        prompt: &str,
        mut cancel: crate::CancelSignal,
    ) -> io::Result<TaskOutcome> {
        if cancel.is_cancelled() {
            return Ok(TaskOutcome::cancelled(Vec::new()));
        }
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "ma_infra session is closed",
            ));
        }

        self.turn_seq += 1;
        let submit_body = json!({
            "events": [{
                "type": "user.message",
                "content": [{"type": "text", "text": prompt}]
            }]
        });
        let deadline = Instant::now() + self.config.turn_timeout();
        let sid_enc = percent_encode_component(&self.remote_session_id);
        let submit_uri = self
            .config
            .join_url(&format!("/v1/sessions/{sid_enc}/events"))?;
        let submit_req = HttpRequest::new(Method::POST, submit_uri)
            .with_headers(self.config.static_headers())
            .with_header("anthropic-beta", self.params.beta_header.clone())
            .with_header("content-type", "application/json")
            .with_body(serde_json::to_vec(&submit_body)?);

        let mut turn = Turn::new(self.turn_seq, submit_body);
        let submit = self.transport.send_buffered(submit_req, Some(deadline));
        match cancel.until_cancelled(submit).await {
            None => return Ok(TaskOutcome::cancelled(turn.events)),
            Some(Err(error)) => {
                return Ok(TaskOutcome::failed_exchange(
                    turn.events,
                    &error,
                    &self.scrubber,
                    None,
                ));
            }
            Some(Ok(resp)) if !resp.status.is_success() => {
                turn.http_error("submission", &resp);
                return Ok(TaskOutcome::from_model_events(turn.events, None));
            }
            Some(Ok(_)) => {}
        }
        self.poll_until_idle(turn, deadline, cancel).await
    }

    async fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if self.params.archive_on_close && !self.remote_session_id.is_empty() {
            let sid_enc = percent_encode_component(&self.remote_session_id);
            let uri = self
                .config
                .join_url(&format!("/v1/sessions/{sid_enc}/archive"))?;
            let req = HttpRequest::new(Method::POST, uri)
                .with_headers(self.config.static_headers())
                .with_header("anthropic-beta", self.params.beta_header.clone())
                .with_header("content-type", "application/json");
            let deadline = Instant::now() + self.config.request_timeout();
            let resp = self.transport.send_buffered(req, Some(deadline)).await?;
            crate::session::check_session_response(&resp, "MA session archive", &self.scrubber)?;
        }
        Ok(())
    }
}

fn non_empty_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::build_provider;
    use crate::test_http::read_json as read_http;
    use agenttomo_core::{
        protocol::{ModelEvent, Usage},
        trajectory::TaskStatus,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    async fn write_json(socket: &mut tokio::net::TcpStream, status: &str, body: &Value) {
        let raw = serde_json::to_string(body).unwrap();
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            raw.len(),
            raw
        );
        socket.write_all(resp.as_bytes()).await.unwrap();
        let _ = socket.shutdown().await;
    }

    #[tokio::test]
    async fn ma_infra_handles_pagination_empty_poll_502_retry_and_archive() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let archived = Arc::new(AtomicBool::new(false));
        let archived_flag = archived.clone();
        let poll_step = Arc::new(AtomicUsize::new(0));
        let poll_step_srv = poll_step.clone();

        let server = tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (first_line, head, body) = read_http(&mut sock).await;
                assert!(
                    head.to_ascii_lowercase()
                        .contains("anthropic-beta: managed-agents-2026-04-01")
                );
                if first_line.starts_with("POST /v1/sessions ") {
                    assert_eq!(body["agent"], "agt_1");
                    assert_eq!(body["environment_id"], "env_1");
                    write_json(&mut sock, "200 OK", &json!({"id": "ses_ma_1"})).await;
                } else if first_line.starts_with("POST /v1/sessions/ses_ma_1/events ") {
                    write_json(&mut sock, "200 OK", &json!({"ok": true})).await;
                } else if first_line.starts_with("GET /v1/sessions/ses_ma_1/events?") {
                    let step = poll_step_srv.fetch_add(1, Ordering::SeqCst);
                    match step {
                        0 => {
                            write_json(
                                &mut sock,
                                "200 OK",
                                &json!({
                                    "data": [
                                        {"id": "ev_1", "type": "agent.thinking", "thinking": "checking env"},
                                        {"id": "ev_2", "type": "agent.tool_use", "tool_use_id": "", "name": "Shell", "input": {"cmd": "id"}},
                                        {"id": "ev_2b", "type": "agent.tool_use", "tool_use_id": "", "name": "ReadFile", "input": {"path": "/etc/os-release"}}
                                    ],
                                    "has_more": true,
                                    "last_id": "ev_2b"
                                }),
                            )
                            .await;
                        }
                        1 => {
                            assert!(first_line.contains("after_id=ev_2b"));
                            write_json(
                                &mut sock,
                                "200 OK",
                                &json!({
                                    "data": [
                                        {"id": "ev_3", "type": "agent.tool_result", "name": "Shell", "content": {"stdout": "uid=1000"}},
                                        {"id": "ev_3b", "type": "agent.tool_result", "name": "ReadFile", "content": {"text": "Ubuntu"}}
                                    ],
                                    "has_more": false,
                                    "last_id": "ev_3b"
                                }),
                            )
                            .await;
                        }
                        2 => {
                            assert!(first_line.contains("after_id=ev_3b"));
                            write_json(&mut sock, "502 Bad Gateway", &json!({"error": "retry"}))
                                .await;
                        }
                        3 => {
                            assert!(first_line.contains("after_id=ev_3b"));
                            let body = json!({"error": "rate_limited"}).to_string();
                            let resp = format!(
                                "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nretry-after-ms: 10\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            sock.write_all(resp.as_bytes()).await.unwrap();
                            let _ = sock.shutdown().await;
                        }
                        4 => {
                            assert!(first_line.contains("after_id=ev_3b"));
                            write_json(
                                &mut sock,
                                "200 OK",
                                &json!({
                                    "data": [
                                        {
                                            "id": "ev_4",
                                            "type": "agent.message",
                                            "content": [{"type": "text", "text": "Turn 1 answer"}],
                                            "usage": {"input_tokens": 11, "output_tokens": 7, "total_tokens": 18}
                                        },
                                        {"id": "ev_5", "type": "session.status_idle"}
                                    ],
                                    "has_more": false,
                                    "last_id": "ev_5"
                                }),
                            )
                            .await;
                        }
                        other => panic!("unexpected poll step {other}: {first_line}"),
                    }
                } else if first_line.starts_with("POST /v1/sessions/ses_ma_1/archive ") {
                    archived_flag.store(true, Ordering::SeqCst);
                    write_json(&mut sock, "200 OK", &json!({"archived": true})).await;
                    break;
                } else {
                    panic!("unexpected request: {first_line}");
                }
            }
        });

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "ma_infra",
            "base_url": format!("http://{addr}"),
            "params": {
                "agent_id": "agt_1",
                "environment_id": "env_1",
                "poll_interval_ms": 10,
                "max_poll_interval_ms": 20,
                "archive_on_close": true
            }
        }))
        .unwrap();
        let (provider, _) = build_provider(&cfg, None).unwrap();
        let mut session = provider.open_session().await.unwrap();
        assert_eq!(
            session.info().remote_session_id.as_deref(),
            Some("ses_ma_1")
        );

        let t1 = session.send_turn("check env").await.unwrap();
        assert_eq!(t1.status, TaskStatus::Completed);
        assert_eq!(t1.last_message_text(), Some("Turn 1 answer"));
        assert_eq!(t1.usage, Usage::from_counts(Some(11), Some(7), Some(18)));
        assert!(
            t1.events
                .iter()
                .any(|e| matches!(e, ModelEvent::Reasoning { text, .. } if text == "checking env"))
        );
        assert_eq!(
            t1.events
                .iter()
                .filter(|e| matches!(e, ModelEvent::ToolCall { .. }))
                .count(),
            2
        );

        session.close().await.unwrap();
        server.await.unwrap();
        assert!(archived.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn ma_infra_pinned_session_fails_closed_on_second_open_session() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = read_http(&mut s1).await;
            write_json(&mut s1, "200 OK", &json!({"data": [], "has_more": false})).await;
        });

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "ma_infra",
            "base_url": format!("http://{addr}"),
            "params": {
                "session_id": "ses_fixed",
                "archive_on_close": false
            }
        }))
        .unwrap();
        let (provider, _) = build_provider(&cfg, None).unwrap();
        let mut s1 = provider.open_session().await.unwrap();
        s1.close().await.unwrap();

        let second = provider.open_session().await;
        assert_eq!(second.err().unwrap().kind(), io::ErrorKind::Unsupported);
        server.await.unwrap();
    }
}
