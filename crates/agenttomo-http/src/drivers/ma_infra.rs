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
    transport::{HttpRequest, HttpTransport, parse_retry_after},
};
use agenttomo_core::{
    limits::HTTP_ERROR_SNIPPET_MAX_CHARS,
    protocol::{MessageKind, ModelEvent, ModelStatus, ToolExecution, ToolVisibility, Usage},
    session::new_session_id,
};
use http::{Method, StatusCode};
use serde_json::{Map, Value, json};
use std::{
    collections::{HashSet, VecDeque},
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use tokio::time::{Instant, sleep};
use uuid::Uuid;

pub const PROTOCOL_ID: &str = "volcengine.ma_infra";

pub struct MaInfraProvider {
    config: TargetConfig,
    params: MaInfraParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
    fixed_session_used: AtomicBool,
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
}

impl TargetProvider for MaInfraProvider {
    type Session = MaInfraSession;

    fn kind(&self) -> &'static str {
        PROVIDER_MA_INFRA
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
            after_id: None,
            seen_ids: HashSet::new(),
            turn_seq: 0,
            closed: false,
        };

        let deadline = Instant::now() + self.config.request_timeout();
        if let Some(sid) = self
            .params
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            // Fixed remote session_id cannot open a second isolated session (Fail-Closed).
            if self.fixed_session_used.swap(true, Ordering::AcqRel) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "ma_infra with fixed `session_id` cannot open a fresh isolated session",
                ));
            }
            if let Err(err) = session.record_baseline_events(sid, deadline).await {
                self.fixed_session_used.store(false, Ordering::Release);
                return Err(err);
            }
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
        if !resp.status.is_success() {
            let snippet = String::from_utf8_lossy(&resp.body);
            return Err(io::Error::other(format!(
                "MA session creation failed (HTTP {}): {}",
                resp.status.as_u16(),
                snippet
                    .chars()
                    .take(HTTP_ERROR_SNIPPET_MAX_CHARS)
                    .collect::<String>()
            )));
        }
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
    after_id: Option<String>,
    seen_ids: HashSet<String>,
    turn_seq: u64,
    closed: bool,
}

impl MaInfraSession {
    fn build_events_url(&self, sid: &str, after_id: Option<&str>) -> io::Result<http::Uri> {
        let sid_enc = percent_encode_component(sid);
        let mut path =
            format!("/v1/sessions/{sid_enc}/events?limit={DEFAULT_MA_EVENTS_PAGE_LIMIT}&order=asc");
        if let Some(cursor) = after_id.filter(|s| !s.is_empty()) {
            path.push_str("&after_id=");
            path.push_str(&percent_encode_component(cursor));
        }
        self.config.join_url(&path)
    }

    async fn record_baseline_events(&mut self, sid: &str, deadline: Instant) -> io::Result<()> {
        loop {
            let uri = self.build_events_url(sid, self.after_id.as_deref())?;
            let req = HttpRequest::new(Method::GET, uri)
                .with_headers(self.config.static_headers())
                .with_header("anthropic-beta", self.params.beta_header.clone());
            let resp = self
                .transport
                .send_buffered(req, Some(deadline))
                .await
                .map_err(|e| io::Error::new(e.kind(), self.scrubber.scrub_str(&e.to_string())))?;
            if !resp.status.is_success() {
                let snippet = String::from_utf8_lossy(&resp.body);
                return Err(io::Error::other(format!(
                    "MA session baseline event fetch failed (HTTP {}): {}",
                    resp.status.as_u16(),
                    snippet
                        .chars()
                        .take(HTTP_ERROR_SNIPPET_MAX_CHARS)
                        .collect::<String>()
                )));
            }
            let page: Value = serde_json::from_slice(&resp.body).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "MA events response is not valid JSON",
                )
            })?;
            let items = page
                .get("data")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for item in &items {
                if let Some(id) = item
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    self.seen_ids.insert(id.to_owned());
                }
            }
            let next_cursor = extract_page_cursor(&page, &items);
            let advanced = match next_cursor {
                Some(cursor) if self.after_id.as_deref() != Some(cursor.as_str()) => {
                    self.after_id = Some(cursor);
                    true
                }
                _ => false,
            };
            let has_more = page
                .get("has_more")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_more || !advanced {
                break;
            }
        }
        Ok(())
    }
}

impl HttpSession for MaInfraSession {
    fn info(&self) -> &SessionInfo {
        &self.info
    }

    async fn send_turn(&mut self, prompt: &str) -> io::Result<TaskOutcome> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "ma_infra session is closed",
            ));
        }

        self.turn_seq += 1;
        let turn_tag = format!("turn-{}", self.turn_seq);
        let mut events = Vec::new();

        let submit_body = json!({
            "events": [{
                "type": "user.message",
                "content": [{"type": "text", "text": prompt}]
            }]
        });
        events.push(ModelEvent::Request {
            model: None,
            stream: Some(false),
            parallel_tool_calls: None,
            generate: None,
            body: submit_body.clone(),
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

        match self
            .transport
            .send_buffered(submit_req, Some(deadline))
            .await
        {
            Ok(resp) if resp.status.is_success() => {}
            Ok(resp) => {
                let snippet = String::from_utf8_lossy(&resp.body);
                let msg = format!(
                    "MA event submission failed (HTTP {}): {}",
                    resp.status.as_u16(),
                    snippet
                        .chars()
                        .take(HTTP_ERROR_SNIPPET_MAX_CHARS)
                        .collect::<String>()
                );
                events.push(ModelEvent::CaptureError {
                    response_id: None,
                    error: msg.clone(),
                    status_code: Some(resp.status.as_u16()),
                });
                events.push(ModelEvent::Complete {
                    response_id: None,
                    status: ModelStatus::Failed,
                    usage: None,
                    error: Some(msg),
                    status_code: Some(resp.status.as_u16()),
                    detail: None,
                });
                return Ok(TaskOutcome::from_model_events(events, None));
            }
            Err(error) => {
                let msg = self.scrubber.scrub_str(&error.to_string());
                events.push(ModelEvent::CaptureError {
                    response_id: None,
                    error: msg.clone(),
                    status_code: None,
                });
                events.push(ModelEvent::Complete {
                    response_id: None,
                    status: ModelStatus::Failed,
                    usage: None,
                    error: Some(msg.clone()),
                    status_code: None,
                    detail: None,
                });
                return Ok(TaskOutcome::from_model_events(events, Some(msg)));
            }
        }

        let mut started_emitted = false;
        let mut saw_agent_event = false;
        let mut open_tools: VecDeque<String> = VecDeque::new();
        let mut tool_seq: u64 = 0;
        let mut item_seq: u64 = 0;
        let mut usage = UsageAcc::default();
        let mut terminal_done = false;
        let mut last_transient_err: Option<String> = None;

        let base_backoff = Duration::from_millis(self.params.poll_interval_ms);
        let max_backoff = Duration::from_millis(self.params.max_poll_interval_ms);
        let mut current_backoff = base_backoff;

        while !terminal_done && Instant::now() < deadline {
            let mut saw_progress = false;
            let mut transient_failure = false;
            let mut retry_after_hint: Option<Duration> = None;

            loop {
                let poll_uri =
                    self.build_events_url(&self.remote_session_id, self.after_id.as_deref())?;
                let poll_req = HttpRequest::new(Method::GET, poll_uri)
                    .with_headers(self.config.static_headers())
                    .with_header("anthropic-beta", self.params.beta_header.clone());
                let resp = match self
                    .transport
                    .send_buffered_no_retry(poll_req, Some(deadline))
                    .await
                {
                    Ok(resp) => resp,
                    Err(error) => {
                        last_transient_err = Some(self.scrubber.scrub_str(&error.to_string()));
                        transient_failure = true;
                        break;
                    }
                };

                if resp.status.is_client_error() && resp.status != StatusCode::TOO_MANY_REQUESTS {
                    let snippet = String::from_utf8_lossy(&resp.body);
                    let msg = format!(
                        "MA event poll failed (HTTP {}): {}",
                        resp.status.as_u16(),
                        snippet
                            .chars()
                            .take(HTTP_ERROR_SNIPPET_MAX_CHARS)
                            .collect::<String>()
                    );
                    events.push(ModelEvent::CaptureError {
                        response_id: None,
                        error: msg.clone(),
                        status_code: Some(resp.status.as_u16()),
                    });
                    events.push(ModelEvent::Complete {
                        response_id: None,
                        status: ModelStatus::Failed,
                        usage: usage.into_usage(),
                        error: Some(msg),
                        status_code: Some(resp.status.as_u16()),
                        detail: None,
                    });
                    terminal_done = true;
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
                let items = page
                    .get("data")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();

                let next_cursor = extract_page_cursor(&page, &items);
                let cursor_advanced = match next_cursor {
                    Some(cursor) if self.after_id.as_deref() != Some(cursor.as_str()) => {
                        self.after_id = Some(cursor);
                        true
                    }
                    _ => false,
                };

                for item in items {
                    let had_id = if let Some(ev_id) = item
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        if !self.seen_ids.insert(ev_id.to_owned()) {
                            continue;
                        }
                        true
                    } else {
                        false
                    };
                    let ev_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                    if ev_type == "user.message" {
                        continue;
                    }
                    if had_id || cursor_advanced {
                        saw_progress = true;
                    }
                    if let Some(u) = parse_ma_usage(&item) {
                        usage.add(u);
                    }
                    if !started_emitted {
                        started_emitted = true;
                        events.push(ModelEvent::Started {
                            response_id: None,
                            model: None,
                            status: Some("running".to_owned()),
                            status_code: Some(200),
                            detail: None,
                        });
                    }

                    match ev_type {
                        "agent.thinking" => {
                            saw_agent_event = true;
                            let text = extract_text_content(&item);
                            if !text.is_empty() {
                                item_seq += 1;
                                let item_id = item
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| format!("{turn_tag}-think-{item_seq}"));
                                events.push(ModelEvent::Reasoning {
                                    response_id: None,
                                    item_id,
                                    text,
                                });
                            }
                        }
                        "agent.tool_use" => {
                            saw_agent_event = true;
                            let explicit_id = non_empty_str(item.get("tool_use_id"))
                                .or_else(|| non_empty_str(item.get("call_id")))
                                .or_else(|| {
                                    if item.get("tool_use_id").is_none()
                                        && item.get("call_id").is_none()
                                    {
                                        non_empty_str(item.get("id"))
                                    } else {
                                        None
                                    }
                                });
                            let call_id = explicit_id.map(str::to_owned).unwrap_or_else(|| {
                                tool_seq += 1;
                                format!("{turn_tag}-tool-{tool_seq}")
                            });
                            let name = item
                                .get("name")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("tool")
                                .to_owned();
                            let arguments = item
                                .get("input")
                                .or_else(|| item.get("args"))
                                .or_else(|| item.get("arguments"))
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            open_tools.push_back(call_id.clone());
                            events.push(ModelEvent::ToolStarted {
                                response_id: None,
                                external_call_id: Some(call_id.clone()),
                                item_id: Some(call_id.clone()),
                                name: name.clone(),
                                tool_type: "function_call".to_owned(),
                                execution: ToolExecution::ProviderOrNative,
                                visibility: ToolVisibility::ModelOutput,
                            });
                            events.push(ModelEvent::ToolCall {
                                response_id: None,
                                external_call_id: Some(call_id.clone()),
                                item_id: Some(call_id),
                                name,
                                tool_type: "function_call".to_owned(),
                                execution: ToolExecution::ProviderOrNative,
                                visibility: ToolVisibility::ModelOutput,
                                arguments,
                            });
                        }
                        "agent.tool_result" => {
                            saw_agent_event = true;
                            let call_id = if let Some(explicit) =
                                non_empty_str(item.get("tool_use_id"))
                                    .or_else(|| non_empty_str(item.get("call_id")))
                            {
                                if let Some(pos) = open_tools.iter().position(|id| id == explicit) {
                                    open_tools.remove(pos);
                                }
                                explicit.to_owned()
                            } else if let Some(open_id) = open_tools.pop_front() {
                                open_id
                            } else {
                                tool_seq += 1;
                                format!("{turn_tag}-tool-{tool_seq}")
                            };
                            let name = item
                                .get("name")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned);
                            let output = item
                                .get("content")
                                .or_else(|| item.get("output"))
                                .or_else(|| item.get("result"))
                                .cloned()
                                .unwrap_or(Value::Null);
                            events.push(ModelEvent::ToolResult {
                                response_id: None,
                                external_call_id: Some(call_id.clone()),
                                item_id: Some(call_id),
                                name,
                                tool_type: Some("function_call".to_owned()),
                                execution: Some(ToolExecution::ProviderOrNative),
                                visibility: ToolVisibility::ModelOutput,
                                output,
                            });
                        }
                        "agent.message" => {
                            saw_agent_event = true;
                            let text = extract_text_content(&item);
                            item_seq += 1;
                            let item_id = item
                                .get("id")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("{turn_tag}-msg-{item_seq}"));
                            events.push(ModelEvent::Message {
                                response_id: None,
                                item_id,
                                role: Some("assistant".to_owned()),
                                message_kind: MessageKind::Unknown,
                                phase: None,
                                finish_reason: None,
                                text,
                            });
                        }
                        "session.error" | "agent.error" => {
                            let err_msg = extract_error_message(&item);
                            events.push(ModelEvent::CaptureError {
                                response_id: None,
                                error: err_msg.clone(),
                                status_code: None,
                            });
                            events.push(ModelEvent::Complete {
                                response_id: None,
                                status: ModelStatus::Failed,
                                usage: usage.into_usage(),
                                error: Some(err_msg),
                                status_code: None,
                                detail: Some(item),
                            });
                            terminal_done = true;
                            break;
                        }
                        "session.status_running" => {}
                        "session.status_idle" if saw_agent_event => {
                            let (status, err) = if open_tools.is_empty() {
                                (ModelStatus::Completed, None)
                            } else {
                                (
                                    ModelStatus::Incomplete,
                                    Some(
                                        "MA session returned to idle with unreturned tool call"
                                            .to_owned(),
                                    ),
                                )
                            };
                            events.push(ModelEvent::Complete {
                                response_id: None,
                                status,
                                usage: usage.into_usage(),
                                error: err,
                                status_code: Some(200),
                                detail: None,
                            });
                            terminal_done = true;
                            break;
                        }
                        _ => {}
                    }
                }

                let has_more = page
                    .get("has_more")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if terminal_done || !has_more || !cursor_advanced {
                    break;
                }
            }

            if terminal_done {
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
            sleep(wait).await;
            if !saw_progress || transient_failure {
                current_backoff = (current_backoff.saturating_mul(2)).min(max_backoff);
            }
        }

        if !terminal_done {
            let err_msg = last_transient_err
                .map(|e| format!("timed out waiting for MA session idle (last error: {e})"))
                .unwrap_or_else(|| "timed out waiting for MA session idle".to_owned());
            events.push(ModelEvent::CaptureError {
                response_id: None,
                error: err_msg.clone(),
                status_code: None,
            });
            events.push(ModelEvent::Complete {
                response_id: None,
                status: ModelStatus::Incomplete,
                usage: usage.into_usage(),
                error: Some(err_msg),
                status_code: None,
                detail: None,
            });
        }

        Ok(TaskOutcome::from_model_events(events, None))
    }

    async fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if self.params.archive_on_close && !self.remote_session_id.is_empty() {
            let sid_enc = percent_encode_component(&self.remote_session_id);
            if let Ok(uri) = self
                .config
                .join_url(&format!("/v1/sessions/{sid_enc}/archive"))
            {
                let req = HttpRequest::new(Method::POST, uri)
                    .with_headers(self.config.static_headers())
                    .with_header("anthropic-beta", self.params.beta_header.clone())
                    .with_header("content-type", "application/json");
                let deadline = Instant::now() + self.config.request_timeout();
                let _ = self.transport.send_buffered(req, Some(deadline)).await;
            }
        }
        Ok(())
    }
}

#[derive(Default, Clone, Copy)]
struct UsageAcc {
    input: Option<u64>,
    output: Option<u64>,
    total: Option<u64>,
}

impl UsageAcc {
    fn add(&mut self, u: Usage) {
        if let Some(v) = u.input_tokens {
            self.input = Some(self.input.unwrap_or(0).saturating_add(v));
        }
        if let Some(v) = u.output_tokens {
            self.output = Some(self.output.unwrap_or(0).saturating_add(v));
        }
        if let Some(v) = u.total_tokens {
            self.total = Some(self.total.unwrap_or(0).saturating_add(v));
        }
    }

    fn into_usage(self) -> Option<Usage> {
        Usage::from_counts(self.input, self.output, self.total)
    }
}

fn non_empty_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn extract_page_cursor(page: &Value, items: &[Value]) -> Option<String> {
    page.get("last_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            items
                .last()
                .and_then(|item| item.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .map(str::to_owned)
}

fn extract_text_content(item: &Value) -> String {
    if let Some(text) = item.get("thinking").and_then(Value::as_str) {
        return text.to_owned();
    }
    if let Some(content) = item.get("content") {
        if let Some(s) = content.as_str() {
            return s.to_owned();
        }
        if let Some(arr) = content.as_array() {
            let mut out = String::new();
            for block in arr {
                let kind = block.get("type").and_then(Value::as_str).unwrap_or("text");
                if matches!(kind, "text" | "thinking")
                    && let Some(t) = block
                        .get("text")
                        .or_else(|| block.get("thinking"))
                        .and_then(Value::as_str)
                {
                    out.push_str(t);
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    item.get("text")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

fn parse_ma_usage(item: &Value) -> Option<Usage> {
    let u = item.get("usage").and_then(Value::as_object)?;
    let input = u
        .get("input_tokens")
        .or_else(|| u.get("prompt_tokens"))
        .and_then(Value::as_u64);
    let output = u
        .get("output_tokens")
        .or_else(|| u.get("completion_tokens"))
        .and_then(Value::as_u64);
    let total = u.get("total_tokens").and_then(Value::as_u64);
    Usage::from_counts(input, output, total)
}

fn extract_error_message(item: &Value) -> String {
    item.get("error")
        .and_then(|e| {
            e.get("message")
                .and_then(Value::as_str)
                .or_else(|| e.as_str())
        })
        .or_else(|| item.get("message").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| "MA session reported an error".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::build_provider;
    use agenttomo_core::trajectory::TaskStatus;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn read_http(socket: &mut tokio::net::TcpStream) -> (String, String, Value) {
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
        let body = if content_len == 0 {
            Value::Null
        } else {
            serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap()
        };
        (first_line, head, body)
    }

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
