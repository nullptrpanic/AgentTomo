//! Built-in Volcengine ManagedAgent Infra (`ma-infra`) async polling driver:
//! `POST /v1/sessions` -> `POST /v1/sessions/{id}/events` -> paginated
//! `GET /v1/sessions/{id}/events?limit=100&order=asc&after_id=...` -> `POST /archive`.
use crate::{
    config::{ProtocolConfig, TargetConfig},
    drivers::static_headers_vec,
    recorder::RunRecorder,
    selector::percent_encode_component,
    session::{
        BoxFuture, HttpSession, SessionInfo, TurnSummary, TurnSummaryBuilder, emit_task_finished,
        emit_task_started, record_and_summarize,
    },
    transport::{HttpRequest, HttpTransport},
};
use agenttomo_core::{
    observer::{MemoryToolTracker, Observer, StepTracker, now_unix_ns},
    protocol::{
        MessageKind, ModelEvent, ModelStatus, StepKind, ToolExecution, ToolVisibility, Usage,
    },
    session::{new_session_id, new_task_id},
    trajectory::{Scope, TaskStatus},
};
use http::Method;
use serde_json::{Map, Value, json};
use std::{
    collections::{HashSet, VecDeque},
    io,
    sync::Arc,
    time::Duration,
};
use tokio::time::{Instant, sleep};
use uuid::Uuid;

pub const PROTOCOL_ID: &str = "volcengine.ma_infra";

pub struct MaInfraSession {
    config: TargetConfig,
    transport: HttpTransport,
    recorder: Arc<RunRecorder>,
    tracker: Arc<MemoryToolTracker>,
    session_id: String,
    remote_session_id: Option<String>,
    after_id: Option<String>,
    seen_ids: HashSet<String>,
    last_error: Option<String>,
}

impl MaInfraSession {
    pub fn new(config: TargetConfig, transport: HttpTransport, recorder: Arc<RunRecorder>) -> Self {
        Self {
            config,
            transport,
            recorder,
            tracker: Arc::new(MemoryToolTracker::default()),
            session_id: new_session_id(),
            remote_session_id: None,
            after_id: None,
            seen_ids: HashSet::new(),
            last_error: None,
        }
    }

    fn beta_header(&self) -> io::Result<String> {
        match &self.config.protocol {
            ProtocolConfig::VolcengineMaInfra { beta_header, .. } => Ok(beta_header.clone()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected volcengine_ma_infra protocol",
            )),
        }
    }

    fn build_events_url(&self, sid: &str, after_id: Option<&str>) -> io::Result<http::Uri> {
        let sid_enc = percent_encode_component(sid);
        let mut path = format!("/v1/sessions/{sid_enc}/events?limit=100&order=asc");
        if let Some(cursor) = after_id.filter(|s| !s.is_empty()) {
            path.push_str("&after_id=");
            path.push_str(&percent_encode_component(cursor));
        }
        self.config.join_url(&path)
    }

    async fn record_baseline_events(&mut self, sid: &str, deadline: Instant) -> io::Result<()> {
        let beta = self.beta_header()?;
        loop {
            let uri = self.build_events_url(sid, self.after_id.as_deref())?;
            let req = HttpRequest::new(Method::GET, uri)
                .with_headers(static_headers_vec(&self.config))
                .with_header("anthropic-beta", beta.clone());
            let resp = self.transport.send_buffered(req, Some(deadline)).await?;
            if !resp.status.is_success() {
                let snippet = self
                    .recorder
                    .scrubber()
                    .scrub_str(&String::from_utf8_lossy(&resp.body));
                return Err(io::Error::other(format!(
                    "MA session baseline event fetch failed (HTTP {}): {}",
                    resp.status.as_u16(),
                    snippet.chars().take(512).collect::<String>()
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
    async fn open_inner(&mut self) -> io::Result<SessionInfo> {
        let (beta, agent_id, environment_id, runtime_template_id, configured_sid, title) =
            match &self.config.protocol {
                ProtocolConfig::VolcengineMaInfra {
                    beta_header,
                    agent_id,
                    environment_id,
                    runtime_template_id,
                    session_id,
                    title,
                    ..
                } => (
                    beta_header.clone(),
                    agent_id.clone(),
                    environment_id.clone(),
                    runtime_template_id.clone(),
                    session_id.clone(),
                    title.clone(),
                ),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "expected volcengine_ma_infra protocol",
                    ));
                }
            };

        let deadline = Instant::now() + self.config.request_timeout();
        if let Some(sid) = configured_sid.as_deref().filter(|s| !s.trim().is_empty()) {
            self.record_baseline_events(sid, deadline).await?;
            self.remote_session_id = Some(sid.to_owned());
            return Ok(SessionInfo {
                session_id: self.session_id.clone(),
                remote_session_id: self.remote_session_id.clone(),
                protocol: PROTOCOL_ID.to_owned(),
            });
        }

        let agent = agent_id
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing `agent_id`"))?;
        let env_id = environment_id
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing `environment_id`")
            })?;

        let mut body = Map::new();
        body.insert("agent".into(), Value::String(agent));
        body.insert("environment_id".into(), Value::String(env_id));
        body.insert("title".into(), Value::String(title));
        if let Some(tpl) = runtime_template_id.filter(|s| !s.trim().is_empty()) {
            body.insert("runtime_template_id".into(), Value::String(tpl));
        }

        let req = HttpRequest::new(Method::POST, self.config.join_url("/v1/sessions")?)
            .with_headers(static_headers_vec(&self.config))
            .with_header("anthropic-beta", beta)
            .with_header("content-type", "application/json")
            .with_header("idempotency-key", Uuid::new_v4().simple().to_string())
            .with_body(serde_json::to_vec(&Value::Object(body))?);
        let resp = self.transport.send_buffered(req, Some(deadline)).await?;
        if !resp.status.is_success() {
            let snippet = self
                .recorder
                .scrubber()
                .scrub_str(&String::from_utf8_lossy(&resp.body));
            return Err(io::Error::other(format!(
                "MA session creation failed (HTTP {}): {}",
                resp.status.as_u16(),
                snippet.chars().take(512).collect::<String>()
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
            })?;
        self.remote_session_id = Some(created_id.to_owned());

        Ok(SessionInfo {
            session_id: self.session_id.clone(),
            remote_session_id: self.remote_session_id.clone(),
            protocol: PROTOCOL_ID.to_owned(),
        })
    }
}

impl HttpSession for MaInfraSession {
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
            let (beta, poll_interval_ms, max_poll_interval_ms) = match &self.config.protocol {
                ProtocolConfig::VolcengineMaInfra {
                    beta_header,
                    poll_interval_ms,
                    max_poll_interval_ms,
                    ..
                } => (beta_header.clone(), *poll_interval_ms, *max_poll_interval_ms),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "expected volcengine_ma_infra protocol",
                    ));
                }
            };
            let remote_sid = self.remote_session_id.clone().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "MA session must be opened before sending turns",
                )
            })?;

            let scope = Scope {
                session_id: self.session_id.clone(),
                task_id: new_task_id(),
            };
            emit_task_started(&self.recorder, &scope, &prompt, Some(&remote_sid)).await?;

            let req_id = self.recorder.next_request_id();
            let started_ns = now_unix_ns();
            let steps = Arc::new(StepTracker::new(req_id));
            let step_id = steps.default_step();
            let mut observer = Observer::manual(
                Some(scope.clone()),
                self.tracker.clone(),
                PROTOCOL_ID,
                StepKind::Agent,
                steps,
            );
            let mut summary = TurnSummaryBuilder::new(&scope.session_id, &scope.task_id);

            let submit_body = json!({
                "events": [{
                    "type": "user.message",
                    "content": [{"type": "text", "text": prompt}]
                }]
            });
            let req_events = observer.observe_events(
                vec![ModelEvent::Request {
                    model: None,
                    stream: Some(false),
                    parallel_tool_calls: None,
                    generate: None,
                    body: submit_body.clone(),
                }],
                Some(&step_id),
            );
            record_and_summarize(&self.recorder, &mut summary, req_events, req_id, started_ns)
                .await?;

            let deadline = Instant::now() + self.config.turn_timeout();
            let sid_enc = percent_encode_component(&remote_sid);
            let submit_uri = self
                .config
                .join_url(&format!("/v1/sessions/{sid_enc}/events"))?;
            let submit_req = HttpRequest::new(Method::POST, submit_uri)
                .with_headers(static_headers_vec(&self.config))
                .with_header("anthropic-beta", beta.clone())
                .with_header("content-type", "application/json")
                .with_body(serde_json::to_vec(&submit_body)?);

            match self
                .transport
                .send_buffered(submit_req, Some(deadline))
                .await
            {
                Ok(resp) if resp.status.is_success() => {}
                Ok(resp) => {
                    let snippet = self
                        .recorder
                        .scrubber()
                        .scrub_str(&String::from_utf8_lossy(&resp.body));
                    let msg = format!(
                        "MA event submission failed (HTTP {}): {}",
                        resp.status.as_u16(),
                        snippet.chars().take(512).collect::<String>()
                    );
                    let fail = observer.observe_events(
                        vec![
                            ModelEvent::CaptureError {
                                response_id: None,
                                error: msg.clone(),
                                status_code: Some(resp.status.as_u16()),
                            },
                            ModelEvent::Complete {
                                response_id: None,
                                status: ModelStatus::Failed,
                                usage: None,
                                error: Some(msg.clone()),
                                status_code: Some(resp.status.as_u16()),
                                detail: None,
                            },
                        ],
                        Some(&step_id),
                    );
                    record_and_summarize(&self.recorder, &mut summary, fail, req_id, started_ns)
                        .await?;
                    let result = summary.finish(None);
                    self.last_error = result.error.clone();
                    emit_task_finished(&self.recorder, &scope, result.status, result.error.as_deref())
                        .await?;
                    return Ok(result);
                }
                Err(error) => {
                    let msg = self.recorder.scrubber().scrub_str(&error.to_string());
                    let fail = observer.observe_events(
                        vec![
                            ModelEvent::CaptureError {
                                response_id: None,
                                error: msg.clone(),
                                status_code: None,
                            },
                            ModelEvent::Complete {
                                response_id: None,
                                status: ModelStatus::Failed,
                                usage: None,
                                error: Some(msg.clone()),
                                status_code: None,
                                detail: None,
                            },
                        ],
                        Some(&step_id),
                    );
                    record_and_summarize(&self.recorder, &mut summary, fail, req_id, started_ns)
                        .await?;
                    let result = summary.finish(Some(&msg));
                    self.last_error = result.error.clone();
                    emit_task_finished(&self.recorder, &scope, result.status, result.error.as_deref())
                        .await?;
                    return Ok(result);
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

            let base_backoff = Duration::from_millis(poll_interval_ms);
            let max_backoff = Duration::from_millis(max_poll_interval_ms);
            let mut current_backoff = base_backoff;

            while !terminal_done && Instant::now() < deadline {
                let mut saw_progress = false;
                let mut transient_failure = false;

                loop {
                    let poll_uri = self.build_events_url(&remote_sid, self.after_id.as_deref())?;
                    let poll_req = HttpRequest::new(Method::GET, poll_uri)
                        .with_headers(static_headers_vec(&self.config))
                        .with_header("anthropic-beta", beta.clone());
                    let resp = match self.transport.send_buffered(poll_req, Some(deadline)).await {
                        Ok(resp) => resp,
                        Err(error) => {
                            last_transient_err =
                                Some(self.recorder.scrubber().scrub_str(&error.to_string()));
                            transient_failure = true;
                            break;
                        }
                    };

                    if resp.status.is_client_error() {
                        let snippet = self
                            .recorder
                            .scrubber()
                            .scrub_str(&String::from_utf8_lossy(&resp.body));
                        let msg = format!(
                            "MA event poll failed (HTTP {}): {}",
                            resp.status.as_u16(),
                            snippet.chars().take(512).collect::<String>()
                        );
                        let fail = observer.observe_events(
                            vec![
                                ModelEvent::CaptureError {
                                    response_id: None,
                                    error: msg.clone(),
                                    status_code: Some(resp.status.as_u16()),
                                },
                                ModelEvent::Complete {
                                    response_id: None,
                                    status: ModelStatus::Failed,
                                    usage: usage.into_usage(),
                                    error: Some(msg),
                                    status_code: Some(resp.status.as_u16()),
                                    detail: None,
                                },
                            ],
                            Some(&step_id),
                        );
                        record_and_summarize(
                            &self.recorder,
                            &mut summary,
                            fail,
                            req_id,
                            started_ns,
                        )
                        .await?;
                        terminal_done = true;
                        break;
                    }

                    if !resp.status.is_success() {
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
                            last_transient_err =
                                Some("MA event poll returned invalid JSON".to_owned());
                            transient_failure = true;
                            break;
                        }
                    };
                    let items = page
                        .get("data")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();

                    // Preserve prior non-empty cursor whenever a poll returns empty `data: []`.
                    let next_cursor = extract_page_cursor(&page, &items);
                    let cursor_advanced = match next_cursor {
                        Some(cursor) if self.after_id.as_deref() != Some(cursor.as_str()) => {
                            self.after_id = Some(cursor);
                            true
                        }
                        _ => false,
                    };

                    let mut batch = Vec::new();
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
                            batch.push(ModelEvent::Started {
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
                                        .unwrap_or_else(|| format!("{step_id}-think-{item_seq}"));
                                    batch.push(ModelEvent::Reasoning {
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
                                        // Only fall back to the event's own `id` when `tool_use_id`
                                        // was not explicitly sent as empty.
                                        if item.get("tool_use_id").is_none()
                                            && item.get("call_id").is_none()
                                        {
                                            non_empty_str(item.get("id"))
                                        } else {
                                            None
                                        }
                                    });
                                let call_id = explicit_id
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| {
                                        tool_seq += 1;
                                        format!("{step_id}-tool-{tool_seq}")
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
                                batch.push(ModelEvent::ToolStarted {
                                    response_id: None,
                                    external_call_id: Some(call_id.clone()),
                                    item_id: Some(call_id.clone()),
                                    name: name.clone(),
                                    tool_type: "function_call".to_owned(),
                                    execution: ToolExecution::ProviderOrNative,
                                    visibility: ToolVisibility::ModelOutput,
                                });
                                batch.push(ModelEvent::ToolCall {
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
                                // Never treat the tool_result event's own `.id` as the tool call ID.
                                // When explicit ID is absent, pair FIFO with open unnamed calls and
                                // never reuse an already-returned tool ID.
                                let call_id = if let Some(explicit) =
                                    non_empty_str(item.get("tool_use_id"))
                                        .or_else(|| non_empty_str(item.get("call_id")))
                                {
                                    if let Some(pos) =
                                        open_tools.iter().position(|id| id == explicit)
                                    {
                                        open_tools.remove(pos);
                                    }
                                    explicit.to_owned()
                                } else if let Some(open_id) = open_tools.pop_front() {
                                    open_id
                                } else {
                                    tool_seq += 1;
                                    format!("{step_id}-tool-{tool_seq}")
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
                                batch.push(ModelEvent::ToolResult {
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
                                    .unwrap_or_else(|| format!("{step_id}-msg-{item_seq}"));
                                batch.push(ModelEvent::Message {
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
                                batch.push(ModelEvent::CaptureError {
                                    response_id: None,
                                    error: err_msg.clone(),
                                    status_code: None,
                                });
                                batch.push(ModelEvent::Complete {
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
                                batch.push(ModelEvent::Complete {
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

                    if !batch.is_empty() {
                        let bound = observer.observe_events(batch, Some(&step_id));
                        record_and_summarize(
                            &self.recorder,
                            &mut summary,
                            bound,
                            req_id,
                            started_ns,
                        )
                        .await?;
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
                let wait = current_backoff.min(deadline.saturating_duration_since(now));
                sleep(wait).await;
                if !saw_progress || transient_failure {
                    current_backoff = (current_backoff.saturating_mul(2)).min(max_backoff);
                }
            }

            if !terminal_done {
                let err_msg = last_transient_err
                    .map(|e| format!("timed out waiting for MA session idle (last error: {e})"))
                    .unwrap_or_else(|| "timed out waiting for MA session idle".to_owned());
                let timeout_events = observer.observe_events(
                    vec![
                        ModelEvent::CaptureError {
                            response_id: None,
                            error: err_msg.clone(),
                            status_code: None,
                        },
                        ModelEvent::Complete {
                            response_id: None,
                            status: ModelStatus::Incomplete,
                            usage: usage.into_usage(),
                            error: Some(err_msg),
                            status_code: None,
                            detail: None,
                        },
                    ],
                    Some(&step_id),
                );
                record_and_summarize(
                    &self.recorder,
                    &mut summary,
                    timeout_events,
                    req_id,
                    started_ns,
                )
                .await?;
            }

            let result = summary.finish(None);
            if result.status != TaskStatus::Completed
                && let Some(err) = &result.error
            {
                self.last_error = Some(err.clone());
            }
            emit_task_finished(&self.recorder, &scope, result.status, result.error.as_deref())
                .await?;
            Ok(result)
        })
    }

    fn close(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move {
            let (archive_on_close, beta) = match &self.config.protocol {
                ProtocolConfig::VolcengineMaInfra {
                    archive_on_close,
                    beta_header,
                    ..
                } => (*archive_on_close, beta_header.clone()),
                _ => (false, String::new()),
            };
            if archive_on_close && let Some(sid) = self.remote_session_id.as_deref() {
                let sid_enc = percent_encode_component(sid);
                if let Ok(uri) = self
                    .config
                    .join_url(&format!("/v1/sessions/{sid_enc}/archive"))
                {
                    let req = HttpRequest::new(Method::POST, uri)
                        .with_headers(static_headers_vec(&self.config))
                        .with_header("anthropic-beta", beta)
                        .with_header("content-type", "application/json");
                    let deadline = Instant::now() + self.config.request_timeout();
                    let _ = self.transport.send_buffered(req, Some(deadline)).await;
                }
            }
            self.recorder.finish(self.last_error.as_deref()).await
        })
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
    use crate::{config::ResolvedAuth, drivers::create_session, redact::SecretScrubber};
    use agenttomo_core::storage::{COLLECTION_STATUS_FILE, EVENTS_FILE};
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };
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
    async fn ma_infra_handles_pagination_empty_poll_502_retry_missing_tool_id_turn2_cursor_and_archive()
    {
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
                        .contains("anthropic-beta: managed-agents-2026-04-01"),
                    "missing anthropic-beta header: {head}"
                );
                if first_line.starts_with("POST /v1/sessions ") {
                    assert!(head.to_ascii_lowercase().contains("idempotency-key:"));
                    assert_eq!(body["agent"], "agt_1");
                    assert_eq!(body["environment_id"], "env_1");
                    write_json(&mut sock, "200 OK", &json!({"id": "ses_ma_1"})).await;
                } else if first_line.starts_with("POST /v1/sessions/ses_ma_1/events ") {
                    write_json(&mut sock, "200 OK", &json!({"ok": true})).await;
                } else if first_line.starts_with("GET /v1/sessions/ses_ma_1/events?") {
                    let step = poll_step_srv.fetch_add(1, Ordering::SeqCst);
                    match step {
                        // Poll 0: Page 1 (has_more=true) with thinking + TWO parallel unnamed tool calls
                        0 => {
                            assert!(!first_line.contains("after_id="));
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
                        // Poll 1: Page 2 (has_more=false) with TWO unnamed tool results paired FIFO
                        1 => {
                            assert!(first_line.contains("after_id=ev_2b"), "{first_line}");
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
                        // Poll 2: Empty `data: []` -> must preserve after_id=ev_3b!
                        2 => {
                            assert!(first_line.contains("after_id=ev_3b"), "{first_line}");
                            write_json(
                                &mut sock,
                                "200 OK",
                                &json!({"data": [], "has_more": false}),
                            )
                            .await;
                        }
                        // Poll 3: Transient 502 -> must preserve after_id=ev_3b and retry!
                        3 => {
                            assert!(first_line.contains("after_id=ev_3b"), "{first_line}");
                            write_json(&mut sock, "502 Bad Gateway", &json!({"error": "retry"})).await;
                        }
                        // Poll 4: Message + usage + idle (still after_id=ev_3b!)
                        4 => {
                            assert!(first_line.contains("after_id=ev_3b"), "{first_line}");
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
                        // Poll 5 (Turn 2): MUST pass after_id=ev_5 and never replay turn 1!
                        5 => {
                            assert!(first_line.contains("after_id=ev_5"), "{first_line}");
                            write_json(
                                &mut sock,
                                "200 OK",
                                &json!({
                                    "data": [
                                        {"id": "ev_6", "type": "agent.message", "content": "Turn 2 answer"},
                                        {"id": "ev_7", "type": "session.status_idle"}
                                    ],
                                    "has_more": false,
                                    "last_id": "ev_7"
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

        let dir = TempDir::new("agenttomo-http-ma-infra");
        let cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{addr}"),
            "protocol": {
                "kind": "volcengine_ma_infra",
                "agent_id": "agt_1",
                "environment_id": "env_1",
                "poll_interval_ms": 10,
                "max_poll_interval_ms": 20,
                "archive_on_close": true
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
        assert_eq!(info.remote_session_id.as_deref(), Some("ses_ma_1"));

        let t1 = session.send_turn("check env").await.unwrap();
        assert_eq!(t1.session_id, info.session_id);
        assert!(agenttomo_core::session::valid_session(&t1.task_id));
        assert_ne!(t1.session_id, t1.task_id);
        let t1_step = t1.step_id.as_deref().unwrap();
        assert!(t1_step.starts_with("step-"));
        assert_ne!(t1_step, t1.task_id);
        assert!(t1.response_id.is_none());
        assert_eq!(t1.status, TaskStatus::Completed);
        assert_eq!(t1.final_text.as_deref(), Some("Turn 1 answer"));
        assert_eq!(t1.reasoning, vec!["checking env"]);
        assert_eq!(t1.tool_calls.len(), 2);
        assert_eq!(t1.tool_calls[0].tool_call_id, "tool-1");
        assert_eq!(t1.tool_calls[0].name, "Shell");
        assert_eq!(t1.tool_calls[0].output, Some(json!({"stdout": "uid=1000"})));
        assert_eq!(t1.tool_calls[1].tool_call_id, "tool-2");
        assert_eq!(t1.tool_calls[1].name, "ReadFile");
        assert_eq!(t1.tool_calls[1].output, Some(json!({"text": "Ubuntu"})));
        assert_eq!(t1.usage, Usage::from_counts(Some(11), Some(7), Some(18)));

        let t2 = session.send_turn("follow up").await.unwrap();
        assert_eq!(t2.session_id, info.session_id);
        assert_ne!(t2.task_id, t1.task_id);
        assert_ne!(t2.step_id, t1.step_id);
        assert_eq!(t2.status, TaskStatus::Completed);
        assert_eq!(t2.final_text.as_deref(), Some("Turn 2 answer"));
        assert!(t2.tool_calls.is_empty(), "turn 1 tools must not replay on turn 2");

        session.close().await.unwrap();
        server.await.unwrap();
        assert!(archived.load(Ordering::SeqCst));

        let events: Vec<Value> = std::fs::read_to_string(dir.0.join(EVENTS_FILE))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let call = events
            .iter()
            .find(|e| e["kind"] == "agent.tool.call")
            .unwrap();
        let result = events
            .iter()
            .find(|e| e["kind"] == "agent.tool.result")
            .unwrap();
        assert_eq!(call["data"]["tool_call_id"], "tool-1");
        assert_eq!(result["data"]["tool_call_id"], "tool-1");

        let status: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.0.join(COLLECTION_STATUS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(status["state"], "complete");
    }

    #[tokio::test]
    async fn ma_infra_baseline_session_reuse_skips_history_and_fails_immediately_on_4xx_poll() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_srv = polls.clone();

        let server = tokio::spawn(async move {
            // 1) Baseline GET on open()
            let (mut s1, _) = listener.accept().await.unwrap();
            let (line1, _, _) = read_http(&mut s1).await;
            assert!(line1.starts_with("GET /v1/sessions/ses_existing/events?limit=100&order=asc "));
            write_json(
                &mut s1,
                "200 OK",
                &json!({
                    "data": [{"id": "old_1", "type": "agent.message", "content": "old"}],
                    "has_more": false,
                    "last_id": "old_1"
                }),
            )
            .await;

            // 2) Submit user turn
            let (mut s2, _) = listener.accept().await.unwrap();
            let (line2, _, _) = read_http(&mut s2).await;
            assert!(line2.starts_with("POST /v1/sessions/ses_existing/events "));
            write_json(&mut s2, "200 OK", &json!({"ok": true})).await;

            // 3) Poll returns 403 -> MUST fail immediately without retrying!
            let (mut s3, _) = listener.accept().await.unwrap();
            let (line3, _, _) = read_http(&mut s3).await;
            assert!(line3.contains("after_id=old_1"), "{line3}");
            polls_srv.fetch_add(1, Ordering::SeqCst);
            write_json(&mut s3, "403 Forbidden", &json!({"error": "denied"})).await;
        });

        let dir = TempDir::new("agenttomo-http-ma-4xx");
        let cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{addr}"),
            "protocol": {
                "kind": "volcengine_ma_infra",
                "session_id": "ses_existing",
                "poll_interval_ms": 10,
                "max_poll_interval_ms": 20,
                "archive_on_close": false
            }
        }))
        .unwrap();
        let recorder = Arc::new(
            RunRecorder::create(&dir.0, SecretScrubber::default())
                .await
                .unwrap(),
        );
        let mut session = create_session(cfg, ResolvedAuth::default(), recorder, None).unwrap();
        session.open().await.unwrap();
        let turn = session.send_turn("hi").await.unwrap();
        assert_eq!(turn.status, TaskStatus::Failed);
        assert!(turn.error.as_deref().unwrap().contains("403"));
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        session.close().await.unwrap();
        server.await.unwrap();
    }
}
