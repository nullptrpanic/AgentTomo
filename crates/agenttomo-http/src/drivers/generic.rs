//! Pure declarative `generic_http` driver (`json` and `sse` modes with optional
//! `session.create` / `session.close`, safe JSON `Value` template interpolation,
//! RFC 3986 path percent-encoding, and read-only selectors — zero embedded scripts).
use crate::{
    config::{
        GenericHttpConfig, GenericMode, GenericResponseMapping, ProtocolConfig, TargetConfig,
    },
    drivers::{static_headers_vec, validate_captured_header_value},
    recorder::RunRecorder,
    selector::{
        TemplateContext, interpolate_header, interpolate_json, interpolate_path, select_bool,
        select_text, select_u64, select_values,
    },
    session::{
        BoxFuture, HttpSession, SessionInfo, TurnSummary, TurnSummaryBuilder, emit_task_finished,
        emit_task_started, record_and_summarize,
    },
    transport::{BufferedResponse, HttpRequest, HttpTransport, SseReadStep, SseResponse},
};
use agenttomo_core::{
    observer::{MemoryToolTracker, Observer, StepTracker, now_unix_ns},
    protocol::{
        MAX_CONTENT, MessageKind, ModelEvent, ModelStatus, ToolExecution, ToolVisibility, Usage,
    },
    session::{new_session_id, new_task_id},
    trajectory::{Scope, TaskStatus},
};
use http::Method;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io, sync::Arc};
use tokio::time::Instant;

pub const PROTOCOL_ID: &str = "generic.http";
const MAX_SSE_PARSE_ERRORS: usize = 3;

pub struct GenericHttpSession {
    config: TargetConfig,
    transport: HttpTransport,
    recorder: Arc<RunRecorder>,
    tracker: Arc<MemoryToolTracker>,
    session_id: String,
    remote_session_id: Option<String>,
    session_opened: bool,
    ctx: TemplateContext,
    last_error: Option<String>,
}

impl GenericHttpSession {
    pub fn new(config: TargetConfig, transport: HttpTransport, recorder: Arc<RunRecorder>) -> Self {
        let ctx = TemplateContext {
            vars: config.vars.clone(),
            ..Default::default()
        };
        Self {
            config,
            transport,
            recorder,
            tracker: Arc::new(MemoryToolTracker::default()),
            session_id: new_session_id(),
            remote_session_id: None,
            session_opened: false,
            ctx,
            last_error: None,
        }
    }

    fn generic_cfg(&self) -> io::Result<GenericHttpConfig> {
        match &self.config.protocol {
            ProtocolConfig::GenericHttp(cfg) => Ok((**cfg).clone()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected generic_http protocol",
            )),
        }
    }

    fn render_request(
        &self,
        method: &str,
        path_template: &str,
        headers_template: &BTreeMap<String, String>,
        body_template: Option<&Value>,
        default_accept: Option<&str>,
    ) -> io::Result<(HttpRequest, Value)> {
        let parsed_method: Method = method.to_ascii_uppercase().parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported HTTP method `{method}`"),
            )
        })?;
        let path = interpolate_path(path_template, &self.ctx);
        let uri = self.config.join_url(&path)?;

        let mut headers = static_headers_vec(&self.config);
        let mut has_content_type = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        let mut has_accept = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("accept"));
        for (name, tmpl) in headers_template {
            let rendered = interpolate_header(tmpl, &self.ctx)?;
            if name.eq_ignore_ascii_case("content-type") {
                has_content_type = true;
            }
            if name.eq_ignore_ascii_case("accept") {
                has_accept = true;
            }
            headers.push((name.clone(), rendered));
        }

        let (body_value, body_bytes) = if let Some(tmpl) = body_template {
            let rendered = interpolate_json(tmpl, &self.ctx);
            let bytes = serde_json::to_vec(&rendered)?;
            (rendered, bytes)
        } else {
            (Value::Null, Vec::new())
        };

        if !body_bytes.is_empty() && !has_content_type {
            headers.push(("content-type".to_owned(), "application/json".to_owned()));
        }
        if let Some(accept) = default_accept
            && !has_accept
        {
            headers.push(("accept".to_owned(), accept.to_owned()));
        }

        let req = HttpRequest::new(parsed_method, uri)
            .with_headers(headers)
            .with_body(body_bytes);
        Ok((req, body_value))
    }

    async fn open_inner(&mut self) -> io::Result<SessionInfo> {
        let generic = self.generic_cfg()?;
        if let Some(session_cfg) = generic.session
            && let Some(create) = session_cfg.create
        {
            let (req, _) = self.render_request(
                &create.method,
                &create.path,
                &create.headers,
                create.body.as_ref(),
                Some("application/json"),
            )?;
            let deadline = Instant::now() + self.config.request_timeout();
            let resp = self.transport.send_buffered(req, Some(deadline)).await?;
            if !resp.status.is_success() {
                let snippet = self
                    .recorder
                    .scrubber()
                    .scrub_str(&String::from_utf8_lossy(&resp.body));
                return Err(io::Error::other(format!(
                    "generic_http session.create failed (HTTP {}): {}",
                    resp.status.as_u16(),
                    snippet.chars().take(512).collect::<String>()
                )));
            }

            for header_name in &create.capture_headers {
                if let Some(raw) = resp.headers.get(header_name.as_str()) {
                    let text = raw.to_str().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("captured header `{header_name}` is not valid UTF-8"),
                        )
                    })?;
                    let validated = validate_captured_header_value(header_name, text)?;
                    self.ctx
                        .vars
                        .insert(header_name.to_ascii_lowercase(), validated.clone());
                    self.ctx.vars.insert(header_name.clone(), validated);
                }
            }

            if let Some(sel) = create.session_id_selector.as_deref() {
                let body: Value = serde_json::from_slice(&resp.body).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "generic_http session.create response is not valid JSON",
                    )
                })?;
                let sid = select_scalar_string(&body, sel).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "generic_http session.create response did not match session_id_selector `{sel}`"
                        ),
                    )
                })?;
                self.ctx.session_id = Some(sid.clone());
                self.remote_session_id = Some(sid);
            }
        }

        self.session_opened = true;
        Ok(SessionInfo {
            session_id: self.session_id.clone(),
            remote_session_id: self.remote_session_id.clone(),
            protocol: PROTOCOL_ID.to_owned(),
        })
    }
}

impl HttpSession for GenericHttpSession {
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
            let generic = self.generic_cfg()?;
            let scope = Scope {
                session_id: self.session_id.clone(),
                task_id: new_task_id(),
            };
            self.ctx.prompt = Some(prompt.clone());
            self.ctx.turn_id = Some(scope.task_id.clone());

            emit_task_started(
                &self.recorder,
                &scope,
                &prompt,
                self.remote_session_id.as_deref(),
            )
            .await?;

            let req_id = self.recorder.next_request_id();
            let started_ns = now_unix_ns();
            let steps = Arc::new(StepTracker::new(req_id));
            let step_id = steps.default_step();
            let mut observer = Observer::manual(
                Some(scope.clone()),
                self.tracker.clone(),
                PROTOCOL_ID,
                generic.step_kind,
                steps,
            );
            let mut summary = TurnSummaryBuilder::new(&scope.session_id, &scope.task_id);

            let default_accept = match generic.mode {
                GenericMode::Json => Some("application/json"),
                GenericMode::Sse => Some("text/event-stream"),
            };
            let (request, body_value) = match self.render_request(
                &generic.request.method,
                &generic.request.path,
                &generic.request.headers,
                generic.request.body.as_ref(),
                default_accept,
            ) {
                Ok(pair) => pair,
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
            };

            let req_events = observer.observe_events(
                vec![ModelEvent::Request {
                    model: None,
                    stream: Some(generic.mode == GenericMode::Sse),
                    parallel_tool_calls: None,
                    generate: None,
                    body: body_value,
                }],
                Some(&step_id),
            );
            record_and_summarize(&self.recorder, &mut summary, req_events, req_id, started_ns)
                .await?;

            let deadline = Instant::now() + self.config.turn_timeout();
            let mut transport_err: Option<String> = None;

            match generic.mode {
                GenericMode::Json => {
                    match self.transport.send_buffered(request, Some(deadline)).await {
                        Ok(resp) => {
                            let events = decode_json_response(
                                &resp,
                                &generic.response,
                                &step_id,
                                self.recorder.scrubber(),
                            );
                            let bound = observer.observe_events(events, Some(&step_id));
                            record_and_summarize(
                                &self.recorder,
                                &mut summary,
                                bound,
                                req_id,
                                started_ns,
                            )
                            .await?;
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
                            record_and_summarize(
                                &self.recorder,
                                &mut summary,
                                fail,
                                req_id,
                                started_ns,
                            )
                            .await?;
                            transport_err = Some(msg);
                        }
                    }
                }
                GenericMode::Sse => match self.transport.open_sse(request, Some(deadline)).await {
                    Ok(SseResponse::Stream(mut stream)) => {
                        let status_code = stream.status().as_u16();
                        let mut sse_state = GenericSseState::new(&step_id, status_code);
                        let mut raw_batch = Vec::new();
                        let mut frame_events = Vec::new();
                        loop {
                            raw_batch.clear();
                            frame_events.clear();
                            match stream.next_batch(&mut raw_batch).await {
                                SseReadStep::Events => {
                                    for ev in &raw_batch {
                                        let clean_data =
                                            self.recorder.scrubber().scrub_json_or_str(&ev.data);
                                        sse_state.on_frame(
                                            &clean_data,
                                            &generic.response,
                                            &mut frame_events,
                                        );
                                    }
                                    if !frame_events.is_empty() {
                                        let bound = observer.observe_events(
                                            std::mem::take(&mut frame_events),
                                            Some(&step_id),
                                        );
                                        record_and_summarize(
                                            &self.recorder,
                                            &mut summary,
                                            bound,
                                            req_id,
                                            started_ns,
                                        )
                                        .await?;
                                    }
                                    if sse_state.finalized {
                                        break;
                                    }
                                }
                                SseReadStep::Complete => {
                                    sse_state.finish_complete(&mut frame_events);
                                    if !frame_events.is_empty() {
                                        let bound = observer.observe_events(
                                            std::mem::take(&mut frame_events),
                                            Some(&step_id),
                                        );
                                        record_and_summarize(
                                            &self.recorder,
                                            &mut summary,
                                            bound,
                                            req_id,
                                            started_ns,
                                        )
                                        .await?;
                                    }
                                    break;
                                }
                                SseReadStep::Interrupted(error) => {
                                    for ev in &raw_batch {
                                        let clean_data =
                                            self.recorder.scrubber().scrub_json_or_str(&ev.data);
                                        sse_state.on_frame(
                                            &clean_data,
                                            &generic.response,
                                            &mut frame_events,
                                        );
                                    }
                                    if !sse_state.finalized {
                                        let scrubbed = self.recorder.scrubber().scrub_str(&error);
                                        sse_state.finish_interrupted(
                                            scrubbed.clone(),
                                            &mut frame_events,
                                        );
                                        transport_err = Some(scrubbed);
                                    }
                                    if !frame_events.is_empty() {
                                        let bound = observer.observe_events(
                                            std::mem::take(&mut frame_events),
                                            Some(&step_id),
                                        );
                                        record_and_summarize(
                                            &self.recorder,
                                            &mut summary,
                                            bound,
                                            req_id,
                                            started_ns,
                                        )
                                        .await?;
                                    }
                                    break;
                                }
                            }
                        }
                    }
                    Ok(SseResponse::Buffered(resp)) | Ok(SseResponse::HttpError(resp)) => {
                        let events = decode_json_response(
                            &resp,
                            &generic.response,
                            &step_id,
                            self.recorder.scrubber(),
                        );
                        let bound = observer.observe_events(events, Some(&step_id));
                        record_and_summarize(
                            &self.recorder,
                            &mut summary,
                            bound,
                            req_id,
                            started_ns,
                        )
                        .await?;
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
                        record_and_summarize(
                            &self.recorder,
                            &mut summary,
                            fail,
                            req_id,
                            started_ns,
                        )
                        .await?;
                        transport_err = Some(msg);
                    }
                },
            }

            let result = summary.finish(transport_err.as_deref());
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
            if self.session_opened
                && let Ok(generic) = self.generic_cfg()
                && let Some(session_cfg) = generic.session
                && let Some(close_cfg) = session_cfg.close
                && let Ok((req, _)) = self.render_request(
                    &close_cfg.method,
                    &close_cfg.path,
                    &close_cfg.headers,
                    close_cfg.body.as_ref(),
                    None,
                )
            {
                let deadline = Instant::now() + self.config.request_timeout();
                let _ = self.transport.send_buffered(req, Some(deadline)).await;
            }
            self.recorder.finish(self.last_error.as_deref()).await
        })
    }
}

struct GenericSseState {
    step_id: String,
    status_code: u16,
    msg_item_id: String,
    started: bool,
    finalized: bool,
    saw_final_message: bool,
    accumulated_delta: String,
    delta_capped: bool,
    parse_errors: usize,
    last_parse_error: Option<String>,
    tool_seq: u64,
    reasoning_seq: u64,
    last_usage: Option<Usage>,
}

impl GenericSseState {
    fn new(step_id: &str, status_code: u16) -> Self {
        Self {
            step_id: step_id.to_owned(),
            status_code,
            msg_item_id: format!("{step_id}-msg-1"),
            started: false,
            finalized: false,
            saw_final_message: false,
            accumulated_delta: String::new(),
            delta_capped: false,
            parse_errors: 0,
            last_parse_error: None,
            tool_seq: 0,
            reasoning_seq: 0,
            last_usage: None,
        }
    }

    fn on_frame(
        &mut self,
        raw_data: &str,
        mapping: &GenericResponseMapping,
        out: &mut Vec<ModelEvent>,
    ) {
        if self.finalized {
            return;
        }
        let trimmed = raw_data.trim();
        if trimmed.is_empty() {
            return;
        }
        if !mapping.done_sentinel.is_empty() && trimmed == mapping.done_sentinel {
            self.finish_complete(out);
            return;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            self.parse_errors += 1;
            let msg = "generic_http SSE frame is not valid JSON".to_owned();
            self.last_parse_error = Some(msg.clone());
            out.push(ModelEvent::CaptureError {
                response_id: None,
                error: msg.clone(),
                status_code: Some(self.status_code),
            });
            if self.parse_errors >= MAX_SSE_PARSE_ERRORS {
                self.finalized = true;
                out.push(ModelEvent::Complete {
                    response_id: None,
                    status: ModelStatus::Failed,
                    usage: self.last_usage.clone(),
                    error: Some(msg),
                    status_code: Some(self.status_code),
                    detail: None,
                });
            }
            return;
        };

        if !self.started {
            self.started = true;
            out.push(ModelEvent::Started {
                response_id: None,
                model: None,
                status: Some("in_progress".to_owned()),
                status_code: Some(self.status_code),
                detail: None,
            });
        }

        if let Some(err_sel) = mapping.error_selector.as_deref()
            && let Some(err_msg) = select_error_string(&value, err_sel)
        {
            self.finalized = true;
            out.push(ModelEvent::CaptureError {
                response_id: None,
                error: err_msg.clone(),
                status_code: Some(self.status_code),
            });
            out.push(ModelEvent::Complete {
                response_id: None,
                status: ModelStatus::Failed,
                usage: self.last_usage.clone(),
                error: Some(err_msg),
                status_code: Some(self.status_code),
                detail: Some(value),
            });
            return;
        }

        if let Some(usage) = extract_usage(&value, mapping) {
            self.last_usage = Some(usage);
        }

        if let Some(sel) = mapping.reasoning_selector.as_deref()
            && let Some(text) = select_text(&value, sel)
        {
            self.reasoning_seq += 1;
            out.push(ModelEvent::Reasoning {
                response_id: None,
                item_id: format!("{}-reason-{}", self.step_id, self.reasoning_seq),
                text,
            });
        }

        extract_tools(&value, mapping, &self.step_id, &mut self.tool_seq, out);

        let is_partial = mapping
            .partial_selector
            .as_deref()
            .and_then(|sel| select_bool(&value, sel));

        let mut emitted_delta = false;
        if let Some(sel) = mapping.delta_selector.as_deref()
            && is_partial != Some(false)
            && let Some(delta) = select_text(&value, sel)
        {
            self.push_delta(&delta, out);
            emitted_delta = true;
        }

        if let Some(sel) = mapping.text_selector.as_deref()
            && let Some(text) = select_text(&value, sel)
        {
            if is_partial == Some(true) {
                if !emitted_delta {
                    self.push_delta(&text, out);
                }
            } else {
                self.saw_final_message = true;
                out.push(ModelEvent::Message {
                    response_id: None,
                    item_id: self.msg_item_id.clone(),
                    role: Some("assistant".to_owned()),
                    message_kind: MessageKind::Final,
                    phase: None,
                    finish_reason: None,
                    text,
                });
            }
        }
    }

    fn push_delta(&mut self, delta: &str, out: &mut Vec<ModelEvent>) {
        if self.delta_capped {
            return;
        }
        if delta.len() > MAX_CONTENT.saturating_sub(self.accumulated_delta.len()) {
            self.delta_capped = true;
            out.push(ModelEvent::CaptureError {
                response_id: None,
                error: "generic_http accumulated SSE text exceeded 32 MiB limit".to_owned(),
                status_code: Some(self.status_code),
            });
            return;
        }
        self.accumulated_delta.push_str(delta);
        out.push(ModelEvent::MessageDelta {
            response_id: None,
            item_id: self.msg_item_id.clone(),
            role: Some("assistant".to_owned()),
            delta: delta.to_owned(),
            delta_truncated: false,
        });
    }

    fn finish_complete(&mut self, out: &mut Vec<ModelEvent>) {
        if self.finalized {
            return;
        }
        self.finalized = true;
        if !self.started {
            let err = self
                .last_parse_error
                .clone()
                .unwrap_or_else(|| "generic_http SSE stream ended without valid events".to_owned());
            out.push(ModelEvent::Complete {
                response_id: None,
                status: ModelStatus::Failed,
                usage: self.last_usage.clone(),
                error: Some(err),
                status_code: Some(self.status_code),
                detail: None,
            });
            return;
        }
        if !self.saw_final_message && !self.accumulated_delta.is_empty() {
            // Share the exact same `item_id` as the preceding `MessageDelta` events
            // so Playground closes the streaming bubble cleanly.
            out.push(ModelEvent::Message {
                response_id: None,
                item_id: self.msg_item_id.clone(),
                role: Some("assistant".to_owned()),
                message_kind: MessageKind::Final,
                phase: None,
                finish_reason: Some("stop".to_owned()),
                text: std::mem::take(&mut self.accumulated_delta),
            });
        }
        out.push(ModelEvent::Complete {
            response_id: None,
            status: ModelStatus::Completed,
            usage: self.last_usage.clone(),
            error: None,
            status_code: Some(self.status_code),
            detail: None,
        });
    }

    fn finish_interrupted(&mut self, error: String, out: &mut Vec<ModelEvent>) {
        if self.finalized {
            return;
        }
        self.finalized = true;
        out.push(ModelEvent::CaptureError {
            response_id: None,
            error: error.clone(),
            status_code: Some(self.status_code),
        });
        out.push(ModelEvent::Complete {
            response_id: None,
            status: ModelStatus::Incomplete,
            usage: self.last_usage.clone(),
            error: Some(error),
            status_code: Some(self.status_code),
            detail: None,
        });
    }
}

fn decode_json_response(
    resp: &BufferedResponse,
    mapping: &GenericResponseMapping,
    step_id: &str,
    scrubber: &crate::redact::SecretScrubber,
) -> Vec<ModelEvent> {
    let status_code = resp.status.as_u16();
    // Scrub raw bytes BEFORE JSON extraction or error truncation.
    let scrubbed_bytes = scrubber.scrub_bytes(&resp.body);
    let parsed: Option<Value> = serde_json::from_slice(&scrubbed_bytes).ok();

    if !resp.status.is_success() {
        let err_msg = parsed
            .as_ref()
            .and_then(|v| {
                mapping
                    .error_selector
                    .as_deref()
                    .and_then(|sel| select_error_string(v, sel))
            })
            .unwrap_or_else(|| {
                let raw = String::from_utf8_lossy(&scrubbed_bytes);
                format!(
                    "HTTP {status_code}: {}",
                    raw.chars().take(512).collect::<String>()
                )
            });
        return vec![
            ModelEvent::CaptureError {
                response_id: None,
                error: err_msg.clone(),
                status_code: Some(status_code),
            },
            ModelEvent::Complete {
                response_id: None,
                status: ModelStatus::Failed,
                usage: None,
                error: Some(err_msg),
                status_code: Some(status_code),
                detail: parsed,
            },
        ];
    }

    let Some(value) = parsed else {
        let msg = "generic_http expected JSON response body".to_owned();
        return vec![
            ModelEvent::CaptureError {
                response_id: None,
                error: msg.clone(),
                status_code: Some(status_code),
            },
            ModelEvent::Complete {
                response_id: None,
                status: ModelStatus::Failed,
                usage: None,
                error: Some(msg),
                status_code: Some(status_code),
                detail: None,
            },
        ];
    };

    if let Some(err_sel) = mapping.error_selector.as_deref()
        && let Some(err_msg) = select_error_string(&value, err_sel)
    {
        return vec![
            ModelEvent::CaptureError {
                response_id: None,
                error: err_msg.clone(),
                status_code: Some(status_code),
            },
            ModelEvent::Complete {
                response_id: None,
                status: ModelStatus::Failed,
                usage: extract_usage(&value, mapping),
                error: Some(err_msg),
                status_code: Some(status_code),
                detail: Some(value),
            },
        ];
    }

    let mut out = vec![ModelEvent::Started {
        response_id: None,
        model: None,
        status: Some("completed".to_owned()),
        status_code: Some(status_code),
        detail: None,
    }];

    if let Some(sel) = mapping.reasoning_selector.as_deref()
        && let Some(text) = select_text(&value, sel)
    {
        out.push(ModelEvent::Reasoning {
            response_id: None,
            item_id: format!("{step_id}-reason-1"),
            text,
        });
    }

    let mut tool_seq = 0;
    extract_tools(&value, mapping, step_id, &mut tool_seq, &mut out);

    if let Some(sel) = mapping.text_selector.as_deref()
        && let Some(text) = select_text(&value, sel)
    {
        out.push(ModelEvent::Message {
            response_id: None,
            item_id: format!("{step_id}-msg-1"),
            role: Some("assistant".to_owned()),
            message_kind: MessageKind::Final,
            phase: None,
            finish_reason: Some("stop".to_owned()),
            text,
        });
    }

    let usage = extract_usage(&value, mapping);
    out.push(ModelEvent::Complete {
        response_id: None,
        status: ModelStatus::Completed,
        usage,
        error: None,
        status_code: Some(status_code),
        detail: None,
    });
    out
}

fn extract_tools(
    root: &Value,
    mapping: &GenericResponseMapping,
    step_id: &str,
    tool_seq: &mut u64,
    out: &mut Vec<ModelEvent>,
) {
    if let Some(tc) = &mapping.tool_call_selector {
        for item in select_values(root, &tc.items) {
            let call_id = tc
                .id
                .as_deref()
                .and_then(|sel| select_scalar_string(item, sel))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    *tool_seq += 1;
                    format!("{step_id}-tool-{tool_seq}")
                });
            let name = tc
                .name
                .as_deref()
                .and_then(|sel| select_text(item, sel))
                .unwrap_or_else(|| "tool".to_owned());
            let arguments = tc
                .arguments
                .as_deref()
                .and_then(|sel| select_values(item, sel).into_iter().next().cloned())
                .unwrap_or_else(|| json!({}));
            out.push(ModelEvent::ToolStarted {
                response_id: None,
                external_call_id: Some(call_id.clone()),
                item_id: Some(call_id.clone()),
                name: name.clone(),
                tool_type: "function_call".to_owned(),
                execution: ToolExecution::ProviderOrNative,
                visibility: ToolVisibility::ModelOutput,
            });
            out.push(ModelEvent::ToolCall {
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
    }
    if let Some(tr) = &mapping.tool_result_selector {
        for item in select_values(root, &tr.items) {
            let call_id = tr
                .id
                .as_deref()
                .and_then(|sel| select_scalar_string(item, sel))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    *tool_seq += 1;
                    format!("{step_id}-tool-{tool_seq}")
                });
            let name = tr.name.as_deref().and_then(|sel| select_text(item, sel));
            let output = tr
                .output
                .as_deref()
                .and_then(|sel| select_values(item, sel).into_iter().next().cloned())
                .unwrap_or(Value::Null);
            out.push(ModelEvent::ToolResult {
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
    }
}

fn extract_usage(root: &Value, mapping: &GenericResponseMapping) -> Option<Usage> {
    let u = mapping.usage_selector.as_ref()?;
    let input = u.input_tokens.as_deref().and_then(|s| select_u64(root, s));
    let output = u.output_tokens.as_deref().and_then(|s| select_u64(root, s));
    let total = u.total_tokens.as_deref().and_then(|s| select_u64(root, s));
    Usage::from_counts(input, output, total)
}

fn select_scalar_string(root: &Value, selector: &str) -> Option<String> {
    for val in select_values(root, selector) {
        match val {
            Value::String(s) if !s.trim().is_empty() => return Some(s.clone()),
            Value::Number(n) => return Some(n.to_string()),
            _ => {}
        }
    }
    None
}

fn select_error_string(root: &Value, selector: &str) -> Option<String> {
    for val in select_values(root, selector) {
        match val {
            Value::Null | Value::Bool(false) => continue,
            Value::String(s) if !s.trim().is_empty() => return Some(s.clone()),
            Value::Object(map) => {
                if let Some(msg) = map
                    .get("message")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    return Some(msg.to_owned());
                }
                if !map.is_empty() {
                    return Some(Value::Object(map.clone()).to_string());
                }
            }
            other => return Some(other.to_string()),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::ResolvedAuth, drivers::create_session, redact::SecretScrubber};
    use agenttomo_core::storage::{COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE};
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicBool, Ordering},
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

    #[tokio::test]
    async fn generic_http_json_percent_encodes_session_id_captures_headers_and_closes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let closed = Arc::new(AtomicBool::new(false));
        let closed_srv = closed.clone();

        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let (line1, _h1, _b1) = read_http(&mut s1).await;
            assert!(line1.starts_with("POST /api/sessions HTTP/1.1"));
            let created = r#"{"data":{"id":"../tricky/id"}}"#;
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Route: shard-7\r\nContent-Length: {}\r\n\r\n{}",
                created.len(),
                created
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            let (mut s2, _) = listener.accept().await.unwrap();
            let (line2, h2, b2) = read_http(&mut s2).await;
            assert_eq!(
                line2,
                "POST /api/sessions/..%2Ftricky%2Fid/chat HTTP/1.1"
            );
            assert!(h2.to_ascii_lowercase().contains("x-route: shard-7"), "{h2}");
            assert_eq!(b2["prompt"], "hello \"quoted\"");
            let reply = json!({
                "reply": "all clear",
                "tools": [{"name": "Search", "args": {"q": "test"}}],
                "usage": {"in": 5, "out": 3, "total": 8}
            })
            .to_string();
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                reply.len(),
                reply
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;

            let (mut s3, _) = listener.accept().await.unwrap();
            let (line3, _h3, _b3) = read_http(&mut s3).await;
            assert_eq!(line3, "DELETE /api/sessions/..%2Ftricky%2Fid HTTP/1.1");
            closed_srv.store(true, Ordering::SeqCst);
            s3.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let _ = s3.shutdown().await;
        });

        let dir = TempDir::new("agenttomo-http-generic-json");
        let cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{addr}"),
            "protocol": {
                "kind": "generic_http",
                "mode": "json",
                "session": {
                    "create": {
                        "path": "/api/sessions",
                        "body": {},
                        "session_id_selector": "$.data.id",
                        "capture_headers": ["X-Route"]
                    },
                    "close": {
                        "method": "DELETE",
                        "path": "/api/sessions/{{session_id}}"
                    }
                },
                "request": {
                    "path": "/api/sessions/{{session_id}}/chat",
                    "headers": {"X-Route": "{{vars.x-route}}"},
                    "body": {"prompt": "{{prompt}}"}
                },
                "response": {
                    "text_selector": "$.reply",
                    "tool_call_selector": {
                        "items": "$.tools[*]",
                        "name": "$.name",
                        "arguments": "$.args"
                    },
                    "usage_selector": {
                        "input_tokens": "$.usage.in",
                        "output_tokens": "$.usage.out",
                        "total_tokens": "$.usage.total"
                    }
                }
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
        assert_eq!(info.remote_session_id.as_deref(), Some("../tricky/id"));

        let turn = session.send_turn("hello \"quoted\"").await.unwrap();
        assert_eq!(turn.status, TaskStatus::Completed);
        assert_eq!(turn.final_text.as_deref(), Some("all clear"));
        assert_eq!(turn.tool_calls.len(), 1);
        assert_eq!(turn.tool_calls[0].tool_call_id, "tool-1");
        assert_eq!(turn.tool_calls[0].name, "Search");
        assert_eq!(turn.usage, Usage::from_counts(Some(5), Some(3), Some(8)));

        session.close().await.unwrap();
        server.await.unwrap();
        assert!(closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn generic_http_skips_close_on_failed_open_and_rejects_malformed_or_401_sse_with_scrubbing()
    {
        let secret = "sk-generic-boundary-secret-777";

        // 1) Failed session.create must NOT invoke session.close and must mark status "failed".
        let close_called = Arc::new(AtomicBool::new(false));
        let close_called_srv = close_called.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let (line1, _, _) = read_http(&mut s1).await;
            assert!(line1.starts_with("POST /api/sessions "));
            s1.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom")
                .await
                .unwrap();
            let _ = s1.shutdown().await;
            if let Ok(Ok((mut s2, _))) =
                tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept()).await
            {
                let _ = read_http(&mut s2).await;
                close_called_srv.store(true, Ordering::SeqCst);
            }
        });
        let dir = TempDir::new("agenttomo-http-generic-open-fail");
        let cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{addr}"),
            "protocol": {
                "kind": "generic_http",
                "mode": "json",
                "session": {
                    "create": {"path": "/api/sessions"},
                    "close": {"method": "DELETE", "path": "/api/sessions/{{session_id}}"}
                },
                "request": {"path": "/chat"},
                "response": {"text_selector": "$.reply"}
            }
        }))
        .unwrap();
        let rec = Arc::new(
            RunRecorder::create(&dir.0, SecretScrubber::default())
                .await
                .unwrap(),
        );
        let mut sess = create_session(cfg, ResolvedAuth::default(), rec, None).unwrap();
        assert!(sess.open().await.is_err());
        sess.close().await.unwrap();
        srv.await.unwrap();
        assert!(!close_called.load(Ordering::SeqCst));
        let status: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.0.join(COLLECTION_STATUS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(status["state"], "failed");

        // 2) SSE malformed frames fail (not Completed), done_sentinel finalizes cleanly before EOF,
        //    and 401 body > 512 chars echoing secret is scrubbed BEFORE truncation.
        let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_addr = sse_listener.local_addr().unwrap();
        let sse_srv = tokio::spawn(async move {
            // Turn 1: malformed SSE -> must FAIL
            let (mut s1, _) = sse_listener.accept().await.unwrap();
            let _ = read_http(&mut s1).await;
            let bad_sse = "data: not-json\n\n";
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                bad_sse.len(),
                bad_sse
            );
            s1.write_all(r1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            // Turn 2: 401 with secret straddling char 512 truncation boundary
            let (mut s2, _) = sse_listener.accept().await.unwrap();
            let _ = read_http(&mut s2).await;
            let err_body = format!("{} {secret}", "a".repeat(505));
            let r2 = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                err_body.len(),
                err_body
            );
            s2.write_all(r2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;
        });

        let dir2 = TempDir::new("agenttomo-http-generic-sse-edge");
        let cfg2: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{sse_addr}"),
            "protocol": {
                "kind": "generic_http",
                "mode": "sse",
                "request": {"path": "/stream", "body": {"q": "{{prompt}}"}},
                "response": {"delta_selector": "$.delta"}
            }
        }))
        .unwrap();
        let auth = ResolvedAuth {
            headers: vec![("authorization".into(), format!("Bearer {secret}"))],
            secrets: vec![secret.into()],
        };
        let rec2 = Arc::new(
            RunRecorder::create(&dir2.0, SecretScrubber::new(auth.secrets.clone()))
                .await
                .unwrap(),
        );
        let mut sess2 = create_session(cfg2, auth, rec2, None).unwrap();
        sess2.open().await.unwrap();

        let t1 = sess2.send_turn("malformed").await.unwrap();
        assert_eq!(t1.status, TaskStatus::Failed);

        let t2 = sess2.send_turn("authfail").await.unwrap();
        assert_eq!(t2.status, TaskStatus::Failed);
        assert!(!t2.error.as_deref().unwrap().contains("sk-generic"));

        sess2.close().await.unwrap();
        sse_srv.await.unwrap();

        for file in [EVENTS_FILE, PAYLOAD_FILE, COLLECTION_STATUS_FILE] {
            let content = std::fs::read_to_string(dir2.0.join(file)).unwrap();
            assert!(!content.contains("sk-generic"), "partial/full secret leaked into {file}");
        }
    }

    #[tokio::test]
    async fn generic_http_sse_delta_only_shares_item_id_with_concluding_message_on_clean_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (_line, _h, _b) = read_http(&mut s).await;
            let sse = concat!(
                "data: {\"delta\":\"Hello \",\"partial\":true}\n\n",
                "data: {\"delta\":\"world!\",\"partial\":true}\n\n",
                "data: [DONE]\n\n"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                sse.len(),
                sse
            );
            s.write_all(resp.as_bytes()).await.unwrap();
            let _ = s.shutdown().await;
        });

        let dir = TempDir::new("agenttomo-http-generic-sse");
        let cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{addr}"),
            "protocol": {
                "kind": "generic_http",
                "mode": "sse",
                "request": {
                    "path": "/stream",
                    "body": {"q": "{{prompt}}"}
                },
                "response": {
                    "delta_selector": "$.delta",
                    "text_selector": "$.delta",
                    "partial_selector": "$.partial"
                }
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
        assert_eq!(turn.status, TaskStatus::Completed);
        assert_eq!(turn.final_text.as_deref(), Some("Hello world!"));
        session.close().await.unwrap();
        server.await.unwrap();

        let events: Vec<Value> = std::fs::read_to_string(dir.0.join(EVENTS_FILE))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let deltas: Vec<&Value> = events
            .iter()
            .filter(|e| e["kind"] == "agent.message.delta")
            .collect();
        let messages: Vec<&Value> = events
            .iter()
            .filter(|e| e["kind"] == "agent.message")
            .collect();
        assert_eq!(deltas.len(), 2, "must not double-emit delta when partial=true");
        assert_eq!(messages.len(), 1);
        assert_eq!(deltas[0]["data"]["item_id"], messages[0]["data"]["item_id"]);
        assert_eq!(deltas[1]["data"]["item_id"], messages[0]["data"]["item_id"]);
        assert_eq!(messages[0]["data"]["preview"], "Hello world!");
        assert!(events.iter().any(|e| {
            e["kind"] == "agent.model.complete" && e["data"]["status"] == "completed"
        }));
    }
}
