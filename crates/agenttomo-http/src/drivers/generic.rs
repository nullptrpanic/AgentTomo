//! Pure declarative `generic_http` provider (thin adapter: `json` and `sse` modes
//! with optional `session.create` / `session.close`, safe JSON `Value` template
//! interpolation, RFC 3986 path percent-encoding, and read-only selectors).
use crate::{
    config::{
        GenericHttpParams, GenericMode, GenericResponseMapping, MAX_GENERIC_SSE_PARSE_ERRORS,
        PROVIDER_GENERIC_HTTP, TargetConfig,
    },
    drivers::validate_captured_header_value,
    redact::SecretScrubber,
    selector::{
        SelectorContext, interpolate_header, interpolate_json, interpolate_path, select_bool,
        select_text, select_u64, select_values,
    },
    session::{HttpSession, SessionInfo, TargetProvider, TaskOutcome},
    transport::{BufferedResponse, HttpRequest, HttpTransport, SseReadStep, SseResponse},
};
use agenttomo_core::{
    limits::{HTTP_ERROR_SNIPPET_MAX_CHARS, MAX_CONTENT, MAX_CONTENT_MIB},
    protocol::{
        MessageKind, ModelEvent, ModelStatus, StepKind, ToolExecution, ToolVisibility, Usage,
    },
    session::new_session_id,
};
use http::Method;
use serde_json::{Value, json};
use std::{collections::BTreeMap, io};
use tokio::time::Instant;

pub const PROTOCOL_ID: &str = "generic.http";

pub struct GenericHttpProvider {
    config: TargetConfig,
    params: GenericHttpParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
}

impl GenericHttpProvider {
    pub fn new(
        config: TargetConfig,
        params: GenericHttpParams,
        transport: HttpTransport,
        scrubber: SecretScrubber,
    ) -> Self {
        Self {
            config,
            params,
            transport,
            scrubber,
        }
    }
}

impl TargetProvider for GenericHttpProvider {
    type Session = GenericHttpSession;

    fn kind(&self) -> &'static str {
        PROVIDER_GENERIC_HTTP
    }

    async fn open_session(&self) -> io::Result<Self::Session> {
        let mut session = GenericHttpSession {
            config: self.config.clone(),
            params: self.params.clone(),
            transport: self.transport.clone(),
            scrubber: self.scrubber.clone(),
            info: SessionInfo {
                session_id: new_session_id(),
                remote_session_id: None,
                protocol: PROTOCOL_ID.to_owned(),
            },
            ctx: SelectorContext {
                vars: self.params.vars.clone(),
                ..Default::default()
            },
            turn_seq: 0,
            closed: false,
        };

        if let Some(session_cfg) = &self.params.session
            && let Some(create) = &session_cfg.create
        {
            let (req, _) = session.render_request(
                &create.method,
                &create.path,
                &create.headers,
                create.body.as_ref(),
                Some("application/json"),
            )?;
            let deadline = Instant::now() + self.config.request_timeout();
            let resp = self
                .transport
                .send_buffered(req, Some(deadline))
                .await
                .map_err(|e| io::Error::new(e.kind(), self.scrubber.scrub_str(&e.to_string())))?;
            crate::session::check_session_response(
                &resp,
                "generic_http session.create",
                &self.scrubber,
            )?;

            for header_name in &create.capture_headers {
                if let Some(raw) = resp.headers.get(header_name.as_str()) {
                    let text = raw.to_str().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("captured header `{header_name}` is not valid UTF-8"),
                        )
                    })?;
                    let validated = validate_captured_header_value(header_name, text)?;
                    session
                        .ctx
                        .vars
                        .insert(header_name.to_ascii_lowercase(), validated.clone());
                    session.ctx.vars.insert(header_name.clone(), validated);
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
                session.ctx.session_id = Some(sid.clone());
                session.info.remote_session_id = Some(sid);
            }
        }

        Ok(session)
    }
}

pub struct GenericHttpSession {
    config: TargetConfig,
    params: GenericHttpParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
    info: SessionInfo,
    ctx: SelectorContext,
    turn_seq: u64,
    closed: bool,
}

impl GenericHttpSession {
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
        let path = interpolate_path(path_template, &self.ctx)?;
        let uri = self.config.join_url(&path)?;

        let mut headers = self.config.static_headers();
        let mut has_content_type = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
        let mut has_accept = headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("accept"));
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
}

impl HttpSession for GenericHttpSession {
    fn info(&self) -> &SessionInfo {
        &self.info
    }

    fn step_kind(&self) -> StepKind {
        self.params.step_kind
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
                "generic_http session is closed",
            ));
        }

        self.turn_seq += 1;
        let turn_tag = format!("turn-{}", self.turn_seq);
        self.ctx.prompt = Some(prompt.to_owned());
        self.ctx.turn_id = Some(turn_tag.clone());

        let default_accept = match self.params.mode {
            GenericMode::Json => Some("application/json"),
            GenericMode::Sse => Some("text/event-stream"),
        };
        let (request, mut body_value) = self.render_request(
            &self.params.request.method,
            &self.params.request.path,
            &self.params.request.headers,
            self.params.request.body.as_ref(),
            default_accept,
        )?;
        self.scrubber.scrub_value(&mut body_value);

        let mut events = vec![ModelEvent::Request {
            model: None,
            stream: Some(self.params.mode == GenericMode::Sse),
            parallel_tool_calls: None,
            generate: None,
            body: body_value,
        }];

        let deadline = Instant::now() + self.config.turn_timeout();
        let mut transport_err: Option<String> = None;

        let request =
            self.transport
                .send_exchange(request, deadline, self.params.mode == GenericMode::Sse);
        let Some(response) = cancel.until_cancelled(request).await else {
            return Ok(TaskOutcome::cancelled(events));
        };
        match response {
            Ok(SseResponse::Stream(mut stream)) => {
                let mut state = GenericSseState::new(&turn_tag, stream.status().as_u16());
                let mut batch = Vec::new();
                loop {
                    batch.clear();
                    let read = cancel.until_cancelled(stream.next_batch(&mut batch)).await;
                    for ev in &batch {
                        state.on_frame(&ev.data, &self.params.response, &mut events);
                    }
                    match read {
                        Some(SseReadStep::Events) => {
                            if state.finalized && stream.can_finish_at_terminal() {
                                break;
                            }
                        }
                        Some(SseReadStep::Complete) => {
                            state.finish_complete(&mut events);
                            break;
                        }
                        Some(SseReadStep::Interrupted(error)) => {
                            let error = self.scrubber.scrub_str(&error);
                            state.finish_interrupted(error.clone(), &mut events);
                            transport_err = Some(error);
                            break;
                        }
                        None => {
                            state.finish_interrupted("turn cancelled".to_owned(), &mut events);
                            return Ok(TaskOutcome::cancelled(events));
                        }
                    }
                }
            }
            Ok(SseResponse::Buffered(resp) | SseResponse::HttpError(resp)) => {
                events.extend(decode_json_response(
                    &resp,
                    &self.params.response,
                    &turn_tag,
                ));
            }
            Err(error) => {
                return Ok(TaskOutcome::failed_exchange(
                    events,
                    &error,
                    &self.scrubber,
                    None,
                ));
            }
        }

        Ok(TaskOutcome::from_model_events(events, transport_err))
    }

    async fn close(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if let Some(session_cfg) = &self.params.session
            && let Some(close_cfg) = &session_cfg.close
        {
            let (req, _) = self.render_request(
                &close_cfg.method,
                &close_cfg.path,
                &close_cfg.headers,
                close_cfg.body.as_ref(),
                None,
            )?;
            let deadline = Instant::now() + self.config.request_timeout();
            let resp = self.transport.send_buffered(req, Some(deadline)).await?;
            crate::session::check_session_response(
                &resp,
                "generic_http session.close",
                &self.scrubber,
            )?;
        }
        Ok(())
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
    saw_delta: bool,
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
            saw_delta: false,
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
            if self.parse_errors >= MAX_GENERIC_SSE_PARSE_ERRORS {
                self.finalized = true;
                self.flush_delta(MessageKind::Unknown, out);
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
            self.flush_delta(MessageKind::Unknown, out);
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
                error: format!(
                    "generic_http accumulated SSE text exceeded {MAX_CONTENT_MIB} MiB limit"
                ),
                status_code: Some(self.status_code),
            });
            return;
        }
        self.saw_delta = true;
        self.accumulated_delta.push_str(delta);
        out.push(ModelEvent::MessageDelta {
            response_id: None,
            item_id: self.msg_item_id.clone(),
            role: Some("assistant".to_owned()),
            delta: delta.to_owned(),
            delta_truncated: false,
        });
    }

    fn flush_delta(&mut self, message_kind: MessageKind, out: &mut Vec<ModelEvent>) {
        if !self.saw_final_message && self.saw_delta {
            out.push(ModelEvent::Message {
                response_id: None,
                item_id: self.msg_item_id.clone(),
                role: Some("assistant".to_owned()),
                message_kind,
                phase: None,
                finish_reason: (message_kind == MessageKind::Final).then(|| "stop".to_owned()),
                text: std::mem::take(&mut self.accumulated_delta),
            });
        }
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
        self.flush_delta(MessageKind::Final, out);
        finish_mapped_response(out, self.status_code, self.last_usage.take());
    }

    fn finish_interrupted(&mut self, error: String, out: &mut Vec<ModelEvent>) {
        if self.finalized {
            return;
        }
        self.finalized = true;
        self.flush_delta(MessageKind::Unknown, out);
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
) -> Vec<ModelEvent> {
    let status_code = resp.status.as_u16();
    let parsed: Option<Value> = serde_json::from_slice(&resp.body).ok();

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
                let raw = String::from_utf8_lossy(&resp.body);
                format!(
                    "HTTP {status_code}: {}",
                    raw.chars()
                        .take(HTTP_ERROR_SNIPPET_MAX_CHARS)
                        .collect::<String>()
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

    finish_mapped_response(&mut out, status_code, extract_usage(&value, mapping));
    out
}

/// Valid JSON, a usage counter, or an SSE sentinel cannot prove we saw the answer.
/// A matching empty string is a message. A tool-only turn needs no assistant text.
fn finish_mapped_response(out: &mut Vec<ModelEvent>, status_code: u16, usage: Option<Usage>) {
    let mapped = out.iter().any(|event| {
        matches!(
            event,
            ModelEvent::Message { .. }
                | ModelEvent::ToolCall { .. }
                | ModelEvent::ToolResult { .. }
        )
    });
    let error = (!mapped)
        .then(|| "generic_http response mapping matched no text or tool output".to_owned());
    if let Some(message) = &error {
        out.push(ModelEvent::CaptureError {
            response_id: None,
            error: message.clone(),
            status_code: Some(status_code),
        });
    }
    out.push(ModelEvent::Complete {
        response_id: None,
        status: if mapped {
            ModelStatus::Completed
        } else {
            ModelStatus::Failed
        },
        usage,
        error,
        status_code: Some(status_code),
        detail: None,
    });
}

fn extract_tools(
    root: &Value,
    mapping: &GenericResponseMapping,
    step_id: &str,
    tool_seq: &mut u64,
    out: &mut Vec<ModelEvent>,
) {
    let mut anonymous_call_ids: std::collections::VecDeque<String> =
        std::collections::VecDeque::new();
    if let Some(tc) = &mapping.tool_call_selector {
        for item in select_values(root, &tc.items) {
            let explicit_id = tc
                .id
                .as_deref()
                .and_then(|sel| select_scalar_string(item, sel))
                .filter(|s| !s.trim().is_empty());
            let is_anonymous = explicit_id.is_none();
            let call_id = explicit_id.unwrap_or_else(|| {
                *tool_seq += 1;
                format!("{step_id}-tool-{tool_seq}")
            });
            if is_anonymous {
                anonymous_call_ids.push_back(call_id.clone());
            }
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
                .or_else(|| anonymous_call_ids.pop_front())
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
    use crate::drivers::build_provider;
    use agenttomo_core::trajectory::TaskStatus;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn streaming_errors_keep_the_received_text_without_marking_it_final() {
        let mapping: GenericResponseMapping = serde_json::from_value(json!({
            "delta_selector": "$.chunk", "error_selector":"$.error"
        }))
        .unwrap();
        for error in [r#"{"error":"stopped"}"#, "invalid json"] {
            let mut state = GenericSseState::new("partial", 200);
            let mut events = Vec::new();
            state.on_frame(r#"{"chunk":"received"}"#, &mapping, &mut events);
            for _ in 0..MAX_GENERIC_SSE_PARSE_ERRORS {
                state.on_frame(error, &mapping, &mut events);
            }
            state.finish_complete(&mut events);
            let task = TaskOutcome::from_model_events(events, None);
            assert_eq!(task.status, TaskStatus::Failed);
            assert_eq!(task.last_message_text(), Some("received"));
            assert_eq!(
                task.events
                    .iter()
                    .filter(|ev| matches!(
                        ev,
                        ModelEvent::Message {
                            message_kind: MessageKind::Unknown,
                            ..
                        }
                    ))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn mapping_requires_output_but_allows_empty_text_and_tool_only_json_and_sse() {
        let mapping: GenericResponseMapping = serde_json::from_value(json!({
            "text_selector": "$.reply",
            "tool_call_selector": {"items":"$.tools[*]", "name":"$.name", "arguments":"$.args"}
        }))
        .unwrap();
        for (value, expect) in [
            (json!({"renamed":"answer"}), TaskStatus::Failed),
            (json!({"reply":{"text":"answer"}}), TaskStatus::Failed),
            (json!({"usage":{"total":12}}), TaskStatus::Failed),
            (json!({"reply":""}), TaskStatus::Completed),
            (
                json!({"tools":[{"name":"lookup","args":{}}]}),
                TaskStatus::Completed,
            ),
        ] {
            let buffered = BufferedResponse {
                status: http::StatusCode::OK,
                headers: Default::default(),
                body: value.to_string().into_bytes(),
            };
            let mut state = GenericSseState::new("step", 200);
            let mut streamed = Vec::new();
            state.on_frame(&value.to_string(), &mapping, &mut streamed);
            state.finish_complete(&mut streamed);
            for events in [decode_json_response(&buffered, &mapping, "step"), streamed] {
                let task = TaskOutcome::from_model_events(events, None);
                assert_eq!(task.status, expect, "{value} -> {task:?}");
                if value["reply"] == "" {
                    assert_eq!(task.last_message_text(), Some(""));
                } else if expect == TaskStatus::Failed {
                    assert!(task.error.unwrap().contains("mapping"));
                }
            }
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
            assert_eq!(line2, "POST /api/sessions/..%2Ftricky%2Fid/chat HTTP/1.1");
            assert!(h2.to_ascii_lowercase().contains("x-route: shard-7"));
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

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "generic_http",
            "base_url": format!("http://{addr}"),
            "params": {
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

        let (provider, _) = build_provider(&cfg, None).unwrap();
        let mut session = provider.open_session().await.unwrap();
        assert_eq!(
            session.info().remote_session_id.as_deref(),
            Some("../tricky/id")
        );

        let turn = session.send_turn("hello \"quoted\"").await.unwrap();
        assert_eq!(turn.status, TaskStatus::Completed);
        assert_eq!(turn.last_message_text(), Some("all clear"));
        assert_eq!(turn.usage, Usage::from_counts(Some(5), Some(3), Some(8)));
        assert!(
            turn.events
                .iter()
                .any(|e| matches!(e, ModelEvent::ToolCall { name, .. } if name == "Search"))
        );

        session.close().await.unwrap();
        server.await.unwrap();
        assert!(closed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn generic_http_sse_retains_inbound_401_verbatim_isolates_outbound_auth_and_fails_malformed_frames()
     {
        let secret = "sk-generic-boundary-secret-777";
        let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_addr = sse_listener.local_addr().unwrap();
        let sse_srv = tokio::spawn(async move {
            let (mut s1, _) = sse_listener.accept().await.unwrap();
            let (_l1, h1, _b1) = read_http(&mut s1).await;
            assert!(
                h1.to_ascii_lowercase()
                    .contains("authorization: bearer sk-generic-boundary-secret-777")
            );
            let bad_sse = "data: not-json\n\n";
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                bad_sse.len(),
                bad_sse
            );
            s1.write_all(r1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            let (mut s2, _) = sse_listener.accept().await.unwrap();
            let (_l2, h2, _b2) = read_http(&mut s2).await;
            assert!(
                h2.to_ascii_lowercase()
                    .contains("authorization: bearer sk-generic-boundary-secret-777")
            );
            let err_body = "upstream auth diagnostic: token-rejected-verbatim";
            let r2 = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                err_body.len(),
                err_body
            );
            s2.write_all(r2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;
        });

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "generic_http",
            "base_url": format!("http://{sse_addr}"),
            "api_key": secret,
            "params": {
                "mode": "sse",
                "request": {"path": "/stream", "body": {"q": "{{prompt}}"}},
                "response": {"delta_selector": "$.delta"}
            }
        }))
        .unwrap();
        let (provider, _) = build_provider(&cfg, None).unwrap();
        let mut sess = provider.open_session().await.unwrap();

        let t1 = sess.send_turn("malformed").await.unwrap();
        assert_eq!(t1.status, TaskStatus::Failed);
        for ev in &t1.events {
            if let ModelEvent::Request { body, .. } = ev {
                assert!(!body.to_string().contains(secret));
            }
        }

        let t2 = sess.send_turn("authfail").await.unwrap();
        assert_eq!(t2.status, TaskStatus::Failed);
        assert!(
            t2.error
                .as_deref()
                .unwrap()
                .contains("token-rejected-verbatim")
        );

        sess.close().await.unwrap();
        sse_srv.await.unwrap();
    }
}
