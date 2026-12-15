//! Volcengine AgentKit / ADK `/run_sse` (and non-streaming `/run`) wire protocol.
//!
//! Built-in route detection matches `POST */run_sse` by default to avoid false
//! positives on generic `/run` endpoints; callers with host-scoped rules can
//! bind [`AgentKitRunSse`] to `/run` as well because [`ModelDecoder::http_response`]
//! decodes non-streaming `Event[]` JSON responses.
use super::{
    MAX_CONTENT, MessageKind, ModelDecoder, ModelEvent, ModelProtocol, ModelStatus, StepKind,
    StreamEnd, StreamEvent, ToolExecution, ToolVisibility, Usage,
};
use crate::limits::ERROR_SNIPPET_MAX_CHARS;
use http::StatusCode;
use serde_json::{Value, json};
use std::{
    collections::{HashSet, VecDeque},
    io,
};

pub const PROTOCOL_ID: &str = "volcengine.agentkit.run_sse";

pub struct AgentKitRunSse;

impl ModelProtocol for AgentKitRunSse {
    fn id(&self) -> &str {
        PROTOCOL_ID
    }

    fn decoder(&self) -> Box<dyn ModelDecoder> {
        Box::<Decoder>::default()
    }

    fn expects_sse(&self) -> bool {
        true
    }

    fn step_kind(&self) -> StepKind {
        StepKind::Agent
    }
}

fn parse_usage_metadata(frame: &Value) -> Option<Usage> {
    let meta = frame
        .get("usageMetadata")
        .or_else(|| frame.get("usage_metadata"))
        .and_then(Value::as_object)?;
    let input = meta
        .get("promptTokenCount")
        .or_else(|| meta.get("prompt_token_count"))
        .and_then(Value::as_u64);
    let output = meta
        .get("candidatesTokenCount")
        .or_else(|| meta.get("candidates_token_count"))
        .and_then(Value::as_u64);
    let total = meta
        .get("totalTokenCount")
        .or_else(|| meta.get("total_token_count"))
        .and_then(Value::as_u64);
    Usage::from_counts(input, output, total)
}

fn append_fragment(target: &mut String, fragment: &str, bytes: &mut usize) -> io::Result<()> {
    if fragment.len() > MAX_CONTENT.saturating_sub(*bytes) {
        return Err(io::Error::other(
            "AgentKit stream exceeded semantic byte limit",
        ));
    }
    *bytes += fragment.len();
    target.push_str(fragment);
    Ok(())
}

fn extract_error(value: &Value) -> Option<String> {
    let raw = value
        .get("errorMessage")
        .or_else(|| value.get("error_message"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            value
                .get("error")
                .filter(|v| !v.is_null())
                .and_then(|err| {
                    err.get("message")
                        .and_then(Value::as_str)
                        .or_else(|| err.as_str())
                })
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            value
                .get("errorCode")
                .or_else(|| value.get("error_code"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            if value.get("error").is_some_and(|v| !v.is_null()) {
                Some("AgentKit reported an error")
            } else {
                None
            }
        })?;
    Some(raw.chars().take(ERROR_SNIPPET_MAX_CHARS).collect())
}

fn unwrap_envelope(value: &Value) -> &Value {
    if let Some(inner) = value.get("data").filter(|v| v.is_object())
        && value.get("content").is_none()
        && value.get("error").is_none()
        && value.get("errorMessage").is_none()
        && value.get("error_message").is_none()
    {
        return inner;
    }
    value
}

#[derive(Default)]
struct Decoder {
    request_model: Option<String>,
    response_id: Option<String>,
    started: bool,
    saw_event: bool,
    ended: bool,
    error: Option<String>,
    last_raw_error: Option<String>,
    bytes: usize,
    turn_seq: u64,
    tool_seq: u64,
    active_message_item: Option<String>,
    pending_text: String,
    active_reasoning_item: Option<String>,
    pending_reasoning: String,
    emitted_tool_calls: HashSet<String>,
    emitted_tool_results: HashSet<String>,
    open_tool_calls: HashSet<String>,
    /// FIFO queue of `(tool_name, synthetic_call_id)` for anonymous `functionCall` parts
    /// (ADK/Gemini frames omitting `id`) so subsequent anonymous `functionResponse` parts pair cleanly.
    pending_anonymous_calls: VecDeque<(String, String)>,
    usage: Option<Usage>,
    pending_turn_usage: Option<Usage>,
    last_finish_reason: Option<String>,
    last_event: Option<Value>,
}

impl Decoder {
    fn base_id(&self) -> &str {
        self.response_id.as_deref().unwrap_or("agentkit")
    }

    fn next_item_id(&mut self, kind: &str, frame_hint: Option<&str>) -> String {
        self.turn_seq += 1;
        if let Some(hint) = frame_hint.filter(|s| !s.is_empty()) {
            format!("{hint}-{kind}-{}", self.turn_seq)
        } else {
            format!("{}-{kind}-{}", self.base_id(), self.turn_seq)
        }
    }

    fn next_tool_id(&mut self) -> String {
        self.tool_seq += 1;
        let prefix = self
            .response_id
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("agentkit-{}", uuid::Uuid::new_v4().simple()));
        format!("{prefix}-call-{}", self.tool_seq)
    }

    fn ensure_started(&mut self, frame: &Value, events: &mut Vec<ModelEvent>) {
        if self.response_id.is_none() {
            self.response_id = frame
                .get("invocationId")
                .or_else(|| frame.get("invocation_id"))
                .or_else(|| frame.get("interactionId"))
                .or_else(|| frame.get("interaction_id"))
                .or_else(|| frame.get("id"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if !self.started {
            self.started = true;
            let model = frame
                .get("modelVersion")
                .or_else(|| frame.get("model_version"))
                .or_else(|| frame.get("model"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| self.request_model.clone());
            events.push(ModelEvent::Started {
                response_id: self.response_id.clone(),
                model,
                status: None,
                status_code: None,
                detail: None,
            });
        }
    }

    fn flush_pending_reasoning(&mut self, events: &mut Vec<ModelEvent>) {
        let text = std::mem::take(&mut self.pending_reasoning);
        let item_id = self.active_reasoning_item.take();
        if !text.is_empty() {
            let item_id = item_id.unwrap_or_else(|| self.next_item_id("reasoning", None));
            events.push(ModelEvent::Reasoning {
                response_id: self.response_id.clone(),
                item_id,
                text,
            });
        }
    }

    fn flush_pending_text(&mut self, message_kind: MessageKind, events: &mut Vec<ModelEvent>) {
        let text = std::mem::take(&mut self.pending_text);
        let item_id = self.active_message_item.take();
        if !text.is_empty() {
            let item_id = item_id.unwrap_or_else(|| self.next_item_id("msg", None));
            events.push(ModelEvent::Message {
                response_id: self.response_id.clone(),
                item_id,
                role: Some("assistant".into()),
                message_kind,
                phase: None,
                finish_reason: None,
                text,
            });
        }
    }

    fn fail_immediately(&mut self, error: String, status: Option<StatusCode>) -> Vec<ModelEvent> {
        self.ended = true;
        self.error = Some(error.clone());
        vec![
            ModelEvent::CaptureError {
                response_id: self.response_id.clone(),
                error: error.clone(),
                status_code: status.map(|s| s.as_u16()),
            },
            ModelEvent::Complete {
                response_id: self.response_id.clone(),
                status: ModelStatus::Failed,
                usage: self.usage.clone(),
                error: Some(error.clone()),
                status_code: status.map(|s| s.as_u16()),
                detail: Some(json!({
                    "source": "agentkit_run_sse",
                    "status": "failed",
                    "error": error,
                })),
            },
        ]
    }

    fn process_frame(&mut self, raw: &Value) -> io::Result<Vec<ModelEvent>> {
        let frame = unwrap_envelope(raw);
        let mut events = Vec::new();

        if let Some(raw_err) = extract_error(frame) {
            self.saw_event = true;
            if self.last_raw_error.as_deref() == Some(raw_err.as_str()) {
                return Ok(events);
            }
            self.last_raw_error = Some(raw_err.clone());
            let code = frame
                .get("errorCode")
                .or_else(|| frame.get("error_code"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != raw_err);
            let err = match code {
                Some(c) => format!("[upstream {c}] {raw_err}"),
                None => raw_err,
            };
            self.error = Some(err.clone());
            events.push(ModelEvent::CaptureError {
                response_id: self.response_id.clone(),
                error: err,
                status_code: None,
            });
            return Ok(events);
        }

        let content = &frame["content"];
        let role = content["role"].as_str().unwrap_or("");
        let author = frame["author"].as_str().unwrap_or("");
        let is_user_frame =
            role.eq_ignore_ascii_case("user") || author.eq_ignore_ascii_case("user");
        let has_tool_part = content["parts"].as_array().is_some_and(|parts| {
            parts.iter().any(|part| {
                part.get("functionCall").is_some()
                    || part.get("function_call").is_some()
                    || part.get("functionResponse").is_some()
                    || part.get("function_response").is_some()
            })
        });
        if is_user_frame && !has_tool_part {
            return Ok(events);
        }

        self.saw_event = true;
        self.ensure_started(frame, &mut events);

        let partial = frame["partial"].as_bool().unwrap_or(false);
        let frame_hint = frame
            .get("interactionId")
            .or_else(|| frame.get("interaction_id"))
            .or_else(|| frame.get("id"))
            .and_then(Value::as_str);

        if let Some(usage) = parse_usage_metadata(frame) {
            if partial {
                self.pending_turn_usage = Some(usage);
            } else {
                self.pending_turn_usage = None;
                Usage::merge_option(&mut self.usage, &usage);
            }
        }

        let finish_reason = frame
            .get("finishReason")
            .or_else(|| frame.get("finish_reason"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut non_partial_reasoning = String::new();
        let mut non_partial_text = String::new();
        let mut tool_events = Vec::new();
        let mut frame_had_tool_call = false;

        if let Some(parts) = content["parts"].as_array() {
            for part in parts {
                if let Some(fc) = part
                    .get("functionCall")
                    .or_else(|| part.get("function_call"))
                {
                    if !partial {
                        frame_had_tool_call = true;
                        let name = fc["name"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("unknown")
                            .to_owned();
                        let explicit_id = fc["id"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        let is_anonymous = explicit_id.is_none();
                        let id = explicit_id.unwrap_or_else(|| self.next_tool_id());
                        if self.emitted_tool_calls.insert(id.clone()) {
                            self.open_tool_calls.insert(id.clone());
                            if is_anonymous {
                                self.pending_anonymous_calls
                                    .push_back((name.clone(), id.clone()));
                            }
                            let arguments = fc
                                .get("args")
                                .or_else(|| fc.get("arguments"))
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            tool_events.push(ModelEvent::ToolStarted {
                                response_id: self.response_id.clone(),
                                external_call_id: Some(id.clone()),
                                item_id: Some(id.clone()),
                                name: name.clone(),
                                tool_type: "function_call".into(),
                                execution: ToolExecution::ProviderOrNative,
                                visibility: ToolVisibility::ModelOutput,
                            });
                            tool_events.push(ModelEvent::ToolCall {
                                response_id: self.response_id.clone(),
                                external_call_id: Some(id.clone()),
                                item_id: Some(id),
                                name,
                                tool_type: "function_call".into(),
                                execution: ToolExecution::ProviderOrNative,
                                visibility: ToolVisibility::ModelOutput,
                                arguments,
                            });
                        }
                    }
                    continue;
                }

                // Tool outputs in ADK/AgentKit are sent with `content.role == "user"`.
                if let Some(fr) = part
                    .get("functionResponse")
                    .or_else(|| part.get("function_response"))
                {
                    if !partial {
                        let name = fr["name"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        let explicit_id = fr["id"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        let id = explicit_id.or_else(|| {
                            if let Some(target_name) = name.as_deref()
                                && let Some(pos) = self
                                    .pending_anonymous_calls
                                    .iter()
                                    .position(|(n, _)| n == target_name)
                            {
                                return self
                                    .pending_anonymous_calls
                                    .remove(pos)
                                    .map(|(_, cid)| cid);
                            }
                            self.pending_anonymous_calls
                                .pop_front()
                                .map(|(_, cid)| cid)
                        });
                        if let Some(ref call_id) = id {
                            if !self.emitted_tool_results.insert(call_id.clone()) {
                                continue;
                            }
                            self.open_tool_calls.remove(call_id);
                        }
                        let output = fr
                            .get("response")
                            .or_else(|| fr.get("output"))
                            .cloned()
                            .unwrap_or(Value::Null);
                        tool_events.push(ModelEvent::ToolResult {
                            response_id: self.response_id.clone(),
                            external_call_id: id.clone(),
                            item_id: id,
                            name,
                            tool_type: Some("function_call".into()),
                            execution: Some(ToolExecution::ProviderOrNative),
                            visibility: ToolVisibility::ModelOutput,
                            output,
                        });
                    }
                    continue;
                }

                if is_user_frame {
                    continue;
                }

                if let Some(text) = part["text"].as_str().filter(|s| !s.is_empty()) {
                    let is_thought = part["thought"].as_bool().unwrap_or(false);
                    if is_thought {
                        if partial {
                            if self.active_reasoning_item.is_none() {
                                self.active_reasoning_item =
                                    Some(self.next_item_id("reasoning", frame_hint));
                            }
                            append_fragment(&mut self.pending_reasoning, text, &mut self.bytes)?;
                        } else {
                            if !non_partial_reasoning.is_empty() {
                                append_fragment(&mut non_partial_reasoning, "\n", &mut self.bytes)?;
                            }
                            append_fragment(&mut non_partial_reasoning, text, &mut self.bytes)?;
                        }
                    } else if partial {
                        let item_id = match &self.active_message_item {
                            Some(id) => id.clone(),
                            None => {
                                let id = self.next_item_id("msg", frame_hint);
                                self.active_message_item = Some(id.clone());
                                id
                            }
                        };
                        append_fragment(&mut self.pending_text, text, &mut self.bytes)?;
                        events.push(ModelEvent::MessageDelta {
                            response_id: self.response_id.clone(),
                            item_id,
                            role: Some("assistant".into()),
                            delta: text.to_owned(),
                            delta_truncated: false,
                        });
                    } else {
                        append_fragment(&mut non_partial_text, text, &mut self.bytes)?;
                    }
                }
            }
        }

        if !partial {
            if !non_partial_reasoning.is_empty() {
                self.pending_reasoning.clear();
                let item_id = self
                    .active_reasoning_item
                    .take()
                    .unwrap_or_else(|| self.next_item_id("reasoning", frame_hint));
                events.push(ModelEvent::Reasoning {
                    response_id: self.response_id.clone(),
                    item_id,
                    text: non_partial_reasoning,
                });
            } else if frame_had_tool_call || !non_partial_text.is_empty() {
                self.flush_pending_reasoning(&mut events);
            }

            if !non_partial_text.is_empty() {
                self.pending_text.clear();
                let item_id = self
                    .active_message_item
                    .take()
                    .unwrap_or_else(|| self.next_item_id("msg", frame_hint));
                let message_kind = if frame_had_tool_call {
                    MessageKind::Intermediate
                } else if finish_reason
                    .as_deref()
                    .is_some_and(|r| r.eq_ignore_ascii_case("stop"))
                {
                    MessageKind::Final
                } else {
                    MessageKind::Unknown
                };
                events.push(ModelEvent::Message {
                    response_id: self.response_id.clone(),
                    item_id,
                    role: Some("assistant".into()),
                    message_kind,
                    phase: None,
                    finish_reason: finish_reason.clone(),
                    text: non_partial_text,
                });
            } else if frame_had_tool_call {
                self.flush_pending_text(MessageKind::Intermediate, &mut events);
            }

            events.extend(tool_events);

            if let Some(reason) = finish_reason {
                self.last_finish_reason = Some(reason);
            }
            self.last_event = Some(frame.clone());
        }

        Ok(events)
    }

    fn finalize(&mut self, end: StreamEnd) -> Vec<ModelEvent> {
        if self.ended || !self.saw_event {
            return Vec::new();
        }
        self.ended = true;

        let mut events = Vec::new();
        self.flush_pending_reasoning(&mut events);

        if let Some(usage) = self.pending_turn_usage.take() {
            Usage::merge_option(&mut self.usage, &usage);
        }

        let status = if self.error.is_some() {
            ModelStatus::Failed
        } else if end == StreamEnd::Interrupted
            || !self.open_tool_calls.is_empty()
            || self
                .last_finish_reason
                .as_deref()
                .is_some_and(|r| !r.eq_ignore_ascii_case("stop"))
        {
            ModelStatus::Incomplete
        } else {
            ModelStatus::Completed
        };

        let message_kind = if status == ModelStatus::Completed && self.last_finish_reason.is_some()
        {
            MessageKind::Final
        } else {
            MessageKind::Unknown
        };
        self.flush_pending_text(message_kind, &mut events);
        events.push(ModelEvent::Complete {
            response_id: self.response_id.clone(),
            status,
            usage: self.usage.take(),
            error: self.error.clone(),
            status_code: None,
            detail: Some(json!({
                "source": "agentkit_run_sse",
                "finish_reason": self.last_finish_reason,
                "open_tool_calls": self.open_tool_calls.len(),
                "last_event": self.last_event,
            })),
        });
        events
    }
}

impl ModelDecoder for Decoder {
    fn request(&mut self, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        let body: Value = serde_json::from_slice(bytes)?;
        let model = body["harness"]["model_name"]
            .as_str()
            .or_else(|| body["harness"]["modelName"].as_str())
            .or_else(|| body["model"].as_str())
            .or_else(|| body["model_name"].as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        self.request_model = model.clone();
        let stream = body["streaming"]
            .as_bool()
            .or_else(|| body["stream"].as_bool());

        let mut events = vec![ModelEvent::Request {
            model,
            stream,
            parallel_tool_calls: None,
            generate: None,
            body: body.clone(),
        }];

        let new_message = body.get("newMessage").or_else(|| body.get("new_message"));
        if let Some(parts) = new_message.and_then(|m| m["parts"].as_array()) {
            for part in parts {
                if let Some(fr) = part
                    .get("functionResponse")
                    .or_else(|| part.get("function_response"))
                {
                    let id = fr["id"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let name = fr["name"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let output = fr
                        .get("response")
                        .or_else(|| fr.get("output"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    events.push(ModelEvent::ToolResult {
                        response_id: None,
                        external_call_id: id.clone(),
                        item_id: id,
                        name,
                        tool_type: Some("function_call".into()),
                        execution: None,
                        visibility: ToolVisibility::ModelInput,
                        output,
                    });
                }
            }
        }
        Ok(events)
    }

    fn http_response(&mut self, status: StatusCode, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        if !status.is_success() {
            let parsed = serde_json::from_slice::<Value>(bytes).ok();
            let detail = parsed
                .as_ref()
                .and_then(|v| {
                    extract_error(v).or_else(|| {
                        v.get("detail")
                            .or_else(|| v.get("message"))
                            .and_then(Value::as_str)
                            .map(|s| s.chars().take(ERROR_SNIPPET_MAX_CHARS).collect())
                    })
                })
                .unwrap_or_else(|| {
                    String::from_utf8_lossy(bytes)
                        .chars()
                        .take(ERROR_SNIPPET_MAX_CHARS)
                        .collect()
                });
            let error = format!("HTTP {status} {detail}").trim_end().to_owned();
            return Ok(self.fail_immediately(error, Some(status)));
        }

        let value: Value = match serde_json::from_slice(bytes) {
            Ok(v) => v,
            Err(error) => {
                return Ok(self.fail_immediately(
                    format!("invalid AgentKit response JSON: {error}"),
                    Some(status),
                ));
            }
        };

        let mut events = Vec::new();
        match &value {
            Value::Array(items) => {
                for item in items {
                    match self.process_frame(item) {
                        Ok(frame_events) => events.extend(frame_events),
                        Err(error) => {
                            events.extend(self.fail_immediately(error.to_string(), Some(status)));
                            return Ok(events);
                        }
                    }
                }
            }
            Value::Object(_) => match self.process_frame(&value) {
                Ok(frame_events) => events.extend(frame_events),
                Err(error) => {
                    events.extend(self.fail_immediately(error.to_string(), Some(status)));
                    return Ok(events);
                }
            },
            _ => {
                return Ok(self.fail_immediately(
                    "unexpected AgentKit response JSON root".into(),
                    Some(status),
                ));
            }
        }

        let mut complete = self.finish(StreamEnd::Complete)?;
        if complete.is_empty() && !self.ended {
            return Ok(self.fail_immediately(
                "AgentKit response contained no model events".into(),
                Some(status),
            ));
        }
        for event in &mut complete {
            event.set_status_code(status.as_u16());
        }
        events.extend(complete);
        Ok(events)
    }

    fn event(&mut self, event: &StreamEvent<'_>) -> io::Result<Vec<ModelEvent>> {
        if self.ended {
            return Ok(Vec::new());
        }
        let data = event.data.trim();
        if data.is_empty() {
            return Ok(Vec::new());
        }
        if data == "[DONE]" {
            return self.finish(StreamEnd::Complete);
        }
        if event.event == Some("error") && serde_json::from_str::<Value>(data).is_err() {
            let msg: String = data.chars().take(ERROR_SNIPPET_MAX_CHARS).collect();
            return Ok(self.fail_immediately(msg, None));
        }
        let value = match serde_json::from_str::<Value>(data) {
            Ok(v) => v,
            Err(error) => {
                return Ok(
                    self.fail_immediately(format!("invalid AgentKit SSE JSON: {error}"), None)
                );
            }
        };
        match self.process_frame(&value) {
            Ok(events) => Ok(events),
            Err(error) => Ok(self.fail_immediately(error.to_string(), None)),
        }
    }

    fn websocket_request(&mut self, _: &[u8]) -> io::Result<Vec<ModelEvent>> {
        Ok(Vec::new())
    }

    fn finish(&mut self, end: StreamEnd) -> io::Result<Vec<ModelEvent>> {
        Ok(self.finalize(end))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_terminal_marks_text_final_on_stop_without_repeated_parts() {
        let mut decoder = AgentKitRunSse.decoder();
        for raw in [
            r#"{"invocationId":"i","partial":true,"content":{"role":"model","parts":[{"text":"hello"}]}}"#,
            r#"{"invocationId":"i","partial":false,"finishReason":"STOP"}"#,
        ] {
            decoder.event(&StreamEvent::data(raw)).unwrap();
        }
        let events = decoder.finish(StreamEnd::Complete).unwrap();
        assert!(
            events.iter().any(|e| matches!(e, ModelEvent::Message {
            text, message_kind: MessageKind::Final, ..
        } if text == "hello")),
            "{events:?}"
        );
    }

    #[test]
    fn multi_turn_sse_with_tool_call_user_role_result_and_usage_aggregation() {
        let mut decoder = AgentKitRunSse.decoder();
        let req = decoder
            .request(
                br#"{
                    "appName": "harness_app",
                    "userId": "u1",
                    "sessionId": "s1",
                    "streaming": true,
                    "harness": {"model_name": "doubao-seed-2-1-turbo"},
                    "newMessage": {"role": "user", "parts": [{"text": "check hostname"}]}
                }"#,
            )
            .unwrap();
        assert!(matches!(
            &req[0],
            ModelEvent::Request {
                model: Some(m),
                stream: Some(true),
                ..
            } if m == "doubao-seed-2-1-turbo"
        ));

        let mut all = Vec::new();
        for frame in [
            // Streaming thought + commentary deltas
            json!({
                "invocationId": "inv-1",
                "interactionId": "turn-1",
                "author": "harness_agent",
                "partial": true,
                "content": {"role": "model", "parts": [{"text": "Need to run ", "thought": true}]}
            }),
            json!({
                "invocationId": "inv-1",
                "interactionId": "turn-1",
                "author": "harness_agent",
                "partial": true,
                "content": {"role": "model", "parts": [{"text": "hostname.", "thought": true}]}
            }),
            // Consolidated turn-1 frame with tool call (finishReason is STOP on tool turns too!)
            json!({
                "invocationId": "inv-1",
                "interactionId": "turn-1",
                "author": "harness_agent",
                "modelVersion": "doubao-seed-2-1-turbo-260628",
                "partial": false,
                "finishReason": "STOP",
                "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 20, "totalTokenCount": 120},
                "content": {
                    "role": "model",
                    "parts": [
                        {"text": "Need to run hostname.", "thought": true},
                        {"text": "Checking now."},
                        {"functionCall": {"id": "call_1", "name": "Execute", "args": {"command": "hostname"}}}
                    ]
                }
            }),
            // Tool result arrives with content.role == "user"!
            json!({
                "invocationId": "inv-1",
                "interactionId": "turn-1-res",
                "author": "harness_agent",
                "partial": false,
                "content": {
                    "role": "user",
                    "parts": [
                        {"functionResponse": {"id": "call_1", "name": "Execute", "response": {"stdout": "sandbox-01\n", "exit_code": 0}}}
                    ]
                }
            }),
            // Turn 2 streaming deltas + consolidated final answer
            json!({
                "invocationId": "inv-1",
                "interactionId": "turn-2",
                "author": "harness_agent",
                "partial": true,
                "content": {"role": "model", "parts": [{"text": "Host is "}]}
            }),
            json!({
                "invocationId": "inv-1",
                "interactionId": "turn-2",
                "author": "harness_agent",
                "partial": true,
                "content": {"role": "model", "parts": [{"text": "sandbox-01."}]}
            }),
            json!({
                "invocationId": "inv-1",
                "interactionId": "turn-2",
                "author": "harness_agent",
                "partial": false,
                "finishReason": "STOP",
                "usageMetadata": {"promptTokenCount": 150, "candidatesTokenCount": 10, "totalTokenCount": 160},
                "content": {"role": "model", "parts": [{"text": "Host is sandbox-01."}]}
            }),
        ] {
            all.extend(
                decoder
                    .event(&StreamEvent::data(&frame.to_string()))
                    .unwrap(),
            );
        }
        // Clean HTTP EOF without [DONE]
        all.extend(decoder.finish(StreamEnd::Complete).unwrap());
        // Idempotent second finish
        assert!(decoder.finish(StreamEnd::Complete).unwrap().is_empty());

        // Started emitted once using request/model metadata
        let started: Vec<_> = all
            .iter()
            .filter(|e| matches!(e, ModelEvent::Started { .. }))
            .collect();
        assert_eq!(started.len(), 1);
        assert!(matches!(
            started[0],
            ModelEvent::Started {
                model: Some(m),
                response_id: Some(r),
                ..
            } if m == "doubao-seed-2-1-turbo" && r == "inv-1"
        ));

        // Reasoning deduplicated (not emitted per partial)
        let reasonings: Vec<_> = all
            .iter()
            .filter_map(|e| match e {
                ModelEvent::Reasoning { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(reasonings, ["Need to run hostname."]);

        // ToolStarted + ToolCall + ToolResult all emitted with ProviderOrNative
        assert!(all.iter().any(|e| matches!(
            e,
            ModelEvent::ToolStarted {
                external_call_id: Some(id),
                name,
                execution: ToolExecution::ProviderOrNative,
                ..
            } if id == "call_1" && name == "Execute"
        )));
        assert!(all.iter().any(|e| matches!(
            e,
            ModelEvent::ToolCall {
                external_call_id: Some(id),
                name,
                execution: ToolExecution::ProviderOrNative,
                arguments,
                ..
            } if id == "call_1" && name == "Execute" && arguments == &json!({"command": "hostname"})
        )));
        assert!(all.iter().any(|e| matches!(
            e,
            ModelEvent::ToolResult {
                external_call_id: Some(id),
                name: Some(name),
                execution: Some(ToolExecution::ProviderOrNative),
                visibility: ToolVisibility::ModelOutput,
                output,
                ..
            } if id == "call_1" && name == "Execute" && output == &json!({"stdout": "sandbox-01\n", "exit_code": 0})
        )));

        // Both intermediate and final messages have distinct item_ids; final delta matches final message item_id
        let messages: Vec<_> = all
            .iter()
            .filter_map(|e| match e {
                ModelEvent::Message {
                    item_id,
                    message_kind,
                    text,
                    ..
                } => Some((item_id.as_str(), *message_kind, text.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].1, MessageKind::Intermediate);
        assert_eq!(messages[0].2, "Checking now.");
        assert_eq!(messages[1].1, MessageKind::Final);
        assert_eq!(messages[1].2, "Host is sandbox-01.");
        assert_ne!(messages[0].0, messages[1].0);

        let delta_ids: HashSet<_> = all
            .iter()
            .filter_map(|e| match e {
                ModelEvent::MessageDelta { item_id, .. } => Some(item_id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(delta_ids.len(), 1);
        assert_eq!(*delta_ids.iter().next().unwrap(), messages[1].0);

        // Complete aggregates usage across both turns and marks Completed
        assert!(matches!(
            all.last(),
            Some(ModelEvent::Complete {
                status: ModelStatus::Completed,
                usage: Some(Usage {
                    input_tokens: Some(250),
                    output_tokens: Some(30),
                    total_tokens: Some(280),
                }),
                ..
            })
        ));
    }

    #[test]
    fn dangling_tool_call_interrupted_stream_and_empty_stream_status_checks() {
        // Empty stream produces nothing on finish so Observer emits CaptureError.
        let mut empty = AgentKitRunSse.decoder();
        assert!(empty.finish(StreamEnd::Complete).unwrap().is_empty());

        // Dangling tool call without functionResponse -> Incomplete even on clean EOF.
        let mut dangling = AgentKitRunSse.decoder();
        dangling
            .event(&StreamEvent::data(
                &json!({
                    "invocationId": "inv-2",
                    "partial": false,
                    "finishReason": "STOP",
                    "content": {"role": "model", "parts": [{"functionCall": {"id": "c1", "name": "Execute", "args": {"command": "sleep 99"}}}]}
                })
                .to_string(),
            ))
            .unwrap();
        let end = dangling.finish(StreamEnd::Complete).unwrap();
        assert!(matches!(
            end.last(),
            Some(ModelEvent::Complete {
                status: ModelStatus::Incomplete,
                ..
            })
        ));

        // Interrupted stream flushes partial text and forces Incomplete.
        let mut cut = AgentKitRunSse.decoder();
        cut.event(&StreamEvent::data(
            &json!({
                "invocationId": "inv-3",
                "partial": true,
                "content": {"role": "model", "parts": [{"text": "half reply"}]}
            })
            .to_string(),
        ))
        .unwrap();
        let cut_end = cut.finish(StreamEnd::Interrupted).unwrap();
        assert!(cut_end.iter().any(|e| matches!(
            e,
            ModelEvent::Message {
                message_kind: MessageKind::Unknown,
                text,
                ..
            } if text == "half reply"
        )));
        assert!(matches!(
            cut_end.last(),
            Some(ModelEvent::Complete {
                status: ModelStatus::Incomplete,
                ..
            })
        ));
    }

    #[test]
    fn non_streaming_run_array_and_data_envelope_and_error_frame() {
        let mut run = AgentKitRunSse.decoder();
        let body = json!([
            {
                "invocationId": "inv-run",
                "partial": false,
                "finishReason": "STOP",
                "usageMetadata": {"promptTokenCount": 12, "candidatesTokenCount": 8, "totalTokenCount": 20},
                "content": {"role": "model", "parts": [{"text": "hello from /run"}]}
            }
        ]);
        let events = run
            .http_response(StatusCode::OK, body.to_string().as_bytes())
            .unwrap();
        assert!(events.iter().any(|e| matches!(
            e,
            ModelEvent::Message { text, message_kind: MessageKind::Final, .. } if text == "hello from /run"
        )));
        assert!(matches!(
            events.last(),
            Some(ModelEvent::Complete {
                status: ModelStatus::Completed,
                status_code: Some(200),
                usage: Some(Usage {
                    input_tokens: Some(12),
                    output_tokens: Some(8),
                    total_tokens: Some(20),
                }),
                ..
            })
        ));

        // Wrapped {"data": {...}} envelope + [DONE] sentinel
        let mut wrapped = AgentKitRunSse.decoder();
        wrapped
            .event(&StreamEvent::data(
                &json!({
                    "data": {
                        "invocationId": "inv-wrap",
                        "partial": false,
                        "finishReason": "STOP",
                        "content": {"role": "model", "parts": [{"text": "unwrapped"}]}
                    }
                })
                .to_string(),
            ))
            .unwrap();
        let done = wrapped.event(&StreamEvent::data("[DONE]")).unwrap();
        assert!(matches!(
            done.last(),
            Some(ModelEvent::Complete {
                status: ModelStatus::Completed,
                ..
            })
        ));

        // Error frame yields CaptureError + Failed on finish
        let mut err = AgentKitRunSse.decoder();
        let err_ev = err
            .event(&StreamEvent::data(
                &json!({"errorMessage": "quota exceeded"}).to_string(),
            ))
            .unwrap();
        assert!(matches!(
            err_ev.first(),
            Some(ModelEvent::CaptureError { error, .. }) if error == "quota exceeded"
        ));

        // Upstream ADK error with errorCode prefixes cleanly and deduplicates trailing duplicate frame
        let mut adk_err = AgentKitRunSse.decoder();
        let ev1 = adk_err
            .event(&StreamEvent::data(
                &json!({"errorCode": "ValueError", "errorMessage": "Tool 'foo' not found"})
                    .to_string(),
            ))
            .unwrap();
        assert_eq!(ev1.len(), 1);
        assert!(matches!(
            &ev1[0],
            ModelEvent::CaptureError { error, .. } if error == "[upstream ValueError] Tool 'foo' not found"
        ));
        let ev2 = adk_err
            .event(&StreamEvent::data(
                &json!({"error": "Tool 'foo' not found"}).to_string(),
            ))
            .unwrap();
        assert!(
            ev2.is_empty(),
            "duplicate trailing error frame must be deduplicated"
        );
        assert!(matches!(
            &err_ev[0],
            ModelEvent::CaptureError { error, .. } if error == "quota exceeded"
        ));
        let err_done = err.finish(StreamEnd::Complete).unwrap();
        assert!(matches!(
            err_done.last(),
            Some(ModelEvent::Complete {
                status: ModelStatus::Failed,
                error: Some(msg),
                ..
            }) if msg == "quota exceeded"
        ));
    }

    #[test]
    fn anonymous_function_call_and_response_pair_via_fifo_and_complete() {
        let mut d = AgentKitRunSse.decoder();
        let call_ev = d.event(&StreamEvent::data(&json!({"content":{"role":"model","parts":[{"functionCall":{"name":"Execute","args":{"cmd":"id"}}}]}}).to_string())).unwrap();
        let resp_ev = d.event(&StreamEvent::data(&json!({"content":{"role":"user","parts":[{"functionResponse":{"name":"Execute","response":{"stdout":"uid=1000"}}}]}}).to_string())).unwrap();
        let call_id = call_ev.iter().find_map(|e| match e { ModelEvent::ToolCall { external_call_id, .. } => Some(external_call_id.clone()), _ => None }).unwrap();
        let resp_id = resp_ev.iter().find_map(|e| match e { ModelEvent::ToolResult { external_call_id, .. } => Some(external_call_id.clone()), _ => None }).unwrap();
        assert_eq!(call_id, resp_id);
        assert!(matches!(d.finish(StreamEnd::Complete).unwrap().last(), Some(ModelEvent::Complete { status: ModelStatus::Completed, .. })));
    }
}
