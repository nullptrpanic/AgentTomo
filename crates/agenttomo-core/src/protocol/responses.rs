//! OpenAI Responses wire protocol, including function and custom tool calls.
use http::StatusCode;
use serde_json::Value;
use std::{collections::HashSet, io};

use super::{
    MessageKind, ModelDecoder, ModelEvent, ModelProtocol, ModelStatus, StreamEnd, StreamEvent,
    ToolExecution, ToolVisibility, Usage,
};
use crate::limits::{ERROR_SNIPPET_MAX_CHARS, PREVIEW_MAX_CHARS};

pub const PROTOCOL_ID: &str = "openai.responses";

pub struct Responses;

impl ModelProtocol for Responses {
    fn id(&self) -> &str {
        PROTOCOL_ID
    }
    fn decoder(&self) -> Box<dyn ModelDecoder> {
        Box::new(Response::default())
    }
    // Some Responses endpoints omit Content-Type while still streaming SSE.
    fn expects_sse(&self) -> bool {
        true
    }
}

impl ModelDecoder for Response {
    fn request(&mut self, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        Ok(request(&serde_json::from_slice(bytes)?))
    }

    fn http_response(&mut self, status: StatusCode, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        let value: Value = match serde_json::from_slice(bytes) {
            Ok(value) => value,
            Err(_) if !status.is_success() => {
                Value::String(String::from_utf8_lossy(bytes).into_owned())
            }
            Err(error) => {
                return Err(io::Error::other(format!(
                    "invalid model response JSON: {error}"
                )));
            }
        };
        let failed =
            !status.is_success() || !value["error"].is_null() || value["status"] == "failed";
        if !failed && matches!(value["status"].as_str(), Some("queued" | "in_progress")) {
            return Ok(vec![ModelEvent::Started {
                response_id: value["id"].as_str().map(str::to_owned),
                model: value["model"].as_str().map(str::to_owned),
                status: value["status"].as_str().map(str::to_owned),
                status_code: Some(status.as_u16()),
                detail: Some(value),
            }]);
        }
        if !failed && !value["output"].is_array() && !value["status"].is_string() {
            return Err(io::Error::other(
                "missing output or status in model response JSON",
            ));
        }
        let mut events = Vec::new();
        if failed {
            let detail = value["error"]["message"]
                .as_str()
                .or(value["error"].as_str())
                .or(value["detail"].as_str())
                .or(value["message"].as_str())
                .or(value.as_str());
            let message = detail
                .map(|text| text.chars().take(PREVIEW_MAX_CHARS).collect::<String>())
                .unwrap_or_default();
            events.push(ModelEvent::CaptureError {
                response_id: None,
                error: format!("HTTP {status} {message}").trim_end().to_owned(),
                status_code: Some(status.as_u16()),
            });
        }
        let outcome = if failed {
            ModelStatus::Failed
        } else {
            parse_status(value["status"].as_str().unwrap_or("completed"))
        };
        let mut complete = self.complete(&value, outcome);
        for event in &mut complete {
            event.set_status_code(status.as_u16());
            if let ModelEvent::Complete { error, .. } = event
                && let Some(ModelEvent::CaptureError { error: detail, .. }) = events.first()
            {
                *error = Some(detail.clone());
            }
        }
        events.extend(complete);
        Ok(events)
    }

    fn event(&mut self, event: &StreamEvent<'_>) -> io::Result<Vec<ModelEvent>> {
        if event.data.trim() == "[DONE]" {
            return Ok(Vec::new());
        }
        let value = serde_json::from_str(event.data)
            .map_err(|error| io::Error::other(format!("invalid model SSE JSON: {error}")))?;
        Ok(Response::event(self, value))
    }

    fn finish(&mut self, _end: StreamEnd) -> io::Result<Vec<ModelEvent>> {
        if std::mem::replace(&mut self.ended, true) {
            return Ok(Vec::new());
        }
        Ok(vec![ModelEvent::Complete {
            response_id: self.id.clone(),
            status: ModelStatus::Incomplete,
            usage: None,
            error: Some("Responses stream ended without a terminal response event".into()),
            status_code: None,
            detail: None,
        }])
    }

    fn websocket_request(&mut self, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        let value = serde_json::from_slice(bytes)
            .map_err(|error| io::Error::other(format!("invalid model WebSocket JSON: {error}")))?;
        Ok(websocket_request(&value))
    }
}

pub fn websocket_request(value: &Value) -> Vec<ModelEvent> {
    if value["type"] == "response.create" {
        request(value.get("response").unwrap_or(value))
    } else {
        Vec::new()
    }
}

pub fn request(value: &Value) -> Vec<ModelEvent> {
    let mut events = vec![ModelEvent::Request {
        model: value["model"].as_str().map(str::to_owned),
        stream: None,
        parallel_tool_calls: value["parallel_tool_calls"].as_bool(),
        generate: value["generate"].as_bool(),
        body: value.clone(),
    }];
    if let Some(input) = value["input"].as_array() {
        for item in input {
            if matches!(
                item["type"].as_str(),
                Some("function_call_output" | "custom_tool_call_output")
            ) {
                events.push(ModelEvent::ToolResult {
                    response_id: None,
                    external_call_id: item["call_id"].as_str().map(str::to_owned),
                    item_id: None,
                    name: None,
                    tool_type: None,
                    execution: None,
                    visibility: ToolVisibility::ModelInput,
                    output: item["output"].clone(),
                });
            }
        }
    }
    events
}

#[derive(Default)]
pub struct Response {
    done: HashSet<String>,
    ended: bool,
    id: Option<String>,
}

impl Response {
    pub fn event(&mut self, value: Value) -> Vec<ModelEvent> {
        let mut events = Vec::new();
        match value["type"].as_str().unwrap_or("") {
            "response.created" => {
                self.done.clear();
                self.ended = false;
                self.id = value["response"]["id"].as_str().map(str::to_owned);
                events.push(ModelEvent::Started {
                    response_id: self.id.clone(),
                    model: value["response"]["model"].as_str().map(str::to_owned),
                    status: None,
                    status_code: None,
                    detail: None,
                });
            }
            "response.output_item.added" => {
                let item = &value["item"];
                if is_tool(item) {
                    events.push(tool_started(item));
                }
            }
            "response.output_text.delta" | "response.refusal.delta" => {
                events.push(ModelEvent::MessageDelta {
                    response_id: None,
                    item_id: value["item_id"].as_str().unwrap_or_default().to_owned(),
                    role: None,
                    delta: value["delta"].as_str().unwrap_or_default().to_owned(),
                    delta_truncated: false,
                });
            }
            "response.output_item.done" => self.complete_item(&value["item"], &mut events),
            event_kind @ ("response.completed" | "response.incomplete" | "response.failed") => {
                let response = &value["response"];
                let raw_status = response["status"]
                    .as_str()
                    .unwrap_or(&event_kind["response.".len()..]);
                events = self.complete(response, parse_status(raw_status));
            }
            "error" => events.push(ModelEvent::CaptureError {
                response_id: None,
                error: model_error(&value),
                status_code: None,
            }),
            _ => {}
        }
        if let Some(id) = &self.id {
            for event in &mut events {
                event.set_response_id_if_missing(id);
            }
        }
        events
    }

    fn complete(&mut self, response: &Value, status: ModelStatus) -> Vec<ModelEvent> {
        self.ended = true;
        let mut events = Vec::new();
        if let Some(items) = response["output"].as_array() {
            for item in items {
                self.complete_item(item, &mut events);
            }
        }
        let response_id = response["id"].as_str().map(str::to_owned);
        if let Some(id) = &response_id {
            for event in &mut events {
                event.set_response_id(id.clone());
            }
        }
        events.push(ModelEvent::Complete {
            response_id,
            status,
            usage: parse_usage(&response["usage"]),
            error: response
                .get("error")
                .filter(|v| !v.is_null())
                .map(model_error),
            status_code: None,
            detail: Some(response.clone()),
        });
        events
    }

    fn complete_item(&mut self, item: &Value, events: &mut Vec<ModelEvent>) {
        let Some(id) = item["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .or_else(|| item["call_id"].as_str().filter(|id| !id.is_empty()))
        else {
            return;
        };
        if !self.done.insert(id.to_owned()) {
            return;
        }
        if is_tool(item) {
            let arguments = match item["type"].as_str() {
                Some("custom_tool_call") => item["input"].clone(),
                Some("function_call") => item["arguments"].clone(),
                _ => item.clone(),
            };
            events.push(tool_call(item, arguments));
            if item["type"] != "function_call"
                && item["type"] != "custom_tool_call"
                && let Some(output) = item
                    .get("output")
                    .or_else(|| item.get("outputs"))
                    .or_else(|| item.get("results"))
            {
                events.push(tool_inline_result(item, output.clone()));
            }
        } else if item["type"] == "reasoning" {
            let summary = item["summary"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|part| part["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n");
            if !summary.is_empty() {
                events.push(ModelEvent::Reasoning {
                    response_id: None,
                    item_id: id.to_owned(),
                    text: summary,
                });
            }
        } else if item["type"] == "message" {
            let message_kind = match item["phase"].as_str() {
                Some("commentary") => MessageKind::Intermediate,
                Some("final_answer") => MessageKind::Final,
                _ => MessageKind::Unknown,
            };
            let text = item["content"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|part| match part["type"].as_str() {
                    Some("output_text") => part["text"].as_str(),
                    Some("refusal") => part["refusal"].as_str(),
                    _ => None,
                })
                .collect::<String>();
            events.push(ModelEvent::Message {
                response_id: None,
                item_id: id.to_owned(),
                role: item["role"].as_str().map(str::to_owned),
                message_kind,
                phase: item["phase"].as_str().map(str::to_owned),
                finish_reason: None,
                text,
            });
        }
    }
}

fn parse_status(value: &str) -> ModelStatus {
    match value {
        "completed" => ModelStatus::Completed,
        "failed" => ModelStatus::Failed,
        _ => ModelStatus::Incomplete,
    }
}

fn parse_usage(value: &Value) -> Option<Usage> {
    let obj = value.as_object()?;
    Usage::from_counts(
        obj.get("input_tokens").and_then(Value::as_u64),
        obj.get("output_tokens").and_then(Value::as_u64),
        obj.get("total_tokens").and_then(Value::as_u64),
    )
}

fn model_error(value: &Value) -> String {
    value["error"]["message"]
        .as_str()
        .or(value["message"].as_str())
        .or(value.as_str())
        .unwrap_or("Model reported an error")
        .chars()
        .take(ERROR_SNIPPET_MAX_CHARS)
        .collect()
}

fn is_tool(item: &Value) -> bool {
    item["type"]
        .as_str()
        .is_some_and(|kind| kind.ends_with("_call"))
}

struct ToolMeta {
    external_call_id: Option<String>,
    item_id: Option<String>,
    name: String,
    tool_type: String,
    execution: ToolExecution,
}

fn extract_tool_meta(item: &Value) -> ToolMeta {
    let tool_type = item["type"].as_str().unwrap_or_default().to_owned();
    let name = item["name"]
        .as_str()
        .unwrap_or(tool_type.as_str())
        .to_owned();
    let external_call_id = item["call_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .or_else(|| item["id"].as_str())
        .map(str::to_owned);
    let execution = if matches!(tool_type.as_str(), "function_call" | "custom_tool_call") {
        ToolExecution::Agent
    } else {
        ToolExecution::ProviderOrNative
    };
    ToolMeta {
        external_call_id,
        item_id: item["id"].as_str().map(str::to_owned),
        name,
        tool_type,
        execution,
    }
}

fn tool_started(item: &Value) -> ModelEvent {
    let meta = extract_tool_meta(item);
    ModelEvent::ToolStarted {
        response_id: None,
        external_call_id: meta.external_call_id,
        item_id: meta.item_id,
        name: meta.name,
        tool_type: meta.tool_type,
        execution: meta.execution,
        visibility: ToolVisibility::ModelOutput,
    }
}

fn tool_call(item: &Value, arguments: Value) -> ModelEvent {
    let meta = extract_tool_meta(item);
    ModelEvent::ToolCall {
        response_id: None,
        external_call_id: meta.external_call_id,
        item_id: meta.item_id,
        name: meta.name,
        tool_type: meta.tool_type,
        execution: meta.execution,
        visibility: ToolVisibility::ModelOutput,
        arguments,
    }
}

fn tool_inline_result(item: &Value, output: Value) -> ModelEvent {
    let meta = extract_tool_meta(item);
    ModelEvent::ToolResult {
        response_id: None,
        external_call_id: meta.external_call_id,
        item_id: meta.item_id,
        name: Some(meta.name),
        tool_type: Some(meta.tool_type),
        execution: Some(meta.execution),
        visibility: ToolVisibility::ModelOutput,
        output,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn protocol_terminal_requires_a_response_end_after_item_done() {
        let mut response = Response::default();
        response.event(json!({"type":"response.created","response":{"id":"r"}}));
        response.event(json!({"type":"response.output_item.done","item":{
            "id":"msg", "type":"message", "phase":"commentary",
            "content":[{"type":"output_text","text":"checking"}]
        }}));
        let tail = response.finish(StreamEnd::Complete).unwrap();
        assert!(matches!(&tail[..], [ModelEvent::Complete {
            status: ModelStatus::Incomplete, error: Some(_), response_id: Some(id), ..
        }] if id == "r"));
        assert!(response.finish(StreamEnd::Complete).unwrap().is_empty());
        response.event(json!({"type":"response.created","response":{"id":"r2"}}));
        response.event(json!({"type":"response.completed","response":{"id":"r2","output":[]}}));
        assert!(response.finish(StreamEnd::Complete).unwrap().is_empty());
    }

    #[test]
    fn protocol_terminal_keeps_http_failure_details_consistent() {
        let events = Response::default()
            .http_response(StatusCode::FORBIDDEN, br#"{"detail":"not allowed"}"#)
            .unwrap();
        assert!(matches!(&events[..], [
            ModelEvent::CaptureError { error: first, status_code: Some(403), .. },
            ModelEvent::Complete { error: Some(last), status_code: Some(403), .. },
        ] if first == last && last.contains("not allowed")));
    }

    #[test]
    fn plain_json_preserves_tool_arguments_and_background_status() {
        let mut decoder = Responses.decoder();
        let pending = decoder
            .http_response(StatusCode::ACCEPTED, br#"{"id":"r","status":"queued"}"#)
            .unwrap();
        assert!(matches!(
            &pending[0],
            ModelEvent::Started {
                status: Some(s),
                status_code: Some(202),
                ..
            } if s == "queued"
        ));
        let completed = decoder
            .http_response(
                StatusCode::OK,
                br#"{"id":"r","status":"completed","output":[{"type":"function_call","id":"tool","call_id":"c","name":"lookup","arguments":"{}"}]}"#,
            )
            .unwrap();
        assert!(matches!(
            &completed[0],
            ModelEvent::ToolCall {
                response_id: Some(r),
                arguments,
                ..
            } if r == "r" && arguments == &json!("{}")
        ));
        assert!(matches!(
            &completed[1],
            ModelEvent::Complete {
                status: ModelStatus::Completed,
                ..
            }
        ));
    }

    #[test]
    fn refusal_and_text_are_retained_in_output_order() {
        let mut response = Response::default();
        let delta = response
            .event(json!({"type":"response.refusal.delta","item_id":"m","delta":"Declined"}));
        assert!(matches!(
            delta.first(),
            Some(ModelEvent::MessageDelta { delta, .. }) if delta == "Declined"
        ));
        let output = response.event(json!({"type":"response.output_item.done","item":{
            "id":"m","type":"message","content":[{"type":"refusal","refusal":"Declined."},{"type":"output_text","text":" Another option."}]
        }}));
        assert!(matches!(
            &output[0],
            ModelEvent::Message { text, .. } if text == "Declined. Another option."
        ));
    }

    #[test]
    fn messages_normalize_semantics_without_losing_original_phase() {
        for (phase_json, expected_kind, expected_phase) in [
            (
                json!("commentary"),
                MessageKind::Intermediate,
                Some("commentary"),
            ),
            (
                json!("final_answer"),
                MessageKind::Final,
                Some("final_answer"),
            ),
            (Value::Null, MessageKind::Unknown, None),
            (json!(""), MessageKind::Unknown, Some("")),
            (
                json!("future_phase"),
                MessageKind::Unknown,
                Some("future_phase"),
            ),
        ] {
            let payload = json!({"type":"response.output_item.done","item":{
                "id":"message-1","type":"message","role":"assistant","phase":phase_json,
                "content":[{"type":"output_text","text":"Complete reply"}]
            }});
            let mut decoder = Responses.decoder();
            let events = decoder
                .event(&StreamEvent::data(&payload.to_string()))
                .unwrap();
            let Some(ModelEvent::Message {
                message_kind,
                phase,
                role,
                text,
                ..
            }) = events.first()
            else {
                panic!("expected ModelEvent::Message");
            };
            assert_eq!(*message_kind, expected_kind);
            assert_eq!(phase.as_deref(), expected_phase);
            assert_eq!(role.as_deref(), Some("assistant"));
            assert_eq!(text, "Complete reply");
        }
    }

    #[test]
    fn terminal_events_keep_the_complete_model_response() {
        for (kind, status, expected) in [
            ("response.completed", "completed", ModelStatus::Completed),
            ("response.incomplete", "incomplete", ModelStatus::Incomplete),
            ("response.failed", "failed", ModelStatus::Failed),
        ] {
            let value = json!({"id":"resp1","model":"test-model","status":status,
                "output":[{"id":"msg1","type":"message","content":[{"type":"output_text","text":"Full answer"}]}],
                "usage":{"input_tokens":12,"output_tokens":3},"error":null});
            let events = Response::default().event(json!({"type":kind,"response":value}));
            assert!(matches!(
                events.last().unwrap(),
                ModelEvent::Complete { status, detail: Some(d), .. } if *status == expected && d == &value
            ));
        }
    }

    #[test]
    fn provider_tools_keep_their_visible_record_and_returned_fields() {
        let mut response = Response::default();
        let item = json!({"type":"file_search_call","id":"fs1","queries":["weather"],"results":[{"text":"sunny"}]});
        let events = response.event(json!({"type":"response.output_item.done","item":item}));
        assert!(matches!(
            &events[0],
            ModelEvent::ToolCall {
                external_call_id: Some(id),
                execution: ToolExecution::ProviderOrNative,
                arguments,
                ..
            } if id == "fs1" && arguments == &item
        ));
        assert!(matches!(
            &events[1],
            ModelEvent::ToolResult { output, .. } if output == &json!([{"text":"sunny"}])
        ));
    }

    #[test]
    fn real_code_mode_sse_keeps_complete_arguments_once() {
        let fixture = include_str!("../../tests/fixtures/codex-code-mode-shell.sse");
        let mut parser = sse_parse::SseParser::new();
        let mut response = Response::default();
        let mut calls = Vec::new();
        for chunk in fixture.as_bytes().chunks(7) {
            parser.feed(chunk);
            while let Some(event) = parser.next_event() {
                calls.extend(response.event(serde_json::from_str(&event.data).unwrap()));
            }
        }
        let tools: Vec<_> = calls
            .iter()
            .filter(|event| matches!(event, ModelEvent::ToolCall { .. }))
            .collect();
        assert_eq!(tools.len(), 1);
        let ModelEvent::ToolCall {
            name, arguments, ..
        } = tools[0]
        else {
            unreachable!()
        };
        assert_eq!(name, "exec");
        assert!(arguments.as_str().unwrap().contains("tools.exec_command"));
    }

    #[test]
    fn function_arguments_and_results_remain_lossless() {
        let mut response = Response::default();
        response.event(json!({"type":"response.output_item.added","item":{"type":"function_call","id":"fc1","call_id":"call1","name":"shell","arguments":""}}));
        response.event(json!({"type":"response.function_call_arguments.delta","item_id":"fc1","delta":"{\"cmd\":"}));
        response.event(json!({"type":"response.function_call_arguments.delta","item_id":"fc1","delta":"\"echo hello\"}"}));
        let events = response.event(json!({"type":"response.output_item.done","item":{"type":"function_call","id":"fc1","call_id":"call1","name":"shell","arguments":"{\"cmd\":\"echo hello\"}"}}));
        assert_eq!(events[0].payload(), Some(json!("{\"cmd\":\"echo hello\"}")));
        let output = json!([{"type":"input_text","text":"a".repeat(100_000)},{"type":"input_text","text":"complete result"}]);
        let events = request(
            &json!({"model":"example","input":[{"type":"function_call_output","call_id":"call1","output":output}]}),
        );
        assert!(matches!(
            &events[1],
            ModelEvent::ToolResult { output: out, .. } if out == &output
        ));
    }

    #[test]
    fn completion_recovers_tools_and_text_without_duplicate_dispatch() {
        let tool = json!({"type":"custom_tool_call","id":"ctc","call_id":"call1","name":"exec","input":"text(42)"});
        let mut response = Response::default();
        assert_eq!(
            response
                .event(json!({"type":"response.output_item.done","item":tool}))
                .len(),
            1
        );
        let events = response.event(json!({"type":"response.completed","response":{"id":"resp1","output":[tool,{"type":"message","id":"msg1","content":[{"type":"output_text","text":"done"}]}]}}));
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, ModelEvent::ToolCall { .. }))
        );
        assert!(events.iter().any(|event| matches!(
            event,
            ModelEvent::Message { text, .. } if text == "done"
        )));
        assert!(matches!(
            events.last().unwrap(),
            ModelEvent::Complete { .. }
        ));
    }

    #[test]
    fn empty_item_id_falls_back_to_call_id_without_dedup_collision() {
        let mut response = Response::default();
        let events = response.event(json!({
            "type": "response.completed",
            "response": {
                "id": "resp2",
                "output": [
                    {"type": "function_call", "id": "", "call_id": "call-1", "name": "a", "arguments": "{}"},
                    {"type": "function_call", "id": "", "call_id": "call-2", "name": "b", "arguments": "{}"}
                ]
            }
        }));
        let calls: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                ModelEvent::ToolCall {
                    external_call_id, ..
                } => external_call_id.as_deref(),
                _ => None,
            })
            .collect();
        assert_eq!(calls, ["call-1", "call-2"]);
    }

    #[test]
    fn reasoning_summary_and_usage_are_normalized() {
        let mut response = Response::default();
        let events = response.event(json!({
            "type": "response.completed",
            "response": {
                "id": "resp-r",
                "status": "completed",
                "usage": {"input_tokens": 20, "output_tokens": 8, "total_tokens": 28},
                "output": [
                    {"id": "rs-1", "type": "reasoning", "summary": [{"type": "summary_text", "text": "Checking files."}]},
                    {"id": "msg-1", "type": "message", "role": "assistant", "phase": "final_answer", "content": [{"type": "output_text", "text": "Done"}]}
                ]
            }
        }));
        assert!(events.iter().any(|e| matches!(
            e,
            ModelEvent::Reasoning { text, .. } if text == "Checking files."
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            ModelEvent::Complete {
                usage: Some(Usage {
                    input_tokens: Some(20),
                    output_tokens: Some(8),
                    total_tokens: Some(28),
                }),
                ..
            }
        )));
    }
}
