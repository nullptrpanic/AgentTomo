//! Model-visible text, function calls and returns in streamed Chat Completions.
use super::{
    MAX_CONTENT, MessageKind, ModelDecoder, ModelEvent, ModelProtocol, ModelStatus, StreamEnd,
    StreamEvent, ToolExecution, ToolVisibility, Usage,
};
use http::StatusCode;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    io,
};

pub const PROTOCOL_ID: &str = "openai.chat_completions";

pub struct ChatCompletions;

impl ModelProtocol for ChatCompletions {
    fn id(&self) -> &str {
        PROTOCOL_ID
    }
    fn decoder(&self) -> Box<dyn ModelDecoder> {
        Box::<Stream>::default()
    }
    fn expects_sse(&self) -> bool {
        true
    }
}

#[derive(Default)]
struct Choice {
    text: String,
    reasoning: String,
    finish: Option<String>,
    tools: BTreeMap<u64, FunctionCall>,
}

#[derive(Default)]
struct FunctionCall {
    id: String,
    name: String,
    arguments: String,
    unsupported: bool,
}

fn append_fragment(target: &mut String, fragment: &str, bytes: &mut usize) -> io::Result<()> {
    if fragment.len() > MAX_CONTENT.saturating_sub(*bytes) {
        return Err(io::Error::other("model reply exceeded semantic limit"));
    }
    *bytes += fragment.len();
    target.push_str(fragment);
    Ok(())
}

impl FunctionCall {
    fn identified(&self) -> bool {
        !self.id.is_empty() && !self.name.is_empty()
    }

    fn update(&mut self, delta: &Value, bytes: &mut usize) -> io::Result<()> {
        self.unsupported |= delta["type"]
            .as_str()
            .is_some_and(|kind| kind != "function");
        if self.unsupported {
            return Ok(());
        }
        if let Some(id) = delta["id"].as_str().filter(|id| !id.is_empty()) {
            if self.id.is_empty() {
                append_fragment(&mut self.id, id, bytes)?;
            } else if self.id != id {
                return Err(io::Error::other(
                    "Chat Completions tool call ID changed at the same index",
                ));
            }
        }
        let function = &delta["function"];
        if let Some(name) = function["name"].as_str() {
            append_fragment(&mut self.name, name, bytes)?;
        }
        if let Some(args) = function["arguments"].as_str() {
            append_fragment(&mut self.arguments, args, bytes)?;
        }
        Ok(())
    }

    fn started_event(&self, response_id: &str) -> ModelEvent {
        ModelEvent::ToolStarted {
            response_id: Some(response_id.to_owned()),
            external_call_id: Some(self.id.clone()),
            item_id: None,
            name: self.name.clone(),
            tool_type: "function_call".into(),
            execution: ToolExecution::Agent,
            visibility: ToolVisibility::ModelOutput,
        }
    }

    fn call_event(&self, response_id: &str) -> ModelEvent {
        ModelEvent::ToolCall {
            response_id: Some(response_id.to_owned()),
            external_call_id: Some(self.id.clone()),
            item_id: None,
            name: self.name.clone(),
            tool_type: "function_call".into(),
            execution: ToolExecution::Agent,
            visibility: ToolVisibility::ModelOutput,
            arguments: Value::String(self.arguments.clone()),
        }
    }
}

#[derive(Default)]
struct Stream {
    id: Option<String>,
    choices: BTreeMap<u64, Choice>,
    tool_ids: HashSet<String>,
    bytes: usize,
    usage: Value,
    ended: bool,
}

fn parse_usage(value: &Value) -> Option<Usage> {
    let obj = value.as_object()?;
    Usage::from_counts(
        obj.get("prompt_tokens")
            .or_else(|| obj.get("input_tokens"))
            .and_then(Value::as_u64),
        obj.get("completion_tokens")
            .or_else(|| obj.get("output_tokens"))
            .and_then(Value::as_u64),
        obj.get("total_tokens").and_then(Value::as_u64),
    )
}

impl Stream {
    fn finalize(&mut self, end: StreamEnd) -> Vec<ModelEvent> {
        if self.ended || self.id.is_none() {
            return Vec::new();
        }
        self.ended = true;
        let interrupted = end == StreamEnd::Interrupted;
        let mut events = Vec::new();
        let mut choices = Vec::with_capacity(self.choices.len());
        let mut status = if interrupted {
            ModelStatus::Incomplete
        } else {
            ModelStatus::Completed
        };
        for (index, choice) in std::mem::take(&mut self.choices) {
            let message_kind = if interrupted {
                MessageKind::Unknown
            } else {
                match choice.finish.as_deref() {
                    Some("stop") if choice.tools.is_empty() => MessageKind::Final,
                    Some("tool_calls" | "stop") if !choice.tools.is_empty() => {
                        MessageKind::Intermediate
                    }
                    _ => {
                        status = ModelStatus::Incomplete;
                        MessageKind::Unknown
                    }
                }
            };
            let mut message = json!({"role":"assistant", "content":choice.text});
            if !choice.tools.is_empty() {
                let mut tools = Vec::new();
                for call in choice.tools.into_values() {
                    if call.unsupported {
                        status = ModelStatus::Incomplete;
                        continue;
                    }
                    if !interrupted
                        && call.identified()
                        && matches!(choice.finish.as_deref(), Some("tool_calls" | "stop"))
                    {
                        events.push(call.call_event(self.id.as_deref().unwrap_or_default()));
                    } else {
                        status = ModelStatus::Incomplete;
                    }
                    let mut captured = json!({
                        "type": "function",
                        "function": {"name": call.name, "arguments": call.arguments}
                    });
                    if !call.id.is_empty() {
                        captured["id"] = call.id.into();
                    }
                    tools.push(captured);
                }
                message["tool_calls"] = tools.into();
                if choice.text.is_empty() {
                    message["content"] = Value::Null;
                }
            }
            if !choice.reasoning.is_empty() {
                message["reasoning_content"] = choice.reasoning.clone().into();
                events.push(ModelEvent::Reasoning {
                    response_id: self.id.clone(),
                    item_id: format!("{}-reasoning", self.item_id(index)),
                    text: choice.reasoning,
                });
            }
            choices.push(json!({"index":index, "finish_reason":choice.finish, "message":message}));
            if !choice.text.is_empty() {
                events.push(ModelEvent::Message {
                    response_id: self.id.clone(),
                    item_id: self.item_id(index),
                    role: Some("assistant".into()),
                    message_kind,
                    phase: None,
                    finish_reason: choice.finish,
                    text: choice.text,
                });
            }
        }
        if events.is_empty() {
            status = ModelStatus::Incomplete;
        }
        events.push(ModelEvent::Complete {
            response_id: self.id.clone(),
            status,
            usage: parse_usage(&self.usage),
            error: None,
            status_code: None,
            detail: Some(json!({
                "source": "assembled_from_chat_completions_stream",
                "id": self.id,
                "choices": choices,
                "usage": self.usage
            })),
        });
        events
    }

    fn item_id(&self, index: u64) -> String {
        format!("{}-{index}", self.id.as_deref().unwrap_or_default())
    }

    fn failure(&mut self, error: String, status: Option<StatusCode>) -> Vec<ModelEvent> {
        self.ended = true;
        vec![
            ModelEvent::CaptureError {
                response_id: self.id.clone(),
                error: error.clone(),
                status_code: status.map(|s| s.as_u16()),
            },
            ModelEvent::Complete {
                response_id: self.id.clone(),
                status: ModelStatus::Failed,
                usage: None,
                error: Some(error.clone()),
                status_code: status.map(|s| s.as_u16()),
                detail: Some(json!({"status": "failed", "error": error})),
            },
        ]
    }
}

impl ModelDecoder for Stream {
    fn request(&mut self, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        let request: Value = serde_json::from_slice(bytes)?;
        let mut events = Vec::new();
        if let Some(messages) = request["messages"].as_array() {
            // Full chat histories can include tool returns from earlier user turns.
            let turn = messages
                .rsplit(|m| m["role"] == "user")
                .next()
                .unwrap_or_default();
            for message in turn {
                if message["role"] == "tool"
                    && let Some(id) = message["tool_call_id"].as_str().filter(|id| !id.is_empty())
                    && let Some(content) = message.get("content")
                {
                    events.push(ModelEvent::ToolResult {
                        response_id: None,
                        external_call_id: Some(id.to_owned()),
                        item_id: None,
                        name: None,
                        tool_type: None,
                        execution: None,
                        visibility: ToolVisibility::ModelInput,
                        output: content.clone(),
                    });
                }
            }
        }
        events.insert(
            0,
            ModelEvent::Request {
                model: request["model"].as_str().map(str::to_owned),
                stream: request["stream"].as_bool(),
                parallel_tool_calls: None,
                generate: None,
                body: request,
            },
        );
        Ok(events)
    }

    fn http_response(&mut self, status: StatusCode, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        if !status.is_success() {
            self.ended = true;
            return Ok(super::http_error_events(
                status,
                bytes,
                self.id.clone(),
                None,
            ));
        }
        let value: Value = match serde_json::from_slice(bytes) {
            Ok(value) => value,
            Err(error) => return Ok(self.failure(error.to_string(), Some(status))),
        };
        let mut events = match self.update(&value, false) {
            Ok(events) => events,
            Err(error) => return Ok(self.failure(error.to_string(), Some(status))),
        };
        events.extend(self.finish(StreamEnd::Complete)?);
        if let Some(ModelEvent::Complete { detail, .. }) = events.last_mut() {
            *detail = Some(value);
        }
        Ok(events)
    }

    fn websocket_request(&mut self, _: &[u8]) -> io::Result<Vec<ModelEvent>> {
        Ok(Vec::new())
    }

    fn event(&mut self, event: &StreamEvent<'_>) -> io::Result<Vec<ModelEvent>> {
        if self.ended {
            return Ok(Vec::new());
        }
        if event.data.trim() == "[DONE]" {
            return self.finish(StreamEnd::Complete);
        }
        Ok(
            match serde_json::from_str(event.data)
                .map_err(io::Error::from)
                .and_then(|value| self.update(&value, true))
            {
                Ok(events) => events,
                Err(error) => self.failure(error.to_string(), None),
            },
        )
    }

    fn finish(&mut self, end: StreamEnd) -> io::Result<Vec<ModelEvent>> {
        Ok(self.finalize(end))
    }
}

impl Stream {
    fn update(&mut self, chunk: &Value, stream: bool) -> io::Result<Vec<ModelEvent>> {
        if !chunk["error"].is_null() {
            return Err(io::Error::other("model stream returned an error"));
        }
        let mut events = Vec::new();
        let chunk_id = chunk["id"].as_str().filter(|id| !id.is_empty());
        match (self.id.as_deref(), chunk_id) {
            (None, Some(id)) => {
                self.id = Some(id.to_owned());
                events.push(ModelEvent::Started {
                    response_id: Some(id.to_owned()),
                    model: chunk["model"].as_str().map(str::to_owned),
                    status: None,
                    status_code: None,
                    detail: None,
                });
            }
            (Some(existing), Some(id)) if existing != id => {
                return Err(io::Error::other(
                    "Chat Completions ID changed during the stream",
                ));
            }
            (Some(_), Some(_)) => {}
            (Some(_), None)
                if stream && (chunk["id"].is_null() || chunk["id"].as_str() == Some("")) => {}
            _ => return Err(io::Error::other("missing Chat Completions ID")),
        }
        let id = self.id.as_deref().expect("validated response ID").to_owned();
        if !chunk["usage"].is_null() {
            self.usage = chunk["usage"].clone();
        }
        if stream && chunk["choices"].is_null() && chunk["usage"].is_object() {
            return Ok(events);
        }
        for choice in chunk["choices"]
            .as_array()
            .ok_or_else(|| io::Error::other("missing Chat Completions choices"))?
        {
            let index = choice["index"]
                .as_u64()
                .ok_or_else(|| io::Error::other("missing choice index"))?;
            if index >= 128 {
                return Err(io::Error::other("too many Chat Completions choices"));
            }
            let item_id = self.item_id(index);
            let stored = self.choices.entry(index).or_default();
            if let Some(reason) = choice["finish_reason"].as_str().filter(|s| !s.is_empty()) {
                stored.finish = Some(reason.to_owned());
            }
            let message = &choice[if stream { "delta" } else { "message" }];
            for delta in [&message["reasoning_content"], &message["reasoning"]]
                .into_iter()
                .filter_map(Value::as_str)
                .filter(|text| !text.is_empty())
            {
                append_fragment(&mut stored.reasoning, delta, &mut self.bytes)?;
            }
            for delta in [&message["content"], &message["refusal"]]
                .into_iter()
                .filter_map(Value::as_str)
                .filter(|text| !text.is_empty())
            {
                append_fragment(&mut stored.text, delta, &mut self.bytes)?;
                events.push(ModelEvent::MessageDelta {
                    response_id: Some(id.clone()),
                    item_id: item_id.clone(),
                    role: Some("assistant".into()),
                    delta: delta.to_owned(),
                    delta_truncated: false,
                });
            }
            if let Some(deltas) = message["tool_calls"].as_array() {
                for (position, delta) in deltas.iter().enumerate() {
                    let index = delta["index"]
                        .as_u64()
                        .or_else(|| (!stream).then_some(position as u64))
                        .filter(|index| *index < 128)
                        .ok_or_else(|| io::Error::other("invalid Chat Completions tool index"))?;
                    let call = stored.tools.entry(index).or_default();
                    let identified = call.identified();
                    call.update(delta, &mut self.bytes)?;
                    if !identified && call.identified() && !call.unsupported {
                        if !self.tool_ids.insert(call.id.clone()) {
                            return Err(io::Error::other(
                                "duplicate Chat Completions tool call ID",
                            ));
                        }
                        events.push(call.started_event(&id));
                    }
                }
            }
        }
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_terminal_keeps_decoder_failure_and_http_status() {
        let events = Stream::default()
            .http_response(StatusCode::OK, b"{")
            .unwrap();
        assert!(matches!(&events[..], [
            ModelEvent::CaptureError { error: first, status_code: Some(200), .. },
            ModelEvent::Complete { error: Some(last), status_code: Some(200), .. },
        ] if first == last && !last.is_empty()));
    }

    #[test]
    fn tool_indices_are_local_to_each_choice_but_call_ids_must_identify_one_call() {
        let mut stream = Stream::default();
        let observation = |second_id: &str| {
            json!({
                "id": "r",
                "choices": [
                    {"index":0,"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"clock","arguments":"{}"}}]},"finish_reason":"tool_calls"},
                    {"index":1,"delta":{"tool_calls":[{"index":0,"id":second_id,"function":{"name":"weather","arguments":"{}"}}]},"finish_reason":"tool_calls"}
                ]
            })
            .to_string()
        };
        stream.event(&StreamEvent::data(&observation("b"))).unwrap();
        let events = stream.event(&StreamEvent::data("[DONE]")).unwrap();
        let model = events.last().unwrap().payload().unwrap();
        assert_eq!(model["choices"][0]["message"]["tool_calls"][0]["id"], "a");
        assert_eq!(model["choices"][1]["message"]["tool_calls"][0]["id"], "b");

        let mut ambiguous = Stream::default();
        let error = ambiguous
            .event(&StreamEvent::data(&observation("a")))
            .unwrap();
        assert!(matches!(error[0], ModelEvent::CaptureError { .. }));
        assert!(
            ambiguous
                .event(&StreamEvent::data("[DONE]"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn function_arguments_share_the_stream_byte_limit_with_text_and_names() {
        let mut stream = Stream {
            bytes: MAX_CONTENT - 4,
            ..Default::default()
        };
        let first = stream
            .event(&StreamEvent::data(r#"{"id":"r","choices":[{"index":0,"delta":{"content":"t","tool_calls":[{"index":0,"id":"a","function":{"name":"f","arguments":"{"}}]}}]}"#))
            .unwrap();
        assert!(matches!(first.last().unwrap(), ModelEvent::ToolStarted { .. }));
        let error = stream
            .event(&StreamEvent::data(r#"{"id":"r","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"}"}}]}}]}"#))
            .unwrap();
        assert!(matches!(error[0], ModelEvent::CaptureError { .. }));
        assert!(
            stream
                .event(&StreamEvent::data("[DONE]"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn normalizes_usage_and_extracts_reasoning_content() {
        let mut stream = Stream::default();
        stream
            .event(&StreamEvent::data(r#"{"id":"c1","model":"qwen-max","choices":[{"index":0,"delta":{"reasoning_content":"step 1. "}}]}"#))
            .unwrap();
        stream
            .event(&StreamEvent::data(r#"{"id":"c1","choices":[{"index":0,"delta":{"content":"answer"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}"#))
            .unwrap();
        let events = stream.event(&StreamEvent::data("[DONE]")).unwrap();
        assert!(events.iter().any(|e| matches!(
            e,
            ModelEvent::Reasoning { text, .. } if text == "step 1. "
        )));
        assert!(events.iter().any(|e| matches!(
            e,
            ModelEvent::Complete {
                usage: Some(Usage {
                    input_tokens: Some(10),
                    output_tokens: Some(5),
                    total_tokens: Some(15),
                }),
                ..
            }
        )));
    }

    #[test]
    fn finish_distinguishes_clean_eof_interrupted_and_empty_stream() {
        // Empty stream returns nothing so caller flags missing response.
        let mut empty = Stream::default();
        assert!(empty.finish(StreamEnd::Complete).unwrap().is_empty());

        // Interrupted stream forces Incomplete and suppresses potentially truncated tool calls.
        let mut interrupted = Stream::default();
        interrupted
            .event(&StreamEvent::data(r#"{"id":"c2","choices":[{"index":0,"delta":{"content":"partial","tool_calls":[{"index":0,"id":"t1","function":{"name":"run","arguments":"{\"cmd\":\"ls\"}"}}]},"finish_reason":"tool_calls"}]}"#))
            .unwrap();
        let events = interrupted.finish(StreamEnd::Interrupted).unwrap();
        assert!(!events.iter().any(|e| matches!(e, ModelEvent::ToolCall { .. })));
        assert!(events.iter().any(|e| matches!(
            e,
            ModelEvent::Message {
                message_kind: MessageKind::Unknown,
                text,
                ..
            } if text == "partial"
        )));
        assert!(matches!(
            events.last(),
            Some(ModelEvent::Complete {
                status: ModelStatus::Incomplete,
                ..
            })
        ));
        // Idempotent second call.
        assert!(interrupted.finish(StreamEnd::Complete).unwrap().is_empty());
    }
}
