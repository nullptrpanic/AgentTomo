//! Cursor lifetime is the remote session. Message IDs, usage and unmatched
//! tool calls belong to a single prompt, even when it spans multiple pages.
use super::{BufferedResponse, HTTP_ERROR_SNIPPET_MAX_CHARS, non_empty_str};
use agenttomo_core::protocol::{
    MessageKind, ModelEvent, ModelStatus, ToolExecution, ToolVisibility, Usage,
};
use serde_json::{Value, json};
use std::collections::{HashSet, VecDeque};

#[derive(Default)]
pub(super) struct Cursor {
    pub after_id: Option<String>,
    seen: HashSet<String>,
}

#[derive(Default)]
pub(super) struct Page {
    pub progress: bool,
    pub more: bool,
}

impl Cursor {
    /// A baseline only seeds the cursor and deduplication set. Never replay
    /// historical messages into the first turn of a pinned session.
    pub fn read(&mut self, page: &Value, mut turn: Option<&mut Turn>) -> Page {
        let items = page
            .get("data")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let next = raw_str(page.get("last_id"))
            .or_else(|| items.last().and_then(|item| raw_str(item.get("id"))));
        let advanced = next.is_some() && next != self.after_id.as_deref();
        if advanced {
            self.after_id = next.map(str::to_owned);
        }
        let mut progress = false;
        for item in items {
            let id = raw_str(item.get("id"));
            if let Some(id) = id
                && !self.seen.insert(id.to_owned())
            {
                continue;
            }
            let Some(turn) = turn.as_deref_mut() else {
                continue;
            };
            let kind = item.get("type").and_then(Value::as_str).unwrap_or_default();
            if kind == "user.message" {
                continue;
            }
            progress |= id.is_some() || advanced;
            turn.record(kind, item, id);
            if turn.done() {
                break;
            }
        }
        Page {
            progress,
            more: advanced && page.get("has_more").and_then(Value::as_bool) == Some(true),
        }
    }
}

fn raw_str(value: Option<&Value>) -> Option<&str> {
    value.and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn explicit_call_id(item: &Value) -> Option<&str> {
    non_empty_str(item.get("tool_use_id")).or_else(|| non_empty_str(item.get("call_id")))
}

#[derive(Default)]
pub(super) struct Turn {
    pub events: Vec<ModelEvent>,
    pub usage: Option<Usage>,
    seq: u64,
    tool_seq: u64,
    item_seq: u64,
    open_tools: VecDeque<String>,
    saw_agent_event: bool,
}

impl Turn {
    pub fn new(seq: u64, body: Value) -> Self {
        Self {
            seq,
            events: vec![ModelEvent::Request {
                model: None,
                stream: Some(false),
                parallel_tool_calls: None,
                generate: None,
                body,
            }],
            ..Self::default()
        }
    }

    pub fn done(&self) -> bool {
        matches!(self.events.last(), Some(ModelEvent::Complete { .. }))
    }

    pub fn http_error(&mut self, operation: &str, response: &BufferedResponse) {
        let status = response.status.as_u16();
        let snippet: String = String::from_utf8_lossy(&response.body)
            .chars()
            .take(HTTP_ERROR_SNIPPET_MAX_CHARS)
            .collect();
        let message = format!("MA event {operation} failed (HTTP {status}): {snippet}");
        self.fail(ModelStatus::Failed, message, Some(status), None);
    }

    pub fn fail(
        &mut self,
        status: ModelStatus,
        error: String,
        status_code: Option<u16>,
        detail: Option<Value>,
    ) {
        self.events.push(ModelEvent::CaptureError {
            response_id: None,
            error: error.clone(),
            status_code,
        });
        self.complete(status, Some(error), status_code, detail);
    }

    fn complete(
        &mut self,
        status: ModelStatus,
        error: Option<String>,
        status_code: Option<u16>,
        detail: Option<Value>,
    ) {
        self.events.push(ModelEvent::Complete {
            response_id: None,
            status,
            usage: self.usage.take(),
            error,
            status_code,
            detail,
        });
    }

    fn record(&mut self, kind: &str, item: &Value, id: Option<&str>) {
        if let Some(usage) = parse_ma_usage(item) {
            Usage::merge_option(&mut self.usage, &usage);
        }
        // Only the submission request precedes the first non-user event.
        if self.events.len() == 1 {
            self.events.push(ModelEvent::Started {
                response_id: None,
                model: None,
                status: Some("running".to_owned()),
                status_code: Some(200),
                detail: None,
            });
        }
        match kind {
            "agent.thinking" | "agent.message" => {
                self.saw_agent_event = true;
                let text = extract_text_content(item);
                let thinking = kind == "agent.thinking";
                if thinking && text.is_empty() {
                    return;
                }
                self.item_seq += 1;
                let item_id = id.map(str::to_owned).unwrap_or_else(|| {
                    let tag = if thinking { "think" } else { "msg" };
                    format!("turn-{}-{tag}-{}", self.seq, self.item_seq)
                });
                self.events.push(if thinking {
                    ModelEvent::Reasoning {
                        response_id: None,
                        item_id,
                        text,
                    }
                } else {
                    ModelEvent::Message {
                        response_id: None,
                        item_id,
                        role: Some("assistant".to_owned()),
                        message_kind: MessageKind::Unknown,
                        phase: None,
                        finish_reason: None,
                        text,
                    }
                });
            }
            "agent.tool_use" => self.tool_call(item),
            "agent.tool_result" => self.tool_result(item),
            "session.error" | "agent.error" => {
                self.fail(
                    ModelStatus::Failed,
                    extract_error_message(item),
                    None,
                    Some(item.clone()),
                );
            }
            "session.status_idle" if self.saw_agent_event => {
                let (status, error) = if self.open_tools.is_empty() {
                    (ModelStatus::Completed, None)
                } else {
                    (
                        ModelStatus::Incomplete,
                        Some("MA session returned to idle with unreturned tool call".to_owned()),
                    )
                };
                self.complete(status, error, Some(200), None);
            }
            _ => {}
        }
    }

    fn next_tool_id(&mut self) -> String {
        self.tool_seq += 1;
        format!("turn-{}-tool-{}", self.seq, self.tool_seq)
    }

    fn tool_call(&mut self, item: &Value) {
        self.saw_agent_event = true;
        let explicit_id = explicit_call_id(item).or_else(|| {
            if item.get("tool_use_id").is_none() && item.get("call_id").is_none() {
                non_empty_str(item.get("id"))
            } else {
                None
            }
        });
        let call_id = explicit_id
            .map(str::to_owned)
            .unwrap_or_else(|| self.next_tool_id());
        let name = raw_str(item.get("name")).unwrap_or("tool").to_owned();
        let arguments = item
            .get("input")
            .or_else(|| item.get("args"))
            .or_else(|| item.get("arguments"))
            .cloned()
            .unwrap_or_else(|| json!({}));
        self.open_tools.push_back(call_id.clone());
        self.events.push(ModelEvent::ToolStarted {
            response_id: None,
            external_call_id: Some(call_id.clone()),
            item_id: Some(call_id.clone()),
            name: name.clone(),
            tool_type: "function_call".to_owned(),
            execution: ToolExecution::ProviderOrNative,
            visibility: ToolVisibility::ModelOutput,
        });
        self.events.push(ModelEvent::ToolCall {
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

    fn tool_result(&mut self, item: &Value) {
        self.saw_agent_event = true;
        let call_id = if let Some(explicit) = explicit_call_id(item) {
            if let Some(pos) = self.open_tools.iter().position(|id| id == explicit) {
                self.open_tools.remove(pos);
            }
            explicit.to_owned()
        } else {
            self.open_tools
                .pop_front()
                .unwrap_or_else(|| self.next_tool_id())
        };
        let name = raw_str(item.get("name")).map(str::to_owned);
        let output = item
            .get("content")
            .or_else(|| item.get("output"))
            .or_else(|| item.get("result"))
            .cloned()
            .unwrap_or(Value::Null);
        self.events.push(ModelEvent::ToolResult {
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

    #[test]
    fn baseline_and_repeated_pages_cannot_replay_calls_or_complete_a_new_turn() {
        let mut cursor = Cursor::default();
        let mut turn = Turn::new(1, Value::Null);
        let old = json!({"type":"agent.message","id":"old","content":"historical"});
        cursor.read(&json!({"data":[old]}), None);
        cursor.read(
            &json!({"data":[old,{"type":"session.status_idle"}]}),
            Some(&mut turn),
        );
        assert!(!turn.done());
        let page =
            json!({"has_more":true,"data":[{"id":"call","type":"agent.tool_use","name":"mock"}]});
        assert!(cursor.read(&page, Some(&mut turn)).more);
        let repeat = cursor.read(&page, Some(&mut turn));
        assert!(!repeat.progress && !repeat.more);
        assert_eq!(turn.open_tools.len(), 1);
        cursor.read(
            &json!({"data":[{"type":"session.status_idle"}]}),
            Some(&mut turn),
        );
        assert!(matches!(
            turn.events.last(),
            Some(ModelEvent::Complete {
                status: ModelStatus::Incomplete,
                ..
            })
        ));
    }
}
