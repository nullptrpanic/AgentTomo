//! Strongly-typed canonical trajectory data contract shared across `agenttomo-core`,
//! `agenttomo-http`, `agenttomo-box`, and `agenttomo-playground`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Canonical `agent.*` event kind constants.
pub mod kind {
    pub const TASK_STARTED: &str = "agent.task.started";
    pub const TASK_DIAGNOSTIC: &str = "agent.task.diagnostic";
    pub const TASK_FINISHED: &str = "agent.task.finished";
    pub const TASK_REJECTED: &str = "agent.task.rejected";

    pub const MODEL_REQUEST: &str = "agent.model.request";
    pub const MODEL_STARTED: &str = "agent.model.started";
    pub const MODEL_COMPLETE: &str = "agent.model.complete";

    pub const TOOL_STARTED: &str = "agent.tool.started";
    pub const TOOL_CALL: &str = "agent.tool.call";
    pub const TOOL_RESULT: &str = "agent.tool.result";

    pub const MESSAGE_DELTA: &str = "agent.message.delta";
    pub const MESSAGE: &str = "agent.message";
    pub const REASONING: &str = "agent.reasoning";

    pub const CAPTURE_ERROR: &str = "agent.capture.error";
}

/// Identifies a single turn (`task_id`) within a logical conversation (`session_id`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Scope {
    pub session_id: String,
    pub task_id: String,
}

/// Canonical terminal status for `agent.task.finished`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Completed,
    Failed,
    Cancelled,
    Rejected,
}

/// Distinguishes a direct LLM exchange from a remote Agent endpoint step.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Llm,
    Agent,
}

/// Normalized `agent.message` placement semantics.
/// `Unknown` defers final-answer inference to completed-task tail checks.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    Intermediate,
    Final,
    #[default]
    Unknown,
}

/// Whether a tool call is executed locally by the agent or inline by the model provider.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolExecution {
    #[default]
    Agent,
    ProviderOrNative,
}

/// Direction in which a tool artifact is observed on the model wire.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolVisibility {
    #[default]
    ModelOutput,
    ModelInput,
}

/// Canonical terminal status of a single model invocation (`agent.model.complete`).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelStatus {
    #[default]
    Completed,
    Incomplete,
    Failed,
}

/// Normalized token usage across wire protocols (Responses, Chat Completions, etc.).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Usage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
}

impl Usage {
    /// Construct normalized token usage when at least one counter is present.
    pub fn from_counts(
        input_tokens: Option<u64>,
        output_tokens: Option<u64>,
        total_tokens: Option<u64>,
    ) -> Option<Self> {
        if input_tokens.is_none() && output_tokens.is_none() && total_tokens.is_none() {
            return None;
        }
        Some(Self {
            input_tokens,
            output_tokens,
            total_tokens,
        })
    }

    /// Prefer an explicit total. Some providers report only one or both components.
    pub fn total_tokens_or_sum(&self) -> Option<u64> {
        self.total_tokens.or_else(|| {
            self.input_tokens.or(self.output_tokens).map(|_| {
                self.input_tokens
                    .unwrap_or(0)
                    .saturating_add(self.output_tokens.unwrap_or(0))
            })
        })
    }

    /// Accumulate token counters from `other` into `self` using saturating addition.
    pub fn accumulate(&mut self, other: &Self) {
        // Derive missing totals before merging the components. Preserve the
        // original optional representation when neither side reports a total.
        if self.total_tokens.is_some() || other.total_tokens.is_some() {
            self.total_tokens = Some(
                self.total_tokens_or_sum()
                    .unwrap_or(0)
                    .saturating_add(other.total_tokens_or_sum().unwrap_or(0)),
            );
        }
        if let Some(v) = other.input_tokens {
            self.input_tokens = Some(self.input_tokens.unwrap_or(0).saturating_add(v));
        }
        if let Some(v) = other.output_tokens {
            self.output_tokens = Some(self.output_tokens.unwrap_or(0).saturating_add(v));
        }
    }

    /// Merge `other` into an optional accumulated [`Usage`].
    pub fn merge_option(dst: &mut Option<Self>, other: &Self) {
        if other.input_tokens.is_none()
            && other.output_tokens.is_none()
            && other.total_tokens.is_none()
        {
            return;
        }
        dst.get_or_insert_default().accumulate(other);
    }
}

/// Strongly-typed semantic event produced by a wire protocol decoder.
///
/// Protocol decoders normalize vendor wire syntax into this closed set of
/// semantic variants. Only genuinely unstructured model payloads (full request
/// bodies, tool arguments/results, complete response snapshots) remain [`Value`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum ModelEvent {
    #[serde(rename = "agent.model.request")]
    Request {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parallel_tool_calls: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generate: Option<bool>,
        #[serde(default)]
        body: Value,
    },
    #[serde(rename = "agent.model.started")]
    Started {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<Value>,
    },
    #[serde(rename = "agent.message.delta")]
    MessageDelta {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        item_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        #[serde(default)]
        delta: String,
        #[serde(default)]
        delta_truncated: bool,
    },
    #[serde(rename = "agent.message")]
    Message {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        item_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        #[serde(default)]
        message_kind: MessageKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phase: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finish_reason: Option<String>,
        #[serde(default)]
        text: String,
    },
    #[serde(rename = "agent.reasoning")]
    Reasoning {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        item_id: String,
        #[serde(default)]
        text: String,
    },
    #[serde(rename = "agent.tool.started")]
    ToolStarted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        external_call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        #[serde(default)]
        name: String,
        #[serde(default)]
        tool_type: String,
        #[serde(default)]
        execution: ToolExecution,
        #[serde(default)]
        visibility: ToolVisibility,
    },
    #[serde(rename = "agent.tool.call")]
    ToolCall {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        external_call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        #[serde(default)]
        name: String,
        #[serde(default)]
        tool_type: String,
        #[serde(default)]
        execution: ToolExecution,
        #[serde(default)]
        visibility: ToolVisibility,
        #[serde(default)]
        arguments: Value,
    },
    #[serde(rename = "agent.tool.result")]
    ToolResult {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        external_call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        execution: Option<ToolExecution>,
        #[serde(default)]
        visibility: ToolVisibility,
        #[serde(default)]
        output: Value,
    },
    #[serde(rename = "agent.model.complete")]
    Complete {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        status: ModelStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage: Option<Usage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<Value>,
    },
    #[serde(rename = "agent.capture.error")]
    CaptureError {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        error: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
    },
}

impl ModelEvent {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Request { .. } => kind::MODEL_REQUEST,
            Self::Started { .. } => kind::MODEL_STARTED,
            Self::MessageDelta { .. } => kind::MESSAGE_DELTA,
            Self::Message { .. } => kind::MESSAGE,
            Self::Reasoning { .. } => kind::REASONING,
            Self::ToolStarted { .. } => kind::TOOL_STARTED,
            Self::ToolCall { .. } => kind::TOOL_CALL,
            Self::ToolResult { .. } => kind::TOOL_RESULT,
            Self::Complete { .. } => kind::MODEL_COMPLETE,
            Self::CaptureError { .. } => kind::CAPTURE_ERROR,
        }
    }

    pub fn response_id(&self) -> Option<&str> {
        match self {
            Self::Request { .. } => None,
            Self::Started { response_id, .. }
            | Self::MessageDelta { response_id, .. }
            | Self::Message { response_id, .. }
            | Self::Reasoning { response_id, .. }
            | Self::ToolStarted { response_id, .. }
            | Self::ToolCall { response_id, .. }
            | Self::ToolResult { response_id, .. }
            | Self::Complete { response_id, .. }
            | Self::CaptureError { response_id, .. } => response_id.as_deref(),
        }
    }

    pub fn set_response_id(&mut self, id: String) {
        match self {
            Self::Request { .. } => {}
            Self::Started { response_id, .. }
            | Self::MessageDelta { response_id, .. }
            | Self::Message { response_id, .. }
            | Self::Reasoning { response_id, .. }
            | Self::ToolStarted { response_id, .. }
            | Self::ToolCall { response_id, .. }
            | Self::ToolResult { response_id, .. }
            | Self::Complete { response_id, .. }
            | Self::CaptureError { response_id, .. } => *response_id = Some(id),
        }
    }

    pub fn set_response_id_if_missing(&mut self, id: &str) {
        if self.response_id().is_none() {
            self.set_response_id(id.to_owned());
        }
    }

    pub fn set_status_code(&mut self, code: u16) {
        match self {
            Self::Started { status_code, .. }
            | Self::Complete { status_code, .. }
            | Self::CaptureError { status_code, .. } => *status_code = Some(code),
            _ => {}
        }
    }

    pub fn external_call_id(&self) -> Option<&str> {
        match self {
            Self::ToolStarted {
                external_call_id, ..
            }
            | Self::ToolCall {
                external_call_id, ..
            }
            | Self::ToolResult {
                external_call_id, ..
            } => external_call_id.as_deref(),
            _ => None,
        }
    }

    pub fn tool_execution(&self) -> Option<ToolExecution> {
        match self {
            Self::ToolStarted { execution, .. } | Self::ToolCall { execution, .. } => {
                Some(*execution)
            }
            Self::ToolResult { execution, .. } => *execution,
            _ => None,
        }
    }

    pub fn truncate_delta(&mut self, max_chars: usize) {
        if let Self::MessageDelta {
            delta,
            delta_truncated,
            ..
        } = self
        {
            let prefix = delta.chars().take(max_chars).collect::<String>();
            if prefix.len() < delta.len() {
                *delta_truncated = true;
                *delta = prefix;
            }
        }
    }

    /// Primary JSON field name holding this variant's large semantic payload
    /// when offloaded to `agent-payloads.bin`.
    pub fn payload_field_name(&self) -> Option<&'static str> {
        match self {
            Self::Request { .. } => Some("body"),
            Self::Message { .. } | Self::Reasoning { .. } => Some("text"),
            Self::ToolCall { .. } => Some("arguments"),
            Self::ToolResult { .. } => Some("output"),
            Self::Started { .. } | Self::Complete { .. } => Some("detail"),
            Self::MessageDelta { .. } | Self::ToolStarted { .. } | Self::CaptureError { .. } => {
                None
            }
        }
    }

    /// Returns `true` if `kind` matches one of [`ModelEvent`]'s canonical `agent.*` kinds.
    pub fn is_model_event_kind(event_kind: &str) -> bool {
        matches!(
            event_kind,
            kind::MODEL_REQUEST
                | kind::MODEL_STARTED
                | kind::MESSAGE_DELTA
                | kind::MESSAGE
                | kind::REASONING
                | kind::TOOL_STARTED
                | kind::TOOL_CALL
                | kind::TOOL_RESULT
                | kind::MODEL_COMPLETE
                | kind::CAPTURE_ERROR
        )
    }

    /// Serialize this variant's fields into a flat JSON object map (without the `"kind"` tag).
    pub fn to_data_map(&self, omit_offloaded_payload: bool) -> Map<String, Value> {
        let mut map = match serde_json::to_value(self).expect("ModelEvent serialization cannot fail")
        {
            Value::Object(map) => map,
            _ => unreachable!("tagged ModelEvent always serializes to a JSON object"),
        };
        map.remove("kind");
        if omit_offloaded_payload && let Some(field) = self.payload_field_name() {
            map.remove(field);
        }
        map
    }

    /// Deserialize a [`ModelEvent`] from its external `kind` tag and flat JSON `data` object.
    pub fn from_kind_and_data(event_kind: &str, data: &Value) -> Result<Self, serde_json::Error> {
        let mut map = match data {
            Value::Object(obj) => obj.clone(),
            _ => Map::new(),
        };
        map.insert("kind".to_owned(), Value::String(event_kind.to_owned()));
        serde_json::from_value(Value::Object(map))
    }

    /// Borrow/clone the out-of-band payload value for inspection or tests.
    pub fn payload(&self) -> Option<Value> {
        match self {
            Self::Request { body, .. } => Some(body.clone()),
            Self::Started { detail, .. } | Self::Complete { detail, .. } => detail.clone(),
            Self::Message { text, .. } | Self::Reasoning { text, .. } => {
                Some(Value::String(text.clone()))
            }
            Self::ToolCall { arguments, .. } => Some(arguments.clone()),
            Self::ToolResult { output, .. } => Some(output.clone()),
            Self::MessageDelta { .. }
            | Self::ToolStarted { .. }
            | Self::CaptureError { .. } => None,
        }
    }

    /// Move out the large out-of-band payload value prior to persistence and serialization.
    pub fn take_payload(&mut self) -> Option<Value> {
        match self {
            Self::Request { body, .. } => Some(std::mem::replace(body, Value::Null)),
            Self::Started { detail, .. } | Self::Complete { detail, .. } => detail.take(),
            Self::Message { text, .. } | Self::Reasoning { text, .. } => {
                Some(Value::String(std::mem::take(text)))
            }
            Self::ToolCall { arguments, .. } => Some(std::mem::replace(arguments, Value::Null)),
            Self::ToolResult { output, .. } => Some(std::mem::replace(output, Value::Null)),
            Self::MessageDelta { .. }
            | Self::ToolStarted { .. }
            | Self::CaptureError { .. } => None,
        }
    }

    /// Restore a previously offloaded payload (e.g., read back from `agent-payloads.bin`).
    pub fn set_payload(&mut self, value: Value) {
        match self {
            Self::Request { body, .. } => *body = value,
            Self::Started { detail, .. } | Self::Complete { detail, .. } => *detail = Some(value),
            Self::Message { text, .. } | Self::Reasoning { text, .. } => {
                *text = match value {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
            }
            Self::ToolCall { arguments, .. } => *arguments = value,
            Self::ToolResult { output, .. } => *output = value,
            Self::MessageDelta { .. }
            | Self::ToolStarted { .. }
            | Self::CaptureError { .. } => {}
        }
    }
}

/// Reference to a full semantic payload (stored out-of-band, inline, or unavailable).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PayloadRef {
    Complete {
        offset: u64,
        captured_bytes: usize,
        encoding: String,
    },
    Inline {
        value: Value,
    },
    Unavailable {
        error: String,
    },
}

impl PayloadRef {
    pub fn complete_json(offset: u64, captured_bytes: usize) -> Self {
        Self::Complete {
            offset,
            captured_bytes,
            encoding: "json".to_owned(),
        }
    }

    pub fn unavailable(error: impl Into<String>) -> Self {
        Self::Unavailable {
            error: error.into(),
        }
    }
}

/// Typed `agent.task.started` payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TaskStarted {
    #[serde(flatten)]
    pub scope: Scope,
    #[serde(default)]
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_index: Option<u32>,
}

/// Typed `agent.task.finished` payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TaskFinished {
    #[serde(flatten)]
    pub scope: Scope,
    pub status: TaskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Correlation context attached to a [`ModelEvent`] inside an
/// [`crate::fact::EventRecord`] (flattened into the JSON `data` object alongside
/// the `ModelEvent` fields).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct EventContext {
    #[serde(flatten, default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<Scope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_kind: Option<StepKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Populated only by out-of-band file storage (`FsEventStore`) when a large
    /// payload is stored in `agent-payloads.bin` or marked `Unavailable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<PayloadRef>,
    /// Truncated preview written alongside out-of-band `payload` references.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
}

impl EventContext {
    pub fn for_scope(scope: Scope) -> Self {
        Self {
            scope: Some(scope),
            ..Self::default()
        }
    }

    pub fn has_unavailable_payload(&self) -> bool {
        matches!(self.payload, Some(PayloadRef::Unavailable { .. }))
    }
}

/// A [`ModelEvent`] correlated with its [`EventContext`].
#[derive(Clone, Debug, PartialEq)]
pub struct BoundModelEvent {
    pub context: EventContext,
    pub event: ModelEvent,
}

impl BoundModelEvent {
    pub fn kind(&self) -> &'static str {
        self.event.kind()
    }

    pub fn payload(&self) -> Option<Value> {
        self.event.payload()
    }

    pub fn take_payload(&mut self) -> Option<Value> {
        self.event.take_payload()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn usage_from_counts_returns_none_only_when_all_counters_are_missing() {
        assert_eq!(
            Usage::from_counts(Some(12), Some(34), Some(46)),
            Some(Usage {
                input_tokens: Some(12),
                output_tokens: Some(34),
                total_tokens: Some(46),
            })
        );
        assert_eq!(
            Usage::from_counts(Some(100), None, None),
            Some(Usage {
                input_tokens: Some(100),
                output_tokens: None,
                total_tokens: None,
            })
        );
        assert_eq!(Usage::from_counts(None, None, None), None);
    }

    #[test]
    fn usage_aggregates_mixed_totals_independently_of_order() {
        let parts = Usage::from_counts(Some(3), Some(2), None).unwrap();
        let total = Usage::from_counts(None, None, Some(10)).unwrap();
        for inputs in [[&total, &parts], [&parts, &total]] {
            let mut combined = None;
            for usage in inputs {
                Usage::merge_option(&mut combined, usage);
            }
            assert_eq!(combined, Usage::from_counts(Some(3), Some(2), Some(15)));
        }
        let mut overflow = Usage::from_counts(Some(u64::MAX), Some(1), None).unwrap();
        overflow.accumulate(&total);
        assert_eq!(overflow.total_tokens, Some(u64::MAX));
    }

    #[test]
    fn task_finished_serializes_canonical_status_and_scope() {
        let value = serde_json::to_value(TaskFinished {
            scope: Scope {
                session_id: "sess-1".into(),
                task_id: "task-1".into(),
            },
            status: TaskStatus::Completed,
            error: None,
        })
        .unwrap();
        assert_eq!(value["session_id"], "sess-1");
        assert_eq!(value["task_id"], "task-1");
        assert_eq!(value["status"], "completed");
        assert!(value.get("error").is_none());
    }

    #[test]
    fn payload_ref_serializes_tagged_variants() {
        let complete = serde_json::to_value(PayloadRef::complete_json(128, 64)).unwrap();
        assert_eq!(
            complete,
            json!({"status":"complete","offset":128,"captured_bytes":64,"encoding":"json"})
        );
        let inline = serde_json::to_value(PayloadRef::Inline {
            value: json!({"ok": true}),
        })
        .unwrap();
        assert_eq!(inline, json!({"status":"inline","value":{"ok":true}}));
        let unavailable = serde_json::to_value(PayloadRef::unavailable("budget")).unwrap();
        assert_eq!(
            unavailable,
            json!({"status":"unavailable","error":"budget"})
        );
    }
}
