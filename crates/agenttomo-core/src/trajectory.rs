//! Strongly-typed canonical trajectory data contract shared across `agenttomo-core`,
//! `agenttomo-http`, `agenttomo-box`, and `agenttomo-playground`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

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

/// Correlation context attached to a [`crate::protocol::ModelEvent`] inside an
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

/// A [`crate::protocol::ModelEvent`] correlated with its [`EventContext`].
#[derive(Clone, Debug, PartialEq)]
pub struct BoundModelEvent {
    pub context: EventContext,
    pub event: crate::protocol::ModelEvent,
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
