//! Strongly-typed trajectory event contract shared across `box`, future `http`,
//! and `playground` (zero legacy compatibility shims).

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::fact::Observation;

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

/// Identifies a task within an observation session.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Scope {
    pub session_id: String,
    pub task_id: String,
}

/// Observation engine that produced a trajectory task.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceMode {
    Box,
    Http,
}

/// Canonical terminal status for `agent.task.finished` and `agent.task.rejected`.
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
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    Intermediate,
    Final,
    Unknown,
}

/// Whether a tool call is executed locally by the agent or inline by the model provider.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolExecution {
    Agent,
    ProviderOrNative,
}

/// Direction in which a tool artifact is observed on the model wire.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ToolVisibility {
    ModelOutput,
    ModelInput,
}

/// Canonical terminal status of a single model invocation (`agent.model.complete`).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ModelStatus {
    Completed,
    Incomplete,
    Failed,
}

/// Provenance of process-to-agent attribution in `agenttomo-box`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Association {
    ExplicitEnvironment,
    InferredProcessBirth,
    InferredActiveCall,
    InheritedExplicit,
    InheritedInferred,
    AgentRuntime,
    ConversationRuntime,
}

/// Frozen or turn-scoped attribution attached to box process/file/network facts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Binding {
    #[serde(flatten)]
    pub scope: Scope,
    pub tool_call_id: Option<String>,
    pub association: Association,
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
    pub source_mode: SourceMode,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_reset: Option<bool>,
    pub captured_unix_ns: u128,
}

/// Typed `agent.task.diagnostic` payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TaskDiagnostic {
    #[serde(flatten)]
    pub scope: Scope,
    pub error: String,
    pub captured_unix_ns: u128,
}

/// Typed `agent.task.finished` payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TaskFinished {
    #[serde(flatten)]
    pub scope: Scope,
    pub status: TaskStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_reset: Option<bool>,
    pub captured_unix_ns: u128,
}

/// Typed `agent.task.rejected` payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TaskRejected {
    #[serde(flatten)]
    pub scope: Scope,
    pub status: TaskStatus,
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_reset: Option<bool>,
    pub captured_unix_ns: u128,
}

/// Typed `agent.capture.error` payload.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct CaptureError {
    #[serde(flatten)]
    pub scope: Scope,
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub captured_unix_ns: u128,
}

impl TaskStarted {
    pub fn into_observation(self, source: &'static str) -> Observation {
        Observation::new(
            source,
            kind::TASK_STARTED,
            serde_json::to_value(self).expect("TaskStarted serialization cannot fail"),
        )
    }
}

impl TaskDiagnostic {
    pub fn into_observation(self, source: &'static str) -> Observation {
        Observation::new(
            source,
            kind::TASK_DIAGNOSTIC,
            serde_json::to_value(self).expect("TaskDiagnostic serialization cannot fail"),
        )
    }
}

impl TaskFinished {
    pub fn into_observation(self, source: &'static str) -> Observation {
        Observation::new(
            source,
            kind::TASK_FINISHED,
            serde_json::to_value(self).expect("TaskFinished serialization cannot fail"),
        )
    }
}

impl TaskRejected {
    pub fn into_observation(self, source: &'static str) -> Observation {
        Observation::new(
            source,
            kind::TASK_REJECTED,
            serde_json::to_value(self).expect("TaskRejected serialization cannot fail"),
        )
    }
}

impl CaptureError {
    pub fn into_observation(self, source: &'static str) -> Observation {
        Observation::new(
            source,
            kind::CAPTURE_ERROR,
            serde_json::to_value(self).expect("CaptureError serialization cannot fail"),
        )
    }
}

/// Metadata produced when persisting a [`crate::protocol::ModelEvent`]'s large payload
/// out of band (e.g., into `agent-payloads.bin`).
#[derive(Clone, Debug, PartialEq)]
pub struct SerializedPayload {
    pub reference: PayloadRef,
    pub preview: String,
    pub text_bytes: Option<usize>,
}

/// A [`crate::protocol::ModelEvent`] correlated with optional task scope, step
/// identity, protocol identifier, and optional tool binding. Provides the single
/// canonical JSONL serialization point for model trajectory events.
#[derive(Clone, Debug, PartialEq)]
pub struct BoundModelEvent {
    pub scope: Option<Scope>,
    pub protocol: Option<String>,
    pub step_id: String,
    pub step_kind: StepKind,
    pub tool_call_id: Option<String>,
    pub captured_unix_ns: u128,
    pub message_started_unix_ns: Option<u128>,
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

    /// Serialize this correlated event into its canonical `events.jsonl` JSON object.
    pub fn into_data(
        self,
        transport_request_id: u64,
        request_started_unix_ns: u128,
        payload_meta: Option<SerializedPayload>,
    ) -> Value {
        use crate::protocol::ModelEvent;

        let event_kind = self.event.kind();
        let mut data = match self.event {
            ModelEvent::Request {
                model,
                stream,
                parallel_tool_calls,
                generate,
                ..
            } => {
                let mut map = serde_json::Map::new();
                if let Some(model) = model {
                    map.insert("model".into(), model.into());
                }
                if let Some(stream) = stream {
                    map.insert("stream".into(), stream.into());
                }
                if let Some(parallel) = parallel_tool_calls {
                    map.insert("parallel_tool_calls".into(), parallel.into());
                }
                if let Some(generate) = generate {
                    map.insert("generate".into(), generate.into());
                }
                Value::Object(map)
            }
            ModelEvent::Started {
                response_id,
                model,
                status,
                status_code,
                ..
            } => {
                let mut map = serde_json::Map::new();
                if let Some(id) = response_id {
                    map.insert("response_id".into(), id.into());
                }
                if let Some(model) = model {
                    map.insert("model".into(), model.into());
                }
                if let Some(status) = status {
                    map.insert("status".into(), status.into());
                }
                if let Some(code) = status_code {
                    map.insert("status_code".into(), code.into());
                }
                Value::Object(map)
            }
            ModelEvent::MessageDelta {
                response_id,
                item_id,
                role,
                delta,
                delta_truncated,
            } => {
                let mut map = serde_json::Map::new();
                if let Some(id) = response_id {
                    map.insert("response_id".into(), id.into());
                }
                map.insert("item_id".into(), item_id.into());
                if let Some(role) = role {
                    map.insert("role".into(), role.into());
                }
                map.insert("delta".into(), delta.into());
                map.insert("delta_truncated".into(), delta_truncated.into());
                Value::Object(map)
            }
            ModelEvent::Message {
                response_id,
                item_id,
                role,
                message_kind,
                phase,
                finish_reason,
                ..
            } => {
                let mut map = serde_json::Map::new();
                if let Some(id) = response_id {
                    map.insert("response_id".into(), id.into());
                }
                map.insert("item_id".into(), item_id.into());
                if let Some(role) = role {
                    map.insert("role".into(), role.into());
                }
                map.insert(
                    "message_kind".into(),
                    serde_json::to_value(message_kind).unwrap(),
                );
                if let Some(phase) = phase {
                    map.insert("phase".into(), phase.into());
                }
                if let Some(finish) = finish_reason {
                    map.insert("finish_reason".into(), finish.into());
                }
                Value::Object(map)
            }
            ModelEvent::Reasoning {
                response_id,
                item_id,
                ..
            } => {
                let mut map = serde_json::Map::new();
                if let Some(id) = response_id {
                    map.insert("response_id".into(), id.into());
                }
                map.insert("item_id".into(), item_id.into());
                Value::Object(map)
            }
            ModelEvent::ToolStarted {
                response_id,
                external_call_id,
                item_id,
                name,
                tool_type,
                execution,
                visibility,
            }
            | ModelEvent::ToolCall {
                response_id,
                external_call_id,
                item_id,
                name,
                tool_type,
                execution,
                visibility,
                ..
            } => {
                let mut map = serde_json::Map::new();
                if let Some(id) = response_id {
                    map.insert("response_id".into(), id.into());
                }
                if let Some(external) = external_call_id {
                    map.insert("external_call_id".into(), external.into());
                }
                if let Some(item_id) = item_id {
                    map.insert("item_id".into(), item_id.into());
                }
                map.insert("name".into(), name.into());
                map.insert("tool_type".into(), tool_type.into());
                map.insert("execution".into(), serde_json::to_value(execution).unwrap());
                map.insert(
                    "visibility".into(),
                    serde_json::to_value(visibility).unwrap(),
                );
                Value::Object(map)
            }
            ModelEvent::ToolResult {
                response_id,
                external_call_id,
                item_id,
                name,
                tool_type,
                execution,
                visibility,
                ..
            } => {
                let mut map = serde_json::Map::new();
                if let Some(id) = response_id {
                    map.insert("response_id".into(), id.into());
                }
                if let Some(external) = external_call_id {
                    map.insert("external_call_id".into(), external.into());
                }
                if let Some(item_id) = item_id {
                    map.insert("item_id".into(), item_id.into());
                }
                if let Some(name) = name {
                    map.insert("name".into(), name.into());
                }
                if let Some(tool_type) = tool_type {
                    map.insert("tool_type".into(), tool_type.into());
                }
                if let Some(execution) = execution {
                    map.insert("execution".into(), serde_json::to_value(execution).unwrap());
                }
                map.insert(
                    "visibility".into(),
                    serde_json::to_value(visibility).unwrap(),
                );
                Value::Object(map)
            }
            ModelEvent::Complete {
                response_id,
                status,
                usage,
                error,
                status_code,
                ..
            } => {
                let mut map = serde_json::Map::new();
                if let Some(id) = response_id {
                    map.insert("response_id".into(), id.into());
                }
                map.insert("status".into(), serde_json::to_value(status).unwrap());
                if let Some(usage) = usage {
                    map.insert("usage".into(), serde_json::to_value(usage).unwrap());
                }
                if let Some(error) = error {
                    map.insert("error".into(), error.into());
                }
                if let Some(code) = status_code {
                    map.insert("status_code".into(), code.into());
                }
                Value::Object(map)
            }
            ModelEvent::CaptureError {
                response_id,
                error,
                status_code,
            } => {
                let mut map = serde_json::Map::new();
                if let Some(id) = response_id {
                    map.insert("response_id".into(), id.into());
                }
                map.insert("error".into(), error.into());
                if let Some(code) = status_code {
                    map.insert("status_code".into(), code.into());
                }
                Value::Object(map)
            }
        };

        let obj = data.as_object_mut().expect("event data is a JSON object");
        if let Some(tool_call_id) = self.tool_call_id {
            obj.insert("tool_call_id".into(), tool_call_id.into());
        }
        if let Some(protocol) = self.protocol {
            obj.insert("protocol".into(), protocol.into());
        }
        obj.insert("step_id".into(), self.step_id.into());
        obj.insert(
            "step_kind".into(),
            serde_json::to_value(self.step_kind).unwrap(),
        );
        if let Some(scope) = self.scope {
            obj.insert("task_id".into(), scope.task_id.into());
            obj.insert("session_id".into(), scope.session_id.into());
        }
        obj.insert(
            "captured_unix_ns".into(),
            serde_json::json!(self.captured_unix_ns),
        );
        obj.insert("transport_request_id".into(), transport_request_id.into());
        if let Some(message_started) = self.message_started_unix_ns {
            obj.insert(
                "message_started_unix_ns".into(),
                serde_json::json!(message_started),
            );
            obj.insert("started_unix_ns".into(), serde_json::json!(message_started));
            obj.insert("start_source".into(), "proxy_frame_header".into());
        } else {
            let started = if event_kind == kind::MODEL_REQUEST {
                request_started_unix_ns
            } else {
                self.captured_unix_ns
            };
            obj.insert("started_unix_ns".into(), serde_json::json!(started));
            obj.insert("start_source".into(), "model_protocol".into());
        }
        if let Some(meta) = payload_meta {
            if let Some(text_bytes) = meta.text_bytes {
                obj.insert("text_bytes".into(), text_bytes.into());
            }
            obj.insert("preview".into(), meta.preview.into());
            obj.insert(
                "payload".into(),
                serde_json::to_value(meta.reference).unwrap(),
            );
        }
        data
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
        let obs = TaskFinished {
            scope: Scope {
                session_id: "sess-1".into(),
                task_id: "task-1".into(),
            },
            status: TaskStatus::Completed,
            exit_code: Some(0),
            error: None,
            context_reset: None,
            captured_unix_ns: 42,
        }
        .into_observation("agent_launcher");
        assert_eq!(obs.kind, kind::TASK_FINISHED);
        assert_eq!(obs.data["session_id"], "sess-1");
        assert_eq!(obs.data["task_id"], "task-1");
        assert_eq!(obs.data["status"], "completed");
        assert_eq!(obs.data["exit_code"], 0);
        assert!(obs.data.get("error").is_none());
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

    #[test]
    fn binding_uses_session_id_and_tool_call_id() {
        let binding = Binding {
            scope: Scope {
                session_id: "s1".into(),
                task_id: "t1".into(),
            },
            tool_call_id: Some("tool-1".into()),
            association: Association::InferredActiveCall,
        };
        let value = serde_json::to_value(&binding).unwrap();
        assert_eq!(
            value,
            json!({
                "session_id": "s1",
                "task_id": "t1",
                "tool_call_id": "tool-1",
                "association": "inferred_active_call"
            })
        );
    }

    #[test]
    fn bound_model_event_into_data_emits_canonical_fields_for_http_and_websocket() {
        use crate::protocol::ModelEvent;

        let scope = Scope {
            session_id: "sess-1".into(),
            task_id: "task-1".into(),
        };

        let request = BoundModelEvent {
            scope: Some(scope.clone()),
            protocol: Some("openai.responses".into()),
            step_id: "step-7".into(),
            step_kind: StepKind::Llm,
            tool_call_id: None,
            captured_unix_ns: 200,
            message_started_unix_ns: None,
            event: ModelEvent::Request {
                model: Some("gpt-5".into()),
                stream: Some(true),
                parallel_tool_calls: Some(false),
                generate: None,
                body: json!({"model": "gpt-5"}),
            },
        };
        let req_data = request.into_data(7, 100, None);
        assert_eq!(req_data["session_id"], "sess-1");
        assert_eq!(req_data["task_id"], "task-1");
        assert_eq!(req_data["protocol"], "openai.responses");
        assert_eq!(req_data["step_id"], "step-7");
        assert_eq!(req_data["step_kind"], "llm");
        assert_eq!(req_data["transport_request_id"], 7);
        assert_eq!(req_data["started_unix_ns"], 100);
        assert_eq!(req_data["captured_unix_ns"], 200);
        assert_eq!(req_data["start_source"], "model_protocol");
        assert_eq!(req_data["model"], "gpt-5");
        assert_eq!(req_data["stream"], true);
        assert_eq!(req_data["parallel_tool_calls"], false);
        assert!(req_data.get("generate").is_none());

        let ws_message = BoundModelEvent {
            scope: Some(scope),
            protocol: Some("openai.responses".into()),
            step_id: "step-7-1".into(),
            step_kind: StepKind::Llm,
            tool_call_id: Some("tool-9".into()),
            captured_unix_ns: 500,
            message_started_unix_ns: Some(450),
            event: ModelEvent::Message {
                response_id: Some("resp-1".into()),
                item_id: "item-1".into(),
                role: Some("assistant".into()),
                message_kind: MessageKind::Final,
                phase: Some("final_answer".into()),
                finish_reason: Some("stop".into()),
                text: "hello world".into(),
            },
        };
        let ws_data = ws_message.into_data(
            7,
            100,
            Some(SerializedPayload {
                reference: PayloadRef::complete_json(64, 12),
                preview: "hello world".into(),
                text_bytes: Some(11),
            }),
        );
        assert_eq!(ws_data["tool_call_id"], "tool-9");
        assert_eq!(ws_data["message_started_unix_ns"], 450);
        assert_eq!(ws_data["started_unix_ns"], 450);
        assert_eq!(ws_data["start_source"], "proxy_frame_header");
        assert_eq!(ws_data["message_kind"], "final");
        assert_eq!(ws_data["preview"], "hello world");
        assert_eq!(ws_data["text_bytes"], 11);
        assert_eq!(
            ws_data["payload"],
            json!({"status":"complete","offset":64,"captured_bytes":12,"encoding":"json"})
        );

        let unscoped = BoundModelEvent {
            scope: None,
            protocol: Some("openai.chat_completions".into()),
            step_id: "step-9".into(),
            step_kind: StepKind::Llm,
            tool_call_id: None,
            captured_unix_ns: 600,
            message_started_unix_ns: None,
            event: ModelEvent::Complete {
                response_id: Some("chatcmpl-1".into()),
                status: ModelStatus::Completed,
                usage: None,
                error: None,
                status_code: Some(200),
                detail: None,
            },
        }
        .into_data(9, 550, None);
        assert!(unscoped.get("session_id").is_none());
        assert!(unscoped.get("task_id").is_none());
        assert_eq!(unscoped["protocol"], "openai.chat_completions");
        assert_eq!(unscoped["status"], "completed");
    }
}
