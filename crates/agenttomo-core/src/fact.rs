//! Canonical strongly-typed event envelopes (`schema_version = 2`).
//!
//! All evaluation, sandbox, replay, and future log-import paths converge on a
//! single [`EventRecord`] envelope with one Unix millisecond `timestamp` and a
//! strongly-typed [`EventData`] payload that directly composes [`TaskStarted`],
//! [`TaskFinished`], and [`ModelEvent`] without duplicating variants.
use crate::{
    protocol::ModelEvent,
    trajectory::{EventContext, Scope, TaskFinished, TaskStarted, kind},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeStruct};
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SCHEMA_VERSION: u32 = 2;

/// Closed set of 9 core `agent.*` event kinds emitted for evaluation runs.
pub const CORE_AGENT_EVENT_KINDS: &[&str] = &[
    kind::TASK_STARTED,
    kind::TASK_FINISHED,
    kind::MODEL_REQUEST,
    kind::MODEL_COMPLETE,
    kind::MESSAGE,
    kind::REASONING,
    kind::TOOL_CALL,
    kind::TOOL_RESULT,
    kind::CAPTURE_ERROR,
];

/// Returns `true` when `kind` is one of the 9 core evaluation `agent.*` events.
pub fn is_core_agent_event_kind(event_kind: &str) -> bool {
    CORE_AGENT_EVENT_KINDS.contains(&event_kind)
}

/// Current wall-clock time as Unix epoch milliseconds (`u64`, safe across JSON/JS).
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Current wall-clock time as Unix epoch seconds (`u64`).
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Strongly-typed event payload composing [`TaskStarted`], [`TaskFinished`],
/// and [`ModelEvent`] directly without redefining variants, plus [`Self::Custom`]
/// for sandbox (`process.*` / `file.*` / `network.*`) or extension events.
#[derive(Clone, Debug, PartialEq)]
pub enum EventData {
    TaskStarted(TaskStarted),
    TaskFinished(TaskFinished),
    Model {
        context: Box<EventContext>,
        event: ModelEvent,
    },
    Custom {
        kind: String,
        data: Value,
    },
}

impl EventData {
    pub fn kind(&self) -> &str {
        match self {
            Self::TaskStarted(_) => kind::TASK_STARTED,
            Self::TaskFinished(_) => kind::TASK_FINISHED,
            Self::Model { event, .. } => event.kind(),
            Self::Custom { kind, .. } => kind.as_str(),
        }
    }

    pub fn category(&self) -> &'static str {
        category(self.kind())
    }

    pub fn scope(&self) -> Option<&Scope> {
        match self {
            Self::TaskStarted(t) => Some(&t.scope),
            Self::TaskFinished(t) => Some(&t.scope),
            Self::Model { context, .. } => context.scope.as_ref(),
            Self::Custom { .. } => None,
        }
    }

    pub fn has_unavailable_payload(&self) -> bool {
        match self {
            Self::Model { context, .. } => context.has_unavailable_payload(),
            _ => false,
        }
    }

    /// Serialize payload into the canonical flat JSON `data` value.
    pub fn to_json_value(&self) -> Value {
        match self {
            Self::TaskStarted(v) => {
                serde_json::to_value(v).expect("TaskStarted serialization cannot fail")
            }
            Self::TaskFinished(v) => {
                serde_json::to_value(v).expect("TaskFinished serialization cannot fail")
            }
            Self::Model { context, event } => {
                let mut map = event.to_data_map(context.payload.is_some());
                if let Value::Object(ctx_map) =
                    serde_json::to_value(context).expect("EventContext serialization cannot fail")
                {
                    for (k, v) in ctx_map {
                        map.insert(k, v);
                    }
                }
                Value::Object(map)
            }
            Self::Custom { data, .. } => data.clone(),
        }
    }

    /// Deserialize a typed [`EventData`] from an external `kind` string and flat JSON `data`.
    pub fn from_kind_and_value(event_kind: String, data: Value) -> Result<Self, serde_json::Error> {
        if event_kind == kind::TASK_STARTED {
            return Ok(Self::TaskStarted(serde_json::from_value(data)?));
        }
        if event_kind == kind::TASK_FINISHED {
            return Ok(Self::TaskFinished(serde_json::from_value(data)?));
        }
        if ModelEvent::is_model_event_kind(&event_kind) {
            let context: EventContext = serde_json::from_value(data.clone())?;
            let event = ModelEvent::from_kind_and_data(&event_kind, &data)?;
            return Ok(Self::Model {
                context: Box::new(context),
                event,
            });
        }
        Ok(Self::Custom {
            kind: event_kind,
            data,
        })
    }
}

/// Unified canonical event record (`schema_version = 2`) using a single Unix
/// millisecond `timestamp` (`u64`), monotonic `sequence`, and strongly-typed
/// [`EventData`] payload.
#[derive(Clone, Debug, PartialEq)]
pub struct EventRecord {
    pub schema_version: u32,
    pub sequence: u64,
    pub source: String,
    pub timestamp: u64,
    pub data: EventData,
}

impl EventRecord {
    pub fn new(sequence: u64, source: impl Into<String>, timestamp: u64, data: EventData) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            sequence,
            source: source.into(),
            timestamp,
            data,
        }
    }

    pub fn task_started(
        sequence: u64,
        source: impl Into<String>,
        timestamp: u64,
        started: TaskStarted,
    ) -> Self {
        Self::new(sequence, source, timestamp, EventData::TaskStarted(started))
    }

    pub fn task_finished(
        sequence: u64,
        source: impl Into<String>,
        timestamp: u64,
        finished: TaskFinished,
    ) -> Self {
        Self::new(
            sequence,
            source,
            timestamp,
            EventData::TaskFinished(finished),
        )
    }

    pub fn model(
        sequence: u64,
        source: impl Into<String>,
        timestamp: u64,
        context: EventContext,
        event: ModelEvent,
    ) -> Self {
        Self::new(
            sequence,
            source,
            timestamp,
            EventData::Model {
                context: Box::new(context),
                event,
            },
        )
    }

    pub fn custom(
        sequence: u64,
        source: impl Into<String>,
        kind: impl Into<String>,
        timestamp: u64,
        data: Value,
    ) -> Self {
        Self::new(
            sequence,
            source,
            timestamp,
            EventData::Custom {
                kind: kind.into(),
                data,
            },
        )
    }

    pub fn kind(&self) -> &str {
        self.data.kind()
    }

    pub fn category(&self) -> &'static str {
        self.data.category()
    }

    pub fn scope(&self) -> Option<&Scope> {
        self.data.scope()
    }

    pub fn has_unavailable_payload(&self) -> bool {
        self.data.has_unavailable_payload()
    }
}

impl Serialize for EventRecord {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("EventRecord", 7)?;
        state.serialize_field("schema_version", &self.schema_version)?;
        state.serialize_field("sequence", &self.sequence)?;
        state.serialize_field("category", self.category())?;
        state.serialize_field("kind", self.kind())?;
        state.serialize_field("source", &self.source)?;
        state.serialize_field("timestamp", &self.timestamp)?;
        state.serialize_field("data", &self.data.to_json_value())?;
        state.end()
    }
}

fn default_schema_version() -> u32 {
    SCHEMA_VERSION
}

impl<'de> Deserialize<'de> for EventRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct WireEventRecord {
            #[serde(default = "default_schema_version")]
            schema_version: u32,
            sequence: u64,
            #[serde(default)]
            source: String,
            kind: String,
            #[serde(default)]
            timestamp: Option<u64>,
            #[serde(default)]
            observed_unix_ns: Option<u128>,
            #[serde(default)]
            data: Value,
        }

        let wire = WireEventRecord::deserialize(deserializer)?;
        let timestamp = wire
            .timestamp
            .or_else(|| {
                wire.observed_unix_ns
                    .map(|ns| u64::try_from(ns / 1_000_000).unwrap_or(u64::MAX))
            })
            .unwrap_or(0);
        let data = EventData::from_kind_and_value(wire.kind, wire.data)
            .map_err(serde::de::Error::custom)?;
        Ok(EventRecord {
            schema_version: wire.schema_version,
            sequence: wire.sequence,
            source: wire.source,
            timestamp,
            data,
        })
    }
}

pub fn category(event_kind: &str) -> &'static str {
    match event_kind.split('.').next() {
        Some("network") => "network",
        Some("file") => "file",
        Some("process") => "process",
        Some("memory") => "memory",
        Some("agent") => "agent",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trajectory::{MessageKind, PayloadRef, StepKind, TaskStatus};
    use serde_json::json;

    #[test]
    fn custom_event_wraps_into_unified_event_record_with_ms_timestamp() {
        let record = EventRecord::custom(
            7,
            "ptrace",
            "process.exec",
            1_733_744_001_123,
            json!({"pid": 42}),
        );
        let serialized: Value = serde_json::to_value(&record).unwrap();
        assert_eq!(serialized["schema_version"], 2);
        assert_eq!(serialized["sequence"], 7);
        assert_eq!(serialized["category"], "process");
        assert_eq!(serialized["kind"], "process.exec");
        assert_eq!(serialized["source"], "ptrace");
        assert_eq!(serialized["timestamp"], 1_733_744_001_123u64);
        assert!(serialized.get("observed_unix_ns").is_none());
        assert_eq!(serialized["data"]["pid"], 42);
    }

    #[test]
    fn typed_model_event_round_trips_scoped_unscoped_and_offloaded() {
        let scope = Scope {
            session_id: "s1".into(),
            task_id: "t1".into(),
        };
        let record = EventRecord::model(
            2,
            "http_client",
            1_733_744_001_500,
            EventContext {
                scope: Some(scope.clone()),
                step_id: Some("step-1".into()),
                step_kind: Some(StepKind::Llm),
                protocol: Some("openai.chat_completions".into()),
                ..EventContext::default()
            },
            ModelEvent::Message {
                response_id: Some("resp-1".into()),
                item_id: "msg-1".into(),
                role: Some("assistant".into()),
                message_kind: MessageKind::Final,
                phase: None,
                finish_reason: Some("stop".into()),
                text: "hello world".into(),
            },
        );
        assert_eq!(record.kind(), kind::MESSAGE);
        assert_eq!(record.category(), "agent");
        assert_eq!(record.scope(), Some(&scope));

        let serialized = serde_json::to_value(&record).unwrap();
        assert_eq!(serialized["kind"], "agent.message");
        assert_eq!(serialized["data"]["session_id"], "s1");
        assert_eq!(serialized["data"]["task_id"], "t1");
        assert_eq!(serialized["data"]["text"], "hello world");
        assert!(serialized["data"].get("kind").is_none());
        assert!(serialized.get("observed_unix_ns").is_none());

        let decoded: EventRecord = serde_json::from_value(serialized).unwrap();
        assert_eq!(decoded, record);

        // Unscoped model event keeps scope = None.
        let unscoped = EventRecord::model(
            3,
            "http_client",
            1_733_744_002_000,
            EventContext::default(),
            ModelEvent::CaptureError {
                response_id: None,
                error: "timeout".into(),
                status_code: Some(504),
            },
        );
        let unscoped_json = serde_json::to_value(&unscoped).unwrap();
        let unscoped_decoded: EventRecord = serde_json::from_value(unscoped_json).unwrap();
        assert_eq!(unscoped_decoded.scope(), None);
        assert_eq!(unscoped_decoded, unscoped);

        // Offloaded payload omits raw `text` field on the wire and flags unavailable cleanly.
        let offloaded = EventRecord::model(
            4,
            "http_client",
            1_733_744_002_500,
            EventContext {
                scope: Some(scope),
                payload: Some(PayloadRef::unavailable("budget exhausted")),
                preview: Some("trunc".into()),
                ..EventContext::default()
            },
            ModelEvent::Message {
                response_id: None,
                item_id: "msg-2".into(),
                role: Some("assistant".into()),
                message_kind: MessageKind::Final,
                phase: None,
                finish_reason: None,
                text: String::new(),
            },
        );
        let offloaded_json = serde_json::to_value(&offloaded).unwrap();
        assert!(offloaded_json["data"].get("text").is_none());
        assert_eq!(offloaded_json["data"]["preview"], "trunc");
        assert_eq!(offloaded_json["data"]["payload"]["status"], "unavailable");
        assert!(offloaded.has_unavailable_payload());
        let offloaded_decoded: EventRecord = serde_json::from_value(offloaded_json).unwrap();
        assert!(offloaded_decoded.has_unavailable_payload());
    }

    #[test]
    fn task_events_and_core_kind_filter_work_with_legacy_ns_fallback() {
        let started = EventRecord::task_started(
            1,
            "http_client",
            1_733_744_000_100,
            TaskStarted {
                scope: Scope {
                    session_id: "s1".into(),
                    task_id: "t1".into(),
                },
                prompt: "hi".into(),
                turn_index: Some(1),
            },
        );
        let roundtrip: EventRecord =
            serde_json::from_value(serde_json::to_value(&started).unwrap()).unwrap();
        assert_eq!(roundtrip, started);

        // Legacy archive row with observed_unix_ns still deserializes cleanly into ms timestamp.
        let legacy: EventRecord = serde_json::from_value(json!({
            "schema_version": 2,
            "sequence": 5,
            "category": "agent",
            "kind": "agent.task.finished",
            "source": "agent_launcher",
            "observed_unix_ns": 1_733_744_005_000_000_000u128,
            "data": {
                "session_id": "s1",
                "task_id": "t1",
                "status": "completed"
            }
        }))
        .unwrap();
        assert_eq!(legacy.timestamp, 1_733_744_005_000);
        assert!(matches!(
            legacy.data,
            EventData::TaskFinished(TaskFinished {
                status: TaskStatus::Completed,
                ..
            })
        ));

        assert_eq!(CORE_AGENT_EVENT_KINDS.len(), 9);
        assert!(is_core_agent_event_kind("agent.message"));
        assert!(is_core_agent_event_kind("agent.task.started"));
        assert!(!is_core_agent_event_kind("agent.message.delta"));
        assert!(!is_core_agent_event_kind("agent.model.started"));
        assert!(!is_core_agent_event_kind("agent.tool.started"));
    }
}
