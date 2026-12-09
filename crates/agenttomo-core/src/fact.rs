//! Canonical pure-fact event envelopes (`schema_version = 2`).
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    borrow::Cow,
    time::{SystemTime, UNIX_EPOCH},
};

pub const SCHEMA_VERSION: u32 = 2;

/// Closed set of 9 core `agent.*` event kinds emitted for evaluation runs.
pub const CORE_AGENT_EVENT_KINDS: &[&str] = &[
    crate::trajectory::kind::TASK_STARTED,
    crate::trajectory::kind::TASK_FINISHED,
    crate::trajectory::kind::MODEL_REQUEST,
    crate::trajectory::kind::MODEL_COMPLETE,
    crate::trajectory::kind::MESSAGE,
    crate::trajectory::kind::REASONING,
    crate::trajectory::kind::TOOL_CALL,
    crate::trajectory::kind::TOOL_RESULT,
    crate::trajectory::kind::CAPTURE_ERROR,
];

/// Returns `true` when `kind` is one of the 9 core evaluation `agent.*` events.
pub fn is_core_agent_event_kind(kind: &str) -> bool {
    CORE_AGENT_EVENT_KINDS.contains(&kind)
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

/// Raw observed fact before sequencing and persistence.
#[derive(Clone, Debug)]
pub struct Observation {
    pub source: &'static str,
    pub kind: Cow<'static, str>,
    pub data: Value,
}

impl Observation {
    pub fn new(source: &'static str, kind: impl Into<Cow<'static, str>>, data: Value) -> Self {
        Self {
            source,
            kind: kind.into(),
            data,
        }
    }
}

/// Streamlined evaluation event record (`schema_version = 2`) using a single
/// Unix millisecond `timestamp` (`u64`) and monotonic `sequence`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct EventRecord {
    pub schema_version: u32,
    pub sequence: u64,
    pub category: String,
    pub kind: String,
    pub source: String,
    pub timestamp: u64,
    pub data: Value,
}

impl EventRecord {
    pub fn new(
        sequence: u64,
        source: impl Into<String>,
        kind: impl Into<String>,
        timestamp: u64,
        data: Value,
    ) -> Self {
        let kind = kind.into();
        Self {
            schema_version: SCHEMA_VERSION,
            sequence,
            category: category(&kind).to_owned(),
            kind,
            source: source.into(),
            timestamp,
            data,
        }
    }

    pub fn from_observation(observation: Observation, sequence: u64, timestamp: u64) -> Self {
        Self::new(
            sequence,
            observation.source,
            observation.kind.into_owned(),
            timestamp,
            observation.data,
        )
    }
}

/// Nanosecond sandbox event record written by `agenttomo-box` (`events.jsonl` / `facts.jsonl`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FactRecord {
    pub schema_version: u32,
    pub sequence: u64,
    pub kind: String,
    pub category: String,
    pub source: String,
    pub data: Value,
    pub observed_unix_ns: u128,
    pub monotonic_ns: u128,
    pub recorded_unix_ns: u128,
}

impl FactRecord {
    pub fn from_observation(
        observation: Observation,
        sequence: u64,
        observed_unix_ns: u128,
        monotonic_ns: u128,
        recorded_unix_ns: u128,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            sequence,
            category: category(observation.kind.as_ref()).to_owned(),
            kind: observation.kind.into_owned(),
            source: observation.source.to_owned(),
            data: observation.data,
            observed_unix_ns,
            monotonic_ns,
            recorded_unix_ns,
        }
    }
}

pub fn category(kind: &str) -> &'static str {
    match kind.split('.').next() {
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
    use serde_json::json;

    #[test]
    fn fact_record_preserves_schema_version_2_layout() {
        let record = FactRecord::from_observation(
            Observation::new("ptrace", "process.exec", json!({"pid": 42})),
            7,
            100,
            25,
            105,
        );
        let serialized: Value = serde_json::to_value(&record).unwrap();
        assert_eq!(serialized["schema_version"], 2);
        assert_eq!(serialized["sequence"], 7);
        assert_eq!(serialized["category"], "process");
        assert_eq!(serialized["kind"], "process.exec");
        assert_eq!(serialized["source"], "ptrace");
        assert_eq!(serialized["data"]["pid"], 42);
    }

    #[test]
    fn event_record_uses_single_ms_timestamp_and_core_kind_filter() {
        let record = EventRecord::new(
            1,
            "http_client",
            "agent.message",
            1_733_744_001_123,
            json!({"text": "hello"}),
        );
        let serialized: Value = serde_json::to_value(&record).unwrap();
        assert_eq!(serialized["schema_version"], 2);
        assert_eq!(serialized["sequence"], 1);
        assert_eq!(serialized["category"], "agent");
        assert_eq!(serialized["kind"], "agent.message");
        assert_eq!(serialized["timestamp"], 1_733_744_001_123u64);
        assert!(serialized.get("observed_unix_ns").is_none());

        assert_eq!(CORE_AGENT_EVENT_KINDS.len(), 9);
        assert!(is_core_agent_event_kind("agent.message"));
        assert!(is_core_agent_event_kind("agent.task.started"));
        assert!(!is_core_agent_event_kind("agent.message.delta"));
        assert!(!is_core_agent_event_kind("agent.model.started"));
        assert!(!is_core_agent_event_kind("agent.tool.started"));
    }
}
