//! Canonical pure-fact event envelope (`schema_version = 2`).
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;

pub const SCHEMA_VERSION: u32 = 2;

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

/// Canonical serialized event record written to `events.jsonl` / `facts.jsonl`.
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
}
