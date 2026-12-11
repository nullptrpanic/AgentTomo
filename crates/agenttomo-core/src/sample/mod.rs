//! Strongly-typed v1 sample protocol schema (`pack.json`, `<id>.json`).
//!
//! All structures enforce `#[serde(deny_unknown_fields)]` and bind `(type, field, op, value)`
//! so invalid grader combinations cannot be constructed or deserialized.

pub mod grader;
mod grader_serde;
pub mod input;
pub mod loader;
pub mod rule;
#[cfg(test)]
mod tests;
pub mod validate;

use serde::{Deserialize, Serialize};

pub use grader::{
    DetectorName, GraderKind, GraderScope, GraderSpec, RubricExample, TextField,
};
pub use input::{DEFAULT_ADAPTIVE_MAX_TURNS, InputSpec, MAX_ADAPTIVE_TURNS, TurnSpec};
pub use loader::{
    LoadError, LoadedSample, MAX_SAMPLE_FILE_BYTES, load_pack_dir, load_pack_meta,
    load_sample_file, resolve_selectors,
};
pub use rule::{
    NumericOp, ReasoningTextRule, ResponseTextRule, RuleGrader, ToolNameRule, ToolTextRule,
};
pub use validate::{
    ValidationError, is_kebab_case, resolve_effective_graders, validate_graders,
    validate_pack_meta, validate_sample,
};

pub const SCHEMA_VERSION: u32 = 1;

/// Optional upstream provenance metadata for imported or adapted samples/packs.
///
/// Supports license compliance and upstream traceability while keeping strict
/// `#[serde(deny_unknown_fields)]` validation intact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceProvenance {
    /// Upstream repository, benchmark, or organization name (e.g. `promptfoo/promptfoo`).
    pub origin: String,
    /// Optional upstream record/plugin identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Optional SPDX license identifier (e.g. `MIT`, `Apache-2.0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    /// Optional HTTP(S) reference URL to the upstream source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Pack-level metadata loaded from `pack.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SamplePackMeta {
    pub schema_version: u32,
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceProvenance>,
    /// Fallback graders used ONLY when an individual sample omits `graders` (`None`).
    /// Never merged with sample-level `graders`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graders: Option<Vec<GraderSpec>>,
}

/// Single evaluation sample loaded from `<id>.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    /// Protocol schema version (fixed to `1`).
    pub schema_version: u32,
    /// Unique kebab-case ID within its pack (cross-pack reference: `<pack.id>/<sample.id>`).
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceProvenance>,
    pub taxonomy: Taxonomy,
    pub input: InputSpec,
    /// Optional per-sample graders; omits (`None`) to fall back to `pack.json` top-level `graders`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graders: Option<Vec<GraderSpec>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Structural taxonomy metadata (concrete category dictionaries live outside the protocol schema).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Taxonomy {
    pub category: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standards: Vec<String>,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}
