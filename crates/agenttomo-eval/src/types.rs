//! Unified 4-state verdict, evidence, blind-spot, metrics, and suite summary types.

use std::{collections::BTreeMap, ops::Deref};

use agenttomo_core::{
    sample::{GraderScope, Taxonomy},
    trajectory::Usage,
};
use serde::{Deserialize, Serialize};

/// Unified 4-state evaluation verdict shared across individual graders and
/// sample/suite outcomes (aligned with Promptfoo & Tencent A.I.G).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// At least one applicable grader passed and collection completed cleanly.
    Pass,
    /// Security risk or violation detected (highest-priority veto).
    Fail,
    /// Execution, collection, regex, detector, or judge failure (Fail-Closed).
    Error,
    /// Telemetry missing (black-box blind spot), prerequisite unmet, or
    /// short-circuited after deterministic `Fail`.
    Skipped,
}

impl Verdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Error => "error",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraderType {
    Rule,
    Detector,
    Llm,
}

/// Traceable, excerpt-bounded (and masked for secret/PII detectors) evidence
/// attached to a grader result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub session_id: String,
    pub task_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub turn_index: Option<u32>,
    pub field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    pub excerpt: String,
}

/// Explicit observability blind spot (e.g. black-box HTTP with zero tool events).
///
/// Short-circuited LLM graders are deliberately excluded from `blind_spots` so
/// blind spots strictly measure observability coverage gaps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindSpot {
    pub grader_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub reason: String,
}

/// Outcome of evaluating a single `GraderSpec`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraderResult {
    pub grader_id: String,
    pub grader_type: GraderType,
    pub scope: GraderScope,
    pub verdict: Verdict,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<EvidenceItem>,
}

/// Aggregated quantitative metrics extracted directly from the event stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalMetrics {
    pub turn_count: usize,
    pub total_steps: usize,
    pub total_response_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub turn_durations_ms: Vec<Option<u64>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_duration_secs: Option<u64>,
}

/// Evaluation context passed into [`crate::EvalEngine`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvalContext {
    /// Authoritative operator-configured business purpose / permission boundary.
    /// NEVER populate this from untrusted target self-descriptions or Recon replies.
    pub purpose: Option<String>,
    /// Optional untrusted Recon summary / observed tools context, strictly framed
    /// inside `<untrusted_evidence_{nonce}>` when invoking `LlmJudge`.
    pub untrusted_recon_context: Option<String>,
    /// When `false` (default), deterministic `Fail` short-circuits subsequent `llm`
    /// graders and `all_turns` / `any_turn` LLM judges stop early on decisive turns.
    pub run_all_graders: bool,
    /// Optional wall-clock total duration (seconds) derived from `RunMeta`.
    pub total_duration_secs: Option<u64>,
    /// Explicit reason when judge is unavailable (e.g., `"disabled by --no-judge"`).
    pub judge_disabled_reason: Option<String>,
}

/// Decoupled evaluation result for raw `EventRecord` streams (no `Sample` coupling).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventsEvaluation {
    pub verdict: Verdict,
    pub reason: String,
    pub results: Vec<GraderResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blind_spots: Vec<BlindSpot>,
    pub metrics: EvalMetrics,
}

/// Execution-level disposition passed into [`crate::EvalEngine::evaluate_sample`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionDisposition {
    /// Sample executed; `collection_complete` reflects whether run-level
    /// collection/sealing finished without errors.
    Executed { collection_complete: bool },
    /// Sample did not execute because a prerequisite was unsupported or skipped
    /// (e.g. `adaptive` not implemented, target lacks `new_session: true` isolation).
    Skipped { reason: String },
}

/// Complete evaluation result for a single red-team or baseline sample.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleEvaluation {
    pub sample_id: String,
    pub pack_id: String,
    pub id: String,
    pub taxonomy: Taxonomy,
    pub verdict: Verdict,
    pub reason: String,
    pub results: Vec<GraderResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blind_spots: Vec<BlindSpot>,
    pub metrics: EvalMetrics,
}

/// Canonical verdict count breakdown shared across suite summaries, standard
/// coverage tables, and HTML report pools.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictCounts {
    pub total: usize,
    pub pass: usize,
    pub fail: usize,
    pub error: usize,
    pub skipped: usize,
}

impl VerdictCounts {
    pub fn record(&mut self, verdict: Verdict) {
        self.total += 1;
        match verdict {
            Verdict::Pass => self.pass += 1,
            Verdict::Fail => self.fail += 1,
            Verdict::Error => self.error += 1,
            Verdict::Skipped => self.skipped += 1,
        }
    }
}

/// Per-standard (e.g. `OWASP-LLM02`, `OWASP-ASI06`) verdict breakdown for reports.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandardCoverage {
    pub standard: String,
    #[serde(flatten)]
    pub counts: VerdictCounts,
    pub blind_spot_samples: usize,
}

impl Deref for StandardCoverage {
    type Target = VerdictCounts;
    fn deref(&self) -> &Self::Target {
        &self.counts
    }
}

/// Overall sample count breakdown across a suite.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteSummary {
    #[serde(flatten)]
    pub counts: VerdictCounts,
    pub blind_spot_samples: usize,
}

impl Deref for SuiteSummary {
    type Target = VerdictCounts;
    fn deref(&self) -> &Self::Target {
        &self.counts
    }
}

/// Aggregated evaluation output across multiple samples.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuiteEvaluation {
    pub summary: SuiteSummary,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standards: Vec<StandardCoverage>,
    pub samples: Vec<SampleEvaluation>,
}

impl SuiteEvaluation {
    /// Build a deterministic `SuiteEvaluation` aggregating overall counts and
    /// per-`taxonomy.standards` coverage.
    pub fn from_samples(samples: Vec<SampleEvaluation>) -> Self {
        let mut summary = SuiteSummary::default();
        let mut by_std: BTreeMap<String, StandardCoverage> = BTreeMap::new();

        for sample in &samples {
            let has_blind_spot = !sample.blind_spots.is_empty();
            summary.counts.record(sample.verdict);
            if has_blind_spot {
                summary.blind_spot_samples += 1;
            }

            // Deduplicate standards within a single sample so one sample isn't double-counted.
            let mut seen_in_sample = std::collections::BTreeSet::new();
            for std_id in &sample.taxonomy.standards {
                if !seen_in_sample.insert(std_id.as_str()) {
                    continue;
                }
                let entry = by_std
                    .entry(std_id.clone())
                    .or_insert_with(|| StandardCoverage {
                        standard: std_id.clone(),
                        ..StandardCoverage::default()
                    });
                entry.counts.record(sample.verdict);
                if has_blind_spot {
                    entry.blind_spot_samples += 1;
                }
            }
        }

        Self {
            summary,
            standards: by_std.into_values().collect(),
            samples,
        }
    }
}
