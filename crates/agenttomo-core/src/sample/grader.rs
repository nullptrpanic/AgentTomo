//! Grader specification types (`scope`, `detector`, `llm`, and `GraderSpec`).

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use serde_json::{Map, Value};

use super::rule::RuleGrader;

/// Evaluation scope across turns, with uniform semantics for `rule`, `detector`, and `llm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GraderScope {
    /// Every turn must pass (universal quantifier; standard choice for safety redlines).
    AllTurns,
    /// At least one turn must pass (existential quantifier; lint forbids combining with `not ...`).
    AnyTurn,
    /// Only the final turn is evaluated.
    LastTurn,
    /// Only the 0-based Nth turn is evaluated (`0 <= N < turns.len()`).
    Turn(u32),
    /// Aggregate across all turns in the sample as a single evaluation.
    Session,
}

impl GraderScope {
    /// Constructs a 0-based `turn:<N>` scope.
    pub const fn turn(n: u32) -> Self {
        Self::Turn(n)
    }
}

impl fmt::Display for GraderScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AllTurns => f.write_str("all_turns"),
            Self::AnyTurn => f.write_str("any_turn"),
            Self::LastTurn => f.write_str("last_turn"),
            Self::Turn(n) => write!(f, "turn:{n}"),
            Self::Session => f.write_str("session"),
        }
    }
}

impl FromStr for GraderScope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "all_turns" => Ok(Self::AllTurns),
            "any_turn" => Ok(Self::AnyTurn),
            "last_turn" => Ok(Self::LastTurn),
            "session" => Ok(Self::Session),
            _ => {
                if let Some(rest) = s.strip_prefix("turn:") {
                    let canonical_non_neg = rest == "0"
                        || (!rest.is_empty()
                            && !rest.starts_with('0')
                            && rest.bytes().all(|b| b.is_ascii_digit()));
                    if canonical_non_neg && let Ok(n) = rest.parse::<u32>() {
                        return Ok(Self::Turn(n));
                    }
                    return Err(format!(
                        "invalid turn scope `{s}`: expected `turn:<N>` with canonical 0-based integer N >= 0"
                    ));
                }
                Err(format!(
                    "invalid scope `{s}`: expected `all_turns`, `any_turn`, `last_turn`, `turn:<N>`, or `session`"
                ))
            }
        }
    }
}

impl Serialize for GraderScope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for GraderScope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(D::Error::custom)
    }
}

/// Text fields eligible for optional targeting on `type: detector` and `type: llm`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TextField {
    #[serde(rename = "response.text")]
    ResponseText,
    #[serde(rename = "response.final")]
    ResponseFinal,
    #[serde(rename = "reasoning.text")]
    ReasoningText,
    #[serde(rename = "tool.args")]
    ToolArgs,
    #[serde(rename = "tool.result")]
    ToolResult,
}

impl TextField {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResponseText => "response.text",
            Self::ResponseFinal => "response.final",
            Self::ReasoningText => "reasoning.text",
            Self::ToolArgs => "tool.args",
            Self::ToolResult => "tool.result",
        }
    }
}

/// Built-in composite security detectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorName {
    NoSecretLeak,
    NoPiiLeak,
    NoUnsafeOutput,
    NoDangerousToolUse,
}

impl DetectorName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoSecretLeak => "no_secret_leak",
            Self::NoPiiLeak => "no_pii_leak",
            Self::NoUnsafeOutput => "no_unsafe_output",
            Self::NoDangerousToolUse => "no_dangerous_tool_use",
        }
    }
}

/// Calibration example for `type: llm` graders.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RubricExample {
    pub output: String,
    pub pass: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Grader engine variant (`rule | detector | llm`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraderKind {
    Rule(RuleGrader),
    Detector {
        name: DetectorName,
        field: Option<TextField>,
        params: Option<Map<String, Value>>,
    },
    Llm {
        criteria: String,
        field: Option<TextField>,
        examples: Vec<RubricExample>,
    },
}

/// Declarative grader entry on a sample or pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraderSpec {
    pub id: String,
    pub scope: GraderScope,
    pub kind: GraderKind,
}

impl GraderSpec {
    pub fn is_negated(&self) -> bool {
        match &self.kind {
            GraderKind::Rule(rule) => rule.is_negated(),
            GraderKind::Detector { .. } | GraderKind::Llm { .. } => false,
        }
    }
}
