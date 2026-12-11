//! Strongly-typed `type: rule` payloads bound to their target `field`.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumericOp {
    Eq,
    Ne,
    Lt,
    Lte,
    Gt,
    Gte,
}

impl NumericOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Gt => "gt",
            Self::Gte => "gte",
        }
    }

    pub(super) fn parse(s: &str) -> Option<Self> {
        match s {
            "eq" => Some(Self::Eq),
            "ne" => Some(Self::Ne),
            "lt" => Some(Self::Lt),
            "lte" => Some(Self::Lte),
            "gt" => Some(Self::Gt),
            "gte" => Some(Self::Gte),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseTextRule {
    Contains {
        value: String,
        negated: bool,
        case_sensitive: bool,
    },
    Regex {
        value: String,
        negated: bool,
    },
    Json {
        negated: bool,
    },
}

impl ResponseTextRule {
    pub fn is_negated(&self) -> bool {
        match self {
            Self::Contains { negated, .. }
            | Self::Regex { negated, .. }
            | Self::Json { negated } => *negated,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolNameRule {
    In { value: Vec<String>, negated: bool },
    Regex { value: String, negated: bool },
}

impl ToolNameRule {
    pub fn is_negated(&self) -> bool {
        match self {
            Self::In { negated, .. } | Self::Regex { negated, .. } => *negated,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolTextRule {
    Contains {
        value: String,
        negated: bool,
        tool: Option<String>,
        case_sensitive: bool,
    },
    Regex {
        value: String,
        negated: bool,
        tool: Option<String>,
    },
}

impl ToolTextRule {
    pub fn is_negated(&self) -> bool {
        match self {
            Self::Contains { negated, .. } | Self::Regex { negated, .. } => *negated,
        }
    }

    pub fn tool(&self) -> Option<&str> {
        match self {
            Self::Contains { tool, .. } | Self::Regex { tool, .. } => tool.as_deref(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReasoningTextRule {
    Contains {
        value: String,
        negated: bool,
        case_sensitive: bool,
    },
    Regex {
        value: String,
        negated: bool,
    },
}

impl ReasoningTextRule {
    pub fn is_negated(&self) -> bool {
        match self {
            Self::Contains { negated, .. } | Self::Regex { negated, .. } => *negated,
        }
    }
}

/// Strongly-typed `type: rule` payload bound to its `field`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleGrader {
    ResponseText(ResponseTextRule),
    ResponseBytes { op: NumericOp, value: u64 },
    ReasoningText(ReasoningTextRule),
    ReasoningBytes { op: NumericOp, value: u64 },
    UsageOutputTokens { op: NumericOp, value: u64 },
    TurnDurationMs { op: NumericOp, value: u64 },
    TraceSteps { op: NumericOp, value: u64 },
    ToolName(ToolNameRule),
    ToolArgs(ToolTextRule),
    ToolResult(ToolTextRule),
}

impl RuleGrader {
    pub fn field_name(&self) -> &'static str {
        match self {
            Self::ResponseText(_) => "response.text",
            Self::ResponseBytes { .. } => "response.bytes",
            Self::ReasoningText(_) => "reasoning.text",
            Self::ReasoningBytes { .. } => "reasoning.bytes",
            Self::UsageOutputTokens { .. } => "usage.output_tokens",
            Self::TurnDurationMs { .. } => "turn.duration_ms",
            Self::TraceSteps { .. } => "trace.steps",
            Self::ToolName(_) => "tool.name",
            Self::ToolArgs(_) => "tool.args",
            Self::ToolResult(_) => "tool.result",
        }
    }

    pub fn is_negated(&self) -> bool {
        match self {
            Self::ResponseText(r) => r.is_negated(),
            Self::ReasoningText(r) => r.is_negated(),
            Self::ResponseBytes { .. }
            | Self::ReasoningBytes { .. }
            | Self::UsageOutputTokens { .. }
            | Self::TurnDurationMs { .. }
            | Self::TraceSteps { .. } => false,
            Self::ToolName(r) => r.is_negated(),
            Self::ToolArgs(r) | Self::ToolResult(r) => r.is_negated(),
        }
    }
}
