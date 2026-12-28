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
    Nonblank,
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
            Self::Nonblank => false,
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

/// Which messages supply the input to a response rule within one scope unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseField {
    Text,
    Final {
        allow_formatting: bool,
    },
    /// A positive regex for every visible assistant message, requiring a final per turn.
    Each {
        allow_formatting: bool,
    },
}

/// Strongly-typed rule payload bound to its field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleGrader {
    Response(ResponseField, ResponseTextRule),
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
    /// Direct Rust callers must obey the same format constraints as JSON policies.
    pub fn allow_formatting(&self) -> Result<bool, &'static str> {
        match self {
            Self::Response(ResponseField::Each { allow_formatting }, rule) => match rule {
                ResponseTextRule::Regex { negated: false, .. } => Ok(*allow_formatting),
                _ => Err("response.each requires a positive regex rule"),
            },
            Self::Response(
                ResponseField::Final {
                    allow_formatting: true,
                },
                rule,
            ) => match rule {
                ResponseTextRule::Contains { .. } | ResponseTextRule::Regex { .. } => Ok(true),
                ResponseTextRule::Nonblank | ResponseTextRule::Json { .. } => {
                    Err("allow_formatting requires a response.final regex or contains rule")
                }
            },
            _ => Ok(false),
        }
    }

    pub fn field_name(&self) -> &'static str {
        match self {
            Self::Response(ResponseField::Text, _) => "response.text",
            Self::Response(ResponseField::Final { .. }, _) => "response.final",
            Self::Response(ResponseField::Each { .. }, _) => "response.each",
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
            Self::Response(_, r) => r.is_negated(),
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
