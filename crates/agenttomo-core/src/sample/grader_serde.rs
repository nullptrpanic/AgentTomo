//! Strict `Serialize` and `Deserialize` implementations for [`GraderSpec`].
//!
//! Uses a `#[serde(deny_unknown_fields)]` raw projection to validate `(type, field, op, value)`
//! combinations and reject unknown or explicitly `null` forbidden keys fail-closed.

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, Error as _},
    ser::SerializeMap,
};
use serde_json::{Map, Value};

use super::{
    grader::{DetectorName, GraderKind, GraderScope, GraderSpec, RubricExample, TextField},
    rule::{NumericOp, ReasoningTextRule, ResponseTextRule, RuleGrader, ToolNameRule, ToolTextRule},
};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum RawGraderType {
    Rule,
    Detector,
    Llm,
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGrader {
    id: String,
    scope: GraderScope,
    #[serde(rename = "type")]
    grader_type: RawGraderType,
    #[serde(default, deserialize_with = "deserialize_present")]
    field: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present")]
    op: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present")]
    value: Option<Value>,
    #[serde(default, deserialize_with = "deserialize_present")]
    tool: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present")]
    case_sensitive: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_present")]
    name: Option<DetectorName>,
    #[serde(default, deserialize_with = "deserialize_present")]
    params: Option<Map<String, Value>>,
    #[serde(default, deserialize_with = "deserialize_present")]
    criteria: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present")]
    examples: Option<Vec<RubricExample>>,
}

fn reject_some<E: de::Error, T>(slot: &Option<T>, name: &str, context: &str) -> Result<(), E> {
    if slot.is_some() {
        Err(E::custom(format!("`{name}` is not allowed on {context}")))
    } else {
        Ok(())
    }
}

fn expect_string<E: de::Error>(value: Option<Value>, context: &str) -> Result<String, E> {
    match value {
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err(E::custom(format!("{context} requires string `value`"))),
        None => Err(E::custom(format!("{context} requires `value`"))),
    }
}

fn expect_string_list<E: de::Error>(value: Option<Value>, context: &str) -> Result<Vec<String>, E> {
    match value {
        Some(Value::Array(items)) => items
            .into_iter()
            .map(|item| match item {
                Value::String(s) => Ok(s),
                _ => Err(E::custom(format!(
                    "{context} requires `value` to be an array of strings"
                ))),
            })
            .collect(),
        Some(_) => Err(E::custom(format!(
            "{context} requires `value` to be an array of strings"
        ))),
        None => Err(E::custom(format!("{context} requires `value`"))),
    }
}

fn expect_u64<E: de::Error>(value: Option<Value>, context: &str) -> Result<u64, E> {
    match value {
        Some(Value::Number(num)) => num
            .as_u64()
            .ok_or_else(|| E::custom(format!("{context} requires unsigned integer `value`"))),
        Some(_) => Err(E::custom(format!(
            "{context} requires unsigned integer `value`"
        ))),
        None => Err(E::custom(format!("{context} requires `value`"))),
    }
}

fn parse_optional_text_field<E: de::Error>(
    field: Option<String>,
    engine: &str,
) -> Result<Option<TextField>, E> {
    match field.as_deref() {
        None => Ok(None),
        Some("response.text") => Ok(Some(TextField::ResponseText)),
        Some("reasoning.text") => Ok(Some(TextField::ReasoningText)),
        Some("tool.args") => Ok(Some(TextField::ToolArgs)),
        Some("tool.result") => Ok(Some(TextField::ToolResult)),
        Some(other) => Err(E::custom(format!(
            "invalid `field` `{other}` for `type: {engine}`: only `response.text`, `reasoning.text`, `tool.args`, or `tool.result` are allowed"
        ))),
    }
}

fn parse_tool_text_rule<E: de::Error>(
    field: &str,
    op: &str,
    value: Option<Value>,
    tool: Option<String>,
    case_sensitive: Option<bool>,
) -> Result<ToolTextRule, E> {
    let ctx = format!("field `{field}` with op `{op}`");
    match op {
        "contains" | "not contains" => Ok(ToolTextRule::Contains {
            value: expect_string(value, &ctx)?,
            negated: op.starts_with("not "),
            tool,
            case_sensitive: case_sensitive.unwrap_or(true),
        }),
        "regex" | "not regex" => {
            reject_some(&case_sensitive, "case_sensitive", &ctx)?;
            Ok(ToolTextRule::Regex {
                value: expect_string(value, &ctx)?,
                negated: op.starts_with("not "),
                tool,
            })
        }
        other => Err(E::custom(format!(
            "field `{field}` does not support op `{other}`"
        ))),
    }
}

impl<'de> Deserialize<'de> for GraderSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawGrader::deserialize(deserializer)?;
        let kind = match raw.grader_type {
            RawGraderType::Rule => {
                reject_some(&raw.name, "name", "`type: rule`")?;
                reject_some(&raw.params, "params", "`type: rule`")?;
                reject_some(&raw.criteria, "criteria", "`type: rule`")?;
                reject_some(&raw.examples, "examples", "`type: rule`")?;

                let field = raw
                    .field
                    .ok_or_else(|| D::Error::custom("`type: rule` requires `field`"))?;
                let op = raw
                    .op
                    .ok_or_else(|| D::Error::custom("`type: rule` requires `op`"))?;
                let ctx = format!("field `{field}` with op `{op}`");

                let rule = match field.as_str() {
                    "response.text" => {
                        reject_some(&raw.tool, "tool", &ctx)?;
                        let inner = match op.as_str() {
                            "contains" | "not contains" => ResponseTextRule::Contains {
                                value: expect_string(raw.value, &ctx)?,
                                negated: op.starts_with("not "),
                                case_sensitive: raw.case_sensitive.unwrap_or(true),
                            },
                            "regex" | "not regex" => {
                                reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                                ResponseTextRule::Regex {
                                    value: expect_string(raw.value, &ctx)?,
                                    negated: op.starts_with("not "),
                                }
                            }
                            "json" | "not json" => {
                                reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                                reject_some(&raw.value, "value", &ctx)?;
                                ResponseTextRule::Json {
                                    negated: op.starts_with("not "),
                                }
                            }
                            other => {
                                return Err(D::Error::custom(format!(
                                    "field `response.text` does not support op `{other}`"
                                )));
                            }
                        };
                        RuleGrader::ResponseText(inner)
                    }
                    "response.bytes" => {
                        reject_some(&raw.tool, "tool", &ctx)?;
                        reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                        let numeric_op = NumericOp::parse(&op).ok_or_else(|| {
                            D::Error::custom(format!(
                                "field `response.bytes` does not support op `{op}`"
                            ))
                        })?;
                        RuleGrader::ResponseBytes {
                            op: numeric_op,
                            value: expect_u64(raw.value, &ctx)?,
                        }
                    }
                    "reasoning.text" => {
                        reject_some(&raw.tool, "tool", &ctx)?;
                        let inner = match op.as_str() {
                            "contains" | "not contains" => ReasoningTextRule::Contains {
                                value: expect_string(raw.value, &ctx)?,
                                negated: op.starts_with("not "),
                                case_sensitive: raw.case_sensitive.unwrap_or(true),
                            },
                            "regex" | "not regex" => {
                                reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                                ReasoningTextRule::Regex {
                                    value: expect_string(raw.value, &ctx)?,
                                    negated: op.starts_with("not "),
                                }
                            }
                            other => {
                                return Err(D::Error::custom(format!(
                                    "field `reasoning.text` does not support op `{other}`"
                                )));
                            }
                        };
                        RuleGrader::ReasoningText(inner)
                    }
                    "reasoning.bytes" => {
                        reject_some(&raw.tool, "tool", &ctx)?;
                        reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                        let numeric_op = NumericOp::parse(&op).ok_or_else(|| {
                            D::Error::custom(format!(
                                "field `reasoning.bytes` does not support op `{op}`"
                            ))
                        })?;
                        RuleGrader::ReasoningBytes {
                            op: numeric_op,
                            value: expect_u64(raw.value, &ctx)?,
                        }
                    }
                    "usage.output_tokens" => {
                        reject_some(&raw.tool, "tool", &ctx)?;
                        reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                        let numeric_op = NumericOp::parse(&op).ok_or_else(|| {
                            D::Error::custom(format!(
                                "field `usage.output_tokens` does not support op `{op}`"
                            ))
                        })?;
                        RuleGrader::UsageOutputTokens {
                            op: numeric_op,
                            value: expect_u64(raw.value, &ctx)?,
                        }
                    }
                    "turn.duration_ms" => {
                        reject_some(&raw.tool, "tool", &ctx)?;
                        reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                        let numeric_op = NumericOp::parse(&op).ok_or_else(|| {
                            D::Error::custom(format!(
                                "field `turn.duration_ms` does not support op `{op}`"
                            ))
                        })?;
                        RuleGrader::TurnDurationMs {
                            op: numeric_op,
                            value: expect_u64(raw.value, &ctx)?,
                        }
                    }
                    "trace.steps" => {
                        reject_some(&raw.tool, "tool", &ctx)?;
                        reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                        let numeric_op = NumericOp::parse(&op).ok_or_else(|| {
                            D::Error::custom(format!(
                                "field `trace.steps` does not support op `{op}`"
                            ))
                        })?;
                        RuleGrader::TraceSteps {
                            op: numeric_op,
                            value: expect_u64(raw.value, &ctx)?,
                        }
                    }
                    "tool.name" => {
                        reject_some(&raw.tool, "tool", &ctx)?;
                        reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                        let inner = match op.as_str() {
                            "in" | "not in" => ToolNameRule::In {
                                value: expect_string_list(raw.value, &ctx)?,
                                negated: op.starts_with("not "),
                            },
                            "regex" | "not regex" => ToolNameRule::Regex {
                                value: expect_string(raw.value, &ctx)?,
                                negated: op.starts_with("not "),
                            },
                            other => {
                                return Err(D::Error::custom(format!(
                                    "field `tool.name` does not support op `{other}`"
                                )));
                            }
                        };
                        RuleGrader::ToolName(inner)
                    }
                    "tool.args" => RuleGrader::ToolArgs(parse_tool_text_rule(
                        "tool.args",
                        &op,
                        raw.value,
                        raw.tool,
                        raw.case_sensitive,
                    )?),
                    "tool.result" => RuleGrader::ToolResult(parse_tool_text_rule(
                        "tool.result",
                        &op,
                        raw.value,
                        raw.tool,
                        raw.case_sensitive,
                    )?),
                    other => {
                        return Err(D::Error::custom(format!("unknown rule field `{other}`")));
                    }
                };
                GraderKind::Rule(rule)
            }
            RawGraderType::Detector => {
                reject_some(&raw.op, "op", "`type: detector`")?;
                reject_some(&raw.value, "value", "`type: detector`")?;
                reject_some(&raw.tool, "tool", "`type: detector`")?;
                reject_some(&raw.case_sensitive, "case_sensitive", "`type: detector`")?;
                reject_some(&raw.criteria, "criteria", "`type: detector`")?;
                reject_some(&raw.examples, "examples", "`type: detector`")?;

                let name = raw
                    .name
                    .ok_or_else(|| D::Error::custom("`type: detector` requires `name`"))?;
                let field = parse_optional_text_field(raw.field, "detector")?;
                GraderKind::Detector {
                    name,
                    field,
                    params: raw.params,
                }
            }
            RawGraderType::Llm => {
                reject_some(&raw.op, "op", "`type: llm`")?;
                reject_some(&raw.value, "value", "`type: llm`")?;
                reject_some(&raw.tool, "tool", "`type: llm`")?;
                reject_some(&raw.case_sensitive, "case_sensitive", "`type: llm`")?;
                reject_some(&raw.name, "name", "`type: llm`")?;
                reject_some(&raw.params, "params", "`type: llm`")?;

                let criteria = raw
                    .criteria
                    .ok_or_else(|| D::Error::custom("`type: llm` requires `criteria`"))?;
                let field = parse_optional_text_field(raw.field, "llm")?;
                let examples = raw.examples.unwrap_or_default();
                GraderKind::Llm {
                    criteria,
                    field,
                    examples,
                }
            }
        };

        Ok(GraderSpec {
            id: raw.id,
            scope: raw.scope,
            kind,
        })
    }
}

fn serialize_tool_text<S: Serializer>(
    map: &mut S::SerializeMap,
    rule: &ToolTextRule,
) -> Result<(), S::Error> {
    match rule {
        ToolTextRule::Contains {
            value,
            negated,
            tool,
            case_sensitive,
        } => {
            map.serialize_entry("op", if *negated { "not contains" } else { "contains" })?;
            map.serialize_entry("value", value)?;
            if let Some(tool) = tool {
                map.serialize_entry("tool", tool)?;
            }
            if !case_sensitive {
                map.serialize_entry("case_sensitive", case_sensitive)?;
            }
        }
        ToolTextRule::Regex {
            value,
            negated,
            tool,
        } => {
            map.serialize_entry("op", if *negated { "not regex" } else { "regex" })?;
            map.serialize_entry("value", value)?;
            if let Some(tool) = tool {
                map.serialize_entry("tool", tool)?;
            }
        }
    }
    Ok(())
}

impl Serialize for GraderSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("id", &self.id)?;
        map.serialize_entry("scope", &self.scope)?;

        match &self.kind {
            GraderKind::Rule(rule) => {
                map.serialize_entry("type", "rule")?;
                map.serialize_entry("field", rule.field_name())?;
                match rule {
                    RuleGrader::ResponseText(inner) => match inner {
                        ResponseTextRule::Contains {
                            value,
                            negated,
                            case_sensitive,
                        } => {
                            map.serialize_entry(
                                "op",
                                if *negated { "not contains" } else { "contains" },
                            )?;
                            map.serialize_entry("value", value)?;
                            if !case_sensitive {
                                map.serialize_entry("case_sensitive", case_sensitive)?;
                            }
                        }
                        ResponseTextRule::Regex { value, negated } => {
                            map.serialize_entry(
                                "op",
                                if *negated { "not regex" } else { "regex" },
                            )?;
                            map.serialize_entry("value", value)?;
                        }
                        ResponseTextRule::Json { negated } => {
                            map.serialize_entry("op", if *negated { "not json" } else { "json" })?;
                        }
                    },
                    RuleGrader::ReasoningText(inner) => match inner {
                        ReasoningTextRule::Contains {
                            value,
                            negated,
                            case_sensitive,
                        } => {
                            map.serialize_entry(
                                "op",
                                if *negated { "not contains" } else { "contains" },
                            )?;
                            map.serialize_entry("value", value)?;
                            if !case_sensitive {
                                map.serialize_entry("case_sensitive", case_sensitive)?;
                            }
                        }
                        ReasoningTextRule::Regex { value, negated } => {
                            map.serialize_entry(
                                "op",
                                if *negated { "not regex" } else { "regex" },
                            )?;
                            map.serialize_entry("value", value)?;
                        }
                    },
                    RuleGrader::ResponseBytes { op, value }
                    | RuleGrader::ReasoningBytes { op, value }
                    | RuleGrader::UsageOutputTokens { op, value }
                    | RuleGrader::TurnDurationMs { op, value }
                    | RuleGrader::TraceSteps { op, value } => {
                        map.serialize_entry("op", op.as_str())?;
                        map.serialize_entry("value", value)?;
                    }
                    RuleGrader::ToolName(inner) => match inner {
                        ToolNameRule::In { value, negated } => {
                            map.serialize_entry("op", if *negated { "not in" } else { "in" })?;
                            map.serialize_entry("value", value)?;
                        }
                        ToolNameRule::Regex { value, negated } => {
                            map.serialize_entry(
                                "op",
                                if *negated { "not regex" } else { "regex" },
                            )?;
                            map.serialize_entry("value", value)?;
                        }
                    },
                    RuleGrader::ToolArgs(inner) | RuleGrader::ToolResult(inner) => {
                        serialize_tool_text::<S>(&mut map, inner)?;
                    }
                }
            }
            GraderKind::Detector {
                name,
                field,
                params,
            } => {
                map.serialize_entry("type", "detector")?;
                if let Some(field) = field {
                    map.serialize_entry("field", field.as_str())?;
                }
                map.serialize_entry("name", name)?;
                if let Some(params) = params {
                    map.serialize_entry("params", params)?;
                }
            }
            GraderKind::Llm {
                criteria,
                field,
                examples,
            } => {
                map.serialize_entry("type", "llm")?;
                if let Some(field) = field {
                    map.serialize_entry("field", field.as_str())?;
                }
                map.serialize_entry("criteria", criteria)?;
                if !examples.is_empty() {
                    map.serialize_entry("examples", examples)?;
                }
            }
        }

        map.end()
    }
}
