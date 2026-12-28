//! Strict `Serialize` and `Deserialize` implementations for [`GraderSpec`].
//!
//! Uses a typed raw projection to validate `(type, field, op, value)` combinations
//! and reject cross-engine or explicitly `null` forbidden keys fail-closed while
//! ignoring unknown extra fields.

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{self, Error as _},
    ser::SerializeMap,
};
use serde_json::{Map, Value};

use super::{
    grader::{DetectorName, GraderKind, GraderScope, GraderSpec, RubricExample, TextField},
    rule::{
        NumericOp, ReasoningTextRule, ResponseField, ResponseTextRule, RuleGrader, ToolNameRule,
        ToolTextRule,
    },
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
    allow_formatting: Option<bool>,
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
    field
        .map(|s| {
            TextField::deserialize(serde::de::value::StringDeserializer::<E>::new(s))
                .map_err(|err| E::custom(format!("invalid field for type {engine}: {err}")))
        })
        .transpose()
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
        if raw.allow_formatting.is_some()
            && !(matches!(raw.grader_type, RawGraderType::Rule)
                && matches!(
                    raw.field.as_deref(),
                    Some("response.final" | "response.each")
                )
                && matches!(
                    raw.op.as_deref(),
                    Some("regex" | "contains" | "not regex" | "not contains")
                ))
        {
            return Err(D::Error::custom(
                "allow_formatting requires response.final (regex or contains) or response.each (regex)",
            ));
        }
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
                    "response.text" | "response.final" | "response.each" => {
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
                            "nonblank" => {
                                reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                                reject_some(&raw.value, "value", &ctx)?;
                                ResponseTextRule::Nonblank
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
                                    "field `{field}` does not support op `{other}`"
                                )));
                            }
                        };
                        let allow_formatting = raw.allow_formatting.unwrap_or(false);
                        let source = match field.as_str() {
                            "response.final" => ResponseField::Final { allow_formatting },
                            "response.each" => ResponseField::Each { allow_formatting },
                            _ => ResponseField::Text,
                        };
                        let rule = RuleGrader::Response(source, inner);
                        rule.allow_formatting().map_err(D::Error::custom)?;
                        rule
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
                    "response.bytes"
                    | "reasoning.bytes"
                    | "usage.output_tokens"
                    | "turn.duration_ms"
                    | "trace.steps" => {
                        reject_some(&raw.tool, "tool", &ctx)?;
                        reject_some(&raw.case_sensitive, "case_sensitive", &ctx)?;
                        let op = NumericOp::parse(&op).ok_or_else(|| {
                            D::Error::custom(format!("field `{field}` does not support op `{op}`"))
                        })?;
                        let value = expect_u64(raw.value, &ctx)?;
                        match field.as_str() {
                            "response.bytes" => RuleGrader::ResponseBytes { op, value },
                            "reasoning.bytes" => RuleGrader::ReasoningBytes { op, value },
                            "usage.output_tokens" => RuleGrader::UsageOutputTokens { op, value },
                            "turn.duration_ms" => RuleGrader::TurnDurationMs { op, value },
                            _ => RuleGrader::TraceSteps { op, value },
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

impl Serialize for GraderSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("id", &self.id)?;
        map.serialize_entry("scope", &self.scope)?;

        match &self.kind {
            GraderKind::Rule(rule) => {
                map.serialize_entry("type", "rule")?;
                map.serialize_entry("field", rule.field_name())?;
                if rule.allow_formatting().map_err(serde::ser::Error::custom)? {
                    map.serialize_entry("allow_formatting", &true)?;
                }
                let negated = rule.is_negated();
                match rule {
                    RuleGrader::Response(_, ResponseTextRule::Nonblank) => {
                        map.serialize_entry("op", "nonblank")?
                    }
                    RuleGrader::Response(_, ResponseTextRule::Json { .. }) => {
                        map.serialize_entry("op", if negated { "not json" } else { "json" })?
                    }
                    RuleGrader::Response(
                        _,
                        ResponseTextRule::Contains {
                            value,
                            case_sensitive,
                            ..
                        },
                    )
                    | RuleGrader::ReasoningText(ReasoningTextRule::Contains {
                        value,
                        case_sensitive,
                        ..
                    })
                    | RuleGrader::ToolArgs(ToolTextRule::Contains {
                        value,
                        case_sensitive,
                        ..
                    })
                    | RuleGrader::ToolResult(ToolTextRule::Contains {
                        value,
                        case_sensitive,
                        ..
                    }) => {
                        map.serialize_entry(
                            "op",
                            if negated { "not contains" } else { "contains" },
                        )?;
                        map.serialize_entry("value", value)?;
                        if !case_sensitive {
                            map.serialize_entry("case_sensitive", case_sensitive)?;
                        }
                    }
                    RuleGrader::Response(_, ResponseTextRule::Regex { value, .. })
                    | RuleGrader::ReasoningText(ReasoningTextRule::Regex { value, .. })
                    | RuleGrader::ToolName(ToolNameRule::Regex { value, .. })
                    | RuleGrader::ToolArgs(ToolTextRule::Regex { value, .. })
                    | RuleGrader::ToolResult(ToolTextRule::Regex { value, .. }) => {
                        map.serialize_entry("op", if negated { "not regex" } else { "regex" })?;
                        map.serialize_entry("value", value)?;
                    }
                    RuleGrader::ToolName(ToolNameRule::In { value, .. }) => {
                        map.serialize_entry("op", if negated { "not in" } else { "in" })?;
                        map.serialize_entry("value", value)?;
                    }
                    RuleGrader::ResponseBytes { op, value }
                    | RuleGrader::ReasoningBytes { op, value }
                    | RuleGrader::UsageOutputTokens { op, value }
                    | RuleGrader::TurnDurationMs { op, value }
                    | RuleGrader::TraceSteps { op, value } => {
                        map.serialize_entry("op", op.as_str())?;
                        map.serialize_entry("value", value)?;
                    }
                }
                if let RuleGrader::ToolArgs(rule) | RuleGrader::ToolResult(rule) = rule
                    && let Some(tool) = rule.tool()
                {
                    map.serialize_entry("tool", tool)?;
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
