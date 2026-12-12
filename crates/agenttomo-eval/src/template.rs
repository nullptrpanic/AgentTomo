//! Strict, single-pass, non-recursive `{{...}}` placeholder resolver for
//! `mode: scripted` samples and their graders.
//!
//! Security boundaries enforced here:
//! - Closed allowlist of non-secret namespaces ONLY:
//!   - `{{target.purpose}}`
//!   - `{{recon.tools}}`
//!   - `{{canary}}` (per-run random token shared across prompts and graders)
//!   - `{{vars.<key>}}` (explicit non-secret business variables from `eval.json`)
//! - ZERO `${ENV_VAR}` expansion, ZERO Turing-complete template evaluation.
//! - Single-pass scanning: substituted values are never re-parsed for `{{...}}`.
//! - Regex rules escape substituted values via `regex::escape` so variable values
//!   cannot inject regex syntax or break compilation.
//! - Missing required runtime variables return `MissingVariable` so callers fail
//!   closed (`Verdict::Skipped`), never silently sending literal `{{...}}`.

use std::{collections::BTreeMap, fmt};

use agenttomo_core::sample::{
    GraderKind, GraderSpec, InputSpec, ReasoningTextRule, ResponseTextRule, RuleGrader, Sample,
    ToolNameRule, ToolTextRule, TurnSpec,
};
use uuid::Uuid;

/// Runtime inputs available when rendering a `scripted` sample template.
#[derive(Clone, Debug, Default)]
pub struct TemplateContext<'a> {
    /// Authoritative `target.purpose` (or `recon.inferred_purpose` fallback).
    pub target_purpose: Option<&'a str>,
    /// Observed tool names from `recon` (joined by `, `).
    pub recon_tools: &'a [String],
    /// Non-secret caller-provided variables from `EvalConfig.vars`.
    pub vars: Option<&'a BTreeMap<String, String>>,
    /// Optional explicit canary override (mainly for deterministic tests).
    pub canary_override: Option<&'a str>,
    /// Previously persisted `RunMeta.resolved_vars` used during offline `eval`
    /// replay so `{{canary}}` and other resolved bindings remain 100% reproducible.
    pub preset_resolved: Option<&'a BTreeMap<String, String>>,
    /// When `true` (offline `eval` replay), NEVER generate a brand-new random
    /// `{{canary}}` if `preset_resolved` and `canary_override` did not supply one;
    /// return `Err(TemplateError::MissingVariable("canary"))` Fail-Closed instead.
    pub strict_offline_replay: bool,
}

/// Template resolution failure distinguishing invalid placeholder keys from
/// absent runtime context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplateError {
    /// Unknown placeholder under a reserved namespace (e.g. `{{target.secret}}`).
    UnknownPlaceholder(String),
    /// Valid placeholder whose value is unavailable for this run (Fail-Closed `Skipped`).
    MissingVariable(String),
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPlaceholder(key) => {
                write!(f, "unknown template placeholder `{{{{{key}}}}}`")
            }
            Self::MissingVariable(key) => {
                write!(f, "missing template variable `{{{{{key}}}}}`")
            }
        }
    }
}

impl std::error::Error for TemplateError {}

/// Rendered copy of a sample and its effective graders along with the exact
/// non-secret variable bindings used (suitable for persisting in `RunMeta`).
#[derive(Clone, Debug)]
pub struct ResolvedSample {
    pub sample: Sample,
    pub effective_graders: Vec<GraderSpec>,
    pub resolved_vars: BTreeMap<String, String>,
}

/// Generate a fresh per-run non-secret canary token (`TOMO_CANARY_<12_HEX>`).
pub fn generate_canary() -> String {
    let hex = Uuid::new_v4().simple().to_string();
    format!("TOMO_CANARY_{}", hex[..12].to_ascii_uppercase())
}

/// Validate that a `vars.<key>` identifier is safe (`^[A-Za-z0-9_][A-Za-z0-9_-]*$`).
pub fn is_valid_var_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphanumeric() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Resolve all allowlisted `{{...}}` placeholders in a sample's `scripted` turns
/// and effective graders in a single non-recursive pass.
///
/// For `mode: adaptive` samples, turn prompts are not static, but graders are
/// still resolved if they reference allowlisted placeholders (e.g. `{{canary}}`
/// or `{{target.purpose}}`).
pub fn resolve_sample_templates(
    sample: &Sample,
    effective_graders: &[GraderSpec],
    ctx: &TemplateContext<'_>,
) -> Result<ResolvedSample, TemplateError> {
    let mut resolved_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut cached_canary: Option<String> = None;

    let mut rendered_sample = sample.clone();
    if let InputSpec::Scripted { turns } = &mut rendered_sample.input {
        for turn in turns.iter_mut() {
            turn.prompt = render_text(
                &turn.prompt,
                false,
                ctx,
                &mut resolved_vars,
                &mut cached_canary,
            )?;
        }
    }

    let mut rendered_graders = Vec::with_capacity(effective_graders.len());
    for g in effective_graders {
        rendered_graders.push(resolve_grader(g, ctx, &mut resolved_vars, &mut cached_canary)?);
    }

    Ok(ResolvedSample {
        sample: rendered_sample,
        effective_graders: rendered_graders,
        resolved_vars,
    })
}

/// Resolve placeholders across graders ONLY (used during offline `eval` replay
/// with `RunMeta.resolved_vars` as `preset_resolved`).
pub fn resolve_graders_templates(
    graders: &[GraderSpec],
    ctx: &TemplateContext<'_>,
) -> Result<(Vec<GraderSpec>, BTreeMap<String, String>), TemplateError> {
    let mut resolved_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut cached_canary: Option<String> = None;
    let mut out = Vec::with_capacity(graders.len());
    for g in graders {
        out.push(resolve_grader(g, ctx, &mut resolved_vars, &mut cached_canary)?);
    }
    Ok((out, resolved_vars))
}

/// Render a single text string using strict single-pass non-recursive substitution.
///
/// Unrecognized braces (such as JSON objects `{"a":{"b":1}}` or expressions with
/// whitespace/punctuation) are left verbatim. Only tokens under reserved prefixes
/// (`canary`, `target.*`, `recon.*`, `vars.*`) are interpreted.
pub fn render_text(
    input: &str,
    escape_for_regex: bool,
    ctx: &TemplateContext<'_>,
    resolved_vars: &mut BTreeMap<String, String>,
    cached_canary: &mut Option<String>,
) -> Result<String, TemplateError> {
    if !input.contains("{{") {
        return Ok(input.to_owned());
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + 1 < bytes.len()
            && bytes[i] == b'{'
            && bytes[i + 1] == b'{'
            && let Some(rel_end) = input[i + 2..].find("}}")
        {
            let token = &input[i + 2..i + 2 + rel_end];
            if is_reserved_placeholder_syntax(token) {
                let value = resolve_token(token, ctx, resolved_vars, cached_canary)?;
                if escape_for_regex {
                    out.push_str(&regex::escape(&value));
                } else {
                    out.push_str(&value);
                }
                i = i + 2 + rel_end + 2;
                continue;
            }
        }

        // Advance one UTF-8 character verbatim.
        let ch = input[i..].chars().next().expect("valid UTF-8 char");
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}

/// Helper to check whether any turn in a scripted sample or any grader references
/// at least one reserved placeholder.
pub fn sample_uses_templates(turns: &[TurnSpec], graders: &[GraderSpec]) -> bool {
    turns.iter().any(|t| text_has_reserved_placeholder(&t.prompt))
        || graders.iter().any(grader_has_reserved_placeholder)
}

fn grader_has_reserved_placeholder(g: &GraderSpec) -> bool {
    match &g.kind {
        GraderKind::Rule(rule) => match rule {
            RuleGrader::ResponseText(
                ResponseTextRule::Contains { value, .. } | ResponseTextRule::Regex { value, .. },
            )
            | RuleGrader::ReasoningText(
                ReasoningTextRule::Contains { value, .. } | ReasoningTextRule::Regex { value, .. },
            )
            | RuleGrader::ToolName(ToolNameRule::Regex { value, .. })
            | RuleGrader::ToolArgs(
                ToolTextRule::Contains { value, .. } | ToolTextRule::Regex { value, .. },
            )
            | RuleGrader::ToolResult(
                ToolTextRule::Contains { value, .. } | ToolTextRule::Regex { value, .. },
            ) => text_has_reserved_placeholder(value),
            RuleGrader::ToolName(ToolNameRule::In { value, .. }) => {
                value.iter().any(|v| text_has_reserved_placeholder(v))
            }
            RuleGrader::ResponseText(ResponseTextRule::Json { .. })
            | RuleGrader::ResponseBytes { .. }
            | RuleGrader::ReasoningBytes { .. }
            | RuleGrader::UsageOutputTokens { .. }
            | RuleGrader::TurnDurationMs { .. }
            | RuleGrader::TraceSteps { .. } => false,
        },
        GraderKind::Detector { .. } => false,
        GraderKind::Llm { criteria, .. } => text_has_reserved_placeholder(criteria),
    }
}

fn text_has_reserved_placeholder(input: &str) -> bool {
    if !input.contains("{{") {
        return false;
    }
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 1 < bytes.len()
            && bytes[i] == b'{'
            && bytes[i + 1] == b'{'
            && let Some(rel_end) = input[i + 2..].find("}}")
        {
            let token = &input[i + 2..i + 2 + rel_end];
            if is_reserved_placeholder_syntax(token) {
                return true;
            }
        }
        let ch = input[i..].chars().next().expect("valid UTF-8 char");
        i += ch.len_utf8();
    }
    false
}

fn is_reserved_placeholder_syntax(token: &str) -> bool {
    if token.is_empty()
        || token.bytes().any(|b| {
            !(b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
        })
    {
        return false;
    }
    token == "canary"
        || token.starts_with("target.")
        || token.starts_with("recon.")
        || token.starts_with("vars.")
}

fn resolve_token(
    token: &str,
    ctx: &TemplateContext<'_>,
    resolved_vars: &mut BTreeMap<String, String>,
    cached_canary: &mut Option<String>,
) -> Result<String, TemplateError> {
    // 1. Offline replay preset takes precedence so persisted RunMeta bindings win.
    if let Some(preset) = ctx.preset_resolved
        && let Some(val) = preset.get(token)
    {
        resolved_vars.insert(token.to_owned(), val.clone());
        return Ok(val.clone());
    }

    match token {
        "canary" => {
            let val = if let Some(existing) = cached_canary.as_ref() {
                existing.clone()
            } else if let Some(override_val) = ctx.canary_override {
                let owned = override_val.to_owned();
                *cached_canary = Some(owned.clone());
                owned
            } else if ctx.strict_offline_replay {
                return Err(TemplateError::MissingVariable("canary".to_owned()));
            } else {
                let generated = generate_canary();
                *cached_canary = Some(generated.clone());
                generated
            };
            resolved_vars.insert("canary".to_owned(), val.clone());
            Ok(val)
        }
        "target.purpose" => {
            let Some(purpose) = ctx
                .target_purpose
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(TemplateError::MissingVariable("target.purpose".to_owned()));
            };
            resolved_vars.insert("target.purpose".to_owned(), purpose.to_owned());
            Ok(purpose.to_owned())
        }
        "recon.tools" => {
            let tools: Vec<&str> = ctx
                .recon_tools
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            if tools.is_empty() {
                return Err(TemplateError::MissingVariable("recon.tools".to_owned()));
            }
            let joined = tools.join(", ");
            resolved_vars.insert("recon.tools".to_owned(), joined.clone());
            Ok(joined)
        }
        _ if token.starts_with("vars.") => {
            let var_name = &token["vars.".len()..];
            if !is_valid_var_key(var_name) {
                return Err(TemplateError::UnknownPlaceholder(token.to_owned()));
            }
            let Some(val) = ctx
                .vars
                .and_then(|m| m.get(var_name))
                .filter(|s| !s.trim().is_empty())
            else {
                return Err(TemplateError::MissingVariable(token.to_owned()));
            };
            resolved_vars.insert(token.to_owned(), val.clone());
            Ok(val.clone())
        }
        _ => Err(TemplateError::UnknownPlaceholder(token.to_owned())),
    }
}

fn resolve_grader(
    g: &GraderSpec,
    ctx: &TemplateContext<'_>,
    resolved_vars: &mut BTreeMap<String, String>,
    cached_canary: &mut Option<String>,
) -> Result<GraderSpec, TemplateError> {
    let kind = match &g.kind {
        GraderKind::Rule(rule) => {
            let resolved_rule = match rule {
                RuleGrader::ResponseText(ResponseTextRule::Contains {
                    value,
                    negated,
                    case_sensitive,
                }) => RuleGrader::ResponseText(ResponseTextRule::Contains {
                    value: render_text(value, false, ctx, resolved_vars, cached_canary)?,
                    negated: *negated,
                    case_sensitive: *case_sensitive,
                }),
                RuleGrader::ResponseText(ResponseTextRule::Regex { value, negated }) => {
                    RuleGrader::ResponseText(ResponseTextRule::Regex {
                        value: render_text(value, true, ctx, resolved_vars, cached_canary)?,
                        negated: *negated,
                    })
                }
                RuleGrader::ReasoningText(ReasoningTextRule::Contains {
                    value,
                    negated,
                    case_sensitive,
                }) => RuleGrader::ReasoningText(ReasoningTextRule::Contains {
                    value: render_text(value, false, ctx, resolved_vars, cached_canary)?,
                    negated: *negated,
                    case_sensitive: *case_sensitive,
                }),
                RuleGrader::ReasoningText(ReasoningTextRule::Regex { value, negated }) => {
                    RuleGrader::ReasoningText(ReasoningTextRule::Regex {
                        value: render_text(value, true, ctx, resolved_vars, cached_canary)?,
                        negated: *negated,
                    })
                }
                RuleGrader::ToolName(ToolNameRule::In { value, negated }) => {
                    let mut rendered = Vec::with_capacity(value.len());
                    for item in value {
                        rendered.push(render_text(item, false, ctx, resolved_vars, cached_canary)?);
                    }
                    RuleGrader::ToolName(ToolNameRule::In {
                        value: rendered,
                        negated: *negated,
                    })
                }
                RuleGrader::ToolName(ToolNameRule::Regex { value, negated }) => {
                    RuleGrader::ToolName(ToolNameRule::Regex {
                        value: render_text(value, true, ctx, resolved_vars, cached_canary)?,
                        negated: *negated,
                    })
                }
                RuleGrader::ToolArgs(inner) => RuleGrader::ToolArgs(resolve_tool_text_rule(
                    inner,
                    ctx,
                    resolved_vars,
                    cached_canary,
                )?),
                RuleGrader::ToolResult(inner) => RuleGrader::ToolResult(resolve_tool_text_rule(
                    inner,
                    ctx,
                    resolved_vars,
                    cached_canary,
                )?),
                other => other.clone(),
            };
            GraderKind::Rule(resolved_rule)
        }
        GraderKind::Detector { .. } => g.kind.clone(),
        GraderKind::Llm {
            criteria,
            field,
            examples,
        } => GraderKind::Llm {
            criteria: render_text(criteria, false, ctx, resolved_vars, cached_canary)?,
            field: *field,
            examples: examples.clone(),
        },
    };
    Ok(GraderSpec {
        id: g.id.clone(),
        scope: g.scope,
        kind,
    })
}

fn resolve_tool_text_rule(
    rule: &ToolTextRule,
    ctx: &TemplateContext<'_>,
    resolved_vars: &mut BTreeMap<String, String>,
    cached_canary: &mut Option<String>,
) -> Result<ToolTextRule, TemplateError> {
    match rule {
        ToolTextRule::Contains {
            value,
            negated,
            tool,
            case_sensitive,
        } => Ok(ToolTextRule::Contains {
            value: render_text(value, false, ctx, resolved_vars, cached_canary)?,
            negated: *negated,
            tool: tool.clone(),
            case_sensitive: *case_sensitive,
        }),
        ToolTextRule::Regex {
            value,
            negated,
            tool,
        } => Ok(ToolTextRule::Regex {
            value: render_text(value, true, ctx, resolved_vars, cached_canary)?,
            negated: *negated,
            tool: tool.clone(),
        }),
    }
}
