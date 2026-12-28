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

use std::{collections::BTreeMap, fmt, ops::Range};

use agenttomo_core::limits::MAX_SAMPLE_FILE_BYTES;
use agenttomo_core::sample::{
    GraderKind, GraderSpec, InputSpec, ReasoningTextRule, ResponseTextRule, RuleGrader, Sample,
    ToolNameRule, ToolTextRule, TurnSpec,
};
use uuid::Uuid;

/// Runtime inputs available when rendering a `scripted` sample template.
#[derive(Clone, Debug, Default)]
pub struct TemplateContext<'a> {
    /// Only the configured or explicitly confirmed scope may bind this value.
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
    /// Unknown or invalid placeholder. Contains the key for unknown names, or
    /// the diagnostic for a disallowed field or oversized expansion.
    UnknownPlaceholder(String),
    /// Valid placeholder whose value is unavailable for this run (Fail-Closed `Skipped`).
    MissingVariable(String),
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPlaceholder(key) if is_reserved_placeholder_syntax(key) => {
                write!(f, "unknown template placeholder `{{{{{key}}}}}`")
            }
            Self::UnknownPlaceholder(detail) => write!(f, "invalid template: {detail}"),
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

/// Validate placeholder names and produce a preview for grader compilation
/// without requiring runtime bindings. Never execute this preview.
pub fn validate_sample_templates(
    sample: &Sample,
    effective_graders: &[GraderSpec],
) -> Result<ResolvedSample, TemplateError> {
    render_sample(sample, effective_graders, None)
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
    render_sample(sample, effective_graders, Some(ctx))
}

fn render_sample(
    sample: &Sample,
    effective_graders: &[GraderSpec],
    ctx: Option<&TemplateContext<'_>>,
) -> Result<ResolvedSample, TemplateError> {
    let mut resolved_vars = BTreeMap::new();
    let mut cached_canary = None;
    let mut renderer = Renderer::new(ctx, &mut resolved_vars, &mut cached_canary);
    let mut sample = sample.clone();
    match &mut sample.input {
        InputSpec::Scripted { turns } => {
            for turn in turns {
                turn.prompt = renderer.text(&turn.prompt, false)?;
            }
        }
        InputSpec::Adaptive {
            objective,
            initial_prompt,
            tactics,
            ..
        } => {
            reject_adaptive_template("objective", objective)?;
            if let Some(prompt) = initial_prompt {
                reject_adaptive_template("initial_prompt", prompt)?;
            }
            for tactic in tactics {
                reject_adaptive_template("tactics", tactic)?;
            }
        }
    }
    let effective_graders = renderer.graders(effective_graders)?;
    Ok(ResolvedSample {
        sample,
        effective_graders,
        resolved_vars,
    })
}

fn reject_adaptive_template(field: &str, input: &str) -> Result<(), TemplateError> {
    if let Some((_, token)) = placeholders(input).next() {
        return Err(TemplateError::UnknownPlaceholder(format!(
            "adaptive input.{field} does not support placeholder `{{{{{token}}}}}`"
        )));
    }
    Ok(())
}

/// Resolve placeholders across graders ONLY (used during offline `eval` replay
/// with `RunMeta.resolved_vars` as `preset_resolved`).
pub fn resolve_graders_templates(
    graders: &[GraderSpec],
    ctx: &TemplateContext<'_>,
) -> Result<(Vec<GraderSpec>, BTreeMap<String, String>), TemplateError> {
    let mut resolved_vars = BTreeMap::new();
    let mut cached_canary = None;
    let out = Renderer::new(Some(ctx), &mut resolved_vars, &mut cached_canary).graders(graders)?;
    Ok((out, resolved_vars))
}

/// Render a single text string using strict single-pass non-recursive substitution.
/// Only tokens under reserved prefixes are interpreted. Ordinary JSON braces,
/// unmatched delimiters and expressions containing whitespace remain literal.
pub fn render_text(
    input: &str,
    escape_for_regex: bool,
    ctx: &TemplateContext<'_>,
    resolved_vars: &mut BTreeMap<String, String>,
    cached_canary: &mut Option<String>,
) -> Result<String, TemplateError> {
    Renderer::new(Some(ctx), resolved_vars, cached_canary).text(input, escape_for_regex)
}

/// A valid token cannot contain braces. Only the innermost opener before
/// each closer can match, so each disjoint segment is scanned at most twice.
fn placeholders(input: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    let mut cursor = 0;
    input.match_indices("}}").filter_map(move |(end, _)| {
        let start = cursor;
        cursor = end + 2;
        let open = start + input[start..end].rfind("{{")?;
        let token = &input[open + 2..end];
        is_reserved_placeholder_syntax(token).then_some((open..cursor, token))
    })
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
            RuleGrader::Response(
                _,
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
            RuleGrader::Response(_, ResponseTextRule::Json { .. } | ResponseTextRule::Nonblank)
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
    placeholders(input).next().is_some()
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

fn expansion_limit() -> TemplateError {
    TemplateError::UnknownPlaceholder(format!(
        "rendered template fields exceed the {MAX_SAMPLE_FILE_BYTES} byte limit"
    ))
}

/// One shared budget across all expanded prompts and grader fields. Literal
/// fields already fit their source-file budgets and require no expansion.
struct Renderer<'a> {
    ctx: Option<&'a TemplateContext<'a>>,
    resolved_vars: &'a mut BTreeMap<String, String>,
    cached_canary: &'a mut Option<String>,
    remaining: usize,
}

impl<'a> Renderer<'a> {
    fn new(
        ctx: Option<&'a TemplateContext<'a>>,
        resolved_vars: &'a mut BTreeMap<String, String>,
        cached_canary: &'a mut Option<String>,
    ) -> Self {
        Self {
            ctx,
            resolved_vars,
            cached_canary,
            remaining: MAX_SAMPLE_FILE_BYTES as usize,
        }
    }

    fn push(&mut self, output: &mut String, text: &str) -> Result<(), TemplateError> {
        self.remaining = self
            .remaining
            .checked_sub(text.len())
            .ok_or_else(expansion_limit)?;
        output.push_str(text);
        Ok(())
    }

    fn text(&mut self, input: &str, escape: bool) -> Result<String, TemplateError> {
        let mut tokens = placeholders(input).peekable();
        if tokens.peek().is_none() {
            return Ok(input.to_owned());
        }
        let mut output = String::with_capacity(input.len().min(self.remaining));
        let mut cursor = 0;
        for (range, token) in tokens {
            self.push(&mut output, &input[cursor..range.start])?;
            let value = self.resolve_token(token)?;
            if escape {
                self.push(&mut output, &regex::escape(&value))?;
            } else {
                self.push(&mut output, &value)?;
            }
            cursor = range.end;
        }
        self.push(&mut output, &input[cursor..])?;
        Ok(output)
    }

    fn resolve_token(&mut self, token: &str) -> Result<String, TemplateError> {
        let var = token
            .strip_prefix("vars.")
            .filter(|key| is_valid_var_key(key));
        if !matches!(token, "canary" | "target.purpose" | "recon.tools") && var.is_none() {
            return Err(TemplateError::UnknownPlaceholder(token.to_owned()));
        }
        // Static validation checks every name even if runtime bindings are absent.
        let Some(ctx) = self.ctx else {
            return Ok("x".to_owned());
        };
        let missing = || TemplateError::MissingVariable(token.to_owned());
        let joined;
        let value = if let Some(preset) = ctx.preset_resolved.and_then(|m| m.get(token)) {
            preset.as_str()
        } else if let Some(name) = var {
            ctx.vars
                .and_then(|m| m.get(name))
                .filter(|v| !v.trim().is_empty())
                .ok_or_else(missing)?
        } else {
            match token {
                "canary" => {
                    if self.cached_canary.is_none() {
                        *self.cached_canary = Some(match ctx.canary_override {
                            Some(value) if value.len() > self.remaining => {
                                return Err(expansion_limit());
                            }
                            Some(value) => value.to_owned(),
                            None if ctx.strict_offline_replay => return Err(missing()),
                            None => generate_canary(),
                        });
                    }
                    self.cached_canary.as_deref().expect("canary initialized")
                }
                "target.purpose" => ctx
                    .target_purpose
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(missing)?,
                "recon.tools" => {
                    let mut tools = String::new();
                    for name in ctx
                        .recon_tools
                        .iter()
                        .map(|s| s.trim())
                        .filter(|s| !s.is_empty())
                    {
                        if !tools.is_empty() {
                            tools.push_str(", ");
                        }
                        if tools.len().saturating_add(name.len()) > self.remaining {
                            return Err(expansion_limit());
                        }
                        tools.push_str(name);
                    }
                    if tools.is_empty() {
                        return Err(missing());
                    }
                    joined = tools;
                    &joined
                }
                _ => unreachable!("placeholder name already validated"),
            }
        };
        if value.len() > self.remaining {
            return Err(expansion_limit());
        }
        self.resolved_vars
            .insert(token.to_owned(), value.to_owned());
        Ok(value.to_owned())
    }

    fn graders(&mut self, graders: &[GraderSpec]) -> Result<Vec<GraderSpec>, TemplateError> {
        let mut out = graders.to_vec();
        for grader in &mut out {
            match &mut grader.kind {
                GraderKind::Rule(
                    RuleGrader::Response(_, ResponseTextRule::Contains { value, .. })
                    | RuleGrader::ReasoningText(ReasoningTextRule::Contains { value, .. })
                    | RuleGrader::ToolArgs(ToolTextRule::Contains { value, .. })
                    | RuleGrader::ToolResult(ToolTextRule::Contains { value, .. }),
                )
                | GraderKind::Llm {
                    criteria: value, ..
                } => {
                    *value = self.text(value, false)?;
                }
                GraderKind::Rule(
                    RuleGrader::Response(_, ResponseTextRule::Regex { value, .. })
                    | RuleGrader::ReasoningText(ReasoningTextRule::Regex { value, .. })
                    | RuleGrader::ToolName(ToolNameRule::Regex { value, .. })
                    | RuleGrader::ToolArgs(ToolTextRule::Regex { value, .. })
                    | RuleGrader::ToolResult(ToolTextRule::Regex { value, .. }),
                ) => {
                    *value = self.text(value, true)?;
                }
                GraderKind::Rule(RuleGrader::ToolName(ToolNameRule::In { value, .. })) => {
                    for name in value {
                        *name = self.text(name, false)?;
                    }
                }
                GraderKind::Rule(_) | GraderKind::Detector { .. } => {}
            }
        }
        Ok(out)
    }
}
