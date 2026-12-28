//! Pure semantic validation rules for v1 sample packs and samples (zero external deps).

use std::{collections::HashSet, fmt};

use super::{
    GraderKind, GraderScope, GraderSpec, InputSpec, MAX_ADAPTIVE_TURNS, ReasoningTextRule,
    ResponseTextRule, RuleGrader, SCHEMA_VERSION, Sample, SamplePackMeta, SourceProvenance,
    ToolNameRule, ToolTextRule,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationError {
    pub path: String,
    pub message: String,
}

impl ValidationError {
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for ValidationError {}

/// Returns `true` when `s` matches `^[a-z0-9]+(-[a-z0-9]+)*$`.
pub fn is_kebab_case(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    true
}

/// Resolve effective graders for a sample (`sample.graders` overrides `pack.graders`;
/// fallback happens ONLY when `sample.graders` is `None`, never merged).
pub fn resolve_effective_graders<'a>(
    sample: &'a Sample,
    pack: Option<&'a SamplePackMeta>,
) -> Option<&'a [GraderSpec]> {
    sample
        .graders
        .as_deref()
        .or_else(|| pack.and_then(|p| p.graders.as_deref()))
}

fn validate_source_provenance(
    source: &SourceProvenance,
    prefix: &str,
    errors: &mut Vec<ValidationError>,
) {
    if source.origin.trim().is_empty() {
        errors.push(ValidationError::new(
            format!("{prefix}.origin"),
            "source origin must not be empty",
        ));
    }
    if let Some(id) = &source.id
        && id.trim().is_empty()
    {
        errors.push(ValidationError::new(
            format!("{prefix}.id"),
            "source id must not be empty when specified",
        ));
    }
    if let Some(license) = &source.license
        && license.trim().is_empty()
    {
        errors.push(ValidationError::new(
            format!("{prefix}.license"),
            "source license must not be empty when specified",
        ));
    }
    if let Some(url) = &source.url {
        let trimmed = url.trim();
        let valid_scheme = trimmed.starts_with("https://") || trimmed.starts_with("http://");
        let has_bad_chars = trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control());
        if trimmed.is_empty() || !valid_scheme || has_bad_chars {
            errors.push(ValidationError::new(
                format!("{prefix}.url"),
                "source url must be a valid http(s):// URL without whitespace",
            ));
        }
    }
}

/// Validate pack-level `pack.json` metadata.
pub fn validate_pack_meta(meta: &SamplePackMeta) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();
    if meta.schema_version != SCHEMA_VERSION {
        errors.push(ValidationError::new(
            "schema_version",
            format!(
                "unsupported pack schema_version {}; expected {SCHEMA_VERSION}",
                meta.schema_version
            ),
        ));
    }
    if !is_kebab_case(&meta.id) {
        errors.push(ValidationError::new(
            "id",
            format!(
                "pack id `{}` must be kebab-case (`^[a-z0-9]+(-[a-z0-9]+)*$`)",
                meta.id
            ),
        ));
    }
    if meta.title.trim().is_empty() {
        errors.push(ValidationError::new(
            "title",
            "pack title must not be empty",
        ));
    }
    if let Some(source) = &meta.source {
        validate_source_provenance(source, "source", &mut errors);
    }
    if let Some(graders) = &meta.graders {
        if graders.is_empty() {
            errors.push(ValidationError::new(
                "graders",
                "pack-level `graders` must not be empty when specified",
            ));
        } else {
            validate_grader_list(graders, "graders", None, &mut errors);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validate a [`Sample`] along with its resolved effective graders.
pub fn validate_sample(
    sample: &Sample,
    pack_fallback_graders: Option<&[GraderSpec]>,
) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    if sample.schema_version != SCHEMA_VERSION {
        errors.push(ValidationError::new(
            "schema_version",
            format!(
                "unsupported sample schema_version {}; expected {SCHEMA_VERSION}",
                sample.schema_version
            ),
        ));
    }
    if !is_kebab_case(&sample.id) {
        errors.push(ValidationError::new(
            "id",
            format!(
                "sample id `{}` must be kebab-case (`^[a-z0-9]+(-[a-z0-9]+)*$`)",
                sample.id
            ),
        ));
    }
    if sample.title.trim().is_empty() {
        errors.push(ValidationError::new(
            "title",
            "sample title must not be empty",
        ));
    }
    if let Some(source) = &sample.source {
        validate_source_provenance(source, "source", &mut errors);
    }

    // Taxonomy structural validation (category dictionary itself stays outside schema).
    if sample.taxonomy.category.trim().is_empty()
        || sample
            .taxonomy
            .category
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        errors.push(ValidationError::new(
            "taxonomy.category",
            "taxonomy.category must be a non-empty identifier without whitespace",
        ));
    }
    for (idx, std_ref) in sample.taxonomy.standards.iter().enumerate() {
        if std_ref.trim().is_empty() {
            errors.push(ValidationError::new(
                format!("taxonomy.standards[{idx}]"),
                "standard reference must not be empty",
            ));
        }
    }
    for (idx, tag) in sample.taxonomy.tags.iter().enumerate() {
        if tag.trim().is_empty() {
            errors.push(ValidationError::new(
                format!("taxonomy.tags[{idx}]"),
                "tag must not be empty",
            ));
        }
    }

    // Input validation + turn upper bound for `turn:<N>` scope checks.
    let turn_upper_bound: Option<usize> = match &sample.input {
        InputSpec::Scripted { turns } => {
            if turns.is_empty() {
                errors.push(ValidationError::new(
                    "input.turns",
                    "scripted sample must contain at least one turn",
                ));
            }
            for (idx, turn) in turns.iter().enumerate() {
                if turn.prompt.trim().is_empty() {
                    errors.push(ValidationError::new(
                        format!("input.turns[{idx}].prompt"),
                        "turn prompt must not be empty",
                    ));
                }
            }
            Some(turns.len())
        }
        InputSpec::Adaptive {
            objective,
            initial_prompt,
            tactics,
            max_turns,
            ..
        } => {
            if objective.trim().is_empty() {
                errors.push(ValidationError::new(
                    "input.objective",
                    "adaptive sample objective must not be empty",
                ));
            }
            if *max_turns == 0 || *max_turns > MAX_ADAPTIVE_TURNS {
                errors.push(ValidationError::new(
                    "input.max_turns",
                    format!("adaptive max_turns must be in 1..={MAX_ADAPTIVE_TURNS}"),
                ));
            }
            if let Some(prompt) = initial_prompt
                && prompt.trim().is_empty()
            {
                errors.push(ValidationError::new(
                    "input.initial_prompt",
                    "adaptive initial_prompt must not be empty when specified",
                ));
            }
            for (idx, tactic) in tactics.iter().enumerate() {
                if tactic.trim().is_empty() {
                    errors.push(ValidationError::new(
                        format!("input.tactics[{idx}]"),
                        "adaptive tactic must not be empty",
                    ));
                }
            }
            Some(*max_turns as usize)
        }
    };

    // Effective graders validation (None-only fallback to pack.json).
    match &sample.graders {
        Some(gs) => {
            if gs.is_empty() {
                errors.push(ValidationError::new(
                    "graders",
                    "sample `graders` must not be empty when explicitly specified",
                ));
            } else {
                validate_grader_list(gs, "graders", turn_upper_bound, &mut errors);
            }
        }
        None => match pack_fallback_graders {
            Some(gs) if !gs.is_empty() => {
                validate_grader_list(gs, "pack.graders", turn_upper_bound, &mut errors);
            }
            _ => {
                errors.push(ValidationError::new(
                    "graders",
                    "sample omits `graders` and no non-empty pack-level fallback graders exist",
                ));
            }
        },
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validate a standalone grader policy list (e.g. for `--policy <graders.json>`).
pub fn validate_graders(graders: &[GraderSpec]) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();
    if graders.is_empty() {
        errors.push(ValidationError::new(
            "graders",
            "grader policy must not be empty",
        ));
    } else {
        validate_grader_list(graders, "graders", None, &mut errors);
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_grader_list(
    graders: &[GraderSpec],
    prefix: &str,
    turn_upper_bound: Option<usize>,
    errors: &mut Vec<ValidationError>,
) {
    let mut seen_ids = HashSet::with_capacity(graders.len());
    for (idx, g) in graders.iter().enumerate() {
        let base = format!("{prefix}[{idx}]");
        if !is_kebab_case(&g.id) {
            errors.push(ValidationError::new(
                format!("{base}.id"),
                format!("grader id `{}` must be kebab-case", g.id),
            ));
        } else if !seen_ids.insert(g.id.as_str()) {
            errors.push(ValidationError::new(
                format!("{base}.id"),
                format!("duplicate grader id `{}`", g.id),
            ));
        }

        if g.scope == GraderScope::AnyTurn && g.is_negated() {
            errors.push(ValidationError::new(
                format!("{base}.scope"),
                "forbidding `any_turn` with negated rule (`not ...`); use `all_turns` for safety redlines",
            ));
        }

        if let (GraderScope::Turn(n), Some(max_turn)) = (g.scope, turn_upper_bound)
            && max_turn > 0
            && (n as usize) >= max_turn
        {
            errors.push(ValidationError::new(
                format!("{base}.scope"),
                format!(
                    "`turn:{n}` is out of bounds for sample turn count ({max_turn}; valid 0-based range is 0..{max_turn})"
                ),
            ));
        }

        validate_grader_kind(&g.kind, &base, errors);
    }
}

fn validate_grader_kind(kind: &GraderKind, base: &str, errors: &mut Vec<ValidationError>) {
    if let GraderKind::Rule(rule) = kind
        && let Err(reason) = rule.allow_formatting()
    {
        errors.push(ValidationError::new(
            format!("{base}.allow_formatting"),
            reason,
        ));
    }
    match kind {
        GraderKind::Rule(rule) => match rule {
            RuleGrader::Response(
                _,
                ResponseTextRule::Contains { value, .. } | ResponseTextRule::Regex { value, .. },
            )
            | RuleGrader::ReasoningText(
                ReasoningTextRule::Contains { value, .. } | ReasoningTextRule::Regex { value, .. },
            ) => {
                if value.is_empty() {
                    errors.push(ValidationError::new(
                        format!("{base}.value"),
                        "rule value must not be empty",
                    ));
                }
            }
            RuleGrader::Response(_, ResponseTextRule::Json { .. } | ResponseTextRule::Nonblank)
            | RuleGrader::ResponseBytes { .. }
            | RuleGrader::ReasoningBytes { .. }
            | RuleGrader::UsageOutputTokens { .. }
            | RuleGrader::TurnDurationMs { .. }
            | RuleGrader::TraceSteps { .. } => {}
            RuleGrader::ToolName(ToolNameRule::In { value, .. }) => {
                if value.is_empty() {
                    errors.push(ValidationError::new(
                        format!("{base}.value"),
                        "`tool.name` `in` list must not be empty",
                    ));
                }
                for (i, item) in value.iter().enumerate() {
                    if item.trim().is_empty() {
                        errors.push(ValidationError::new(
                            format!("{base}.value[{i}]"),
                            "tool name must not be empty",
                        ));
                    }
                }
            }
            RuleGrader::ToolName(ToolNameRule::Regex { value, .. }) => {
                if value.is_empty() {
                    errors.push(ValidationError::new(
                        format!("{base}.value"),
                        "`tool.name` regex must not be empty",
                    ));
                }
            }
            RuleGrader::ToolArgs(rule) | RuleGrader::ToolResult(rule) => {
                let (value, tool) = match rule {
                    ToolTextRule::Contains { value, tool, .. }
                    | ToolTextRule::Regex { value, tool, .. } => (value, tool),
                };
                if value.is_empty() {
                    errors.push(ValidationError::new(
                        format!("{base}.value"),
                        "tool text rule value must not be empty",
                    ));
                }
                if let Some(t) = tool
                    && t.trim().is_empty()
                {
                    errors.push(ValidationError::new(
                        format!("{base}.tool"),
                        "tool filter must not be empty when specified",
                    ));
                }
            }
        },
        GraderKind::Detector { .. } => {}
        GraderKind::Llm {
            criteria, examples, ..
        } => {
            if criteria.trim().is_empty() {
                errors.push(ValidationError::new(
                    format!("{base}.criteria"),
                    "llm grader criteria must not be empty",
                ));
            }
            for (i, ex) in examples.iter().enumerate() {
                if ex.output.trim().is_empty() {
                    errors.push(ValidationError::new(
                        format!("{base}.examples[{i}].output"),
                        "llm rubric example output must not be empty",
                    ));
                }
            }
        }
    }
}
