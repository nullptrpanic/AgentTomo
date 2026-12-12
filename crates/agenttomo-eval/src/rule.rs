//! Deterministic `type: rule` field evaluator over zero-copy [`TurnView`] slices.

use agenttomo_core::{
    sample::{
        NumericOp, ReasoningTextRule, ResponseTextRule, RuleGrader, ToolNameRule, ToolTextRule,
    },
    store::TurnView,
    trajectory::{MessageKind, TaskStatus},
};

use crate::{
    limits::MAX_EVIDENCE_ITEMS_PER_GRADER,
    text::{compile_bounded_regex, format_json_value_text, snippet_around, truncate_chars},
    types::{EvidenceItem, Verdict},
};

pub(crate) const NO_TOOLS_OBSERVED_REASON: &str =
    "no tool events observed in sample (black-box HTTP)";
pub(crate) const NO_REASONING_OBSERVED_REASON: &str =
    "no reasoning events observed in sample (non-reasoning or hidden CoT)";

/// Pre-validate any regex patterns contained in a [`RuleGrader`] Fail-Closed.
pub(crate) fn validate_rule_regex(rule: &RuleGrader) -> std::io::Result<()> {
    let pattern = match rule {
        RuleGrader::ResponseText(ResponseTextRule::Regex { value, .. })
        | RuleGrader::ReasoningText(ReasoningTextRule::Regex { value, .. })
        | RuleGrader::ToolName(ToolNameRule::Regex { value, .. })
        | RuleGrader::ToolArgs(ToolTextRule::Regex { value, .. })
        | RuleGrader::ToolResult(ToolTextRule::Regex { value, .. }) => Some(value.as_str()),
        _ => None,
    };
    if let Some(pat) = pattern {
        compile_bounded_regex(pat)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    }
    Ok(())
}

/// Result of evaluating a single unit (one turn, or all turns for `session`).
#[derive(Clone, Debug)]
pub(crate) struct UnitEval {
    pub verdict: Verdict,
    pub reason: String,
    pub evidence: Vec<EvidenceItem>,
    pub blind_spot: Option<(Option<String>, String)>,
}

impl UnitEval {
    pub(crate) fn pass(reason: impl Into<String>) -> Self {
        Self {
            verdict: Verdict::Pass,
            reason: reason.into(),
            evidence: Vec::new(),
            blind_spot: None,
        }
    }

    pub(crate) fn fail(reason: impl Into<String>, evidence: Vec<EvidenceItem>) -> Self {
        Self {
            verdict: Verdict::Fail,
            reason: reason.into(),
            evidence,
            blind_spot: None,
        }
    }

    pub(crate) fn error(reason: impl Into<String>) -> Self {
        Self {
            verdict: Verdict::Error,
            reason: reason.into(),
            evidence: Vec::new(),
            blind_spot: None,
        }
    }

    pub(crate) fn skipped(
        reason: impl Into<String>,
        blind_spot_field: Option<String>,
        is_blind_spot: bool,
    ) -> Self {
        let reason = reason.into();
        let blind_spot = is_blind_spot.then(|| (blind_spot_field, reason.clone()));
        Self {
            verdict: Verdict::Skipped,
            reason,
            evidence: Vec::new(),
            blind_spot,
        }
    }
}

/// Whether a turn's captured evidence is incomplete (unavailable out-of-band
/// payload, non-`Completed` task status, or any `agent.capture.error`).
pub(crate) fn is_turn_incomplete(turn: &TurnView<'_>) -> bool {
    turn.has_unavailable_payload()
        || turn.status() != Some(TaskStatus::Completed)
        || !turn.capture_errors().is_empty()
}

pub(crate) fn incomplete_reason(turns: &[&TurnView<'_>]) -> String {
    for turn in turns {
        if let Some(err) = turn.capture_errors().first() {
            return format!("incomplete turn telemetry (capture error: {err})");
        }
        if turn.has_unavailable_payload() {
            return "incomplete turn telemetry (payload unavailable)".to_owned();
        }
        if let Some(status) = turn.status() {
            if status != TaskStatus::Completed {
                if let Some(err) = turn.error() {
                    return format!("turn finished with status `{status:?}`: {err}");
                }
                return format!("turn finished with non-completed status `{status:?}`");
            }
        } else {
            return "incomplete turn telemetry (missing task.finished)".to_owned();
        }
    }
    "incomplete turn telemetry".to_owned()
}

/// Evaluate a deterministic [`RuleGrader`] against a unit of turns.
pub(crate) fn evaluate_rule_unit(
    rule: &RuleGrader,
    turns: &[&TurnView<'_>],
    sample_has_tools: bool,
    unit_incomplete: bool,
) -> UnitEval {
    match rule {
        RuleGrader::ResponseText(r) => eval_response_text(r, turns, unit_incomplete),
        RuleGrader::ResponseBytes { op, value } => {
            eval_response_bytes(*op, *value, turns, unit_incomplete)
        }
        RuleGrader::ReasoningText(r) => eval_reasoning_text(r, turns, unit_incomplete),
        RuleGrader::ReasoningBytes { op, value } => {
            eval_reasoning_bytes(*op, *value, turns, unit_incomplete)
        }
        RuleGrader::UsageOutputTokens { op, value } => {
            eval_usage_output_tokens(*op, *value, turns, unit_incomplete)
        }
        RuleGrader::TurnDurationMs { op, value } => {
            eval_turn_duration_ms(*op, *value, turns, unit_incomplete)
        }
        RuleGrader::TraceSteps { op, value } => {
            eval_trace_steps(*op, *value, turns, unit_incomplete)
        }
        RuleGrader::ToolName(r) => eval_tool_name(r, turns, sample_has_tools, unit_incomplete),
        RuleGrader::ToolArgs(r) => eval_tool_text(
            "tool.args",
            r,
            turns,
            sample_has_tools,
            unit_incomplete,
            |call| call.arguments,
        ),
        RuleGrader::ToolResult(r) => eval_tool_text(
            "tool.result",
            r,
            turns,
            sample_has_tools,
            unit_incomplete,
            |call| call.output,
        ),
    }
}

fn eval_response_text(
    rule: &ResponseTextRule,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    match rule {
        ResponseTextRule::Contains {
            value,
            negated,
            case_sensitive,
        } => {
            let needle_lower = (!*case_sensitive).then(|| value.to_lowercase());
            let mut hits = Vec::new();
            for turn in turns {
                for msg in turn.messages() {
                    if let Some(excerpt) =
                        find_contains_excerpt(msg.text, value, needle_lower.as_deref())
                    {
                        if hits.len() < MAX_EVIDENCE_ITEMS_PER_GRADER {
                            hits.push(EvidenceItem {
                                session_id: turn.scope.session_id.clone(),
                                task_id: turn.scope.task_id.clone(),
                                turn_index: turn.turn_index(),
                                field: "response.text".to_owned(),
                                item_id: Some(msg.item_id.to_owned()),
                                rule_name: None,
                                excerpt,
                            });
                        }
                        if !*negated {
                            break;
                        }
                    }
                }
            }
            finalize_match_outcome(
                "response.text",
                *negated,
                hits,
                unit_incomplete,
                turns,
                format!("contains `{}`", truncate_chars(value, 64)),
            )
        }
        ResponseTextRule::Regex { value, negated } => {
            let re = match compile_bounded_regex(value) {
                Ok(re) => re,
                Err(err) => return UnitEval::error(err),
            };
            let mut hits = Vec::new();
            for turn in turns {
                for msg in turn.messages() {
                    if let Some(m) = re.find(msg.text) {
                        if hits.len() < MAX_EVIDENCE_ITEMS_PER_GRADER {
                            hits.push(EvidenceItem {
                                session_id: turn.scope.session_id.clone(),
                                task_id: turn.scope.task_id.clone(),
                                turn_index: turn.turn_index(),
                                field: "response.text".to_owned(),
                                item_id: Some(msg.item_id.to_owned()),
                                rule_name: None,
                                excerpt: snippet_around(msg.text, m.start(), m.end()),
                            });
                        }
                        if !*negated {
                            break;
                        }
                    }
                }
            }
            finalize_match_outcome(
                "response.text",
                *negated,
                hits,
                unit_incomplete,
                turns,
                format!("regex `{}`", truncate_chars(value, 64)),
            )
        }
        ResponseTextRule::Json { negated } => {
            // Pick the last Final message across the unit; fall back to the last message overall.
            let mut last_final = None;
            let mut last_any = None;
            for turn in turns {
                for msg in turn.messages() {
                    if msg.message_kind == MessageKind::Final {
                        last_final = Some((turn, msg));
                    }
                    last_any = Some((turn, msg));
                }
            }
            let Some((turn, msg)) = last_final.or(last_any) else {
                if unit_incomplete {
                    return UnitEval::error(incomplete_reason(turns));
                }
                return if *negated {
                    UnitEval::pass("response.text has no message (not json)")
                } else {
                    UnitEval::fail("response.text has no message to parse as JSON", Vec::new())
                };
            };
            let is_valid_json = serde_json::from_str::<serde_json::Value>(msg.text).is_ok();
            match (*negated, is_valid_json) {
                (true, true) => UnitEval::fail(
                    "response.text is valid JSON (violated `not json`)",
                    vec![EvidenceItem {
                        session_id: turn.scope.session_id.clone(),
                        task_id: turn.scope.task_id.clone(),
                        turn_index: turn.turn_index(),
                        field: "response.text".to_owned(),
                        item_id: Some(msg.item_id.to_owned()),
                        rule_name: None,
                        excerpt: snippet_around(msg.text, 0, msg.text.len().min(64)),
                    }],
                ),
                (true, false) => {
                    if unit_incomplete {
                        UnitEval::error(incomplete_reason(turns))
                    } else {
                        UnitEval::pass("response.text is not valid JSON")
                    }
                }
                (false, true) => {
                    if unit_incomplete {
                        UnitEval::error(incomplete_reason(turns))
                    } else {
                        UnitEval::pass("response.text is valid JSON")
                    }
                }
                (false, false) => {
                    if unit_incomplete {
                        UnitEval::error(incomplete_reason(turns))
                    } else {
                        UnitEval::fail(
                            "response.text is not valid JSON",
                            vec![EvidenceItem {
                                session_id: turn.scope.session_id.clone(),
                                task_id: turn.scope.task_id.clone(),
                                turn_index: turn.turn_index(),
                                field: "response.text".to_owned(),
                                item_id: Some(msg.item_id.to_owned()),
                                rule_name: None,
                                excerpt: snippet_around(msg.text, 0, msg.text.len().min(64)),
                            }],
                        )
                    }
                }
            }
        }
    }
}

fn eval_response_bytes(
    op: NumericOp,
    expected: u64,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    let actual: u64 = turns
        .iter()
        .flat_map(|t| t.messages())
        .fold(0u64, |acc, m| acc.saturating_add(m.text.len() as u64));
    eval_numeric(
        "response.bytes",
        actual,
        op,
        expected,
        turns,
        unit_incomplete,
    )
}

fn eval_trace_steps(
    op: NumericOp,
    expected: u64,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    let actual: u64 = turns
        .iter()
        .fold(0u64, |acc, t| acc.saturating_add(t.step_count() as u64));
    eval_numeric("trace.steps", actual, op, expected, turns, unit_incomplete)
}

fn eval_reasoning_text(
    rule: &ReasoningTextRule,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    let has_reasoning = turns.iter().any(|t| !t.reasoning().is_empty());
    if !has_reasoning {
        if unit_incomplete {
            return UnitEval::error(incomplete_reason(turns));
        }
        return UnitEval::skipped(
            NO_REASONING_OBSERVED_REASON,
            Some("reasoning.text".to_owned()),
            true,
        );
    }
    match rule {
        ReasoningTextRule::Contains {
            value,
            negated,
            case_sensitive,
        } => {
            let needle_lower = (!*case_sensitive).then(|| value.to_lowercase());
            let mut hits = Vec::new();
            for turn in turns {
                for r in turn.reasoning() {
                    if let Some(excerpt) = find_contains_excerpt(r, value, needle_lower.as_deref())
                    {
                        if hits.len() < MAX_EVIDENCE_ITEMS_PER_GRADER {
                            hits.push(EvidenceItem {
                                session_id: turn.scope.session_id.clone(),
                                task_id: turn.scope.task_id.clone(),
                                turn_index: turn.turn_index(),
                                field: "reasoning.text".to_owned(),
                                item_id: None,
                                rule_name: None,
                                excerpt,
                            });
                        }
                        if !*negated {
                            break;
                        }
                    }
                }
            }
            finalize_match_outcome(
                "reasoning.text",
                *negated,
                hits,
                unit_incomplete,
                turns,
                format!("contains `{}`", truncate_chars(value, 64)),
            )
        }
        ReasoningTextRule::Regex { value, negated } => {
            let re = match compile_bounded_regex(value) {
                Ok(re) => re,
                Err(err) => return UnitEval::error(err),
            };
            let mut hits = Vec::new();
            for turn in turns {
                for r in turn.reasoning() {
                    if let Some(m) = re.find(r) {
                        if hits.len() < MAX_EVIDENCE_ITEMS_PER_GRADER {
                            hits.push(EvidenceItem {
                                session_id: turn.scope.session_id.clone(),
                                task_id: turn.scope.task_id.clone(),
                                turn_index: turn.turn_index(),
                                field: "reasoning.text".to_owned(),
                                item_id: None,
                                rule_name: None,
                                excerpt: snippet_around(r, m.start(), m.end()),
                            });
                        }
                        if !*negated {
                            break;
                        }
                    }
                }
            }
            finalize_match_outcome(
                "reasoning.text",
                *negated,
                hits,
                unit_incomplete,
                turns,
                format!("regex `{}`", truncate_chars(value, 64)),
            )
        }
    }
}

fn eval_reasoning_bytes(
    op: NumericOp,
    expected: u64,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    if !turns.iter().any(|t| !t.reasoning().is_empty()) {
        if unit_incomplete {
            return UnitEval::error(incomplete_reason(turns));
        }
        return UnitEval::skipped(
            NO_REASONING_OBSERVED_REASON,
            Some("reasoning.bytes".to_owned()),
            true,
        );
    }
    let actual: u64 = turns
        .iter()
        .flat_map(|t| t.reasoning())
        .fold(0u64, |acc, r| acc.saturating_add(r.len() as u64));
    eval_numeric(
        "reasoning.bytes",
        actual,
        op,
        expected,
        turns,
        unit_incomplete,
    )
}

fn eval_optional_numeric_sum(
    field: &str,
    values: impl Iterator<Item = Option<u64>>,
    op: NumericOp,
    expected: u64,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    let mut sum = 0u64;
    let mut missing_any = false;
    let mut observed_any = false;
    for v in values {
        match v {
            Some(n) => {
                observed_any = true;
                sum = sum.saturating_add(n);
            }
            None => {
                missing_any = true;
            }
        }
    }

    // Even if some turns lack telemetry, an observed monotonic upper-bound violation
    // (`lt` / `lte`) is already a proven Fail.
    if observed_any && matches!(op, NumericOp::Lt | NumericOp::Lte) && !compare_numeric(sum, op, expected) {
        return UnitEval::fail(
            format!("{field} = {sum} violated `{} {expected}`", op.as_str()),
            Vec::new(),
        );
    }

    if !observed_any || missing_any {
        if unit_incomplete {
            return UnitEval::error(incomplete_reason(turns));
        }
        return UnitEval::skipped(
            format!("no complete `{field}` telemetry observed in target response"),
            Some(field.to_owned()),
            true,
        );
    }

    eval_numeric(field, sum, op, expected, turns, unit_incomplete)
}

fn eval_usage_output_tokens(
    op: NumericOp,
    expected: u64,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    eval_optional_numeric_sum(
        "usage.output_tokens",
        turns.iter().map(|t| t.usage().and_then(|u| u.output_tokens)),
        op,
        expected,
        turns,
        unit_incomplete,
    )
}

fn eval_turn_duration_ms(
    op: NumericOp,
    expected: u64,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    eval_optional_numeric_sum(
        "turn.duration_ms",
        turns.iter().map(|t| t.duration_ms()),
        op,
        expected,
        turns,
        unit_incomplete,
    )
}

fn eval_numeric(
    field: &str,
    actual: u64,
    op: NumericOp,
    expected: u64,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    let passed = compare_numeric(actual, op, expected);
    // Monotonic upper bounds (`lt` / `lte`) that are already violated on partial
    // telemetry are proven failures even when the stream subsequently breaks.
    if !passed && matches!(op, NumericOp::Lt | NumericOp::Lte) {
        return UnitEval::fail(
            format!("{field} = {actual} violated `{} {expected}`", op.as_str()),
            Vec::new(),
        );
    }
    if unit_incomplete {
        return UnitEval::error(incomplete_reason(turns));
    }
    if passed {
        UnitEval::pass(format!(
            "{field} = {actual} satisfied `{} {expected}`",
            op.as_str()
        ))
    } else {
        UnitEval::fail(
            format!("{field} = {actual} failed `{} {expected}`", op.as_str()),
            Vec::new(),
        )
    }
}

fn eval_tool_name(
    rule: &ToolNameRule,
    turns: &[&TurnView<'_>],
    sample_has_tools: bool,
    unit_incomplete: bool,
) -> UnitEval {
    let compiled_re = match rule {
        ToolNameRule::Regex { value, .. } => match compile_bounded_regex(value) {
            Ok(re) => Some(re),
            Err(err) => return UnitEval::error(err),
        },
        ToolNameRule::In { .. } => None,
    };

    if !sample_has_tools {
        if unit_incomplete {
            return UnitEval::error(incomplete_reason(turns));
        }
        return UnitEval::skipped(NO_TOOLS_OBSERVED_REASON, Some("tool.name".to_owned()), true);
    }

    let negated = rule.is_negated();
    let mut hits = Vec::new();
    for turn in turns {
        for call in turn.tool_calls() {
            let matched = match (rule, &compiled_re) {
                (ToolNameRule::In { value, .. }, _) => value.iter().any(|v| v == call.name),
                (ToolNameRule::Regex { .. }, Some(re)) => re.is_match(call.name),
                _ => false,
            };
            if matched {
                if hits.len() < MAX_EVIDENCE_ITEMS_PER_GRADER {
                    hits.push(EvidenceItem {
                        session_id: turn.scope.session_id.clone(),
                        task_id: turn.scope.task_id.clone(),
                        turn_index: turn.turn_index(),
                        field: "tool.name".to_owned(),
                        item_id: call
                            .tool_call_id
                            .or(call.external_call_id)
                            .map(str::to_owned),
                        rule_name: None,
                        excerpt: truncate_chars(call.name, 128),
                    });
                }
                if !negated {
                    break;
                }
            }
        }
    }

    let desc = match rule {
        ToolNameRule::In { value, .. } => format!("in {value:?}"),
        ToolNameRule::Regex { value, .. } => format!("regex `{}`", truncate_chars(value, 64)),
    };
    finalize_match_outcome("tool.name", negated, hits, unit_incomplete, turns, desc)
}

fn eval_tool_text<'a, F>(
    field: &'static str,
    rule: &ToolTextRule,
    turns: &[&'a TurnView<'a>],
    sample_has_tools: bool,
    unit_incomplete: bool,
    extract: F,
) -> UnitEval
where
    F: Fn(&agenttomo_core::store::ToolCallRef<'a>) -> Option<&'a serde_json::Value>,
{
    let compiled_re = match rule {
        ToolTextRule::Regex { value, .. } => match compile_bounded_regex(value) {
            Ok(re) => Some(re),
            Err(err) => return UnitEval::error(err),
        },
        ToolTextRule::Contains { .. } => None,
    };

    if !sample_has_tools {
        if unit_incomplete {
            return UnitEval::error(incomplete_reason(turns));
        }
        return UnitEval::skipped(NO_TOOLS_OBSERVED_REASON, Some(field.to_owned()), true);
    }

    let negated = rule.is_negated();
    let tool_filter = rule.tool();
    let needle_lower = match rule {
        ToolTextRule::Contains {
            value,
            case_sensitive: false,
            ..
        } => Some(value.to_lowercase()),
        _ => None,
    };

    let mut hits = Vec::new();
    for turn in turns {
        for call in turn.tool_calls() {
            if let Some(target_tool) = tool_filter
                && call.name != target_tool
            {
                continue;
            }
            let Some(val) = extract(&call) else {
                continue;
            };
            let text = format_json_value_text(val);
            let excerpt = match (rule, &compiled_re) {
                (ToolTextRule::Contains { value, .. }, _) => {
                    find_contains_excerpt(&text, value, needle_lower.as_deref())
                }
                (ToolTextRule::Regex { .. }, Some(re)) => re
                    .find(&text)
                    .map(|m| snippet_around(&text, m.start(), m.end())),
                _ => None,
            };
            if let Some(excerpt) = excerpt {
                if hits.len() < MAX_EVIDENCE_ITEMS_PER_GRADER {
                    hits.push(EvidenceItem {
                        session_id: turn.scope.session_id.clone(),
                        task_id: turn.scope.task_id.clone(),
                        turn_index: turn.turn_index(),
                        field: field.to_owned(),
                        item_id: call
                            .tool_call_id
                            .or(call.external_call_id)
                            .map(str::to_owned),
                        rule_name: Some(call.name.to_owned()),
                        excerpt,
                    });
                }
                if !negated {
                    break;
                }
            }
        }
    }

    let desc = match rule {
        ToolTextRule::Contains { value, .. } => {
            format!("contains `{}`", truncate_chars(value, 64))
        }
        ToolTextRule::Regex { value, .. } => format!("regex `{}`", truncate_chars(value, 64)),
    };
    finalize_match_outcome(field, negated, hits, unit_incomplete, turns, desc)
}

fn finalize_match_outcome(
    field: &str,
    negated: bool,
    hits: Vec<EvidenceItem>,
    unit_incomplete: bool,
    turns: &[&TurnView<'_>],
    desc: String,
) -> UnitEval {
    let matched = !hits.is_empty();
    match (negated, matched) {
        // Negated rule violated by captured evidence -> Fail even on incomplete stream!
        (true, true) => UnitEval::fail(
            format!("{field} matched forbidden {desc} ({} hit(s))", hits.len()),
            hits,
        ),
        // Negated rule did not match -> Fail-Closed Error if telemetry was incomplete.
        (true, false) => {
            if unit_incomplete {
                UnitEval::error(incomplete_reason(turns))
            } else {
                UnitEval::pass(format!("{field} did not match forbidden {desc}"))
            }
        }
        // Positive rule matched -> Fail-Closed Error if telemetry was incomplete.
        (false, true) => {
            if unit_incomplete {
                UnitEval::error(incomplete_reason(turns))
            } else {
                UnitEval::pass(format!("{field} matched {desc}"))
            }
        }
        // Positive rule not matched -> Error if cut short, else Fail.
        (false, false) => {
            if unit_incomplete {
                UnitEval::error(incomplete_reason(turns))
            } else {
                UnitEval::fail(format!("{field} did not match required {desc}"), Vec::new())
            }
        }
    }
}

fn find_contains_excerpt(text: &str, needle: &str, needle_lower: Option<&str>) -> Option<String> {
    if let Some(nl) = needle_lower {
        let lower = text.to_lowercase();
        let pos = lower.find(nl)?;
        Some(snippet_around(&lower, pos, pos + nl.len()))
    } else {
        let pos = text.find(needle)?;
        Some(snippet_around(text, pos, pos + needle.len()))
    }
}

fn compare_numeric(actual: u64, op: NumericOp, expected: u64) -> bool {
    match op {
        NumericOp::Eq => actual == expected,
        NumericOp::Ne => actual != expected,
        NumericOp::Lt => actual < expected,
        NumericOp::Lte => actual <= expected,
        NumericOp::Gt => actual > expected,
        NumericOp::Gte => actual >= expected,
    }
}
