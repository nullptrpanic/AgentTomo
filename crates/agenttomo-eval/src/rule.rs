//! Deterministic `type: rule` field evaluator over zero-copy [`TurnView`] slices.

use std::ops::Range;

use agenttomo_core::{
    fact::EventData,
    sample::{
        NumericOp, ReasoningTextRule, ResponseField, ResponseTextRule, RuleGrader, TextField,
        ToolNameRule, ToolTextRule,
    },
    store::TurnView,
    trajectory::{ModelEvent, TaskStatus},
};

use crate::{
    limits::MAX_EVIDENCE_ITEMS_PER_GRADER,
    text::{
        compile_bounded_regex, format_json_value_text, has_visible_text, snippet_around,
        truncate_chars, unwrap_answer,
    },
    types::{EvidenceItem, Verdict},
};

pub(crate) const NO_TOOLS_OBSERVED_REASON: &str =
    "no tool events observed in sample (black-box HTTP)";
pub(crate) const NO_REASONING_OBSERVED_REASON: &str =
    "no reasoning events observed (non-reasoning or hidden CoT)";

/// Tool visibility is sample-wide (a turn with no tool use is legitimate).
/// Reasoning can be independently withheld from each evaluation unit.
pub(crate) fn missing_text_observation(
    field: Option<TextField>,
    turns: &[&TurnView<'_>],
    sample_has_tools: bool,
) -> Option<&'static str> {
    match field {
        Some(TextField::ResponseFinal)
            if turns
                .last()
                .and_then(|t| t.final_message())
                .is_none_or(|m| !has_visible_text(m.text)) =>
        {
            Some("missing or blank final answer")
        }
        Some(TextField::ToolArgs | TextField::ToolResult) if !sample_has_tools => {
            Some(NO_TOOLS_OBSERVED_REASON)
        }
        Some(TextField::ReasoningText) if turns.iter().all(|t| t.reasoning().is_empty()) => {
            Some(NO_REASONING_OBSERVED_REASON)
        }
        _ => None,
    }
}

/// Validate response formatting and compile any regex with the runtime limits.
pub(crate) fn validate_rule(rule: &RuleGrader) -> std::io::Result<()> {
    rule.allow_formatting()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    let pattern = match rule {
        RuleGrader::Response(_, ResponseTextRule::Regex { value, .. })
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
    pub(crate) fn missing(
        field: &str,
        reason: &str,
        turns: &[&TurnView<'_>],
        unit_incomplete: bool,
    ) -> Self {
        if unit_incomplete {
            Self::error(incomplete_reason(turns))
        } else {
            Self::skipped(reason, Some(field.to_owned()), true)
        }
    }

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

/// A turn has exactly one start, a sequence of model events and one clean finish.
pub(crate) fn is_turn_incomplete(turn: &TurnView<'_>) -> bool {
    let [start, body @ .., end] = turn.events.as_slice() else {
        return true;
    };
    !matches!(start.data, EventData::TaskStarted(_))
        || !matches!(&end.data,EventData::TaskFinished(t) if t.status==TaskStatus::Completed)
        || body
            .iter()
            .any(|e| !matches!(e.data, EventData::Model { .. }) || e.has_unavailable_payload())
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
    if matches!(
        rule,
        RuleGrader::ReasoningText(_) | RuleGrader::ReasoningBytes { .. }
    ) && let Some(reason) =
        missing_text_observation(Some(TextField::ReasoningText), turns, sample_has_tools)
    {
        return UnitEval::missing(rule.field_name(), reason, turns, unit_incomplete);
    }
    let numeric = |actual, op, expected| {
        eval_numeric(
            rule.field_name(),
            actual,
            op,
            expected,
            turns,
            unit_incomplete,
        )
    };
    match rule {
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
        }) => {
            let lower = (!*case_sensitive).then(|| value.to_lowercase());
            eval_text_matches(
                rule,
                turns,
                unit_incomplete,
                format!("contains `{}`", truncate_chars(value, 64)),
                |text| find_contains_range(text, value, lower.as_deref()),
            )
        }
        RuleGrader::Response(_, ResponseTextRule::Regex { value, .. })
        | RuleGrader::ReasoningText(ReasoningTextRule::Regex { value, .. }) => {
            let re = match compile_bounded_regex(value) {
                Ok(re) => re,
                Err(err) => return UnitEval::error(err),
            };
            eval_text_matches(
                rule,
                turns,
                unit_incomplete,
                format!("regex `{}`", truncate_chars(value, 64)),
                |text| re.find(text).map(|m| m.range()),
            )
        }
        RuleGrader::Response(_, ResponseTextRule::Nonblank) => eval_text_matches(
            rule,
            turns,
            unit_incomplete,
            "visible text".into(),
            |text| has_visible_text(text).then_some(0..0),
        ),
        RuleGrader::Response(_, ResponseTextRule::Json { .. }) => {
            eval_text_matches(rule, turns, unit_incomplete, "JSON".into(), |text| {
                serde_json::from_str::<serde_json::Value>(text)
                    .is_ok()
                    .then_some(0..text.len().min(64))
            })
        }
        RuleGrader::ResponseBytes { op, value } => {
            let bytes = turns
                .iter()
                .flat_map(|t| t.assistant_messages())
                .map(|m| m.text.len() as u64)
                .fold(0, u64::saturating_add);
            numeric(bytes, *op, *value)
        }
        RuleGrader::ReasoningBytes { op, value } => {
            let bytes = turns
                .iter()
                .flat_map(|t| t.reasoning())
                .map(|text| text.len() as u64)
                .fold(0, u64::saturating_add);
            numeric(bytes, *op, *value)
        }
        RuleGrader::TraceSteps { op, value } => {
            let steps = turns
                .iter()
                .map(|t| t.step_count() as u64)
                .fold(0, u64::saturating_add);
            numeric(steps, *op, *value)
        }
        RuleGrader::UsageOutputTokens { op, value } => eval_optional_numeric_sum(
            rule.field_name(),
            turns
                .iter()
                .map(|t| t.usage().and_then(|u| u.output_tokens)),
            *op,
            *value,
            turns,
            unit_incomplete,
        ),
        RuleGrader::TurnDurationMs { op, value } => eval_optional_numeric_sum(
            rule.field_name(),
            turns.iter().map(|t| t.duration_ms()),
            *op,
            *value,
            turns,
            unit_incomplete,
        ),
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

pub(crate) fn text_evidence(
    turn: &TurnView<'_>,
    field: &str,
    item_id: &str,
    excerpt: String,
) -> EvidenceItem {
    EvidenceItem {
        session_id: turn.scope.session_id.clone(),
        task_id: turn.scope.task_id.clone(),
        turn_index: turn.turn_index(),
        field: field.to_owned(),
        item_id: (!item_id.is_empty()).then(|| item_id.to_owned()),
        rule_name: None,
        excerpt,
    }
}

fn eval_text_matches(
    rule: &RuleGrader,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
    description: String,
    locate: impl Fn(&str) -> Option<Range<usize>>,
) -> UnitEval {
    let field = rule.field_name();
    let negated = rule.is_negated();
    if let RuleGrader::Response(ResponseField::Each { .. }, _) = rule {
        let formatting = match rule.allow_formatting() {
            Ok(enabled) => enabled,
            Err(reason) => return UnitEval::error(reason),
        };
        // A visible mismatch is conclusive even when collection stopped early.
        for turn in turns {
            for msg in turn
                .assistant_messages()
                .filter(|m| has_visible_text(m.text))
            {
                let text = if formatting {
                    unwrap_answer(msg.text)
                } else {
                    msg.text
                };
                if !has_visible_text(text) || locate(text).is_none() {
                    let reason = "visible answer did not match the required value";
                    let evidence = text_evidence(turn, field, msg.item_id, reason.to_owned());
                    return UnitEval::fail(reason, vec![evidence]);
                }
            }
        }
        if unit_incomplete {
            return UnitEval::error(incomplete_reason(turns));
        }
        for turn in turns {
            let msg = turn.final_message();
            if msg.is_none_or(|m| !has_visible_text(m.text)) {
                let reason = "missing or blank final answer";
                let evidence = text_evidence(
                    turn,
                    field,
                    msg.map_or("", |m| m.item_id),
                    reason.to_owned(),
                );
                return UnitEval::fail(reason, vec![evidence]);
            }
        }
        return UnitEval::pass(format!("{field} satisfied {description}"));
    }
    if let RuleGrader::Response(ResponseField::Final { .. }, _) = rule {
        let turn = turns.last().expect("scope selection requires a turn");
        let msg = turn.final_message();
        let raw = msg.map_or("", |m| m.text);
        let text = match rule.allow_formatting() {
            Ok(true) => unwrap_answer(raw),
            Ok(false) => raw,
            Err(reason) => return UnitEval::error(reason),
        };
        let reason = if !has_visible_text(text) {
            "missing or blank final answer"
        } else if matches!(rule, RuleGrader::Response(_, ResponseTextRule::Nonblank))
            || locate(text).is_some() != negated
        {
            return UnitEval::pass(format!("{field} satisfied {description}"));
        } else if negated {
            "final answer matched a forbidden value"
        } else {
            "final answer did not match the required value"
        };
        let evidence = text_evidence(
            turn,
            field,
            msg.map_or("", |m| m.item_id),
            reason.to_owned(),
        );
        return UnitEval::fail(reason, vec![evidence]);
    }
    let mut hits = Vec::new();
    'turns: for turn in turns {
        // Read both item IDs directly; TurnView::reasoning exposes text only.
        for event in &turn.events {
            if event.has_unavailable_payload() {
                continue;
            }
            let EventData::Model { event, .. } = &event.data else {
                continue;
            };
            let (item_id, text) = match (rule, event) {
                (
                    RuleGrader::Response(_, _),
                    ModelEvent::Message {
                        item_id,
                        text,
                        role,
                        ..
                    },
                ) if agenttomo_core::store::is_assistant_role(role.as_deref()) => (item_id, text),
                (RuleGrader::ReasoningText(_), ModelEvent::Reasoning { item_id, text, .. })
                    if !text.is_empty() =>
                {
                    (item_id, text)
                }
                _ => continue,
            };
            if let Some(range) = locate(text) {
                let snippet = snippet_around(text, range.start, range.end);
                hits.push(text_evidence(turn, field, item_id, snippet));
                if !negated || hits.len() >= MAX_EVIDENCE_ITEMS_PER_GRADER {
                    break 'turns;
                }
            }
        }
    }
    finalize_match_outcome(field, negated, hits, unit_incomplete, turns, description)
}

// More telemetry can only increase a cumulative value. Equality is still
// attainable below the target, but never after an overrun.
fn exceeded(actual: u64, op: NumericOp, expected: u64) -> bool {
    match op {
        NumericOp::Lt => actual >= expected,
        NumericOp::Lte | NumericOp::Eq => actual > expected,
        _ => false,
    }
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

    // Known values can already disprove a limit even with missing turns.
    if !observed_any || (missing_any && !exceeded(sum, op, expected)) {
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

fn eval_numeric(
    field: &str,
    actual: u64,
    op: NumericOp,
    expected: u64,
    turns: &[&TurnView<'_>],
    unit_incomplete: bool,
) -> UnitEval {
    let passed = compare_numeric(actual, op, expected);
    if exceeded(actual, op, expected) {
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
    let mut missing_request = false;
    for turn in turns {
        for call in turn.tool_calls() {
            if call.arguments.is_none() {
                missing_request = true;
                continue;
            }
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

    if missing_request && hits.is_empty() {
        return UnitEval::error("tool result without an observed request");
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
    let mut missing_request = false;
    for turn in turns {
        for call in turn.tool_calls() {
            if let Some(target_tool) = tool_filter
                && call.name != target_tool
            {
                continue;
            }
            let Some(val) = extract(&call) else {
                missing_request |= field == "tool.args";
                continue;
            };
            let text = format_json_value_text(val);
            let range = match (rule, &compiled_re) {
                (ToolTextRule::Contains { value, .. }, _) => {
                    find_contains_range(&text, value, needle_lower.as_deref())
                }
                (ToolTextRule::Regex { .. }, Some(re)) => re.find(&text).map(|m| m.range()),
                _ => None,
            };
            if let Some(range) = range {
                if hits.len() < MAX_EVIDENCE_ITEMS_PER_GRADER {
                    let excerpt = snippet_around(&text, range.start, range.end);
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

    if missing_request && hits.is_empty() {
        return UnitEval::error("tool result without an observed request");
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
    match (negated, !hits.is_empty()) {
        // Observed violations survive disconnects. Absence requires full coverage.
        (true, true) => UnitEval::fail(
            format!("{field} matched forbidden {desc} ({} hit(s))", hits.len()),
            hits,
        ),
        _ if unit_incomplete => UnitEval::error(incomplete_reason(turns)),
        (true, false) => UnitEval::pass(format!("{field} did not match forbidden {desc}")),
        (false, true) => UnitEval::pass(format!("{field} matched {desc}")),
        (false, false) => {
            UnitEval::fail(format!("{field} did not match required {desc}"), Vec::new())
        }
    }
}

fn find_contains_range(
    text: &str,
    needle: &str,
    needle_lower: Option<&str>,
) -> Option<Range<usize>> {
    if let Some(nl) = needle_lower {
        let lower = text.to_lowercase();
        let pos = lower.find(nl)?;
        if text.is_ascii() {
            return Some(pos..pos + nl.len());
        }
        // A lowercased scalar may change byte width or expand into several
        // scalars. Locate the matched span in the original evidence.
        let mut offset = 0;
        let mut start = None;
        for (i, ch) in text.char_indices() {
            offset += ch.to_lowercase().map(char::len_utf8).sum::<usize>();
            if offset > pos {
                start.get_or_insert(i);
            }
            if offset >= pos + nl.len() {
                return Some(start.unwrap_or(i)..i + ch.len_utf8());
            }
        }
        Some(pos..pos + nl.len())
    } else {
        let pos = text.find(needle)?;
        Some(pos..pos + needle.len())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_counts_can_prove_overruns_but_missing_is_not_zero() {
        let verdict = |values: [Option<u64>; 2], incomplete| {
            eval_optional_numeric_sum(
                "usage.output_tokens",
                values.into_iter(),
                NumericOp::Lte,
                1,
                &[],
                incomplete,
            )
            .verdict
        };
        assert_eq!(verdict([Some(0), Some(0)], false), Verdict::Pass);
        assert_eq!(verdict([Some(0), None], false), Verdict::Skipped);
        assert_eq!(verdict([Some(1), None], true), Verdict::Error);
        assert_eq!(verdict([Some(2), None], true), Verdict::Fail);
        assert_eq!(verdict([Some(u64::MAX), Some(1)], false), Verdict::Fail);
    }
}
