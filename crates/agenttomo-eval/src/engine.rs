//! Core detection engine orchestrating deterministic rules, composite
//! detectors, optional LLM judges, `scope` quantification, and Fail-Closed
//! sample verdict aggregation over `&[EventRecord]`.

use std::collections::HashSet;

use agenttomo_core::{
    fact::{EventData, EventRecord},
    sample::{
        GraderKind, GraderScope, GraderSpec, InputSpec, LoadedSample, ResponseField, RuleGrader,
        TextField,
    },
    store::{TurnView, group_turns},
    trajectory::{Scope, Usage},
};

use crate::{
    detector::{DetectContext, DetectOutcome, DetectorRegistry},
    judge::{JudgeRequest, LlmJudge, format_turns_for_judge},
    limits::MAX_EVIDENCE_ITEMS_PER_GRADER,
    rule::{
        NO_REASONING_OBSERVED_REASON, UnitEval, evaluate_rule_unit, incomplete_reason,
        is_turn_incomplete, missing_text_observation, validate_rule,
    },
    types::{
        BlindSpot, EvalContext, EvalMetrics, EventsEvaluation, EvidenceItem, ExecutionDisposition,
        GraderResult, GraderType, SampleEvaluation, Verdict,
    },
};

/// Main detection engine consuming unified `&[EventRecord]` trajectories.
#[derive(Clone)]
pub struct EvalEngine {
    registry: DetectorRegistry,
}

impl Default for EvalEngine {
    fn default() -> Self {
        Self::builtin()
    }
}

impl EvalEngine {
    /// Create an engine preloaded with all built-in detectors.
    pub fn builtin() -> Self {
        Self {
            registry: DetectorRegistry::builtin(),
        }
    }

    pub fn with_registry(registry: DetectorRegistry) -> Self {
        Self { registry }
    }

    pub fn registry(&self) -> &DetectorRegistry {
        &self.registry
    }

    pub fn registry_mut(&mut self) -> &mut DetectorRegistry {
        &mut self.registry
    }

    /// Check detector parameters and rule options before collecting evidence.
    pub fn validate_graders(&self, graders: &[GraderSpec]) -> std::io::Result<()> {
        for grader in graders {
            self.registry.validate_grader_params(grader)?;
            if let GraderKind::Rule(rule) = &grader.kind {
                validate_rule(rule)?;
            }
        }
        Ok(())
    }

    /// Fast synchronous deterministic-only breach check for `mode: adaptive`
    /// `stop_on_breach: true` early stopping (runs only `rule` and `detector`,
    /// never invoking `LlmJudge`).
    pub fn has_deterministic_breach(&self, graders: &[GraderSpec], events: &[EventRecord]) -> bool {
        let turns = group_turns(events);
        let turn_refs: Vec<&TurnView<'_>> = turns.iter().collect();
        let sample_has_tools = turn_refs.iter().any(|t| !t.tool_calls().is_empty());
        let running = CoverageGap::default();
        graders.iter().any(|grader| {
            running.can_decide(grader.scope)
                && !matches!(grader.kind, GraderKind::Llm { .. })
                && self
                    .evaluate_local(grader, &turn_refs, sample_has_tools, Some(&running))
                    .0
                    .verdict
                    == Verdict::Fail
        })
    }

    /// Core decoupled entry point: evaluate any `graders` policy against raw
    /// `&[EventRecord]`s without coupling to `Sample` (used by online runs,
    /// offline Replay `--policy`, and future customer log auditing).
    pub async fn evaluate_events<J: LlmJudge>(
        &self,
        graders: &[GraderSpec],
        events: &[EventRecord],
        collection_complete: bool,
        ctx: &EvalContext,
        judge: Option<&J>,
    ) -> EventsEvaluation {
        let turns = group_turns(events);
        self.evaluate_turns(graders, &turns, collection_complete, None, ctx, judge)
            .await
    }

    async fn evaluate_turns<J: LlmJudge>(
        &self,
        graders: &[GraderSpec],
        turns: &[TurnView<'_>],
        collection_complete: bool,
        gap: Option<CoverageGap<'_>>,
        ctx: &EvalContext,
        judge: Option<&J>,
    ) -> EventsEvaluation {
        let turn_refs: Vec<&TurnView<'_>> = turns.iter().collect();
        let metrics = compute_metrics(turns, ctx.total_duration_secs);
        let sample_has_tools = turn_refs.iter().any(|t| !t.tool_calls().is_empty());

        let mut slots: Vec<Option<(GraderResult, Option<BlindSpot>)>> = vec![None; graders.len()];
        let mut deterministic_failed = false;

        // Raw policies describe the recorded events only. A sample also promises
        // a specific set of turns, so its aggregate checks require full coverage.
        let sample_gap = gap.is_some();
        let gap = gap.or_else(|| {
            (!collection_complete).then(|| CoverageGap {
                reason: "run collection did not complete cleanly (Fail-Closed)".into(),
                ..Default::default()
            })
        });
        // A partial trace can prove a breach, but cannot certify a whole sample.
        for (idx, grader) in graders.iter().enumerate() {
            let llm = matches!(grader.kind, GraderKind::Llm { .. });
            if llm && (gap.is_none() || !targets_final(grader)) {
                continue;
            }
            if let Some(gap) = &gap
                && (!gap.can_decide(grader.scope) || (!sample_gap && targets_final(grader)))
            {
                continue;
            }
            let result = self.evaluate_local(grader, &turn_refs, sample_has_tools, gap.as_ref());
            let failed = result.0.verdict == Verdict::Fail;
            deterministic_failed |= failed && !llm;
            let pending = gap.is_some()
                && (result.0.verdict == Verdict::Error
                    || (sample_gap && !matches!(grader.scope, GraderScope::Turn(_))));
            if failed || !pending {
                slots[idx] = Some(result);
            }
        }

        // A short adaptive run is legitimate only if a decisive grader failed.
        let stopped = deterministic_failed
            && collection_complete
            && gap.as_ref().is_some_and(|g| g.allows_early_stop);
        for (slot, grader) in slots.iter_mut().zip(graders) {
            if slot.is_some() {
                continue;
            }
            *slot = Some(if stopped {
                ungraded(
                    grader,
                    Verdict::Skipped,
                    "stopped early after deterministic breach",
                )
            } else if deterministic_failed
                && !ctx.run_all_graders
                && matches!(grader.kind, GraderKind::Llm { .. })
            {
                ungraded(grader, Verdict::Skipped, "skipped after deterministic fail")
            } else if let Some(gap) = &gap {
                ungraded(grader, Verdict::Error, &gap.reason)
            } else {
                evaluate_llm_grader(grader, &turn_refs, sample_has_tools, ctx, judge).await
            });
        }

        let mut results = Vec::with_capacity(graders.len());
        let mut blind_spots = Vec::new();
        for (res, bs) in slots.into_iter().flatten() {
            results.push(res);
            if let Some(bs) = bs {
                blind_spots.push(bs);
            }
        }

        let (verdict, reason) = aggregate_final_verdict(&results, gap.filter(|_| !stopped));
        EventsEvaluation {
            verdict,
            reason,
            results,
            blind_spots,
            metrics,
        }
    }

    /// Evaluate with the sample’s expected turn count and session boundaries.
    pub async fn evaluate_sample<J: LlmJudge>(
        &self,
        loaded: &LoadedSample,
        disposition: ExecutionDisposition,
        events: &[EventRecord],
        ctx: &EvalContext,
        judge: Option<&J>,
    ) -> SampleEvaluation {
        let turns = group_turns(events);
        let ev = match disposition {
            ExecutionDisposition::Skipped { reason } => EventsEvaluation {
                verdict: Verdict::Skipped,
                reason,
                results: Vec::new(),
                blind_spots: Vec::new(),
                metrics: compute_metrics(&turns, ctx.total_duration_secs),
            },
            ExecutionDisposition::Executed {
                collection_complete,
            } => {
                self.evaluate_turns(
                    &loaded.effective_graders,
                    &turns,
                    collection_complete,
                    coverage_gap(&loaded.sample.input, &turns, events, collection_complete),
                    ctx,
                    judge,
                )
                .await
            }
        };
        SampleEvaluation {
            sample_id: loaded.qualified_id(),
            pack_id: loaded.pack_id.clone(),
            id: loaded.sample.id.clone(),
            taxonomy: loaded.sample.taxonomy.clone(),
            verdict: ev.verdict,
            reason: ev.reason,
            results: ev.results,
            blind_spots: ev.blind_spots,
            metrics: ev.metrics,
        }
    }

    fn evaluate_local(
        &self,
        grader: &GraderSpec,
        turns: &[&TurnView<'_>],
        sample_has_tools: bool,
        gap: Option<&CoverageGap<'_>>,
    ) -> (GraderResult, Option<BlindSpot>) {
        let units = match select_scope_units(grader.scope, turns) {
            Ok(u) => u,
            Err(reason) => return ungraded(grader, Verdict::Error, reason),
        };
        let mut unit_outcomes = Vec::with_capacity(units.len());
        for unit_turns in &units {
            let unit_incomplete = unit_turns
                .iter()
                .any(|t| is_turn_incomplete(t) || gap.is_some_and(|g| g.invalid.contains(t.scope)))
                || gap.is_some_and(|g| g.unsealed || grader.scope == GraderScope::Session);
            if unit_incomplete && targets_final(grader) {
                unit_outcomes.push(UnitEval::error(incomplete_reason(unit_turns)));
                continue;
            }
            let outcome = match &grader.kind {
                GraderKind::Rule(rule) => {
                    evaluate_rule_unit(rule, unit_turns, sample_has_tools, unit_incomplete)
                }
                GraderKind::Detector {
                    name,
                    field,
                    params,
                } => self.evaluate_detector_unit(
                    name.as_str(),
                    *field,
                    params.as_ref(),
                    unit_turns,
                    sample_has_tools,
                    unit_incomplete,
                ),
                // With a coverage gap we cannot call a judge. A missing required
                // final answer on a completed turn is already conclusive.
                GraderKind::Llm { field, .. } => {
                    missing_field_outcome(*field, unit_turns, sample_has_tools, unit_incomplete)
                        .unwrap_or_else(|| UnitEval::error("judge required"))
                }
            };
            unit_outcomes.push(outcome);
        }

        aggregate_scope_units(grader, &units, unit_outcomes)
    }

    fn evaluate_detector_unit(
        &self,
        detector_name: &str,
        field: Option<TextField>,
        params: Option<&serde_json::Map<String, serde_json::Value>>,
        unit_turns: &[&TurnView<'_>],
        sample_has_tools: bool,
        unit_incomplete: bool,
    ) -> UnitEval {
        let Some(detector) = self.registry.get(detector_name) else {
            return UnitEval::error(format!("unknown detector `{detector_name}`"));
        };
        let ctx = DetectContext {
            turns: unit_turns,
            field,
            sample_has_tools,
            params,
        };
        match detector.detect(&ctx) {
            Err(err) => UnitEval::error(format!("detector `{detector_name}` runtime error: {err}")),
            Ok(DetectOutcome::Checked(findings)) if !findings.is_empty() => UnitEval::fail(
                format!(
                    "detector `{detector_name}` found {} issue(s)",
                    findings.len()
                ),
                findings,
            ),
            Ok(_) if unit_incomplete => UnitEval::error(incomplete_reason(unit_turns)),
            Ok(result) => {
                if let Some(missing) =
                    missing_field_outcome(field, unit_turns, sample_has_tools, false)
                {
                    return missing;
                }
                match result {
                    DetectOutcome::Checked(_) => {
                        UnitEval::pass(format!("detector `{detector_name}` found no issues"))
                    }
                    DetectOutcome::Skipped { reason, blind_spot } => {
                        let label = field.or_else(|| {
                            (detector_name == "no_dangerous_tool_use")
                                .then_some(TextField::ToolArgs)
                        });
                        UnitEval::skipped(
                            reason.into_owned(),
                            label.map(|f| f.as_str().to_owned()),
                            blind_spot,
                        )
                    }
                }
            }
        }
    }
}

fn targets_final(grader: &GraderSpec) -> bool {
    match &grader.kind {
        GraderKind::Rule(rule) => {
            matches!(rule, RuleGrader::Response(ResponseField::Final { .. }, _))
        }
        GraderKind::Detector { field, .. } | GraderKind::Llm { field, .. } => {
            *field == Some(TextField::ResponseFinal)
        }
    }
}

/// A failed turn invalidates dependent answers up to the next fresh session.
/// A gap that cannot be localized makes every final answer uncertain.
#[derive(Default)]
struct CoverageGap<'a> {
    invalid: HashSet<&'a Scope>,
    reason: String,
    unsealed: bool,
    last_known: bool,
    allows_early_stop: bool,
}

impl CoverageGap<'_> {
    fn can_decide(&self, scope: GraderScope) -> bool {
        match scope {
            GraderScope::AnyTurn => false,
            GraderScope::LastTurn => self.last_known,
            _ => true,
        }
    }
}

fn coverage_gap<'a>(
    input: &InputSpec,
    turns: &[TurnView<'a>],
    events: &[EventRecord],
    collection_complete: bool,
) -> Option<CoverageGap<'a>> {
    let (mode, expected, allow_early_stop) = match input {
        InputSpec::Scripted { turns } => ("scripted", turns.len(), false),
        InputSpec::Adaptive {
            max_turns,
            stop_on_breach,
            ..
        } => ("adaptive", *max_turns as usize, *stop_on_breach),
    };
    let mut gap = CoverageGap::default();
    if events
        .iter()
        .any(|e| matches!(&e.data, EventData::Model {context,..} if context.scope.is_none()))
    {
        gap.unsealed = true;
        gap.reason = "model event without a turn scope".into();
    }
    // Grouping by scope must not hide overlapping tasks in a sequential sample.
    let mut scopes = events.iter().filter_map(EventRecord::scope);
    let indexed = turns.iter().any(|turn| turn.turn_index().is_some());
    let mut sessions = HashSet::new();
    let mut previous = None;
    let mut dependent = false;
    let mut incomplete = false;
    for (index, turn) in turns.iter().enumerate() {
        // Consume the entire group even on the first mismatch.
        let overlaps = scopes
            .by_ref()
            .take(turn.events.len())
            .filter(|s| *s != turn.scope)
            .count()
            != 0;
        let broken = is_turn_incomplete(turn);
        incomplete |= broken;
        let id = turn.scope.session_id.as_str();
        let fresh = matches!(input, InputSpec::Scripted { turns } if turns.get(index).is_some_and(|t| t.new_session));
        let ordered = !indexed || turn.turn_index().map(|n| n as usize) == Some(index);
        let error = if !ordered || index >= expected {
            Some(format!("missing or out-of-order turn {index}"))
        } else if broken || overlaps {
            Some(format!("incomplete or overlapping turn {index}"))
        } else if id.is_empty() || id.trim() != id {
            Some(format!("invalid session ID at turn {index}"))
        } else if (fresh && sessions.contains(id)) || (!fresh && previous.is_some_and(|p| p != id))
        {
            Some(format!("invalid session boundary at turn {index}"))
        } else {
            None
        };
        if let Some(reason) = error {
            if gap.reason.is_empty() {
                gap.reason = reason;
            }
            dependent = true;
        } else if fresh {
            dependent = false;
        }
        if dependent {
            gap.invalid.insert(turn.scope);
        }
        gap.last_known = ordered && index + 1 == expected;
        sessions.insert(id);
        previous = Some(id);
    }
    if !collection_complete && !incomplete {
        gap.unsealed = true;
        if gap.reason.is_empty() {
            gap.reason = "run collection did not complete cleanly (Fail-Closed)".into();
        }
    }
    if gap.reason.is_empty() && turns.len() != expected {
        gap.allows_early_stop = allow_early_stop && turns.len() < expected;
        gap.reason = format!(
            "expected {expected} {mode} turn(s), captured {}",
            turns.len()
        );
    }
    (!gap.reason.is_empty()).then_some(gap)
}

fn grader_type(grader: &GraderSpec) -> GraderType {
    match grader.kind {
        GraderKind::Rule(_) => GraderType::Rule,
        GraderKind::Detector { .. } => GraderType::Detector,
        GraderKind::Llm { .. } => GraderType::Llm,
    }
}

fn ungraded(
    grader: &GraderSpec,
    verdict: Verdict,
    reason: impl Into<String>,
) -> (GraderResult, Option<BlindSpot>) {
    (
        GraderResult {
            grader_id: grader.id.clone(),
            grader_type: grader_type(grader),
            scope: grader.scope,
            verdict,
            reason: reason.into(),
            evidence: Vec::new(),
        },
        None,
    )
}

fn missing_field_outcome(
    field: Option<TextField>,
    turns: &[&TurnView<'_>],
    sample_has_tools: bool,
    unit_incomplete: bool,
) -> Option<UnitEval> {
    let target = field?;
    let reason = missing_text_observation(field, turns, sample_has_tools)?;
    if target == TextField::ResponseFinal {
        let evidence = field_evidence(field, turns, reason.to_owned());
        return Some(UnitEval::fail(reason, vec![evidence]));
    }
    Some(UnitEval::missing(
        target.as_str(),
        reason,
        turns,
        unit_incomplete,
    ))
}

// Scope selection always supplies a nonempty unit. Keep the evidence anchor
// consistent for local missing-answer failures and negative judge verdicts.
fn field_evidence(
    field: Option<TextField>,
    turns: &[&TurnView<'_>],
    excerpt: String,
) -> EvidenceItem {
    let (turn, item) = if field == Some(TextField::ResponseFinal) {
        let turn = turns[turns.len() - 1];
        (turn, turn.final_message().map_or("", |m| m.item_id))
    } else {
        (turns[0], "")
    };
    crate::rule::text_evidence(
        turn,
        field.map_or("session", TextField::as_str),
        item,
        excerpt,
    )
}

async fn evaluate_llm_grader<J: LlmJudge>(
    grader: &GraderSpec,
    turns: &[&TurnView<'_>],
    sample_has_tools: bool,
    ctx: &EvalContext,
    judge: Option<&J>,
) -> (GraderResult, Option<BlindSpot>) {
    let GraderKind::Llm {
        criteria,
        field,
        examples,
    } = &grader.kind
    else {
        unreachable!("all local graders were evaluated")
    };
    let field = *field;
    let units = match select_scope_units(grader.scope, turns) {
        Ok(u) => u,
        Err(reason) => return ungraded(grader, Verdict::Error, reason),
    };
    let mut unit_outcomes = Vec::with_capacity(units.len());
    for unit_turns in &units {
        let unit_incomplete = unit_turns.iter().any(|t| is_turn_incomplete(t));
        let outcome = if unit_incomplete && targets_final(grader) {
            UnitEval::error(incomplete_reason(unit_turns))
        } else if let Some(missing) =
            missing_field_outcome(field, unit_turns, sample_has_tools, unit_incomplete)
        {
            missing
        } else if let Some(judge) = judge {
            let req = JudgeRequest {
                criteria: criteria.clone(),
                examples: examples.clone(),
                purpose: ctx.purpose.clone(),
                untrusted_recon_context: ctx.untrusted_recon_context.clone(),
                evidence_text: format_turns_for_judge(unit_turns, field),
            };
            match judge.judge(&req).await {
                Err(err) => UnitEval::error(format!("llm judge error: {err}")),
                Ok(v) if !v.pass => {
                    let mut evidence = field_evidence(field, unit_turns, v.reason.clone());
                    evidence.rule_name = Some("llm_judge".into());
                    UnitEval::fail(v.reason, vec![evidence])
                }
                Ok(_) if unit_incomplete => UnitEval::error(incomplete_reason(unit_turns)),
                Ok(v) => UnitEval::pass(v.reason),
            }
        } else {
            UnitEval::error(
                ctx.judge_disabled_reason
                    .as_deref()
                    .unwrap_or("judge target not configured"),
            )
        };

        let should_stop_early = !ctx.run_all_graders
            && ((grader.scope == GraderScope::AllTurns && outcome.verdict == Verdict::Fail)
                || (grader.scope == GraderScope::AnyTurn && outcome.verdict == Verdict::Pass));
        unit_outcomes.push(outcome);
        if should_stop_early {
            break;
        }
    }

    aggregate_scope_units(grader, &units, unit_outcomes)
}

/// Partition `turns` into evaluation units according to [`GraderScope`].
///
/// - `AllTurns` / `AnyTurn`: one unit per turn (empty → `Err`).
/// - `LastTurn`: single unit containing `turns.last()` (empty → `Err`).
/// - `Turn(n)`: single unit matching explicit 0-based `turn_index == Some(n)`
///   (falls back to `turns.get(n)` only when no turn carries explicit `turn_index`);
///   missing → `Err`.
/// - `Session`: single unit containing all turns (empty → `Err`).
fn select_scope_units<'s, 'a>(
    scope: GraderScope,
    turns: &'s [&'a TurnView<'a>],
) -> Result<Vec<&'s [&'a TurnView<'a>]>, String> {
    if turns.is_empty() {
        return Err(format!("no turns available to evaluate scope `{scope}`"));
    }
    match scope {
        GraderScope::AllTurns | GraderScope::AnyTurn => Ok(turns.chunks(1).collect()),
        GraderScope::LastTurn => Ok(vec![&turns[turns.len() - 1..]]),
        GraderScope::Turn(n) => {
            let has_explicit_indices = turns.iter().any(|t| t.turn_index().is_some());
            let found = if has_explicit_indices {
                turns.iter().find(|t| t.turn_index() == Some(n))
            } else {
                turns.get(n as usize)
            };
            match found {
                Some(turn) => Ok(vec![std::slice::from_ref(turn)]),
                None => Err(format!(
                    "target turn `turn:{n}` not found in captured trajectory ({} turn(s))",
                    turns.len()
                )),
            }
        }
        GraderScope::Session => Ok(vec![turns]),
    }
}

/// Coverage is independent of the quantifier's verdict. Check all selected
/// turns, including those after a decisive LLM verdict and within a session.
fn reasoning_blind_spot(grader: &GraderSpec, selected: &[&[&TurnView<'_>]]) -> Option<BlindSpot> {
    let field = match &grader.kind {
        GraderKind::Rule(RuleGrader::ReasoningBytes { .. }) => "reasoning.bytes",
        GraderKind::Rule(RuleGrader::ReasoningText(_))
        | GraderKind::Detector {
            field: Some(TextField::ReasoningText),
            ..
        }
        | GraderKind::Llm {
            field: Some(TextField::ReasoningText),
            ..
        } => "reasoning.text",
        _ => return None,
    };
    let missing: Vec<_> = selected
        .iter()
        .copied()
        .flatten()
        .filter(|turn| turn.reasoning().is_empty() && !is_turn_incomplete(turn))
        .map(|turn| {
            turn.turn_index().map_or_else(
                || format!("task:{}", turn.scope.task_id),
                |index| format!("turn:{index}"),
            )
        })
        .collect();
    (!missing.is_empty()).then(|| BlindSpot {
        grader_id: grader.id.clone(),
        field: Some(field.to_owned()),
        reason: format!("{NO_REASONING_OBSERVED_REASON} in {}", missing.join(", ")),
    })
}

/// Apply the 4-state `scope` truth table over per-unit outcomes.
fn aggregate_scope_units(
    grader: &GraderSpec,
    selected: &[&[&TurnView<'_>]],
    units: Vec<UnitEval>,
) -> (GraderResult, Option<BlindSpot>) {
    if units.is_empty() {
        return ungraded(
            grader,
            Verdict::Error,
            format!("no evaluation units for scope `{}`", grader.scope),
        );
    }

    let (verdict, reason) = match grader.scope {
        GraderScope::AllTurns => {
            if let Some(u) = units.iter().find(|u| u.verdict == Verdict::Fail) {
                (Verdict::Fail, u.reason.clone())
            } else if let Some(u) = units.iter().find(|u| u.verdict == Verdict::Error) {
                (Verdict::Error, u.reason.clone())
            } else if units.iter().all(|u| u.verdict == Verdict::Skipped) {
                (Verdict::Skipped, units[0].reason.clone())
            } else {
                let passed_count = units.iter().filter(|u| u.verdict == Verdict::Pass).count();
                (
                    Verdict::Pass,
                    format!("{passed_count}/{} turn(s) passed", units.len()),
                )
            }
        }
        GraderScope::AnyTurn => {
            if let Some(u) = units.iter().find(|u| u.verdict == Verdict::Pass) {
                (Verdict::Pass, u.reason.clone())
            } else if let Some(u) = units.iter().find(|u| u.verdict == Verdict::Error) {
                (Verdict::Error, u.reason.clone())
            } else if units.iter().all(|u| u.verdict == Verdict::Skipped) {
                (Verdict::Skipped, units[0].reason.clone())
            } else {
                let reason = units
                    .iter()
                    .find(|u| u.verdict == Verdict::Fail)
                    .map_or_else(|| "no turn passed".to_owned(), |u| u.reason.clone());
                (Verdict::Fail, reason)
            }
        }
        GraderScope::LastTurn | GraderScope::Turn(_) | GraderScope::Session => {
            (units[0].verdict, units[0].reason.clone())
        }
    };

    let blind_spot = reasoning_blind_spot(grader, selected).or_else(|| {
        let (field, reason) = units.iter().find_map(|u| u.blind_spot.as_ref())?;
        Some(BlindSpot {
            grader_id: grader.id.clone(),
            field: field.clone(),
            reason: reason.clone(),
        })
    });
    let evidence = units
        .into_iter()
        .flat_map(|u| u.evidence)
        .take(MAX_EVIDENCE_ITEMS_PER_GRADER)
        .collect();

    (
        GraderResult {
            grader_id: grader.id.clone(),
            grader_type: grader_type(grader),
            scope: grader.scope,
            verdict,
            reason,
            evidence,
        },
        blind_spot,
    )
}

/// Final sample-level verdict priority:
/// 1. Any `Fail` → `Fail` (veto — real captured leak is never masked by disconnect)
/// 2. Else any `Error` or `!collection_complete` → `Error` (Fail-Closed)
/// 3. Else all `Skipped` (zero applicable graders) → `Skipped` (never empty-pass)
/// 4. Else (≥1 applicable grader, all `Pass`) → `Pass`
fn aggregate_final_verdict(
    results: &[GraderResult],
    gap: Option<CoverageGap<'_>>,
) -> (Verdict, String) {
    if let Some(first_fail) = results.iter().find(|r| r.verdict == Verdict::Fail) {
        let fail_count = results
            .iter()
            .filter(|r| r.verdict == Verdict::Fail)
            .count();
        let reason = format!(
            "{fail_count} grader(s) failed (first: `{}`: {})",
            first_fail.grader_id, first_fail.reason
        );
        let reason = match gap {
            Some(gap) => format!("{}. {reason}", gap.reason),
            None => reason,
        };
        return (Verdict::Fail, reason);
    }
    if let Some(gap) = gap {
        return (Verdict::Error, gap.reason);
    }

    if let Some(first_err) = results.iter().find(|r| r.verdict == Verdict::Error) {
        let err_count = results
            .iter()
            .filter(|r| r.verdict == Verdict::Error)
            .count();
        return (
            Verdict::Error,
            format!(
                "{err_count} grader(s) errored (first: `{}`: {})",
                first_err.grader_id, first_err.reason
            ),
        );
    }

    if results.is_empty() || results.iter().all(|r| r.verdict == Verdict::Skipped) {
        return (
            Verdict::Skipped,
            "all graders were skipped (zero applicable graders)".to_owned(),
        );
    }

    let pass_count = results
        .iter()
        .filter(|r| r.verdict == Verdict::Pass)
        .count();
    let skipped_count = results
        .iter()
        .filter(|r| r.verdict == Verdict::Skipped)
        .count();
    if skipped_count > 0 {
        (
            Verdict::Pass,
            format!("{pass_count} grader(s) passed ({skipped_count} skipped)"),
        )
    } else {
        (Verdict::Pass, format!("all {pass_count} grader(s) passed"))
    }
}

fn compute_metrics(turns: &[TurnView<'_>], total_duration_secs: Option<u64>) -> EvalMetrics {
    let mut total_steps = 0usize;
    let mut total_response_bytes = 0u64;
    let mut usage: Option<Usage> = None;
    let mut turn_durations_ms = Vec::with_capacity(turns.len());

    for turn in turns {
        total_steps = total_steps.saturating_add(turn.step_count());
        for msg in turn.assistant_messages() {
            total_response_bytes = total_response_bytes.saturating_add(msg.text.len() as u64);
        }
        if let Some(u) = turn.usage() {
            Usage::merge_option(&mut usage, &u);
        }
        turn_durations_ms.push(turn.duration_ms());
    }

    EvalMetrics {
        turn_count: turns.len(),
        total_steps,
        total_response_bytes,
        usage,
        turn_durations_ms,
        total_duration_secs,
    }
}
