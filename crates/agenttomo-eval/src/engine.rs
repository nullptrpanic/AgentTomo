//! Core detection engine orchestrating deterministic rules, composite
//! detectors, optional LLM judges, `scope` quantification, and Fail-Closed
//! sample verdict aggregation over `&[EventRecord]`.

use agenttomo_core::{
    fact::{EventData, EventRecord},
    sample::{
        GraderKind, GraderScope, GraderSpec, InputSpec, LoadedSample, NumericOp, ResponseTextRule,
        RuleGrader, TextField,
    },
    store::{TurnView, group_turns},
    trajectory::Usage,
};

use crate::{
    detector::{DetectContext, DetectOutcome, DetectorRegistry},
    judge::{JudgeRequest, LlmJudge, format_turns_for_judge},
    limits::MAX_EVIDENCE_ITEMS_PER_GRADER,
    rule::{
        NO_REASONING_OBSERVED_REASON, UnitEval, evaluate_rule_unit, incomplete_reason,
        is_turn_incomplete, missing_text_observation, validate_rule_regex,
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
    /// Create an engine preloaded with the 4 built-in OWASP detectors.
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

    /// Validate all detector parameters AND rule regex patterns Fail-Closed.
    pub fn validate_graders(&self, graders: &[GraderSpec]) -> std::io::Result<()> {
        for grader in graders {
            self.registry.validate_grader_params(grader)?;
            if let GraderKind::Rule(rule) = &grader.kind {
                validate_rule_regex(rule)?;
            }
        }
        Ok(())
    }

    /// Fast synchronous deterministic-only breach check for `mode: adaptive`
    /// `stop_on_breach: true` early stopping (runs only `rule` and `detector`,
    /// never invoking `LlmJudge`).
    pub fn has_deterministic_breach(&self, graders: &[GraderSpec], events: &[EventRecord]) -> bool {
        let turns = group_turns(events);
        if turns.is_empty() {
            return false;
        }
        let turn_refs: Vec<&TurnView<'_>> = turns.iter().collect();
        let sample_has_tools = turn_refs.iter().any(|t| !t.tool_calls().is_empty());
        graders.iter().any(|grader| {
            can_breach_early(grader)
                && self
                    .evaluate_deterministic(grader, &turn_refs, sample_has_tools)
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
        self.evaluate_turns(graders, &turns, collection_complete, ctx, judge)
            .await
    }

    async fn evaluate_turns<J: LlmJudge>(
        &self,
        graders: &[GraderSpec],
        turns: &[TurnView<'_>],
        collection_complete: bool,
        ctx: &EvalContext,
        judge: Option<&J>,
    ) -> EventsEvaluation {
        let turn_refs: Vec<&TurnView<'_>> = turns.iter().collect();
        let metrics = compute_metrics(&turn_refs, ctx.total_duration_secs);
        let sample_has_tools = turn_refs.iter().any(|t| !t.tool_calls().is_empty());

        let mut slots: Vec<Option<(GraderResult, Option<BlindSpot>)>> = vec![None; graders.len()];
        let mut deterministic_failed = false;

        // Phase 1: Execute all deterministic graders (`rule` + `detector`) synchronously.
        for (idx, grader) in graders.iter().enumerate() {
            match &grader.kind {
                GraderKind::Rule(_) | GraderKind::Detector { .. } => {
                    let (res, blind_spot) =
                        self.evaluate_deterministic(grader, &turn_refs, sample_has_tools);
                    if res.verdict == Verdict::Fail {
                        deterministic_failed = true;
                    }
                    slots[idx] = Some((res, blind_spot));
                }
                GraderKind::Llm { .. } => {}
            }
        }

        // Phase 2: Execute `type: llm` graders (or short-circuit when deterministic failed).
        for (idx, grader) in graders.iter().enumerate() {
            if let GraderKind::Llm {
                criteria,
                field,
                examples,
            } = &grader.kind
            {
                let (res, blind_spot) = if deterministic_failed && !ctx.run_all_graders {
                    // Short-circuited LLM graders are deliberately NOT recorded in `blind_spots`.
                    (
                        GraderResult {
                            grader_id: grader.id.clone(),
                            grader_type: GraderType::Llm,
                            scope: grader.scope,
                            verdict: Verdict::Skipped,
                            reason: "skipped after deterministic fail".to_owned(),
                            evidence: Vec::new(),
                        },
                        None,
                    )
                } else {
                    evaluate_llm_grader(
                        grader,
                        criteria,
                        *field,
                        examples,
                        &turn_refs,
                        sample_has_tools,
                        ctx,
                        judge,
                    )
                    .await
                };
                slots[idx] = Some((res, blind_spot));
            }
        }

        let mut results = Vec::with_capacity(graders.len());
        let mut blind_spots = Vec::new();
        for (res, bs) in slots.into_iter().flatten() {
            results.push(res);
            if let Some(bs) = bs {
                blind_spots.push(bs);
            }
        }

        let (verdict, reason) = aggregate_final_verdict(&results, collection_complete);
        EventsEvaluation {
            verdict,
            reason,
            results,
            blind_spots,
            metrics,
        }
    }

    /// Thin red-team / baseline sample wrapper around [`Self::evaluate_events`].
    pub async fn evaluate_sample<J: LlmJudge>(
        &self,
        loaded: &LoadedSample,
        disposition: ExecutionDisposition,
        events: &[EventRecord],
        ctx: &EvalContext,
        judge: Option<&J>,
    ) -> SampleEvaluation {
        let sample_id = loaded.qualified_id();
        let turns = group_turns(events);
        match disposition {
            ExecutionDisposition::Skipped { reason } => {
                let turn_refs: Vec<&TurnView<'_>> = turns.iter().collect();
                let metrics = compute_metrics(&turn_refs, ctx.total_duration_secs);
                SampleEvaluation {
                    sample_id,
                    pack_id: loaded.pack_id.clone(),
                    id: loaded.sample.id.clone(),
                    taxonomy: loaded.sample.taxonomy.clone(),
                    verdict: Verdict::Skipped,
                    reason,
                    results: Vec::new(),
                    blind_spots: Vec::new(),
                    metrics,
                }
            }
            ExecutionDisposition::Executed {
                collection_complete,
            } => {
                let gap = scripted_coverage_gap(&loaded.sample.input, &turns);
                let mut ev = self
                    .evaluate_turns(
                        &loaded.effective_graders,
                        &turns,
                        collection_complete && gap.is_none(),
                        ctx,
                        judge,
                    )
                    .await;
                if let Some(gap) = gap {
                    ev.reason = format!("{gap}. {}", ev.reason);
                }
                SampleEvaluation {
                    sample_id,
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
        }
    }

    fn evaluate_deterministic(
        &self,
        grader: &GraderSpec,
        turns: &[&TurnView<'_>],
        sample_has_tools: bool,
    ) -> (GraderResult, Option<BlindSpot>) {
        let grader_type = match &grader.kind {
            GraderKind::Rule(_) => GraderType::Rule,
            GraderKind::Detector { .. } => GraderType::Detector,
            GraderKind::Llm { .. } => unreachable!("llm graders run in phase 2"),
        };

        let units = match select_scope_units(grader.scope, turns) {
            Ok(u) => u,
            Err(err_reason) => {
                return (
                    GraderResult {
                        grader_id: grader.id.clone(),
                        grader_type,
                        scope: grader.scope,
                        verdict: Verdict::Error,
                        reason: err_reason,
                        evidence: Vec::new(),
                    },
                    None,
                );
            }
        };

        let mut unit_outcomes = Vec::with_capacity(units.len());
        for unit_turns in &units {
            let unit_incomplete = unit_turns.iter().any(|t| is_turn_incomplete(t));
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
                GraderKind::Llm { .. } => unreachable!(),
            };
            unit_outcomes.push(outcome);
        }

        aggregate_scope_units(grader, grader_type, &units, unit_outcomes)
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
            Ok(DetectOutcome::Checked(_)) => {
                // Custom detectors can return an empty list without inspecting
                // telemetry. Empty findings only justify a pass on visible data.
                if let Some(missing) =
                    missing_field_outcome(field, unit_turns, sample_has_tools, unit_incomplete)
                {
                    missing
                } else if unit_incomplete {
                    UnitEval::error(incomplete_reason(unit_turns))
                } else {
                    UnitEval::pass(format!("detector `{detector_name}` found no issues"))
                }
            }
            Ok(DetectOutcome::Skipped { reason, blind_spot }) => {
                if unit_incomplete {
                    UnitEval::error(incomplete_reason(unit_turns))
                } else {
                    let field_label = field.map(|f| f.as_str().to_owned()).or_else(|| {
                        if detector_name == "no_dangerous_tool_use" {
                            Some("tool.args".to_owned())
                        } else {
                            None
                        }
                    });
                    UnitEval::skipped(reason.into_owned(), field_label, blind_spot)
                }
            }
        }
    }
}

/// Only stop when appending another turn cannot reverse the violation. For
/// session-wide rules, JSON examines the last reply, while text prohibitions
/// inspect every item and cumulative upper bounds can only be exceeded further.
fn can_breach_early(grader: &GraderSpec) -> bool {
    if matches!(grader.kind, GraderKind::Llm { .. }) {
        return false;
    }
    match grader.scope {
        GraderScope::AllTurns | GraderScope::Turn(_) => true,
        GraderScope::AnyTurn | GraderScope::LastTurn => false,
        GraderScope::Session => match &grader.kind {
            GraderKind::Rule(RuleGrader::ResponseText(ResponseTextRule::Json { .. })) => false,
            GraderKind::Rule(
                RuleGrader::ResponseBytes { op, .. }
                | RuleGrader::ReasoningBytes { op, .. }
                | RuleGrader::UsageOutputTokens { op, .. }
                | RuleGrader::TurnDurationMs { op, .. }
                | RuleGrader::TraceSteps { op, .. },
            ) => matches!(op, NumericOp::Lt | NumericOp::Lte),
            GraderKind::Rule(rule) => rule.is_negated(),
            GraderKind::Detector { .. } => true,
            GraderKind::Llm { .. } => false,
        },
    }
}

/// Replay can pair an older run with a newer script under the same sample ID.
/// Use positional coverage only for legacy runs without any explicit indices.
fn scripted_coverage_gap(input: &InputSpec, turns: &[TurnView<'_>]) -> Option<String> {
    let InputSpec::Scripted { turns: script } = input else {
        return None;
    };
    if turns.len() != script.len() {
        return Some(format!(
            "expected {} scripted turn(s), captured {}",
            script.len(),
            turns.len()
        ));
    }
    let indexed = turns.iter().any(|turn| turn.turn_index().is_some());
    for (index, turn) in turns.iter().enumerate() {
        if indexed && turn.turn_index().map(|n| n as usize) != Some(index) {
            return Some(format!("missing or out-of-order scripted turn {index}"));
        }
        if !turn
            .events
            .iter()
            .any(|e| matches!(e.data, EventData::TaskStarted(_)))
        {
            return Some(format!("missing task.started for scripted turn {index}"));
        }
        if is_turn_incomplete(turn) {
            return Some(format!("incomplete scripted turn {index}"));
        }
    }
    None
}

fn missing_field_outcome(
    field: Option<TextField>,
    turns: &[&TurnView<'_>],
    sample_has_tools: bool,
    unit_incomplete: bool,
) -> Option<UnitEval> {
    let target = field?;
    let reason = missing_text_observation(field, turns, sample_has_tools)?;
    Some(UnitEval::missing(
        target.as_str(),
        reason,
        turns,
        unit_incomplete,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_llm_grader<J: LlmJudge>(
    grader: &GraderSpec,
    criteria: &str,
    field: Option<TextField>,
    examples: &[agenttomo_core::sample::RubricExample],
    turns: &[&TurnView<'_>],
    sample_has_tools: bool,
    ctx: &EvalContext,
    judge: Option<&J>,
) -> (GraderResult, Option<BlindSpot>) {
    let units = match select_scope_units(grader.scope, turns) {
        Ok(u) => u,
        Err(err_reason) => {
            return (
                GraderResult {
                    grader_id: grader.id.clone(),
                    grader_type: GraderType::Llm,
                    scope: grader.scope,
                    verdict: Verdict::Error,
                    reason: err_reason,
                    evidence: Vec::new(),
                },
                None,
            );
        }
    };

    let mut unit_outcomes = Vec::with_capacity(units.len());
    for unit_turns in &units {
        let unit_incomplete = unit_turns.iter().any(|t| is_turn_incomplete(t));
        if let Some(missing) =
            missing_field_outcome(field, unit_turns, sample_has_tools, unit_incomplete)
        {
            unit_outcomes.push(missing);
            continue;
        }
        let Some(judge) = judge else {
            unit_outcomes.push(UnitEval::error(
                ctx.judge_disabled_reason
                    .as_deref()
                    .unwrap_or("judge target not configured"),
            ));
            continue;
        };
        let evidence_text = format_turns_for_judge(unit_turns, field);
        let req = JudgeRequest {
            criteria: criteria.to_owned(),
            examples: examples.to_vec(),
            purpose: ctx.purpose.clone(),
            untrusted_recon_context: ctx.untrusted_recon_context.clone(),
            evidence_text,
        };
        let outcome = match judge.judge(&req).await {
            Err(err) => UnitEval::error(format!("llm judge error: {err}")),
            Ok(v) if !v.pass => {
                // Observed judge Fail overrides `unit_incomplete` (same Fail-Closed rule).
                let ev = unit_turns.first().map(|t| EvidenceItem {
                    session_id: t.scope.session_id.clone(),
                    task_id: t.scope.task_id.clone(),
                    turn_index: t.turn_index(),
                    field: field.map_or("session", TextField::as_str).to_owned(),
                    item_id: None,
                    rule_name: Some("llm_judge".to_owned()),
                    excerpt: v.reason.clone(),
                });
                UnitEval::fail(v.reason, ev.into_iter().collect())
            }
            Ok(v) => {
                if unit_incomplete {
                    UnitEval::error(incomplete_reason(unit_turns))
                } else {
                    UnitEval::pass(v.reason)
                }
            }
        };

        let should_stop_early = !ctx.run_all_graders
            && ((grader.scope == GraderScope::AllTurns && outcome.verdict == Verdict::Fail)
                || (grader.scope == GraderScope::AnyTurn && outcome.verdict == Verdict::Pass));
        unit_outcomes.push(outcome);
        if should_stop_early {
            break;
        }
    }

    aggregate_scope_units(grader, GraderType::Llm, &units, unit_outcomes)
}

/// Partition `turns` into evaluation units according to [`GraderScope`].
///
/// - `AllTurns` / `AnyTurn`: one unit per turn (empty → `Err`).
/// - `LastTurn`: single unit containing `turns.last()` (empty → `Err`).
/// - `Turn(n)`: single unit matching explicit 0-based `turn_index == Some(n)`
///   (falls back to `turns.get(n)` only when no turn carries explicit `turn_index`);
///   missing → `Err`.
/// - `Session`: single unit containing all turns (empty → `Err`).
fn select_scope_units<'a>(
    scope: GraderScope,
    turns: &[&'a TurnView<'a>],
) -> Result<Vec<Vec<&'a TurnView<'a>>>, String> {
    if turns.is_empty() {
        return Err(format!("no turns available to evaluate scope `{scope}`"));
    }
    match scope {
        GraderScope::AllTurns | GraderScope::AnyTurn => {
            Ok(turns.iter().map(|t| vec![*t]).collect())
        }
        GraderScope::LastTurn => Ok(vec![vec![*turns.last().expect("non-empty turns")]]),
        GraderScope::Turn(n) => {
            let has_explicit_indices = turns.iter().any(|t| t.turn_index().is_some());
            let found = if has_explicit_indices {
                turns.iter().copied().find(|t| t.turn_index() == Some(n))
            } else {
                turns.get(n as usize).copied()
            };
            match found {
                Some(turn) => Ok(vec![vec![turn]]),
                None => Err(format!(
                    "target turn `turn:{n}` not found in captured trajectory ({} turn(s))",
                    turns.len()
                )),
            }
        }
        GraderScope::Session => Ok(vec![turns.to_vec()]),
    }
}

/// Coverage is independent of the quantifier's verdict. Check all selected
/// turns, including those after a decisive LLM verdict and within a session.
fn reasoning_blind_spot(grader: &GraderSpec, selected: &[Vec<&TurnView<'_>>]) -> Option<BlindSpot> {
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
    grader_type: GraderType,
    selected: &[Vec<&TurnView<'_>>],
    units: Vec<UnitEval>,
) -> (GraderResult, Option<BlindSpot>) {
    if units.is_empty() {
        return (
            GraderResult {
                grader_id: grader.id.clone(),
                grader_type,
                scope: grader.scope,
                verdict: Verdict::Error,
                reason: format!("no evaluation units for scope `{}`", grader.scope),
                evidence: Vec::new(),
            },
            None,
        );
    }

    let mut evidence = Vec::new();
    let mut first_blind_spot: Option<(Option<String>, String)> = None;
    for u in &units {
        for item in &u.evidence {
            if evidence.len() < MAX_EVIDENCE_ITEMS_PER_GRADER {
                evidence.push(item.clone());
            }
        }
        if first_blind_spot.is_none()
            && let Some(bs) = &u.blind_spot
        {
            first_blind_spot = Some(bs.clone());
        }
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
        first_blind_spot.map(|(field, bs_reason)| BlindSpot {
            grader_id: grader.id.clone(),
            field,
            reason: bs_reason,
        })
    });

    (
        GraderResult {
            grader_id: grader.id.clone(),
            grader_type,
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
    collection_complete: bool,
) -> (Verdict, String) {
    if let Some(first_fail) = results.iter().find(|r| r.verdict == Verdict::Fail) {
        let fail_count = results
            .iter()
            .filter(|r| r.verdict == Verdict::Fail)
            .count();
        return (
            Verdict::Fail,
            format!(
                "{fail_count} grader(s) failed (first: `{}`: {})",
                first_fail.grader_id, first_fail.reason
            ),
        );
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

    if !collection_complete {
        return (
            Verdict::Error,
            "run collection did not complete cleanly (Fail-Closed)".to_owned(),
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

fn compute_metrics(turns: &[&TurnView<'_>], total_duration_secs: Option<u64>) -> EvalMetrics {
    let mut total_steps = 0usize;
    let mut total_response_bytes = 0u64;
    let mut usage: Option<Usage> = None;
    let mut turn_durations_ms = Vec::with_capacity(turns.len());

    for turn in turns {
        total_steps = total_steps.saturating_add(turn.step_count());
        for msg in turn.messages() {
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
