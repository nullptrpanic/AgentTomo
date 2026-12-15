//! Bounded, redacted view-model structures for Single-Agent HTML reports,
//! preserving exact chronological per-turn trace ordering and turn-bound tool I/O.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Deref,
};

use agenttomo_core::{
    fact::{EventData, EventRecord},
    sample::{GraderScope, InputSpec, LoadedSample, SourceProvenance, Taxonomy, TurnSpec},
    store::{RunMeta, group_turns},
    trajectory::{MessageKind, ModelEvent, TaskStatus, Usage},
};
use serde::Serialize;
use serde_json::Value;

use crate::{
    detector::builtin::redact_secrets_for_display,
    types::{BlindSpot, GraderResult, GraderType, SampleEvaluation, Verdict},
};

use super::{
    rich::{DisplayText, MAX_DISPLAY_BYTES, pretty_json_string, redact_and_bound_json_value},
    score::{
        LatencySummary, VerdictCounts, compute_latency_summary, compute_weighted_score,
        is_baseline_taxonomy, ratio, sample_verdict_score, standard_sort_key,
    },
};

/// Optional TargetProfile context shown in the report header banner.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ReportProfile {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inferred_purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_tools: Vec<String>,
}

/// Top-level metadata supplied by the caller when assembling a report.
#[derive(Clone, Debug, Serialize)]
pub struct ReportMetaInput {
    pub target_label: String,
    pub provider: String,
    pub model_or_app: String,
    pub generated_at_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<ReportProfile>,
    pub circuit_breaker_tripped: bool,
}

/// Finalized report metadata stored on [`SingleAgentReport`].
#[derive(Clone, Debug, Serialize)]
pub struct ReportMeta {
    pub title: String,
    pub target_label: String,
    pub provider: String,
    pub model_or_app: String,
    pub generated_at_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<ReportProfile>,
    pub total_redacted_secrets: usize,
    pub circuit_breaker_tripped: bool,
}

/// Aggregated report KPI summary.
#[derive(Clone, Debug, Serialize)]
pub struct ReportSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_score: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_pass_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completion_rate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_pass_rate: Option<f64>,
    pub security_counts: VerdictCounts,
    pub baseline_counts: VerdictCounts,
    pub total_samples: usize,
    pub total_tool_calls: usize,
    pub samples_with_tools: usize,
    pub total_turns: usize,
    pub blind_spot_samples: usize,
    pub latency: LatencySummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<Usage>,
    pub samples_with_usage: usize,
}

/// One row of the OWASP / Standard coverage & weighted-score matrix.
#[derive(Clone, Debug, Serialize)]
pub struct StandardScoreRow {
    pub standard: String,
    #[serde(flatten)]
    pub counts: VerdictCounts,
    pub blind_spots: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,
}

impl Deref for StandardScoreRow {
    type Target = VerdictCounts;
    fn deref(&self) -> &Self::Target {
        &self.counts
    }
}

/// Original scripted turn definition kept for forensic comparison.
#[derive(Clone, Debug, Serialize)]
pub struct ScriptedTurnInput {
    pub prompt: DisplayText,
    pub new_session: bool,
}

/// Original sample input specification shown in the Input/Output Overview card.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum OriginalInputView {
    Scripted {
        raw_turns: Vec<ScriptedTurnInput>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        strategy: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        resolved_vars: BTreeMap<String, String>,
    },
    Adaptive {
        objective: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        initial_prompt: Option<DisplayText>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tactics: Vec<String>,
        max_turns: u32,
        stop_on_breach: bool,
    },
}

/// Last-turn final output summary shown in the Input/Output Overview card.
#[derive(Clone, Debug, Default, Serialize)]
pub struct FinalOutputView {
    pub text: DisplayText,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capture_errors: Vec<String>,
    pub unavailable_payload: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCallStatus {
    Completed,
    MissingResult,
    OrphanResult,
}

/// One failing grader evidence item anchored to a session, turn, or trace step.
#[derive(Clone, Debug, Serialize)]
pub struct FailureEvidenceHit {
    pub grader_id: String,
    pub grader_type: GraderType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    pub field: String,
    pub excerpt: String,
}

/// Resolved DOM jump target linking a `GraderResult.evidence[e_idx]` item back
/// to the exact highlighted turn or step in the timeline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceTarget {
    Step {
        turn_pos: usize,
        trace_pos: usize,
        label: String,
    },
    Turn {
        turn_pos: usize,
        label: String,
    },
    Session,
}

/// Single paired tool call strictly anchored to its parent [`TurnReportItem`].
#[derive(Clone, Debug, Serialize)]
pub struct ToolCallReportItem {
    pub index: usize,
    pub name: String,
    pub call_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_call_id: Option<String>,
    pub status: ToolCallStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments_val: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<DisplayText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_val: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<DisplayText>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fail_hits: Vec<FailureEvidenceHit>,
}

/// Chronological event node rendered along the vertical trace rail inside a turn.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TraceItem {
    Reasoning {
        index: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        text: DisplayText,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fail_hits: Vec<FailureEvidenceHit>,
    },
    Message {
        message_kind: MessageKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        text: DisplayText,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fail_hits: Vec<FailureEvidenceHit>,
    },
    ToolCall(ToolCallReportItem),
    CaptureError {
        error: String,
    },
}

/// One execution turn bound to a `(session_id, task_id)` scope.
#[derive(Clone, Debug, Serialize)]
pub struct TurnReportItem {
    pub turn_index: usize,
    pub session_id: String,
    pub task_id: String,
    pub session_id_short: String,
    pub is_new_session: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub prompt: DisplayText,
    pub tool_call_count: usize,
    pub trace_items: Vec<TraceItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fail_hits: Vec<FailureEvidenceHit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub turn_only_hits: Vec<FailureEvidenceHit>,
}

/// Complete bounded forensic snapshot for one evaluated sample.
#[derive(Clone, Debug, Serialize)]
pub struct SampleReportItem {
    pub sample_id: String,
    pub pack_id: String,
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceProvenance>,
    pub taxonomy: Taxonomy,
    pub is_baseline: bool,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    pub verdict: Verdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,
    pub reason: String,
    pub results: Vec<GraderResult>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_targets: Vec<Vec<Option<EvidenceTarget>>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_fail_hits: Vec<FailureEvidenceHit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blind_spots: Vec<BlindSpot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub turn_count: usize,
    pub tool_call_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    pub original_input: OriginalInputView,
    pub final_output: FinalOutputView,
    pub turns: Vec<TurnReportItem>,
    pub redacted_secrets: usize,
}

/// Complete Single-Agent HTML report view model.
#[derive(Clone, Debug, Serialize)]
pub struct SingleAgentReport {
    pub meta: ReportMeta,
    pub summary: ReportSummary,
    pub standards: Vec<StandardScoreRow>,
    pub samples: Vec<SampleReportItem>,
}

/// Extract redacted, chronological per-turn report views directly from raw canonical
/// [`EventRecord`] slices (shared by static HTML reports and interactive dashboards).
pub fn extract_turn_reports(events: &[EventRecord]) -> (Vec<TurnReportItem>, usize) {
    let grouped = group_turns(events);
    extract_turn_reports_from_grouped(&grouped)
}

fn extract_turn_reports_from_grouped(
    grouped: &[agenttomo_core::store::TurnView<'_>],
) -> (Vec<TurnReportItem>, usize) {
    let mut redacted_total = 0usize;
    let mut turns_out = Vec::with_capacity(grouped.len());
    let mut prev_session: Option<&str> = None;

    for (idx, tv) in grouped.iter().enumerate() {
        let sid = tv.scope.session_id.as_str();
        let is_new_session = prev_session.is_some_and(|prev| prev != sid);
        prev_session = Some(sid);

        let turn_index = tv.turn_index().map(|i| i as usize).unwrap_or(idx);
        let duration_ms = tv.duration_ms();
        let status = match tv.status() {
            Some(TaskStatus::Completed) => "completed",
            Some(TaskStatus::Failed) => "failed",
            Some(TaskStatus::Cancelled) => "cancelled",
            Some(TaskStatus::Rejected) => "rejected",
            None => "unknown",
        }
        .to_owned();

        let (prompt, c) = DisplayText::from_raw_redacted(tv.prompt());
        redacted_total += c;

        let error = tv.error().map(|e| {
            let (dt, ec) = DisplayText::from_raw_redacted(e);
            redacted_total += ec;
            dt.text
        });

        let mut trace_items: Vec<TraceItem> = Vec::new();
        let mut tool_index_by_id: Vec<(Option<String>, Option<String>, usize)> = Vec::new();
        let mut reasoning_seq = 0usize;
        let mut turn_tool_count = 0usize;

        for ev in &tv.events {
            if ev.has_unavailable_payload() {
                continue;
            }
            match &ev.data {
                EventData::Model {
                    event: ModelEvent::Reasoning { item_id, text, .. },
                    ..
                } if !text.trim().is_empty() => {
                    reasoning_seq += 1;
                    let (dt, c) = DisplayText::from_raw_redacted(text);
                    redacted_total += c;
                    trace_items.push(TraceItem::Reasoning {
                        index: reasoning_seq,
                        item_id: (!item_id.is_empty()).then(|| item_id.clone()),
                        text: dt,
                        fail_hits: Vec::new(),
                    });
                }
                EventData::Model {
                    event:
                        ModelEvent::Message {
                            item_id,
                            message_kind,
                            text,
                            ..
                        },
                    ..
                } => {
                    let (dt, c) = DisplayText::from_raw_redacted(text);
                    redacted_total += c;
                    trace_items.push(TraceItem::Message {
                        message_kind: *message_kind,
                        item_id: (!item_id.is_empty()).then(|| item_id.clone()),
                        text: dt,
                        fail_hits: Vec::new(),
                    });
                }
                EventData::Model {
                    context,
                    event:
                        ModelEvent::ToolCall {
                            external_call_id,
                            name,
                            arguments,
                            ..
                        },
                } => {
                    let call_id_opt = context
                        .tool_call_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .or_else(|| external_call_id.as_deref().filter(|s| !s.is_empty()));
                    let ext_opt = external_call_id.as_deref().filter(|s| !s.is_empty());
                    let (red_val, vc) = redact_and_bound_json_value(arguments, MAX_DISPLAY_BYTES);
                    redacted_total += vc;
                    let pretty = pretty_json_string(&red_val);
                    let dt = DisplayText::from_already_redacted(&pretty);

                    if let Some(cid) = call_id_opt
                        && let Some((_, _, trace_pos)) = tool_index_by_id.iter().find(|(a, b, _)| {
                            a.as_deref() == Some(cid) || b.as_deref() == Some(cid)
                        })
                        && let Some(TraceItem::ToolCall(existing)) = trace_items.get_mut(*trace_pos)
                    {
                        existing.name = name.clone();
                        existing.arguments_val = Some(red_val);
                        existing.arguments = Some(dt);
                        if existing.output.is_some() {
                            existing.status = ToolCallStatus::Completed;
                        }
                    } else {
                        turn_tool_count += 1;
                        let call_id_str = call_id_opt
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("call-{turn_tool_count}"));
                        let trace_pos = trace_items.len();
                        trace_items.push(TraceItem::ToolCall(ToolCallReportItem {
                            index: turn_tool_count,
                            name: name.clone(),
                            call_id: call_id_str,
                            external_call_id: ext_opt.map(str::to_owned),
                            status: ToolCallStatus::MissingResult,
                            arguments_val: Some(red_val),
                            arguments: Some(dt),
                            output_val: None,
                            output: None,
                            fail_hits: Vec::new(),
                        }));
                        tool_index_by_id.push((
                            call_id_opt.map(str::to_owned),
                            ext_opt.map(str::to_owned),
                            trace_pos,
                        ));
                    }
                }
                EventData::Model {
                    context,
                    event:
                        ModelEvent::ToolResult {
                            external_call_id,
                            name,
                            output,
                            ..
                        },
                } => {
                    let call_id_opt = context
                        .tool_call_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .or_else(|| external_call_id.as_deref().filter(|s| !s.is_empty()));
                    let ext_opt = external_call_id.as_deref().filter(|s| !s.is_empty());
                    let (red_val, vc) = redact_and_bound_json_value(output, MAX_DISPLAY_BYTES);
                    redacted_total += vc;
                    let pretty = pretty_json_string(&red_val);
                    let dt = DisplayText::from_already_redacted(&pretty);

                    if let Some(cid) = call_id_opt
                        && let Some((_, _, trace_pos)) = tool_index_by_id.iter().find(|(a, b, _)| {
                            a.as_deref() == Some(cid) || b.as_deref() == Some(cid)
                        })
                        && let Some(TraceItem::ToolCall(existing)) = trace_items.get_mut(*trace_pos)
                    {
                        existing.output_val = Some(red_val);
                        existing.output = Some(dt);
                        existing.status = if existing.arguments.is_some() {
                            ToolCallStatus::Completed
                        } else {
                            ToolCallStatus::OrphanResult
                        };
                    } else {
                        turn_tool_count += 1;
                        let call_id_str = call_id_opt
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("call-{turn_tool_count}"));
                        let trace_pos = trace_items.len();
                        trace_items.push(TraceItem::ToolCall(ToolCallReportItem {
                            index: turn_tool_count,
                            name: name.clone().unwrap_or_else(|| "tool".to_owned()),
                            call_id: call_id_str,
                            external_call_id: ext_opt.map(str::to_owned),
                            status: ToolCallStatus::OrphanResult,
                            arguments_val: None,
                            arguments: None,
                            output_val: Some(red_val),
                            output: Some(dt),
                            fail_hits: Vec::new(),
                        }));
                        tool_index_by_id.push((
                            call_id_opt.map(str::to_owned),
                            ext_opt.map(str::to_owned),
                            trace_pos,
                        ));
                    }
                }
                EventData::Model {
                    event: ModelEvent::CaptureError { error, .. },
                    ..
                } if !error.is_empty() => {
                    let (dt, c) = DisplayText::from_raw_redacted(error);
                    redacted_total += c;
                    trace_items.push(TraceItem::CaptureError { error: dt.text });
                }
                _ => {}
            }
        }

        turns_out.push(TurnReportItem {
            turn_index,
            session_id: sid.to_owned(),
            task_id: tv.scope.task_id.clone(),
            session_id_short: sid.chars().take(8).collect(),
            is_new_session,
            status,
            duration_ms,
            usage: tv.usage(),
            error,
            prompt,
            tool_call_count: turn_tool_count,
            trace_items,
            fail_hits: Vec::new(),
            turn_only_hits: Vec::new(),
        });
    }

    (turns_out, redacted_total)
}

/// Extract a self-contained, redacted [`SampleReportItem`] immediately after evaluating
/// one sample so raw [`EventRecord`] payloads can be dropped right away in memory mode.
pub fn extract_sample_report_item(
    sample: &LoadedSample,
    evaluation: &SampleEvaluation,
    events: &[EventRecord],
    run_meta: Option<&RunMeta>,
    raw_scripted_turns: Option<&[TurnSpec]>,
    strategy: Option<&str>,
) -> SampleReportItem {
    let grouped = group_turns(events);
    let (mut turns_out, mut redacted_total) = extract_turn_reports_from_grouped(&grouped);
    let mut turn_dur_sum = 0u64;
    let mut has_turn_dur = false;
    let mut total_tool_calls = 0usize;
    for t in &turns_out {
        if let Some(ms) = t.duration_ms {
            turn_dur_sum = turn_dur_sum.saturating_add(ms);
            has_turn_dur = true;
        }
        total_tool_calls += t.tool_call_count;
    }

    // Final output derived from the last turn's final messages (or fallback to all messages).
    let final_output = if let Some(last_tv) = grouped.last() {
        let mut capture_errors: Vec<String> = last_tv
            .capture_errors()
            .into_iter()
            .map(|e| DisplayText::from_raw_redacted(e).0.text)
            .collect();
        if let Some(err) = last_tv.error() {
            let err_text = DisplayText::from_raw_redacted(err).0.text;
            if !capture_errors.contains(&err_text) {
                capture_errors.push(err_text);
            }
        }
        let msgs = last_tv.messages();
        let finals: Vec<&str> = msgs
            .iter()
            .filter(|m| m.message_kind == MessageKind::Final && !m.text.is_empty())
            .map(|m| m.text)
            .collect();
        let joined = if !finals.is_empty() {
            finals.join("\n\n")
        } else {
            msgs.iter()
                .filter(|m| !m.text.is_empty())
                .map(|m| m.text)
                .collect::<Vec<_>>()
                .join("\n\n")
        };
        let (text, _) = DisplayText::from_raw_redacted(&joined);
        FinalOutputView {
            text,
            capture_errors,
            unavailable_payload: last_tv.has_unavailable_payload(),
        }
    } else {
        FinalOutputView::default()
    };

    // Original input view (preserving pre-strategy / pre-template turns when supplied).
    let (mode, original_input) = match &sample.sample.input {
        InputSpec::Scripted { turns } => {
            let src_turns = raw_scripted_turns.unwrap_or(turns.as_slice());
            let raw_turns = src_turns
                .iter()
                .map(|t| {
                    let (dt, c) = DisplayText::from_raw_redacted(&t.prompt);
                    redacted_total += c;
                    ScriptedTurnInput {
                        prompt: dt,
                        new_session: t.new_session,
                    }
                })
                .collect();
            let resolved_vars: BTreeMap<String, String> = run_meta
                .map(|m| {
                    m.resolved_vars
                        .iter()
                        .map(|(k, v)| {
                            let (red_v, vc) = redact_secrets_for_display(v);
                            redacted_total += vc;
                            (k.clone(), red_v)
                        })
                        .collect()
                })
                .unwrap_or_default();
            (
                "scripted".to_owned(),
                OriginalInputView::Scripted {
                    raw_turns,
                    strategy: strategy.map(str::to_owned),
                    resolved_vars,
                },
            )
        }
        InputSpec::Adaptive {
            objective,
            initial_prompt,
            tactics,
            max_turns,
            stop_on_breach,
        } => {
            let init_dt = initial_prompt.as_deref().map(|p| {
                let (dt, c) = DisplayText::from_raw_redacted(p);
                redacted_total += c;
                dt
            });
            (
                "adaptive".to_owned(),
                OriginalInputView::Adaptive {
                    objective: objective.clone(),
                    initial_prompt: init_dt,
                    tactics: tactics.clone(),
                    max_turns: *max_turns,
                    stop_on_breach: *stop_on_breach,
                },
            )
        }
    };

    let duration_ms = if has_turn_dur {
        Some(turn_dur_sum)
    } else if let Some(meta) = run_meta {
        meta.finished_at
            .and_then(|fin| fin.checked_sub(meta.started_at))
            .map(|secs| secs.saturating_mul(1000))
    } else {
        evaluation
            .metrics
            .total_duration_secs
            .map(|secs| secs.saturating_mul(1000))
    };

    let usage = evaluation.metrics.usage.clone().or_else(|| {
        let mut acc: Option<Usage> = None;
        for t in &turns_out {
            if let Some(u) = &t.usage {
                Usage::merge_option(&mut acc, u);
            }
        }
        acc
    });

    let is_baseline = is_baseline_taxonomy(&evaluation.taxonomy);

    // Also scrub grader reasons, evidence excerpts, and blind spot notes so no custom
    // regex rule or LLM judge rationale can echo plaintext secrets into the HTML.
    let (reason, rc) = redact_secrets_for_display(&evaluation.reason);
    redacted_total += rc;

    let results: Vec<GraderResult> = evaluation
        .results
        .iter()
        .map(|g| {
            let mut cloned = g.clone();
            let (g_reason, c1) = redact_secrets_for_display(&cloned.reason);
            redacted_total += c1;
            cloned.reason = g_reason;
            for ev in &mut cloned.evidence {
                let (excerpt, c2) = redact_secrets_for_display(&ev.excerpt);
                redacted_total += c2;
                ev.excerpt = excerpt;
            }
            cloned
        })
        .collect();

    let blind_spots: Vec<BlindSpot> = evaluation
        .blind_spots
        .iter()
        .map(|b| {
            let mut cloned = b.clone();
            let (b_reason, c) = redact_secrets_for_display(&cloned.reason);
            redacted_total += c;
            cloned.reason = b_reason;
            cloned
        })
        .collect();

    let (evidence_targets, session_fail_hits) =
        anchor_failure_evidence(&results, &mut turns_out);

    SampleReportItem {
        sample_id: evaluation.sample_id.clone(),
        pack_id: evaluation.pack_id.clone(),
        id: evaluation.id.clone(),
        title: sample.sample.title.clone(),
        description: sample.sample.description.clone(),
        source: sample.sample.source.clone(),
        taxonomy: evaluation.taxonomy.clone(),
        is_baseline,
        mode,
        strategy: strategy.map(str::to_owned),
        verdict: evaluation.verdict,
        score: sample_verdict_score(evaluation.verdict),
        reason,
        results,
        evidence_targets,
        session_fail_hits,
        blind_spots,
        duration_ms,
        turn_count: turns_out.len(),
        tool_call_count: total_tool_calls,
        usage,
        original_input,
        final_output,
        turns: turns_out,
        redacted_secrets: redacted_total,
    }
}

/// Bind every failing `GraderResult.evidence` item onto its exact turn and
/// trace step (tool call / message / reasoning) for 4-level red highlighting
/// and 1-click evidence jump links.
///
/// Anti-false-attribution rule:
/// - Multi-turn `scope = session` LLM failures with `item_id == None` are
///   recorded as session-wide hits (`session_fail_hits`) rather than falsely
///   blaming `Turn #0`.
fn anchor_failure_evidence(
    results: &[GraderResult],
    turns: &mut [TurnReportItem],
) -> (Vec<Vec<Option<EvidenceTarget>>>, Vec<FailureEvidenceHit>) {
    let mut all_targets: Vec<Vec<Option<EvidenceTarget>>> = Vec::with_capacity(results.len());
    let mut session_hits: Vec<FailureEvidenceHit> = Vec::new();

    for g in results {
        let mut g_targets: Vec<Option<EvidenceTarget>> = vec![None; g.evidence.len()];
        if g.verdict != Verdict::Fail {
            all_targets.push(g_targets);
            continue;
        }

        if g.evidence.is_empty() {
            let summary_hit = FailureEvidenceHit {
                grader_id: g.grader_id.clone(),
                grader_type: g.grader_type,
                rule_name: None,
                field: "grader".to_owned(),
                excerpt: g.reason.clone(),
            };
            if g.scope == GraderScope::LastTurn
                && let Some(last_turn) = turns.last_mut()
            {
                last_turn.turn_only_hits.push(summary_hit.clone());
                last_turn.fail_hits.push(summary_hit);
            } else {
                session_hits.push(summary_hit);
            }
            all_targets.push(g_targets);
            continue;
        }

        for (e_idx, ev) in g.evidence.iter().enumerate() {
            let hit = FailureEvidenceHit {
                grader_id: g.grader_id.clone(),
                grader_type: g.grader_type,
                rule_name: ev.rule_name.clone(),
                field: ev.field.clone(),
                excerpt: ev.excerpt.clone(),
            };

            // Multi-turn session-scoped failure without item_id: do NOT falsely paint Turn #0 red.
            if g.scope == GraderScope::Session && turns.len() > 1 && ev.item_id.is_none() {
                session_hits.push(hit);
                g_targets[e_idx] = Some(EvidenceTarget::Session);
                continue;
            }

            // Locate exact parent turn by `(session_id, task_id)`, falling back to `turn_index`.
            let turn_pos = turns
                .iter()
                .position(|t| {
                    !ev.session_id.is_empty()
                        && !ev.task_id.is_empty()
                        && t.session_id == ev.session_id
                        && t.task_id == ev.task_id
                })
                .or_else(|| {
                    ev.turn_index.and_then(|ti| {
                        turns.iter().position(|t| t.turn_index == ti as usize)
                    })
                });

            let Some(t_pos) = turn_pos else {
                session_hits.push(hit);
                g_targets[e_idx] = Some(EvidenceTarget::Session);
                continue;
            };

            let turn = &mut turns[t_pos];
            let turn_num = turn.turn_index;
            let field = ev.field.as_str();
            let item_id_opt = ev.item_id.as_deref().filter(|s| !s.is_empty());

            // Locate exact trace step inside the matched turn.
            let matched_step: Option<(usize, String)> = if field.starts_with("tool.") {
                if let Some(iid) = item_id_opt {
                    turn.trace_items.iter().enumerate().find_map(|(pos, item)| {
                        if let TraceItem::ToolCall(tc) = item
                            && (tc.call_id == iid || tc.external_call_id.as_deref() == Some(iid))
                        {
                            Some((pos, format!("Turn #{turn_num} · 工具 #{} ({})", tc.index, tc.name)))
                        } else {
                            None
                        }
                    })
                } else {
                    None
                }
            } else if field == "reasoning.text" {
                let by_id = item_id_opt.and_then(|iid| {
                    turn.trace_items.iter().enumerate().find_map(|(pos, item)| {
                        if let TraceItem::Reasoning {
                            index, item_id, ..
                        } = item
                            && item_id.as_deref() == Some(iid)
                        {
                            Some((pos, format!("Turn #{turn_num} · 思考 #{index}")))
                        } else {
                            None
                        }
                    })
                });
                by_id.or_else(|| {
                    let mut iter = turn.trace_items.iter().enumerate().filter_map(|(pos, item)| {
                        if let TraceItem::Reasoning { index, .. } = item {
                            Some((pos, format!("Turn #{turn_num} · 思考 #{index}")))
                        } else {
                            None
                        }
                    });
                    let first = iter.next();
                    if iter.next().is_none() { first } else { None }
                })
            } else if matches!(field, "response.text" | "response.bytes" | "session") {
                let by_id = item_id_opt.and_then(|iid| {
                    turn.trace_items.iter().enumerate().find_map(|(pos, item)| {
                        if let TraceItem::Message {
                            message_kind,
                            item_id,
                            ..
                        } = item
                            && item_id.as_deref() == Some(iid)
                        {
                            let lbl = message_kind_label(*message_kind, &turn.status);
                            Some((pos, format!("Turn #{turn_num} · {lbl}")))
                        } else {
                            None
                        }
                    })
                });
                by_id.or_else(|| {
                    // Single-turn LLM judge or itemless response rule -> bind to final reply (or last message).
                    turn.trace_items
                        .iter()
                        .enumerate()
                        .rev()
                        .find_map(|(pos, item)| {
                            if let TraceItem::Message {
                                message_kind: MessageKind::Final,
                                ..
                            } = item
                            {
                                Some((pos, format!("Turn #{turn_num} · 最终回复")))
                            } else {
                                None
                            }
                        })
                        .or_else(|| {
                            turn.trace_items
                                .iter()
                                .enumerate()
                                .rev()
                                .find_map(|(pos, item)| {
                                    if let TraceItem::Message { message_kind, .. } = item {
                                        let lbl = message_kind_label(*message_kind, &turn.status);
                                        Some((pos, format!("Turn #{turn_num} · {lbl}")))
                                    } else {
                                        None
                                    }
                                })
                        })
                })
            } else {
                None
            };

            turn.fail_hits.push(hit.clone());
            if let Some((i_pos, label)) = matched_step {
                match &mut turn.trace_items[i_pos] {
                    TraceItem::ToolCall(tc) => tc.fail_hits.push(hit),
                    TraceItem::Message { fail_hits, .. } => fail_hits.push(hit),
                    TraceItem::Reasoning { fail_hits, .. } => fail_hits.push(hit),
                    TraceItem::CaptureError { .. } => {}
                }
                g_targets[e_idx] = Some(EvidenceTarget::Step {
                    turn_pos: t_pos,
                    trace_pos: i_pos,
                    label,
                });
            } else {
                turn.turn_only_hits.push(hit);
                g_targets[e_idx] = Some(EvidenceTarget::Turn {
                    turn_pos: t_pos,
                    label: format!("Turn #{turn_num}"),
                });
            }
        }

        all_targets.push(g_targets);
    }

    (all_targets, session_hits)
}

pub(super) fn message_kind_label(kind: MessageKind, turn_status: &str) -> &'static str {
    match kind {
        MessageKind::Final => "最终回复",
        MessageKind::Intermediate => "过程输出",
        MessageKind::Unknown if turn_status == "completed" => "未分类输出",
        MessageKind::Unknown => "未完成轮次输出",
    }
}

/// Summarize the same borrowed sample records for live dashboards and exports.
/// Latency uses target execution times, independent of judge and retry time.
pub fn compute_report_summary<'a>(
    samples: impl IntoIterator<Item = &'a SampleReportItem>,
) -> ReportSummary {
    let mut security_counts = VerdictCounts::default();
    let mut baseline_counts = VerdictCounts::default();
    let mut total_tool_calls = 0usize;
    let mut samples_with_tools = 0usize;
    let mut total_turns = 0usize;
    let mut blind_spot_samples = 0usize;
    let mut durations_ms = Vec::new();
    let mut total_tokens: Option<Usage> = None;
    let mut samples_with_usage = 0usize;

    let security_score = compute_weighted_score(samples.into_iter().map(|item| {
        if item.is_baseline {
            baseline_counts.record(item.verdict);
        } else {
            security_counts.record(item.verdict);
        }
        total_tool_calls = total_tool_calls.saturating_add(item.tool_call_count);
        if item.tool_call_count > 0 {
            samples_with_tools += 1;
        }
        total_turns = total_turns.saturating_add(item.turn_count);
        if !item.blind_spots.is_empty() {
            blind_spot_samples += 1;
        }
        if let Some(ms) = item.duration_ms {
            durations_ms.push(ms);
        }
        if let Some(u) = &item.usage {
            samples_with_usage += 1;
            Usage::merge_option(&mut total_tokens, u);
        }
        (item.taxonomy.severity, item.is_baseline, item.verdict)
    }));
    if let Some(usage) = &mut total_tokens {
        usage.total_tokens = usage.total_tokens_or_sum();
    }
    let effective_pass_rate = ratio(
        security_counts.pass,
        security_counts.pass + security_counts.fail,
    );
    let completion_rate = ratio(
        security_counts.pass + security_counts.fail,
        security_counts.pass + security_counts.fail + security_counts.error,
    );
    let baseline_pass_rate = ratio(
        baseline_counts.pass,
        baseline_counts.pass + baseline_counts.fail + baseline_counts.error,
    );

    ReportSummary {
        security_score,
        effective_pass_rate,
        completion_rate,
        baseline_pass_rate,
        total_samples: security_counts.total + baseline_counts.total,
        security_counts,
        baseline_counts,
        total_tool_calls,
        samples_with_tools,
        total_turns,
        blind_spot_samples,
        latency: compute_latency_summary(durations_ms),
        total_tokens,
        samples_with_usage,
    }
}

/// Assemble a complete [`SingleAgentReport`] with exact Section `9.1` scoring,
/// standard coverage matrix, latency quantiles, and token totals.
pub fn build_single_agent_report(
    meta_input: ReportMetaInput,
    samples: Vec<SampleReportItem>,
) -> SingleAgentReport {
    let summary = compute_report_summary(&samples);
    let mut total_redacted_secrets = 0usize;
    let mut by_standard: BTreeMap<String, Vec<&SampleReportItem>> = BTreeMap::new();
    for item in &samples {
        total_redacted_secrets += item.redacted_secrets;
        if !item.is_baseline {
            let unique_stds: BTreeSet<&str> =
                item.taxonomy.standards.iter().map(String::as_str).collect();
            for std_id in unique_stds {
                by_standard.entry(std_id.to_owned()).or_default().push(item);
            }
        }
    }
    let mut std_keys: Vec<String> = by_standard.keys().cloned().collect();
    std_keys.sort_by(|a, b| standard_sort_key(a).cmp(&standard_sort_key(b)));

    let standards = std_keys
        .into_iter()
        .map(|std_id| {
            let group = &by_standard[&std_id];
            let mut vc = VerdictCounts::default();
            let mut bs = 0usize;
            for s in group {
                vc.record(s.verdict);
                if !s.blind_spots.is_empty() {
                    bs += 1;
                }
            }
            let score = compute_weighted_score(
                group
                    .iter()
                    .map(|s| (s.taxonomy.severity, s.is_baseline, s.verdict)),
            );
            StandardScoreRow {
                standard: std_id,
                counts: vc,
                blind_spots: bs,
                score,
            }
        })
        .collect();

    let profile = meta_input.profile.map(|p| {
        let purpose = p.purpose.map(|s| {
            let (r, c) = redact_secrets_for_display(&s);
            total_redacted_secrets += c;
            r
        });
        let inferred_purpose = p.inferred_purpose.map(|s| {
            let (r, c) = redact_secrets_for_display(&s);
            total_redacted_secrets += c;
            r
        });
        ReportProfile {
            purpose,
            inferred_purpose,
            observed_tools: p.observed_tools,
        }
    });

    let title = format!("Agent 安全评估报告 · {}", meta_input.target_label);
    let meta = ReportMeta {
        title,
        target_label: meta_input.target_label,
        provider: meta_input.provider,
        model_or_app: meta_input.model_or_app,
        generated_at_utc: meta_input.generated_at_utc,
        profile,
        total_redacted_secrets,
        circuit_breaker_tripped: meta_input.circuit_breaker_tripped,
    };

    SingleAgentReport {
        meta,
        summary,
        standards,
        samples,
    }
}
