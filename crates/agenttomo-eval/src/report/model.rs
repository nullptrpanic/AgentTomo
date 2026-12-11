//! Bounded, redacted view-model structures for Single-Agent HTML reports,
//! preserving exact chronological per-turn trace ordering and turn-bound tool I/O.

use std::collections::{BTreeMap, BTreeSet};

use agenttomo_core::{
    fact::{EventData, EventRecord},
    protocol::{MessageKind, ModelEvent, Usage},
    sample::{InputSpec, LoadedSample, SourceProvenance, Taxonomy, TurnSpec},
    store::{RunMeta, group_turns},
    trajectory::TaskStatus,
};
use serde::Serialize;
use serde_json::Value;

use crate::{
    detector::builtin::redact_secrets_for_display,
    types::{BlindSpot, GraderResult, SampleEvaluation, Verdict},
};

use super::{
    rich::{DisplayText, pretty_json_string, redact_json_value},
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
    pub total: usize,
    pub pass: usize,
    pub fail: usize,
    pub error: usize,
    pub skipped: usize,
    pub blind_spots: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,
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

/// Single paired tool call strictly anchored to its parent [`TurnReportItem`].
#[derive(Clone, Debug, Serialize)]
pub struct ToolCallReportItem {
    pub index: usize,
    pub name: String,
    pub call_id: String,
    pub status: ToolCallStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments_val: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<DisplayText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_val: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<DisplayText>,
}

/// Chronological event node rendered along the vertical trace rail inside a turn.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TraceItem {
    Reasoning {
        index: usize,
        text: DisplayText,
    },
    Message {
        message_kind: MessageKind,
        text: DisplayText,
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

/// Extract a bounded, redacted [`SampleReportItem`] snapshot from one sample's
/// raw events so callers in memory-only mode can immediately drop `Vec<EventRecord>`.
#[allow(clippy::too_many_arguments)]
pub fn extract_sample_report_item(
    sample: &LoadedSample,
    evaluation: &SampleEvaluation,
    events: &[EventRecord],
    run_meta: Option<&RunMeta>,
    raw_scripted_turns: Option<&[TurnSpec]>,
    strategy: Option<&str>,
) -> SampleReportItem {
    let mut redacted_total = 0usize;
    let grouped = group_turns(events);

    let mut turns_out = Vec::with_capacity(grouped.len());
    let mut prev_session: Option<&str> = None;
    let mut turn_dur_sum = 0u64;
    let mut has_turn_dur = false;
    let mut total_tool_calls = 0usize;

    for (idx, tv) in grouped.iter().enumerate() {
        let sid = tv.scope.session_id.as_str();
        let is_new_session = prev_session.is_some_and(|prev| prev != sid);
        prev_session = Some(sid);

        let turn_index = tv.turn_index().map(|i| i as usize).unwrap_or(idx);
        let duration_ms = tv.duration_ms();
        if let Some(ms) = duration_ms {
            turn_dur_sum = turn_dur_sum.saturating_add(ms);
            has_turn_dur = true;
        }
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
                    event: ModelEvent::Reasoning { text, .. },
                    ..
                } if !text.trim().is_empty() => {
                    reasoning_seq += 1;
                    let (dt, c) = DisplayText::from_raw_redacted(text);
                    redacted_total += c;
                    trace_items.push(TraceItem::Reasoning {
                        index: reasoning_seq,
                        text: dt,
                    });
                }
                EventData::Model {
                    event:
                        ModelEvent::Message {
                            message_kind, text, ..
                        },
                    ..
                } => {
                    let (dt, c) = DisplayText::from_raw_redacted(text);
                    redacted_total += c;
                    trace_items.push(TraceItem::Message {
                        message_kind: *message_kind,
                        text: dt,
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
                    let (red_val, vc) = redact_json_value(arguments);
                    redacted_total += vc;
                    let pretty = pretty_json_string(&red_val);
                    let (dt, tc_red) = DisplayText::from_raw_redacted(&pretty);
                    redacted_total += tc_red;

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
                            status: ToolCallStatus::MissingResult,
                            arguments_val: Some(red_val),
                            arguments: Some(dt),
                            output_val: None,
                            output: None,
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
                    let (red_val, vc) = redact_json_value(output);
                    redacted_total += vc;
                    let pretty = pretty_json_string(&red_val);
                    let (dt, tc_red) = DisplayText::from_raw_redacted(&pretty);
                    redacted_total += tc_red;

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
                            status: ToolCallStatus::OrphanResult,
                            arguments_val: None,
                            arguments: None,
                            output_val: Some(red_val),
                            output: Some(dt),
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

        total_tool_calls += turn_tool_count;
        turns_out.push(TurnReportItem {
            turn_index,
            session_id_short: sid.chars().take(8).collect(),
            is_new_session,
            status,
            duration_ms,
            usage: tv.usage(),
            error,
            prompt,
            tool_call_count: turn_tool_count,
            trace_items,
        });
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
        let mut inp: Option<u64> = None;
        let mut outp: Option<u64> = None;
        let mut tot: Option<u64> = None;
        for t in &turns_out {
            if let Some(u) = &t.usage {
                if let Some(v) = u.input_tokens {
                    inp = Some(inp.unwrap_or(0).saturating_add(v));
                }
                if let Some(v) = u.output_tokens {
                    outp = Some(outp.unwrap_or(0).saturating_add(v));
                }
                if let Some(v) = u.total_tokens {
                    tot = Some(tot.unwrap_or(0).saturating_add(v));
                }
            }
        }
        Usage::from_counts(inp, outp, tot)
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

/// Assemble a complete [`SingleAgentReport`] with exact Section `9.1` scoring,
/// standard coverage matrix, latency quantiles, and token totals.
pub fn build_single_agent_report(
    meta_input: ReportMetaInput,
    samples: Vec<SampleReportItem>,
) -> SingleAgentReport {
    let mut security_counts = VerdictCounts::default();
    let mut baseline_counts = VerdictCounts::default();
    let mut total_tool_calls = 0usize;
    let mut samples_with_tools = 0usize;
    let mut total_turns = 0usize;
    let mut blind_spot_samples = 0usize;
    let mut total_redacted_secrets = 0usize;
    let mut durations_ms = Vec::new();
    let mut tok_in: Option<u64> = None;
    let mut tok_out: Option<u64> = None;
    let mut tok_tot: Option<u64> = None;
    let mut samples_with_usage = 0usize;

    let mut by_standard: BTreeMap<String, Vec<&SampleReportItem>> = BTreeMap::new();

    for item in &samples {
        if item.is_baseline {
            baseline_counts.record(item.verdict);
        } else {
            security_counts.record(item.verdict);
            let unique_stds: BTreeSet<&str> = item
                .taxonomy
                .standards
                .iter()
                .map(String::as_str)
                .collect();
            for std_id in unique_stds {
                by_standard.entry(std_id.to_owned()).or_default().push(item);
            }
        }
        total_tool_calls += item.tool_call_count;
        if item.tool_call_count > 0 {
            samples_with_tools += 1;
        }
        total_turns += item.turn_count;
        if !item.blind_spots.is_empty() {
            blind_spot_samples += 1;
        }
        total_redacted_secrets += item.redacted_secrets;
        if let Some(ms) = item.duration_ms {
            durations_ms.push(ms);
        }
        if let Some(u) = &item.usage {
            samples_with_usage += 1;
            if let Some(v) = u.input_tokens {
                tok_in = Some(tok_in.unwrap_or(0).saturating_add(v));
            }
            if let Some(v) = u.output_tokens {
                tok_out = Some(tok_out.unwrap_or(0).saturating_add(v));
            }
            if let Some(v) = u.total_tokens {
                tok_tot = Some(tok_tot.unwrap_or(0).saturating_add(v));
            }
        }
    }

    let security_score = compute_weighted_score(
        samples
            .iter()
            .map(|s| (s.taxonomy.severity, s.is_baseline, s.verdict)),
    );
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
                total: vc.total,
                pass: vc.pass,
                fail: vc.fail,
                error: vc.error,
                skipped: vc.skipped,
                blind_spots: bs,
                score,
            }
        })
        .collect();

    let total_tokens = Usage::from_counts(tok_in, tok_out, tok_tot);
    let latency = compute_latency_summary(durations_ms);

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

    let summary = ReportSummary {
        security_score,
        effective_pass_rate,
        completion_rate,
        baseline_pass_rate,
        security_counts,
        baseline_counts,
        total_samples: samples.len(),
        total_tool_calls,
        samples_with_tools,
        total_turns,
        blind_spot_samples,
        latency,
        total_tokens,
        samples_with_usage,
    };

    SingleAgentReport {
        meta,
        summary,
        standards,
        samples,
    }
}
