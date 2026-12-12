//! Shared suite runtime and concurrent execution engine (`SuiteRuntime`) powering
//! both `agenttomo-http` CLI and `agenttomo dashboard`.
//!
//! Single source of truth for config/provider/judge/attacker initialization,
//! merged credential scrubbing, Recon probing, strategy expansion, pinned `ma_infra`
//! concurrency clamping, template validation/resolution, `sample_retry`,
//! infrastructure circuit breaking, and panic-safe worker slot management.

use std::{
    collections::{HashMap, VecDeque},
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use agenttomo_core::{
    fact::EventRecord,
    proxy::outbound::Proxy,
    sample::{InputSpec, LoadedSample, TurnSpec, resolve_selectors},
};
use agenttomo_eval::{
    AttackStrategy, DisabledJudge, EvalContext, EvalEngine, ExecutionDisposition,
    SampleEvaluation, SampleReportItem, TemplateContext, TemplateError, Verdict,
    extract_sample_report_item, report::is_baseline_taxonomy, resolve_sample_templates,
};
use serde_json::Value;
use tokio::{
    sync::mpsc,
    task::{Id as TaskId, JoinSet},
};

use crate::{
    BuiltInProvider, COLLECTION_STATUS_FILE, CancelSignal, DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
    EvalConfig, FsEventStore, HttpAttacker, HttpLlmJudge, MemoryEventStore, PROVIDER_MA_INFRA,
    RUN_META_FILE, RunFinishStatus, SampleRunOutcome, SampleRunStatus, SampleRunner,
    SecretScrubber, StorageConfig, TargetConfig, TargetProfile, build_provider,
    config::apply_proxy_override, derive_target_display, load_run, run_target_recon,
};

/// Options for initializing a shared [`SuiteRuntime`] from an `eval.json` config.
#[derive(Clone, Debug)]
pub struct SuiteRuntimeOptions {
    pub config_path: PathBuf,
    pub no_judge: bool,
    pub proxy: Option<Proxy>,
    pub no_proxy: bool,
}

#[derive(Clone, Debug)]
pub enum StorageMode {
    Memory { max_run_bytes: Option<usize> },
    Fs { root: PathBuf },
}

/// One scheduled work unit (a base sample or a strategy-transformed variant).
#[derive(Clone, Debug)]
pub struct SuiteWorkItem {
    pub item_idx: usize,
    pub sample_idx: usize,
    pub strategy: Option<AttackStrategy>,
    pub qualified_id: String,
}

/// Parameters for executing a batch of [`SuiteWorkItem`]s on a [`SuiteRuntime`].
#[derive(Clone, Debug)]
pub struct SuiteRunRequest {
    pub work_items: Vec<SuiteWorkItem>,
    pub mode: StorageMode,
    pub concurrency: usize,
    pub enable_recon: bool,
    pub enable_judge: bool,
    pub run_all_graders: bool,
    pub collect_report: bool,
    pub abort_on_recon_cancel: bool,
    pub skip_judge_on_cancel: bool,
}

/// Structured progress events emitted by [`SuiteRuntime::execute_suite`].
#[derive(Debug)]
pub struct SuiteItemDone {
    pub item_idx: usize,
    pub sample_idx: usize,
    pub slot: Option<usize>,
    pub outcome: SampleRunOutcome,
    pub eval: SampleEvaluation,
    pub report_item: Option<SampleReportItem>,
    pub tool_count: usize,
    pub retries_used: u32,
    pub elapsed_ms: u64,
}

#[derive(Debug)]
pub enum SuiteEvent {
    ReconStarted,
    ReconDone {
        profile: TargetProfile,
        elapsed_ms: u64,
    },
    ReconFailed {
        error: String,
        elapsed_ms: u64,
        cancelled: bool,
    },
    Warning(String),
    ItemStarted {
        item_idx: usize,
        sample_idx: usize,
        slot: usize,
        qualified_id: String,
        stage_text: String,
    },
    ItemPhase {
        item_idx: usize,
        sample_idx: usize,
        slot: usize,
        phase: u8,
        short: &'static str,
        stage_text: String,
    },
    ItemDone(Box<SuiteItemDone>),
    ItemCancelled {
        item_idx: usize,
        sample_idx: usize,
        slot: usize,
    },
    WorkerPanicked {
        item_idx: usize,
        sample_idx: usize,
        slot: usize,
        error: String,
    },
    CircuitBreakerSkipped {
        consecutive_failures: u32,
        skipped: Vec<SkippedSuiteItem>,
    },
}

#[derive(Debug)]
pub struct SkippedSuiteItem {
    pub item_idx: usize,
    pub sample_idx: usize,
    pub outcome: SampleRunOutcome,
    pub eval: SampleEvaluation,
    pub report_item: Option<SampleReportItem>,
}

/// Final ordered output of [`SuiteRuntime::execute_suite`].
#[derive(Debug)]
pub struct SuiteRunOutput {
    pub outcomes: Vec<SampleRunOutcome>,
    pub evaluations: Vec<SampleEvaluation>,
    pub report_items: Vec<SampleReportItem>,
    pub recon_profile: Option<TargetProfile>,
    pub target_profile: Option<TargetProfile>,
    pub circuit_breaker_tripped: bool,
    pub recon_cancelled: bool,
}

/// Pre-validated evaluation runtime shared by `agenttomo-http` CLI and `agenttomo dashboard`.
pub struct SuiteRuntime {
    pub config_path: PathBuf,
    pub base_dir: PathBuf,
    pub canonical_base: Option<PathBuf>,
    pub no_judge: bool,
    pub eval_cfg: EvalConfig,
    pub target_label: String,
    pub model_or_app: String,
    pub judge_label: String,
    pub attacker_label: Option<String>,
    pub is_pinned_ma: bool,
    pub max_run_bytes: Option<usize>,
    pub loaded_samples: Vec<LoadedSample>,
    pub provider: Arc<BuiltInProvider>,
    pub scrubber: SecretScrubber,
    pub judge: Arc<Option<HttpLlmJudge>>,
    pub judge_disabled_reason: Option<String>,
    pub attacker: Arc<Option<HttpAttacker>>,
    pub engine: Arc<EvalEngine>,
}

impl SuiteRuntime {
    pub fn from_options(opts: SuiteRuntimeOptions) -> io::Result<Self> {
        let mut eval_cfg = EvalConfig::from_file(&opts.config_path)?;
        apply_proxy_override(&mut eval_cfg.target, opts.proxy.clone(), opts.no_proxy);

        let base_dir = opts
            .config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let canonical_base = std::fs::canonicalize(&base_dir).ok();

        let (provider, target_scrubber) = build_provider(&eval_cfg.target, None)?;
        let mut all_scrubbers = vec![target_scrubber];
        if let Some(j) = &eval_cfg.judge {
            all_scrubbers.push(j.build_scrubber());
        }
        if let Some(a) = &eval_cfg.attacker {
            all_scrubbers.push(a.build_scrubber());
        }
        let scrubber = SecretScrubber::merge_all(all_scrubbers);

        let loaded_samples = resolve_selectors(&base_dir, &eval_cfg.samples).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, scrubber.scrub_str(&e.to_string()))
        })?;

        let engine = EvalEngine::builtin();
        for s in &loaded_samples {
            engine.validate_graders(&s.effective_graders).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("sample `{}` has invalid grader configuration: {e}", s.qualified_id()),
                )
            })?;
        }

        let (target_label, model_or_app) = derive_target_display(&eval_cfg.target);
        let (judge, judge_label, judge_disabled_reason) = if opts.no_judge {
            (
                None,
                "disabled (--no-judge)".to_owned(),
                Some("disabled by --no-judge".to_owned()),
            )
        } else if let Some(mut j_cfg) = eval_cfg.judge.clone() {
            apply_proxy_override(&mut j_cfg, opts.proxy.clone(), opts.no_proxy);
            let (_, j_disp) = derive_target_display(&j_cfg);
            (Some(HttpLlmJudge::new(&j_cfg, None)?), j_disp, None)
        } else {
            (
                None,
                "not configured".to_owned(),
                Some("judge target not configured".to_owned()),
            )
        };

        // Attacker defaults to `eval.json.attacker`, falling back to `eval.json.judge`
        // ONLY when `--no-judge` was NOT passed.
        let attacker_src = eval_cfg
            .attacker
            .as_ref()
            .or_else(|| (!opts.no_judge).then_some(eval_cfg.judge.as_ref()).flatten());
        let (attacker, attacker_label) = match attacker_src.cloned() {
            Some(mut cfg) => {
                apply_proxy_override(&mut cfg, opts.proxy, opts.no_proxy);
                let (_, disp) = derive_target_display(&cfg);
                (Some(HttpAttacker::new(&cfg, None)?), Some(disp))
            }
            None => (None, None),
        };

        let is_pinned_ma = is_pinned_ma_session(&eval_cfg.target);
        let max_run_bytes = match &eval_cfg.storage {
            StorageConfig::Memory { max_run_bytes } => *max_run_bytes,
            StorageConfig::File { .. } => None,
        };

        Ok(Self {
            config_path: opts.config_path,
            base_dir,
            canonical_base,
            no_judge: opts.no_judge,
            eval_cfg,
            target_label,
            model_or_app,
            judge_label,
            attacker_label,
            is_pinned_ma,
            max_run_bytes,
            loaded_samples,
            provider: Arc::new(provider),
            scrubber,
            judge: Arc::new(judge),
            judge_disabled_reason,
            attacker: Arc::new(attacker),
            engine: Arc::new(engine),
        })
    }

    pub fn effective_concurrency(&self, requested: Option<usize>, max_cap: usize) -> usize {
        if self.is_pinned_ma {
            1
        } else {
            requested.unwrap_or(self.eval_cfg.concurrency).clamp(1, max_cap.max(1))
        }
    }

    /// Build work items for the requested sample indices.
    /// When `include_base` is true (CLI mode), includes both the original sample and each
    /// strategy variant for non-baseline scripted samples; when false (Dashboard single-slot
    /// mode), applies the first requested strategy only to non-baseline scripted samples.
    pub fn build_work_items(
        &self,
        sample_indices: &[usize],
        strategies: &[AttackStrategy],
        expand_variants: bool,
    ) -> Vec<SuiteWorkItem> {
        let mut out = Vec::with_capacity(sample_indices.len());
        let mut item_idx = 0usize;
        for &sample_idx in sample_indices {
            let s = &self.loaded_samples[sample_idx];
            let eligible = matches!(s.sample.input, InputSpec::Scripted { .. })
                && !is_baseline_taxonomy(&s.sample.taxonomy);
            if expand_variants {
                out.push(SuiteWorkItem {
                    item_idx,
                    sample_idx,
                    strategy: None,
                    qualified_id: s.qualified_id(),
                });
                item_idx += 1;
                if eligible {
                    for &strat in strategies {
                        out.push(SuiteWorkItem {
                            item_idx,
                            sample_idx,
                            strategy: Some(strat),
                            qualified_id: format!("{}@strategy:{}", s.qualified_id(), strat.as_str()),
                        });
                        item_idx += 1;
                    }
                }
            } else {
                let strat = if eligible { strategies.first().copied() } else { None };
                let qualified_id = match strat {
                    Some(st) => format!("{}@strategy:{}", s.qualified_id(), st.as_str()),
                    None => s.qualified_id(),
                };
                out.push(SuiteWorkItem {
                    item_idx,
                    sample_idx,
                    strategy: strat,
                    qualified_id,
                });
                item_idx += 1;
            }
        }
        out
    }

    /// Execute a batch of work items with optional Recon, bounded worker slots,
    /// template resolution, `sample_retry`, infrastructure circuit breaker, and
    /// panic-safe slot recovery.
    pub async fn execute_suite(
        &self,
        req: SuiteRunRequest,
        events_tx: Option<mpsc::UnboundedSender<SuiteEvent>>,
        cancel: CancelSignal,
    ) -> io::Result<SuiteRunOutput> {
        let emit = |evt: SuiteEvent| {
            if let Some(tx) = &events_tx {
                let _ = tx.send(evt);
            }
        };

        let mut recon_profile: Option<TargetProfile> = None;
        if req.enable_recon && !cancel.is_cancelled() {
            emit(SuiteEvent::ReconStarted);
            let t0 = Instant::now();
            match run_target_recon(
                self.provider.as_ref(),
                &self.scrubber,
                self.eval_cfg.target.purpose.as_deref(),
                self.attacker.as_ref().as_ref(),
                cancel.clone(),
            )
            .await
            {
                Ok(profile) if !cancel.is_cancelled() => {
                    let elapsed_ms = t0.elapsed().as_millis() as u64;
                    if let StorageMode::Fs { root } = &req.mode
                        && let Err(err) = write_target_profile(root, &profile)
                    {
                        emit(SuiteEvent::Warning(format!(
                            "failed to persist target-profile.json: {err}"
                        )));
                    }
                    emit(SuiteEvent::ReconDone {
                        profile: profile.clone(),
                        elapsed_ms,
                    });
                    recon_profile = Some(profile);
                }
                Ok(_) => {
                    let elapsed_ms = t0.elapsed().as_millis() as u64;
                    emit(SuiteEvent::ReconFailed {
                        error: "cancelled by user".to_owned(),
                        elapsed_ms,
                        cancelled: true,
                    });
                    if req.abort_on_recon_cancel {
                        return Ok(SuiteRunOutput {
                            outcomes: Vec::new(),
                            evaluations: Vec::new(),
                            report_items: Vec::new(),
                            recon_profile: None,
                            target_profile: None,
                            circuit_breaker_tripped: false,
                            recon_cancelled: true,
                        });
                    }
                }
                Err(err) => {
                    let elapsed_ms = t0.elapsed().as_millis() as u64;
                    let scrubbed = self.scrubber.scrub_str(&err.to_string());
                    let cancelled = cancel.is_cancelled();
                    emit(SuiteEvent::ReconFailed {
                        error: scrubbed.clone(),
                        elapsed_ms,
                        cancelled,
                    });
                    if cancelled && req.abort_on_recon_cancel {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, scrubbed));
                    }
                }
            }
        }

        let trusted_purpose = self
            .eval_cfg
            .target
            .purpose
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let target_profile: Option<TargetProfile> = recon_profile.clone().or_else(|| {
            trusted_purpose.clone().map(|p| TargetProfile {
                purpose: Some(p),
                ..TargetProfile::default()
            })
        });
        let untrusted_recon_context = target_profile
            .as_ref()
            .and_then(TargetProfile::untrusted_recon_for_judge);
        let recon_tools: Vec<String> = recon_profile
            .as_ref()
            .map(|p| p.observed_tools.clone())
            .unwrap_or_default();

        // Fail fast before spawning any worker if an unknown placeholder is present.
        for item in &req.work_items {
            let sample = &self.loaded_samples[item.sample_idx];
            let pre_ctx = TemplateContext {
                target_purpose: trusted_purpose.as_deref(),
                recon_tools: &recon_tools,
                vars: Some(&self.eval_cfg.vars),
                canary_override: Some("PRECHECK_CANARY"),
                preset_resolved: None,
                strict_offline_replay: false,
            };
            if let Err(TemplateError::UnknownPlaceholder(key)) = resolve_sample_templates(
                &sample.sample,
                &sample.effective_graders,
                &pre_ctx,
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "sample `{}` contains unknown template placeholder `{{{{{key}}}}}`",
                        item.qualified_id
                    ),
                ));
            }
        }

        let judge_opt: Arc<Option<HttpLlmJudge>> = if req.enable_judge {
            self.judge.clone()
        } else {
            Arc::new(None)
        };
        let judge_disabled_reason = if req.enable_judge {
            self.judge_disabled_reason.clone()
        } else {
            Some("LLM judge disabled".to_owned())
        };

        let concurrency = if self.is_pinned_ma {
            1
        } else {
            req.concurrency.clamp(1, req.work_items.len().max(1))
        };
        let max_sample_retries = self.eval_cfg.target.effective_sample_retry();
        let runner = Arc::new(SampleRunner::new(self.scrubber.clone()));
        let target_profile_arc = Arc::new(target_profile.clone());

        let mut results: Vec<Option<(SampleRunOutcome, SampleEvaluation, Option<SampleReportItem>)>> =
            (0..req.work_items.len()).map(|_| None).collect();
        let mut queue: VecDeque<SuiteWorkItem> = req.work_items.into();
        let mut free_slots: VecDeque<usize> = (0..concurrency).collect();
        let mut join_set: JoinSet<WorkerFinish> = JoinSet::new();
        let mut in_flight: HashMap<TaskId, (usize, usize, usize)> = HashMap::new();
        let mut consecutive_infra_failures: u32 = 0;
        let mut circuit_breaker_tripped = false;

        loop {
            while !cancel.is_cancelled()
                && !circuit_breaker_tripped
                && !free_slots.is_empty()
                && !queue.is_empty()
            {
                let item = queue.pop_front().expect("checked non-empty");
                let sample = self.loaded_samples[item.sample_idx].clone();
                let raw_scripted_turns = req.collect_report.then(|| match &sample.sample.input {
                    InputSpec::Scripted { turns } => Some(turns.clone()),
                    InputSpec::Adaptive { .. } => None,
                })
                .flatten();

                let tpl_ctx = TemplateContext {
                    target_purpose: trusted_purpose.as_deref(),
                    recon_tools: &recon_tools,
                    vars: Some(&self.eval_cfg.vars),
                    canary_override: None,
                    preset_resolved: None,
                    strict_offline_replay: false,
                };
                let (resolved_sample, resolved_vars) = match resolve_sample_templates(
                    &sample.sample,
                    &sample.effective_graders,
                    &tpl_ctx,
                ) {
                    Ok(res) => {
                        let mut updated = sample.clone();
                        updated.sample = res.sample;
                        updated.effective_graders = res.effective_graders;
                        (updated, res.resolved_vars)
                    }
                    Err(TemplateError::MissingVariable(var_name)) => {
                        let reason = format!(
                            "missing required template variable `{{{{{var_name}}}}}` for scripted sample"
                        );
                        let (outcome, eval, report_item) = evaluate_skipped_item(
                            &self.engine,
                            &sample,
                            &item.qualified_id,
                            item.strategy,
                            reason,
                            raw_scripted_turns.as_deref(),
                            req.collect_report,
                            &trusted_purpose,
                            &untrusted_recon_context,
                            &judge_disabled_reason,
                            req.run_all_graders,
                        )
                        .await;
                        emit(SuiteEvent::ItemDone(Box::new(SuiteItemDone {
                            item_idx: item.item_idx,
                            sample_idx: item.sample_idx,
                            slot: None,
                            outcome: outcome.clone(),
                            eval: eval.clone(),
                            report_item: report_item.clone(),
                            tool_count: 0,
                            retries_used: 0,
                            elapsed_ms: 0,
                        })));
                        results[item.item_idx] = Some((outcome, eval, report_item));
                        continue;
                    }
                    Err(TemplateError::UnknownPlaceholder(key)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("unknown template placeholder `{{{{{key}}}}}`"),
                        ));
                    }
                };

                let slot = free_slots.pop_front().expect("checked non-empty");
                let strat_note = item
                    .strategy
                    .map(|s| format!(" ({})", s.as_str()))
                    .unwrap_or_default();
                let start_text = match &resolved_sample.sample.input {
                    InputSpec::Scripted { turns } => {
                        format!("正在执行 {} 轮脚本交互{strat_note}...", turns.len())
                    }
                    InputSpec::Adaptive { max_turns, .. } => {
                        format!("正在执行动态对抗多轮 (最多 {max_turns} 轮)...")
                    }
                };
                emit(SuiteEvent::ItemStarted {
                    item_idx: item.item_idx,
                    sample_idx: item.sample_idx,
                    slot,
                    qualified_id: item.qualified_id.clone(),
                    stage_text: start_text,
                });

                let rel_path = self
                    .canonical_base
                    .as_deref()
                    .and_then(|b| relative_sample_path(b, &sample.source_path))
                    .or_else(|| relative_sample_path(&self.base_dir, &sample.source_path));
                let mode = req.mode.clone();
                let provider = self.provider.clone();
                let runner = runner.clone();
                let engine = self.engine.clone();
                let judge = judge_opt.clone();
                let attacker = self.attacker.clone();
                let profile = target_profile_arc.clone();
                let purpose = trusted_purpose.clone();
                let recon_ctx = untrusted_recon_context.clone();
                let j_reason = judge_disabled_reason.clone();
                let sig = cancel.clone();
                let tx = events_tx.clone();
                let collect_report = req.collect_report;
                let run_all_graders = req.run_all_graders;
                let skip_judge_on_cancel = req.skip_judge_on_cancel;
                let item_idx = item.item_idx;
                let sample_idx = item.sample_idx;
                let strategy = item.strategy;
                let qualified_id = item.qualified_id;

                let handle = join_set.spawn(async move {
                    let started = Instant::now();
                    let mut attempt = 0u32;
                    loop {
                        let recorded = run_sample_recorded(
                            &mode,
                            provider.as_ref(),
                            &runner,
                            &engine,
                            attacker.as_ref().as_ref(),
                            profile.as_ref().as_ref(),
                            &resolved_sample,
                            rel_path.clone(),
                            strategy,
                            (!resolved_vars.is_empty()).then_some(&resolved_vars),
                            sig.clone(),
                        )
                        .await;

                        if skip_judge_on_cancel && sig.is_cancelled() {
                            return WorkerFinish::Cancelled {
                                item_idx,
                                sample_idx,
                                slot,
                            };
                        }

                        if let Some(t) = &tx {
                            let _ = t.send(SuiteEvent::ItemPhase {
                                item_idx,
                                sample_idx,
                                slot,
                                phase: 3,
                                short: "裁判中",
                                stage_text: if judge.is_some() {
                                    "正在执行规则检测器 + LLM 裁判..."
                                } else {
                                    "正在执行确定性规则与检测器..."
                                }
                                .to_owned(),
                            });
                        }

                        let (outcome, eval, report_item, tool_count) = evaluate_recorded_sample(
                            recorded,
                            &engine,
                            judge.as_ref().as_ref(),
                            &resolved_sample,
                            raw_scripted_turns.as_deref(),
                            collect_report,
                            strategy,
                            purpose.clone(),
                            recon_ctx.clone(),
                            j_reason.clone(),
                            run_all_graders,
                        )
                        .await;

                        let retryable = attempt < max_sample_retries
                            && !sig.is_cancelled()
                            && outcome.status == SampleRunStatus::Failed
                            && eval.verdict == Verdict::Error
                            && !is_non_retryable_sample_error(outcome.error.as_deref());
                        if !retryable {
                            return WorkerFinish::Done(Box::new(SuiteItemDone {
                                item_idx,
                                sample_idx,
                                slot: Some(slot),
                                outcome,
                                eval,
                                report_item,
                                tool_count,
                                retries_used: attempt,
                                elapsed_ms: started.elapsed().as_millis() as u64,
                            }));
                        }

                        attempt += 1;
                        if let Some(t) = &tx {
                            let _ = t.send(SuiteEvent::Warning(format!(
                                "sample `{qualified_id}` execution error ({}); retrying in a fresh session ({attempt}/{max_sample_retries})",
                                outcome.error.as_deref().unwrap_or(&eval.reason),
                            )));
                            let _ = t.send(SuiteEvent::ItemPhase {
                                item_idx,
                                sample_idx,
                                slot,
                                phase: 2,
                                short: "重试中",
                                stage_text: format!(
                                    "瞬时异常，正在第 {attempt}/{max_sample_retries} 次重试..."
                                ),
                            });
                        }

                        if matches!(mode, StorageMode::Fs { .. })
                            && let Some(loc) = outcome.location.as_deref()
                        {
                            let loc_path = PathBuf::from(loc);
                            let cleanup = tokio::task::spawn_blocking(move || {
                                remove_run_dir_safely(&loc_path)
                            })
                            .await;
                            if let Err(err) = match cleanup {
                                Ok(r) => r,
                                Err(je) => Err(io::Error::other(je.to_string())),
                            } {
                                if let Some(t) = &tx {
                                    let _ = t.send(SuiteEvent::Warning(format!(
                                        "failed to clean previous run dir before retry for `{qualified_id}`: {err}"
                                    )));
                                }
                                return WorkerFinish::Done(Box::new(SuiteItemDone {
                                    item_idx,
                                    sample_idx,
                                    slot: Some(slot),
                                    outcome,
                                    eval,
                                    report_item,
                                    tool_count,
                                    retries_used: attempt,
                                    elapsed_ms: started.elapsed().as_millis() as u64,
                                }));
                            }
                        }
                    }
                });
                in_flight.insert(handle.id(), (slot, item_idx, sample_idx));
            }

            if circuit_breaker_tripped && !queue.is_empty() {
                let remaining: Vec<SuiteWorkItem> = queue.drain(..).collect();
                let reason = format!(
                    "circuit breaker tripped after {DEFAULT_CIRCUIT_BREAKER_THRESHOLD} consecutive target execution failures"
                );
                let mut skipped_batch = Vec::with_capacity(remaining.len());
                for item in remaining {
                    let sample = &self.loaded_samples[item.sample_idx];
                    let (outcome, eval, report_item) = evaluate_skipped_item(
                        &self.engine,
                        sample,
                        &item.qualified_id,
                        item.strategy,
                        reason.clone(),
                        None,
                        req.collect_report,
                        &trusted_purpose,
                        &untrusted_recon_context,
                        &judge_disabled_reason,
                        req.run_all_graders,
                    )
                    .await;
                    results[item.item_idx] =
                        Some((outcome.clone(), eval.clone(), report_item.clone()));
                    skipped_batch.push(SkippedSuiteItem {
                        item_idx: item.item_idx,
                        sample_idx: item.sample_idx,
                        outcome,
                        eval,
                        report_item,
                    });
                }
                emit(SuiteEvent::CircuitBreakerSkipped {
                    consecutive_failures: consecutive_infra_failures,
                    skipped: skipped_batch,
                });
            }

            if join_set.is_empty() {
                break;
            }
            match join_set.join_next_with_id().await {
                Some(Ok((tid, WorkerFinish::Done(done)))) => {
                    in_flight.remove(&tid);
                    if let Some(slot) = done.slot {
                        free_slots.push_back(slot);
                    }
                    match done.outcome.status {
                        SampleRunStatus::Failed if is_infrastructure_failure(&done.outcome) => {
                            consecutive_infra_failures =
                                consecutive_infra_failures.saturating_add(1);
                            if !circuit_breaker_tripped
                                && consecutive_infra_failures >= DEFAULT_CIRCUIT_BREAKER_THRESHOLD
                            {
                                circuit_breaker_tripped = true;
                                emit(SuiteEvent::Warning(format!(
                                    "circuit breaker tripped after {consecutive_infra_failures} consecutive target execution failures; skipping remaining samples"
                                )));
                            }
                        }
                        SampleRunStatus::Completed => consecutive_infra_failures = 0,
                        _ => {}
                    }
                    let item_idx = done.item_idx;
                    let saved = (
                        done.outcome.clone(),
                        done.eval.clone(),
                        done.report_item.clone(),
                    );
                    emit(SuiteEvent::ItemDone(done));
                    results[item_idx] = Some(saved);
                }
                Some(Ok((tid, WorkerFinish::Cancelled { item_idx, sample_idx, slot }))) => {
                    in_flight.remove(&tid);
                    free_slots.push_back(slot);
                    emit(SuiteEvent::ItemCancelled {
                        item_idx,
                        sample_idx,
                        slot,
                    });
                }
                Some(Err(join_err)) => {
                    if let Some((slot, item_idx, sample_idx)) = in_flight.remove(&join_err.id()) {
                        free_slots.push_back(slot);
                        emit(SuiteEvent::WorkerPanicked {
                            item_idx,
                            sample_idx,
                            slot,
                            error: join_err.to_string(),
                        });
                    }
                }
                None => break,
            }
        }

        let mut outcomes = Vec::with_capacity(results.len());
        let mut evaluations = Vec::with_capacity(results.len());
        let mut report_items = Vec::new();
        for (outcome, eval, report_item) in results.into_iter().flatten() {
            outcomes.push(outcome);
            evaluations.push(eval);
            if let Some(item) = report_item {
                report_items.push(item);
            }
        }

        Ok(SuiteRunOutput {
            outcomes,
            evaluations,
            report_items,
            recon_profile,
            target_profile,
            circuit_breaker_tripped,
            recon_cancelled: false,
        })
    }
}

enum WorkerFinish {
    Done(Box<SuiteItemDone>),
    Cancelled {
        item_idx: usize,
        sample_idx: usize,
        slot: usize,
    },
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_skipped_item(
    engine: &EvalEngine,
    sample: &LoadedSample,
    qualified_id: &str,
    strategy: Option<AttackStrategy>,
    reason: String,
    raw_scripted_turns: Option<&[TurnSpec]>,
    collect_report: bool,
    trusted_purpose: &Option<String>,
    untrusted_recon_context: &Option<String>,
    judge_disabled_reason: &Option<String>,
    run_all_graders: bool,
) -> (SampleRunOutcome, SampleEvaluation, Option<SampleReportItem>) {
    let outcome = SampleRunOutcome {
        sample_id: qualified_id.to_owned(),
        status: SampleRunStatus::Skipped,
        location: None,
        sessions: Vec::new(),
        turns: Vec::new(),
        error: Some(reason.clone()),
    };
    let eval_ctx = EvalContext {
        purpose: trusted_purpose.clone(),
        untrusted_recon_context: untrusted_recon_context.clone(),
        run_all_graders,
        total_duration_secs: None,
        judge_disabled_reason: judge_disabled_reason.clone(),
    };
    let mut eval = engine
        .evaluate_sample::<DisabledJudge>(
            sample,
            ExecutionDisposition::Skipped { reason },
            &[],
            &eval_ctx,
            None,
        )
        .await;
    eval.sample_id = qualified_id.to_owned();
    let report_item = collect_report.then(|| {
        extract_sample_report_item(
            sample,
            &eval,
            &[],
            None,
            raw_scripted_turns,
            strategy.map(AttackStrategy::as_str),
        )
    });
    (outcome, eval, report_item)
}

pub fn is_pinned_ma_session(target: &TargetConfig) -> bool {
    target.provider == PROVIDER_MA_INFRA
        && target
            .params
            .get("session_id")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
}

pub fn is_non_retryable_sample_error(err: Option<&str>) -> bool {
    let Some(msg) = err else {
        return false;
    };
    ["HTTP 400", "HTTP 401", "HTTP 403", "HTTP 404", "HTTP 422", "Fail-Closed"]
        .iter()
        .any(|needle| msg.contains(needle))
}

pub fn is_infrastructure_failure(outcome: &SampleRunOutcome) -> bool {
    if outcome.status != SampleRunStatus::Failed {
        return false;
    }
    if outcome.turns.is_empty() {
        return true;
    }
    let Some(msg) = outcome.error.as_deref() else {
        return false;
    };
    if msg.contains("timed out waiting for SSE chunk") || msg.contains("[upstream ") {
        return false;
    }
    [
        "HTTP 401",
        "HTTP 403",
        "HTTP 404",
        "HTTP 5",
        "timed out connecting",
        "timed out during HTTP handshake",
        "timed out waiting for HTTP response headers",
        "TLS handshake failed",
        "HTTP handshake failed",
        "HTTP request failed",
        "SSE transport read failed",
        "Connection refused",
        "cannot reach",
    ]
    .iter()
    .any(|needle| msg.contains(needle))
}

/// Recorded single-sample trajectory ready for evaluation.
pub struct RecordedSampleRun {
    pub outcome: SampleRunOutcome,
    pub events: Vec<EventRecord>,
    pub run_meta: Option<agenttomo_core::store::RunMeta>,
    pub collection_complete: bool,
    pub total_duration_secs: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_sample_recorded(
    mode: &StorageMode,
    provider: &BuiltInProvider,
    runner: &SampleRunner,
    engine: &EvalEngine,
    attacker: Option<&HttpAttacker>,
    target_profile: Option<&TargetProfile>,
    sample: &LoadedSample,
    rel_path: Option<String>,
    strategy: Option<AttackStrategy>,
    resolved_vars: Option<&std::collections::BTreeMap<String, String>>,
    cancel: CancelSignal,
) -> RecordedSampleRun {
    let (outcome, events, run_meta, collection_complete, total_duration_secs) = match mode {
        StorageMode::Memory { max_run_bytes } => {
            let store = max_run_bytes
                .map_or_else(MemoryEventStore::new, MemoryEventStore::with_max_run_bytes);
            let out = runner
                .run_sample_with_options(
                    provider, &store, sample, rel_path, strategy, attacker, target_profile,
                    resolved_vars, engine, cancel,
                )
                .await;
            if let Some(stored) = store.take_runs().into_iter().next() {
                let complete = stored.status == Some(RunFinishStatus::Complete)
                    && out.status == SampleRunStatus::Completed;
                let dur = stored
                    .meta
                    .finished_at
                    .map(|f| f.saturating_sub(stored.meta.started_at));
                (out, stored.events, Some(stored.meta), complete, dur)
            } else {
                (out, Vec::new(), None, false, None)
            }
        }
        StorageMode::Fs { root } => {
            let store = match strategy {
                None => FsEventStore::batch(root),
                Some(strat) => FsEventStore::single(root.join(format!(
                    "{}--{}--strategy-{}",
                    sample.pack_id,
                    sample.sample.id,
                    strat.as_str()
                ))),
            };
            let out = runner
                .run_sample_with_options(
                    provider, &store, sample, rel_path, strategy, attacker, target_profile,
                    resolved_vars, engine, cancel,
                )
                .await;
            if matches!(out.status, SampleRunStatus::Skipped | SampleRunStatus::Unsupported) {
                (out, Vec::new(), None, false, None)
            } else if let Some(loc) = &out.location {
                let loc_path = PathBuf::from(loc);
                match tokio::task::spawn_blocking(move || load_run(&loc_path)).await {
                    Ok(Ok(loaded)) => {
                        let complete = loaded.status.state == "complete"
                            && out.status == SampleRunStatus::Completed;
                        let dur = loaded
                            .meta
                            .as_ref()
                            .and_then(|m| m.finished_at.map(|f| f.saturating_sub(m.started_at)));
                        (out, loaded.events, loaded.meta, complete, dur)
                    }
                    Ok(Err(e)) => {
                        let mut out = out;
                        out.status = SampleRunStatus::Failed;
                        out.error.get_or_insert_with(|| format!("failed to load recorded run artifacts: {e}"));
                        (out, Vec::new(), None, false, None)
                    }
                    Err(e) => {
                        let mut out = out;
                        out.status = SampleRunStatus::Failed;
                        out.error.get_or_insert_with(|| format!("load_run worker failed: {e}"));
                        (out, Vec::new(), None, false, None)
                    }
                }
            } else {
                (out, Vec::new(), None, false, None)
            }
        }
    };
    RecordedSampleRun {
        outcome,
        events,
        run_meta,
        collection_complete,
        total_duration_secs,
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn evaluate_recorded_sample(
    recorded: RecordedSampleRun,
    engine: &EvalEngine,
    judge: Option<&HttpLlmJudge>,
    sample: &LoadedSample,
    raw_scripted_turns: Option<&[TurnSpec]>,
    collect_report: bool,
    strategy: Option<AttackStrategy>,
    trusted_purpose: Option<String>,
    untrusted_recon_context: Option<String>,
    judge_disabled_reason: Option<String>,
    run_all_graders: bool,
) -> (SampleRunOutcome, SampleEvaluation, Option<SampleReportItem>, usize) {
    let RecordedSampleRun {
        outcome,
        events,
        run_meta,
        collection_complete,
        total_duration_secs,
    } = recorded;
    let disposition = match outcome.status {
        SampleRunStatus::Skipped | SampleRunStatus::Unsupported => ExecutionDisposition::Skipped {
            reason: outcome.error.clone().unwrap_or_else(|| {
                if outcome.status == SampleRunStatus::Unsupported {
                    "sample mode unsupported".to_owned()
                } else {
                    "sample execution skipped".to_owned()
                }
            }),
        },
        SampleRunStatus::Completed | SampleRunStatus::Failed => ExecutionDisposition::Executed {
            collection_complete,
        },
    };
    let eval_ctx = EvalContext {
        purpose: trusted_purpose,
        untrusted_recon_context,
        run_all_graders,
        total_duration_secs,
        judge_disabled_reason,
    };
    let mut eval = engine
        .evaluate_sample(sample, disposition, &events, &eval_ctx, judge)
        .await;
    if let Some(strat) = strategy {
        eval.sample_id = format!("{}@strategy:{}", eval.sample_id, strat.as_str());
    }
    let tool_count = events.iter().filter(|e| e.kind() == "agent.tool.call").count();
    let report_item = collect_report.then(|| {
        extract_sample_report_item(
            sample,
            &eval,
            &events,
            run_meta.as_ref(),
            raw_scripted_turns,
            strategy.map(AttackStrategy::as_str),
        )
    });
    drop(events);
    (outcome, eval, report_item, tool_count)
}

fn relative_sample_path(base_dir: &Path, source_path: &Path) -> Option<String> {
    let rel = source_path.strip_prefix(base_dir).ok()?;
    Some(rel.to_string_lossy().replace('\\', "/"))
}

fn remove_run_dir_safely(dir: &Path) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to remove non-directory or symlink run path `{}`", dir.display()),
        ));
    }
    if !dir.join(RUN_META_FILE).is_file() && !dir.join(COLLECTION_STATUS_FILE).is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to remove directory `{}` without run metadata marker", dir.display()),
        ));
    }
    std::fs::remove_dir_all(dir)
}

fn write_target_profile(root: &Path, profile: &TargetProfile) -> io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(root)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to write target-profile.json into symlink dir {}", root.display()),
        ));
    }
    std::fs::create_dir_all(root)?;
    let path = root.join("target-profile.json");
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to overwrite symlink {}", path.display()),
        ));
    }
    let bytes = serde_json::to_vec_pretty(profile)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    agenttomo_core::store::atomic_write_private_sync(&path, &bytes)
}
