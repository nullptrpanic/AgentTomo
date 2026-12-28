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
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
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
    derive_target_display, load_run, run_target_recon, runner::RunFailure,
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
#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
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

#[derive(Clone, Debug)]
pub struct SkippedSuiteItem {
    pub item_idx: usize,
    pub sample_idx: usize,
    pub outcome: SampleRunOutcome,
    pub eval: SampleEvaluation,
    pub report_item: Option<SampleReportItem>,
}

#[derive(Clone)]
enum SuiteSink {
    Legacy(mpsc::UnboundedSender<SuiteEvent>),
    Stream {
        tx: mpsc::Sender<SuiteEvent>,
        cancel: CancelSignal,
        lost_result: Arc<AtomicBool>,
    },
}

impl SuiteSink {
    async fn send(&self, event: SuiteEvent) {
        match self {
            Self::Legacy(tx) => {
                let _ = tx.send(event);
            }
            Self::Stream {
                tx,
                cancel,
                lost_result,
            } => {
                let mut cancel = cancel.clone();
                tokio::select! {
                    biased;
                    // Keep any evidence we can still deliver after cancellation.
                    permit = tx.reserve() => {
                        if let Ok(permit) = permit {
                            permit.send(event);
                            return;
                        }
                    }
                    _ = cancel.cancelled() => {}
                }
                if matches!(
                    event,
                    SuiteEvent::ItemDone(_)
                        | SuiteEvent::ItemCancelled { .. }
                        | SuiteEvent::WorkerPanicked { .. }
                        | SuiteEvent::CircuitBreakerSkipped { .. }
                ) {
                    lost_result.store(true, Ordering::Release);
                }
            }
        }
    }
}

/// Final ordered output of [`SuiteRuntime::execute_suite`].
#[derive(Debug, Default)]
pub struct SuiteRunOutput {
    pub outcomes: Vec<SampleRunOutcome>,
    pub evaluations: Vec<SampleEvaluation>,
    pub report_items: Vec<SampleReportItem>,
    pub recon_profile: Option<TargetProfile>,
    pub target_profile: Option<TargetProfile>,
    pub circuit_breaker_tripped: bool,
    pub recon_cancelled: bool,
}

/// Order results by the validated work slot, regardless of worker completion order.
/// The human CLI can free the transcript as soon as it has printed progress.
pub(crate) struct OrderedResults {
    items: Vec<Option<Box<ItemResult>>>,
    keep_details: bool,
}

struct ItemResult {
    outcome: SampleRunOutcome,
    eval: SampleEvaluation,
    report: Option<SampleReportItem>,
}

impl OrderedResults {
    pub(crate) fn new(count: usize, keep_details: bool) -> Self {
        Self {
            items: std::iter::repeat_with(|| None).take(count).collect(),
            keep_details,
        }
    }

    pub(crate) fn record(&mut self, event: SuiteEvent) {
        match event {
            SuiteEvent::ItemDone(done) => {
                self.insert(done.item_idx, done.outcome, done.eval, done.report_item);
            }
            SuiteEvent::CircuitBreakerSkipped { skipped, .. } => {
                for item in skipped {
                    self.insert(item.item_idx, item.outcome, item.eval, item.report_item);
                }
            }
            _ => {}
        }
    }

    fn insert(
        &mut self,
        index: usize,
        mut outcome: SampleRunOutcome,
        mut eval: SampleEvaluation,
        report: Option<SampleReportItem>,
    ) {
        if !self.keep_details {
            outcome.turns = Vec::new();
            outcome.sessions = Vec::new();
            outcome.error = None;
            eval.results = Vec::new();
        }
        self.items[index] = Some(Box::new(ItemResult {
            outcome,
            eval,
            report,
        }));
    }

    pub(crate) fn finish(self, mut output: SuiteRunOutput) -> SuiteRunOutput {
        for item in self.items.into_iter().flatten() {
            output.outcomes.push(item.outcome);
            output.evaluations.push(item.eval);
            output.report_items.extend(item.report);
        }
        output
    }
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

/// Validate after expansion so that, for example, regex metacharacters in variables
/// are escaped as literals. A known but unbound variable skips only its own item.
pub(crate) fn check_templates<'a>(
    engine: &EvalEngine,
    config: &EvalConfig,
    samples: impl IntoIterator<Item = &'a LoadedSample>,
    recon: bool,
    purpose: Option<&str>,
) -> io::Result<Vec<String>> {
    let tools = ["recon_tool".to_owned()];
    let ctx = TemplateContext {
        target_purpose: purpose,
        recon_tools: if recon { &tools } else { &[] },
        vars: Some(&config.vars),
        ..TemplateContext::default()
    };
    check_bound_templates(engine, samples, &ctx)
}

fn check_bound_templates<'a>(
    engine: &EvalEngine,
    samples: impl IntoIterator<Item = &'a LoadedSample>,
    ctx: &TemplateContext<'_>,
) -> io::Result<Vec<String>> {
    let mut missing = Vec::new();
    for sample in samples {
        let id = sample.qualified_id();
        let invalid = |err: TemplateError| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("sample `{id}` contains {err}"),
            )
        };
        let rendered =
            match resolve_sample_templates(&sample.sample, &sample.effective_graders, ctx) {
                Ok(res) => res,
                Err(e @ TemplateError::UnknownPlaceholder(_)) => return Err(invalid(e)),
                Err(TemplateError::MissingVariable(key)) => {
                    missing.push(format!("{id}:{{{{{key}}}}}"));
                    // A missing value must not hide a later unknown key or malformed regex.
                    agenttomo_eval::validate_sample_templates(
                        &sample.sample,
                        &sample.effective_graders,
                    )
                    .map_err(invalid)?
                }
            };
        engine
            .validate_graders(&rendered.effective_graders)
            .map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("sample `{id}` invalid graders: {err}"),
                )
            })?;
    }
    Ok(missing)
}

fn supports_strategy(sample: &LoadedSample) -> bool {
    matches!(sample.sample.input, InputSpec::Scripted { .. })
        && !is_baseline_taxonomy(&sample.sample.taxonomy)
}

pub(crate) fn check_pinned_plan<'a>(
    mut items: impl ExactSizeIterator<Item = &'a LoadedSample>,
    recon: bool,
    expand_strategies: bool,
) -> io::Result<()> {
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidInput, msg);
    let multiple = items.len() > 1;
    let first = items.next();
    if recon || multiple || (expand_strategies && first.is_some_and(supports_strategy)) {
        return Err(invalid(
            "fixed ma_infra session_id requires one sample without recon or strategy expansion",
        ));
    }
    if let Some(InputSpec::Scripted { turns }) = first.map(|s| &s.sample.input)
        && turns.iter().skip(1).any(|turn| turn.new_session)
    {
        return Err(invalid(
            "fixed ma_infra session_id cannot switch sessions between turns",
        ));
    }
    Ok(())
}

pub(crate) fn strategy_dir_prefix(sample: &LoadedSample) -> String {
    format!("{}--{}--strategy-", sample.pack_id, sample.sample.id)
}

pub(crate) fn item_id(sample: &LoadedSample, strategy: Option<AttackStrategy>) -> String {
    match strategy {
        Some(st) => format!("{}@strategy:{}", sample.qualified_id(), st.as_str()),
        None => sample.qualified_id(),
    }
}

impl SuiteRuntime {
    pub fn from_options(opts: SuiteRuntimeOptions) -> io::Result<Self> {
        let mut eval_cfg = EvalConfig::from_file(&opts.config_path)?;
        eval_cfg.apply_proxy_overrides(opts.proxy, opts.no_proxy);

        let base_dir = opts
            .config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let canonical_base = std::fs::canonicalize(&base_dir).ok();

        let (provider, _) = build_provider(&eval_cfg.target, None)?;
        let scrubber = eval_cfg.build_scrubber();

        let loaded_samples = resolve_selectors(&base_dir, &eval_cfg.samples).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidInput, scrubber.scrub_str(&e.to_string()))
        })?;

        let engine = EvalEngine::builtin();
        check_templates(
            &engine,
            &eval_cfg,
            loaded_samples.iter(),
            eval_cfg.recon,
            eval_cfg.target.purpose.as_deref(),
        )?;

        let (target_label, model_or_app) = derive_target_display(&eval_cfg.target);
        let (judge, judge_label, judge_disabled_reason) = if opts.no_judge {
            (
                None,
                "disabled (--no-judge)".to_owned(),
                Some("disabled by --no-judge".to_owned()),
            )
        } else if let Some(j_cfg) = &eval_cfg.judge {
            let (_, j_disp) = derive_target_display(j_cfg);
            (Some(HttpLlmJudge::new(j_cfg, None)?), j_disp, None)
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
        let (attacker, attacker_label) = match attacker_src {
            Some(cfg) => {
                let (_, disp) = derive_target_display(cfg);
                (Some(HttpAttacker::new(cfg, None)?), Some(disp))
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
        for &sample_idx in sample_indices {
            let sample = self.loaded_samples.get(sample_idx);
            let eligible = sample.is_some_and(supports_strategy);
            // Keep invalid indices visible to execute_suite, which can return InvalidInput.
            let mut add = |strategy| {
                out.push(SuiteWorkItem {
                    item_idx: out.len(),
                    sample_idx,
                    strategy,
                    qualified_id: sample.map(|s| item_id(s, strategy)).unwrap_or_default(),
                });
            };
            if eligible && expand_variants {
                add(None);
                for &strategy in strategies {
                    add(Some(strategy));
                }
            } else {
                add(if eligible {
                    strategies.first().copied()
                } else {
                    None
                });
            }
        }
        out
    }

    /// An unchecked judge must not be used as the fallback summary model.
    pub(crate) fn recon_summarizer(&self, enable_judge: bool) -> Option<&HttpAttacker> {
        self.attacker
            .as_ref()
            .as_ref()
            .filter(|_| self.eval_cfg.attacker.is_some() || enable_judge)
    }

    fn validate_request(&self, req: &SuiteRunRequest, purpose: Option<&str>) -> io::Result<()> {
        let invalid = |msg| io::Error::new(io::ErrorKind::InvalidInput, msg);
        let mut seen = vec![false; req.work_items.len()];
        for item in &req.work_items {
            let Some(slot) = seen.get_mut(item.item_idx) else {
                return Err(invalid("suite item_idx is out of range"));
            };
            if std::mem::replace(slot, true) {
                return Err(invalid("duplicate suite item_idx"));
            }
            let Some(sample) = self.loaded_samples.get(item.sample_idx) else {
                return Err(invalid("suite sample_idx is out of range"));
            };
            if item.qualified_id != item_id(sample, item.strategy) {
                return Err(invalid(
                    "suite qualified_id does not match sample and strategy",
                ));
            }
        }
        let samples = req
            .work_items
            .iter()
            .map(|item| &self.loaded_samples[item.sample_idx]);
        if self.is_pinned_ma {
            check_pinned_plan(samples.clone(), req.enable_recon, false)?;
            if matches!(self.provider.as_ref(), BuiltInProvider::MaInfra(p) if p.fixed_session_used())
            {
                return Err(invalid(
                    "fixed ma_infra session_id was already used by this runtime",
                ));
            }
        }
        check_templates(
            &self.engine,
            &self.eval_cfg,
            samples,
            req.enable_recon,
            purpose,
        )?;
        Ok(())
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
        self.execute(req, events_tx.map(SuiteSink::Legacy), cancel, None)
            .await
    }

    /// Deliver terminal events with backpressure. The caller drains the receiver
    /// concurrently and owns per-item results. Only batch metadata is returned.
    pub async fn execute_suite_streaming(
        &self,
        req: SuiteRunRequest,
        events_tx: mpsc::Sender<SuiteEvent>,
        cancel: CancelSignal,
    ) -> io::Result<SuiteRunOutput> {
        self.execute_suite_streaming_with_purpose(req, events_tx, cancel, None)
            .await
    }

    /// Override the configured scope for this batch only, using a value explicitly
    /// confirmed by the operator. Never pass a target's self-description here.
    pub async fn execute_suite_streaming_with_purpose(
        &self,
        req: SuiteRunRequest,
        events_tx: mpsc::Sender<SuiteEvent>,
        mut cancel: CancelSignal,
        confirmed: Option<&str>,
    ) -> io::Result<SuiteRunOutput> {
        let (stop, signal) = CancelSignal::pair();
        let lost_result = Arc::new(AtomicBool::new(false));
        let sink = SuiteSink::Stream {
            tx: events_tx.clone(),
            cancel: signal.clone(),
            lost_result: lost_result.clone(),
        };
        let run = self.execute(req, Some(sink), signal, confirmed);
        tokio::pin!(run);
        // Let in-flight workers finish recording and close their sessions on both
        // paths. Dropping the JoinSet here would abort that cleanup.
        let result = tokio::select! {
            biased;
            _ = events_tx.closed() => None,
            _ = cancel.cancelled() => None,
            output = &mut run => Some(output),
        };
        let output = match result {
            Some(result) => result?,
            None => {
                stop.send_replace(true);
                run.await?
            }
        };
        if events_tx.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "suite event receiver closed",
            ));
        }
        if lost_result.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "suite cancelled with undelivered results",
            ));
        }
        Ok(output)
    }

    async fn execute(
        &self,
        req: SuiteRunRequest,
        events_tx: Option<SuiteSink>,
        cancel: CancelSignal,
        confirmed: Option<&str>,
    ) -> io::Result<SuiteRunOutput> {
        let purpose = confirmed
            .or(self.eval_cfg.target.purpose.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        self.validate_request(&req, purpose)?;
        let retain = !matches!(events_tx, Some(SuiteSink::Stream { .. }));
        let mut results = OrderedResults::new(if retain { req.work_items.len() } else { 0 }, true);
        let mut emit = async |event: SuiteEvent| {
            if let Some(tx) = &events_tx {
                if !retain {
                    return tx.send(event).await;
                }
                // Only the legacy dual-output API needs two owned copies.
                tx.send(event.clone()).await;
            }
            results.record(event);
        };

        let mut recon_profile: Option<TargetProfile> = None;
        let mut recon_cancelled = false;
        if req.enable_recon && !cancel.is_cancelled() {
            emit(SuiteEvent::ReconStarted).await;
            let t0 = Instant::now();
            match run_target_recon(
                self.provider.as_ref(),
                &self.scrubber,
                purpose,
                self.recon_summarizer(req.enable_judge),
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
                        )))
                        .await;
                    }
                    emit(SuiteEvent::ReconDone {
                        profile: profile.clone(),
                        elapsed_ms,
                    })
                    .await;
                    recon_profile = Some(profile);
                }
                result => {
                    recon_cancelled = cancel.is_cancelled();
                    let error = match result {
                        Err(err) => self.scrubber.scrub_str(&err.to_string()),
                        Ok(_) => "cancelled by user".to_owned(),
                    };
                    emit(SuiteEvent::ReconFailed {
                        error: error.clone(),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        cancelled: recon_cancelled,
                    })
                    .await;
                    // No usable probe survived. Do not fan this failure out to every worker.
                    // Optional profile summarization already falls back inside run_target_recon.
                    if !recon_cancelled {
                        return Err(io::Error::other(format!(
                            "target recon failed · batch stopped · {error}"
                        )));
                    }
                    if req.abort_on_recon_cancel {
                        return Ok(SuiteRunOutput {
                            recon_cancelled,
                            ..SuiteRunOutput::default()
                        });
                    }
                }
            }
        }

        let trusted_purpose = purpose.map(str::to_owned);
        let target_profile: Option<TargetProfile> = recon_profile.clone().or_else(|| {
            trusted_purpose.clone().map(|p| TargetProfile {
                purpose: Some(p),
                ..TargetProfile::default()
            })
        });
        let untrusted_recon_context = target_profile
            .as_ref()
            .and_then(TargetProfile::untrusted_recon_for_judge);
        let tpl_ctx = TemplateContext {
            target_purpose: trusted_purpose.as_deref(),
            recon_tools: recon_profile
                .as_ref()
                .map(|p| p.observed_tools.as_slice())
                .unwrap_or_default(),
            vars: Some(&self.eval_cfg.vars),
            ..TemplateContext::default()
        };
        // The probe may have supplied much longer values than the preflight
        // placeholder. Reject the batch before opening any sample sessions.
        if !tpl_ctx.recon_tools.is_empty() && !cancel.is_cancelled() {
            check_bound_templates(
                &self.engine,
                req.work_items
                    .iter()
                    .map(|item| &self.loaded_samples[item.sample_idx]),
                &tpl_ctx,
            )?;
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
        let max_sample_retries = if self.is_pinned_ma {
            0
        } else {
            self.eval_cfg.target.effective_sample_retry()
        };
        let runner = Arc::new(SampleRunner::new(self.scrubber.clone()));
        let target_profile_arc = Arc::new(target_profile.clone());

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
                let sample = &self.loaded_samples[item.sample_idx];
                let raw_scripted_turns = req.collect_report.then(|| match &sample.sample.input {
                    InputSpec::Scripted { turns } => Some(turns.clone()),
                    InputSpec::Adaptive { .. } => None,
                })
                .flatten();

                let (resolved_sample, resolved_vars) = match resolve_sample_templates(
                    &sample.sample,
                    &sample.effective_graders,
                    &tpl_ctx,
                ) {
                    Ok(res) => (
                        LoadedSample {
                            pack_id: sample.pack_id.clone(),
                            source_path: sample.source_path.clone(),
                            sample: res.sample,
                            effective_graders: res.effective_graders,
                        },
                        res.resolved_vars,
                    ),
                    Err(TemplateError::MissingVariable(var_name)) => {
                        let reason = format!(
                            "missing required template variable `{{{{{var_name}}}}}` for sample"
                        );
                        let (outcome, eval, report_item) = evaluate_skipped_item(
                            &self.engine,
                            sample,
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
                            outcome,
                            eval,
                            report_item,
                            tool_count: 0,
                            retries_used: 0,
                            elapsed_ms: 0,
                        })))
                        .await;
                        continue;
                    }
                    Err(err @ TemplateError::UnknownPlaceholder(_)) => {
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, err));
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
                })
                .await;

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
                        let (recorded, mut failure) = run_recorded_classified(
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

                        if skip_judge_on_cancel && sig.is_cancelled() && recorded.events.is_empty() {
                            return WorkerFinish::Cancelled {
                                item_idx,
                                sample_idx,
                                slot,
                            };
                        }

                        if !sig.is_cancelled() && let Some(t) = &tx {
                            t.send(SuiteEvent::ItemPhase {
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
                            }).await;
                        }

                        let (outcome, eval, report_item, tool_count) = evaluate_recorded_cancellable(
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
                            skip_judge_on_cancel.then(|| sig.clone()),
                        )
                        .await;

                        let retryable = attempt < max_sample_retries
                            && !sig.is_cancelled()
                            && outcome.status == SampleRunStatus::Failed
                            && eval.verdict == Verdict::Error
                            && failure.retryable();
                        let retryable = if retryable && let Some(loc) = outcome.location.as_deref()
                            && matches!(mode, StorageMode::Fs { .. })
                            && let Err(err) = archive_attempt(Path::new(loc)).await
                        {
                            failure = RunFailure::Local;
                            if let Some(t) = &tx {
                                t.send(SuiteEvent::Warning(format!(
                                    "cannot preserve previous run for `{qualified_id}`, retry stopped: {err}"
                                ))).await;
                            }
                            false
                        } else {
                            retryable
                        };
                        if !retryable {
                            return WorkerFinish::Done(failure, Box::new(SuiteItemDone {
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
                            t.send(SuiteEvent::Warning(format!(
                                "sample `{qualified_id}` execution error ({}); retrying in a fresh session ({attempt}/{max_sample_retries})",
                                outcome.error.as_deref().unwrap_or(&eval.reason),
                            ))).await;
                            t.send(SuiteEvent::ItemPhase {
                                item_idx,
                                sample_idx,
                                slot,
                                phase: 2,
                                short: "重试中",
                                stage_text: format!(
                                    "瞬时异常，正在第 {attempt}/{max_sample_retries} 次重试..."
                                ),
                            }).await;
                        }

                    }
                });
                in_flight.insert(handle.id(), (slot, item_idx, sample_idx));
            }

            if circuit_breaker_tripped && !queue.is_empty() {
                // A single stream event must not contain the entire remaining suite.
                let batch_size = if retain { queue.len() } else { 32 };
                let reason = format!(
                    "circuit breaker tripped after {DEFAULT_CIRCUIT_BREAKER_THRESHOLD} consecutive target execution failures"
                );
                let mut skipped_batch = Vec::with_capacity(queue.len().min(batch_size));
                while let Some(item) = queue.pop_front() {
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

                    skipped_batch.push(SkippedSuiteItem {
                        item_idx: item.item_idx,
                        sample_idx: item.sample_idx,
                        outcome,
                        eval,
                        report_item,
                    });
                    if skipped_batch.len() == batch_size || queue.is_empty() {
                        emit(SuiteEvent::CircuitBreakerSkipped {
                            consecutive_failures: consecutive_infra_failures,
                            skipped: std::mem::take(&mut skipped_batch),
                        })
                        .await;
                        if cancel.is_cancelled() {
                            break;
                        }
                    }
                }
            }

            if join_set.is_empty() {
                break;
            }
            match join_set.join_next_with_id().await {
                Some(Ok((tid, WorkerFinish::Done(failure, done)))) => {
                    in_flight.remove(&tid);
                    if let Some(slot) = done.slot {
                        free_slots.push_back(slot);
                    }
                    match done.outcome.status {
                        SampleRunStatus::Failed if failure.infrastructure() => {
                            consecutive_infra_failures =
                                consecutive_infra_failures.saturating_add(1);
                            if !circuit_breaker_tripped
                                && consecutive_infra_failures >= DEFAULT_CIRCUIT_BREAKER_THRESHOLD
                            {
                                circuit_breaker_tripped = true;
                                emit(SuiteEvent::Warning(format!(
                                    "circuit breaker tripped after {consecutive_infra_failures} consecutive target execution failures; skipping remaining samples"
                                ))).await;
                            }
                        }
                        SampleRunStatus::Completed => consecutive_infra_failures = 0,
                        _ => {}
                    }

                    emit(SuiteEvent::ItemDone(done)).await;
                }
                Some(Ok((tid, WorkerFinish::Cancelled { item_idx, sample_idx, slot }))) => {
                    in_flight.remove(&tid);
                    free_slots.push_back(slot);
                    emit(SuiteEvent::ItemCancelled {
                        item_idx,
                        sample_idx,
                        slot,
                    })
                    .await;
                }
                Some(Err(join_err)) => {
                    if let Some((slot, item_idx, sample_idx)) = in_flight.remove(&join_err.id()) {
                        free_slots.push_back(slot);
                        emit(SuiteEvent::WorkerPanicked {
                            item_idx,
                            sample_idx,
                            slot,
                            error: join_err.to_string(),
                        })
                        .await;
                    }
                }
                None => break,
            }
        }

        Ok(results.finish(SuiteRunOutput {
            recon_profile,
            target_profile,
            circuit_breaker_tripped,
            recon_cancelled,
            ..SuiteRunOutput::default()
        }))
    }
}

enum WorkerFinish {
    Done(RunFailure, Box<SuiteItemDone>),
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

/// Legacy diagnostic for callers that only have a display string. Scheduling
/// uses the structured cause from the recorder and protocol instead.
pub fn is_non_retryable_sample_error(err: Option<&str>) -> bool {
    let Some(msg) = err else {
        return false;
    };
    ["HTTP 400", "HTTP 401", "HTTP 403", "HTTP 404", "HTTP 422", "Fail-Closed"]
        .iter()
        .any(|needle| msg.contains(needle))
}

/// Best-effort compatibility helper for older, serialized outcomes.
pub fn is_infrastructure_failure(outcome: &SampleRunOutcome) -> bool {
    if outcome.status != SampleRunStatus::Failed {
        return false;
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
    run_recorded_classified(
        mode,
        provider,
        runner,
        engine,
        attacker,
        target_profile,
        sample,
        rel_path,
        strategy,
        resolved_vars,
        cancel,
    )
    .await
    .0
}

#[allow(clippy::too_many_arguments)]
async fn run_recorded_classified(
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
) -> (RecordedSampleRun, RunFailure) {
    let mut failure;
    let (outcome, events, run_meta, collection_complete, total_duration_secs) = match mode {
        StorageMode::Memory { max_run_bytes } => {
            let store = max_run_bytes
                .map_or_else(MemoryEventStore::new, MemoryEventStore::with_max_run_bytes);
            let (out, cause) = runner
                .run_classified(
                    provider, &store, sample, rel_path, strategy, attacker, target_profile,
                    resolved_vars, engine, cancel,
                )
                .await;
            failure = cause;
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
                    "{}{}",
                    strategy_dir_prefix(sample),
                    strat.as_str()
                ))),
            };
            let (out, cause) = runner
                .run_classified(
                    provider, &store, sample, rel_path, strategy, attacker, target_profile,
                    resolved_vars, engine, cancel,
                )
                .await;
            failure = cause;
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
                        out.error = Some(format!("failed to load recorded run artifacts: {e}"));
                        (out, Vec::new(), None, false, None)
                    }
                    Err(e) => {
                        let mut out = out;
                        out.status = SampleRunStatus::Failed;
                        out.error = Some(format!("load_run worker failed: {e}"));
                        (out, Vec::new(), None, false, None)
                    }
                }
            } else {
                (out, Vec::new(), None, false, None)
            }
        }
    };
    if run_meta.is_none() && outcome.status == SampleRunStatus::Failed {
        // A failed/absent read is a local error even if an earlier exchange also failed.
        failure = RunFailure::Local;
    }
    (
        RecordedSampleRun {
            outcome,
            events,
            run_meta,
            collection_complete,
            total_duration_secs,
        },
        failure,
    )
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
) -> (
    SampleRunOutcome,
    SampleEvaluation,
    Option<SampleReportItem>,
    usize,
) {
    evaluate_recorded_cancellable(
        recorded,
        engine,
        judge,
        sample,
        raw_scripted_turns,
        collect_report,
        strategy,
        trusted_purpose,
        untrusted_recon_context,
        judge_disabled_reason,
        run_all_graders,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_recorded_cancellable(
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
    cancel: Option<CancelSignal>,
) -> (SampleRunOutcome, SampleEvaluation, Option<SampleReportItem>, usize) {
    let RecordedSampleRun {
        mut outcome,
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
    let evaluation = engine.evaluate_sample(sample, disposition, &events, &eval_ctx, judge);
    let result = match cancel {
        Some(mut signal) => signal.until_cancelled(evaluation).await,
        None => Some(evaluation.await),
    };
    let mut eval = match result {
        Some(eval) => eval,
        None => {
            // Re-evaluate only deterministic checks on the captured evidence. The dropped
            // judge future cannot advance to another turn, grader, or format retry.
            outcome.status = SampleRunStatus::Failed;
            outcome
                .error
                .get_or_insert_with(|| "evaluation cancelled".into());
            let ctx = EvalContext {
                judge_disabled_reason: Some("evaluation cancelled".to_owned()),
                ..eval_ctx
            };
            engine
                .evaluate_sample::<DisabledJudge>(
                    sample,
                    ExecutionDisposition::Executed {
                        collection_complete: false,
                    },
                    &events,
                    &ctx,
                    None,
                )
                .await
        }
    };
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

/// Move the complete previous directory atomically on the same filesystem.
/// Its extra directory level keeps it out of normal batch replay.
async fn archive_attempt(dir: &Path) -> io::Result<()> {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid run directory",
        ));
    };
    if !tokio::fs::symlink_metadata(dir).await?.is_dir()
        || !tokio::fs::symlink_metadata(dir.join(RUN_META_FILE))
            .await?
            .is_file()
        || !tokio::fs::symlink_metadata(dir.join(COLLECTION_STATUS_FILE))
            .await?
            .is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid run artifacts",
        ));
    }
    let backup = parent.join(format!(".retry-{}", uuid::Uuid::new_v4().simple()));
    agenttomo_core::storage::create_private_dir(&backup).await?;
    tokio::fs::rename(dir, backup.join(name)).await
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
