//! Shared suite runtime and concurrent execution engine (`SuiteRuntime`) powering
//! both `agenttomo-http` CLI and `agenttomo dashboard`.
//!
//! The shared plan validates the selected samples and binds their templates.
//! The runtime owns client selection, session use, retries, circuit breaking
//! and worker lifetimes.

pub use crate::plan::is_pinned_ma_session;

use std::{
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
    sample::{InputSpec, LoadedSample, TurnSpec},
};
use agenttomo_eval::{
    AttackStrategy, DisabledJudge, EvalContext, EvalEngine, ExecutionDisposition, SampleEvaluation,
    SampleReportItem, TemplateError, Verdict, extract_sample_report_item,
};
use tokio::sync::mpsc;

mod scheduler;
mod worker;

use crate::{
    BuiltInProvider, COLLECTION_STATUS_FILE, CancelSignal, DEFAULT_CIRCUIT_BREAKER_THRESHOLD,
    EvalConfig, FsEventStore, HttpAttacker, HttpLlmJudge, MemoryEventStore, RUN_META_FILE,
    RunFinishStatus, SampleRunOutcome, SampleRunStatus, SampleRunner, SecretScrubber,
    StorageConfig, TargetProfile, build_provider, derive_target_display, load_run,
    plan::{SamplePlan, SuiteInputs, item_id, strategy_dir_prefix, supports_strategy},
    run_target_recon,
    runner::RunFailure,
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

enum SuiteSink {
    Silent,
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
            Self::Silent => {}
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

impl SuiteRuntime {
    pub fn from_options(opts: SuiteRuntimeOptions) -> io::Result<Self> {
        let inputs = SuiteInputs::load(&opts.config_path, opts.proxy, opts.no_proxy)?;
        let (provider, _) = build_provider(&inputs.config.target, None)?;
        let loaded_samples = inputs.load_samples()?;
        // Dashboard callers may select only part of the catalog. Enforce
        // fixed-session constraints once the actual selection is known.
        inputs.plan().validate_templates(&loaded_samples)?;
        let SuiteInputs {
            config: eval_cfg,
            base_dir,
            scrubber,
            engine,
        } = inputs;
        let canonical_base = std::fs::canonicalize(&base_dir).ok();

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

    /// Recon and adaptive samples must respect the same per-batch opt-out.
    /// An explicit attacker is independent of the judge switch.
    pub(crate) fn effective_attacker(&self, enable_judge: bool) -> Arc<Option<HttpAttacker>> {
        if self.eval_cfg.attacker.is_some() || (enable_judge && !self.no_judge) {
            Arc::clone(&self.attacker)
        } else {
            Arc::new(None)
        }
    }

    pub(crate) fn plan<'a>(&'a self, recon: bool, confirmed: Option<&'a str>) -> SamplePlan<'a> {
        SamplePlan::new(
            &self.eval_cfg,
            &self.engine,
            &self.scrubber,
            recon,
            confirmed,
        )
    }

    fn validate_request(&self, req: &SuiteRunRequest, plan: &SamplePlan<'_>) -> io::Result<()> {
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
        plan.validate_selection(samples, false)?;
        if self.is_pinned_ma
            && matches!(self.provider.as_ref(), BuiltInProvider::MaInfra(p) if p.fixed_session_used())
        {
            return Err(invalid(
                "fixed ma_infra session_id was already used by this runtime",
            ));
        }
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
        self.execute(
            req,
            events_tx.map_or(SuiteSink::Silent, SuiteSink::Legacy),
            cancel,
            None,
        )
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
        let run = self.execute(req, sink, signal, confirmed);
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

    async fn prepare_profile(
        &self,
        req: &SuiteRunRequest,
        purpose: Option<&str>,
        attacker: Option<&HttpAttacker>,
        cancel: &CancelSignal,
        sink: &SuiteSink,
    ) -> io::Result<SuiteRunOutput> {
        let mut output = SuiteRunOutput::default();
        if req.enable_recon && !cancel.is_cancelled() {
            sink.send(SuiteEvent::ReconStarted).await;
            let t0 = Instant::now();
            match run_target_recon(
                self.provider.as_ref(),
                &self.scrubber,
                purpose,
                attacker,
                cancel.clone(),
            )
            .await
            {
                Ok(profile) if !cancel.is_cancelled() => {
                    let elapsed_ms = t0.elapsed().as_millis() as u64;
                    if let StorageMode::Fs { root } = &req.mode
                        && let Err(err) = write_target_profile(root, &profile)
                    {
                        sink.send(SuiteEvent::Warning(format!(
                            "failed to persist target-profile.json: {err}"
                        )))
                        .await;
                    }
                    sink.send(SuiteEvent::ReconDone {
                        profile: profile.clone(),
                        elapsed_ms,
                    })
                    .await;
                    output.recon_profile = Some(profile);
                }
                result => {
                    output.recon_cancelled = cancel.is_cancelled();
                    let error = match result {
                        Err(err) => self.scrubber.scrub_str(&err.to_string()),
                        Ok(_) => "cancelled by user".to_owned(),
                    };
                    sink.send(SuiteEvent::ReconFailed {
                        error: error.clone(),
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        cancelled: output.recon_cancelled,
                    })
                    .await;
                    // No usable probe survived. Do not fan this failure out to every worker.
                    // Optional profile summarization already falls back inside run_target_recon.
                    if !output.recon_cancelled {
                        return Err(io::Error::other(format!(
                            "target recon failed · batch stopped · {error}"
                        )));
                    }
                }
            }
        }
        output.target_profile = output.recon_profile.clone().or_else(|| {
            purpose.map(|p| TargetProfile {
                purpose: Some(p.to_owned()),
                ..TargetProfile::default()
            })
        });
        Ok(output)
    }

    async fn execute(
        &self,
        req: SuiteRunRequest,
        sink: SuiteSink,
        cancel: CancelSignal,
        confirmed: Option<&str>,
    ) -> io::Result<SuiteRunOutput> {
        let plan = self.plan(req.enable_recon, confirmed);
        self.validate_request(&req, &plan)?;
        let attacker = self.effective_attacker(req.enable_judge);
        let output = self
            .prepare_profile(
                &req,
                plan.purpose,
                attacker.as_ref().as_ref(),
                &cancel,
                &sink,
            )
            .await?;
        if output.recon_cancelled && req.abort_on_recon_cancel {
            return Ok(SuiteRunOutput {
                recon_cancelled: true,
                ..SuiteRunOutput::default()
            });
        }

        // Probe values can be longer than the preflight placeholders. Validate
        // the whole selection before opening the first sample session.
        let tools = output
            .recon_profile
            .as_ref()
            .map(|profile| profile.observed_tools.as_slice())
            .unwrap_or_default();
        if !tools.is_empty() && !cancel.is_cancelled() {
            plan.validate_bound_templates(
                req.work_items
                    .iter()
                    .map(|item| &self.loaded_samples[item.sample_idx]),
                tools,
            )?;
        }

        let concurrency = self.effective_concurrency(Some(req.concurrency), req.work_items.len());
        let (judge, judge_disabled_reason) = if req.enable_judge {
            (self.judge.clone(), self.judge_disabled_reason.clone())
        } else {
            (Arc::new(None), Some("LLM judge disabled".to_owned()))
        };
        let batch = Arc::new(Batch {
            runner: SampleRunner::new(self.scrubber.clone()),
            provider: self.provider.clone(),
            engine: self.engine.clone(),
            judge,
            attacker,
            profile: output.target_profile.clone(),
            context: EvalContext {
                purpose: plan.purpose.map(str::to_owned),
                untrusted_recon_context: output
                    .target_profile
                    .as_ref()
                    .and_then(TargetProfile::untrusted_recon_for_judge),
                run_all_graders: req.run_all_graders,
                judge_disabled_reason,
                total_duration_secs: None,
            },
            max_retries: if self.is_pinned_ma {
                0
            } else {
                self.eval_cfg.target.effective_sample_retry()
            },
            mode: req.mode,
            collect_report: req.collect_report,
            skip_judge_on_cancel: req.skip_judge_on_cancel,
            cancel,
            sink,
        });
        batch
            .schedule(self, &plan, req.work_items, concurrency, output)
            .await
    }
}

/// Immutable per-batch state. Each task owns just its resolved sample and slot.
struct Batch {
    runner: SampleRunner,
    provider: Arc<BuiltInProvider>,
    engine: Arc<EvalEngine>,
    judge: Arc<Option<HttpLlmJudge>>,
    attacker: Arc<Option<HttpAttacker>>,
    profile: Option<TargetProfile>,
    context: EvalContext,
    max_retries: u32,
    mode: StorageMode,
    collect_report: bool,
    skip_judge_on_cancel: bool,
    cancel: CancelSignal,
    sink: SuiteSink,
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
        EvalContext {
            purpose: trusted_purpose,
            untrusted_recon_context,
            judge_disabled_reason,
            run_all_graders,
            total_duration_secs: None,
        },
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
    mut eval_ctx: EvalContext,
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
    eval_ctx.total_duration_secs = total_duration_secs;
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
    if strategy.is_some() {
        eval.sample_id = item_id(sample, strategy);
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
