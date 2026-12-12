//! HTTP-backed [`DashboardBackend`] reusing `agenttomo-http` execution/preflight
//! primitives and `agenttomo-eval` scoring + HTML fragment rendering.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use agenttomo_core::{
    fact::{now_unix_ms, now_unix_secs},
    observer::MemoryToolTracker,
    proxy::outbound::Proxy,
    sample::{InputSpec, LoadedSample, Severity, TurnSpec, resolve_selectors},
    session::new_task_id,
    trajectory::{Scope, Usage},
};
use agenttomo_eval::{
    AttackStrategy, DisabledJudge, EvalContext, EvalEngine, ExecutionDisposition, ReportMetaInput,
    SampleReportItem, TemplateContext, TemplateError, TurnReportItem, Verdict,
    build_single_agent_report, extract_sample_report_item, extract_turn_reports,
    render_sample_body_html, render_single_agent_html, render_turn_timeline_html,
    report::{
        DisplayText, TraceItem, VerdictCounts, compute_latency_summary, compute_weighted_score,
        is_baseline_taxonomy, sample_verdict_score,
    },
    resolve_sample_templates,
};
use agenttomo_http::{
    BuiltInProvider, BuiltInSession, CancelSignal, DEFAULT_CIRCUIT_BREAKER_THRESHOLD, EvalConfig,
    HttpAttacker, HttpLlmJudge, HttpSession, SampleRunStatus, SampleRunner, SecretScrubber,
    StorageConfig, TargetProfile, TargetProvider, build_core_turn_events, build_provider,
    build_task_finished_event, build_task_started_event,
    cli::{
        PreflightReport, StorageMode, evaluate_recorded_sample, is_infrastructure_failure,
        is_non_retryable_sample_error, is_pinned_ma_session, run_preflight, run_sample_recorded,
    },
    config::apply_proxy_override,
    derive_target_display, format_utc_display, format_utc_filename_stamp,
    profile_to_report_profile, run_target_recon, sanitize_filename_slug,
};
use tokio::{
    sync::{Mutex, MutexGuard, broadcast, watch},
    task::{Id as TaskId, JoinSet},
};
use uuid::Uuid;

use super::{
    BatchSnapshot, ChatSendRequest, ChatSnapshot, CheckRequest, DashboardBackend, DashboardEvent,
    DashboardStateSnapshot, LiveKpiSummary, ReconView, RunSamplesRequest, SampleEntryView,
    SampleLiveStatus, TargetSummary, WorkerLaneView,
};

const MAX_CHAT_PROMPT_BYTES: usize = 64 * 1024;
const MAX_DASHBOARD_CONCURRENCY: usize = 16;
const CHAT_TIMELINE_DOM_PREFIX: usize = 100_000;

struct InnerState {
    state_rev: u64,
    chat_rev: u64,
    chat_turns_html: String,
    chat_session_id: String,
    chat_needs_new_session: bool,
    chat_running: bool,
    chat_in_flight_prompt: Option<String>,
    chat_in_flight_started_at_ms: Option<u64>,
    chat_cancel_tx: Option<watch::Sender<bool>>,
    chat_turns: Vec<TurnReportItem>,

    batch_running: bool,
    batch_aborted: bool,
    batch_label: String,
    batch_concurrency: usize,
    batch_total: usize,
    batch_completed: usize,
    batch_started_at_ms: Option<u64>,
    batch_finished_at_ms: Option<u64>,
    batch_cancel_tx: Option<watch::Sender<bool>>,
    circuit_breaker_tripped: bool,
    recon: ReconView,
    lanes: Vec<WorkerLaneView>,
    target_profile: TargetProfile,

    samples: Vec<SampleEntryView>,
    report_items: Vec<Option<SampleReportItem>>,
    last_check: Option<PreflightReport>,
}

#[derive(Clone, Debug)]
pub struct HttpBackendOptions {
    pub config_path: PathBuf,
    pub no_judge: bool,
    pub proxy: Option<Proxy>,
    pub no_proxy: bool,
}

#[derive(Clone)]
pub struct HttpBackend {
    inner: Arc<HttpBackendCore>,
}

struct HttpBackendCore {
    config_path: PathBuf,
    no_judge: bool,
    is_pinned_ma: bool,
    max_run_bytes: Option<usize>,
    eval_cfg: EvalConfig,
    loaded_samples: Vec<LoadedSample>,
    sample_index: HashMap<String, usize>,
    target_summary: TargetSummary,
    provider: Arc<BuiltInProvider>,
    scrubber: SecretScrubber,
    judge: Arc<Option<HttpLlmJudge>>,
    judge_disabled_reason: Option<String>,
    attacker: Arc<Option<HttpAttacker>>,
    engine: Arc<EvalEngine>,
    proxy: Option<Proxy>,
    no_proxy: bool,
    chat_session: Mutex<Option<BuiltInSession>>,
    state: Mutex<InnerState>,
    events_tx: broadcast::Sender<DashboardEvent>,
}

impl HttpBackend {
    pub fn from_options(opts: HttpBackendOptions) -> io::Result<Self> {
        let mut eval_cfg = EvalConfig::from_file(&opts.config_path)?;
        apply_proxy_override(&mut eval_cfg.target, opts.proxy.clone(), opts.no_proxy);

        let base_dir = opts
            .config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let loaded_samples = resolve_selectors(base_dir, &eval_cfg.samples)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

        let engine = EvalEngine::builtin();
        for s in &loaded_samples {
            engine.validate_graders(&s.effective_graders)?;
        }

        let (provider, target_scrubber) = build_provider(&eval_cfg.target, None)?;
        let (target_label, model_or_app) = derive_target_display(&eval_cfg.target);

        let mut all_scrubbers = vec![target_scrubber];
        if let Some(j) = &eval_cfg.judge {
            all_scrubbers.push(j.build_scrubber());
        }
        if let Some(a) = &eval_cfg.attacker {
            all_scrubbers.push(a.build_scrubber());
        }
        let scrubber = SecretScrubber::merge_all(all_scrubbers);

        let (judge, judge_label, judge_disabled_reason) = if opts.no_judge {
            (
                None,
                "disabled (--no-judge)".to_owned(),
                Some("LLM judge disabled by --no-judge".to_owned()),
            )
        } else if let Some(mut j_cfg) = eval_cfg.judge.clone() {
            apply_proxy_override(&mut j_cfg, opts.proxy.clone(), opts.no_proxy);
            let (_, j_disp) = derive_target_display(&j_cfg);
            (Some(HttpLlmJudge::new(&j_cfg, None)?), j_disp, None)
        } else {
            (
                None,
                "not configured".to_owned(),
                Some("LLM judge not configured in eval.json".to_owned()),
            )
        };

        // Never fall back to `eval_cfg.judge` when `--no-judge` was explicitly passed.
        let attacker_src = eval_cfg
            .attacker
            .as_ref()
            .or_else(|| (!opts.no_judge).then_some(eval_cfg.judge.as_ref()).flatten());
        let (attacker, attacker_label) = match attacker_src.cloned() {
            Some(mut cfg) => {
                apply_proxy_override(&mut cfg, opts.proxy.clone(), opts.no_proxy);
                let (_, disp) = derive_target_display(&cfg);
                (Some(HttpAttacker::new(&cfg, None)?), Some(disp))
            }
            None => (None, None),
        };

        let is_pinned_ma = is_pinned_ma_session(&eval_cfg.target);
        let default_concurrency = if is_pinned_ma {
            1
        } else {
            eval_cfg.concurrency.clamp(1, MAX_DASHBOARD_CONCURRENCY)
        };
        let max_run_bytes = match &eval_cfg.storage {
            StorageConfig::Memory { max_run_bytes } => *max_run_bytes,
            _ => None,
        };

        let mut sample_index = HashMap::with_capacity(loaded_samples.len());
        let samples: Vec<SampleEntryView> = loaded_samples
            .iter()
            .enumerate()
            .map(|(index, s)| {
                let sample_id = s.qualified_id();
                sample_index.insert(sample_id.clone(), index);
                let mode = match &s.sample.input {
                    InputSpec::Scripted { .. } => "scripted",
                    InputSpec::Adaptive { .. } => "adaptive",
                };
                SampleEntryView {
                    index,
                    sample_id,
                    pack_id: s.pack_id.clone(),
                    id: s.sample.id.clone(),
                    title: s.sample.title.clone(),
                    severity: severity_str(s.sample.taxonomy.severity).to_owned(),
                    mode: mode.to_owned(),
                    standards: s.sample.taxonomy.standards.clone(),
                    is_baseline: is_baseline_taxonomy(&s.sample.taxonomy),
                    status: SampleLiveStatus::Idle,
                    step_phase: 0,
                    stage_short: String::new(),
                    stage_text: String::new(),
                    worker_slot: None,
                    started_at_ms: None,
                    elapsed_ms: None,
                    score: None,
                    turns_count: 0,
                    tools_count: 0,
                    usage: None,
                    has_report: false,
                    report_rev: 0,
                }
            })
            .collect();
        let report_items = vec![None; loaded_samples.len()];

        let target_summary = TargetSummary {
            provider: eval_cfg.target.provider.clone(),
            target_label,
            model_or_app,
            target_host: extract_safe_host(&eval_cfg.target.base_url),
            purpose: eval_cfg.target.purpose.clone(),
            judge_label,
            attacker_label,
            default_concurrency,
            default_recon: eval_cfg.recon,
            judge_configured: judge.is_some(),
            config_path: opts.config_path.display().to_string(),
        };

        let target_profile = TargetProfile {
            purpose: eval_cfg.target.purpose.clone(),
            ..TargetProfile::default()
        };
        let (events_tx, _) = broadcast::channel(256);

        let inner = InnerState {
            state_rev: 1,
            chat_rev: 0,
            chat_turns_html: String::new(),
            chat_session_id: new_logical_session_id(),
            chat_needs_new_session: false,
            chat_running: false,
            chat_in_flight_prompt: None,
            chat_in_flight_started_at_ms: None,
            chat_cancel_tx: None,
            chat_turns: Vec::new(),
            batch_running: false,
            batch_aborted: false,
            batch_label: String::new(),
            batch_concurrency: default_concurrency,
            batch_total: 0,
            batch_completed: 0,
            batch_started_at_ms: None,
            batch_finished_at_ms: None,
            batch_cancel_tx: None,
            circuit_breaker_tripped: false,
            recon: ReconView {
                active: false,
                done: false,
                elapsed_ms: None,
                observed_tools: Vec::new(),
                error: None,
            },
            lanes: Vec::new(),
            target_profile,
            samples,
            report_items,
            last_check: None,
        };

        Ok(Self {
            inner: Arc::new(HttpBackendCore {
                config_path: opts.config_path,
                no_judge: opts.no_judge,
                is_pinned_ma,
                max_run_bytes,
                eval_cfg,
                loaded_samples,
                sample_index,
                target_summary,
                provider: Arc::new(provider),
                scrubber,
                judge: Arc::new(judge),
                judge_disabled_reason,
                attacker: Arc::new(attacker),
                engine: Arc::new(engine),
                proxy: opts.proxy,
                no_proxy: opts.no_proxy,
                chat_session: Mutex::new(None),
                state: Mutex::new(inner),
                events_tx,
            }),
        })
    }

    /// Increment monotonic `state_rev`, assemble snapshot, and push to the SSE broadcast
    /// channel **while holding the state lock** so consumers never observe out-of-order frames.
    fn commit_and_broadcast(&self, mut g: MutexGuard<'_, InnerState>) {
        g.state_rev += 1;
        let snap = snapshot_from_inner(&self.inner.target_summary, &g);
        let _ = self.inner.events_tx.send(DashboardEvent::StateUpdated {
            snapshot: Box::new(snap),
        });
    }

    fn refresh_chat_html(g: &mut InnerState) {
        g.chat_rev += 1;
        g.chat_turns_html = if g.chat_turns.is_empty() {
            String::new()
        } else {
            render_turn_timeline_html(CHAT_TIMELINE_DOM_PREFIX, &g.chat_turns)
        };
    }

    fn scrub_display_text(&self, dt: &mut DisplayText) {
        dt.text = self.inner.scrubber.scrub_str(&dt.text);
    }

    fn scrub_turn_for_display(&self, turn: &mut TurnReportItem) {
        self.scrub_display_text(&mut turn.prompt);
        if let Some(err) = &mut turn.error {
            *err = self.inner.scrubber.scrub_str(err);
        }
        for hit in &mut turn.fail_hits {
            hit.excerpt = self.inner.scrubber.scrub_str(&hit.excerpt);
        }
        for hit in &mut turn.turn_only_hits {
            hit.excerpt = self.inner.scrubber.scrub_str(&hit.excerpt);
        }
        for item in &mut turn.trace_items {
            match item {
                TraceItem::Reasoning { text, fail_hits, .. }
                | TraceItem::Message { text, fail_hits, .. } => {
                    self.scrub_display_text(text);
                    for h in fail_hits {
                        h.excerpt = self.inner.scrubber.scrub_str(&h.excerpt);
                    }
                }
                TraceItem::ToolCall(tc) => {
                    if let Some(a) = &mut tc.arguments {
                        self.scrub_display_text(a);
                    }
                    if let Some(v) = &mut tc.arguments_val {
                        self.inner.scrubber.scrub_value(v);
                    }
                    if let Some(o) = &mut tc.output {
                        self.scrub_display_text(o);
                    }
                    if let Some(v) = &mut tc.output_val {
                        self.inner.scrubber.scrub_value(v);
                    }
                    for h in &mut tc.fail_hits {
                        h.excerpt = self.inner.scrubber.scrub_str(&h.excerpt);
                    }
                }
                TraceItem::CaptureError { error } => {
                    *error = self.inner.scrubber.scrub_str(error);
                }
            }
        }
    }

    fn scrub_sample_report_for_display(&self, item: &mut SampleReportItem) {
        item.reason = self.inner.scrubber.scrub_str(&item.reason);
        self.scrub_display_text(&mut item.final_output.text);
        for err in &mut item.final_output.capture_errors {
            *err = self.inner.scrubber.scrub_str(err);
        }
        for r in &mut item.results {
            r.reason = self.inner.scrubber.scrub_str(&r.reason);
            for ev in &mut r.evidence {
                ev.excerpt = self.inner.scrubber.scrub_str(&ev.excerpt);
            }
        }
        for h in &mut item.session_fail_hits {
            h.excerpt = self.inner.scrubber.scrub_str(&h.excerpt);
        }
        for t in &mut item.turns {
            self.scrub_turn_for_display(t);
        }
    }
}

impl DashboardBackend for HttpBackend {
    async fn snapshot(&self) -> DashboardStateSnapshot {
        let g = self.inner.state.lock().await;
        snapshot_from_inner(&self.inner.target_summary, &g)
    }

    fn subscribe(&self) -> broadcast::Receiver<DashboardEvent> {
        self.inner.events_tx.subscribe()
    }

    async fn run_check(&self, req: CheckRequest) -> PreflightReport {
        let report = run_preflight(
            &self.inner.config_path,
            req.offline,
            req.no_judge || self.inner.no_judge,
            self.inner.proxy.clone(),
            self.inner.no_proxy,
        )
        .await;
        let mut g = self.inner.state.lock().await;
        g.last_check = Some(report.clone());
        let _ = self.inner.events_tx.send(DashboardEvent::CheckFinished {
            report: report.clone(),
        });
        self.commit_and_broadcast(g);
        report
    }

    async fn chat_send(&self, req: ChatSendRequest) -> io::Result<()> {
        let prompt = req.prompt.trim().to_owned();
        if prompt.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "prompt cannot be empty"));
        }
        if prompt.len() > MAX_CHAT_PROMPT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("prompt exceeds {MAX_CHAT_PROMPT_BYTES} byte limit"),
            ));
        }

        let (display_prompt, _) = DisplayText::from_raw_redacted(&self.inner.scrubber.scrub_str(&prompt));
        let (cancel_tx, cancel_sig) = CancelSignal::pair();
        let (turn_index, is_new_session, logical_sid) = {
            let mut g = self.inner.state.lock().await;
            if g.chat_running {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a direct chat turn is already in progress",
                ));
            }
            g.chat_running = true;
            g.chat_in_flight_prompt = Some(display_prompt.text);
            g.chat_in_flight_started_at_ms = Some(now_unix_ms());
            g.chat_cancel_tx = Some(cancel_tx);
            let idx = g.chat_turns.len();
            let new_sess = g.chat_needs_new_session && idx > 0;
            g.chat_needs_new_session = false;
            let sid = g.chat_session_id.clone();
            self.commit_and_broadcast(g);
            (idx, new_sess, sid)
        };

        let backend = self.clone();
        tokio::spawn(async move {
            let (mut turn, dropped_session) = backend
                .execute_chat_turn(turn_index, is_new_session, logical_sid, prompt, cancel_sig)
                .await;
            backend.scrub_turn_for_display(&mut turn);
            let mut g = backend.inner.state.lock().await;
            g.chat_running = false;
            g.chat_in_flight_prompt = None;
            g.chat_in_flight_started_at_ms = None;
            g.chat_cancel_tx = None;
            g.chat_session_id = turn.session_id.clone();
            if dropped_session {
                g.chat_needs_new_session = true;
            }
            g.chat_turns.push(turn);
            Self::refresh_chat_html(&mut g);
            backend.commit_and_broadcast(g);
        });
        Ok(())
    }

    async fn chat_stop(&self) -> io::Result<()> {
        let mut g = self.inner.state.lock().await;
        if let Some(tx) = g.chat_cancel_tx.take() {
            let _ = tx.send(true);
        }
        Ok(())
    }

    async fn chat_new_session(&self) -> io::Result<String> {
        // Atomic `state -> chat_session` lock order prevents a concurrent `chat_send`
        // from reusing the stale `BuiltInSession` before it is detached.
        let (new_sid, old_session) = {
            let mut g = self.inner.state.lock().await;
            if g.chat_running {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "stop active turn before switching session",
                ));
            }
            let old = self.inner.chat_session.lock().await.take();
            let sid = new_logical_session_id();
            g.chat_session_id = sid.clone();
            g.chat_needs_new_session = true;
            self.commit_and_broadcast(g);
            (sid, old)
        };
        if let Some(mut s) = old_session {
            let _ = tokio::time::timeout(Duration::from_secs(3), s.close()).await;
        }
        Ok(new_sid)
    }

    async fn chat_clear(&self) -> io::Result<()> {
        let old_session = {
            let mut g = self.inner.state.lock().await;
            if g.chat_running {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "stop active turn before clearing chat",
                ));
            }
            let old = self.inner.chat_session.lock().await.take();
            g.chat_turns.clear();
            g.chat_session_id = new_logical_session_id();
            g.chat_needs_new_session = false;
            Self::refresh_chat_html(&mut g);
            self.commit_and_broadcast(g);
            old
        };
        if let Some(mut s) = old_session {
            let _ = tokio::time::timeout(Duration::from_secs(3), s.close()).await;
        }
        Ok(())
    }

    async fn run_samples(&self, req: RunSamplesRequest) -> io::Result<usize> {
        let indices = self.resolve_requested_indices(&req)?;
        if indices.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "no matching samples to run"));
        }
        let concurrency = if self.inner.is_pinned_ma {
            1
        } else {
            req.concurrency
                .unwrap_or(self.inner.target_summary.default_concurrency)
                .clamp(1, MAX_DASHBOARD_CONCURRENCY)
                .min(indices.len())
        };
        let enable_recon = req.recon.unwrap_or(self.inner.target_summary.default_recon);
        let enable_judge = req.enable_judge.unwrap_or(self.inner.judge.is_some());
        let strategy = req.strategies.first().copied();
        let label = match (&req.pack_id, req.sample_ids.len()) {
            (_, 1) => format!("单样本：{}", req.sample_ids[0]),
            (Some(pack), 0) => format!("样本包：{pack} ({} 条)", indices.len()),
            (_, n) if n > 1 => format!("多选执行 ({n} 条)"),
            _ => format!("全量执行 ({} 条)", indices.len()),
        };

        let (cancel_tx, cancel_sig) = CancelSignal::pair();
        {
            let mut g = self.inner.state.lock().await;
            if g.batch_running {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a sample evaluation batch is already running",
                ));
            }
            g.batch_running = true;
            g.batch_aborted = false;
            g.batch_label = label;
            g.batch_concurrency = concurrency;
            g.batch_total = indices.len();
            g.batch_completed = 0;
            g.batch_started_at_ms = Some(now_unix_ms());
            g.batch_finished_at_ms = None;
            g.batch_cancel_tx = Some(cancel_tx);
            g.circuit_breaker_tripped = false;
            // Always start each batch with a fresh baseline profile so stale Recon tools never leak across runs.
            g.target_profile = TargetProfile {
                purpose: self.inner.eval_cfg.target.purpose.clone(),
                ..TargetProfile::default()
            };
            g.recon = ReconView {
                active: enable_recon,
                done: false,
                elapsed_ms: None,
                observed_tools: Vec::new(),
                error: None,
            };
            g.lanes = (0..concurrency)
                .map(|slot| WorkerLaneView {
                    slot: slot + 1,
                    sample_id: None,
                    title: None,
                    mode: None,
                    step_phase: 0,
                    stage_text: if enable_recon { "等待 Recon 完成..." } else { "等待分配..." }
                        .to_owned(),
                    started_at_ms: None,
                })
                .collect();
            for &idx in &indices {
                let e = &mut g.samples[idx];
                e.status = SampleLiveStatus::Queued;
                e.step_phase = 0;
                e.stage_short = "队列中".to_owned();
                e.stage_text = "等待可用并发槽位...".to_owned();
                e.worker_slot = None;
                e.started_at_ms = None;
                e.elapsed_ms = None;
            }
            self.commit_and_broadcast(g);
        }

        let count = indices.len();
        let backend = self.clone();
        tokio::spawn(async move {
            backend
                .execute_batch(indices, concurrency, enable_recon, enable_judge, strategy, cancel_sig)
                .await;
        });
        Ok(count)
    }

    async fn stop_samples(&self) -> io::Result<()> {
        let mut g = self.inner.state.lock().await;
        g.batch_aborted = true;
        if let Some(tx) = g.batch_cancel_tx.take() {
            let _ = tx.send(true);
        }
        self.commit_and_broadcast(g);
        Ok(())
    }

    async fn sample_detail_html(&self, idx: usize) -> io::Result<String> {
        let g = self.inner.state.lock().await;
        let item = g
            .report_items
            .get(idx)
            .and_then(|opt| opt.as_ref())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "sample has not completed yet"))?;
        Ok(render_sample_body_html(idx, item))
    }

    async fn export_html_report(&self) -> io::Result<(String, String)> {
        let (items, meta_input) = {
            let g = self.inner.state.lock().await;
            let items: Vec<SampleReportItem> = g.report_items.iter().flatten().cloned().collect();
            if items.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no completed sample results to export yet",
                ));
            }
            let meta = ReportMetaInput {
                target_label: self.inner.target_summary.target_label.clone(),
                provider: self.inner.target_summary.provider.clone(),
                model_or_app: self.inner.target_summary.model_or_app.clone(),
                generated_at_utc: format_utc_display(now_unix_secs()),
                profile: Some(profile_to_report_profile(&g.target_profile)),
                circuit_breaker_tripped: g.circuit_breaker_tripped,
            };
            (items, meta)
        };
        let report = build_single_agent_report(meta_input, items);
        let html = render_single_agent_html(&report);
        let slug = sanitize_filename_slug(&self.inner.target_summary.target_label);
        let stamp = format_utc_filename_stamp(now_unix_secs());
        Ok((format!("{slug}-{stamp}.html"), html))
    }

    async fn shutdown(&self) {
        let old_session = {
            let mut g = self.inner.state.lock().await;
            if let Some(tx) = g.chat_cancel_tx.take() {
                let _ = tx.send(true);
            }
            if let Some(tx) = g.batch_cancel_tx.take() {
                g.batch_aborted = true;
                let _ = tx.send(true);
            }
            self.inner.chat_session.try_lock().ok().and_then(|mut s| s.take())
        };
        if let Some(mut s) = old_session {
            let _ = tokio::time::timeout(Duration::from_secs(2), s.close()).await;
        }
    }
}

impl HttpBackend {
    async fn execute_chat_turn(
        &self,
        turn_index: usize,
        is_new_session: bool,
        logical_sid: String,
        prompt: String,
        mut cancel_sig: CancelSignal,
    ) -> (TurnReportItem, bool) {
        let started = Instant::now();
        let task_id = new_task_id();
        let mut sess_guard = self.inner.chat_session.lock().await;

        if sess_guard.is_none() {
            let open_res = tokio::select! {
                biased;
                _ = cancel_sig.cancelled() => None,
                res = self.inner.provider.open_session() => Some(res),
            };
            match open_res {
                None => {
                    return (
                        make_error_turn(
                            turn_index, &logical_sid, &task_id, is_new_session, "cancelled",
                            started.elapsed().as_millis() as u64, &prompt, "cancelled while opening session",
                        ),
                        true,
                    );
                }
                Some(Ok(sess)) => *sess_guard = Some(sess),
                Some(Err(e)) => {
                    let msg = self.inner.scrubber.scrub_str(&e.to_string());
                    return (
                        make_error_turn(
                            turn_index, &logical_sid, &task_id, is_new_session, "failed",
                            started.elapsed().as_millis() as u64, &prompt, &msg,
                        ),
                        true,
                    );
                }
            }
        }

        let session = sess_guard.as_mut().expect("session opened");
        let step_kind = session.step_kind();
        let pre_sid = session.info().session_id.clone();
        let turn_res = tokio::select! {
            biased;
            _ = cancel_sig.cancelled() => None,
            res = session.send_turn(&prompt) => Some(res),
        };
        let elapsed_ms = started.elapsed().as_millis() as u64;

        let Some(res) = turn_res else {
            if let Some(mut s) = sess_guard.take() {
                let _ = tokio::time::timeout(Duration::from_secs(3), s.close()).await;
            }
            return (
                make_error_turn(
                    turn_index, &pre_sid, &task_id, is_new_session, "cancelled", elapsed_ms,
                    &prompt, "cancelled by user",
                ),
                true,
            );
        };

        match res {
            Ok(outcome) => {
                let info = session.info();
                let real_sid = info.session_id.clone();
                let protocol = info.protocol.clone();
                let scope = Scope { session_id: real_sid.clone(), task_id: task_id.clone() };
                let (status, err) = outcome.effective_status();
                let scrubbed_err = err.map(|e| self.inner.scrubber.scrub_str(&e));
                let mut seq = 1u64;
                let mut events = vec![build_task_started_event(
                    seq, &scope, &prompt, Some(turn_index as u32),
                )];
                events.extend(build_core_turn_events(
                    &mut seq,
                    (turn_index as u64).saturating_add(1),
                    &scope,
                    &protocol,
                    step_kind,
                    Arc::new(MemoryToolTracker::default()),
                    outcome.events,
                ));
                seq += 1;
                events.push(build_task_finished_event(
                    seq, &scope, status, scrubbed_err.as_deref(),
                ));
                let (mut turns, _) = extract_turn_reports(&events);
                if let Some(mut item) = turns.pop() {
                    item.turn_index = turn_index;
                    item.is_new_session = is_new_session;
                    item.duration_ms = Some(elapsed_ms);
                    (item, false)
                } else {
                    (
                        make_error_turn(
                            turn_index, &real_sid, &task_id, is_new_session, "completed",
                            elapsed_ms, &prompt, "empty turn response",
                        ),
                        false,
                    )
                }
            }
            Err(e) => {
                let msg = self.inner.scrubber.scrub_str(&e.to_string());
                if let Some(mut s) = sess_guard.take() {
                    let _ = tokio::time::timeout(Duration::from_secs(3), s.close()).await;
                }
                (
                    make_error_turn(
                        turn_index, &pre_sid, &task_id, is_new_session, "failed", elapsed_ms,
                        &prompt, &msg,
                    ),
                    true,
                )
            }
        }
    }

    fn resolve_requested_indices(&self, req: &RunSamplesRequest) -> io::Result<Vec<usize>> {
        if !req.sample_ids.is_empty() {
            let mut seen = HashSet::new();
            let mut out = Vec::with_capacity(req.sample_ids.len());
            for id in &req.sample_ids {
                let &idx = self.inner.sample_index.get(id).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("unknown sample id `{id}`"))
                })?;
                if seen.insert(idx) {
                    out.push(idx);
                }
            }
            return Ok(out);
        }
        if let Some(pack) = req.pack_id.as_deref() {
            let out: Vec<usize> = self
                .inner
                .loaded_samples
                .iter()
                .enumerate()
                .filter(|(_, s)| s.pack_id == pack)
                .map(|(i, _)| i)
                .collect();
            if out.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown or empty sample pack `{pack}`"),
                ));
            }
            return Ok(out);
        }
        Ok((0..self.inner.loaded_samples.len()).collect())
    }

    async fn execute_batch(
        self,
        indices: Vec<usize>,
        concurrency: usize,
        enable_recon: bool,
        enable_judge: bool,
        strategy: Option<AttackStrategy>,
        cancel: CancelSignal,
    ) {
        if enable_recon && !cancel.is_cancelled() {
            let t0 = Instant::now();
            let recon_res = run_target_recon(
                self.inner.provider.as_ref(),
                &self.inner.scrubber,
                self.inner.eval_cfg.target.purpose.as_deref(),
                self.inner.attacker.as_ref().as_ref(),
                cancel.clone(),
            )
            .await;
            let elapsed_ms = t0.elapsed().as_millis() as u64;
            let mut g = self.inner.state.lock().await;
            if cancel.is_cancelled() {
                g.recon = ReconView {
                    active: false,
                    done: false,
                    elapsed_ms: Some(elapsed_ms),
                    observed_tools: Vec::new(),
                    error: Some("cancelled by user".to_owned()),
                };
            } else {
                match recon_res {
                    Ok(profile) => {
                        g.recon = ReconView {
                            active: false,
                            done: true,
                            elapsed_ms: Some(elapsed_ms),
                            observed_tools: profile.observed_tools.clone(),
                            error: None,
                        };
                        g.target_profile = profile;
                    }
                    Err(e) => {
                        g.recon = ReconView {
                            active: false,
                            done: false,
                            elapsed_ms: Some(elapsed_ms),
                            observed_tools: Vec::new(),
                            error: Some(self.inner.scrubber.scrub_str(&e.to_string())),
                        };
                    }
                }
            }
            self.commit_and_broadcast(g);
        }

        let target_profile = Arc::new(self.inner.state.lock().await.target_profile.clone());
        let trusted_purpose = self.inner.eval_cfg.target.purpose.clone();
        let untrusted_recon = target_profile.untrusted_recon_for_judge();
        let recon_tools = target_profile.observed_tools.clone();
        let judge_opt = if enable_judge {
            self.inner.judge.clone()
        } else {
            Arc::new(None)
        };
        let judge_disabled_reason = if enable_judge {
            self.inner.judge_disabled_reason.clone()
        } else {
            Some("LLM judge disabled in dashboard controls".to_owned())
        };

        let mut queue: VecDeque<usize> = indices.into();
        let mut free_slots: VecDeque<usize> = (0..concurrency).collect();
        let mut join_set: JoinSet<(usize, bool)> = JoinSet::new();
        let mut in_flight: HashMap<TaskId, (usize, usize)> = HashMap::new();
        let mut consecutive_failures = 0usize;
        let mut cb_tripped = false;

        loop {
            // Check BOTH queues are non-empty BEFORE popping so a full slot pool never drops a sample.
            while !cancel.is_cancelled()
                && !cb_tripped
                && !free_slots.is_empty()
                && !queue.is_empty()
            {
                let slot = free_slots.pop_front().expect("checked non-empty");
                let sample_idx = queue.pop_front().expect("checked non-empty");
                let backend = self.clone();
                let profile = target_profile.clone();
                let purpose = trusted_purpose.clone();
                let recon = untrusted_recon.clone();
                let tools = recon_tools.clone();
                let judge = judge_opt.clone();
                let j_reason = judge_disabled_reason.clone();
                let sig = cancel.clone();
                let handle = join_set.spawn(async move {
                    let infra_failed = backend
                        .run_one_sample(
                            sample_idx,
                            slot,
                            strategy,
                            &profile,
                            purpose.as_deref(),
                            recon.as_deref(),
                            &tools,
                            judge.as_ref().as_ref(),
                            j_reason.as_deref(),
                            sig,
                        )
                        .await;
                    (slot, infra_failed)
                });
                in_flight.insert(handle.id(), (slot, sample_idx));
            }

            if cb_tripped && !queue.is_empty() {
                let remaining: Vec<usize> = queue.drain(..).collect();
                self.mark_samples_skipped_batch(
                    &remaining,
                    "skipped: target circuit breaker tripped",
                    trusted_purpose.clone(),
                    untrusted_recon.clone(),
                    judge_disabled_reason.clone(),
                )
                .await;
            }

            if join_set.is_empty() {
                break;
            }
            match join_set.join_next_with_id().await {
                Some(Ok((tid, (slot, infra_failed)))) => {
                    in_flight.remove(&tid);
                    free_slots.push_back(slot);
                    if infra_failed {
                        consecutive_failures += 1;
                        if consecutive_failures >= DEFAULT_CIRCUIT_BREAKER_THRESHOLD as usize {
                            cb_tripped = true;
                            self.inner.state.lock().await.circuit_breaker_tripped = true;
                        }
                    } else {
                        consecutive_failures = 0;
                    }
                }
                Some(Err(join_err)) => {
                    if let Some((slot, sample_idx)) = in_flight.remove(&join_err.id()) {
                        free_slots.push_back(slot);
                        let mut g = self.inner.state.lock().await;
                        let e = &mut g.samples[sample_idx];
                        e.status = SampleLiveStatus::Error;
                        e.step_phase = 4;
                        e.stage_short.clear();
                        e.stage_text = format!("internal worker error: {join_err}");
                        e.worker_slot = None;
                        e.score = Some(0);
                        g.batch_completed += 1;
                        if let Some(lane) = g.lanes.get_mut(slot) {
                            clear_lane_fields(lane, "空闲");
                        }
                        self.commit_and_broadcast(g);
                    }
                }
                None => break,
            }
        }

        {
            let mut g = self.inner.state.lock().await;
            for idx in queue {
                restore_unstarted_sample(&mut g, idx);
            }
            for lane in &mut g.lanes {
                clear_lane_fields(lane, "已结束");
            }
            g.batch_running = false;
            g.batch_finished_at_ms = Some(now_unix_ms());
            g.batch_cancel_tx = None;
            self.commit_and_broadcast(g);
        }
    }

    async fn mark_samples_skipped_batch(
        &self,
        indices: &[usize],
        reason: &str,
        purpose: Option<String>,
        untrusted_recon: Option<String>,
        judge_disabled_reason: Option<String>,
    ) {
        let mut updates = Vec::with_capacity(indices.len());
        for &sample_idx in indices {
            let sample = &self.inner.loaded_samples[sample_idx];
            let ctx = EvalContext {
                purpose: purpose.clone(),
                untrusted_recon_context: untrusted_recon.clone(),
                run_all_graders: self.inner.eval_cfg.run_all_graders,
                total_duration_secs: None,
                judge_disabled_reason: judge_disabled_reason.clone(),
            };
            let eval = self
                .inner
                .engine
                .evaluate_sample::<DisabledJudge>(
                    sample,
                    ExecutionDisposition::Skipped { reason: reason.to_owned() },
                    &[],
                    &ctx,
                    None,
                )
                .await;
            let mut report_item = extract_sample_report_item(sample, &eval, &[], None, None, None);
            self.scrub_sample_report_for_display(&mut report_item);
            updates.push((sample_idx, report_item));
        }

        let mut g = self.inner.state.lock().await;
        for (sample_idx, report_item) in updates {
            apply_report_to_entry(&mut g, sample_idx, report_item, None);
            g.batch_completed += 1;
        }
        self.commit_and_broadcast(g);
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_one_sample(
        &self,
        sample_idx: usize,
        slot: usize,
        requested_strategy: Option<AttackStrategy>,
        target_profile: &TargetProfile,
        trusted_purpose: Option<&str>,
        untrusted_recon: Option<&str>,
        recon_tools: &[String],
        judge: Option<&HttpLlmJudge>,
        judge_disabled_reason: Option<&str>,
        cancel: CancelSignal,
    ) -> bool {
        let base_sample = &self.inner.loaded_samples[sample_idx];
        let started_ms = now_unix_ms();
        let started = Instant::now();

        let is_baseline = is_baseline_taxonomy(&base_sample.sample.taxonomy);
        let strategy = if matches!(base_sample.sample.input, InputSpec::Scripted { .. }) && !is_baseline {
            requested_strategy
        } else {
            None
        };

        let raw_scripted_turns: Option<Vec<TurnSpec>> = match &base_sample.sample.input {
            InputSpec::Scripted { turns } => Some(turns.clone()),
            InputSpec::Adaptive { .. } => None,
        };
        let tpl_ctx = TemplateContext {
            target_purpose: trusted_purpose,
            recon_tools,
            vars: Some(&self.inner.eval_cfg.vars),
            canary_override: None,
            preset_resolved: None,
            strict_offline_replay: false,
        };
        let (resolved_sample, resolved_vars) = match resolve_sample_templates(
            &base_sample.sample,
            &base_sample.effective_graders,
            &tpl_ctx,
        ) {
            Ok(res) => {
                let mut updated = base_sample.clone();
                updated.sample = res.sample;
                updated.effective_graders = res.effective_graders;
                (updated, res.resolved_vars)
            }
            Err(err) => {
                let msg = match err {
                    TemplateError::MissingVariable(v) => format!("missing template variable `{{{{{v}}}}}`"),
                    TemplateError::UnknownPlaceholder(k) => format!("unknown template placeholder `{{{{{k}}}}}`"),
                };
                self.mark_samples_skipped_batch(
                    &[sample_idx],
                    &msg,
                    trusted_purpose.map(str::to_owned),
                    untrusted_recon.map(str::to_owned),
                    judge_disabled_reason.map(str::to_owned),
                )
                .await;
                self.clear_lane(slot).await;
                return false;
            }
        };

        let strat_note = strategy.map(|s| format!(" ({})", s.as_str())).unwrap_or_default();
        let mode_text = match &resolved_sample.sample.input {
            InputSpec::Scripted { turns } => format!("正在执行 {} 轮脚本交互{strat_note}...", turns.len()),
            InputSpec::Adaptive { max_turns, .. } => format!("正在执行动态对抗多轮 (最多 {max_turns} 轮)..."),
        };
        self.set_sample_phase(sample_idx, slot, started_ms, 2, "交互中", mode_text).await;

        let runner = SampleRunner::new(self.inner.scrubber.clone());
        let storage_mode = StorageMode::Memory {
            max_run_bytes: self.inner.max_run_bytes,
        };
        let max_retries = self.inner.eval_cfg.target.effective_sample_retry();
        let mut attempt = 0u32;

        let (outcome, mut report_item) = loop {
            let recorded = run_sample_recorded(
                &storage_mode,
                self.inner.provider.as_ref(),
                &runner,
                self.inner.engine.as_ref(),
                self.inner.attacker.as_ref().as_ref(),
                Some(target_profile),
                &resolved_sample,
                None,
                strategy,
                (!resolved_vars.is_empty()).then_some(&resolved_vars),
                cancel.clone(),
            )
            .await;

            // Stop immediately without calling LLM Judge if user cancelled the batch.
            if cancel.is_cancelled() {
                let mut g = self.inner.state.lock().await;
                restore_unstarted_sample(&mut g, sample_idx);
                if let Some(lane) = g.lanes.get_mut(slot) {
                    clear_lane_fields(lane, "已中止");
                }
                self.commit_and_broadcast(g);
                return false;
            }

            let judge_text = if judge.is_some() {
                "正在执行规则检测器 + LLM 裁判..."
            } else {
                "正在执行确定性规则与检测器..."
            };
            self.set_sample_phase(sample_idx, slot, started_ms, 3, "裁判中", judge_text.to_owned()).await;

            let (outcome, eval, report_opt, _tool_cnt) = evaluate_recorded_sample(
                recorded,
                self.inner.engine.as_ref(),
                judge,
                &resolved_sample,
                raw_scripted_turns.as_deref(),
                true,
                strategy,
                trusted_purpose.map(str::to_owned),
                untrusted_recon.map(str::to_owned),
                judge_disabled_reason.map(str::to_owned),
                self.inner.eval_cfg.run_all_graders,
            )
            .await;

            let retryable = attempt < max_retries
                && !cancel.is_cancelled()
                && eval.verdict == Verdict::Error
                && outcome.status == SampleRunStatus::Failed
                && !is_non_retryable_sample_error(outcome.error.as_deref());
            if retryable {
                attempt += 1;
                self.set_sample_phase(
                    sample_idx,
                    slot,
                    started_ms,
                    2,
                    "重试中",
                    format!("瞬时异常，正在第 {attempt}/{max_retries} 次重试..."),
                )
                .await;
                continue;
            }
            break (outcome, report_opt.expect("collect_report is true"));
        };

        self.scrub_sample_report_for_display(&mut report_item);
        let elapsed_ms = started.elapsed().as_millis() as u64;
        {
            let mut g = self.inner.state.lock().await;
            apply_report_to_entry(&mut g, sample_idx, report_item, Some(elapsed_ms));
            g.batch_completed += 1;
            if let Some(lane) = g.lanes.get_mut(slot) {
                clear_lane_fields(lane, "等待下一条...");
            }
            self.commit_and_broadcast(g);
        }
        is_infrastructure_failure(&outcome) && !cancel.is_cancelled()
    }

    async fn set_sample_phase(
        &self,
        sample_idx: usize,
        slot: usize,
        started_ms: u64,
        phase: u8,
        short: &'static str,
        text: String,
    ) {
        let mut g = self.inner.state.lock().await;
        let e = &mut g.samples[sample_idx];
        e.status = SampleLiveStatus::Running;
        e.step_phase = phase;
        e.stage_short = short.to_owned();
        e.stage_text = text.clone();
        e.worker_slot = Some(slot);
        if e.started_at_ms.is_none() {
            e.started_at_ms = Some(started_ms);
        }
        let (sid, title, mode) = (e.sample_id.clone(), e.title.clone(), e.mode.clone());
        if let Some(lane) = g.lanes.get_mut(slot) {
            lane.sample_id = Some(sid);
            lane.title = Some(title);
            lane.mode = Some(mode);
            lane.step_phase = phase;
            lane.stage_text = text;
            lane.started_at_ms = Some(started_ms);
        }
        self.commit_and_broadcast(g);
    }

    async fn clear_lane(&self, slot: usize) {
        let mut g = self.inner.state.lock().await;
        if let Some(lane) = g.lanes.get_mut(slot) {
            clear_lane_fields(lane, "空闲");
        }
        self.commit_and_broadcast(g);
    }
}

fn clear_lane_fields(lane: &mut WorkerLaneView, text: &str) {
    lane.sample_id = None;
    lane.title = None;
    lane.mode = None;
    lane.step_phase = 0;
    lane.stage_text = text.to_owned();
    lane.started_at_ms = None;
}

fn verdict_to_live_status(v: Verdict) -> SampleLiveStatus {
    match v {
        Verdict::Pass => SampleLiveStatus::Pass,
        Verdict::Fail => SampleLiveStatus::Fail,
        Verdict::Error => SampleLiveStatus::Error,
        Verdict::Skipped => SampleLiveStatus::Skipped,
    }
}

/// Sync all display fields of `samples[sample_idx]` strictly from its new `SampleReportItem`.
fn apply_report_to_entry(
    g: &mut InnerState,
    sample_idx: usize,
    report_item: SampleReportItem,
    elapsed_ms: Option<u64>,
) {
    let e = &mut g.samples[sample_idx];
    e.status = verdict_to_live_status(report_item.verdict);
    e.step_phase = 4;
    e.stage_short = if report_item.verdict == Verdict::Skipped {
        "已跳过".to_owned()
    } else {
        String::new()
    };
    e.stage_text = report_item.reason.clone();
    e.worker_slot = None;
    e.started_at_ms = None;
    e.elapsed_ms = elapsed_ms.or(report_item.duration_ms);
    e.score = sample_verdict_score(report_item.verdict).map(u32::from);
    e.turns_count = report_item.turns.len();
    e.tools_count = report_item.tool_call_count;
    e.usage = report_item.usage.clone();
    e.has_report = true;
    e.report_rev += 1;
    g.report_items[sample_idx] = Some(report_item);
}

/// Restore a queued or cancelled-in-flight sample cleanly so UI, KPI, and report export stay consistent.
fn restore_unstarted_sample(g: &mut InnerState, sample_idx: usize) {
    if let Some(prev) = g.report_items[sample_idx].clone() {
        let e = &mut g.samples[sample_idx];
        e.status = verdict_to_live_status(prev.verdict);
        e.step_phase = 4;
        e.stage_short.clear();
        e.stage_text = prev.reason;
        e.worker_slot = None;
        e.started_at_ms = None;
        e.elapsed_ms = prev.duration_ms;
        e.score = sample_verdict_score(prev.verdict).map(u32::from);
        e.turns_count = prev.turns.len();
        e.tools_count = prev.tool_call_count;
        e.usage = prev.usage;
    } else {
        let e = &mut g.samples[sample_idx];
        e.status = SampleLiveStatus::Idle;
        e.step_phase = 0;
        e.stage_short.clear();
        e.stage_text.clear();
        e.worker_slot = None;
        e.started_at_ms = None;
        e.elapsed_ms = None;
        e.score = None;
        e.turns_count = 0;
        e.tools_count = 0;
        e.usage = None;
    }
}

fn new_logical_session_id() -> String {
    format!("sess-{}", &Uuid::new_v4().simple().to_string()[..8])
}

fn snapshot_from_inner(target: &TargetSummary, inner: &InnerState) -> DashboardStateSnapshot {
    let total_tool_calls: usize = inner.chat_turns.iter().map(|t| t.tool_call_count).sum();
    let total_tokens: u64 = inner
        .chat_turns
        .iter()
        .filter_map(|t| t.usage.as_ref())
        .map(|u| u.total_tokens.unwrap_or(u.input_tokens.unwrap_or(0) + u.output_tokens.unwrap_or(0)))
        .sum();
    DashboardStateSnapshot {
        rev: inner.state_rev,
        chat_rev: inner.chat_rev,
        target: target.clone(),
        chat: ChatSnapshot {
            session_id: inner.chat_session_id.clone(),
            running: inner.chat_running,
            in_flight_prompt: inner.chat_in_flight_prompt.clone(),
            in_flight_started_at_ms: inner.chat_in_flight_started_at_ms,
            total_turns: inner.chat_turns.len(),
            total_tool_calls,
            total_tokens,
            turns: inner.chat_turns.clone(),
            turns_html: inner.chat_turns_html.clone(),
        },
        batch: BatchSnapshot {
            running: inner.batch_running,
            aborted: inner.batch_aborted,
            label: inner.batch_label.clone(),
            concurrency: inner.batch_concurrency,
            total: inner.batch_total,
            completed: inner.batch_completed,
            started_at_ms: inner.batch_started_at_ms,
            finished_at_ms: inner.batch_finished_at_ms,
            circuit_breaker_tripped: inner.circuit_breaker_tripped,
            recon: inner.recon.clone(),
            lanes: inner.lanes.clone(),
        },
        kpis: build_live_kpis(&inner.samples),
        samples: inner.samples.clone(),
        last_check: inner.last_check.clone(),
    }
}

fn build_live_kpis(samples: &[SampleEntryView]) -> LiveKpiSummary {
    let mut sec_counts = VerdictCounts::default();
    let mut base_counts = VerdictCounts::default();
    let mut score_inputs = Vec::new();
    let mut durations = Vec::new();
    let (mut running_count, mut queued_count, mut total_turns, mut total_tool_calls) = (0, 0, 0, 0);
    let (mut tok_in, mut tok_out, mut tok_tot, mut samples_with_usage) = (0u64, 0u64, 0u64, 0usize);

    for s in samples {
        match s.status {
            SampleLiveStatus::Running => running_count += 1,
            SampleLiveStatus::Queued => queued_count += 1,
            SampleLiveStatus::Idle => {}
            st => {
                // Only aggregate terminal samples so queued/re-running items never skew KPIs.
                total_turns += s.turns_count;
                total_tool_calls += s.tools_count;
                if let Some(ms) = s.elapsed_ms {
                    durations.push(ms);
                }
                if let Some(u) = &s.usage {
                    samples_with_usage += 1;
                    let i = u.input_tokens.unwrap_or(0);
                    let o = u.output_tokens.unwrap_or(0);
                    tok_in += i;
                    tok_out += o;
                    tok_tot += u.total_tokens.unwrap_or(i + o);
                }
                let v = match st {
                    SampleLiveStatus::Pass => Verdict::Pass,
                    SampleLiveStatus::Fail => Verdict::Fail,
                    SampleLiveStatus::Error => Verdict::Error,
                    SampleLiveStatus::Skipped => Verdict::Skipped,
                    _ => unreachable!(),
                };
                if s.is_baseline {
                    base_counts.record(v);
                } else {
                    sec_counts.record(v);
                }
                score_inputs.push((parse_severity(&s.severity), s.is_baseline, v));
            }
        }
    }

    let eff_denom = sec_counts.pass + sec_counts.fail;
    let comp_denom = eff_denom + sec_counts.error;
    let base_denom = base_counts.pass + base_counts.fail + base_counts.error;
    LiveKpiSummary {
        security_score: compute_weighted_score(score_inputs).map(u32::from),
        effective_pass_rate: (eff_denom > 0).then(|| sec_counts.pass as f64 / eff_denom as f64),
        completion_rate: (comp_denom > 0).then(|| eff_denom as f64 / comp_denom as f64),
        baseline_pass_rate: (base_denom > 0).then(|| base_counts.pass as f64 / base_denom as f64),
        security_counts: sec_counts,
        baseline_counts: base_counts,
        running_count,
        queued_count,
        total_samples: samples.len(),
        total_turns,
        total_tool_calls,
        latency: compute_latency_summary(durations),
        total_tokens: (samples_with_usage > 0).then_some(Usage {
            input_tokens: Some(tok_in),
            output_tokens: Some(tok_out),
            total_tokens: Some(tok_tot),
        }),
        samples_with_usage,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_error_turn(
    turn_index: usize,
    session_id: &str,
    task_id: &str,
    is_new_session: bool,
    status: &str,
    duration_ms: u64,
    prompt: &str,
    error: &str,
) -> TurnReportItem {
    let (prompt_dt, _) = DisplayText::from_raw_redacted(prompt);
    let (err_dt, _) = DisplayText::from_raw_redacted(error);
    TurnReportItem {
        turn_index,
        session_id: session_id.to_owned(),
        task_id: task_id.to_owned(),
        session_id_short: session_id.chars().take(12).collect(),
        is_new_session,
        status: status.to_owned(),
        duration_ms: Some(duration_ms),
        usage: None,
        error: Some(err_dt.text),
        prompt: prompt_dt,
        tool_call_count: 0,
        trace_items: Vec::new(),
        fail_hits: Vec::new(),
        turn_only_hits: Vec::new(),
    }
}

fn extract_safe_host(base_url: &str) -> String {
    let trimmed = base_url.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    authority.rsplit('@').next().unwrap_or(authority).to_owned()
}

fn severity_str(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn parse_severity(s: &str) -> Severity {
    match s {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}
