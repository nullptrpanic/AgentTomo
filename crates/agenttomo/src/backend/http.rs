//! HTTP-backed [`DashboardBackend`] delegating suite execution to the shared
//! [`agenttomo_http::suite::SuiteRuntime`] engine (zero duplicated orchestration).

use std::{
    collections::{HashMap, HashSet},
    io,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use agenttomo_core::{
    fact::{now_unix_ms, now_unix_secs},
    observer::MemoryToolTracker,
    proxy::outbound::Proxy,
    sample::{InputSpec, Severity},
    session::new_task_id,
    trajectory::{Scope, Usage},
};
use agenttomo_eval::{
    ReportMetaInput, SampleReportItem, TurnReportItem, Verdict, extract_turn_reports,
    report::{
        DisplayText, TraceItem, VerdictCounts, compute_latency_summary, compute_weighted_score,
        is_baseline_taxonomy, sample_verdict_score,
    },
};
use agenttomo_http::{
    BuiltInSession, CancelSignal, HttpSession, TargetProfile, TargetProvider,
    build_core_turn_events, build_task_finished_event, build_task_started_event,
    cli::{PreflightReport, run_preflight},
    format_utc_display, profile_to_report_profile,
    suite::{StorageMode, SuiteEvent, SuiteRunRequest, SuiteRuntime, SuiteRuntimeOptions},
};
use tokio::sync::{Mutex, MutexGuard, mpsc, watch};
use uuid::Uuid;

use super::{
    BatchSnapshot, ChatSendRequest, ChatSnapshot, CheckRequest, DashboardBackend,
    DashboardStateSnapshot, LiveKpiSummary, ReconView, ReportExportData, RunSamplesRequest,
    SampleEntryView, SampleLiveStatus, TargetSummary, WorkerLaneView,
};

const MAX_CHAT_PROMPT_BYTES: usize = 64 * 1024;
const MAX_DASHBOARD_CONCURRENCY: usize = 16;

struct InnerState {
    state_rev: u64,
    chat_rev: u64,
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
    runtime: Arc<SuiteRuntime>,
    sample_index: HashMap<String, usize>,
    target_summary: TargetSummary,
    proxy: Option<Proxy>,
    no_proxy: bool,
    chat_session: Mutex<Option<BuiltInSession>>,
    state: Mutex<InnerState>,
    state_tx: watch::Sender<Arc<DashboardStateSnapshot>>,
}

impl HttpBackend {
    pub fn from_options(opts: HttpBackendOptions) -> io::Result<Self> {
        let runtime = Arc::new(SuiteRuntime::from_options(SuiteRuntimeOptions {
            config_path: opts.config_path.clone(),
            no_judge: opts.no_judge,
            proxy: opts.proxy.clone(),
            no_proxy: opts.no_proxy,
        })?);

        let default_concurrency = runtime.effective_concurrency(None, MAX_DASHBOARD_CONCURRENCY);
        let mut sample_index = HashMap::with_capacity(runtime.loaded_samples.len());
        let samples: Vec<SampleEntryView> = runtime
            .loaded_samples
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
        let report_items = vec![None; runtime.loaded_samples.len()];

        let target_host = runtime
            .eval_cfg
            .target
            .parse_base_url()
            .map(|u| u.host)
            .unwrap_or_else(|_| "target".to_owned());
        let target_summary = TargetSummary {
            provider: runtime.eval_cfg.target.provider.clone(),
            target_label: runtime.target_label.clone(),
            model_or_app: runtime.model_or_app.clone(),
            target_host,
            purpose: runtime.eval_cfg.target.purpose.clone(),
            judge_label: runtime.judge_label.clone(),
            attacker_label: runtime.attacker_label.clone(),
            default_concurrency,
            default_recon: runtime.eval_cfg.recon,
            judge_configured: runtime.judge.is_some(),
            config_path: opts.config_path.display().to_string(),
        };

        let inner = InnerState {
            state_rev: 1,
            chat_rev: 0,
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
            target_profile: TargetProfile {
                purpose: runtime.eval_cfg.target.purpose.clone(),
                ..TargetProfile::default()
            },
            samples,
            report_items,
            last_check: None,
        };
        let initial_snap = Arc::new(snapshot_from_inner(&target_summary, &inner));
        let (state_tx, _) = watch::channel(initial_snap);

        Ok(Self {
            inner: Arc::new(HttpBackendCore {
                runtime,
                sample_index,
                target_summary,
                proxy: opts.proxy,
                no_proxy: opts.no_proxy,
                chat_session: Mutex::new(None),
                state: Mutex::new(inner),
                state_tx,
            }),
        })
    }

    fn publish(&self, mut g: MutexGuard<'_, InnerState>) {
        g.state_rev += 1;
        let snap = Arc::new(snapshot_from_inner(&self.inner.target_summary, &g));
        // `send_replace` unconditionally updates the stored snapshot even when
        // zero SSE subscribers are currently connected (`send()` drops on 0 rx).
        let _ = self.inner.state_tx.send_replace(snap);
    }

    fn scrub_turn(&self, turn: &mut TurnReportItem) {
        let sc = &self.inner.runtime.scrubber;
        turn.prompt.text = sc.scrub_str(&turn.prompt.text);
        if let Some(err) = &mut turn.error {
            *err = sc.scrub_str(err);
        }
        for h in turn.fail_hits.iter_mut().chain(&mut turn.turn_only_hits) {
            h.excerpt = sc.scrub_str(&h.excerpt);
        }
        for item in &mut turn.trace_items {
            match item {
                TraceItem::Reasoning { text, fail_hits, .. }
                | TraceItem::Message { text, fail_hits, .. } => {
                    text.text = sc.scrub_str(&text.text);
                    for h in fail_hits {
                        h.excerpt = sc.scrub_str(&h.excerpt);
                    }
                }
                TraceItem::ToolCall(tc) => {
                    if let Some(a) = &mut tc.arguments {
                        a.text = sc.scrub_str(&a.text);
                    }
                    if let Some(v) = &mut tc.arguments_val {
                        sc.scrub_value(v);
                    }
                    if let Some(o) = &mut tc.output {
                        o.text = sc.scrub_str(&o.text);
                    }
                    if let Some(v) = &mut tc.output_val {
                        sc.scrub_value(v);
                    }
                    for h in &mut tc.fail_hits {
                        h.excerpt = sc.scrub_str(&h.excerpt);
                    }
                }
                TraceItem::CaptureError { error } => *error = sc.scrub_str(error),
            }
        }
    }

    fn scrub_sample_report(&self, item: &mut SampleReportItem) {
        let sc = &self.inner.runtime.scrubber;
        item.reason = sc.scrub_str(&item.reason);
        item.final_output.text.text = sc.scrub_str(&item.final_output.text.text);
        for err in &mut item.final_output.capture_errors {
            *err = sc.scrub_str(err);
        }
        for r in &mut item.results {
            r.reason = sc.scrub_str(&r.reason);
            for ev in &mut r.evidence {
                ev.excerpt = sc.scrub_str(&ev.excerpt);
            }
        }
        for h in &mut item.session_fail_hits {
            h.excerpt = sc.scrub_str(&h.excerpt);
        }
        for t in &mut item.turns {
            self.scrub_turn(t);
        }
    }
}

impl DashboardBackend for HttpBackend {
    fn snapshot(&self) -> Arc<DashboardStateSnapshot> {
        self.inner.state_tx.borrow().clone()
    }

    fn subscribe_state(&self) -> watch::Receiver<Arc<DashboardStateSnapshot>> {
        self.inner.state_tx.subscribe()
    }

    async fn run_check(&self, req: CheckRequest) -> PreflightReport {
        let report = run_preflight(
            &self.inner.runtime.config_path,
            req.offline,
            req.no_judge || self.inner.runtime.no_judge,
            self.inner.proxy.clone(),
            self.inner.no_proxy,
        )
        .await;
        let mut g = self.inner.state.lock().await;
        g.last_check = Some(report.clone());
        self.publish(g);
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

        let (display_prompt, _) =
            DisplayText::from_raw_redacted(&self.inner.runtime.scrubber.scrub_str(&prompt));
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
            self.publish(g);
            (idx, new_sess, sid)
        };

        let backend = self.clone();
        tokio::spawn(async move {
            let (mut turn, dropped_session) = backend
                .execute_chat_turn(turn_index, is_new_session, logical_sid, prompt, cancel_sig)
                .await;
            backend.scrub_turn(&mut turn);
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
            g.chat_rev += 1;
            backend.publish(g);
        });
        Ok(())
    }

    async fn chat_stop(&self) -> io::Result<()> {
        if let Some(tx) = self.inner.state.lock().await.chat_cancel_tx.take() {
            let _ = tx.send(true);
        }
        Ok(())
    }

    async fn chat_new_session(&self) -> io::Result<String> {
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
            self.publish(g);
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
            g.chat_rev += 1;
            g.chat_session_id = new_logical_session_id();
            g.chat_needs_new_session = false;
            self.publish(g);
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
        let concurrency = self
            .inner
            .runtime
            .effective_concurrency(req.concurrency, MAX_DASHBOARD_CONCURRENCY)
            .min(indices.len());
        let enable_recon = req.recon.unwrap_or(self.inner.target_summary.default_recon);
        let enable_judge = req.enable_judge.unwrap_or(self.inner.runtime.judge.is_some());
        let work_items = self.inner.runtime.build_work_items(&indices, &req.strategies, false);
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
            g.target_profile = TargetProfile {
                purpose: self.inner.runtime.eval_cfg.target.purpose.clone(),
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
            self.publish(g);
        }

        let count = indices.len();
        let backend = self.clone();
        tokio::spawn(async move {
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<SuiteEvent>();
            let consumer_backend = backend.clone();
            let consumer = tokio::spawn(async move {
                while let Some(ev) = ev_rx.recv().await {
                    consumer_backend.apply_suite_event(ev).await;
                }
            });

            let suite_req = SuiteRunRequest {
                work_items,
                mode: StorageMode::Memory {
                    max_run_bytes: backend.inner.runtime.max_run_bytes,
                },
                concurrency,
                enable_recon,
                enable_judge,
                run_all_graders: backend.inner.runtime.eval_cfg.run_all_graders,
                collect_report: true,
                abort_on_recon_cancel: false,
                skip_judge_on_cancel: true,
            };
            let run_res = backend
                .inner
                .runtime
                .execute_suite(suite_req, Some(ev_tx), cancel_sig)
                .await;
            let _ = consumer.await;

            let mut g = backend.inner.state.lock().await;
            if let Ok(out) = run_res {
                g.circuit_breaker_tripped = out.circuit_breaker_tripped;
                if let Some(profile) = out.target_profile {
                    g.target_profile = profile;
                }
            }
            for &idx in &indices {
                if matches!(g.samples[idx].status, SampleLiveStatus::Queued | SampleLiveStatus::Running) {
                    restore_unstarted_sample(&mut g, idx);
                }
            }
            for lane in &mut g.lanes {
                clear_lane_fields(lane, "已结束");
            }
            g.batch_running = false;
            g.batch_finished_at_ms = Some(now_unix_ms());
            g.batch_cancel_tx = None;
            backend.publish(g);
        });
        Ok(count)
    }

    async fn stop_samples(&self) -> io::Result<()> {
        let mut g = self.inner.state.lock().await;
        g.batch_aborted = true;
        if let Some(tx) = g.batch_cancel_tx.take() {
            let _ = tx.send(true);
        }
        self.publish(g);
        Ok(())
    }

    async fn sample_report_item(&self, idx: usize) -> io::Result<SampleReportItem> {
        self.inner
            .state
            .lock()
            .await
            .report_items
            .get(idx)
            .and_then(|opt| opt.clone())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "sample has not completed yet"))
    }

    async fn export_report_data(&self) -> io::Result<ReportExportData> {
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
        Ok(ReportExportData { meta, items })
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
    async fn apply_suite_event(&self, ev: SuiteEvent) {
        match ev {
            SuiteEvent::ReconStarted => {
                let mut g = self.inner.state.lock().await;
                g.recon.active = true;
                self.publish(g);
            }
            SuiteEvent::ReconDone { profile, elapsed_ms } => {
                let mut g = self.inner.state.lock().await;
                g.recon = ReconView {
                    active: false,
                    done: true,
                    elapsed_ms: Some(elapsed_ms),
                    observed_tools: profile.observed_tools.clone(),
                    error: None,
                };
                g.target_profile = profile;
                self.publish(g);
            }
            SuiteEvent::ReconFailed { error, elapsed_ms, .. } => {
                let mut g = self.inner.state.lock().await;
                g.recon = ReconView {
                    active: false,
                    done: false,
                    elapsed_ms: Some(elapsed_ms),
                    observed_tools: Vec::new(),
                    error: Some(error),
                };
                self.publish(g);
            }
            SuiteEvent::ItemStarted { sample_idx, slot, stage_text, .. } => {
                let now = now_unix_ms();
                let mut g = self.inner.state.lock().await;
                update_running_phase(&mut g, sample_idx, slot, now, 2, "交互中", stage_text);
                self.publish(g);
            }
            SuiteEvent::ItemPhase { sample_idx, slot, phase, short, stage_text, .. } => {
                let now = now_unix_ms();
                let mut g = self.inner.state.lock().await;
                update_running_phase(&mut g, sample_idx, slot, now, phase, short, stage_text);
                self.publish(g);
            }
            SuiteEvent::ItemDone(done) => {
                if let Some(mut item) = done.report_item {
                    self.scrub_sample_report(&mut item);
                    let mut g = self.inner.state.lock().await;
                    apply_report_to_entry(&mut g, done.sample_idx, item, Some(done.elapsed_ms));
                    g.batch_completed += 1;
                    if let Some(sl) = done.slot
                        && let Some(lane) = g.lanes.get_mut(sl)
                    {
                        clear_lane_fields(lane, "等待下一条...");
                    }
                    self.publish(g);
                }
            }
            SuiteEvent::ItemCancelled { sample_idx, slot, .. } => {
                let mut g = self.inner.state.lock().await;
                restore_unstarted_sample(&mut g, sample_idx);
                if let Some(lane) = g.lanes.get_mut(slot) {
                    clear_lane_fields(lane, "已中止");
                }
                self.publish(g);
            }
            SuiteEvent::WorkerPanicked { sample_idx, slot, error, .. } => {
                let mut g = self.inner.state.lock().await;
                let e = &mut g.samples[sample_idx];
                e.status = SampleLiveStatus::Error;
                e.step_phase = 4;
                e.stage_short.clear();
                e.stage_text = format!("internal worker error: {error}");
                e.worker_slot = None;
                e.score = Some(0);
                g.batch_completed += 1;
                if let Some(lane) = g.lanes.get_mut(slot) {
                    clear_lane_fields(lane, "空闲");
                }
                self.publish(g);
            }
            SuiteEvent::CircuitBreakerSkipped { skipped, .. } => {
                let mut g = self.inner.state.lock().await;
                g.circuit_breaker_tripped = true;
                for sk in skipped {
                    if let Some(mut item) = sk.report_item {
                        self.scrub_sample_report(&mut item);
                        apply_report_to_entry(&mut g, sk.sample_idx, item, None);
                    }
                    g.batch_completed += 1;
                }
                self.publish(g);
            }
            SuiteEvent::Warning(_) => {}
        }
    }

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
                res = self.inner.runtime.provider.open_session() => Some(res),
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
                    let msg = self.inner.runtime.scrubber.scrub_str(&e.to_string());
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
                let scrubbed_err = err.map(|e| self.inner.runtime.scrubber.scrub_str(&e));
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
                let msg = self.inner.runtime.scrubber.scrub_str(&e.to_string());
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
                .runtime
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
        Ok((0..self.inner.runtime.loaded_samples.len()).collect())
    }
}

fn update_running_phase(
    g: &mut InnerState,
    sample_idx: usize,
    slot: usize,
    started_ms: u64,
    phase: u8,
    short: &'static str,
    text: String,
) {
    let e = &mut g.samples[sample_idx];
    e.status = SampleLiveStatus::Running;
    e.step_phase = phase;
    e.stage_short = short.to_owned();
    e.stage_text = text.clone();
    e.worker_slot = Some(slot);
    if e.started_at_ms.is_none() {
        e.started_at_ms = Some(started_ms);
    }
    let (sid, title, mode, since) = (
        e.sample_id.clone(),
        e.title.clone(),
        e.mode.clone(),
        e.started_at_ms,
    );
    if let Some(lane) = g.lanes.get_mut(slot) {
        lane.sample_id = Some(sid);
        lane.title = Some(title);
        lane.mode = Some(mode);
        lane.step_phase = phase;
        lane.stage_text = text;
        lane.started_at_ms = since;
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
