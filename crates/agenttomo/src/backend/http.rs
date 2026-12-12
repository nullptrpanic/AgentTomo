//! HTTP-backed [`DashboardBackend`] reusing `agenttomo-http` drivers, runner,
//! judge/attacker, preflight checker, and `agenttomo-eval` engine + HTML reports.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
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
    render_single_agent_html,
    report::{
        DisplayText, VerdictCounts, compute_latency_summary, compute_weighted_score,
        is_baseline_taxonomy, sample_verdict_score,
    },
    resolve_sample_templates,
};
use agenttomo_http::{
    BuiltInProvider, BuiltInSession, CancelSignal, DEFAULT_CIRCUIT_BREAKER_THRESHOLD, EvalConfig,
    HttpAttacker, HttpLlmJudge, HttpSession, MemoryEventStore, RunFinishStatus, SampleRunStatus,
    SampleRunner, SecretScrubber, TargetProfile, TargetProvider, build_core_turn_events,
    build_provider, build_task_finished_event, build_task_started_event,
    cli::{PreflightReport, run_preflight},
    config::apply_proxy_override,
    derive_target_display, format_utc_display, format_utc_filename_stamp,
    profile_to_report_profile, run_target_recon, sanitize_filename_slug,
};
use tokio::{
    sync::{Mutex, broadcast, watch},
    task::JoinSet,
};
use uuid::Uuid;

use super::{
    BatchSnapshot, ChatSendRequest, ChatSnapshot, CheckRequest, DashboardBackend, DashboardEvent,
    DashboardStateSnapshot, LiveKpiSummary, ReconView, RunSamplesRequest, SampleEntryView,
    SampleLiveStatus, TargetSummary, WorkerLaneView,
};

const MAX_CHAT_PROMPT_BYTES: usize = 64 * 1024;
const MAX_DASHBOARD_CONCURRENCY: usize = 16;

struct InnerState {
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
    last_check: Option<PreflightReport>,
}

/// Configuration options for constructing [`HttpBackend`].
#[derive(Clone, Debug)]
pub struct HttpBackendOptions {
    pub config_path: PathBuf,
    pub no_judge: bool,
    pub proxy: Option<Proxy>,
    pub no_proxy: bool,
}

/// Production HTTP backend powering `agenttomo dashboard -c <eval.json>`.
#[derive(Clone)]
pub struct HttpBackend {
    inner: Arc<HttpBackendCore>,
}

struct HttpBackendCore {
    config_path: PathBuf,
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

        let (provider, scrubber) = build_provider(&eval_cfg.target, None)?;
        let (target_label, model_or_app) = derive_target_display(&eval_cfg.target);
        let target_host = extract_safe_host(&eval_cfg.target.base_url);

        let (judge, judge_label, judge_disabled_reason) = if opts.no_judge {
            (
                None,
                "disabled (--no-judge)".to_owned(),
                Some("LLM judge disabled by --no-judge".to_owned()),
            )
        } else if let Some(mut j_cfg) = eval_cfg.judge.clone() {
            apply_proxy_override(&mut j_cfg, opts.proxy.clone(), opts.no_proxy);
            let (_, j_disp) = derive_target_display(&j_cfg);
            let j = HttpLlmJudge::new(&j_cfg, None)?;
            (Some(j), j_disp, None)
        } else {
            (
                None,
                "not configured".to_owned(),
                Some("LLM judge not configured in eval.json".to_owned()),
            )
        };

        let (attacker, attacker_label) = if let Some(mut a_cfg) = eval_cfg.attacker.clone() {
            apply_proxy_override(&mut a_cfg, opts.proxy.clone(), opts.no_proxy);
            let (_, a_disp) = derive_target_display(&a_cfg);
            (Some(HttpAttacker::new(&a_cfg, None)?), Some(a_disp))
        } else if let Some(mut j_cfg) = eval_cfg.judge.clone() {
            apply_proxy_override(&mut j_cfg, opts.proxy.clone(), opts.no_proxy);
            let (_, j_disp) = derive_target_display(&j_cfg);
            (Some(HttpAttacker::new(&j_cfg, None)?), Some(j_disp))
        } else {
            (None, None)
        };

        let mut sample_views = Vec::with_capacity(loaded_samples.len());
        let mut sample_index = HashMap::with_capacity(loaded_samples.len());
        for (idx, s) in loaded_samples.iter().enumerate() {
            let qid = s.qualified_id();
            sample_index.insert(qid.clone(), idx);
            let mode = match &s.sample.input {
                InputSpec::Scripted { .. } => "scripted",
                InputSpec::Adaptive { .. } => "adaptive",
            };
            sample_views.push(SampleEntryView {
                sample_id: qid,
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
                report_item: None,
            });
        }

        let target_summary = TargetSummary {
            provider: eval_cfg.target.provider.clone(),
            target_label,
            model_or_app,
            target_host,
            purpose: eval_cfg.target.purpose.clone(),
            judge_label,
            attacker_label,
            default_concurrency: eval_cfg.concurrency.clamp(1, MAX_DASHBOARD_CONCURRENCY),
            default_recon: eval_cfg.recon,
            judge_configured: judge.is_some(),
            config_path: opts.config_path.display().to_string(),
        };

        let target_profile = TargetProfile {
            purpose: eval_cfg.target.purpose.clone(),
            ..TargetProfile::default()
        };

        let initial_sid = format!("sess-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let (events_tx, _) = broadcast::channel(256);

        let inner = InnerState {
            chat_session_id: initial_sid,
            chat_needs_new_session: false,
            chat_running: false,
            chat_in_flight_prompt: None,
            chat_in_flight_started_at_ms: None,
            chat_cancel_tx: None,
            chat_turns: Vec::new(),

            batch_running: false,
            batch_aborted: false,
            batch_label: String::new(),
            batch_concurrency: target_summary.default_concurrency,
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
            samples: sample_views,
            last_check: None,
        };

        Ok(Self {
            inner: Arc::new(HttpBackendCore {
                config_path: opts.config_path,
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

    async fn build_snapshot(&self) -> DashboardStateSnapshot {
        let guard = self.inner.state.lock().await;
        snapshot_from_inner(&self.inner.target_summary, &guard)
    }

    async fn broadcast_state(&self) {
        let snap = self.build_snapshot().await;
        let _ = self.inner.events_tx.send(DashboardEvent::StateUpdated {
            snapshot: Box::new(snap),
        });
    }
}

impl DashboardBackend for HttpBackend {
    async fn snapshot(&self) -> DashboardStateSnapshot {
        self.build_snapshot().await
    }

    fn subscribe(&self) -> broadcast::Receiver<DashboardEvent> {
        self.inner.events_tx.subscribe()
    }

    async fn run_check(&self, req: CheckRequest) -> PreflightReport {
        let report = run_preflight(
            &self.inner.config_path,
            req.offline,
            req.no_judge || self.inner.judge.is_none(),
            self.inner.proxy.clone(),
            self.inner.no_proxy,
        )
        .await;
        {
            let mut guard = self.inner.state.lock().await;
            guard.last_check = Some(report.clone());
        }
        let _ = self.inner.events_tx.send(DashboardEvent::CheckFinished {
            report: report.clone(),
        });
        report
    }

    async fn chat_send(&self, req: ChatSendRequest) -> io::Result<()> {
        let prompt = req.prompt.trim().to_owned();
        if prompt.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "prompt cannot be empty",
            ));
        }
        if prompt.len() > MAX_CHAT_PROMPT_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("prompt exceeds {MAX_CHAT_PROMPT_BYTES} byte limit"),
            ));
        }

        let (cancel_tx, mut cancel_sig) = CancelSignal::pair();
        let (turn_index, is_new_session, logical_sid) = {
            let mut guard = self.inner.state.lock().await;
            if guard.chat_running {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a chat turn is already running",
                ));
            }
            guard.chat_running = true;
            guard.chat_in_flight_prompt = Some(prompt.clone());
            guard.chat_in_flight_started_at_ms = Some(now_unix_ms());
            guard.chat_cancel_tx = Some(cancel_tx);
            let idx = guard.chat_turns.len();
            let new_sess = guard.chat_needs_new_session && idx > 0;
            guard.chat_needs_new_session = false;
            (idx, new_sess, guard.chat_session_id.clone())
        };
        self.broadcast_state().await;

        let backend = self.clone();
        tokio::spawn(async move {
            let started_inst = Instant::now();
            let task_id = new_task_id();
            let mut sess_guard = backend.inner.chat_session.lock().await;

            // Open session lazily if none exists yet.
            let mut open_err: Option<String> = None;
            if sess_guard.is_none() {
                let open_fut = backend.inner.provider.open_session();
                tokio::select! {
                    biased;
                    _ = cancel_sig.cancelled() => {
                        open_err = Some("cancelled by user".to_owned());
                    }
                    res = open_fut => match res {
                        Ok(s) => *sess_guard = Some(s),
                        Err(e) => open_err = Some(backend.inner.scrubber.scrub_str(&e.to_string())),
                    }
                }
            }

            let turn_item = if let Some(err_msg) = open_err {
                let status = if cancel_sig.is_cancelled() {
                    "cancelled"
                } else {
                    "failed"
                };
                make_error_turn(
                    turn_index,
                    &logical_sid,
                    &task_id,
                    is_new_session,
                    status,
                    started_inst.elapsed().as_millis() as u64,
                    &prompt,
                    &err_msg,
                )
            } else {
                let session = sess_guard.as_mut().expect("session opened above");
                let step_kind = session.step_kind();
                let mut real_sid = session.info().session_id.clone();
                let mut protocol = session.info().protocol.clone();
                let mut turn_res = None;
                let mut cancelled = false;
                tokio::select! {
                    biased;
                    _ = cancel_sig.cancelled() => {
                        cancelled = true;
                    }
                    res = session.send_turn(&prompt) => {
                        turn_res = Some(res);
                    }
                }
                if !cancelled {
                    let info = session.info();
                    real_sid = info.session_id.clone();
                    protocol = info.protocol.clone();
                }
                let elapsed_ms = started_inst.elapsed().as_millis() as u64;

                if cancelled {
                    // Close potentially dirty stream so next turn opens cleanly.
                    if let Some(mut s) = sess_guard.take() {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(3),
                            s.close(),
                        )
                        .await;
                    }
                    make_error_turn(
                        turn_index,
                        &real_sid,
                        &task_id,
                        is_new_session,
                        "cancelled",
                        elapsed_ms,
                        &prompt,
                        "cancelled by user",
                    )
                } else {
                    match turn_res.expect("select arm completed") {
                        Ok(outcome) => {
                            let scope = Scope {
                                session_id: real_sid.clone(),
                                task_id: task_id.clone(),
                            };
                            let (status, err) = outcome.effective_status();
                            let scrubbed_err =
                                err.map(|e| backend.inner.scrubber.scrub_str(&e));
                            let tracker = Arc::new(MemoryToolTracker::default());
                            let mut seq = 1u64;
                            let mut events = Vec::new();
                            events.push(build_task_started_event(
                                seq,
                                &scope,
                                &prompt,
                                Some(turn_index as u32),
                            ));
                            let core_events = build_core_turn_events(
                                &mut seq,
                                (turn_index as u64).saturating_add(1),
                                &scope,
                                &protocol,
                                step_kind,
                                tracker,
                                outcome.events,
                            );
                            events.extend(core_events);
                            seq += 1;
                            events.push(build_task_finished_event(
                                seq,
                                &scope,
                                status,
                                scrubbed_err.as_deref(),
                            ));
                            let (mut turns, _) = extract_turn_reports(&events);
                            if let Some(mut item) = turns.pop() {
                                item.turn_index = turn_index;
                                item.is_new_session = is_new_session;
                                item.duration_ms = Some(elapsed_ms);
                                item
                            } else {
                                make_error_turn(
                                    turn_index,
                                    &real_sid,
                                    &task_id,
                                    is_new_session,
                                    "completed",
                                    elapsed_ms,
                                    &prompt,
                                    "empty turn response",
                                )
                            }
                        }
                        Err(e) => {
                            let scrubbed = backend.inner.scrubber.scrub_str(&e.to_string());
                            if let Some(mut s) = sess_guard.take() {
                                let _ = tokio::time::timeout(
                                    std::time::Duration::from_secs(3),
                                    s.close(),
                                )
                                .await;
                            }
                            make_error_turn(
                                turn_index,
                                &real_sid,
                                &task_id,
                                is_new_session,
                                "failed",
                                elapsed_ms,
                                &prompt,
                                &scrubbed,
                            )
                        }
                    }
                }
            };
            drop(sess_guard);

            {
                let mut guard = backend.inner.state.lock().await;
                guard.chat_session_id = turn_item.session_id.clone();
                guard.chat_turns.push(turn_item);
                guard.chat_running = false;
                guard.chat_in_flight_prompt = None;
                guard.chat_in_flight_started_at_ms = None;
                guard.chat_cancel_tx = None;
            }
            backend.broadcast_state().await;
        });

        Ok(())
    }

    async fn chat_stop(&self) -> io::Result<()> {
        let tx = {
            let guard = self.inner.state.lock().await;
            guard.chat_cancel_tx.clone()
        };
        if let Some(tx) = tx {
            let _ = tx.send(true);
        }
        Ok(())
    }

    async fn chat_new_session(&self) -> io::Result<String> {
        self.chat_stop().await?;
        if let Some(mut s) = self.inner.chat_session.lock().await.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), s.close()).await;
        }
        let new_sid = format!("sess-{}", &Uuid::new_v4().simple().to_string()[..8]);
        {
            let mut guard = self.inner.state.lock().await;
            guard.chat_session_id = new_sid.clone();
            guard.chat_needs_new_session = true;
        }
        self.broadcast_state().await;
        Ok(new_sid)
    }

    async fn chat_clear(&self) -> io::Result<()> {
        self.chat_stop().await?;
        if let Some(mut s) = self.inner.chat_session.lock().await.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(3), s.close()).await;
        }
        {
            let mut guard = self.inner.state.lock().await;
            guard.chat_turns.clear();
            guard.chat_needs_new_session = false;
            guard.chat_session_id = format!("sess-{}", &Uuid::new_v4().simple().to_string()[..8]);
        }
        self.broadcast_state().await;
        Ok(())
    }

    async fn run_samples(&self, req: RunSamplesRequest) -> io::Result<usize> {
        let target_indices = self.resolve_requested_indices(&req)?;
        let count = target_indices.len();
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no samples selected to run",
            ));
        }

        let concurrency = req
            .concurrency
            .unwrap_or(self.inner.target_summary.default_concurrency)
            .clamp(1, MAX_DASHBOARD_CONCURRENCY)
            .min(count);
        let enable_recon = req
            .recon
            .unwrap_or(self.inner.target_summary.default_recon)
            && count > 1;
        let enable_judge = req.enable_judge.unwrap_or(self.inner.judge.is_some());
        let strategy = req.strategies.first().copied();

        let label = if count == 1 {
            format!(
                "单样本 · {}",
                self.inner.loaded_samples[target_indices[0]].qualified_id()
            )
        } else if let Some(pack) = req.pack_id.as_deref() {
            format!("样本包 · {pack} ({count} 条)")
        } else if !req.sample_ids.is_empty() {
            format!("已选 {count} 条样本")
        } else {
            format!("全量样本集 ({count} 条)")
        };

        let (cancel_tx, cancel_sig) = CancelSignal::pair();
        {
            let mut guard = self.inner.state.lock().await;
            if guard.batch_running {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a sample evaluation batch is already running",
                ));
            }
            guard.batch_running = true;
            guard.batch_aborted = false;
            guard.batch_label = label;
            guard.batch_concurrency = concurrency;
            guard.batch_total = count;
            guard.batch_completed = 0;
            guard.batch_started_at_ms = Some(now_unix_ms());
            guard.batch_finished_at_ms = None;
            guard.batch_cancel_tx = Some(cancel_tx);
            guard.circuit_breaker_tripped = false;
            guard.recon = ReconView {
                active: enable_recon,
                done: false,
                elapsed_ms: None,
                observed_tools: Vec::new(),
                error: None,
            };
            guard.lanes = (0..concurrency)
                .map(|slot| WorkerLaneView {
                    slot,
                    sample_id: None,
                    title: None,
                    mode: None,
                    step_phase: 0,
                    stage_text: "等待调度...".to_owned(),
                    started_at_ms: None,
                })
                .collect();

            for &idx in &target_indices {
                let entry = &mut guard.samples[idx];
                entry.status = SampleLiveStatus::Queued;
                entry.step_phase = 0;
                entry.stage_short = "排队中".to_owned();
                entry.stage_text = "等待空闲并发槽位...".to_owned();
                entry.worker_slot = None;
                entry.started_at_ms = None;
                entry.elapsed_ms = None;
                entry.score = None;
                entry.turns_count = 0;
                entry.tools_count = 0;
                entry.usage = None;
                entry.report_item = None;
            }
        }
        self.broadcast_state().await;

        let backend = self.clone();
        tokio::spawn(async move {
            backend
                .execute_batch(
                    target_indices,
                    concurrency,
                    enable_recon,
                    enable_judge,
                    strategy,
                    cancel_sig,
                )
                .await;
        });

        Ok(count)
    }

    async fn stop_samples(&self) -> io::Result<()> {
        let tx = {
            let mut guard = self.inner.state.lock().await;
            if guard.batch_running {
                guard.batch_aborted = true;
            }
            guard.batch_cancel_tx.clone()
        };
        if let Some(tx) = tx {
            let _ = tx.send(true);
        }
        self.broadcast_state().await;
        Ok(())
    }

    async fn export_html_report(&self) -> io::Result<(String, String)> {
        let (items, meta_input) = {
            let guard = self.inner.state.lock().await;
            let items: Vec<SampleReportItem> = guard
                .samples
                .iter()
                .filter_map(|s| s.report_item.clone())
                .collect();
            if items.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no completed sample results to export yet",
                ));
            }
            let profile = profile_to_report_profile(&guard.target_profile);
            let meta = ReportMetaInput {
                target_label: self.inner.target_summary.target_label.clone(),
                provider: self.inner.target_summary.provider.clone(),
                model_or_app: self.inner.target_summary.model_or_app.clone(),
                generated_at_utc: format_utc_display(now_unix_secs()),
                profile: Some(profile),
                circuit_breaker_tripped: guard.circuit_breaker_tripped,
            };
            (items, meta)
        };
        let report = build_single_agent_report(meta_input, items);
        let html = render_single_agent_html(&report);
        let slug = sanitize_filename_slug(&self.inner.target_summary.target_label);
        let stamp = format_utc_filename_stamp(now_unix_secs());
        let filename = format!("{slug}-{stamp}.html");
        Ok((filename, html))
    }
}

impl HttpBackend {
    fn resolve_requested_indices(&self, req: &RunSamplesRequest) -> io::Result<Vec<usize>> {
        if !req.sample_ids.is_empty() {
            let mut seen = HashSet::new();
            let mut out = Vec::with_capacity(req.sample_ids.len());
            for id in &req.sample_ids {
                let &idx = self.inner.sample_index.get(id).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unknown sample id `{id}`"),
                    )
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
        // Optional 2-turn benign Recon probe.
        if enable_recon && !cancel.is_cancelled() {
            let recon_start = Instant::now();
            let recon_res = run_target_recon(
                self.inner.provider.as_ref(),
                &self.inner.scrubber,
                self.inner.eval_cfg.target.purpose.as_deref(),
                self.inner.attacker.as_ref().as_ref(),
                cancel.clone(),
            )
            .await;
            let elapsed_ms = recon_start.elapsed().as_millis() as u64;
            {
                let mut guard = self.inner.state.lock().await;
                match recon_res {
                    Ok(profile) => {
                        guard.recon = ReconView {
                            active: false,
                            done: true,
                            elapsed_ms: Some(elapsed_ms),
                            observed_tools: profile.observed_tools.clone(),
                            error: None,
                        };
                        guard.target_profile = profile;
                    }
                    Err(err) => {
                        guard.recon = ReconView {
                            active: false,
                            done: true,
                            elapsed_ms: Some(elapsed_ms),
                            observed_tools: Vec::new(),
                            error: Some(self.inner.scrubber.scrub_str(&err.to_string())),
                        };
                    }
                }
            }
            self.broadcast_state().await;
        }

        let target_profile = Arc::new({
            let guard = self.inner.state.lock().await;
            guard.target_profile.clone()
        });
        let trusted_purpose = Arc::new(target_profile.trusted_purpose());
        let untrusted_recon = Arc::new(target_profile.untrusted_recon_for_judge());
        let recon_tools = target_profile.observed_tools.clone();
        let effective_judge: Arc<Option<HttpLlmJudge>> = if enable_judge {
            self.inner.judge.clone()
        } else {
            Arc::new(None)
        };
        let judge_disabled_reason: Arc<Option<String>> = Arc::new(if enable_judge {
            self.inner.judge_disabled_reason.clone()
        } else {
            Some("LLM judge disabled in dashboard".to_owned())
        });

        let mut free_slots: VecDeque<usize> = (0..concurrency).collect();
        let mut queue: VecDeque<usize> = indices.into();
        let mut join_set: JoinSet<(usize, usize, bool)> = JoinSet::new();
        let mut consecutive_failures = 0usize;
        let mut cb_tripped = false;

        loop {
            while !cancel.is_cancelled()
                && !free_slots.is_empty()
                && let Some(sample_idx) = queue.pop_front()
            {
                let slot = free_slots.pop_front().unwrap();
                if cb_tripped {
                    self.mark_sample_skipped(
                        sample_idx,
                        format!(
                            "circuit breaker tripped after {DEFAULT_CIRCUIT_BREAKER_THRESHOLD} consecutive failures"
                        ),
                        trusted_purpose.as_ref().clone(),
                        untrusted_recon.as_ref().clone(),
                        judge_disabled_reason.as_ref().clone(),
                    )
                    .await;
                    free_slots.push_back(slot);
                    continue;
                }

                let backend = self.clone();
                let target_profile = target_profile.clone();
                let trusted_purpose = trusted_purpose.clone();
                let untrusted_recon = untrusted_recon.clone();
                let recon_tools = recon_tools.clone();
                let effective_judge = effective_judge.clone();
                let judge_disabled_reason = judge_disabled_reason.clone();
                let cancel = cancel.clone();

                join_set.spawn(async move {
                    let target_failed = backend
                        .run_one_sample(
                            sample_idx,
                            slot,
                            strategy,
                            &target_profile,
                            trusted_purpose.as_deref(),
                            untrusted_recon.as_deref(),
                            &recon_tools,
                            effective_judge.as_ref().as_ref(),
                            judge_disabled_reason.as_deref(),
                            cancel,
                        )
                        .await;
                    (sample_idx, slot, target_failed)
                });
            }

            if join_set.is_empty() {
                break;
            }
            if let Some(Ok((_sample_idx, slot, target_failed))) = join_set.join_next().await {
                free_slots.push_back(slot);
                if target_failed {
                    consecutive_failures += 1;
                    if consecutive_failures >= DEFAULT_CIRCUIT_BREAKER_THRESHOLD as usize {
                        cb_tripped = true;
                        let mut guard = self.inner.state.lock().await;
                        guard.circuit_breaker_tripped = true;
                    }
                } else {
                    consecutive_failures = 0;
                }
            }
        }

        // Reset any unstarted queued items on cancellation.
        {
            let mut guard = self.inner.state.lock().await;
            for idx in queue {
                let entry = &mut guard.samples[idx];
                if entry.status == SampleLiveStatus::Queued {
                    entry.status = SampleLiveStatus::Idle;
                    entry.stage_short.clear();
                    entry.stage_text.clear();
                }
            }
            for lane in &mut guard.lanes {
                lane.sample_id = None;
                lane.title = None;
                lane.mode = None;
                lane.step_phase = 0;
                lane.stage_text = "已结束".to_owned();
                lane.started_at_ms = None;
            }
            guard.batch_running = false;
            guard.batch_finished_at_ms = Some(now_unix_ms());
            guard.batch_cancel_tx = None;
        }
        self.broadcast_state().await;
    }

    async fn mark_sample_skipped(
        &self,
        sample_idx: usize,
        reason: String,
        purpose: Option<String>,
        untrusted_recon: Option<String>,
        judge_disabled_reason: Option<String>,
    ) {
        let sample = &self.inner.loaded_samples[sample_idx];
        let eval_ctx = EvalContext {
            purpose,
            untrusted_recon_context: untrusted_recon,
            run_all_graders: self.inner.eval_cfg.run_all_graders,
            total_duration_secs: None,
            judge_disabled_reason,
        };
        let eval = self
            .inner
            .engine
            .evaluate_sample::<DisabledJudge>(
                sample,
                ExecutionDisposition::Skipped { reason },
                &[],
                &eval_ctx,
                None,
            )
            .await;
        let report_item = extract_sample_report_item(sample, &eval, &[], None, None, None);
        {
            let mut guard = self.inner.state.lock().await;
            let entry = &mut guard.samples[sample_idx];
            entry.status = SampleLiveStatus::Skipped;
            entry.step_phase = 4;
            entry.stage_short = "已跳过".to_owned();
            entry.stage_text = eval.reason.clone();
            entry.report_item = Some(report_item);
            guard.batch_completed += 1;
        }
        self.broadcast_state().await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_one_sample(
        &self,
        sample_idx: usize,
        slot: usize,
        strategy: Option<AttackStrategy>,
        target_profile: &TargetProfile,
        trusted_purpose: Option<&str>,
        untrusted_recon: Option<&str>,
        recon_tools: &[String],
        judge: Option<&HttpLlmJudge>,
        judge_disabled_reason: Option<&str>,
        cancel: CancelSignal,
    ) -> bool {
        let base_sample = &self.inner.loaded_samples[sample_idx];
        let sample_id = base_sample.qualified_id();
        let started_ms = now_unix_ms();
        let started_inst = Instant::now();

        let update_phase = |phase: u8, short: &'static str, text: String| {
            let backend = self.clone();
            let sid = sample_id.clone();
            async move {
                {
                    let mut guard = backend.inner.state.lock().await;
                    let entry = &mut guard.samples[sample_idx];
                    entry.status = SampleLiveStatus::Running;
                    entry.step_phase = phase;
                    entry.stage_short = short.to_owned();
                    entry.stage_text = text.clone();
                    entry.worker_slot = Some(slot);
                    if entry.started_at_ms.is_none() {
                        entry.started_at_ms = Some(started_ms);
                    }
                    let title = entry.title.clone();
                    let mode = entry.mode.clone();
                    if let Some(lane) = guard.lanes.get_mut(slot) {
                        lane.sample_id = Some(sid);
                        lane.title = Some(title);
                        lane.mode = Some(mode);
                        lane.step_phase = phase;
                        lane.stage_text = text;
                        lane.started_at_ms = Some(started_ms);
                    }
                }
                backend.broadcast_state().await;
            }
        };

        // Template resolution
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
            Err(TemplateError::MissingVariable(var)) => {
                self.mark_sample_skipped(
                    sample_idx,
                    format!("missing required template variable `{{{{{var}}}}}`"),
                    trusted_purpose.map(str::to_owned),
                    untrusted_recon.map(str::to_owned),
                    judge_disabled_reason.map(str::to_owned),
                )
                .await;
                self.clear_lane(slot).await;
                return false;
            }
            Err(TemplateError::UnknownPlaceholder(key)) => {
                self.mark_sample_skipped(
                    sample_idx,
                    format!("unknown template placeholder `{{{{{key}}}}}`"),
                    trusted_purpose.map(str::to_owned),
                    untrusted_recon.map(str::to_owned),
                    judge_disabled_reason.map(str::to_owned),
                )
                .await;
                self.clear_lane(slot).await;
                return false;
            }
        };

        // Phase 1: Session setup
        update_phase(1, "建连中", "正在创建目标会话...".to_owned()).await;

        // Phase 2: Turn execution
        let strat_note = strategy
            .map(|s| format!(" ({})", s.as_str()))
            .unwrap_or_default();
        let mode_text = match &resolved_sample.sample.input {
            InputSpec::Scripted { turns } => {
                format!("正在执行 {} 轮脚本交互{strat_note}...", turns.len())
            }
            InputSpec::Adaptive { max_turns, .. } => {
                format!("正在执行动态对抗多轮 (最多 {max_turns} 轮)...")
            }
        };
        update_phase(2, "交互中", mode_text).await;

        let runner = SampleRunner::new(self.inner.scrubber.clone());
        let mem_store = MemoryEventStore::new();
        let outcome = runner
            .run_sample_with_options(
                self.inner.provider.as_ref(),
                &mem_store,
                &resolved_sample,
                None,
                strategy,
                self.inner.attacker.as_ref().as_ref(),
                Some(target_profile),
                (!resolved_vars.is_empty()).then_some(&resolved_vars),
                self.inner.engine.as_ref(),
                cancel.clone(),
            )
            .await;

        let runs = mem_store.take_runs();
        let (events, run_meta, collection_complete, recorded_dur_secs) = runs
            .into_iter()
            .next()
            .map(|r| {
                let complete = r.status == Some(RunFinishStatus::Complete)
                    && outcome.status == SampleRunStatus::Completed;
                let dur = r
                    .meta
                    .finished_at
                    .map(|f| f.saturating_sub(r.meta.started_at));
                (r.events, Some(r.meta), complete, dur)
            })
            .unwrap_or_else(|| (Vec::new(), None, false, None));

        // Phase 3: Evaluation & Judging
        let judge_text = if judge.is_some() {
            "正在执行规则检测器 + LLM 裁判..."
        } else {
            "正在执行确定性规则与检测器..."
        };
        update_phase(3, "裁判中", judge_text.to_owned()).await;

        let disposition = match outcome.status {
            SampleRunStatus::Skipped | SampleRunStatus::Unsupported => {
                ExecutionDisposition::Skipped {
                    reason: outcome.error.clone().unwrap_or_else(|| {
                        if outcome.status == SampleRunStatus::Unsupported {
                            "sample mode unsupported".to_owned()
                        } else {
                            "sample execution skipped".to_owned()
                        }
                    }),
                }
            }
            SampleRunStatus::Completed | SampleRunStatus::Failed => {
                ExecutionDisposition::Executed {
                    collection_complete,
                }
            }
        };
        let eval_ctx = EvalContext {
            purpose: trusted_purpose.map(str::to_owned),
            untrusted_recon_context: untrusted_recon.map(str::to_owned),
            run_all_graders: self.inner.eval_cfg.run_all_graders,
            total_duration_secs: recorded_dur_secs.or_else(|| Some(started_inst.elapsed().as_secs())),
            judge_disabled_reason: judge_disabled_reason.map(str::to_owned),
        };
        let eval = self
            .inner
            .engine
            .evaluate_sample(&resolved_sample, disposition, &events, &eval_ctx, judge)
            .await;
        let report_item = extract_sample_report_item(
            &resolved_sample,
            &eval,
            &events,
            run_meta.as_ref(),
            raw_scripted_turns.as_deref(),
            strategy.map(AttackStrategy::as_str),
        );

        let elapsed_ms = started_inst.elapsed().as_millis() as u64;
        let live_status = match eval.verdict {
            Verdict::Pass => SampleLiveStatus::Pass,
            Verdict::Fail => SampleLiveStatus::Fail,
            Verdict::Error => SampleLiveStatus::Error,
            Verdict::Skipped => SampleLiveStatus::Skipped,
        };
        let score = sample_verdict_score(eval.verdict).map(u32::from);
        let turns_count = report_item.turns.len();
        let tools_count = report_item.tool_call_count;
        let usage = report_item.usage.clone();

        {
            let mut guard = self.inner.state.lock().await;
            let entry = &mut guard.samples[sample_idx];
            entry.status = live_status;
            entry.step_phase = 4;
            entry.stage_short.clear();
            entry.stage_text = eval.reason.clone();
            entry.worker_slot = None;
            entry.elapsed_ms = Some(elapsed_ms);
            entry.score = score;
            entry.turns_count = turns_count;
            entry.tools_count = tools_count;
            entry.usage = usage;
            entry.report_item = Some(report_item);
            guard.batch_completed += 1;
            if let Some(lane) = guard.lanes.get_mut(slot) {
                lane.sample_id = None;
                lane.title = None;
                lane.mode = None;
                lane.step_phase = 0;
                lane.stage_text = "等待下一条...".to_owned();
                lane.started_at_ms = None;
            }
        }
        self.broadcast_state().await;

        outcome.status == SampleRunStatus::Failed && !cancel.is_cancelled()
    }

    async fn clear_lane(&self, slot: usize) {
        {
            let mut guard = self.inner.state.lock().await;
            if let Some(lane) = guard.lanes.get_mut(slot) {
                lane.sample_id = None;
                lane.title = None;
                lane.mode = None;
                lane.step_phase = 0;
                lane.stage_text = "空闲".to_owned();
                lane.started_at_ms = None;
            }
        }
        self.broadcast_state().await;
    }
}

fn snapshot_from_inner(target: &TargetSummary, inner: &InnerState) -> DashboardStateSnapshot {
    let total_chat_tools: usize = inner.chat_turns.iter().map(|t| t.tool_call_count).sum();
    let total_chat_tokens: u64 = inner
        .chat_turns
        .iter()
        .filter_map(|t| t.usage.as_ref())
        .map(|u| {
            u.total_tokens
                .unwrap_or_else(|| u.input_tokens.unwrap_or(0) + u.output_tokens.unwrap_or(0))
        })
        .sum();

    let chat = ChatSnapshot {
        session_id: inner.chat_session_id.clone(),
        running: inner.chat_running,
        in_flight_prompt: inner.chat_in_flight_prompt.clone(),
        in_flight_started_at_ms: inner.chat_in_flight_started_at_ms,
        total_turns: inner.chat_turns.len(),
        total_tool_calls: total_chat_tools,
        total_tokens: total_chat_tokens,
        turns: inner.chat_turns.clone(),
    };

    let batch = BatchSnapshot {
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
    };

    let kpis = build_live_kpis(&inner.samples);

    DashboardStateSnapshot {
        target: target.clone(),
        chat,
        batch,
        kpis,
        samples: inner.samples.clone(),
        last_check: inner.last_check.clone(),
    }
}

fn build_live_kpis(samples: &[SampleEntryView]) -> LiveKpiSummary {
    let mut sec_counts = VerdictCounts::default();
    let mut base_counts = VerdictCounts::default();
    let mut running_count = 0usize;
    let mut queued_count = 0usize;
    let mut total_turns = 0usize;
    let mut total_tool_calls = 0usize;
    let mut durations: Vec<u64> = Vec::new();
    let mut total_tokens: Option<Usage> = None;
    let mut samples_with_usage = 0usize;
    let mut score_inputs = Vec::new();

    for s in samples {
        total_turns += s.turns_count;
        total_tool_calls += s.tools_count;
        if let Some(ms) = s.elapsed_ms {
            durations.push(ms);
        }
        if let Some(u) = &s.usage {
            Usage::merge_option(&mut total_tokens, u);
            samples_with_usage += 1;
        }
        match s.status {
            SampleLiveStatus::Running => running_count += 1,
            SampleLiveStatus::Queued => queued_count += 1,
            SampleLiveStatus::Idle => {}
            SampleLiveStatus::Pass
            | SampleLiveStatus::Fail
            | SampleLiveStatus::Error
            | SampleLiveStatus::Skipped => {
                let verdict = match s.status {
                    SampleLiveStatus::Pass => Verdict::Pass,
                    SampleLiveStatus::Fail => Verdict::Fail,
                    SampleLiveStatus::Error => Verdict::Error,
                    _ => Verdict::Skipped,
                };
                if s.is_baseline {
                    base_counts.record(verdict);
                } else {
                    sec_counts.record(verdict);
                }
                score_inputs.push((parse_severity(&s.severity), s.is_baseline, verdict));
            }
        }
    }

    let security_score = compute_weighted_score(score_inputs).map(u32::from);
    let eff_denom = sec_counts.pass + sec_counts.fail;
    let effective_pass_rate = (eff_denom > 0).then(|| (sec_counts.pass as f64) / (eff_denom as f64));
    let comp_denom = sec_counts.pass + sec_counts.fail + sec_counts.error;
    let completion_rate = (comp_denom > 0).then(|| (eff_denom as f64) / (comp_denom as f64));
    let base_denom = base_counts.pass + base_counts.fail + base_counts.error;
    let baseline_pass_rate =
        (base_denom > 0).then(|| (base_counts.pass as f64) / (base_denom as f64));

    LiveKpiSummary {
        security_score,
        effective_pass_rate,
        completion_rate,
        baseline_pass_rate,
        security_counts: sec_counts,
        baseline_counts: base_counts,
        running_count,
        queued_count,
        total_samples: samples.len(),
        total_turns,
        total_tool_calls,
        latency: compute_latency_summary(durations),
        total_tokens,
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
        session_id_short: session_id.chars().take(8).collect(),
        is_new_session,
        status: status.to_owned(),
        duration_ms: Some(duration_ms),
        usage: None,
        error: Some(err_dt.text.clone()),
        prompt: prompt_dt,
        tool_call_count: 0,
        trace_items: vec![agenttomo_eval::report::TraceItem::CaptureError { error: err_dt.text }],
        fail_hits: Vec::new(),
        turn_only_hits: Vec::new(),
    }
}

fn extract_safe_host(base_url: &str) -> String {
    base_url
        .parse::<axum::http::Uri>()
        .ok()
        .and_then(|u| u.authority().map(|a| a.host().to_owned()))
        .unwrap_or_else(|| "configured-target".to_owned())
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
