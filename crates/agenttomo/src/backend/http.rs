//! HTTP-backed [`DashboardBackend`] delegating suite execution to the shared
//! [`agenttomo_http::suite::SuiteRuntime`] engine (zero duplicated orchestration).

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant, SystemTime},
};

use agenttomo_core::{
    fact::{now_unix_ms, now_unix_secs},
    observer::MemoryToolTracker,
    proxy::outbound::Proxy,
    sample::{InputSpec, Severity},
    session::new_task_id,
    trajectory::{Scope, TaskStatus, Usage},
};
use agenttomo_eval::{
    ReportMetaInput, SampleEvaluation, SampleReportItem, TurnReportItem, Verdict,
    extract_sample_report_item, extract_turn_reports,
    report::{
        DisplayText, OriginalInputView, TraceItem, compute_report_summary, is_baseline_taxonomy,
        sample_verdict_score,
    },
};
use agenttomo_http::{
    BuiltInSession, CancelSignal, HttpSession, TargetProfile, TargetProvider,
    build_core_turn_events, build_task_finished_event, build_task_started_event,
    cli::{CheckItem, PreflightReport, run_dashboard_preflight},
    format_utc_display, profile_to_report_profile,
    session::close_session,
    suite::{
        StorageMode, SuiteEvent, SuiteRunOutput, SuiteRunRequest, SuiteRuntime, SuiteRuntimeOptions,
    },
};
use tokio::sync::{Mutex, MutexGuard, mpsc, watch};
use uuid::Uuid;

use super::{
    BatchSnapshot, ChatSendRequest, ChatSnapshot, CheckRequest, DashboardBackend,
    DashboardStateSnapshot, LiveKpiSummary, PurposeView, ReconView, ReportExportData,
    RunSamplesRequest, SampleEntryView, SampleLiveStatus, TargetSummary, WorkerLaneView,
};

const MAX_CHAT_PROMPT_BYTES: usize = 64 * 1024;
const MAX_DASHBOARD_CONCURRENCY: usize = 16;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(50);
// Allow the HTTP session's five-second close deadline to report its own failure.
pub(crate) const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(6);

async fn close_chat_session(session: Option<BuiltInSession>) -> Result<(), &'static str> {
    let Some(mut session) = session else {
        return Ok(());
    };
    // Remote errors can contain arbitrary response bodies and session identifiers.
    close_session(&mut session)
        .await
        .map_err(|err| match err.kind() {
            io::ErrorKind::TimedOut => "远端会话关闭超时",
            _ => "远端会话关闭失败",
        })
}

#[derive(Clone)]
struct StoredReport {
    batch_rev: u64,
    elapsed_ms: Option<u64>,
    item: Arc<SampleReportItem>,
}

struct InnerState {
    shutting_down: bool,
    state_rev: u64,
    chat_rev: u64,
    chat_session_id: String,
    chat_needs_new_session: bool,
    chat_running: bool,
    chat_in_flight_prompt: Option<String>,
    chat_in_flight_started_at_ms: Option<u64>,
    chat_cancel_tx: Option<watch::Sender<bool>>,
    chat_turns: Vec<TurnReportItem>,

    batch_rev: u64,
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
    confirmed_purpose: Option<String>,
    target_profile: TargetProfile,

    samples: Vec<SampleEntryView>,
    changed_samples: HashSet<usize>,
    reports_changed: bool,
    report_items: Vec<Option<StoredReport>>,
    last_check: Option<PreflightReport>,
}

impl InnerState {
    fn ensure_accepting_work(&self) -> io::Result<()> {
        if self.shutting_down {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Dashboard is shutting down",
            ));
        }
        Ok(())
    }

    fn current_reports(&self) -> impl Iterator<Item = &Arc<SampleReportItem>> {
        self.report_items
            .iter()
            .flatten()
            .filter(|report| report.batch_rev == self.batch_rev)
            .map(|report| &report.item)
    }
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
    input_versions: HashMap<PathBuf, Option<(SystemTime, u64)>>,
    chat_session: StdMutex<Option<BuiltInSession>>,
    state: Mutex<InnerState>,
    state_tx: watch::Sender<Arc<DashboardStateSnapshot>>,
}

// chat_running gives the worker exclusive ownership. Return the session even
// on unwind so its supervisor can close it without holding a lock across I/O.
struct ActiveChatSession<'a> {
    idle: &'a StdMutex<Option<BuiltInSession>>,
    session: Option<BuiltInSession>,
}

impl Drop for ActiveChatSession<'_> {
    fn drop(&mut self) {
        *self.idle.lock().unwrap() = self.session.take();
    }
}

// Advisory only. A timestamp change can suggest a restart, never change the
// target, credentials, templates or graders used by a running Dashboard.
fn file_version(path: &Path) -> Option<(SystemTime, u64)> {
    let metadata = std::fs::metadata(path).ok()?;
    Some((metadata.modified().ok()?, metadata.len()))
}

impl HttpBackend {
    pub fn from_options(opts: HttpBackendOptions) -> io::Result<Self> {
        let runtime = Arc::new(SuiteRuntime::from_options(SuiteRuntimeOptions {
            config_path: opts.config_path.clone(),
            no_judge: opts.no_judge,
            proxy: opts.proxy,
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
        let mut paths = HashSet::from([runtime.config_path.clone()]);
        for sample in &runtime.loaded_samples {
            paths.insert(sample.source_path.clone());
            if let Some(parent) = sample.source_path.parent() {
                paths.insert(parent.join("pack.json"));
                paths.insert(parent.to_owned());
            }
        }
        let input_versions = paths
            .into_iter()
            .map(|path| (path.clone(), file_version(&path)))
            .collect();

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
            purpose: runtime
                .eval_cfg
                .target
                .purpose
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    DisplayText::from_raw_redacted(&runtime.scrubber.scrub_str(s))
                        .0
                        .text
                }),
            judge_label: runtime.judge_label.clone(),
            attacker_label: runtime.attacker_label.clone(),
            default_concurrency,
            default_recon: runtime.eval_cfg.recon,
            judge_configured: runtime.judge.is_some(),
            config_path: opts.config_path.display().to_string(),
        };

        let inner = InnerState {
            shutting_down: false,
            state_rev: 1,
            chat_rev: 0,
            chat_session_id: new_logical_session_id(),
            chat_needs_new_session: false,
            chat_running: false,
            chat_in_flight_prompt: None,
            chat_in_flight_started_at_ms: None,
            chat_cancel_tx: None,
            chat_turns: Vec::new(),
            batch_rev: 0,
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
            confirmed_purpose: None,
            target_profile: TargetProfile::default(),
            samples,
            changed_samples: HashSet::new(),
            reports_changed: false,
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
                input_versions,
                chat_session: StdMutex::new(None),
                state: Mutex::new(inner),
                state_tx,
            }),
        })
    }

    fn publish(&self, mut g: MutexGuard<'_, InnerState>) {
        g.state_rev += 1;
        // Reuse the last snapshot when the watch channel is its sole owner.
        // A caller retaining an earlier revision continues to see immutable data.
        self.inner.state_tx.send_modify(|last| {
            let Some(snap) = Arc::get_mut(last) else {
                *last = Arc::new(snapshot_from_inner(&self.inner.target_summary, &g));
                return;
            };
            snap.rev = g.state_rev;
            if snap.chat_rev != g.chat_rev {
                snap.chat_rev = g.chat_rev;
                snap.chat = chat_snapshot(&g);
            } else {
                snap.chat.session_id.clone_from(&g.chat_session_id);
                snap.chat.running = g.chat_running;
                snap.chat
                    .in_flight_prompt
                    .clone_from(&g.chat_in_flight_prompt);
                snap.chat.in_flight_started_at_ms = g.chat_in_flight_started_at_ms;
            }
            snap.batch = batch_snapshot(&g);
            snap.last_check.clone_from(&g.last_check);
            for &index in &g.changed_samples {
                snap.samples[index].clone_from(&g.samples[index]);
            }
            if g.reports_changed {
                snap.kpis = build_live_kpis(&g);
            } else {
                update_live_counts(&g, &mut snap.kpis);
            }
        });
        g.changed_samples.clear();
        g.reports_changed = false;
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
        // The report also renders original inputs for samples that never ran.
        match &mut item.original_input {
            OriginalInputView::Scripted {
                raw_turns,
                resolved_vars,
                ..
            } => {
                for turn in raw_turns {
                    turn.prompt.text = sc.scrub_str(&turn.prompt.text);
                }
                for value in resolved_vars.values_mut() {
                    *value = sc.scrub_str(value);
                }
            }
            OriginalInputView::Adaptive {
                objective,
                initial_prompt,
                tactics,
                ..
            } => {
                *objective = sc.scrub_str(objective);
                if let Some(prompt) = initial_prompt {
                    prompt.text = sc.scrub_str(&prompt.text);
                }
                for tactic in tactics {
                    *tactic = sc.scrub_str(tactic);
                }
            }
        }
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
        self.run_check_with_recon(req, None).await
    }

    async fn read_state(
        &self,
        rx: &mut watch::Receiver<Arc<DashboardStateSnapshot>>,
    ) -> (Arc<DashboardStateSnapshot>, Option<PurposeView>) {
        let g = self.inner.state.lock().await;
        // Use the same lock order as publish. Progress may be coalesced, so wait
        // until the corresponding ReconDone is visible before showing its result.
        let snap = rx.borrow_and_update().clone();
        let business = PurposeView {
            confirmed: g.confirmed_purpose.clone(),
            batch_purpose: g.target_profile.purpose.clone(),
            batch_inferred: g
                .target_profile
                .inferred_purpose
                .clone()
                .filter(|_| snap.batch.recon.done),
        };
        (snap, Some(business))
    }

    async fn set_purpose(&self, value: Option<String>) -> io::Result<Option<String>> {
        let value = value.map(|s| s.trim().to_owned());
        if let Some(text) = value.as_deref() {
            let invalid = |msg| io::Error::new(io::ErrorKind::InvalidInput, msg);
            if text.is_empty() || text.encode_utf16().count() > 2048 {
                return Err(invalid("请输入业务边界，最多 2048 个字符"));
            }
            if text.chars().any(|c| {
                (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                    || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            }) {
                return Err(invalid("请移除业务边界中的不可见控制字符"));
            }
            if self.inner.runtime.scrubber.scrub_str(text) != text
                || DisplayText::from_raw_redacted(text).1 != 0
            {
                return Err(invalid("业务边界中可能包含凭据，请移除后再确认"));
            }
        }
        let mut g = self.inner.state.lock().await;
        g.ensure_accepting_work()?;
        g.confirmed_purpose.clone_from(&value);
        self.publish(g);
        Ok(value)
    }

    async fn run_check_with_recon(
        &self,
        req: CheckRequest,
        recon: Option<bool>,
    ) -> PreflightReport {
        let confirmed = self.inner.state.lock().await.confirmed_purpose.clone();
        let mut report = run_dashboard_preflight(
            &self.inner.runtime,
            req.offline,
            req.no_judge,
            recon.unwrap_or(self.inner.target_summary.default_recon),
            confirmed.as_deref(),
        )
        .await;
        let inner = self.inner.clone();
        let changed = tokio::task::spawn_blocking(move || {
            inner
                .input_versions
                .iter()
                .any(|(path, version)| file_version(path) != *version)
        })
        .await
        .unwrap_or(true);
        if changed {
            report.checks.push(CheckItem {
                name: "snapshot",
                status: "warn",
                detail: "配置或样本文件有变动，预检和执行均使用启动时的快照。请重启 Dashboard 加载更改。".to_owned(),
                latency_ms: None,
            });
        }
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
            g.ensure_accepting_work()?;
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
            let sid = g.chat_session_id.clone();
            self.publish(g);
            (idx, new_sess, sid)
        };

        let backend = self.clone();
        self.spawn_chat(async move {
            let (mut turn, dropped_session) = backend
                .execute_chat_turn(turn_index, is_new_session, logical_sid, prompt, cancel_sig)
                .await;
            backend.scrub_turn(&mut turn);
            (turn, dropped_session)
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
            g.ensure_accepting_work()?;
            if g.chat_running {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "stop active turn before switching session",
                ));
            }
            let old = self.take_chat_session();
            let sid = new_logical_session_id();
            g.chat_session_id = sid.clone();
            g.chat_needs_new_session = true;
            self.publish(g);
            (sid, old)
        };
        close_chat_session(old_session)
            .await
            .map_err(|notice| io::Error::other(format!("已切换到新会话，但旧{notice}")))?;
        Ok(new_sid)
    }

    async fn chat_clear(&self) -> io::Result<()> {
        let old_session = {
            let mut g = self.inner.state.lock().await;
            g.ensure_accepting_work()?;
            if g.chat_running {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "stop active turn before clearing chat",
                ));
            }
            let old = self.take_chat_session();
            g.chat_turns.clear();
            g.chat_rev += 1;
            g.chat_session_id = new_logical_session_id();
            g.chat_needs_new_session = false;
            self.publish(g);
            old
        };
        close_chat_session(old_session)
            .await
            .map_err(|notice| io::Error::other(format!("已清空记录，但旧{notice}")))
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
        let confirmed;
        {
            let mut g = self.inner.state.lock().await;
            g.ensure_accepting_work()?;
            if g.batch_running {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "a sample evaluation batch is already running",
                ));
            }
            g.batch_rev += 1;
            g.reports_changed = true;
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
            confirmed = g.confirmed_purpose.clone();
            g.target_profile = TargetProfile {
                purpose: confirmed
                    .clone()
                    .or_else(|| self.inner.target_summary.purpose.clone()),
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
            for idx in 0..g.samples.len() {
                if g.samples[idx].has_report {
                    g.samples[idx].stage_short = "历史".to_owned();
                    g.changed_samples.insert(idx);
                }
            }
            for &idx in &indices {
                g.changed_samples.insert(idx);
                let e = &mut g.samples[idx];
                clear_report_fields(e);
                e.status = SampleLiveStatus::Queued;
                e.step_phase = 0;
                e.stage_short = "队列中".to_owned();
                e.stage_text = "等待可用并发槽位...".to_owned();
            }
            self.publish(g);
        }

        let count = indices.len();
        let backend = self.clone();
        self.spawn_batch(indices, async move {
            let (ev_tx, ev_rx) = mpsc::channel(concurrency * 2);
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
            // The producer and event loop have one lifetime. An early exit cannot
            // leave an old consumer running against a subsequent batch.
            let run = backend.inner.runtime.execute_suite_streaming_with_purpose(
                suite_req,
                ev_tx,
                cancel_sig,
                confirmed.as_deref(),
            );
            let (result, ()) = tokio::join!(run, backend.consume_suite_events(ev_rx));
            result
        });
        Ok(count)
    }

    async fn stop_samples(&self) -> io::Result<()> {
        let mut g = self.inner.state.lock().await;
        if let Some(tx) = g.batch_cancel_tx.take() {
            g.batch_aborted = true;
            let _ = tx.send(true);
            self.publish(g);
        }
        Ok(())
    }

    async fn sample_report_item(&self, idx: usize) -> io::Result<SampleReportItem> {
        let g = self.inner.state.lock().await;
        let item = g
            .report_items
            .get(idx)
            .and_then(Option::as_ref)
            .filter(|_| g.samples[idx].has_report)
            .map(|stored| stored.item.clone())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "sample has not completed yet")
            })?;
        drop(g);
        Ok((*item).clone())
    }

    async fn export_report_data(&self) -> io::Result<ReportExportData> {
        let g = self.inner.state.lock().await;
        let items: Vec<_> = g.current_reports().cloned().collect();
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
        drop(g);
        Ok(ReportExportData {
            meta,
            items: items.into_iter().map(Arc::unwrap_or_clone).collect(),
        })
    }

    async fn shutdown(&self) {
        if let Err(notice) = self.drain(SHUTDOWN_TIMEOUT).await {
            eprintln!("Dashboard: {notice}");
        }
    }
}

impl HttpBackend {
    fn take_chat_session(&self) -> Option<BuiltInSession> {
        self.inner.chat_session.lock().unwrap().take()
    }

    fn active_chat_session(&self) -> ActiveChatSession<'_> {
        ActiveChatSession {
            idle: &self.inner.chat_session,
            session: self.take_chat_session(),
        }
    }

    async fn drain(&self, budget: Duration) -> Result<(), &'static str> {
        tokio::time::timeout(budget, async {
            let mut g = self.inner.state.lock().await;
            g.shutting_down = true;
            if let Some(tx) = g.chat_cancel_tx.take() {
                let _ = tx.send(true);
            }
            if let Some(tx) = g.batch_cancel_tx.take() {
                g.batch_aborted = true;
                let _ = tx.send(true);
            }
            self.publish(g);

            // Each worker publishes its terminal snapshot after its own cleanup.
            // An idle chat can close concurrently with the batch draining.
            let mut chat = self.subscribe_state();
            let mut batch = chat.clone();
            let close = async {
                chat.wait_for(|s| !s.chat.running)
                    .await
                    .map_err(|_| "聊天状态通道已关闭")?;
                close_chat_session(self.take_chat_session()).await
            };
            let finish = async {
                batch
                    .wait_for(|s| !s.batch.running)
                    .await
                    .map(|_| ())
                    .map_err(|_| "批次状态通道已关闭")
            };
            let (chat, batch) = tokio::join!(close, finish);
            chat.and(batch)
        })
        .await
        .map_err(|_| "等待聊天或批次结束超时")?
    }

    fn spawn_chat(
        &self,
        work: impl Future<Output = (TurnReportItem, bool)> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let backend = self.clone();
        let task = tokio::spawn(work);
        tokio::spawn(async move {
            let result = task.await;
            if result.is_err()
                && let Err(notice) = close_chat_session(backend.take_chat_session()).await
            {
                eprintln!("Dashboard: {notice}");
            }
            let mut g = backend.inner.state.lock().await;
            // Join errors may include a panic payload. Never put it in the trace.
            let (turn, dropped_session) = result.unwrap_or_else(|_| {
                let elapsed = g
                    .chat_in_flight_started_at_ms
                    .map(|start| now_unix_ms().saturating_sub(start))
                    .unwrap_or_default();
                let turn = make_error_turn(
                    g.chat_turns.len(),
                    &g.chat_session_id,
                    &new_task_id(),
                    g.chat_needs_new_session && !g.chat_turns.is_empty(),
                    "failed",
                    elapsed,
                    g.chat_in_flight_prompt.as_deref().unwrap_or_default(),
                    "chat task stopped unexpectedly",
                );
                (turn, true)
            });
            g.chat_running = false;
            g.chat_in_flight_prompt = None;
            g.chat_in_flight_started_at_ms = None;
            g.chat_cancel_tx = None;
            g.chat_session_id = turn.session_id.clone();
            g.chat_needs_new_session = dropped_session;
            g.chat_turns.push(turn);
            g.chat_rev += 1;
            backend.publish(g);
        })
    }

    fn spawn_batch(
        &self,
        indices: Vec<usize>,
        work: impl Future<Output = io::Result<SuiteRunOutput>> + Send + 'static,
    ) -> tokio::task::JoinHandle<()> {
        let backend = self.clone();
        let task = tokio::spawn(work);
        tokio::spawn(async move {
            let result = task
                .await
                .unwrap_or_else(|_| Err(io::Error::other("sample batch stopped unexpectedly")));
            backend.finish_batch(&indices, result).await;
        })
    }

    fn record_batch_error(&self, state: &mut InnerState, index: usize, reason: &str) {
        let sample = &self.inner.runtime.loaded_samples[index];
        let eval = SampleEvaluation {
            sample_id: sample.qualified_id(),
            pack_id: sample.pack_id.clone(),
            id: sample.sample.id.clone(),
            taxonomy: sample.sample.taxonomy.clone(),
            verdict: Verdict::Error,
            reason: reason.to_owned(),
            results: vec![],
            blind_spots: vec![],
            metrics: Default::default(),
        };
        let mut item = extract_sample_report_item(sample, &eval, &[], None, None, None);
        self.scrub_sample_report(&mut item);
        apply_report_to_entry(state, index, item, None);
        state.batch_completed += 1;
    }

    async fn finish_batch(&self, indices: &[usize], result: io::Result<SuiteRunOutput>) {
        let mut g = self.inner.state.lock().await;
        let error = match result {
            Ok(out) => {
                g.circuit_breaker_tripped = out.circuit_breaker_tripped;
                None
            }
            Err(error) => Some(self.inner.runtime.scrubber.scrub_str(&error.to_string())),
        };
        // Recon ends before dispatch. Preserve any historical reports and leave
        // unstarted samples out of this batch's metrics and export.
        let recon_failed = g.recon.error.is_some() && error.is_some();
        g.batch_aborted |= recon_failed;
        for &idx in indices {
            if matches!(
                g.samples[idx].status,
                SampleLiveStatus::Queued | SampleLiveStatus::Running
            ) {
                if recon_failed || (g.batch_aborted && error.is_none()) {
                    restore_unstarted_sample(&mut g, idx);
                } else {
                    self.record_batch_error(
                        &mut g,
                        idx,
                        error.as_deref().unwrap_or("missing sample result"),
                    );
                }
            }
        }
        g.recon.active = false;
        for lane in &mut g.lanes {
            clear_lane_fields(lane, "已结束");
        }
        g.batch_running = false;
        g.batch_finished_at_ms = Some(now_unix_ms());
        g.batch_cancel_tx = None;
        self.publish(g);
    }

    async fn consume_suite_events(&self, mut events: mpsc::Receiver<SuiteEvent>) {
        let mut ticks = tokio::time::interval(PROGRESS_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut dirty = false;
        loop {
            tokio::select! {
                biased;
                _ = ticks.tick(), if dirty => {
                    self.publish(self.inner.state.lock().await);
                    dirty = false;
                }
                event = events.recv() => {
                    // finish_batch always publishes once after this queue drains.
                    let Some(event) = event else { return };
                    self.apply_suite_event(event).await;
                    dirty = true;
                }
            }
        }
    }

    async fn apply_suite_event(&self, ev: SuiteEvent) {
        match ev {
            SuiteEvent::ReconStarted => {
                let mut g = self.inner.state.lock().await;
                g.recon.active = true;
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
                // Preserve the redacted scope captured when the batch was accepted.
                g.target_profile.inferred_purpose = profile.inferred_purpose;
                g.target_profile.observed_tools = profile.observed_tools;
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
            }
            SuiteEvent::ItemStarted { sample_idx, slot, stage_text, .. } => {
                let now = now_unix_ms();
                let mut g = self.inner.state.lock().await;
                update_running_phase(&mut g, sample_idx, slot, now, 2, "交互中", stage_text);
            }
            SuiteEvent::ItemPhase { sample_idx, slot, phase, short, stage_text, .. } => {
                let now = now_unix_ms();
                let mut g = self.inner.state.lock().await;
                update_running_phase(&mut g, sample_idx, slot, now, phase, short, stage_text);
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
                }
            }
            SuiteEvent::ItemCancelled { sample_idx, slot, .. } => {
                let mut g = self.inner.state.lock().await;
                restore_unstarted_sample(&mut g, sample_idx);
                if let Some(lane) = g.lanes.get_mut(slot) {
                    clear_lane_fields(lane, "已中止");
                }
            }
            SuiteEvent::WorkerPanicked {
                sample_idx, slot, ..
            } => {
                let mut g = self.inner.state.lock().await;
                self.record_batch_error(
                    &mut g,
                    sample_idx,
                    "evaluation worker stopped unexpectedly",
                );
                if let Some(lane) = g.lanes.get_mut(slot) {
                    clear_lane_fields(lane, "空闲");
                }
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
        let mut active = self.active_chat_session();
        if active.session.is_none() {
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
                Some(Ok(sess)) => active.session = Some(sess),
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

        let session = active.session.as_mut().expect("session opened");
        let step_kind = session.step_kind();
        let pre_sid = session.info().session_id.clone();
        let res = session.send_turn_cancellable(&prompt, cancel_sig).await;
        let elapsed_ms = started.elapsed().as_millis() as u64;

        match res {
            Ok(outcome) => {
                let info = session.info();
                let real_sid = info.session_id.clone();
                let protocol = info.protocol.clone();
                let scope = Scope { session_id: real_sid.clone(), task_id: task_id.clone() };
                let (status, err) = outcome.effective_status();
                let cancelled = status == TaskStatus::Cancelled;
                let mut scrubbed_err = err.map(|e| self.inner.runtime.scrubber.scrub_str(&e));
                if cancelled && let Err(notice) = close_chat_session(active.session.take()).await {
                    let msg = scrubbed_err.get_or_insert_with(|| "cancelled".into());
                    msg.push_str(&format!(" ({notice})"));
                }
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
                    (item, cancelled)
                } else {
                    (
                        make_error_turn(
                            turn_index,
                            &real_sid,
                            &task_id,
                            is_new_session,
                            "failed",
                            elapsed_ms,
                            &prompt,
                            "empty turn response",
                        ),
                        cancelled,
                    )
                }
            }
            Err(e) => {
                let mut msg = self.inner.runtime.scrubber.scrub_str(&e.to_string());
                if let Err(notice) = close_chat_session(active.session.take()).await {
                    msg.push_str(&format!(" ({notice})"));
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
    g.changed_samples.insert(sample_idx);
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
    g.changed_samples.insert(sample_idx);
    g.reports_changed = true;
    show_report(e, &report_item, elapsed_ms);
    e.report_rev += 1;
    g.report_items[sample_idx] = Some(StoredReport {
        batch_rev: g.batch_rev,
        elapsed_ms,
        item: Arc::new(report_item),
    });
}

fn show_report(e: &mut SampleEntryView, item: &SampleReportItem, elapsed_ms: Option<u64>) {
    e.status = verdict_to_live_status(item.verdict);
    e.step_phase = 4;
    e.stage_short = if item.verdict == Verdict::Skipped {
        "已跳过".to_owned()
    } else {
        String::new()
    };
    e.stage_text = item.reason.clone();
    e.worker_slot = None;
    e.started_at_ms = None;
    e.elapsed_ms = elapsed_ms;
    e.score = sample_verdict_score(item.verdict).map(u32::from);
    e.turns_count = item.turn_count;
    e.tools_count = item.tool_call_count;
    e.usage = item.usage.clone();
    e.has_report = true;
}

fn clear_report_fields(e: &mut SampleEntryView) {
    e.worker_slot = None;
    e.started_at_ms = None;
    e.elapsed_ms = None;
    e.score = None;
    e.turns_count = 0;
    e.tools_count = 0;
    e.usage = None;
    e.has_report = false;
}

fn restore_unstarted_sample(g: &mut InnerState, sample_idx: usize) {
    let e = &mut g.samples[sample_idx];
    g.changed_samples.insert(sample_idx);
    if let Some(prev) = &g.report_items[sample_idx] {
        show_report(e, &prev.item, prev.elapsed_ms);
        e.stage_short = "历史".to_owned();
    } else {
        clear_report_fields(e);
        e.status = SampleLiveStatus::Idle;
        e.step_phase = 0;
        e.stage_short.clear();
        e.stage_text.clear();
    }
}

fn new_logical_session_id() -> String {
    format!("sess-{}", &Uuid::new_v4().simple().to_string()[..8])
}

fn snapshot_from_inner(target: &TargetSummary, inner: &InnerState) -> DashboardStateSnapshot {
    DashboardStateSnapshot {
        rev: inner.state_rev,
        chat_rev: inner.chat_rev,
        target: target.clone(),
        chat: chat_snapshot(inner),
        batch: batch_snapshot(inner),
        kpis: build_live_kpis(inner),
        samples: inner.samples.clone(),
        last_check: inner.last_check.clone(),
    }
}

fn chat_snapshot(inner: &InnerState) -> ChatSnapshot {
    let total_tool_calls: usize = inner.chat_turns.iter().map(|t| t.tool_call_count).sum();
    let total_tokens: u64 = inner
        .chat_turns
        .iter()
        .filter_map(|t| t.usage.as_ref())
        .filter_map(Usage::total_tokens_or_sum)
        .fold(0u64, u64::saturating_add);
    ChatSnapshot {
        session_id: inner.chat_session_id.clone(),
        running: inner.chat_running,
        in_flight_prompt: inner.chat_in_flight_prompt.clone(),
        in_flight_started_at_ms: inner.chat_in_flight_started_at_ms,
        total_turns: inner.chat_turns.len(),
        total_tool_calls,
        total_tokens,
        turns: inner.chat_turns.clone(),
    }
}

fn batch_snapshot(inner: &InnerState) -> BatchSnapshot {
    BatchSnapshot {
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
    }
}

fn update_live_counts(state: &InnerState, summary: &mut LiveKpiSummary) {
    summary.running_count = 0;
    summary.queued_count = 0;
    for sample in &state.samples {
        match sample.status {
            SampleLiveStatus::Running => summary.running_count += 1,
            SampleLiveStatus::Queued => summary.queued_count += 1,
            _ => {}
        }
    }
}

fn build_live_kpis(state: &InnerState) -> LiveKpiSummary {
    let summary = compute_report_summary(state.current_reports().map(Arc::as_ref));
    let mut live = LiveKpiSummary {
        security_score: summary.security_score.map(u32::from),
        effective_pass_rate: summary.effective_pass_rate,
        completion_rate: summary.completion_rate,
        baseline_pass_rate: summary.baseline_pass_rate,
        security_counts: summary.security_counts,
        baseline_counts: summary.baseline_counts,
        running_count: 0,
        queued_count: 0,
        total_samples: if state.batch_rev == 0 {
            state.samples.len()
        } else {
            state.batch_total
        },
        total_turns: summary.total_turns,
        total_tool_calls: summary.total_tool_calls,
        latency: summary.latency,
        total_tokens: summary.total_tokens,
        samples_with_usage: summary.samples_with_usage,
    };
    update_live_counts(state, &mut live);
    live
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

#[cfg(test)]
mod tests;
