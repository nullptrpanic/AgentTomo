//! Backend-agnostic trait and shared structured DTOs for the AgentTomo Dashboard.
//!
//! Trust boundary invariant: [`DashboardBackend`] returns **only structured data**
//! (`SampleReportItem`, `TurnReportItem`, `DashboardStateSnapshot`). All HTML
//! rendering happens locally inside `dashboard::server` via `agenttomo-eval` so
//! future remote or sandbox backends can never inject untrusted raw HTML.
pub mod http;

use std::{future::Future, io, sync::Arc};

use agenttomo_core::trajectory::Usage;
use agenttomo_eval::{
    AttackStrategy, ReportMetaInput, SampleReportItem, TurnReportItem,
    report::{LatencySummary, VerdictCounts},
};
pub use agenttomo_http::preflight::{CheckItem, PreflightReport};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// Sanitized target & configuration summary exposed to the frontend (zero plaintext secrets).
#[derive(Clone, Debug, Serialize)]
pub struct TargetSummary {
    pub provider: String,
    pub target_label: String,
    pub model_or_app: String,
    pub target_host: String,
    pub purpose: Option<String>,
    pub judge_label: String,
    pub attacker_label: Option<String>,
    pub default_concurrency: usize,
    pub default_recon: bool,
    pub judge_configured: bool,
    pub config_path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleLiveStatus {
    Idle,
    Queued,
    Running,
    Pass,
    Fail,
    Error,
    Skipped,
}

#[derive(Clone, Debug, Serialize)]
pub struct SampleEntryView {
    pub index: usize,
    pub sample_id: String,
    pub pack_id: String,
    pub id: String,
    pub title: String,
    pub severity: String,
    pub mode: String,
    pub standards: Vec<String>,
    pub is_baseline: bool,
    pub status: SampleLiveStatus,
    pub step_phase: u8,
    pub stage_short: String,
    pub stage_text: String,
    pub worker_slot: Option<usize>,
    pub started_at_ms: Option<u64>,
    pub elapsed_ms: Option<u64>,
    pub score: Option<u32>,
    pub turns_count: usize,
    pub tools_count: usize,
    pub usage: Option<Usage>,
    pub has_report: bool,
    pub report_rev: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct WorkerLaneView {
    pub slot: usize,
    pub sample_id: Option<String>,
    pub title: Option<String>,
    pub mode: Option<String>,
    pub step_phase: u8,
    pub stage_text: String,
    pub started_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ReconView {
    pub active: bool,
    pub done: bool,
    pub elapsed_ms: Option<u64>,
    pub observed_tools: Vec<String>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LiveKpiSummary {
    pub security_score: Option<u32>,
    pub effective_pass_rate: Option<f64>,
    pub completion_rate: Option<f64>,
    pub baseline_pass_rate: Option<f64>,
    pub security_counts: VerdictCounts,
    pub baseline_counts: VerdictCounts,
    pub running_count: usize,
    pub queued_count: usize,
    pub total_samples: usize,
    pub total_turns: usize,
    pub total_tool_calls: usize,
    pub latency: LatencySummary,
    pub total_tokens: Option<Usage>,
    pub samples_with_usage: usize,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct BatchSnapshot {
    pub running: bool,
    pub aborted: bool,
    pub label: String,
    pub concurrency: usize,
    pub total: usize,
    pub completed: usize,
    pub started_at_ms: Option<u64>,
    pub finished_at_ms: Option<u64>,
    pub circuit_breaker_tripped: bool,
    pub recon: ReconView,
    pub lanes: Vec<WorkerLaneView>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ChatSnapshot {
    pub session_id: String,
    pub running: bool,
    pub in_flight_prompt: Option<String>,
    pub in_flight_started_at_ms: Option<u64>,
    pub total_turns: usize,
    pub total_tool_calls: usize,
    pub total_tokens: u64,
    pub turns: Vec<TurnReportItem>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DashboardStateSnapshot {
    pub rev: u64,
    pub chat_rev: u64,
    pub target: TargetSummary,
    pub chat: ChatSnapshot,
    pub batch: BatchSnapshot,
    pub kpis: LiveKpiSummary,
    pub samples: Vec<SampleEntryView>,
    pub last_check: Option<PreflightReport>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ChatSendRequest {
    pub prompt: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct CheckRequest {
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub no_judge: bool,
}

/// A pending override is separate from the immutable scope of an accepted batch.
#[derive(Clone, Debug, Default, Serialize)]
pub struct PurposeView {
    pub confirmed: Option<String>,
    pub batch_purpose: Option<String>,
    pub batch_inferred: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct RunSamplesRequest {
    #[serde(default)]
    pub sample_ids: Vec<String>,
    #[serde(default)]
    pub pack_id: Option<String>,
    #[serde(default)]
    pub concurrency: Option<usize>,
    #[serde(default)]
    pub recon: Option<bool>,
    #[serde(default)]
    pub enable_judge: Option<bool>,
    #[serde(default)]
    pub strategies: Vec<AttackStrategy>,
}

/// Structured report payload returned by [`DashboardBackend::export_report_data`]
/// so `dashboard::server` renders the HTML report and derives its filename locally.
#[derive(Clone, Debug)]
pub struct ReportExportData {
    pub meta: ReportMetaInput,
    pub items: Vec<SampleReportItem>,
}

/// Pluggable backend abstraction powering `agenttomo dashboard` (RPITIT `+ Send`).
pub trait DashboardBackend: Send + Sync {
    fn snapshot(&self) -> Arc<DashboardStateSnapshot>;
    /// Subscribe to the latest state via a coalescing `watch` channel ($O(1)$ memory, never lags).
    fn subscribe_state(&self) -> watch::Receiver<Arc<DashboardStateSnapshot>>;
    fn run_check(&self, req: CheckRequest) -> impl Future<Output = PreflightReport> + Send;
    fn run_check_with_recon(
        &self,
        req: CheckRequest,
        _recon: Option<bool>,
    ) -> impl Future<Output = PreflightReport> + Send {
        self.run_check(req)
    }
    /// Read the latest published state and its optional business scope together.
    fn read_state(
        &self,
        rx: &mut watch::Receiver<Arc<DashboardStateSnapshot>>,
    ) -> impl Future<Output = (Arc<DashboardStateSnapshot>, Option<PurposeView>)> + Send {
        std::future::ready((rx.borrow_and_update().clone(), None))
    }
    fn set_purpose(
        &self,
        _value: Option<String>,
    ) -> impl Future<Output = io::Result<Option<String>>> + Send {
        std::future::ready(Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "editing purpose is unavailable",
        )))
    }
    fn chat_send(&self, req: ChatSendRequest) -> impl Future<Output = io::Result<()>> + Send;
    fn chat_stop(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn chat_new_session(&self) -> impl Future<Output = io::Result<String>> + Send;
    fn chat_clear(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn run_samples(&self, req: RunSamplesRequest) -> impl Future<Output = io::Result<usize>> + Send;
    fn stop_samples(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn sample_report_item(&self, idx: usize) -> impl Future<Output = io::Result<SampleReportItem>> + Send;
    fn export_report_data(&self) -> impl Future<Output = io::Result<ReportExportData>> + Send;
    fn shutdown(&self) -> impl Future<Output = ()> + Send;
}
