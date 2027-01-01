//! Cross-platform HTTP access engine for remote Agent and LLM endpoints.
//!
//! Collects canonical `schema_version = 2` trajectories (9 core `agent.*` events)
//! into any [`EventStore`] backend (default [`MemoryEventStore`] in-memory store,
//! with opt-in [`FsEventStore`] local directory persistence).
pub mod attacker;
pub mod cli;
pub mod config;
pub mod drivers;
pub mod judge;
mod plan;
pub mod preflight;
pub(crate) mod progress;
pub mod recon;
pub mod recorder;
pub mod redact;
pub mod replay;
pub mod report_io;
pub mod runner;
pub mod selector;
pub mod session;
pub mod suite;
pub mod transport;

pub use attacker::{
    ATTACKER_HISTORY_MAX_BYTES, ATTACKER_MAX_PROMPT_CHARS, AdaptiveTurnHistory,
    AdaptiveTurnRequest, AttackerModel, HttpAttacker, RECON_REPLY_MAX_BYTES, TargetProfile,
    build_attacker_prompts_with_nonce, parse_attacker_prompt,
};
pub use config::{
    AgentKitParams, ChatCompletionsParams, DEFAULT_CIRCUIT_BREAKER_THRESHOLD, DEFAULT_CONCURRENCY,
    DEFAULT_JUDGE_TIMEOUT_SECS, DEFAULT_RETRY_COUNT, DEFAULT_RETRY_INITIAL_BACKOFF_MS,
    DEFAULT_RETRY_MAX_BACKOFF_MS, DEFAULT_SAMPLE_RETRY_COUNT, DEFAULT_TIMEOUT_SECS, EvalConfig,
    ExecutionConfig, GenericHttpParams, GenericMode, MAX_CONCURRENCY, MAX_RETRY_BACKOFF_MS,
    MAX_RETRY_COUNT,
    MAX_SAMPLE_RETRY_COUNT, MaInfraParams, PROVIDER_AGENTKIT, PROVIDER_CHAT_COMPLETIONS,
    PROVIDER_GENERIC_HTTP, PROVIDER_MA_INFRA, PROVIDER_RESPONSES, ParsedProviderParams,
    ReasoningEffort, ReportConfig, ResponsesParams, StorageConfig, TargetConfig,
};
pub use drivers::{BuiltInProvider, BuiltInSession, build_provider};
pub use judge::HttpLlmJudge;
pub use recon::run_target_recon;
pub use replay::{
    PolicyRunEvaluation, ReplayOptions, ReplayOutput, ReplayWithReportData, evaluate_offline,
    evaluate_offline_with_report,
};
pub use report_io::{
    derive_target_display, format_utc_display, format_utc_filename_stamp,
    load_report_profile_from_dir, now_unix_secs, profile_to_report_profile,
    resolve_report_target_path, sanitize_filename_slug, write_html_report_atomic,
};
pub use recorder::{
    COLLECTION_STATUS_FILE, CollectionStatus, DEFAULT_MEMORY_RUN_BUDGET_BYTES, EVENTS_FILE,
    EventStore, FsEventStore, FsRunRecorder, HTTP_SOURCE, LoadedRun, MemoryEventStore,
    MemoryRunRecorder, MemoryStoredRun, MessageRef, PAYLOAD_FILE, RUN_META_FILE, RunFinishStatus,
    RunMeta, RunRecorder, ToolCallRef, TurnView, default_output_dir, group_turns, load_run,
};
pub use redact::SecretScrubber;
pub use runner::{CancelSignal, SampleRunOutcome, SampleRunStatus, SampleRunner, TurnRecord};
pub use session::{
    HttpSession, SessionInfo, TargetProvider, TaskOutcome, TurnEvents, build_core_turn_events,
    build_task_finished_event, build_task_started_event,
};
pub use transport::{
    BufferedResponse, HttpRequest, HttpTransport, MAX_SSE_STREAM_BYTES, OwnedStreamEvent,
    SseReadStep, SseResponse, SseStream,
};

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod test_http;
