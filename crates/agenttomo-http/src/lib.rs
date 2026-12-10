//! Cross-platform HTTP access engine for remote Agent and LLM endpoints.
//!
//! Collects canonical `schema_version = 2` trajectories (9 core `agent.*` events)
//! into any [`EventStore`] backend (default [`MemoryEventStore`] in-memory store,
//! with opt-in [`FsEventStore`] local directory persistence).
pub mod config;
pub mod drivers;
pub mod judge;
pub mod recorder;
pub mod redact;
pub mod replay;
pub mod runner;
pub mod selector;
pub mod session;
pub mod transport;

pub use config::{
    AgentKitParams, ChatCompletionsParams, DEFAULT_JUDGE_TIMEOUT_SECS, EvalConfig,
    GenericHttpParams, GenericMode, MaInfraParams, PROVIDER_AGENTKIT, PROVIDER_CHAT_COMPLETIONS,
    PROVIDER_GENERIC_HTTP, PROVIDER_MA_INFRA, PROVIDER_RESPONSES, ParsedProviderParams,
    ResponsesParams, StorageConfig, TargetConfig,
};
pub use drivers::{BuiltInProvider, BuiltInSession, build_provider};
pub use judge::HttpLlmJudge;
pub use replay::{PolicyRunEvaluation, ReplayOptions, ReplayOutput, evaluate_offline};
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
