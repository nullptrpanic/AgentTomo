//! Cross-platform HTTP access engine for remote Agent and LLM endpoints.
//!
//! Emits canonical `schema_version = 2` trajectories (`SourceMode::Http`)
//! identical in layout to `agenttomo-box`.
pub mod config;
pub mod drivers;
pub mod recorder;
pub mod redact;
pub mod runner;
pub mod selector;
pub mod session;
pub mod transport;

pub use config::{
    AgentKitParams, ChatCompletionsParams, EvalConfig, GenericHttpParams, GenericMode,
    MaInfraParams, PROVIDER_AGENTKIT, PROVIDER_CHAT_COMPLETIONS, PROVIDER_GENERIC_HTTP,
    PROVIDER_MA_INFRA, PROVIDER_RESPONSES, ParsedProviderParams, ResponsesParams, TargetConfig,
};
pub use drivers::{BuiltInProvider, BuiltInSession, build_provider};
pub use recorder::{HTTP_SOURCE, RunRecorder, default_output_dir};
pub use redact::SecretScrubber;
pub use runner::{CancelSignal, SampleRunOutcome, SampleRunStatus, SampleRunner, TurnRecord};
pub use session::{
    HttpSession, SessionInfo, TargetProvider, TaskOutcome, TurnEvents, emit_task_finished,
    emit_task_started, record_task_events,
};
pub use transport::{
    BufferedResponse, HttpRequest, HttpTransport, MAX_SSE_STREAM_BYTES, OwnedStreamEvent,
    SseOutcome, SseReadStep, SseResponse, SseStream,
};
