//! Cross-platform HTTP access engine for remote Agent and LLM endpoints.
//!
//! Emits canonical `schema_version = 2` trajectories (`SourceMode::Http`)
//! identical in layout to `agenttomo-box`.
pub mod config;
pub mod drivers;
pub mod recorder;
pub mod redact;
pub mod selector;
pub mod session;
pub mod transport;

pub use config::{
    AuthConfig, EnvSecretResolver, GenericHttpConfig, GenericMode, ProtocolConfig, ResolvedAuth,
    SecretResolver, TargetConfig,
};
pub use recorder::{HTTP_SOURCE, RunRecorder, default_output_dir};
pub use redact::SecretScrubber;
pub use session::{
    BoxFuture, HttpSession, SessionInfo, ToolCallSummary, TurnSummary, extract_turn_summary,
};
pub use transport::{
    BufferedResponse, HttpRequest, HttpTransport, MAX_SSE_STREAM_BYTES, OwnedStreamEvent,
    SseOutcome, SseReadStep, SseResponse, SseStream,
};
