//! Re-exports of extensible fact storage traits and default filesystem store,
//! plus `agenttomo-http` source tag and default output directory helper.
use agenttomo_core::fact::now_unix_secs;
use std::path::PathBuf;

pub use agenttomo_core::store::{
    COLLECTION_STATUS_FILE, CollectionStatus, DEFAULT_MEMORY_RUN_BUDGET_BYTES, EVENTS_FILE,
    EventStore, FsEventStore, FsRunRecorder, LoadedRun, MaterializedMessage, MaterializedToolCall,
    MaterializedTurn, MemoryEventStore, MemoryRunRecorder, MemoryStoredRun, PAYLOAD_FILE,
    RUN_META_FILE, RunFinishStatus, RunMeta, RunRecorder, load_run, materialize_turns,
};

pub const HTTP_SOURCE: &str = "http_client";

/// Default run artifact root directory: `.agenttomo/runs/{unix_secs}-{pid}`.
pub fn default_output_dir() -> PathBuf {
    PathBuf::from(".agenttomo").join("runs").join(format!(
        "{}-{}",
        now_unix_secs(),
        std::process::id()
    ))
}
