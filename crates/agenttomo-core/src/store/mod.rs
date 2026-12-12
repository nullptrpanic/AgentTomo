//! Extensible fact storage traits (`EventStore` / `RunRecorder`), `RunMeta`,
//! in-memory store, default filesystem directory store (`FsEventStore`), and
//! read-only trajectory loader (`load_run` / `group_turns`).
#[cfg(feature = "storage")]
pub mod fs;
pub mod reader;
#[cfg(test)]
mod tests;

use crate::{
    fact::{EventData, EventRecord, SCHEMA_VERSION},
    trajectory::ModelEvent,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    future::Future,
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(feature = "storage")]
pub use fs::{FsEventStore, FsRunRecorder, write_run_meta};
pub use reader::{
    CollectionStatus, LoadedRun, MessageRef, ToolCallRef, TurnView, atomic_write_private_sync,
    group_turns, load_run, read_regular_bounded, reject_symlink,
};

pub const RUN_META_FILE: &str = "run-meta.json";
pub const EVENTS_FILE: &str = "events.jsonl";
pub const PAYLOAD_FILE: &str = "agent-payloads.bin";
pub const COLLECTION_STATUS_FILE: &str = "collection-status.json";

/// Default per-run memory budget enforced by [`MemoryEventStore`] to prevent
/// runaway or adversarial Agent outputs from causing OOM (derived from
/// [`crate::limits::DEFAULT_RUN_BUDGET_BYTES`]).
pub const DEFAULT_MEMORY_RUN_BUDGET_BYTES: usize = crate::limits::DEFAULT_RUN_BUDGET_BYTES;

/// Non-sensitive run metadata written once on open and sealed with `finished_at` on close.
///
/// Timestamps use Unix epoch seconds (`u64`); never stores credentials or request headers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunMeta {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub started_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
    /// Non-secret template variables resolved for this run (e.g. `canary`,
    /// `target.purpose`, `vars.*`), persisted so offline `eval` replay stays
    /// 100% deterministic. Never stores API keys or credentials.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub resolved_vars: BTreeMap<String, String>,
}

impl RunMeta {
    pub fn for_sample(
        provider: impl Into<String>,
        pack_id: impl Into<String>,
        sample_id: impl Into<String>,
        path: impl Into<String>,
        started_at: u64,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            provider: Some(provider.into()),
            pack_id: Some(pack_id.into()),
            sample_id: Some(sample_id.into()),
            path: Some(path.into()),
            started_at,
            finished_at: None,
            resolved_vars: BTreeMap::new(),
        }
    }

    pub fn ad_hoc(provider: impl Into<String>, started_at: u64) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            provider: Some(provider.into()),
            pack_id: None,
            sample_id: None,
            path: None,
            started_at,
            finished_at: None,
            resolved_vars: BTreeMap::new(),
        }
    }
}

/// Terminal state passed to [`RunRecorder::finish`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunFinishStatus {
    Complete,
    Failed,
}

impl RunFinishStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Failed => "failed",
        }
    }
}

/// Storage backend factory opening one isolated [`RunRecorder`] per sample/run.
///
/// Uses RPITIT with `+ Send` so custom storage media (local FS, SQLite, remote
/// HTTP collector, in-memory) can be implemented with plain `async fn`.
pub trait EventStore: Send + Sync {
    type Recorder: RunRecorder;

    fn open_run(&self, meta: &RunMeta) -> impl Future<Output = io::Result<Self::Recorder>> + Send;
}

/// Single-run event sink decoupled from the underlying storage medium.
pub trait RunRecorder: Send {
    /// Optional human-readable location identifier (directory path, DB run ID, etc.).
    fn location(&self) -> Option<String> {
        None
    }

    fn record(&mut self, event: EventRecord) -> impl Future<Output = io::Result<()>> + Send;

    fn finish(
        &mut self,
        status: RunFinishStatus,
        finished_at: u64,
        error: Option<&str>,
    ) -> impl Future<Output = io::Result<()>> + Send;
}

/// Completed or in-progress run held by [`MemoryEventStore`].
#[derive(Clone, Debug, PartialEq)]
pub struct MemoryStoredRun {
    pub meta: RunMeta,
    pub events: Vec<EventRecord>,
    pub status: Option<RunFinishStatus>,
    pub error: Option<String>,
}

impl MemoryStoredRun {
    /// Group in-memory events into zero-copy per-turn views
    /// (identical interface to [`LoadedRun::turns`]).
    pub fn turns(&self) -> Vec<TurnView<'_>> {
        group_turns(&self.events)
    }
}

/// Default in-memory [`EventStore`] implementation (zero disk I/O, bounded per-run
/// memory budget to guard against OOM).
#[derive(Clone, Debug)]
pub struct MemoryEventStore {
    runs: Arc<Mutex<Vec<Arc<Mutex<MemoryStoredRun>>>>>,
    next_id: Arc<AtomicU64>,
    max_run_bytes: usize,
}

impl Default for MemoryEventStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryEventStore {
    pub fn new() -> Self {
        Self::with_max_run_bytes(DEFAULT_MEMORY_RUN_BUDGET_BYTES)
    }

    pub fn with_max_run_bytes(max_run_bytes: usize) -> Self {
        Self {
            runs: Arc::new(Mutex::new(Vec::new())),
            next_id: Arc::new(AtomicU64::new(0)),
            max_run_bytes,
        }
    }

    pub fn snapshot(&self) -> Vec<MemoryStoredRun> {
        let handles = self.runs.lock().expect("memory store lock").clone();
        handles
            .into_iter()
            .map(|r| r.lock().expect("memory run lock").clone())
            .collect()
    }

    /// Drain and return all stored runs without cloning payloads for completed runs.
    ///
    /// Safe even if a [`MemoryRunRecorder`] is still active: active recorders retain
    /// their own `Arc` handle and can continue recording/finishing without panicking.
    pub fn take_runs(&self) -> Vec<MemoryStoredRun> {
        let handles = std::mem::take(&mut *self.runs.lock().expect("memory store lock"));
        handles
            .into_iter()
            .map(|arc| match Arc::try_unwrap(arc) {
                Ok(mutex) => mutex.into_inner().expect("memory run lock"),
                Err(shared) => shared.lock().expect("memory run lock").clone(),
            })
            .collect()
    }
}

impl EventStore for MemoryEventStore {
    type Recorder = MemoryRunRecorder;

    async fn open_run(&self, meta: &RunMeta) -> io::Result<Self::Recorder> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let run = Arc::new(Mutex::new(MemoryStoredRun {
            meta: meta.clone(),
            events: Vec::new(),
            status: None,
            error: None,
        }));
        self.runs.lock().expect("memory store lock").push(run.clone());
        Ok(MemoryRunRecorder {
            run,
            id,
            max_run_bytes: self.max_run_bytes,
            used_bytes: 0,
            failed: false,
            finished: false,
        })
    }
}

pub struct MemoryRunRecorder {
    run: Arc<Mutex<MemoryStoredRun>>,
    id: u64,
    max_run_bytes: usize,
    used_bytes: usize,
    failed: bool,
    finished: bool,
}

impl RunRecorder for MemoryRunRecorder {
    fn location(&self) -> Option<String> {
        Some(format!("memory://run/{}", self.id))
    }

    async fn record(&mut self, event: EventRecord) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("in-memory run storage previously failed"));
        }
        let estimated = estimate_event_bytes(&event);
        if estimated > self.max_run_bytes.saturating_sub(self.used_bytes) {
            self.failed = true;
            return Err(io::Error::other(format!(
                "in-memory run budget exceeded ({} bytes limit)",
                self.max_run_bytes
            )));
        }
        self.used_bytes += estimated;
        self.run.lock().expect("memory run lock").events.push(event);
        Ok(())
    }

    async fn finish(
        &mut self,
        status: RunFinishStatus,
        finished_at: u64,
        error: Option<&str>,
    ) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let mut slot = self.run.lock().expect("memory run lock");
        slot.meta.finished_at = Some(finished_at);
        let effective_status = if self.failed || error.is_some() {
            RunFinishStatus::Failed
        } else {
            status
        };
        slot.status = Some(effective_status);
        slot.error = error.map(str::to_owned).or_else(|| {
            self.failed.then(|| {
                format!(
                    "in-memory run budget exceeded ({} bytes limit)",
                    self.max_run_bytes
                )
            })
        });
        Ok(())
    }
}

fn estimate_event_bytes(event: &EventRecord) -> usize {
    let base = 64usize
        .saturating_add(event.category().len())
        .saturating_add(event.kind().len())
        .saturating_add(event.source.len());
    let data_bytes = match &event.data {
        EventData::TaskStarted(t) => 32usize
            .saturating_add(t.scope.session_id.len())
            .saturating_add(t.scope.task_id.len())
            .saturating_add(t.prompt.len()),
        EventData::TaskFinished(t) => 32usize
            .saturating_add(t.scope.session_id.len())
            .saturating_add(t.scope.task_id.len())
            .saturating_add(t.error.as_ref().map_or(0, String::len)),
        EventData::Model { context, event } => {
            let ctx_bytes = context
                .scope
                .as_ref()
                .map_or(0, |s| s.session_id.len() + s.task_id.len())
                .saturating_add(context.step_id.as_ref().map_or(0, String::len))
                .saturating_add(context.tool_call_id.as_ref().map_or(0, String::len))
                .saturating_add(context.protocol.as_ref().map_or(0, String::len))
                .saturating_add(context.preview.as_ref().map_or(0, String::len));
            let ev_bytes = match event {
                ModelEvent::Request { body, model, .. } => model
                    .as_ref()
                    .map_or(0, String::len)
                    .saturating_add(estimate_json_bytes(body)),
                ModelEvent::Started { detail, .. } => detail.as_ref().map_or(0, estimate_json_bytes),
                ModelEvent::MessageDelta { delta, item_id, .. } => {
                    item_id.len().saturating_add(delta.len())
                }
                ModelEvent::Message { text, item_id, .. }
                | ModelEvent::Reasoning { text, item_id, .. } => {
                    item_id.len().saturating_add(text.len())
                }
                ModelEvent::ToolStarted { name, .. } => name.len(),
                ModelEvent::ToolCall {
                    name, arguments, ..
                } => name.len().saturating_add(estimate_json_bytes(arguments)),
                ModelEvent::ToolResult { name, output, .. } => name
                    .as_ref()
                    .map_or(0, String::len)
                    .saturating_add(estimate_json_bytes(output)),
                ModelEvent::Complete { error, detail, .. } => error
                    .as_ref()
                    .map_or(0, String::len)
                    .saturating_add(detail.as_ref().map_or(0, estimate_json_bytes)),
                ModelEvent::CaptureError { error, .. } => error.len(),
            };
            48usize.saturating_add(ctx_bytes).saturating_add(ev_bytes)
        }
        EventData::Custom { data, .. } => estimate_json_bytes(data),
    };
    base.saturating_add(data_bytes)
}

fn estimate_json_bytes(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Null | serde_json::Value::Bool(_) => 8,
        serde_json::Value::Number(_) => 16,
        serde_json::Value::String(s) => s.len().saturating_add(2),
        serde_json::Value::Array(items) => items.iter().fold(2usize, |acc, v| {
            acc.saturating_add(estimate_json_bytes(v)).saturating_add(1)
        }),
        serde_json::Value::Object(map) => map.iter().fold(2usize, |acc, (k, v)| {
            acc.saturating_add(k.len())
                .saturating_add(estimate_json_bytes(v))
                .saturating_add(4)
        }),
    }
}
