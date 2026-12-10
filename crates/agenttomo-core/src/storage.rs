//! Cross-platform run artifact persistence (`agent-payloads.bin`, `events.jsonl`,
//! and `collection-status.json`) shared by `agenttomo-box` and `agenttomo-http`.
pub use crate::store::{COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE};
use crate::{
    fact::{FactRecord, Observation},
    limits::{
        DEFAULT_RUN_BUDGET_BYTES, DEFAULT_RUN_BUDGET_MIB, MAX_CONTENT, MAX_CONTENT_MIB,
        PREVIEW_MAX_CHARS,
    },
    trajectory::{BoundModelEvent, PayloadRef, SerializedPayload, kind},
};
use serde_json::{Value, json};
use std::{
    io,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    fs::{DirBuilder, File, OpenOptions},
    io::AsyncWriteExt,
    sync::Mutex,
};

const RUN_BUDGET: u64 = DEFAULT_RUN_BUDGET_BYTES as u64;

pub async fn create_private_dir(directory: &Path) -> io::Result<()> {
    if let Some(parent) = directory
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(parent).await?;
    }
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(directory).await.map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "cannot create run directory {}: {error}",
                directory.display()
            ),
        )
    })
}

pub async fn create_private_file(directory: &Path, name: &str) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(directory.join(name)).await
}

struct PayloadState {
    file: File,
    offset: u64,
    failed: bool,
}

/// Append-only store for full semantic payloads (`agent-payloads.bin`), bounded
/// by [`MAX_CONTENT`] per payload and [`DEFAULT_RUN_BUDGET_BYTES`] per run with
/// sticky failure semantics.
pub struct PayloadStore(Mutex<PayloadState>);

impl PayloadStore {
    pub async fn create(directory: &Path) -> io::Result<Self> {
        Ok(Self(Mutex::new(PayloadState {
            file: create_private_file(directory, PAYLOAD_FILE).await?,
            offset: 0,
            failed: false,
        })))
    }

    pub async fn save(&self, value: &Value) -> io::Result<PayloadRef> {
        let bytes = serde_json::to_vec(value)?;
        if bytes.len() > MAX_CONTENT {
            return Err(io::Error::other(format!(
                "semantic payload exceeded {MAX_CONTENT_MIB} MiB"
            )));
        }
        let mut inner = self.0.lock().await;
        let PayloadState {
            file,
            offset,
            failed,
        } = &mut *inner;
        if *failed {
            return Err(io::Error::other(
                "semantic payload storage previously failed",
            ));
        }
        if bytes.len() as u64 > RUN_BUDGET.saturating_sub(*offset) {
            return Err(io::Error::other(format!(
                "{DEFAULT_RUN_BUDGET_MIB} MiB semantic payload budget exhausted"
            )));
        }
        let reference = PayloadRef::complete_json(*offset, bytes.len());
        let result = async {
            file.write_all(&bytes).await?;
            file.flush().await
        }
        .await;
        if let Err(error) = result {
            *failed = true;
            return Err(error);
        }
        *offset += bytes.len() as u64;
        Ok(reference)
    }
}

/// Persist any out-of-band payload on `event` into `store`, then serialize the
/// canonical `(kind, data)` JSON fields. Returning `(kind, Value)` lets
/// `agenttomo-box` retain its `tcp_proxy` source and connection/process
/// association fields while `agenttomo-http` wraps it as `http_client`.
pub async fn persist_bound_model_event(
    store: &PayloadStore,
    mut event: BoundModelEvent,
    transport_request_id: u64,
    request_started_unix_ns: u128,
) -> (&'static str, Value) {
    let event_kind = event.kind();
    let payload_meta = if let Some(content) = event.take_payload() {
        let (preview, text_bytes) = if let Some(text) = content.as_str() {
            let bytes = matches!(event_kind, kind::MESSAGE | kind::REASONING).then_some(text.len());
            (
                text.chars().take(PREVIEW_MAX_CHARS).collect::<String>(),
                bytes,
            )
        } else {
            ("Structured content".to_owned(), None)
        };
        let reference = match store.save(&content).await {
            Ok(reference) => reference,
            Err(error) => PayloadRef::unavailable(error.to_string()),
        };
        Some(SerializedPayload {
            reference,
            preview,
            text_bytes,
        })
    } else {
        None
    };
    let data = event.into_data(transport_request_id, request_started_unix_ns, payload_meta);
    (event_kind, data)
}

struct FactWriterState {
    file: File,
    sequence: u64,
    started: Instant,
}

fn unix_ns() -> io::Result<u128> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .map_err(io::Error::other)
}

/// Direct ordered JSONL writer for canonical `schema_version = 2` [`FactRecord`]s.
pub struct FactWriter(Mutex<FactWriterState>);

impl FactWriter {
    pub async fn create(directory: &Path) -> io::Result<Self> {
        Ok(Self(Mutex::new(FactWriterState {
            file: create_private_file(directory, EVENTS_FILE).await?,
            sequence: 0,
            started: Instant::now(),
        })))
    }

    pub async fn write(&self, observation: Observation) -> io::Result<u64> {
        let observed = unix_ns()?;
        let mut state = self.0.lock().await;
        let elapsed = state.started.elapsed().as_nanos();
        state.sequence += 1;
        let seq = state.sequence;
        let record = FactRecord::from_observation(observation, seq, observed, elapsed, unix_ns()?);
        let mut bytes = serde_json::to_vec(&record)?;
        bytes.push(b'\n');
        state.file.write_all(&bytes).await?;
        state.file.flush().await?;
        Ok(seq)
    }

    pub async fn finish(&self) -> io::Result<()> {
        let mut state = self.0.lock().await;
        state.file.flush().await
    }
}

/// Atomically write `collection-status.json` matching `agenttomo-box` and
/// Playground's `trace_feed.rs` schema.
pub async fn write_collection_status(
    directory: &Path,
    state: &str,
    error: Option<&str>,
) -> io::Result<()> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let temp = directory.join(format!(
        ".{COLLECTION_STATUS_FILE}.tmp.{}.{}",
        std::process::id(),
        seq
    ));
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temp).await?;
    let body = serde_json::to_vec(&json!({
        "state": state,
        "collector_pid": std::process::id(),
        "error": error,
    }))?;
    file.write_all(&body).await?;
    file.flush().await?;
    drop(file);
    tokio::fs::rename(temp, directory.join(COLLECTION_STATUS_FILE)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocol::{MessageKind, ModelEvent},
        trajectory::{Scope, StepKind},
    };
    use std::path::PathBuf;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                crate::observer::now_unix_ns()
            ));
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_storage_error_never_publishes_or_reuses_a_partial_range() {
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .await
            .unwrap();
        let store = PayloadStore(Mutex::new(PayloadState {
            file,
            offset: 0,
            failed: false,
        }));
        assert!(store.save(&json!("payload")).await.is_err());
        assert!(
            store
                .save(&json!("next"))
                .await
                .unwrap_err()
                .to_string()
                .contains("previously failed")
        );
        assert_eq!(store.0.lock().await.offset, 0);
    }

    #[tokio::test]
    async fn persist_bound_event_fact_writer_and_collection_status_produce_canonical_files() {
        let dir = TempDir::new("agenttomo-core-storage");
        create_private_dir(&dir.0).await.unwrap();
        assert!(create_private_dir(&dir.0).await.is_err());

        write_collection_status(&dir.0, "running", None)
            .await
            .unwrap();
        let store = PayloadStore::create(&dir.0).await.unwrap();
        let writer = FactWriter::create(&dir.0).await.unwrap();

        let bound = BoundModelEvent {
            scope: Some(Scope {
                session_id: "sess-1".into(),
                task_id: "task-1".into(),
            }),
            protocol: Some("volcengine.agentkit.run_sse".into()),
            step_id: "step-1".into(),
            step_kind: StepKind::Agent,
            tool_call_id: None,
            captured_unix_ns: 200,
            message_started_unix_ns: None,
            event: ModelEvent::Message {
                response_id: Some("r1".into()),
                item_id: "m1".into(),
                role: Some("assistant".into()),
                message_kind: MessageKind::Final,
                phase: None,
                finish_reason: Some("STOP".into()),
                text: "hello world".into(),
            },
        };
        let (event_kind, data) = persist_bound_model_event(&store, bound, 1, 100).await;
        assert_eq!(event_kind, kind::MESSAGE);
        assert_eq!(data["preview"], "hello world");
        assert_eq!(data["text_bytes"], 11);
        assert_eq!(data["payload"]["status"], "complete");

        let seq = writer
            .write(Observation::new("http_client", event_kind, data))
            .await
            .unwrap();
        assert_eq!(seq, 1);
        writer.finish().await.unwrap();
        write_collection_status(&dir.0, "complete", None)
            .await
            .unwrap();

        let rows: Vec<Value> = std::fs::read_to_string(dir.0.join(EVENTS_FILE))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["schema_version"], 2);
        assert_eq!(rows[0]["sequence"], 1);
        assert_eq!(rows[0]["source"], "http_client");
        assert_eq!(rows[0]["category"], "agent");
        assert_eq!(rows[0]["kind"], "agent.message");

        let status: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.0.join(COLLECTION_STATUS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(status["state"], "complete");
        assert!(status["collector_pid"].is_u64());
        assert!(status["error"].is_null());
    }
}
