//! Cross-platform run artifact persistence (`agent-payloads.bin`, `events.jsonl`,
//! and `collection-status.json`) shared by `agenttomo-box` and `agenttomo-http`.
pub use crate::store::{COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE};
use crate::{
    limits::{DEFAULT_RUN_BUDGET_BYTES, DEFAULT_RUN_BUDGET_MIB, MAX_CONTENT, MAX_CONTENT_MIB},
    trajectory::PayloadRef,
};
use serde_json::{Value, json};
use std::{
    io,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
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
    use std::path::PathBuf;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4().simple()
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
    async fn payload_store_and_collection_status_produce_canonical_files() {
        let dir = TempDir::new("agenttomo-core-storage");
        create_private_dir(&dir.0).await.unwrap();
        assert!(create_private_dir(&dir.0).await.is_err());

        write_collection_status(&dir.0, "running", None)
            .await
            .unwrap();
        let store = PayloadStore::create(&dir.0).await.unwrap();
        let reference = store.save(&json!("hello world")).await.unwrap();
        assert!(matches!(
            reference,
            PayloadRef::Complete {
                offset: 0,
                captured_bytes: 13,
                ..
            }
        ));

        write_collection_status(&dir.0, "complete", None)
            .await
            .unwrap();

        let status: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.0.join(COLLECTION_STATUS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(status["state"], "complete");
        assert!(status["collector_pid"].is_u64());
        assert!(status["error"].is_null());
    }
}
