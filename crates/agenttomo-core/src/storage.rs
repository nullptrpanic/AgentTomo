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

struct BlobState {
    file: File,
    offset: u64,
    failed: bool,
    max_total_bytes: u64,
}

/// Cancel-safe append-only binary blob store with sticky failure semantics.
///
/// Marks `failed = true` *before* `write_all().await` and clears it only after
/// both `write_all` and `flush` succeed and `offset` advances, so an async
/// cancellation mid-write can never desynchronize subsequent recorded offsets.
pub struct AppendBlobStore(Mutex<BlobState>);

impl AppendBlobStore {
    pub fn from_file(file: File, max_total_bytes: u64) -> Self {
        Self(Mutex::new(BlobState {
            file,
            offset: 0,
            failed: false,
            max_total_bytes,
        }))
    }

    pub async fn create(directory: &Path, name: &str, max_total_bytes: u64) -> io::Result<Self> {
        Ok(Self::from_file(
            create_private_file(directory, name).await?,
            max_total_bytes,
        ))
    }

    /// Append `bytes` atomically with respect to offset tracking and return the starting offset.
    pub async fn append(&self, bytes: &[u8]) -> io::Result<u64> {
        let mut inner = self.0.lock().await;
        let BlobState {
            file,
            offset,
            failed,
            max_total_bytes,
        } = &mut *inner;
        if *failed {
            return Err(io::Error::other("append blob storage previously failed"));
        }
        let len = bytes.len() as u64;
        if len > max_total_bytes.saturating_sub(*offset) {
            return Err(io::Error::other(format!(
                "append blob storage budget exhausted ({max_total_bytes} bytes limit)"
            )));
        }
        let start = *offset;
        // Cancel-safety: arm sticky failure BEFORE awaiting write/flush so dropping
        // the future mid-write permanently poisons the store instead of desyncing offsets.
        *failed = true;
        file.write_all(bytes).await?;
        file.flush().await?;
        *offset = start.saturating_add(len);
        *failed = false;
        Ok(start)
    }

    pub async fn offset(&self) -> u64 {
        self.0.lock().await.offset
    }
}

/// Append-only store for full semantic payloads (`agent-payloads.bin`), bounded
/// by [`MAX_CONTENT`] per payload and [`DEFAULT_RUN_BUDGET_BYTES`] per run with
/// cancel-safe sticky failure semantics.
pub struct PayloadStore(AppendBlobStore);

impl PayloadStore {
    pub async fn create(directory: &Path) -> io::Result<Self> {
        Ok(Self(
            AppendBlobStore::create(directory, PAYLOAD_FILE, RUN_BUDGET).await?,
        ))
    }

    pub async fn save(&self, value: &Value) -> io::Result<PayloadRef> {
        let bytes = serde_json::to_vec(value)?;
        if bytes.len() > MAX_CONTENT {
            return Err(io::Error::other(format!(
                "semantic payload exceeded {MAX_CONTENT_MIB} MiB"
            )));
        }
        let offset = self.0.append(&bytes).await.map_err(|err| {
            let msg = err.to_string();
            if msg.contains("previously failed") {
                io::Error::other("semantic payload storage previously failed")
            } else if msg.contains("budget exhausted") {
                io::Error::other(format!(
                    "{DEFAULT_RUN_BUDGET_MIB} MiB semantic payload budget exhausted"
                ))
            } else {
                err
            }
        })?;
        Ok(PayloadRef::complete_json(offset, bytes.len()))
    }
}

/// Atomically write a private (`0o600`) file using a unique sibling temporary file
/// (`.name.tmp.<pid>.<seq>`) and rename. Removes the temporary file on write failure.
pub async fn atomic_write_private(path: &Path, body: &[u8]) -> io::Result<()> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");
    let temp = path.with_file_name(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        seq
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temp).await?;
    let write_res = async {
        file.write_all(body).await?;
        file.flush().await
    }
    .await;
    drop(file);
    if let Err(err) = write_res {
        let _ = tokio::fs::remove_file(&temp).await;
        return Err(err);
    }
    if let Err(err) = tokio::fs::rename(&temp, path).await {
        let _ = tokio::fs::remove_file(&temp).await;
        return Err(err);
    }
    Ok(())
}

/// Atomically write `collection-status.json` matching `agenttomo-box` and
/// Playground's `trace_feed.rs` schema.
pub async fn write_collection_status(
    directory: &Path,
    state: &str,
    error: Option<&str>,
) -> io::Result<()> {
    let body = serde_json::to_vec(&json!({
        "state": state,
        "collector_pid": std::process::id(),
        "error": error,
    }))?;
    atomic_write_private(&directory.join(COLLECTION_STATUS_FILE), &body).await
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
        let store = PayloadStore(AppendBlobStore::from_file(file, RUN_BUDGET));
        assert!(store.save(&json!("payload")).await.is_err());
        assert!(
            store
                .save(&json!("next"))
                .await
                .unwrap_err()
                .to_string()
                .contains("previously failed")
        );
        assert_eq!(store.0.offset().await, 0);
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
