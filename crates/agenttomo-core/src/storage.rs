//! Cross-platform run artifact persistence (`agent-payloads.bin`, `events.jsonl`,
//! and `collection-status.json`) shared by `agenttomo-box` and `agenttomo-http`.
pub use crate::store::{COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE};
use crate::{
    limits::{
        MAX_CONTENT, MAX_CONTENT_MIB, MAX_RUN_RESOLVED_PAYLOAD_BYTES, MAX_RUN_RESOLVED_PAYLOAD_MIB,
    },
    trajectory::PayloadRef,
};
use serde_json::Value;
use std::{io, path::Path};
use tokio::{
    fs::{DirBuilder, File, OpenOptions},
    io::AsyncWriteExt,
    sync::Mutex,
};

const RUN_BUDGET: u64 = MAX_RUN_RESOLVED_PAYLOAD_BYTES as u64;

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
/// by [`MAX_CONTENT`] per payload and [`MAX_RUN_RESOLVED_PAYLOAD_BYTES`] per run with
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
                    "{MAX_RUN_RESOLVED_PAYLOAD_MIB} MiB semantic payload budget exhausted"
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
    let temp = crate::store::private_temp_path(path);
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
/// Playground's `trace_feed.rs` schema. Keep complete diagnostics whenever
/// they fit and mark oversized ones explicitly so the state remains readable.
pub async fn write_collection_status(
    directory: &Path,
    state: &str,
    error: Option<&str>,
) -> io::Result<()> {
    #[derive(serde::Serialize)]
    struct Status<'a> {
        collector_pid: u32,
        error: Option<&'a str>,
        state: &'a str,
    }
    let encode = |error: Option<&str>| {
        let status = Status {
            collector_pid: std::process::id(),
            error,
            state,
        };
        crate::store::encode_metadata(COLLECTION_STATUS_FILE, |out| {
            serde_json::to_writer(out, &status)
        })
    };
    let body = match (encode(error), error) {
        (Err(err), Some(text)) if err.kind() == io::ErrorKind::InvalidInput => {
            let mut prefix = text
                .chars()
                .take(crate::limits::ERROR_SNIPPET_MAX_CHARS)
                .collect::<String>();
            prefix.push_str(" [TRUNCATED]");
            encode(Some(&prefix))?
        }
        (body, _) => body?,
    };
    atomic_write_private(&directory.join(COLLECTION_STATUS_FILE), &body).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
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
    async fn concurrent_sync_and_async_replacements_do_not_share_temporary_files() {
        let dir = TempDir::new("agenttomo-atomic");
        create_private_dir(&dir.0).await.unwrap();
        let target = dir.0.join("artifact");
        let mut writers = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let path = target.clone();
            writers.spawn(async move { atomic_write_private(&path, b"async").await });
            let path = target.clone();
            writers.spawn_blocking(move || crate::store::atomic_write_private_sync(&path, b"sync"));
        }
        while let Some(result) = writers.join_next().await {
            result.unwrap().unwrap();
        }
        let body = std::fs::read_to_string(&target).unwrap();
        assert!(matches!(body.as_str(), "sync" | "async"));
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn failed_private_replacements_clean_up_only_their_own_temporary_files() {
        let dir = TempDir::new("agenttomo-atomic-failure");
        create_private_dir(&dir.0).await.unwrap();
        let target = dir.0.join("existing-directory");
        std::fs::create_dir(&target).unwrap();
        assert!(atomic_write_private(&target, b"async").await.is_err());
        assert!(crate::store::atomic_write_private_sync(&target, b"sync").is_err());
        assert!(target.is_dir());
        assert_eq!(std::fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn semantic_payload_writes_stop_at_the_replay_budget() {
        use tokio::io::AsyncSeekExt;

        let dir = TempDir::new("agenttomo-payload-limit");
        create_private_dir(&dir.0).await.unwrap();
        let store = PayloadStore::create(&dir.0).await.unwrap();
        let limit = MAX_RUN_RESOLVED_PAYLOAD_BYTES as u64;
        // Leave exactly the space needed for JSON "ok" without allocating
        // hundreds of MiB of test payloads.
        {
            let PayloadStore(AppendBlobStore(state)) = &store;
            let mut blob = state.lock().await;
            blob.offset = blob
                .file
                .seek(io::SeekFrom::Start(limit - 4))
                .await
                .unwrap();
        }
        let reference = store.save(&json!("ok")).await.unwrap();
        assert_eq!(reference, PayloadRef::complete_json(limit - 4, 4));
        let err = store.save(&json!(0)).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("semantic payload budget exhausted")
        );
        assert_eq!(
            std::fs::metadata(dir.0.join(PAYLOAD_FILE)).unwrap().len(),
            limit
        );
    }

    #[tokio::test]
    async fn collection_status_preserves_fitting_errors_and_marks_oversized_diagnostics() {
        use crate::{limits::MAX_META_FILE_BYTES, store::read_collection_status};

        let dir = TempDir::new("agenttomo-status-bytes");
        create_private_dir(&dir.0).await.unwrap();
        let path = dir.0.join(COLLECTION_STATUS_FILE);
        write_collection_status(&dir.0, "failed", Some(""))
            .await
            .unwrap();
        let overhead = std::fs::metadata(&path).unwrap().len();
        let exact = "x".repeat((MAX_META_FILE_BYTES - overhead) as usize);
        write_collection_status(&dir.0, "failed", Some(&exact))
            .await
            .unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), MAX_META_FILE_BYTES);
        assert_eq!(
            read_collection_status(&dir.0).unwrap().error.as_deref(),
            Some(exact.as_str())
        );

        for long_error in [
            format!("{exact}x"),
            format!("诊断 {}", "\\".repeat(600 * 1024)),
        ] {
            write_collection_status(&dir.0, "failed", Some(&long_error))
                .await
                .unwrap();
            let status = read_collection_status(&dir.0).unwrap();
            assert_eq!(status.state, "failed");
            assert_eq!(status.collector_pid, Some(std::process::id()));
            let shortened = status.error.unwrap();
            let prefix = shortened.strip_suffix(" [TRUNCATED]").unwrap();
            assert!(!prefix.is_empty() && long_error.starts_with(prefix));
        }

        let previous = std::fs::read(&path).unwrap();
        let invalid_state = "x".repeat(MAX_META_FILE_BYTES as usize);
        assert!(
            write_collection_status(&dir.0, &invalid_state, None)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), previous);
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
