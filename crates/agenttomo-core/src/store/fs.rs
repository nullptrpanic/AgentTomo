//! Default local-directory [`EventStore`] implementation (`FsEventStore` / `FsRunRecorder`).
//!
//! Layout per isolated private run directory (`0o700`, refuses overwrite):
//! - `run-meta.json` (`0o600`, atomic write)
//! - `collection-status.json` (`0o600`, atomic write)
//! - `events.jsonl` (`0o600`, append + flush)
//! - `agent-payloads.bin` (`0o600`, bounded 32 MiB/payload, 512 MiB/run)
use super::{
    EVENTS_FILE, EventStore, RUN_META_FILE, RunFinishStatus, RunMeta, RunRecorder,
    payload_field_for_kind,
};
use crate::{
    fact::EventRecord,
    storage::{PayloadStore, create_private_dir, create_private_file, write_collection_status},
    trajectory::PayloadRef,
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::{
    fs::{File, OpenOptions},
    io::AsyncWriteExt,
};

const PREVIEW_MAX_CHARS: usize = 4096;

#[derive(Clone, Debug)]
enum DirMode {
    BatchRoot(PathBuf),
    SingleDir(PathBuf),
}

/// Default filesystem-backed [`EventStore`].
#[derive(Clone, Debug)]
pub struct FsEventStore {
    mode: DirMode,
}

impl FsEventStore {
    /// Batch mode: opens each sample in `<output_root>/<pack_id>--<sample_id>/`.
    pub fn batch(output_root: impl Into<PathBuf>) -> Self {
        Self {
            mode: DirMode::BatchRoot(output_root.into()),
        }
    }

    /// Single-run mode: writes directly into `<run_dir>/`.
    pub fn single(run_dir: impl Into<PathBuf>) -> Self {
        Self {
            mode: DirMode::SingleDir(run_dir.into()),
        }
    }

    fn resolve_run_dir(&self, meta: &RunMeta) -> io::Result<PathBuf> {
        match &self.mode {
            DirMode::SingleDir(dir) => Ok(dir.clone()),
            DirMode::BatchRoot(root) => {
                let pack = meta.pack_id.as_deref().unwrap_or("run");
                let sample = meta.sample_id.as_deref().unwrap_or("ad-hoc");
                validate_dir_segment("pack_id", pack)?;
                validate_dir_segment("sample_id", sample)?;
                Ok(root.join(format!("{pack}--{sample}")))
            }
        }
    }
}

impl EventStore for FsEventStore {
    type Recorder = FsRunRecorder;

    async fn open_run(&self, meta: &RunMeta) -> io::Result<Self::Recorder> {
        let directory = self.resolve_run_dir(meta)?;
        create_private_dir(&directory).await?;
        let payloads = PayloadStore::create(&directory).await?;
        let events_file = create_private_file(&directory, EVENTS_FILE).await?;
        write_run_meta(&directory, meta).await?;
        write_collection_status(&directory, "running", None).await?;
        Ok(FsRunRecorder {
            directory,
            meta: meta.clone(),
            events_file,
            payloads,
            finished: false,
        })
    }
}

/// Filesystem-backed single-run recorder writing the four-file artifact layout.
pub struct FsRunRecorder {
    directory: PathBuf,
    meta: RunMeta,
    events_file: File,
    payloads: PayloadStore,
    finished: bool,
}

impl FsRunRecorder {
    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

impl RunRecorder for FsRunRecorder {
    fn location(&self) -> Option<String> {
        Some(self.directory.display().to_string())
    }

    async fn record(&mut self, mut event: EventRecord) -> io::Result<()> {
        if let Some(field_name) = payload_field_for_kind(&event.kind)
            && let Some(obj) = event.data.as_object_mut()
            && let Some(raw_payload) = obj.remove(field_name)
        {
            let preview = if let Some(text) = raw_payload.as_str() {
                text.chars().take(PREVIEW_MAX_CHARS).collect::<String>()
            } else {
                "Structured content".to_owned()
            };
            let reference = match self.payloads.save(&raw_payload).await {
                Ok(reference) => reference,
                Err(error) => PayloadRef::unavailable(error.to_string()),
            };
            obj.insert("preview".into(), preview.into());
            obj.insert(
                "payload".into(),
                serde_json::to_value(reference).expect("PayloadRef serialization cannot fail"),
            );
        }

        let mut bytes = serde_json::to_vec(&event)?;
        bytes.push(b'\n');
        self.events_file.write_all(&bytes).await?;
        self.events_file.flush().await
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

        let flush_res = self.events_file.flush().await;
        self.meta.finished_at = Some(finished_at);
        let meta_res = write_run_meta(&self.directory, &self.meta).await;

        let effective_err = error
            .map(str::to_owned)
            .or_else(|| flush_res.as_ref().err().map(|e| e.to_string()))
            .or_else(|| meta_res.as_ref().err().map(|e| e.to_string()));
        let effective_state = if effective_err.is_some() {
            RunFinishStatus::Failed
        } else {
            status
        };
        let status_res = write_collection_status(
            &self.directory,
            effective_state.as_str(),
            effective_err.as_deref(),
        )
        .await;

        flush_res?;
        meta_res?;
        status_res
    }
}

/// Atomically write `run-meta.json` (`0o600` temp file + rename).
pub async fn write_run_meta(directory: &Path, meta: &RunMeta) -> io::Result<()> {
    static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let temp = directory.join(format!(
        ".{RUN_META_FILE}.tmp.{}.{}",
        std::process::id(),
        seq
    ));
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&temp).await?;
    let body = serde_json::to_vec_pretty(meta)?;
    file.write_all(&body).await?;
    file.flush().await?;
    drop(file);
    tokio::fs::rename(temp, directory.join(RUN_META_FILE)).await
}

fn validate_dir_segment(label: &str, value: &str) -> io::Result<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid `{label}` directory segment `{value}`"),
        ));
    }
    Ok(())
}
