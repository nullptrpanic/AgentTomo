//! Default local-directory [`EventStore`] implementation (`FsEventStore` / `FsRunRecorder`).
//!
//! Layout per isolated private run directory (`0o700`, refuses overwrite):
//! - `run-meta.json` (`0o600`, atomic write)
//! - `collection-status.json` (`0o600`, atomic write)
//! - `events.jsonl` (`0o600`, append + flush)
//! - `agent-payloads.bin` (`0o600`, bounded 128 MiB/payload, 256 MiB/run)
use super::{EVENTS_FILE, EventStore, RUN_META_FILE, RunFinishStatus, RunMeta, RunRecorder};
use crate::{
    fact::{EventData, EventRecord},
    limits::{MAX_EVENTS_FILE_BYTES, PREVIEW_MAX_CHARS},
    storage::{
        PayloadStore, atomic_write_private, create_private_dir, create_private_file,
        write_collection_status,
    },
    trajectory::PayloadRef,
};
use std::{
    io,
    path::{Path, PathBuf},
};
use tokio::{fs::File, io::AsyncWriteExt};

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
        // Validate escaped JSON before creating any artifacts. Finishing only
        // sets this one field, so the widest timestamp covers both writes.
        let mut meta = meta.clone();
        let original_finish = meta.finished_at.replace(u64::MAX);
        encode_run_meta(&meta)?;
        meta.finished_at = original_finish;

        create_private_dir(&directory).await?;
        let payloads = PayloadStore::create(&directory).await?;
        let events_file = create_private_file(&directory, EVENTS_FILE).await?;
        write_run_meta(&directory, &meta).await?;
        write_collection_status(&directory, "running", None).await?;
        Ok(FsRunRecorder {
            directory,
            meta,
            events_file,
            events_bytes: 0,
            events_failed: false,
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
    events_bytes: u64,
    events_failed: bool,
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
        if let EventData::Model {
            context,
            event: model_event,
        } = &mut event.data
            && context.payload.is_none()
            && let Some(raw_payload) = model_event.take_payload()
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
            context.preview = Some(preview);
            context.payload = Some(reference);
        }

        if self.events_failed {
            return Err(io::Error::other("events.jsonl storage previously failed"));
        }
        let mut bytes = serde_json::to_vec(&event)?;
        bytes.push(b'\n');
        let line_len = bytes.len() as u64;
        if line_len > MAX_EVENTS_FILE_BYTES.saturating_sub(self.events_bytes) {
            self.events_failed = true;
            return Err(io::Error::other(format!(
                "{EVENTS_FILE} exceeded {MAX_EVENTS_FILE_BYTES} byte write limit"
            )));
        }
        self.events_failed = true;
        self.events_file.write_all(&bytes).await?;
        self.events_file.flush().await?;
        self.events_bytes = self.events_bytes.saturating_add(line_len);
        self.events_failed = false;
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

        let flush_res = self.events_file.flush().await;
        self.meta.finished_at = Some(finished_at);
        let meta_res = write_run_meta(&self.directory, &self.meta).await;

        let effective_err = error
            .map(str::to_owned)
            .or_else(|| {
                self.events_failed
                    .then(|| format!("{EVENTS_FILE} write failed or exceeded limit"))
            })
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
    let body = encode_run_meta(meta)?;
    atomic_write_private(&directory.join(RUN_META_FILE), &body).await
}

fn encode_run_meta(meta: &RunMeta) -> io::Result<Vec<u8>> {
    super::encode_metadata(RUN_META_FILE, |out| serde_json::to_writer_pretty(out, meta))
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
