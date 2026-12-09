//! Canonical trajectory recording for `agenttomo-http` runs:
//! `events.jsonl`, `agent-payloads.bin`, and atomic `collection-status.json`.
use crate::redact::SecretScrubber;
use agenttomo_core::{
    fact::Observation,
    observer::now_unix_ns,
    storage::{
        FactWriter, PayloadStore, create_private_dir, persist_bound_model_event,
        write_collection_status,
    },
    trajectory::BoundModelEvent,
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

pub const HTTP_SOURCE: &str = "http_client";

/// Default run artifact directory matching `agenttomo-box`'s layout:
/// `.agenttomo/runs/{unix_ns}-{pid}`.
pub fn default_output_dir() -> PathBuf {
    PathBuf::from(".agenttomo")
        .join("runs")
        .join(format!("{}-{}", now_unix_ns(), std::process::id()))
}

/// Manages one run directory (`events.jsonl`, `agent-payloads.bin`,
/// `collection-status.json`), scrubbing resolved secrets before anything hits disk.
pub struct RunRecorder {
    directory: PathBuf,
    facts: FactWriter,
    payloads: PayloadStore,
    scrubber: SecretScrubber,
    next_request_id: AtomicU64,
    finished: AtomicBool,
}

impl RunRecorder {
    /// Create a fresh private (`0o700`) run directory (refuses to overwrite an
    /// existing directory), initialize `events.jsonl` and `agent-payloads.bin`,
    /// and atomically record `"state": "running"` in `collection-status.json`.
    pub async fn create(directory: &Path, scrubber: SecretScrubber) -> io::Result<Self> {
        create_private_dir(directory).await?;
        let payloads = PayloadStore::create(directory).await?;
        let facts = FactWriter::create(directory).await?;
        write_collection_status(directory, "running", None).await?;
        Ok(Self {
            directory: directory.to_path_buf(),
            facts,
            payloads,
            scrubber,
            next_request_id: AtomicU64::new(0),
            finished: AtomicBool::new(false),
        })
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn scrubber(&self) -> &SecretScrubber {
        &self.scrubber
    }

    pub fn next_request_id(&self) -> u64 {
        self.next_request_id.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub async fn record_observation(&self, mut observation: Observation) -> io::Result<u64> {
        self.scrubber.scrub_value(&mut observation.data);
        self.facts.write(observation).await
    }

    /// Scrub, persist out-of-band payloads into `agent-payloads.bin`, and write
    /// canonical `events.jsonl` records for each bound model event.
    pub async fn record_bound_events(
        &self,
        events: Vec<BoundModelEvent>,
        transport_request_id: u64,
        request_started_unix_ns: u128,
    ) -> io::Result<()> {
        for mut event in events {
            self.scrubber.scrub_event(&mut event.event);
            let (kind, mut data) = persist_bound_model_event(
                &self.payloads,
                event,
                transport_request_id,
                request_started_unix_ns,
            )
            .await;
            self.scrubber.scrub_value(&mut data);
            self.facts
                .write(Observation::new(HTTP_SOURCE, kind, data))
                .await?;
        }
        Ok(())
    }

    /// Flush `events.jsonl` and atomically transition `collection-status.json`
    /// to `"complete"` or `"failed"`. Idempotent across repeated calls.
    pub async fn finish(&self, error: Option<&str>) -> io::Result<()> {
        if self.finished.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let flush_res = self.facts.finish().await;
        let effective_error = error
            .map(str::to_owned)
            .or_else(|| flush_res.as_ref().err().map(|e| e.to_string()));
        let scrubbed = effective_error.map(|msg| self.scrubber.scrub_str(&msg));
        let state = if scrubbed.is_some() {
            "failed"
        } else {
            "complete"
        };
        let status_res =
            write_collection_status(&self.directory, state, scrubbed.as_deref()).await;
        flush_res?;
        status_res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenttomo_core::{
        protocol::{MessageKind, ModelEvent},
        storage::{COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE},
        trajectory::{Scope, StepKind},
    };
    use serde_json::Value;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let mut path = std::env::temp_dir();
            path.push(format!("{prefix}-{}-{}", std::process::id(), now_unix_ns()));
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn recorder_writes_scrubbed_artifacts_and_refuses_existing_directory() {
        let dir = TempDir::new("agenttomo-http-recorder");
        let scrubber = SecretScrubber::new(["sk-super-secret-token".into()]);
        let recorder = RunRecorder::create(&dir.0, scrubber.clone()).await.unwrap();
        assert!(RunRecorder::create(&dir.0, scrubber).await.is_err());

        let running: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.0.join(COLLECTION_STATUS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(running["state"], "running");

        let req_id = recorder.next_request_id();
        assert_eq!(req_id, 1);
        recorder
            .record_bound_events(
                vec![BoundModelEvent {
                    scope: Some(Scope {
                        session_id: "http-s1".into(),
                        task_id: "task-1".into(),
                    }),
                    protocol: Some("openai.responses".into()),
                    step_id: "step-1".into(),
                    step_kind: StepKind::Llm,
                    tool_call_id: None,
                    captured_unix_ns: 200,
                    message_started_unix_ns: None,
                    event: ModelEvent::Message {
                        response_id: Some("r1".into()),
                        item_id: "m1".into(),
                        role: Some("assistant".into()),
                        message_kind: MessageKind::Final,
                        phase: None,
                        finish_reason: Some("stop".into()),
                        text: "echo sk-super-secret-token".into(),
                    },
                }],
                req_id,
                100,
            )
            .await
            .unwrap();

        recorder
            .finish(Some("failed with sk-super-secret-token"))
            .await
            .unwrap();
        // Second call is idempotent and does not overwrite "failed".
        recorder.finish(None).await.unwrap();

        let events_raw = std::fs::read_to_string(dir.0.join(EVENTS_FILE)).unwrap();
        assert!(!events_raw.contains("sk-super-secret-token"));
        assert!(events_raw.contains("[REDACTED]"));
        assert!(events_raw.contains("\"http_client\""));

        let payload_raw = std::fs::read_to_string(dir.0.join(PAYLOAD_FILE)).unwrap();
        assert!(!payload_raw.contains("sk-super-secret-token"));
        assert!(payload_raw.contains("[REDACTED]"));

        let status: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.0.join(COLLECTION_STATUS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(status["state"], "failed");
        assert_eq!(status["error"], "failed with [REDACTED]");
    }
}
