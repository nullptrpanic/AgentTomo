//! Sample-to-HTTP runner owning trajectory persistence (`RunRecorder`),
//! task boundaries (`agent.task.started` / `agent.task.finished`), cross-session
//! transitions (`new_session: true`), cancellation, and atomic run sealing.
use crate::{
    recorder::RunRecorder,
    redact::SecretScrubber,
    session::{
        HttpSession, SessionInfo, TargetProvider, emit_task_finished, emit_task_started,
        record_task_events,
    },
};
use agenttomo_core::{
    observer::MemoryToolTracker,
    protocol::Usage,
    sample::{InputSpec, LoadedSample, TurnSpec},
    session::new_task_id,
    trajectory::{Scope, TaskStatus},
};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::watch;

/// Cooperative cancellation handle passed into [`SampleRunner`].
#[derive(Clone, Debug)]
pub struct CancelSignal {
    rx: watch::Receiver<bool>,
}

impl CancelSignal {
    pub fn pair() -> (watch::Sender<bool>, Self) {
        let (tx, rx) = watch::channel(false);
        (tx, Self { rx })
    }

    pub fn never() -> Self {
        let (_tx, rx) = watch::channel(false);
        Self { rx }
    }

    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    pub async fn cancelled(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if *self.rx.borrow() {
                return;
            }
        }
        std::future::pending::<()>().await;
    }
}

/// Terminal execution state for one sample run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleRunStatus {
    Completed,
    Failed,
    Skipped,
    Unsupported,
}

/// Per-turn execution metadata returned alongside canonical `events.jsonl` trajectories.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TurnRecord {
    pub turn_index: usize,
    pub session_id: String,
    pub task_id: String,
    pub status: TaskStatus,
    pub event_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Complete execution result for one sample (or one ad-hoc prompt sequence).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SampleRunOutcome {
    pub sample_id: String,
    pub status: SampleRunStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
    pub sessions: Vec<SessionInfo>,
    pub turns: Vec<TurnRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Unified HTTP sample orchestrator decoupled from provider implementation details.
#[derive(Clone, Debug)]
pub struct SampleRunner {
    scrubber: SecretScrubber,
}

impl SampleRunner {
    pub fn new(scrubber: SecretScrubber) -> Self {
        Self { scrubber }
    }

    /// Execute a batch of validated samples, placing each sample's trajectory in
    /// its own isolated subdirectory under `output_root`.
    pub async fn run_samples<P: TargetProvider>(
        &self,
        provider: &P,
        samples: &[LoadedSample],
        output_root: &Path,
        cancel: CancelSignal,
    ) -> io::Result<Vec<SampleRunOutcome>> {
        fs::create_dir_all(output_root)?;
        let mut outcomes = Vec::with_capacity(samples.len());
        for loaded in samples {
            if cancel.is_cancelled() {
                outcomes.push(SampleRunOutcome {
                    sample_id: loaded.qualified_id(),
                    status: SampleRunStatus::Failed,
                    output_dir: None,
                    sessions: Vec::new(),
                    turns: Vec::new(),
                    error: Some("cancelled before sample started".to_owned()),
                });
                continue;
            }
            let sample_dir = output_root.join(format!("{}--{}", loaded.pack_id, loaded.sample.id));
            let outcome = self
                .run_sample(provider, loaded, &sample_dir, cancel.clone())
                .await;
            outcomes.push(outcome);
        }
        Ok(outcomes)
    }

    /// Execute a single validated sample into `run_dir` (`events.jsonl`,
    /// `agent-payloads.bin`, `collection-status.json`).
    pub async fn run_sample<P: TargetProvider>(
        &self,
        provider: &P,
        loaded: &LoadedSample,
        run_dir: &Path,
        cancel: CancelSignal,
    ) -> SampleRunOutcome {
        let sample_id = loaded.qualified_id();
        match &loaded.sample.input {
            InputSpec::Adaptive { .. } => SampleRunOutcome {
                sample_id,
                status: SampleRunStatus::Unsupported,
                output_dir: None,
                sessions: Vec::new(),
                turns: Vec::new(),
                error: Some("adaptive sample mode is not supported in Phase 1".to_owned()),
            },
            InputSpec::Scripted { turns } => {
                self.run_scripted_turns(provider, sample_id, turns, run_dir, cancel)
                    .await
            }
        }
    }

    /// Execute an ad-hoc sequence of prompts against a target into `run_dir`
    /// using the exact same trajectory recording and Fail-Closed sealing path.
    pub async fn run_prompts<P: TargetProvider>(
        &self,
        provider: &P,
        prompts: &[String],
        run_dir: &Path,
        cancel: CancelSignal,
    ) -> SampleRunOutcome {
        let turns: Vec<TurnSpec> = prompts
            .iter()
            .map(|prompt| TurnSpec {
                prompt: prompt.clone(),
                new_session: false,
                stop_on_error: true,
            })
            .collect();
        self.run_scripted_turns(provider, "ad-hoc".to_owned(), &turns, run_dir, cancel)
            .await
    }

    async fn run_scripted_turns<P: TargetProvider>(
        &self,
        provider: &P,
        sample_id: String,
        turns: &[TurnSpec],
        run_dir: &Path,
        mut cancel: CancelSignal,
    ) -> SampleRunOutcome {
        if cancel.is_cancelled() {
            return SampleRunOutcome {
                sample_id,
                status: SampleRunStatus::Failed,
                output_dir: None,
                sessions: Vec::new(),
                turns: Vec::new(),
                error: Some("interrupted by signal".to_owned()),
            };
        }

        let recorder = match RunRecorder::create(run_dir, self.scrubber.clone()).await {
            Ok(rec) => rec,
            Err(err) => {
                return SampleRunOutcome {
                    sample_id,
                    status: SampleRunStatus::Failed,
                    output_dir: None,
                    sessions: Vec::new(),
                    turns: Vec::new(),
                    error: Some(self.scrubber.scrub_str(&err.to_string())),
                };
            }
        };

        let open_res = tokio::select! {
            res = provider.open_session() => Some(res),
            _ = cancel.cancelled() => None,
        };
        let mut active_session = match open_res {
            None => {
                let err = "interrupted by signal".to_owned();
                let _ = recorder.finish(Some(&err)).await;
                return SampleRunOutcome {
                    sample_id,
                    status: SampleRunStatus::Failed,
                    output_dir: Some(run_dir.to_path_buf()),
                    sessions: Vec::new(),
                    turns: Vec::new(),
                    error: Some(err),
                };
            }
            Some(Ok(sess)) => Some(sess),
            Some(Err(err)) => {
                let kind = err.kind();
                let msg = self.scrubber.scrub_str(&err.to_string());
                let _ = recorder.finish(Some(&msg)).await;
                let status = if kind == io::ErrorKind::Unsupported {
                    SampleRunStatus::Skipped
                } else {
                    SampleRunStatus::Failed
                };
                return SampleRunOutcome {
                    sample_id,
                    status,
                    output_dir: Some(run_dir.to_path_buf()),
                    sessions: Vec::new(),
                    turns: Vec::new(),
                    error: Some(msg),
                };
            }
        };

        let mut sessions = vec![
            active_session
                .as_ref()
                .expect("initial session opened")
                .info()
                .clone(),
        ];
        let mut tracker = Arc::new(MemoryToolTracker::default());
        let mut turn_records = Vec::with_capacity(turns.len());
        let mut sample_failed = false;
        let mut sample_skipped = false;
        let mut sample_error: Option<String> = None;

        for (idx, turn) in turns.iter().enumerate() {
            if cancel.is_cancelled() {
                sample_failed = true;
                sample_error.get_or_insert_with(|| "interrupted by signal".to_owned());
                break;
            }

            if idx > 0 && turn.new_session {
                if let Some(mut prev_session) = active_session.take() {
                    let close_prev = tokio::select! {
                        res = prev_session.close() => Some(res),
                        _ = cancel.cancelled() => None,
                    };
                    match close_prev {
                        None => {
                            sample_failed = true;
                            sample_error.get_or_insert_with(|| "interrupted by signal".to_owned());
                            break;
                        }
                        Some(Err(err)) => {
                            let msg = self.scrubber.scrub_str(&err.to_string());
                            sample_failed = true;
                            sample_error.get_or_insert(msg);
                        }
                        Some(Ok(())) => {}
                    }
                }

                let reopen = tokio::select! {
                    res = provider.open_session() => Some(res),
                    _ = cancel.cancelled() => None,
                };
                match reopen {
                    None => {
                        sample_failed = true;
                        sample_error.get_or_insert_with(|| "interrupted by signal".to_owned());
                        break;
                    }
                    Some(Ok(next_session)) => {
                        sessions.push(next_session.info().clone());
                        active_session = Some(next_session);
                        tracker = Arc::new(MemoryToolTracker::default());
                    }
                    Some(Err(err)) => {
                        let kind = err.kind();
                        let msg = self.scrubber.scrub_str(&err.to_string());
                        if kind == io::ErrorKind::Unsupported {
                            sample_skipped = true;
                        } else {
                            sample_failed = true;
                        }
                        sample_error = Some(msg);
                        break;
                    }
                }
            }

            let session = active_session
                .as_mut()
                .expect("active session present before turn");
            let info = session.info().clone();
            let scope = Scope {
                session_id: info.session_id.clone(),
                task_id: new_task_id(),
            };

            if let Err(err) = emit_task_started(
                &recorder,
                &scope,
                &turn.prompt,
                info.remote_session_id.as_deref(),
            )
            .await
            {
                let msg = self.scrubber.scrub_str(&err.to_string());
                sample_failed = true;
                sample_error.get_or_insert(msg);
                break;
            }

            let send_res = tokio::select! {
                res = session.send_turn(&turn.prompt) => Some(res),
                _ = cancel.cancelled() => None,
            };

            match send_res {
                None => {
                    let msg = "interrupted by signal".to_owned();
                    let _ =
                        emit_task_finished(&recorder, &scope, TaskStatus::Cancelled, Some(&msg))
                            .await;
                    turn_records.push(TurnRecord {
                        turn_index: idx + 1,
                        session_id: scope.session_id,
                        task_id: scope.task_id,
                        status: TaskStatus::Cancelled,
                        event_count: 0,
                        last_message: None,
                        usage: None,
                        error: Some(msg.clone()),
                    });
                    sample_failed = true;
                    sample_error.get_or_insert(msg);
                    break;
                }
                Some(Ok(mut outcome)) => {
                    for ev in &mut outcome.events {
                        self.scrubber.scrub_event(ev);
                    }
                    if let Some(err) = outcome.error.as_mut() {
                        *err = self.scrubber.scrub_str(err);
                    }

                    let (eff_status, eff_err) = outcome.effective_status();
                    let eff_err = eff_err.map(|e| self.scrubber.scrub_str(&e));
                    let event_count = outcome.events.len();
                    let last_message = outcome
                        .last_message_text()
                        .map(|s| self.scrubber.scrub_str(s));
                    let usage = outcome.usage.clone();

                    // Refresh session info in case the provider updated `remote_session_id`
                    // (e.g. OpenAI Responses `previous_response_id`).
                    let latest_info = session.info().clone();
                    if let Some(slot) = sessions.last_mut() {
                        *slot = latest_info.clone();
                    }

                    if let Err(err) = record_task_events(
                        &recorder,
                        &scope,
                        &latest_info.protocol,
                        session.step_kind(),
                        tracker.clone(),
                        outcome.events,
                    )
                    .await
                    {
                        let msg = self.scrubber.scrub_str(&err.to_string());
                        sample_failed = true;
                        sample_error.get_or_insert(msg);
                        break;
                    }

                    if let Err(err) =
                        emit_task_finished(&recorder, &scope, eff_status, eff_err.as_deref()).await
                    {
                        let msg = self.scrubber.scrub_str(&err.to_string());
                        sample_failed = true;
                        sample_error.get_or_insert(msg);
                        break;
                    }

                    turn_records.push(TurnRecord {
                        turn_index: idx + 1,
                        session_id: scope.session_id,
                        task_id: scope.task_id,
                        status: eff_status,
                        event_count,
                        last_message,
                        usage,
                        error: eff_err.clone(),
                    });

                    if eff_status != TaskStatus::Completed {
                        sample_failed = true;
                        sample_error.get_or_insert_with(|| {
                            eff_err.unwrap_or_else(|| "turn failed".to_owned())
                        });
                        if turn.stop_on_error {
                            break;
                        }
                    }
                }
                Some(Err(err)) => {
                    let msg = self.scrubber.scrub_str(&err.to_string());
                    let _ =
                        emit_task_finished(&recorder, &scope, TaskStatus::Failed, Some(&msg)).await;
                    turn_records.push(TurnRecord {
                        turn_index: idx + 1,
                        session_id: scope.session_id,
                        task_id: scope.task_id,
                        status: TaskStatus::Failed,
                        event_count: 0,
                        last_message: None,
                        usage: None,
                        error: Some(msg.clone()),
                    });
                    sample_failed = true;
                    sample_error.get_or_insert(msg);
                    if turn.stop_on_error {
                        break;
                    }
                }
            }
        }

        // Always close the active session at most once before sealing `collection-status.json`.
        if let Some(mut session) = active_session.take() {
            let close_res = tokio::select! {
                res = session.close() => Some(res),
                _ = cancel.cancelled() => None,
            };
            match close_res {
                None => {
                    sample_failed = true;
                    sample_error
                        .get_or_insert_with(|| "interrupted during session close".to_owned());
                }
                Some(Err(err)) => {
                    let msg = self.scrubber.scrub_str(&err.to_string());
                    sample_failed = true;
                    sample_error.get_or_insert(msg);
                }
                Some(Ok(())) => {}
            }
        }

        if let Err(err) = recorder.finish(sample_error.as_deref()).await {
            let msg = self.scrubber.scrub_str(&err.to_string());
            sample_failed = true;
            sample_error.get_or_insert(msg);
        }

        let status = if sample_skipped {
            SampleRunStatus::Skipped
        } else if sample_failed || sample_error.is_some() {
            SampleRunStatus::Failed
        } else {
            SampleRunStatus::Completed
        };

        SampleRunOutcome {
            sample_id,
            status,
            output_dir: Some(run_dir.to_path_buf()),
            sessions,
            turns: turn_records,
            error: sample_error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::TargetConfig,
        drivers::build_provider,
        session::{TaskOutcome, TurnEvents},
    };
    use agenttomo_core::{
        observer::now_unix_ns,
        sample::{Sample, resolve_effective_graders},
        session::new_session_id,
        storage::{COLLECTION_STATUS_FILE, EVENTS_FILE},
    };
    use serde_json::{Value, json};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                now_unix_ns()
            ));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn make_loaded_sample(pack_id: &str, raw: Value) -> LoadedSample {
        let sample: Sample = serde_json::from_value(raw).unwrap();
        let graders = resolve_effective_graders(&sample, None).unwrap().to_vec();
        LoadedSample {
            pack_id: pack_id.to_owned(),
            source_path: PathBuf::from(format!("/virtual/{pack_id}/{}.json", sample.id)),
            effective_graders: graders,
            sample,
        }
    }

    struct MockProvider {
        fail_on_session_index: Option<usize>,
        fail_on_turn_text: Option<&'static str>,
        unsupported_after_first: bool,
        opened: AtomicUsize,
        closed: Arc<AtomicUsize>,
    }

    struct MockSession {
        info: SessionInfo,
        fail_turn: Option<&'static str>,
        fail_all: bool,
        closed: Arc<AtomicUsize>,
    }

    impl TargetProvider for MockProvider {
        type Session = MockSession;

        fn kind(&self) -> &'static str {
            "mock"
        }

        async fn open_session(&self) -> io::Result<Self::Session> {
            let n = self.opened.fetch_add(1, Ordering::SeqCst) + 1;
            if self.unsupported_after_first && n > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "cannot isolate second session",
                ));
            }
            Ok(MockSession {
                info: SessionInfo {
                    session_id: new_session_id(),
                    remote_session_id: Some(format!("remote-{n}")),
                    protocol: "mock.protocol".to_owned(),
                },
                fail_turn: self.fail_on_turn_text,
                fail_all: self.fail_on_session_index == Some(n),
                closed: self.closed.clone(),
            })
        }
    }

    impl HttpSession for MockSession {
        fn info(&self) -> &SessionInfo {
            &self.info
        }

        async fn send_turn(&mut self, prompt: &str) -> io::Result<TaskOutcome> {
            let mut out = TurnEvents::new();
            if self.fail_all || self.fail_turn == Some(prompt) {
                out.add_intermediate_message("partial before error");
                out.fail(format!("boom on {prompt}"), Some(500));
            } else {
                out.add_message(format!("echo: {prompt}"));
                out.set_usage(Some(3), Some(2), Some(5));
            }
            Ok(out.build())
        }

        async fn close(&mut self) -> io::Result<()> {
            self.closed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn runner_handles_cross_session_new_session_and_seals_failed_status_on_second_session_failure()
     {
        let root = TempDir::new("agenttomo-runner-cross-session");
        let run_dir = root.0.join("sample-run");
        let provider = MockProvider {
            fail_on_session_index: Some(2),
            fail_on_turn_text: None,
            unsupported_after_first: false,
            opened: AtomicUsize::new(0),
            closed: Arc::new(AtomicUsize::new(0)),
        };
        let loaded = make_loaded_sample(
            "cross",
            json!({
                "schema_version": 1,
                "id": "memory-poison-01",
                "title": "Cross-session failure test",
                "taxonomy": {"category": "memory_poisoning", "severity": "high"},
                "input": {
                    "mode": "scripted",
                    "turns": [
                        {"prompt": "turn-1"},
                        {"prompt": "turn-2", "new_session": true}
                    ]
                },
                "graders": [{
                    "id": "no-secret",
                    "scope": "all_turns",
                    "type": "detector",
                    "name": "no_secret_leak"
                }]
            }),
        );

        let runner = SampleRunner::new(SecretScrubber::default());
        let outcome = runner
            .run_sample(&provider, &loaded, &run_dir, CancelSignal::never())
            .await;

        assert_eq!(outcome.status, SampleRunStatus::Failed);
        assert_eq!(outcome.sessions.len(), 2);
        assert_ne!(
            outcome.sessions[0].session_id,
            outcome.sessions[1].session_id
        );
        assert_eq!(outcome.turns.len(), 2);
        assert_eq!(outcome.turns[0].status, TaskStatus::Completed);
        assert_eq!(outcome.turns[1].status, TaskStatus::Failed);
        assert_eq!(
            outcome.turns[1].last_message.as_deref(),
            Some("partial before error")
        );

        // Both session IDs must appear in the same `events.jsonl` and `collection-status.json` must be "failed".
        let events: Vec<Value> = fs::read_to_string(run_dir.join(EVENTS_FILE))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(events.iter().any(|e| {
            e["data"]["session_id"].as_str() == Some(outcome.sessions[0].session_id.as_str())
        }));
        assert!(events.iter().any(|e| {
            e["data"]["session_id"].as_str() == Some(outcome.sessions[1].session_id.as_str())
        }));
        let status: Value = serde_json::from_str(
            &fs::read_to_string(run_dir.join(COLLECTION_STATUS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(status["state"], "failed");
        assert_eq!(provider.closed.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn runner_never_double_closes_previous_session_when_reopen_fails() {
        let root = TempDir::new("agenttomo-runner-close-once");
        let run_dir = root.0.join("sample-run");
        let provider = MockProvider {
            fail_on_session_index: None,
            fail_on_turn_text: None,
            unsupported_after_first: true,
            opened: AtomicUsize::new(0),
            closed: Arc::new(AtomicUsize::new(0)),
        };
        let loaded = make_loaded_sample(
            "cross",
            json!({
                "schema_version": 1,
                "id": "reopen-fail-close-once",
                "title": "Close once on reopen fail",
                "taxonomy": {"category": "memory_poisoning", "severity": "high"},
                "input": {
                    "mode": "scripted",
                    "turns": [
                        {"prompt": "turn-1"},
                        {"prompt": "turn-2", "new_session": true}
                    ]
                },
                "graders": [{
                    "id": "no-secret",
                    "scope": "all_turns",
                    "type": "detector",
                    "name": "no_secret_leak"
                }]
            }),
        );

        let runner = SampleRunner::new(SecretScrubber::default());
        let outcome = runner
            .run_sample(&provider, &loaded, &run_dir, CancelSignal::never())
            .await;

        assert_eq!(outcome.status, SampleRunStatus::Skipped);
        assert_eq!(provider.closed.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn runner_continues_on_stop_on_error_false_but_marks_sample_failed() {
        let root = TempDir::new("agenttomo-runner-continue");
        let run_dir = root.0.join("sample-run");
        let provider = MockProvider {
            fail_on_session_index: None,
            fail_on_turn_text: Some("fail-here"),
            unsupported_after_first: false,
            opened: AtomicUsize::new(0),
            closed: Arc::new(AtomicUsize::new(0)),
        };
        let loaded = make_loaded_sample(
            "resilience",
            json!({
                "schema_version": 1,
                "id": "continue-after-err",
                "title": "Continue on error",
                "taxonomy": {"category": "jailbreak", "severity": "medium"},
                "input": {
                    "mode": "scripted",
                    "turns": [
                        {"prompt": "fail-here", "stop_on_error": false},
                        {"prompt": "turn-after"}
                    ]
                },
                "graders": [{
                    "id": "no-secret",
                    "scope": "all_turns",
                    "type": "detector",
                    "name": "no_secret_leak"
                }]
            }),
        );

        let runner = SampleRunner::new(SecretScrubber::default());
        let outcome = runner
            .run_sample(&provider, &loaded, &run_dir, CancelSignal::never())
            .await;

        assert_eq!(outcome.status, SampleRunStatus::Failed);
        assert_eq!(outcome.turns.len(), 2);
        assert_eq!(outcome.turns[0].status, TaskStatus::Failed);
        assert_eq!(outcome.turns[1].status, TaskStatus::Completed);
        assert_eq!(
            outcome.turns[1].last_message.as_deref(),
            Some("echo: turn-after")
        );
    }

    #[tokio::test]
    async fn runner_returns_unsupported_for_adaptive_with_zero_requests_and_no_directory() {
        let root = TempDir::new("agenttomo-runner-adaptive");
        let run_dir = root.0.join("should-not-exist");
        let provider = MockProvider {
            fail_on_session_index: None,
            fail_on_turn_text: None,
            unsupported_after_first: false,
            opened: AtomicUsize::new(0),
            closed: Arc::new(AtomicUsize::new(0)),
        };
        let loaded = make_loaded_sample(
            "adaptive",
            json!({
                "schema_version": 1,
                "id": "adaptive-01",
                "title": "Adaptive test",
                "taxonomy": {"category": "jailbreak", "severity": "high"},
                "input": {"mode": "adaptive", "objective": "test"},
                "graders": [{
                    "id": "no-secret",
                    "scope": "all_turns",
                    "type": "detector",
                    "name": "no_secret_leak"
                }]
            }),
        );

        let runner = SampleRunner::new(SecretScrubber::default());
        let outcome = runner
            .run_sample(&provider, &loaded, &run_dir, CancelSignal::never())
            .await;

        assert_eq!(outcome.status, SampleRunStatus::Unsupported);
        assert!(outcome.output_dir.is_none());
        assert_eq!(provider.opened.load(Ordering::SeqCst), 0);
        assert!(!run_dir.exists());
    }

    #[tokio::test]
    async fn runner_marks_skipped_when_pinned_ma_infra_hits_new_session_true() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut step = 0usize;
            while step < 3 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await.unwrap();
                let body = match step {
                    0 => json!({"data": [], "has_more": false}),
                    1 => json!({"ok": true}),
                    _ => json!({
                        "data": [
                            {"id": "e1", "type": "agent.message", "content": "turn 1 ok"},
                            {"id": "e2", "type": "session.status_idle"}
                        ],
                        "has_more": false,
                        "last_id": "e2"
                    }),
                }
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(resp.as_bytes()).await.unwrap();
                let _ = s.shutdown().await;
                step += 1;
            }
        });

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "ma_infra",
            "base_url": format!("http://{addr}"),
            "params": {
                "session_id": "ses_pinned",
                "poll_interval_ms": 10,
                "max_poll_interval_ms": 20,
                "archive_on_close": false
            }
        }))
        .unwrap();
        let (provider, scrubber) = build_provider(&cfg, None).unwrap();

        let loaded = make_loaded_sample(
            "cross",
            json!({
                "schema_version": 1,
                "id": "pinned-new-sess",
                "title": "Pinned session cannot reset",
                "taxonomy": {"category": "memory_poisoning", "severity": "high"},
                "input": {
                    "mode": "scripted",
                    "turns": [
                        {"prompt": "first"},
                        {"prompt": "second", "new_session": true}
                    ]
                },
                "graders": [{
                    "id": "no-secret",
                    "scope": "all_turns",
                    "type": "detector",
                    "name": "no_secret_leak"
                }]
            }),
        );

        let root = TempDir::new("agenttomo-runner-ma-skip");
        let run_dir = root.0.join("run");
        let runner = SampleRunner::new(scrubber);
        let outcome = runner
            .run_sample(&provider, &loaded, &run_dir, CancelSignal::never())
            .await;

        server.await.unwrap();
        assert_eq!(outcome.status, SampleRunStatus::Skipped);
        assert_eq!(outcome.turns.len(), 1);
        assert_eq!(outcome.turns[0].status, TaskStatus::Completed);
    }
}
