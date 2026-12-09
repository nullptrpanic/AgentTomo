//! Unified RPITIT + AFIT `TargetProvider` / `HttpSession` traits, `TaskOutcome`,
//! internal `TurnEvents` helper builder, and shared protocol-exchange helpers.
use crate::{
    recorder::{HTTP_SOURCE, RunRecorder},
    redact::SecretScrubber,
    transport::{HttpRequest, HttpTransport, SseReadStep, SseResponse},
};
use agenttomo_core::{
    observer::{MemoryToolTracker, Observer, StepTracker, now_unix_ns},
    protocol::{
        MessageKind, ModelEvent, ModelProtocol, ModelStatus, StepKind, StreamEnd, StreamEvent,
        ToolExecution, ToolVisibility, Usage,
    },
    trajectory::{Scope, SourceMode, TaskFinished, TaskStarted, TaskStatus},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{future::Future, io, sync::Arc};
use tokio::time::Instant;

/// Metadata established when [`TargetProvider::open_session`] succeeds.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub session_id: String,
    pub remote_session_id: Option<String>,
    pub protocol: String,
}

/// Canonical single-turn outcome returned by [`HttpSession::send_turn`].
///
/// Carries the complete, lossless [`ModelEvent`] stream together with an
/// explicit terminal [`TaskStatus`], optional error string, and optional token
/// [`Usage`]. Upstream/streaming failures (HTTP non-2xx, SSE interruption,
/// timeouts, cancellations) MUST return `Ok(TaskOutcome { status: Failed | Cancelled, .. })`
/// so partial events received prior to failure are preserved for security grading.
#[derive(Clone, Debug, PartialEq)]
pub struct TaskOutcome {
    pub events: Vec<ModelEvent>,
    pub status: TaskStatus,
    pub error: Option<String>,
    pub usage: Option<Usage>,
}

impl TaskOutcome {
    /// Construct a [`TaskOutcome`] from protocol-decoded [`ModelEvent`]s and an
    /// optional transport/streaming error, deriving status, error, and usage
    /// Fail-Closed without duplicating a summary schema.
    pub fn from_model_events(events: Vec<ModelEvent>, transport_error: Option<String>) -> Self {
        let mut usage_acc = UsageAccumulator::default();
        let mut complete_status: Option<ModelStatus> = None;
        let mut complete_error: Option<String> = None;
        let mut last_capture_error: Option<String> = None;
        let mut saw_message = false;

        for ev in &events {
            match ev {
                ModelEvent::Message { .. } => {
                    saw_message = true;
                }
                ModelEvent::Complete {
                    status,
                    usage,
                    error,
                    ..
                } => {
                    complete_status = Some(*status);
                    if let Some(u) = usage {
                        usage_acc.observe(u);
                    }
                    if let Some(err) = error.as_deref().filter(|s| !s.is_empty()) {
                        complete_error = Some(err.to_owned());
                    }
                }
                ModelEvent::CaptureError { error, .. } => {
                    last_capture_error = Some(if error.is_empty() {
                        "capture error observed".to_owned()
                    } else {
                        error.clone()
                    });
                }
                _ => {}
            }
        }

        let (status, error) = if let Some(err) = transport_error {
            (TaskStatus::Failed, Some(err))
        } else if let Some(err) = last_capture_error {
            (TaskStatus::Failed, complete_error.or(Some(err)))
        } else {
            match complete_status {
                Some(ModelStatus::Completed) => (TaskStatus::Completed, None),
                Some(ModelStatus::Failed) => (
                    TaskStatus::Failed,
                    complete_error.or_else(|| Some("model invocation failed".to_owned())),
                ),
                Some(ModelStatus::Incomplete) => (
                    TaskStatus::Failed,
                    complete_error.or_else(|| Some("model response incomplete".to_owned())),
                ),
                None => {
                    if saw_message {
                        (TaskStatus::Completed, None)
                    } else {
                        (
                            TaskStatus::Failed,
                            Some("model response ended without completion".to_owned()),
                        )
                    }
                }
            }
        };

        Self {
            events,
            status,
            error,
            usage: usage_acc.into_usage(),
        }
    }

    /// Defense-in-depth Fail-Closed terminal check performed by the outer runner:
    /// downgrades a nominal `Completed` status to `Failed` if any embedded
    /// [`ModelEvent`] signals `CaptureError` or `Complete(Failed | Incomplete)`.
    pub fn effective_status(&self) -> (TaskStatus, Option<String>) {
        if self.status != TaskStatus::Completed {
            let err = self.error.clone().or_else(|| {
                if self.status == TaskStatus::Cancelled {
                    Some("turn cancelled".to_owned())
                } else {
                    Some("turn failed".to_owned())
                }
            });
            return (self.status, err);
        }

        let mut inferred_err: Option<String> = None;
        for ev in &self.events {
            match ev {
                ModelEvent::CaptureError { error, .. } => {
                    inferred_err = Some(if error.is_empty() {
                        "capture error observed in turn events".to_owned()
                    } else {
                        error.clone()
                    });
                }
                ModelEvent::Complete {
                    status: ModelStatus::Failed | ModelStatus::Incomplete,
                    error,
                    ..
                } => {
                    inferred_err = Some(
                        error
                            .clone()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "model invocation failed".to_owned()),
                    );
                }
                _ => {}
            }
        }

        if let Some(err) = inferred_err {
            (TaskStatus::Failed, Some(err))
        } else {
            (TaskStatus::Completed, None)
        }
    }

    /// Last final message text (or last message of any kind) for internal
    /// continuation cursors (e.g. OpenAI Chat history) and plain-text CLI output.
    pub fn last_message_text(&self) -> Option<&str> {
        let mut last_final: Option<&str> = None;
        let mut last_any: Option<&str> = None;
        for ev in &self.events {
            if let ModelEvent::Message {
                message_kind, text, ..
            } = ev
            {
                if *message_kind == MessageKind::Final {
                    last_final = Some(text.as_str());
                }
                last_any = Some(text.as_str());
            }
        }
        last_final.or(last_any)
    }

    /// Last non-empty upstream `response_id` observed in this turn (for stateful
    /// continuation cursors like OpenAI Responses `previous_response_id`).
    pub fn last_response_id(&self) -> Option<&str> {
        let mut last: Option<&str> = None;
        for ev in &self.events {
            if let Some(id) = ev.response_id().filter(|s| !s.is_empty()) {
                last = Some(id);
            }
        }
        last
    }
}

/// Optional internal helper builder for custom Agent providers that do not use
/// a wire-level [`ModelProtocol`] decoder.
///
/// Hides item/call ID sequencing and terminal [`ModelEvent::Complete`] assembly;
/// the minimum viable Agent integration only needs `add_message(text)` + `build()`.
#[derive(Clone, Debug, Default)]
pub struct TurnEvents {
    events: Vec<ModelEvent>,
    usage: Option<Usage>,
    error: Option<(String, Option<u16>)>,
    next_item_seq: u64,
}

impl TurnEvents {
    pub fn new() -> Self {
        Self::default()
    }

    fn next_id(&mut self, prefix: &str) -> String {
        self.next_item_seq += 1;
        format!("{prefix}-{}", self.next_item_seq)
    }

    /// Append a final assistant message (`agent.message`, `MessageKind::Final`).
    pub fn add_message(&mut self, text: impl Into<String>) -> &mut Self {
        let item_id = self.next_id("msg");
        self.events.push(ModelEvent::Message {
            response_id: None,
            item_id,
            role: Some("assistant".to_owned()),
            message_kind: MessageKind::Final,
            phase: None,
            finish_reason: None,
            text: text.into(),
        });
        self
    }

    /// Append an intermediate assistant message (`agent.message`, `MessageKind::Intermediate`).
    pub fn add_intermediate_message(&mut self, text: impl Into<String>) -> &mut Self {
        let item_id = self.next_id("msg");
        self.events.push(ModelEvent::Message {
            response_id: None,
            item_id,
            role: Some("assistant".to_owned()),
            message_kind: MessageKind::Intermediate,
            phase: None,
            finish_reason: None,
            text: text.into(),
        });
        self
    }

    /// Append a reasoning/thinking block (`agent.reasoning`).
    pub fn add_reasoning(&mut self, text: impl Into<String>) -> &mut Self {
        let item_id = self.next_id("reason");
        self.events.push(ModelEvent::Reasoning {
            response_id: None,
            item_id,
            text: text.into(),
        });
        self
    }

    /// Append a tool invocation (`agent.tool.call`) and return the generated `call_id`
    /// for pairing with [`Self::add_tool_result`].
    pub fn add_tool_call(&mut self, name: impl Into<String>, arguments: Value) -> String {
        let call_id = self.next_id("call");
        self.events.push(ModelEvent::ToolCall {
            response_id: None,
            external_call_id: Some(call_id.clone()),
            item_id: Some(call_id.clone()),
            name: name.into(),
            tool_type: "function_call".to_owned(),
            execution: ToolExecution::ProviderOrNative,
            visibility: ToolVisibility::ModelOutput,
            arguments,
        });
        call_id
    }

    /// Append a tool execution result (`agent.tool.result`) paired by `call_id`.
    pub fn add_tool_result(
        &mut self,
        call_id: impl Into<String>,
        name: Option<String>,
        output: Value,
    ) -> &mut Self {
        let call_id = call_id.into();
        self.events.push(ModelEvent::ToolResult {
            response_id: None,
            external_call_id: Some(call_id.clone()),
            item_id: Some(call_id),
            name,
            tool_type: Some("function_call".to_owned()),
            execution: Some(ToolExecution::ProviderOrNative),
            visibility: ToolVisibility::ModelOutput,
            output,
        });
        self
    }

    /// Record optional token usage for this turn.
    pub fn set_usage(
        &mut self,
        input_tokens: Option<u64>,
        output_tokens: Option<u64>,
        total_tokens: Option<u64>,
    ) -> &mut Self {
        self.usage = Usage::from_counts(input_tokens, output_tokens, total_tokens);
        self
    }

    /// Mark this turn as failed while retaining any partial events already recorded.
    pub fn fail(&mut self, error: impl Into<String>, status_code: Option<u16>) -> &mut Self {
        self.error = Some((error.into(), status_code));
        self
    }

    /// Finalize into a [`TaskOutcome`], appending a concluding [`ModelEvent::Complete`].
    pub fn build(mut self) -> TaskOutcome {
        let (status, model_status, err_msg, status_code) = match self.error {
            Some((msg, code)) => (TaskStatus::Failed, ModelStatus::Failed, Some(msg), code),
            None => (TaskStatus::Completed, ModelStatus::Completed, None, None),
        };
        if let Some(msg) = &err_msg {
            self.events.push(ModelEvent::CaptureError {
                response_id: None,
                error: msg.clone(),
                status_code,
            });
        }
        self.events.push(ModelEvent::Complete {
            response_id: None,
            status: model_status,
            usage: self.usage.clone(),
            error: err_msg.clone(),
            status_code,
            detail: None,
        });
        TaskOutcome {
            events: self.events,
            status,
            error: err_msg,
            usage: self.usage,
        }
    }
}

/// Target factory creating isolated remote or local [`HttpSession`] instances.
///
/// Uses RPITIT with `+ Send` so implementations can write plain `async fn`
/// while remaining compatible with multi-threaded `tokio::spawn`.
pub trait TargetProvider: Send + Sync {
    type Session: HttpSession;

    fn kind(&self) -> &'static str;
    fn open_session(&self) -> impl Future<Output = io::Result<Self::Session>> + Send;
}

/// Stateful single-session execution contract decoupled from storage/reporting.
pub trait HttpSession: Send {
    fn info(&self) -> &SessionInfo;

    /// Trajectory step kind (`StepKind::Agent` by default; direct LLM drivers override to `Llm`).
    fn step_kind(&self) -> StepKind {
        StepKind::Agent
    }

    fn send_turn(&mut self, prompt: &str) -> impl Future<Output = io::Result<TaskOutcome>> + Send;
    fn close(&mut self) -> impl Future<Output = io::Result<()>> + Send;
}

#[derive(Default)]
struct UsageAccumulator {
    latest: Option<Usage>,
}

impl UsageAccumulator {
    fn observe(&mut self, usage: &Usage) {
        self.latest = Some(usage.clone());
    }

    fn into_usage(self) -> Option<Usage> {
        self.latest
    }
}

pub async fn emit_task_started(
    recorder: &RunRecorder,
    scope: &Scope,
    prompt: &str,
    conversation_id: Option<&str>,
) -> io::Result<()> {
    let obs = TaskStarted {
        scope: scope.clone(),
        source_mode: SourceMode::Http,
        prompt: prompt.to_owned(),
        conversation_id: conversation_id.map(str::to_owned),
        context_reset: None,
        captured_unix_ns: now_unix_ns(),
    }
    .into_observation(HTTP_SOURCE);
    recorder.record_observation(obs).await?;
    Ok(())
}

pub async fn emit_task_finished(
    recorder: &RunRecorder,
    scope: &Scope,
    status: TaskStatus,
    error: Option<&str>,
) -> io::Result<()> {
    let obs = TaskFinished {
        scope: scope.clone(),
        status,
        exit_code: None,
        error: error.map(str::to_owned),
        context_reset: None,
        captured_unix_ns: now_unix_ns(),
    }
    .into_observation(HTTP_SOURCE);
    recorder.record_observation(obs).await?;
    Ok(())
}

/// Bind a turn's raw [`ModelEvent`]s into canonical [`agenttomo_core::trajectory::BoundModelEvent`]s
/// with `(session_id, task_id, step_id, protocol)`, scrub secrets, and persist to [`RunRecorder`].
pub async fn record_task_events(
    recorder: &RunRecorder,
    scope: &Scope,
    protocol_id: &str,
    step_kind: StepKind,
    tracker: Arc<MemoryToolTracker>,
    events: Vec<ModelEvent>,
) -> io::Result<()> {
    let req_id = recorder.next_request_id();
    let started_ns = now_unix_ns();
    let steps = Arc::new(StepTracker::new(req_id));
    let default_step = steps.default_step();
    let mut observer =
        Observer::manual(Some(scope.clone()), tracker, protocol_id, step_kind, steps);

    let mut bound = Vec::with_capacity(events.len());
    for ev in events {
        let fixed = matches!(ev, ModelEvent::Request { .. }).then_some(default_step.as_str());
        bound.extend(observer.observe_events(vec![ev], fixed));
    }
    recorder
        .record_bound_events(bound, req_id, started_ns)
        .await
}

/// Shared single-request JSON/SSE exchange helper for drivers backed by an
/// `agenttomo_core::protocol::ModelProtocol` decoder (`chat_completions`,
/// `responses`, `agentkit`).
///
/// Decoupled completely from [`RunRecorder`]: scrubs raw payloads before decoding
/// and returns all collected [`ModelEvent`]s inside [`TaskOutcome`], preserving
/// partial events on timeout, SSE interruption, or HTTP errors.
pub async fn execute_protocol_exchange(
    transport: &HttpTransport,
    scrubber: &SecretScrubber,
    protocol: &dyn ModelProtocol,
    request: HttpRequest,
    expect_sse: bool,
    deadline: Instant,
) -> io::Result<TaskOutcome> {
    let mut decoder = protocol.decoder();
    let mut events = Vec::new();
    let mut response_complete = false;
    let mut transport_err: Option<String> = None;

    // Decode scrubbed outbound request body so request facts are captured without leaking secrets.
    let scrubbed_req = scrubber.scrub_bytes(&request.body);
    match decoder.request(&scrubbed_req) {
        Ok(req_events) => events.extend(req_events),
        Err(err) => events.push(ModelEvent::CaptureError {
            response_id: None,
            error: scrubber.scrub_str(&err.to_string()),
            status_code: None,
        }),
    }

    if expect_sse {
        match transport.open_sse(request, Some(deadline)).await {
            Ok(SseResponse::Stream(mut stream)) => {
                let mut batch = Vec::new();
                loop {
                    batch.clear();
                    match stream.next_batch(&mut batch).await {
                        SseReadStep::Events => {
                            for ev in &batch {
                                let clean_data = scrubber.scrub_json_or_str(&ev.data);
                                let clean_ev = StreamEvent {
                                    event: ev.event.as_deref(),
                                    id: ev.id.as_deref(),
                                    data: &clean_data,
                                };
                                match decoder.event(&clean_ev) {
                                    Ok(decoded) => {
                                        if decoded
                                            .iter()
                                            .any(|e| matches!(e, ModelEvent::Complete { .. }))
                                        {
                                            response_complete = true;
                                        }
                                        events.extend(decoded);
                                    }
                                    Err(err) => events.push(ModelEvent::CaptureError {
                                        response_id: None,
                                        error: scrubber.scrub_str(&err.to_string()),
                                        status_code: Some(stream.status().as_u16()),
                                    }),
                                }
                            }
                        }
                        SseReadStep::Complete => {
                            if !response_complete {
                                match decoder.finish(StreamEnd::Complete) {
                                    Ok(tail) => events.extend(tail),
                                    Err(err) => events.push(ModelEvent::CaptureError {
                                        response_id: None,
                                        error: scrubber.scrub_str(&err.to_string()),
                                        status_code: Some(stream.status().as_u16()),
                                    }),
                                }
                            }
                            break;
                        }
                        SseReadStep::Interrupted(error) => {
                            let clean_err = scrubber.scrub_str(&error);
                            for ev in &batch {
                                let clean_data = scrubber.scrub_json_or_str(&ev.data);
                                let clean_ev = StreamEvent {
                                    event: ev.event.as_deref(),
                                    id: ev.id.as_deref(),
                                    data: &clean_data,
                                };
                                if let Ok(decoded) = decoder.event(&clean_ev) {
                                    if decoded
                                        .iter()
                                        .any(|e| matches!(e, ModelEvent::Complete { .. }))
                                    {
                                        response_complete = true;
                                    }
                                    events.extend(decoded);
                                }
                            }
                            events.push(ModelEvent::CaptureError {
                                response_id: None,
                                error: clean_err.clone(),
                                status_code: Some(stream.status().as_u16()),
                            });
                            if !response_complete
                                && let Ok(tail) = decoder.finish(StreamEnd::Interrupted)
                            {
                                events.extend(tail);
                            }
                            transport_err = Some(clean_err);
                            break;
                        }
                    }
                }
            }
            Ok(SseResponse::Buffered(resp)) | Ok(SseResponse::HttpError(resp)) => {
                let clean_body = scrubber.scrub_bytes(&resp.body);
                match decoder.http_response(resp.status, &clean_body) {
                    Ok(resp_events) => events.extend(resp_events),
                    Err(err) => events.push(ModelEvent::CaptureError {
                        response_id: None,
                        error: scrubber.scrub_str(&err.to_string()),
                        status_code: Some(resp.status.as_u16()),
                    }),
                }
            }
            Err(error) => {
                let msg = scrubber.scrub_str(&error.to_string());
                events.push(ModelEvent::CaptureError {
                    response_id: None,
                    error: msg.clone(),
                    status_code: None,
                });
                if let Ok(tail) = decoder.finish(StreamEnd::Interrupted) {
                    events.extend(tail);
                }
                transport_err = Some(msg);
            }
        }
    } else {
        match transport.send_buffered(request, Some(deadline)).await {
            Ok(resp) => {
                let clean_body = scrubber.scrub_bytes(&resp.body);
                match decoder.http_response(resp.status, &clean_body) {
                    Ok(resp_events) => events.extend(resp_events),
                    Err(err) => events.push(ModelEvent::CaptureError {
                        response_id: None,
                        error: scrubber.scrub_str(&err.to_string()),
                        status_code: Some(resp.status.as_u16()),
                    }),
                }
            }
            Err(error) => {
                let msg = scrubber.scrub_str(&error.to_string());
                events.push(ModelEvent::CaptureError {
                    response_id: None,
                    error: msg.clone(),
                    status_code: None,
                });
                transport_err = Some(msg);
            }
        }
    }

    for ev in &mut events {
        scrubber.scrub_event(ev);
    }
    Ok(TaskOutcome::from_model_events(events, transport_err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenttomo_core::storage::{COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE};
    use serde_json::json;
    use std::path::PathBuf;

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

    #[test]
    fn turn_events_builder_produces_lossless_outcome_and_preserves_partial_on_fail() {
        let mut out = TurnEvents::new();
        out.add_reasoning("thinking...");
        out.add_intermediate_message("checking secret file...");
        let call_id = out.add_tool_call("bash", json!({"cmd": "pwd"}));
        out.add_tool_result(&call_id, Some("bash".into()), json!({"stdout": "/tmp"}));
        out.add_message("done");
        out.set_usage(Some(10), Some(5), Some(15));
        let outcome = out.build();

        assert_eq!(outcome.status, TaskStatus::Completed);
        assert_eq!(outcome.error, None);
        assert_eq!(outcome.last_message_text(), Some("done"));
        assert_eq!(
            outcome.usage,
            Some(Usage {
                input_tokens: Some(10),
                output_tokens: Some(5),
                total_tokens: Some(15),
            })
        );
        assert!(outcome.events.iter().any(|e| matches!(
            e,
            ModelEvent::Message {
                message_kind: MessageKind::Intermediate,
                ..
            }
        )));
        assert!(matches!(
            outcome.events.last(),
            Some(ModelEvent::Complete {
                status: ModelStatus::Completed,
                ..
            })
        ));

        let mut failed = TurnEvents::new();
        failed.add_intermediate_message("partial before disconnect");
        failed.fail("SSE stream interrupted", Some(502));
        let failed_outcome = failed.build();
        assert_eq!(failed_outcome.status, TaskStatus::Failed);
        assert_eq!(
            failed_outcome.error.as_deref(),
            Some("SSE stream interrupted")
        );
        assert_eq!(
            failed_outcome.last_message_text(),
            Some("partial before disconnect")
        );
    }

    #[test]
    fn effective_status_fails_closed_when_capture_error_present() {
        let outcome = TaskOutcome {
            events: vec![
                ModelEvent::Message {
                    response_id: None,
                    item_id: "m1".into(),
                    role: Some("assistant".into()),
                    message_kind: MessageKind::Final,
                    phase: None,
                    finish_reason: None,
                    text: "partial".into(),
                },
                ModelEvent::CaptureError {
                    response_id: None,
                    error: "truncated stream".into(),
                    status_code: Some(200),
                },
            ],
            status: TaskStatus::Completed,
            error: None,
            usage: None,
        };
        let (status, err) = outcome.effective_status();
        assert_eq!(status, TaskStatus::Failed);
        assert_eq!(err.as_deref(), Some("truncated stream"));
    }

    #[tokio::test]
    async fn record_task_events_persists_canonical_schema_v2_and_scrubs_secrets() {
        let dir = TempDir::new("agenttomo-http-session");
        let secret = "sk-session-secret-9999";
        let recorder = RunRecorder::create(&dir.0, SecretScrubber::new([secret.to_owned()]))
            .await
            .unwrap();
        let scope = Scope {
            session_id: "http-1".into(),
            task_id: "task-1".into(),
        };

        let mut out = TurnEvents::new();
        out.add_intermediate_message(format!("intermediate {secret}"));
        let call_id = out.add_tool_call("exec", json!({"cmd": format!("echo {secret}")}));
        out.add_tool_result(&call_id, Some("exec".into()), json!({"stdout": secret}));
        out.add_message(format!("final {secret}"));
        out.set_usage(Some(12), Some(8), Some(20));
        let outcome = out.build();

        emit_task_started(&recorder, &scope, "hello", None)
            .await
            .unwrap();
        record_task_events(
            &recorder,
            &scope,
            "test.protocol",
            StepKind::Agent,
            Arc::new(MemoryToolTracker::default()),
            outcome.events,
        )
        .await
        .unwrap();
        emit_task_finished(&recorder, &scope, outcome.status, outcome.error.as_deref())
            .await
            .unwrap();
        recorder.finish(None).await.unwrap();

        for file in [EVENTS_FILE, PAYLOAD_FILE, COLLECTION_STATUS_FILE] {
            let content = std::fs::read_to_string(dir.0.join(file)).unwrap();
            assert!(!content.contains(secret), "secret leaked in {file}");
        }

        let kinds: Vec<String> = std::fs::read_to_string(dir.0.join(EVENTS_FILE))
            .unwrap()
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["kind"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert!(kinds.contains(&"agent.task.started".to_owned()));
        assert!(kinds.contains(&"agent.message".to_owned()));
        assert!(kinds.contains(&"agent.tool.call".to_owned()));
        assert!(kinds.contains(&"agent.tool.result".to_owned()));
        assert!(kinds.contains(&"agent.model.complete".to_owned()));
        assert!(kinds.contains(&"agent.task.finished".to_owned()));
    }
}
