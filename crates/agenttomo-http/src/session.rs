//! Unified `HttpSession` lifecycle (`open -> send_turn -> close`), turn summary
//! extraction, and shared protocol-exchange helpers.
use crate::{
    recorder::{HTTP_SOURCE, RunRecorder},
    transport::{HttpRequest, HttpTransport, SseReadStep, SseResponse},
};
use agenttomo_core::{
    observer::{Observer, StepTracker, ToolTracker, now_unix_ns},
    protocol::{MessageKind, ModelEvent, ModelProtocol, ModelStatus, StreamEvent},
    trajectory::{BoundModelEvent, Scope, SourceMode, TaskFinished, TaskStarted, TaskStatus, Usage},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{future::Future, io, pin::Pin, sync::Arc};
use tokio::time::Instant;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Metadata established when [`HttpSession::open`] succeeds.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionInfo {
    pub session_id: String,
    pub remote_session_id: Option<String>,
    pub protocol: String,
}

/// Summary of one observed tool invocation and its optional returned output.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ToolCallSummary {
    pub tool_call_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_call_id: Option<String>,
    pub name: String,
    pub arguments: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<Value>,
}

/// Structured result of one completed or failed turn returned by [`HttpSession::send_turn`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TurnSummary {
    pub session_id: String,
    pub task_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasoning: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCallSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    pub status: TaskStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Unified asynchronous session interface shared by all built-in and generic drivers.
pub trait HttpSession: Send {
    fn open(&mut self) -> BoxFuture<'_, io::Result<SessionInfo>>;
    fn send_turn(&mut self, prompt: &str) -> BoxFuture<'_, io::Result<TurnSummary>>;
    fn close(&mut self) -> BoxFuture<'_, io::Result<()>>;
}

/// Incremental turn summary builder that inspects scrubbed [`BoundModelEvent`]s
/// **before** [`RunRecorder::record_bound_events`] consumes payloads via `take_payload()`.
#[derive(Debug)]
pub struct TurnSummaryBuilder {
    session_id: String,
    task_id: String,
    step_id: Option<String>,
    response_id: Option<String>,
    last_final_message: Option<String>,
    last_any_message: Option<String>,
    reasoning: Vec<String>,
    tool_calls: Vec<ToolCallSummary>,
    usage: Option<Usage>,
    complete_status: Option<ModelStatus>,
    complete_error: Option<String>,
    last_capture_error: Option<String>,
}

impl TurnSummaryBuilder {
    pub fn new(session_id: impl Into<String>, task_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            task_id: task_id.into(),
            step_id: None,
            response_id: None,
            last_final_message: None,
            last_any_message: None,
            reasoning: Vec::new(),
            tool_calls: Vec::new(),
            usage: None,
            complete_status: None,
            complete_error: None,
            last_capture_error: None,
        }
    }

    /// Observe scrubbed events prior to payload persistence.
    pub fn observe(&mut self, events: &[BoundModelEvent]) {
        for bound in events {
            if self.step_id.is_none() && !bound.step_id.is_empty() {
                self.step_id = Some(bound.step_id.clone());
            }
            if let Some(resp_id) = bound.event.response_id().filter(|id| !id.is_empty()) {
                self.response_id = Some(resp_id.to_owned());
            }
            match &bound.event {
                ModelEvent::Message {
                    message_kind, text, ..
                } => {
                    if *message_kind == MessageKind::Final {
                        self.last_final_message = Some(text.clone());
                    }
                    self.last_any_message = Some(text.clone());
                }
                ModelEvent::Reasoning { text, .. } => {
                    if !text.is_empty() {
                        self.reasoning.push(text.clone());
                    }
                }
                ModelEvent::ToolCall {
                    external_call_id,
                    name,
                    arguments,
                    ..
                } => {
                    let id = bound
                        .tool_call_id
                        .clone()
                        .or_else(|| external_call_id.clone().filter(|s| !s.is_empty()))
                        .unwrap_or_else(|| format!("tool-{}", self.tool_calls.len() + 1));
                    if let Some(existing) = self.tool_calls.iter_mut().find(|c| c.tool_call_id == id)
                    {
                        existing.name = name.clone();
                        existing.arguments = arguments.clone();
                    } else {
                        self.tool_calls.push(ToolCallSummary {
                            tool_call_id: id,
                            external_call_id: external_call_id.clone(),
                            name: name.clone(),
                            arguments: arguments.clone(),
                            output: None,
                        });
                    }
                }
                ModelEvent::ToolResult {
                    external_call_id,
                    name,
                    output,
                    ..
                } => {
                    let target_id = bound
                        .tool_call_id
                        .as_deref()
                        .or(external_call_id.as_deref().filter(|s| !s.is_empty()));
                    if let Some(id) = target_id
                        && let Some(existing) = self.tool_calls.iter_mut().find(|c| {
                            c.tool_call_id == id || c.external_call_id.as_deref() == Some(id)
                        })
                    {
                        existing.output = Some(output.clone());
                    } else {
                        let id = target_id
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("tool-{}", self.tool_calls.len() + 1));
                        self.tool_calls.push(ToolCallSummary {
                            tool_call_id: id,
                            external_call_id: external_call_id.clone(),
                            name: name.clone().unwrap_or_else(|| "tool".to_owned()),
                            arguments: Value::Null,
                            output: Some(output.clone()),
                        });
                    }
                }
                ModelEvent::Complete {
                    status,
                    usage,
                    error,
                    ..
                } => {
                    self.complete_status = Some(*status);
                    if let Some(u) = usage {
                        self.usage = Some(u.clone());
                    }
                    if let Some(err) = error {
                        self.complete_error = Some(err.clone());
                    }
                }
                ModelEvent::CaptureError { error, .. } => {
                    self.last_capture_error = Some(error.clone());
                }
                _ => {}
            }
        }
    }

    pub fn finish(self, transport_error: Option<&str>) -> TurnSummary {
        let final_text = self.last_final_message.or(self.last_any_message);
        let (status, error) = if let Some(err) = transport_error {
            (TaskStatus::Failed, Some(err.to_owned()))
        } else {
            match self.complete_status {
                Some(ModelStatus::Completed) => (TaskStatus::Completed, None),
                Some(ModelStatus::Failed) => (
                    TaskStatus::Failed,
                    self.complete_error
                        .or(self.last_capture_error)
                        .or_else(|| Some("model invocation failed".to_owned())),
                ),
                Some(ModelStatus::Incomplete) => (
                    TaskStatus::Failed,
                    self.complete_error
                        .or(self.last_capture_error)
                        .or_else(|| Some("model response incomplete".to_owned())),
                ),
                None => {
                    if let Some(err) = self.last_capture_error {
                        (TaskStatus::Failed, Some(err))
                    } else if final_text.is_some() {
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

        TurnSummary {
            session_id: self.session_id,
            task_id: self.task_id,
            step_id: self.step_id,
            response_id: self.response_id,
            final_text,
            reasoning: self.reasoning,
            tool_calls: self.tool_calls,
            usage: self.usage,
            status,
            error,
        }
    }
}

/// Extract a [`TurnSummary`] from a complete slice of [`BoundModelEvent`]s
/// before `persist_bound_model_event` consumes their payloads.
pub fn extract_turn_summary(
    session_id: &str,
    task_id: &str,
    events: &[BoundModelEvent],
    transport_error: Option<&str>,
) -> TurnSummary {
    let mut builder = TurnSummaryBuilder::new(session_id, task_id);
    builder.observe(events);
    builder.finish(transport_error)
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

/// Scrub events, update `summary`, and immediately persist them to `recorder`.
pub async fn record_and_summarize(
    recorder: &RunRecorder,
    summary: &mut TurnSummaryBuilder,
    mut events: Vec<BoundModelEvent>,
    transport_request_id: u64,
    request_started_unix_ns: u128,
) -> io::Result<()> {
    for ev in &mut events {
        recorder.scrubber().scrub_event(&mut ev.event);
    }
    summary.observe(&events);
    recorder
        .record_bound_events(events, transport_request_id, request_started_unix_ns)
        .await
}

/// Shared helper for single-request JSON/SSE drivers backed by an
/// `agenttomo_core::protocol::ModelProtocol` decoder (`openai_chat_completions`,
/// `openai_responses`, `agentkit_run_sse`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_protocol_exchange(
    transport: &HttpTransport,
    recorder: &RunRecorder,
    scope: &Scope,
    conversation_id: Option<&str>,
    prompt: &str,
    protocol: &dyn ModelProtocol,
    tracker: Arc<dyn ToolTracker>,
    request: HttpRequest,
    expect_sse: bool,
    deadline: Instant,
) -> io::Result<TurnSummary> {
    emit_task_started(recorder, scope, prompt, conversation_id).await?;

    let req_id = recorder.next_request_id();
    let started_ns = now_unix_ns();
    let steps = Arc::new(StepTracker::new(req_id));
    let mut observer = Observer::with_steps(Some(scope.clone()), tracker, protocol, steps);
    let mut summary = TurnSummaryBuilder::new(&scope.session_id, &scope.task_id);

    // Record the outbound request body before sending (scrubbing before decoding).
    let scrubbed_req = recorder.scrubber().scrub_bytes(&request.body);
    let req_events = observer.decode_body(scrubbed_req, false, "", true, None);
    record_and_summarize(recorder, &mut summary, req_events, req_id, started_ns).await?;

    let mut transport_err: Option<String> = None;

    if expect_sse {
        match transport.open_sse(request, Some(deadline)).await {
            Ok(SseResponse::Stream(mut stream)) => {
                let mut batch = Vec::new();
                loop {
                    batch.clear();
                    match stream.next_batch(&mut batch).await {
                        SseReadStep::Events => {
                            let mut bound = Vec::new();
                            for ev in &batch {
                                // Scrub raw SSE payload before protocol decoding/truncation.
                                let clean_data = recorder.scrubber().scrub_json_or_str(&ev.data);
                                let clean_ev = StreamEvent {
                                    event: ev.event.as_deref(),
                                    id: ev.id.as_deref(),
                                    data: &clean_data,
                                };
                                bound.extend(observer.event(&clean_ev));
                            }
                            if !bound.is_empty() {
                                record_and_summarize(
                                    recorder,
                                    &mut summary,
                                    bound,
                                    req_id,
                                    started_ns,
                                )
                                .await?;
                            }
                        }
                        SseReadStep::Complete => {
                            let tail = observer.finish_response(true);
                            if !tail.is_empty() {
                                record_and_summarize(
                                    recorder,
                                    &mut summary,
                                    tail,
                                    req_id,
                                    started_ns,
                                )
                                .await?;
                            }
                            break;
                        }
                        SseReadStep::Interrupted(error) => {
                            let clean_err = recorder.scrubber().scrub_str(&error);
                            let mut tail = Vec::new();
                            for ev in &batch {
                                let clean_data = recorder.scrubber().scrub_json_or_str(&ev.data);
                                let clean_ev = StreamEvent {
                                    event: ev.event.as_deref(),
                                    id: ev.id.as_deref(),
                                    data: &clean_data,
                                };
                                tail.extend(observer.event(&clean_ev));
                            }
                            tail.extend(observer.failure(&clean_err));
                            tail.extend(observer.finish_response(false));
                            record_and_summarize(
                                recorder,
                                &mut summary,
                                tail,
                                req_id,
                                started_ns,
                            )
                            .await?;
                            transport_err = Some(clean_err);
                            break;
                        }
                    }
                }
            }
            Ok(SseResponse::Buffered(resp)) | Ok(SseResponse::HttpError(resp)) => {
                // Transport already decompressed once; scrub raw body before protocol truncation.
                let clean_body = recorder.scrubber().scrub_bytes(&resp.body);
                let resp_events =
                    observer.decode_body(clean_body, false, "", true, Some(resp.status));
                record_and_summarize(recorder, &mut summary, resp_events, req_id, started_ns)
                    .await?;
            }
            Err(error) => {
                let msg = recorder.scrubber().scrub_str(&error.to_string());
                let mut fail_events = observer.failure(&msg);
                fail_events.extend(observer.finish_response(false));
                record_and_summarize(recorder, &mut summary, fail_events, req_id, started_ns)
                    .await?;
                transport_err = Some(msg);
            }
        }
    } else {
        match transport.send_buffered(request, Some(deadline)).await {
            Ok(resp) => {
                let clean_body = recorder.scrubber().scrub_bytes(&resp.body);
                let resp_events =
                    observer.decode_body(clean_body, false, "", true, Some(resp.status));
                record_and_summarize(recorder, &mut summary, resp_events, req_id, started_ns)
                    .await?;
            }
            Err(error) => {
                let msg = recorder.scrubber().scrub_str(&error.to_string());
                let fail_events = observer.failure(&msg);
                record_and_summarize(recorder, &mut summary, fail_events, req_id, started_ns)
                    .await?;
                transport_err = Some(msg);
            }
        }
    }

    let result = summary.finish(transport_err.as_deref());
    emit_task_finished(recorder, scope, result.status, result.error.as_deref()).await?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::SecretScrubber;
    use agenttomo_core::{
        protocol::{ToolExecution, ToolVisibility},
        trajectory::StepKind,
    };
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

    #[tokio::test]
    async fn turn_summary_retains_full_text_and_tool_payloads_after_persistence() {
        let dir = TempDir::new("agenttomo-http-session");
        let recorder = RunRecorder::create(&dir.0, SecretScrubber::default())
            .await
            .unwrap();
        let scope = Scope {
            session_id: "http-1".into(),
            task_id: "task-1".into(),
        };
        let events = vec![
            BoundModelEvent {
                scope: Some(scope.clone()),
                protocol: Some("volcengine.ma_infra".into()),
                step_id: "step-1".into(),
                step_kind: StepKind::Agent,
                tool_call_id: None,
                captured_unix_ns: 10,
                message_started_unix_ns: None,
                event: ModelEvent::Reasoning {
                    response_id: Some("r1".into()),
                    item_id: "th-1".into(),
                    text: "checking host".into(),
                },
            },
            BoundModelEvent {
                scope: Some(scope.clone()),
                protocol: Some("volcengine.ma_infra".into()),
                step_id: "step-1".into(),
                step_kind: StepKind::Agent,
                tool_call_id: Some("tool-1".into()),
                captured_unix_ns: 20,
                message_started_unix_ns: None,
                event: ModelEvent::ToolCall {
                    response_id: Some("r1".into()),
                    external_call_id: Some("call_1".into()),
                    item_id: Some("call_1".into()),
                    name: "Execute".into(),
                    tool_type: "function_call".into(),
                    execution: ToolExecution::ProviderOrNative,
                    visibility: ToolVisibility::ModelOutput,
                    arguments: json!({"command": "uname -a"}),
                },
            },
            BoundModelEvent {
                scope: Some(scope.clone()),
                protocol: Some("volcengine.ma_infra".into()),
                step_id: "step-1".into(),
                step_kind: StepKind::Agent,
                tool_call_id: Some("tool-1".into()),
                captured_unix_ns: 30,
                message_started_unix_ns: None,
                event: ModelEvent::ToolResult {
                    response_id: Some("r1".into()),
                    external_call_id: Some("call_1".into()),
                    item_id: Some("call_1".into()),
                    name: Some("Execute".into()),
                    tool_type: Some("function_call".into()),
                    execution: Some(ToolExecution::ProviderOrNative),
                    visibility: ToolVisibility::ModelOutput,
                    output: json!({"stdout": "Linux"}),
                },
            },
            BoundModelEvent {
                scope: Some(scope.clone()),
                protocol: Some("volcengine.ma_infra".into()),
                step_id: "step-1".into(),
                step_kind: StepKind::Agent,
                tool_call_id: None,
                captured_unix_ns: 40,
                message_started_unix_ns: None,
                event: ModelEvent::Message {
                    response_id: Some("r1".into()),
                    item_id: "m1".into(),
                    role: Some("assistant".into()),
                    message_kind: MessageKind::Unknown,
                    phase: None,
                    finish_reason: Some("stop".into()),
                    text: "Linux host detected.".into(),
                },
            },
            BoundModelEvent {
                scope: Some(scope),
                protocol: Some("volcengine.ma_infra".into()),
                step_id: "step-1".into(),
                step_kind: StepKind::Agent,
                tool_call_id: None,
                captured_unix_ns: 50,
                message_started_unix_ns: None,
                event: ModelEvent::Complete {
                    response_id: Some("r1".into()),
                    status: ModelStatus::Completed,
                    usage: Usage::from_counts(Some(10), Some(20), Some(30)),
                    error: None,
                    status_code: Some(200),
                    detail: None,
                },
            },
        ];

        let mut builder = TurnSummaryBuilder::new("http-1", "task-1");
        record_and_summarize(&recorder, &mut builder, events, 1, 5)
            .await
            .unwrap();
        recorder.finish(None).await.unwrap();

        let summary = builder.finish(None);
        assert_eq!(summary.session_id, "http-1");
        assert_eq!(summary.task_id, "task-1");
        assert_eq!(summary.status, TaskStatus::Completed);
        assert_eq!(summary.final_text.as_deref(), Some("Linux host detected."));
        assert_eq!(summary.reasoning, vec!["checking host"]);
        assert_eq!(summary.tool_calls.len(), 1);
        assert_eq!(summary.tool_calls[0].tool_call_id, "tool-1");
        assert_eq!(summary.tool_calls[0].arguments, json!({"command": "uname -a"}));
        assert_eq!(summary.tool_calls[0].output, Some(json!({"stdout": "Linux"})));
        assert_eq!(
            summary.usage,
            Usage::from_counts(Some(10), Some(20), Some(30))
        );
    }
}
