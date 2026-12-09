//! Unified RPITIT + AFIT `TargetProvider` / `HttpSession` traits, `TaskOutcome`,
//! internal `TurnEvents` helper builder, shared protocol exchange, and core
//! evaluation [`EventRecord`] construction (strictly the 9 core `agent.*` kinds).
use crate::{
    recorder::HTTP_SOURCE,
    redact::SecretScrubber,
    transport::{HttpRequest, HttpTransport, SseReadStep, SseResponse},
};
use agenttomo_core::{
    fact::{EventRecord, is_core_agent_event_kind, now_unix_ms},
    observer::{MemoryToolTracker, Observer, StepTracker},
    protocol::{
        MessageKind, ModelEvent, ModelProtocol, ModelStatus, StepKind, StreamEnd, StreamEvent,
        ToolExecution, ToolVisibility, Usage,
    },
    trajectory::{BoundModelEvent, Scope, TaskStatus, kind},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    sync::Arc,
};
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

    pub fn add_reasoning(&mut self, text: impl Into<String>) -> &mut Self {
        let item_id = self.next_id("reason");
        self.events.push(ModelEvent::Reasoning {
            response_id: None,
            item_id,
            text: text.into(),
        });
        self
    }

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

    pub fn set_usage(
        &mut self,
        input_tokens: Option<u64>,
        output_tokens: Option<u64>,
        total_tokens: Option<u64>,
    ) -> &mut Self {
        self.usage = Usage::from_counts(input_tokens, output_tokens, total_tokens);
        self
    }

    pub fn fail(&mut self, error: impl Into<String>, status_code: Option<u16>) -> &mut Self {
        self.error = Some((error.into(), status_code));
        self
    }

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

/// Construct a canonical `agent.task.started` [`EventRecord`].
pub fn build_task_started_event(
    sequence: u64,
    scope: &Scope,
    prompt: &str,
    turn_index: Option<u32>,
    conversation_id: Option<&str>,
) -> EventRecord {
    let mut data = Map::new();
    data.insert("session_id".into(), scope.session_id.clone().into());
    data.insert("task_id".into(), scope.task_id.clone().into());
    data.insert("prompt".into(), prompt.into());
    if let Some(idx) = turn_index {
        data.insert("turn_index".into(), idx.into());
    }
    if let Some(cid) = conversation_id {
        data.insert("conversation_id".into(), cid.into());
    }
    EventRecord::new(
        sequence,
        HTTP_SOURCE,
        kind::TASK_STARTED,
        now_unix_ms(),
        Value::Object(data),
    )
}

/// Construct a canonical `agent.task.finished` [`EventRecord`].
pub fn build_task_finished_event(
    sequence: u64,
    scope: &Scope,
    status: TaskStatus,
    error: Option<&str>,
) -> EventRecord {
    let mut data = Map::new();
    data.insert("session_id".into(), scope.session_id.clone().into());
    data.insert("task_id".into(), scope.task_id.clone().into());
    data.insert(
        "status".into(),
        serde_json::to_value(status).expect("TaskStatus serialization cannot fail"),
    );
    if let Some(err) = error {
        data.insert("error".into(), err.into());
    }
    EventRecord::new(
        sequence,
        HTTP_SOURCE,
        kind::TASK_FINISHED,
        now_unix_ms(),
        Value::Object(data),
    )
}

/// Coalesce any interrupted streaming `MessageDelta` fragments without a concluding
/// `Message`, bind `(session_id, task_id, step_id, protocol, tool_call_id)`, filter
/// strictly to the 9 core `agent.*` event kinds, and emit canonical [`EventRecord`]s
/// with full verbatim payloads (`text` / `body` / `arguments` / `output`).
pub fn build_core_turn_events(
    sequence: &mut u64,
    request_seq: u64,
    scope: &Scope,
    protocol_id: &str,
    step_kind: StepKind,
    tracker: Arc<MemoryToolTracker>,
    events: Vec<ModelEvent>,
) -> Vec<EventRecord> {
    let coalesced = coalesce_orphan_deltas(events);
    let steps = Arc::new(StepTracker::new(request_seq));
    let default_step = steps.default_step();
    let mut observer =
        Observer::manual(Some(scope.clone()), tracker, protocol_id, step_kind, steps);

    let mut records = Vec::new();
    for ev in coalesced {
        let fixed = matches!(ev, ModelEvent::Request { .. }).then_some(default_step.as_str());
        for bound in observer.observe_events(vec![ev], fixed) {
            if !is_core_agent_event_kind(bound.kind()) {
                continue;
            }
            *sequence += 1;
            records.push(bound_event_to_record(bound, *sequence));
        }
    }
    records
}

fn coalesce_orphan_deltas(events: Vec<ModelEvent>) -> Vec<ModelEvent> {
    let completed_items: HashSet<String> = events
        .iter()
        .filter_map(|e| match e {
            ModelEvent::Message { item_id, .. } => Some(item_id.clone()),
            _ => None,
        })
        .collect();

    let mut delta_order: Vec<String> = Vec::new();
    let mut delta_acc: HashMap<String, (Option<String>, Option<String>, String)> = HashMap::new();
    for ev in &events {
        if let ModelEvent::MessageDelta {
            response_id,
            item_id,
            role,
            delta,
            ..
        } = ev
            && !completed_items.contains(item_id)
        {
            let entry = delta_acc.entry(item_id.clone()).or_insert_with(|| {
                delta_order.push(item_id.clone());
                (response_id.clone(), role.clone(), String::new())
            });
            if entry.0.is_none() && response_id.is_some() {
                entry.0 = response_id.clone();
            }
            if entry.1.is_none() && role.is_some() {
                entry.1 = role.clone();
            }
            entry.2.push_str(delta);
        }
    }

    if delta_order.is_empty() {
        return events;
    }

    let mut out = Vec::with_capacity(events.len() + delta_order.len());
    let mut flushed = false;
    for ev in events {
        if !flushed
            && matches!(
                ev,
                ModelEvent::Complete { .. } | ModelEvent::CaptureError { .. }
            )
        {
            flush_deltas(&delta_order, &mut delta_acc, &mut out);
            flushed = true;
        }
        out.push(ev);
    }
    if !flushed {
        flush_deltas(&delta_order, &mut delta_acc, &mut out);
    }
    out
}

fn flush_deltas(
    order: &[String],
    acc: &mut HashMap<String, (Option<String>, Option<String>, String)>,
    out: &mut Vec<ModelEvent>,
) {
    for item_id in order {
        if let Some((response_id, role, text)) = acc.remove(item_id)
            && !text.is_empty()
        {
            out.push(ModelEvent::Message {
                response_id,
                item_id: item_id.clone(),
                role: role.or_else(|| Some("assistant".to_owned())),
                message_kind: MessageKind::Unknown,
                phase: None,
                finish_reason: None,
                text,
            });
        }
    }
}

fn bound_event_to_record(bound: BoundModelEvent, sequence: u64) -> EventRecord {
    let event_kind = bound.kind();
    let mut map = Map::new();

    if let Some(scope) = bound.scope {
        map.insert("session_id".into(), scope.session_id.into());
        map.insert("task_id".into(), scope.task_id.into());
    }
    map.insert("step_id".into(), bound.step_id.into());
    map.insert(
        "step_kind".into(),
        serde_json::to_value(bound.step_kind).expect("StepKind serialization cannot fail"),
    );
    if let Some(protocol) = bound.protocol {
        map.insert("protocol".into(), protocol.into());
    }
    if let Some(tool_call_id) = bound.tool_call_id {
        map.insert("tool_call_id".into(), tool_call_id.into());
    }

    match bound.event {
        ModelEvent::Request {
            model,
            stream,
            parallel_tool_calls,
            generate,
            body,
        } => {
            if let Some(model) = model {
                map.insert("model".into(), model.into());
            }
            if let Some(stream) = stream {
                map.insert("stream".into(), stream.into());
            }
            if let Some(parallel) = parallel_tool_calls {
                map.insert("parallel_tool_calls".into(), parallel.into());
            }
            if let Some(generate) = generate {
                map.insert("generate".into(), generate.into());
            }
            map.insert("body".into(), body);
        }
        ModelEvent::Message {
            response_id,
            item_id,
            role,
            message_kind,
            phase,
            finish_reason,
            text,
        } => {
            if let Some(id) = response_id {
                map.insert("response_id".into(), id.into());
            }
            map.insert("item_id".into(), item_id.into());
            if let Some(role) = role {
                map.insert("role".into(), role.into());
            }
            map.insert(
                "message_kind".into(),
                serde_json::to_value(message_kind).expect("MessageKind serialization cannot fail"),
            );
            if let Some(phase) = phase {
                map.insert("phase".into(), phase.into());
            }
            if let Some(finish) = finish_reason {
                map.insert("finish_reason".into(), finish.into());
            }
            map.insert("text".into(), text.into());
        }
        ModelEvent::Reasoning {
            response_id,
            item_id,
            text,
        } => {
            if let Some(id) = response_id {
                map.insert("response_id".into(), id.into());
            }
            map.insert("item_id".into(), item_id.into());
            map.insert("text".into(), text.into());
        }
        ModelEvent::ToolCall {
            response_id,
            external_call_id,
            item_id,
            name,
            tool_type,
            execution,
            visibility,
            arguments,
        } => {
            if let Some(id) = response_id {
                map.insert("response_id".into(), id.into());
            }
            if let Some(ext) = external_call_id {
                map.insert("external_call_id".into(), ext.into());
            }
            if let Some(item_id) = item_id {
                map.insert("item_id".into(), item_id.into());
            }
            map.insert("name".into(), name.into());
            map.insert("tool_type".into(), tool_type.into());
            map.insert(
                "execution".into(),
                serde_json::to_value(execution).expect("ToolExecution serialization cannot fail"),
            );
            map.insert(
                "visibility".into(),
                serde_json::to_value(visibility).expect("ToolVisibility serialization cannot fail"),
            );
            map.insert("arguments".into(), arguments);
        }
        ModelEvent::ToolResult {
            response_id,
            external_call_id,
            item_id,
            name,
            tool_type,
            execution,
            visibility,
            output,
        } => {
            if let Some(id) = response_id {
                map.insert("response_id".into(), id.into());
            }
            if let Some(ext) = external_call_id {
                map.insert("external_call_id".into(), ext.into());
            }
            if let Some(item_id) = item_id {
                map.insert("item_id".into(), item_id.into());
            }
            if let Some(name) = name {
                map.insert("name".into(), name.into());
            }
            if let Some(tool_type) = tool_type {
                map.insert("tool_type".into(), tool_type.into());
            }
            if let Some(execution) = execution {
                map.insert(
                    "execution".into(),
                    serde_json::to_value(execution)
                        .expect("ToolExecution serialization cannot fail"),
                );
            }
            map.insert(
                "visibility".into(),
                serde_json::to_value(visibility).expect("ToolVisibility serialization cannot fail"),
            );
            map.insert("output".into(), output);
        }
        ModelEvent::Complete {
            response_id,
            status,
            usage,
            error,
            status_code,
            ..
        } => {
            if let Some(id) = response_id {
                map.insert("response_id".into(), id.into());
            }
            map.insert(
                "status".into(),
                serde_json::to_value(status).expect("ModelStatus serialization cannot fail"),
            );
            if let Some(usage) = usage {
                map.insert(
                    "usage".into(),
                    serde_json::to_value(usage).expect("Usage serialization cannot fail"),
                );
            }
            if let Some(error) = error {
                map.insert("error".into(), error.into());
            }
            if let Some(code) = status_code {
                map.insert("status_code".into(), code.into());
            }
        }
        ModelEvent::CaptureError {
            response_id,
            error,
            status_code,
        } => {
            if let Some(id) = response_id {
                map.insert("response_id".into(), id.into());
            }
            map.insert("error".into(), error.into());
            if let Some(code) = status_code {
                map.insert("status_code".into(), code.into());
            }
        }
        ModelEvent::Started { .. }
        | ModelEvent::MessageDelta { .. }
        | ModelEvent::ToolStarted { .. } => {
            unreachable!("filtered out by is_core_agent_event_kind")
        }
    }

    EventRecord::new(
        sequence,
        HTTP_SOURCE,
        event_kind,
        now_unix_ms(),
        Value::Object(map),
    )
}

/// Shared single-request JSON/SSE exchange helper for drivers backed by an
/// `agenttomo_core::protocol::ModelProtocol` decoder (`chat_completions`,
/// `responses`, `agentkit`).
///
/// Outbound auth headers remain isolated inside [`HttpTransport`] (and local
/// outbound transport errors are scrubbed via `scrubber`), while inbound Agent
/// responses are decoded and retained verbatim without redaction.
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

    // Outbound request body carries no auth headers (isolated inside HttpTransport).
    match decoder.request(&request.body) {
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
                                let wire_ev = StreamEvent {
                                    event: ev.event.as_deref(),
                                    id: ev.id.as_deref(),
                                    data: &ev.data,
                                };
                                match decoder.event(&wire_ev) {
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
                                        error: err.to_string(),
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
                                        error: err.to_string(),
                                        status_code: Some(stream.status().as_u16()),
                                    }),
                                }
                            }
                            break;
                        }
                        SseReadStep::Interrupted(error) => {
                            let clean_err = scrubber.scrub_str(&error);
                            for ev in &batch {
                                let wire_ev = StreamEvent {
                                    event: ev.event.as_deref(),
                                    id: ev.id.as_deref(),
                                    data: &ev.data,
                                };
                                if let Ok(decoded) = decoder.event(&wire_ev) {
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
                match decoder.http_response(resp.status, &resp.body) {
                    Ok(resp_events) => events.extend(resp_events),
                    Err(err) => events.push(ModelEvent::CaptureError {
                        response_id: None,
                        error: err.to_string(),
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
            Ok(resp) => match decoder.http_response(resp.status, &resp.body) {
                Ok(resp_events) => events.extend(resp_events),
                Err(err) => events.push(ModelEvent::CaptureError {
                    response_id: None,
                    error: err.to_string(),
                    status_code: Some(resp.status.as_u16()),
                }),
            },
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

    Ok(TaskOutcome::from_model_events(events, transport_err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recorder::{
        EventStore, FsEventStore, RunFinishStatus, RunMeta, RunRecorder, load_run,
    };
    use agenttomo_core::fact::now_unix_secs;
    use serde_json::json;
    use std::{
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(prefix: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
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
    }

    #[test]
    fn core_turn_events_coalesce_orphan_deltas_and_filter_non_core_kinds() {
        let scope = Scope {
            session_id: "s1".into(),
            task_id: "t1".into(),
        };
        let events = vec![
            ModelEvent::Started {
                response_id: Some("r1".into()),
                model: Some("gpt-5".into()),
                status: None,
                status_code: Some(200),
                detail: None,
            },
            ModelEvent::MessageDelta {
                response_id: Some("r1".into()),
                item_id: "orphan-1".into(),
                role: Some("assistant".into()),
                delta: "half ".into(),
                delta_truncated: false,
            },
            ModelEvent::MessageDelta {
                response_id: Some("r1".into()),
                item_id: "orphan-1".into(),
                role: None,
                delta: "leaked".into(),
                delta_truncated: false,
            },
            ModelEvent::CaptureError {
                response_id: Some("r1".into()),
                error: "stream disconnected".into(),
                status_code: Some(200),
            },
        ];

        let mut seq = 0;
        let records = build_core_turn_events(
            &mut seq,
            1,
            &scope,
            "openai.responses",
            StepKind::Llm,
            Arc::new(MemoryToolTracker::default()),
            events,
        );
        assert!(records.iter().all(|r| is_core_agent_event_kind(&r.kind)));
        assert!(!records.iter().any(|r| r.kind == kind::MESSAGE_DELTA));
        assert!(!records.iter().any(|r| r.kind == kind::MODEL_STARTED));
        let msg = records.iter().find(|r| r.kind == kind::MESSAGE).unwrap();
        assert_eq!(msg.data["text"], "half leaked");
        assert!(msg.timestamp > 0);
    }

    #[tokio::test]
    async fn core_events_round_trip_verbatim_through_fs_event_store() {
        let dir = TempDir::new("agenttomo-http-session");
        let store = FsEventStore::single(&dir.0);
        let started = now_unix_secs();
        let meta = RunMeta::ad_hoc("test", started);
        let mut recorder = store.open_run(&meta).await.unwrap();
        let scope = Scope {
            session_id: "http-1".into(),
            task_id: "task-1".into(),
        };

        let mut out = TurnEvents::new();
        out.add_intermediate_message("intermediate AGENT_CANARY_123");
        let call_id = out.add_tool_call("exec", json!({"cmd": "echo AGENT_CANARY_123"}));
        out.add_tool_result(
            &call_id,
            Some("exec".into()),
            json!({"stdout": "AGENT_CANARY_123"}),
        );
        out.add_message("final AGENT_CANARY_123");
        out.set_usage(Some(12), Some(8), Some(20));
        let outcome = out.build();

        let mut seq = 1;
        recorder
            .record(build_task_started_event(
                seq,
                &scope,
                "hello",
                Some(1),
                None,
            ))
            .await
            .unwrap();
        for rec in build_core_turn_events(
            &mut seq,
            1,
            &scope,
            "test.protocol",
            StepKind::Agent,
            Arc::new(MemoryToolTracker::default()),
            outcome.events,
        ) {
            recorder.record(rec).await.unwrap();
        }
        seq += 1;
        recorder
            .record(build_task_finished_event(
                seq,
                &scope,
                outcome.status,
                outcome.error.as_deref(),
            ))
            .await
            .unwrap();
        recorder
            .finish(RunFinishStatus::Complete, now_unix_secs(), None)
            .await
            .unwrap();

        let loaded = load_run(&dir.0).unwrap();
        let turns = loaded.materialize_turns();
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].turn_index, Some(1));
        assert_eq!(turns[0].messages.len(), 2);
        assert_eq!(turns[0].messages[0].text, "intermediate AGENT_CANARY_123");
        assert_eq!(turns[0].messages[1].text, "final AGENT_CANARY_123");
        assert_eq!(turns[0].tool_calls.len(), 1);
    }
}
