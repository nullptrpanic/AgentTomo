//! Cross-platform semantic model observer shared by `agenttomo-box` and `agenttomo-http`.
use crate::{
    content_encoding::ContentEncoding,
    protocol::{
        MAX_CONTENT, MAX_CONTENT_MIB, ModelDecoder, ModelEvent, ModelProtocol, StreamEnd,
        StreamEvent,
    },
    session::new_step_id,
    trajectory::{BoundModelEvent, EventContext, Scope, StepKind, ToolExecution},
};
use http::StatusCode;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    sync::{Arc, Mutex},
};

/// Correlates external model tool-call IDs with internal `tool_call_id`s and owning task scopes.
///
/// `agenttomo-box` implements this on `Hub` (adding Linux process attribution);
/// `agenttomo-http` uses [`MemoryToolTracker`].
pub trait ToolTracker: Send + Sync {
    /// Return `true` only the first time a result for `(scope, external_call_id)` is observed.
    fn first_result(&self, scope: &Scope, external_call_id: &str) -> bool;
    /// Called before resolving a new `ToolStarted`/`ToolCall` event so trackers can
    /// start a fresh generation when a later turn reuses an already-completed `external_call_id`.
    fn begin_call(&self, _scope: &Scope, _external_call_id: &str) {}
    /// Resolve or allocate an internal `tool_call_id` and its originating [`Scope`].
    fn call(&self, scope: &Scope, external_call_id: &str, local_tool: bool) -> (String, Scope);
    /// Notify the tracker that the tool call has returned its output.
    fn returned(&self, scope: &Scope, tool_call_id: &str);
}

#[derive(Default)]
struct MemoryTrackerState {
    next_id: u64,
    calls: HashMap<(String, String), (String, Scope)>,
    results: HashSet<(String, String)>,
    returned_ids: HashSet<String>,
}

/// Pure in-memory [`ToolTracker`] keying calls and results by `(session_id, external_call_id)`
/// (matching `agenttomo-box::agent::Hub` semantics without OS process tracking).
#[derive(Clone, Default)]
pub struct MemoryToolTracker {
    state: Arc<Mutex<MemoryTrackerState>>,
}

impl ToolTracker for MemoryToolTracker {
    fn first_result(&self, scope: &Scope, external_call_id: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .results
            .insert((scope.session_id.clone(), external_call_id.to_owned()))
    }

    fn begin_call(&self, scope: &Scope, external_call_id: &str) {
        let mut state = self.state.lock().unwrap();
        let key = (scope.session_id.clone(), external_call_id.to_owned());
        if let Some((existing_id, existing_scope)) = state.calls.get(&key)
            && existing_scope.task_id != scope.task_id
            && state.returned_ids.contains(existing_id)
        {
            state.calls.remove(&key);
            state.results.remove(&key);
        }
    }

    fn call(&self, scope: &Scope, external_call_id: &str, _local_tool: bool) -> (String, Scope) {
        let mut state = self.state.lock().unwrap();
        let key = (scope.session_id.clone(), external_call_id.to_owned());
        if let Some(existing) = state.calls.get(&key) {
            return existing.clone();
        }
        state.next_id += 1;
        let id = format!("tool-{}", state.next_id);
        let entry = (id, scope.clone());
        state.calls.insert(key, entry.clone());
        entry
    }

    fn returned(&self, _scope: &Scope, tool_call_id: &str) {
        self.state
            .lock()
            .unwrap()
            .returned_ids
            .insert(tool_call_id.to_owned());
    }
}

#[derive(Default)]
struct StepState {
    pending: VecDeque<String>,
    by_response: HashMap<String, String>,
    last: Option<String>,
}

/// Assigns globally unique `step_id`s (`step-<32hex>`) across an HTTP exchange
/// or multi-turn WebSocket while keeping all events of one request paired.
pub struct StepTracker {
    default_step_id: String,
    state: Mutex<StepState>,
}

impl StepTracker {
    pub fn new(_request_id: u64) -> Self {
        Self {
            default_step_id: new_step_id(),
            state: Mutex::new(StepState::default()),
        }
    }

    pub fn default_step(&self) -> String {
        self.default_step_id.clone()
    }

    fn next_websocket_step(&self) -> String {
        let mut state = self.state.lock().unwrap();
        let id = new_step_id();
        state.pending.push_back(id.clone());
        state.last = Some(id.clone());
        id
    }

    fn step_for_event(&self, event: &ModelEvent) -> String {
        let mut state = self.state.lock().unwrap();
        let response_id = event.response_id().filter(|id| !id.is_empty());
        if matches!(event, ModelEvent::Started { .. }) {
            let step_id = state
                .pending
                .pop_front()
                .unwrap_or_else(|| self.default_step());
            if let Some(response_id) = response_id {
                state
                    .by_response
                    .insert(response_id.to_owned(), step_id.clone());
            }
            state.last = Some(step_id.clone());
            return step_id;
        }
        if let Some(response_id) = response_id
            && let Some(step_id) = state.by_response.get(response_id)
        {
            return step_id.clone();
        }
        state.last.clone().unwrap_or_else(|| self.default_step())
    }
}

/// Bounded semantic observer binding raw [`ModelEvent`]s into canonical [`BoundModelEvent`]s.
pub struct Observer {
    scope: Option<Scope>,
    protocol_id: String,
    step_kind: StepKind,
    tracker: Arc<dyn ToolTracker>,
    steps: Arc<StepTracker>,
    body: Vec<u8>,
    oversized: bool,
    response: Option<Box<dyn ModelDecoder>>,
    response_complete: bool,
}

impl Observer {
    pub fn new(
        scope: Option<Scope>,
        tracker: Arc<dyn ToolTracker>,
        protocol: &dyn ModelProtocol,
    ) -> Self {
        Self::with_steps(scope, tracker, protocol, Arc::new(StepTracker::new(0)))
    }

    pub fn with_steps(
        scope: Option<Scope>,
        tracker: Arc<dyn ToolTracker>,
        protocol: &dyn ModelProtocol,
        steps: Arc<StepTracker>,
    ) -> Self {
        Self {
            scope,
            protocol_id: protocol.id().to_owned(),
            step_kind: protocol.step_kind(),
            tracker,
            steps,
            body: Vec::new(),
            oversized: false,
            response: Some(protocol.decoder()),
            response_complete: false,
        }
    }

    /// Construct an observer without a single-exchange [`ModelDecoder`], for
    /// multi-request polling or declarative drivers that emit [`ModelEvent`]s
    /// directly via [`Observer::observe_events`].
    pub fn manual(
        scope: Option<Scope>,
        tracker: Arc<dyn ToolTracker>,
        protocol_id: impl Into<String>,
        step_kind: StepKind,
        steps: Arc<StepTracker>,
    ) -> Self {
        Self {
            scope,
            protocol_id: protocol_id.into(),
            step_kind,
            tracker,
            steps,
            body: Vec::new(),
            oversized: false,
            response: None,
            response_complete: false,
        }
    }

    pub fn feed_body(&mut self, bytes: &[u8]) {
        if bytes.len() > MAX_CONTENT.saturating_sub(self.body.len()) {
            self.oversized = true;
            self.body.clear();
        } else if !self.oversized {
            self.body.extend_from_slice(bytes);
        }
    }

    pub fn finish_body(
        &mut self,
        encoding: &str,
        complete: bool,
        status: Option<StatusCode>,
    ) -> Vec<BoundModelEvent> {
        let body = std::mem::take(&mut self.body);
        let oversized = std::mem::take(&mut self.oversized);
        self.decode_body(body, oversized, encoding, complete, status)
    }

    pub fn decode_body(
        &mut self,
        body: Vec<u8>,
        oversized: bool,
        encoding: &str,
        complete: bool,
        status: Option<StatusCode>,
    ) -> Vec<BoundModelEvent> {
        let result = if oversized {
            Err(io::Error::other(format!(
                "model body exceeded {MAX_CONTENT_MIB} MiB semantic limit"
            )))
        } else if !complete {
            Err(io::Error::other("model body was interrupted"))
        } else {
            decode_body_bytes(body, encoding).and_then(|bytes| {
                let decoder = self
                    .response
                    .as_mut()
                    .ok_or_else(|| io::Error::other("observer has no protocol decoder"))?;
                match status {
                    Some(status) => decoder.http_response(status, &bytes),
                    None => decoder.request(&bytes),
                }
            })
        };
        let events = match result {
            Ok(events) => events,
            Err(error) => vec![self.error(error.to_string())],
        };
        let fixed = if status.is_none() {
            Some(self.steps.default_step())
        } else {
            None
        };
        self.observe_events(events, fixed.as_deref())
    }

    pub fn event(&mut self, event: &StreamEvent<'_>) -> Vec<BoundModelEvent> {
        let events = match self.response.as_mut() {
            Some(decoder) => match decoder.event(event) {
                Ok(events) => events,
                Err(error) => vec![self.error(error.to_string())],
            },
            None => vec![self.error("observer has no protocol decoder".to_owned())],
        };
        self.observe_events(events, None)
    }

    /// Directly ingest pre-decoded [`ModelEvent`]s (used by polling and
    /// declarative drivers) while tracking response completion, `step_id`,
    /// `step_kind`, and `tool_call_id` identically to decoder-backed exchanges.
    pub fn observe_events(
        &mut self,
        events: Vec<ModelEvent>,
        fixed_step: Option<&str>,
    ) -> Vec<BoundModelEvent> {
        if events
            .iter()
            .any(|event| matches!(event, ModelEvent::Started { .. }))
        {
            self.response_complete = false;
        }
        if events
            .iter()
            .any(|event| matches!(event, ModelEvent::Complete { .. }))
        {
            self.response_complete = true;
        }
        self.bind(events, fixed_step)
    }

    pub fn finish_response(&mut self, complete: bool) -> Vec<BoundModelEvent> {
        let mut events = Vec::new();
        if !self.response_complete
            && let Some(decoder) = self.response.as_mut()
        {
            let end = if complete {
                StreamEnd::Complete
            } else {
                StreamEnd::Interrupted
            };
            match decoder.finish(end) {
                Ok(finished) => {
                    if finished
                        .iter()
                        .any(|event| matches!(event, ModelEvent::Complete { .. }))
                    {
                        self.response_complete = true;
                    }
                    events.extend(finished);
                }
                Err(error) => events.push(self.error(error.to_string())),
            }
        }
        if !(complete && self.response_complete) {
            events.push(self.error("model SSE ended without a complete response".to_owned()));
        }
        self.bind(events, None)
    }

    pub fn websocket_request(&mut self, bytes: &[u8]) -> Vec<BoundModelEvent> {
        let events = match self.response.as_mut() {
            Some(decoder) => match decoder.websocket_request(bytes) {
                Ok(events) => events,
                Err(error) => vec![self.error(error.to_string())],
            },
            None => vec![self.error("observer has no protocol decoder".to_owned())],
        };
        let step_id = events
            .iter()
            .any(|event| matches!(event, ModelEvent::Request { .. }))
            .then(|| self.steps.next_websocket_step());
        self.bind(events, step_id.as_deref())
    }

    pub fn failure(&self, error: &str) -> Vec<BoundModelEvent> {
        self.bind(vec![self.error(error.to_owned())], None)
    }

    fn error(&self, error: String) -> ModelEvent {
        ModelEvent::CaptureError {
            response_id: None,
            error,
            status_code: None,
        }
    }

    fn bind(&self, events: Vec<ModelEvent>, fixed_step: Option<&str>) -> Vec<BoundModelEvent> {
        events
            .into_iter()
            .filter_map(|mut event| {
                event.truncate_delta(8192);
                let step_id = match fixed_step {
                    Some(step) => step.to_owned(),
                    None => self.steps.step_for_event(&event),
                };
                let mut scope = self.scope.clone();
                let mut tool_call_id = None;
                if let Some(active_scope) = scope.as_ref()
                    && let Some(external) = event
                        .external_call_id()
                        .filter(|id| !id.is_empty())
                        .map(str::to_owned)
                {
                    let is_result = matches!(event, ModelEvent::ToolResult { .. });
                    if is_result && !self.tracker.first_result(active_scope, &external) {
                        return None;
                    }
                    let is_call = matches!(
                        event,
                        ModelEvent::ToolStarted { .. } | ModelEvent::ToolCall { .. }
                    );
                    if is_call {
                        self.tracker.begin_call(active_scope, &external);
                    }
                    let local_tool = is_call
                        && event.tool_execution() != Some(ToolExecution::ProviderOrNative);
                    let (id, original_scope) =
                        self.tracker.call(active_scope, &external, local_tool);
                    if is_result {
                        self.tracker.returned(&original_scope, &id);
                    }
                    tool_call_id = Some(id);
                    scope = Some(original_scope);
                }
                Some(BoundModelEvent {
                    context: EventContext {
                        scope,
                        protocol: Some(self.protocol_id.clone()),
                        step_id: Some(step_id),
                        step_kind: Some(self.step_kind),
                        tool_call_id,
                        payload: None,
                        preview: None,
                    },
                    event,
                })
            })
            .collect()
    }
}

pub fn decode_body_bytes(bytes: Vec<u8>, encoding: &str) -> io::Result<Vec<u8>> {
    let encoding = ContentEncoding::parse(encoding)
        .ok_or_else(|| io::Error::other("unsupported model body Content-Encoding"))?;
    if encoding == ContentEncoding::Identity {
        return Ok(bytes);
    }
    let mut output = Vec::new();
    encoding.read(&bytes, MAX_CONTENT + 1, &mut output)?;
    if output.len() > MAX_CONTENT {
        return Err(io::Error::other(format!(
            "decoded model body exceeded {MAX_CONTENT_MIB} MiB semantic limit"
        )));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ModelStatus, ToolVisibility};
    use serde_json::json;

    #[test]
    fn memory_tool_tracker_pairs_and_deduplicates_per_session() {
        let tracker = MemoryToolTracker::default();
        let s1_t1 = Scope {
            session_id: "s1".into(),
            task_id: "t1".into(),
        };
        let s1_t2 = Scope {
            session_id: "s1".into(),
            task_id: "t2".into(),
        };
        let (id1, owner1) = tracker.call(&s1_t1, "call_a", false);
        let (id2, owner2) = tracker.call(&s1_t2, "call_a", false);
        assert_eq!(id1, "tool-1");
        assert_eq!(id2, "tool-1");
        assert_eq!(owner1, s1_t1);
        assert_eq!(owner2, s1_t1);

        assert!(tracker.first_result(&s1_t2, "call_a"));
        assert!(!tracker.first_result(&s1_t2, "call_a"));

        let (id_b, _) = tracker.call(&s1_t1, "call_b", false);
        assert_eq!(id_b, "tool-2");
    }

    #[test]
    fn observer_manual_and_empty_external_call_id_handling() {
        let tracker = Arc::new(MemoryToolTracker::default());
        let scope = Scope {
            session_id: "sess-1".into(),
            task_id: "task-1".into(),
        };
        let steps = Arc::new(StepTracker::new(42));
        let expected_step = steps.default_step();
        let mut observer = Observer::manual(
            Some(scope),
            tracker,
            "volcengine.ma_infra",
            StepKind::Agent,
            steps,
        );
        let bound = observer.observe_events(
            vec![
                ModelEvent::Started {
                    response_id: Some("r1".into()),
                    model: None,
                    status: None,
                    status_code: None,
                    detail: None,
                },
                // Empty external_call_id must NOT be bound onto tool-1.
                ModelEvent::ToolCall {
                    response_id: Some("r1".into()),
                    external_call_id: Some(String::new()),
                    item_id: None,
                    name: "unnamed".into(),
                    tool_type: "function_call".into(),
                    execution: ToolExecution::ProviderOrNative,
                    visibility: ToolVisibility::ModelOutput,
                    arguments: json!({}),
                },
                ModelEvent::ToolCall {
                    response_id: Some("r1".into()),
                    external_call_id: Some("call_1".into()),
                    item_id: Some("call_1".into()),
                    name: "Execute".into(),
                    tool_type: "function_call".into(),
                    execution: ToolExecution::ProviderOrNative,
                    visibility: ToolVisibility::ModelOutput,
                    arguments: json!({"command": "id"}),
                },
                ModelEvent::ToolResult {
                    response_id: Some("r1".into()),
                    external_call_id: Some("call_1".into()),
                    item_id: Some("call_1".into()),
                    name: Some("Execute".into()),
                    tool_type: Some("function_call".into()),
                    execution: Some(ToolExecution::ProviderOrNative),
                    visibility: ToolVisibility::ModelOutput,
                    output: json!({"stdout": "ok"}),
                },
                ModelEvent::Complete {
                    response_id: Some("r1".into()),
                    status: ModelStatus::Completed,
                    usage: None,
                    error: None,
                    status_code: None,
                    detail: None,
                },
            ],
            None,
        );
        assert_eq!(bound.len(), 5);
        assert!(
            bound[0]
                .context
                .step_id
                .as_deref()
                .is_some_and(|s| s.starts_with("step-"))
        );
        assert_eq!(
            bound[0].context.step_id.as_deref(),
            Some(expected_step.as_str())
        );
        assert!(
            bound
                .iter()
                .all(|e| e.context.step_id.as_deref() == Some(expected_step.as_str()))
        );
        assert_eq!(bound[0].context.step_kind, Some(StepKind::Agent));
        assert_eq!(
            bound[0].context.protocol.as_deref(),
            Some("volcengine.ma_infra")
        );
        assert!(bound[1].context.tool_call_id.is_none());
        assert_eq!(bound[2].context.tool_call_id.as_deref(), Some("tool-1"));
        assert_eq!(bound[3].context.tool_call_id.as_deref(), Some("tool-1"));
        assert!(observer.finish_response(true).is_empty());
    }

    #[test]
    fn decode_body_bytes_handles_gzip_alias_and_reuses_identity_buffer() {
        use std::io::Write;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(b"model request").unwrap();
        let compressed = gzip.finish().unwrap();
        assert_eq!(
            decode_body_bytes(compressed, " X-GZip ").unwrap(),
            b"model request"
        );

        let body = vec![1; 65536];
        let original = body.as_ptr();
        let decoded = decode_body_bytes(body, "identity").unwrap();
        assert_eq!(decoded.as_ptr(), original);
    }

    #[test]
    fn memory_tool_tracker_handles_cross_turn_external_id_reuse_and_preserves_replay_dedup() {
        let tracker = MemoryToolTracker::default();
        let turn1 = Scope {
            session_id: "sess-1".into(),
            task_id: "turn-1".into(),
        };
        let turn2 = Scope {
            session_id: "sess-1".into(),
            task_id: "turn-2".into(),
        };

        // Turn 1: call `call_1` completes and returns.
        tracker.begin_call(&turn1, "call_1");
        let (id1, owner1) = tracker.call(&turn1, "call_1", false);
        assert_eq!(owner1, turn1);
        assert!(tracker.first_result(&turn1, "call_1"));
        tracker.returned(&turn1, &id1);

        // Turn 2: historical replay of `call_1`'s result WITHOUT a new `begin_call` is still deduplicated.
        assert!(!tracker.first_result(&turn2, "call_1"));

        // Turn 2: model issues a brand-new tool call reusing external ID `call_1`!
        tracker.begin_call(&turn2, "call_1");
        let (id2, owner2) = tracker.call(&turn2, "call_1", false);
        assert_ne!(id1, id2);
        assert_eq!(owner2, turn2);
        assert!(
            tracker.first_result(&turn2, "call_1"),
            "new generation in Turn 2 must accept its ToolResult"
        );
    }
}
