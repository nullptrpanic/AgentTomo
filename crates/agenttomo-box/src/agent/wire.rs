//! Bounded semantic observation independent of HTTP preview retention.
use super::{
    Hub, MAX_CONTENT, Scope,
    protocol::{ModelDecoder, ModelEvent, ModelProtocol, StreamEnd, StreamEvent},
};
use agenttomo_core::{
    content_encoding::ContentEncoding,
    trajectory::{BoundModelEvent, StepKind, ToolExecution},
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct StepState {
    next: u64,
    pending: VecDeque<String>,
    by_response: HashMap<String, String>,
    last: Option<String>,
}

/// Assigns deterministic `step_id`s across an HTTP exchange or multi-turn WebSocket.
pub struct StepTracker {
    request_id: u64,
    state: Mutex<StepState>,
}

impl StepTracker {
    pub fn new(request_id: u64) -> Self {
        Self {
            request_id,
            state: Mutex::new(StepState::default()),
        }
    }

    fn default_step(&self) -> String {
        format!("step-{}", self.request_id)
    }

    fn next_websocket_step(&self) -> String {
        let mut state = self.state.lock().unwrap();
        state.next += 1;
        let id = format!("step-{}-{}", self.request_id, state.next);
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

pub struct Observer {
    scope: Option<Scope>,
    protocol_id: String,
    step_kind: StepKind,
    hub: Hub,
    steps: Arc<StepTracker>,
    body: Vec<u8>,
    oversized: bool,
    response: Box<dyn ModelDecoder>,
    response_complete: bool,
}

impl Observer {
    pub fn new(scope: Option<Scope>, hub: Hub, protocol: &dyn ModelProtocol) -> Self {
        Self::with_steps(scope, hub, protocol, Arc::new(StepTracker::new(0)))
    }

    pub fn with_steps(
        scope: Option<Scope>,
        hub: Hub,
        protocol: &dyn ModelProtocol,
        steps: Arc<StepTracker>,
    ) -> Self {
        Self {
            scope,
            protocol_id: protocol.id().to_owned(),
            step_kind: protocol.step_kind(),
            hub,
            steps,
            body: Vec::new(),
            oversized: false,
            response: protocol.decoder(),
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
        status: Option<axum::http::StatusCode>,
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
        status: Option<axum::http::StatusCode>,
    ) -> Vec<BoundModelEvent> {
        let result = if oversized {
            Err(io::Error::other(
                "model body exceeded 32 MiB semantic limit",
            ))
        } else if !complete {
            Err(io::Error::other("model body was interrupted"))
        } else {
            decode(body, encoding).and_then(|bytes| match status {
                Some(status) => self.response.http_response(status, &bytes),
                None => self.response.request(&bytes),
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
        self.bind(events, fixed.as_deref())
    }

    pub fn event(&mut self, event: &StreamEvent<'_>) -> Vec<BoundModelEvent> {
        let events = match self.response.event(event) {
            Ok(events) => events,
            Err(error) => vec![self.error(error.to_string())],
        };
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
        self.bind(events, None)
    }

    pub fn finish_response(&mut self, complete: bool) -> Vec<BoundModelEvent> {
        let mut events = Vec::new();
        if !self.response_complete {
            let end = if complete {
                StreamEnd::Complete
            } else {
                StreamEnd::Interrupted
            };
            match self.response.finish(end) {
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
        let events = match self.response.websocket_request(bytes) {
            Ok(events) => events,
            Err(error) => vec![self.error(error.to_string())],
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
                    && let Some(external) = event.external_call_id().map(str::to_owned)
                {
                    let is_result = matches!(event, ModelEvent::ToolResult { .. });
                    if is_result && !self.hub.first_result(active_scope, &external) {
                        return None;
                    }
                    let local_tool = matches!(
                        event,
                        ModelEvent::ToolStarted { .. } | ModelEvent::ToolCall { .. }
                    ) && event.tool_execution() != Some(ToolExecution::ProviderOrNative);
                    let (id, original_scope) = self.hub.call(active_scope, &external, local_tool);
                    if is_result {
                        self.hub.returned(&original_scope, &id);
                    }
                    tool_call_id = Some(id);
                    scope = Some(original_scope);
                }
                Some(BoundModelEvent {
                    scope,
                    protocol: Some(self.protocol_id.clone()),
                    step_id,
                    step_kind: self.step_kind,
                    tool_call_id,
                    captured_unix_ns: super::now(),
                    message_started_unix_ns: None,
                    event,
                })
            })
            .collect()
    }
}

fn decode(bytes: Vec<u8>, encoding: &str) -> io::Result<Vec<u8>> {
    let encoding = ContentEncoding::parse(encoding)
        .ok_or_else(|| io::Error::other("unsupported model body Content-Encoding"))?;
    if encoding == ContentEncoding::Identity {
        return Ok(bytes); // feed_body already enforces MAX_CONTENT.
    }
    let mut output = Vec::new();
    encoding.read(&bytes, MAX_CONTENT + 1, &mut output)?;
    if output.len() > MAX_CONTENT {
        return Err(io::Error::other(
            "decoded model body exceeded 32 MiB semantic limit",
        ));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenttomo_core::trajectory::kind;
    use serde_json::json;

    fn responses() -> crate::agent::protocol::responses::Responses {
        crate::agent::protocol::responses::Responses
    }

    #[test]
    fn model_body_accepts_the_gzip_alias_used_by_traffic_preview() {
        use std::io::Write;
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(b"model request").unwrap();
        let compressed = gzip.finish().unwrap();
        assert_eq!(decode(compressed, " X-GZip ").unwrap(), b"model request");
    }

    #[test]
    fn identity_decoding_reuses_the_captured_buffer() {
        let body = vec![1; 65536];
        let original = body.as_ptr();
        let decoded = decode(body, "identity").unwrap();
        assert_eq!(decoded.as_ptr(), original);
    }

    #[test]
    fn returning_a_tool_releases_the_active_fallback_for_later_unrelated_children() {
        let scope = Scope {
            session_id: "a".into(),
            task_id: "t".into(),
        };
        let hub = Hub::default();
        hub.exec(
            1,
            &json!({"AGENTTOMO_AGENT_ID":"a","AGENTTOMO_TASK_ID":"t"}),
            true,
        );
        let mut observer = Observer::new(Some(scope), hub.clone(), &responses());
        observer.event(&StreamEvent::data(r#"{"type":"response.output_item.added","item":{"type":"custom_tool_call","id":"item1","call_id":"call1","name":"exec","input":""}}"#));
        observer.feed_body(
            br#"{"input":[{"type":"custom_tool_call_output","call_id":"call1","output":"done"}]}"#,
        );
        observer.finish_body("", true, None);
        hub.fork(1, 2);
        assert_eq!(hub.binding(2).unwrap().tool_call_id, None);
    }

    #[test]
    fn zstd_requests_preserve_large_complete_tool_outputs_and_deduplicate_history() {
        let scope = Scope {
            session_id: "a".into(),
            task_id: "t".into(),
        };
        let hub = Hub::default();
        let mut observer = Observer::new(Some(scope), hub, &responses());
        let output = "result\n".repeat(20000);
        let raw = serde_json::to_vec(
            &json!({"input":[{"type":"custom_tool_call_output","call_id":"call1","output":output}]}),
        )
        .unwrap();
        let compressed = zstd::stream::encode_all(&raw[..], 1).unwrap();
        for chunk in compressed.chunks(13) {
            observer.feed_body(chunk);
        }
        let events = observer.finish_body("zstd", true, None);
        assert_eq!(events[1].payload().unwrap(), output);
        for chunk in compressed.chunks(11) {
            observer.feed_body(chunk);
        }
        assert_eq!(observer.finish_body("zstd", true, None).len(), 1);
    }

    #[test]
    fn websocket_turns_pair_requests_and_responses_with_distinct_step_ids() {
        let scope = Scope {
            session_id: "s".into(),
            task_id: "t".into(),
        };
        let hub = Hub::default();
        let steps = Arc::new(StepTracker::new(28));
        let mut client = Observer::with_steps(
            Some(scope.clone()),
            hub.clone(),
            &responses(),
            steps.clone(),
        );
        let mut server = Observer::with_steps(Some(scope), hub, &responses(), steps);

        let req1 =
            client.websocket_request(br#"{"type":"response.create","response":{"model":"m"}}"#);
        let req2 =
            client.websocket_request(br#"{"type":"response.create","response":{"model":"m"}}"#);
        assert_eq!(req1[0].step_id, "step-28-1");
        assert_eq!(req2[0].step_id, "step-28-2");

        let start1 = server.event(&StreamEvent::data(
            r#"{"type":"response.created","response":{"id":"r1","model":"m"}}"#,
        ));
        let start2 = server.event(&StreamEvent::data(
            r#"{"type":"response.created","response":{"id":"r2","model":"m"}}"#,
        ));
        assert_eq!(start1[0].step_id, "step-28-1");
        assert_eq!(start2[0].step_id, "step-28-2");

        let late1 = server.event(&StreamEvent::data(
            r#"{"type":"response.completed","response":{"id":"r1","status":"completed","output":[]}}"#,
        ));
        assert_eq!(late1[0].step_id, "step-28-1");
    }

    #[test]
    fn malformed_and_interrupted_content_reports_capture_errors() {
        let mut observer = Observer::new(
            Some(Scope {
                session_id: "a".into(),
                task_id: "t".into(),
            }),
            Hub::default(),
            &responses(),
        );
        observer.feed_body(b"bad");
        assert_eq!(
            observer.finish_body("zstd", true, None)[0].kind(),
            kind::CAPTURE_ERROR
        );
        assert_eq!(
            observer.finish_body("", false, None)[0].kind(),
            kind::CAPTURE_ERROR
        );
    }
}
