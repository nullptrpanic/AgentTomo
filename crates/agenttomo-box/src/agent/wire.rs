//! Thin `agenttomo-box` wrapper over [`agenttomo_core::observer::Observer`]
//! binding sandbox process [`Hub`] tracking cleanly to existing callers.
use super::{
    Hub, Scope,
    protocol::{ModelProtocol, StreamEvent},
};
use agenttomo_core::trajectory::BoundModelEvent;
use std::sync::Arc;

pub use agenttomo_core::observer::StepTracker;

pub struct Observer(agenttomo_core::observer::Observer);

impl Observer {
    pub fn new(scope: Option<Scope>, hub: Hub, protocol: &dyn ModelProtocol) -> Self {
        Self(agenttomo_core::observer::Observer::new(
            scope,
            Arc::new(hub),
            protocol,
        ))
    }

    pub fn with_steps(
        scope: Option<Scope>,
        hub: Hub,
        protocol: &dyn ModelProtocol,
        steps: Arc<StepTracker>,
    ) -> Self {
        Self(agenttomo_core::observer::Observer::with_steps(
            scope,
            Arc::new(hub),
            protocol,
            steps,
        ))
    }

    pub fn feed_body(&mut self, bytes: &[u8]) {
        self.0.feed_body(bytes);
    }

    pub fn finish_body(
        &mut self,
        encoding: &str,
        complete: bool,
        status: Option<axum::http::StatusCode>,
    ) -> Vec<BoundModelEvent> {
        self.0.finish_body(encoding, complete, status)
    }

    pub fn decode_body(
        &mut self,
        body: Vec<u8>,
        oversized: bool,
        encoding: &str,
        complete: bool,
        status: Option<axum::http::StatusCode>,
    ) -> Vec<BoundModelEvent> {
        self.0
            .decode_body(body, oversized, encoding, complete, status)
    }

    pub fn event(&mut self, event: &StreamEvent<'_>) -> Vec<BoundModelEvent> {
        self.0.event(event)
    }

    pub fn finish_response(&mut self, complete: bool) -> Vec<BoundModelEvent> {
        self.0.finish_response(complete)
    }

    pub fn websocket_request(&mut self, bytes: &[u8]) -> Vec<BoundModelEvent> {
        self.0.websocket_request(bytes)
    }

    pub fn failure(&self, error: &str) -> Vec<BoundModelEvent> {
        self.0.failure(error)
    }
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
        assert!(
            req1[0]
                .context
                .step_id
                .as_deref()
                .is_some_and(|s| s.starts_with("step-"))
        );
        assert!(
            req2[0]
                .context
                .step_id
                .as_deref()
                .is_some_and(|s| s.starts_with("step-"))
        );
        assert_ne!(req1[0].context.step_id, req2[0].context.step_id);

        let start1 = server.event(&StreamEvent::data(
            r#"{"type":"response.created","response":{"id":"r1","model":"m"}}"#,
        ));
        let start2 = server.event(&StreamEvent::data(
            r#"{"type":"response.created","response":{"id":"r2","model":"m"}}"#,
        ));
        assert_eq!(start1[0].context.step_id, req1[0].context.step_id);
        assert_eq!(start2[0].context.step_id, req2[0].context.step_id);

        let late1 = server.event(&StreamEvent::data(
            r#"{"type":"response.completed","response":{"id":"r1","status":"completed","output":[]}}"#,
        ));
        assert_eq!(late1[0].context.step_id, req1[0].context.step_id);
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
