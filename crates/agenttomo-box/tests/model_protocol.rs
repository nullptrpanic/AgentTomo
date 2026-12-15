#![cfg(target_os = "linux")]

use agenttomo_box::agent::{
    Hub, ModelDetector, Observer, RequestHead, RouteDetector, RouteRule, Scope, StepKind,
    StreamEvent, default_detector,
    protocol::{
        MessageKind, ModelDecoder, ModelEvent, ModelProtocol, ModelStatus, Usage,
        chat_completions::ChatCompletions,
    },
};
use agenttomo_core::fact::EventRecord;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header::AUTHORIZATION};
use serde_json::json;
use std::{io, sync::Arc};

fn detect_default(method: &Method, path: &str) -> Option<Arc<dyn ModelProtocol>> {
    let uri: Uri = path.parse().unwrap();
    let headers = HeaderMap::new();
    default_detector().detect(&RequestHead::new(method, None, &uri, &headers))
}

fn chat_observer(hub: &Hub, task: &str) -> Observer {
    let protocol = detect_default(&Method::POST, "/api/v3/chat/completions").unwrap();
    Observer::new(
        Some(Scope {
            session_id: "instance".into(),
            task_id: task.into(),
        }),
        hub.clone(),
        protocol.as_ref(),
    )
}

fn observer(protocol: &dyn ModelProtocol) -> Observer {
    Observer::new(
        Some(Scope {
            session_id: "a".into(),
            task_id: "t".into(),
        }),
        Hub::default(),
        protocol,
    )
}

struct PlainProtocol;
struct PlainDecoder {
    sequence: usize,
}

impl ModelProtocol for PlainProtocol {
    fn id(&self) -> &str {
        "test.plain"
    }
    fn decoder(&self) -> Box<dyn ModelDecoder> {
        Box::new(PlainDecoder { sequence: 0 })
    }
    fn expects_sse(&self) -> bool {
        false
    }
}

impl ModelDecoder for PlainDecoder {
    fn http_response(&mut self, _: StatusCode, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        self.event(&StreamEvent::data(
            std::str::from_utf8(bytes).map_err(io::Error::other)?,
        ))
    }
    fn request(&mut self, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        Ok(vec![ModelEvent::Request {
            model: None,
            stream: None,
            parallel_tool_calls: None,
            generate: None,
            body: String::from_utf8_lossy(bytes).into_owned().into(),
        }])
    }
    fn event(&mut self, event: &StreamEvent<'_>) -> io::Result<Vec<ModelEvent>> {
        let data = event.data;
        self.sequence += 1;
        Ok(vec![if data == "finished" {
            ModelEvent::Complete {
                response_id: Some(format!("seq-{}", self.sequence)),
                status: ModelStatus::Completed,
                usage: None,
                error: None,
                status_code: None,
                detail: Some(data.into()),
            }
        } else {
            ModelEvent::Message {
                response_id: None,
                item_id: format!("seq-{}", self.sequence),
                role: Some("assistant".into()),
                message_kind: MessageKind::Unknown,
                phase: None,
                finish_reason: None,
                text: data.to_owned(),
            }
        }])
    }
    fn websocket_request(&mut self, bytes: &[u8]) -> io::Result<Vec<ModelEvent>> {
        self.request(bytes)
    }
}

#[test]
fn parallel_function_calls_and_replayed_results_keep_their_identity() {
    let hub = Hub::default();
    let mut wire = chat_observer(&hub, "turn1");
    let start = wire.event(&StreamEvent::data(&json!({"id":"reply","choices":[{"index":0,"delta":{"tool_calls":[
        {"index":0,"id":"a","type":"function","function":{"name":"weather","arguments":"{\"city\":"}},
        {"index":1,"id":"b","type":"function","function":{"name":"clock","arguments":"{"}}
    ]}}]}).to_string()));
    let started: Vec<_> = start
        .iter()
        .filter(|e| matches!(e.event, ModelEvent::ToolStarted { .. }))
        .collect();
    assert_eq!(started.len(), 2);
    assert!(matches!(&started[0].event, ModelEvent::ToolStarted { name, .. } if name == "weather"));
    assert!(matches!(&started[1].event, ModelEvent::ToolStarted { name, .. } if name == "clock"));
    wire.event(&StreamEvent::data(
        &json!({"id":"reply","choices":[{"index":0,"delta":{"tool_calls":[
        {"index":1,"function":{"arguments":"}"}},
        {"index":0,"function":{"arguments":"\"北京\"}"}}
    ]},"finish_reason":"tool_calls"}]})
        .to_string(),
    ));
    let end = wire.event(&StreamEvent::data("[DONE]"));
    let calls: Vec<_> = end
        .iter()
        .filter(|e| matches!(e.event, ModelEvent::ToolCall { .. }))
        .collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].payload(), Some(json!(r#"{"city":"北京"}"#)));
    assert_eq!(calls[1].payload(), Some(json!("{}")));
    for (start, call) in started.iter().zip(&calls) {
        assert_eq!(start.context.tool_call_id, call.context.tool_call_id);
        assert_eq!(call.event.response_id(), Some("reply"));
    }
    let complete = end.last().unwrap();
    assert!(matches!(
        complete.event,
        ModelEvent::Complete {
            status: ModelStatus::Completed,
            ..
        }
    ));
    let complete_payload = complete.payload().unwrap();
    assert_eq!(
        complete_payload["choices"][0]["message"]["tool_calls"][1]["id"],
        "b"
    );
    assert!(wire.event(&StreamEvent::data("[DONE]")).is_empty());

    let messages = json!({"messages":[
        {"role":"tool","tool_call_id":"old","content":"from another turn"},
        {"role":"user","content":"time and weather"},
        {"role":"assistant","tool_calls":complete_payload["choices"][0]["message"]["tool_calls"]},
        {"role":"tool","tool_call_id":"b","content":[{"type":"text","text":"12:00"}]},
        {"role":"tool","tool_call_id":"a","content":"sunny"}
    ]})
    .to_string();
    let mut next = chat_observer(&hub, "turn1");
    next.feed_body(messages.as_bytes());
    let request = next.finish_body("", true, None);
    assert_eq!(request.len(), 3);
    assert!(matches!(request[0].event, ModelEvent::Request { .. }));
    assert!(matches!(request[1].event, ModelEvent::ToolResult { .. }));
    assert_eq!(
        request[1].context.tool_call_id,
        calls[1].context.tool_call_id
    );
    assert_eq!(
        request[1].payload(),
        Some(json!([{"type":"text","text":"12:00"}]))
    );
    assert_eq!(
        request[2].context.tool_call_id,
        calls[0].context.tool_call_id
    );
    assert_eq!(request[2].payload(), Some(json!("sunny")));
    let mut replay = chat_observer(&hub, "turn2");
    replay.feed_body(messages.as_bytes());
    assert_eq!(replay.finish_body("", true, None).len(), 1);
}

#[test]
fn incomplete_functions_keep_the_observation_without_claiming_a_complete_call() {
    for (id, finish) in [(Some("a"), "length"), (None, "tool_calls")] {
        let mut wire = chat_observer(&Hub::default(), "turn");
        wire.event(&StreamEvent::data(
            &json!({"id":"r","choices":[{"index":0,"delta":{"tool_calls":[
            {"index":0,"id":id,"type":"function","function":{"name":"clock","arguments":"{"}}
        ]},"finish_reason":finish}]})
            .to_string(),
        ));
        let end = wire.event(&StreamEvent::data("[DONE]"));
        assert!(
            end.iter()
                .all(|e| !matches!(e.event, ModelEvent::ToolCall { .. }))
        );
        let complete = end.last().unwrap();
        assert!(matches!(
            complete.event,
            ModelEvent::Complete {
                status: ModelStatus::Incomplete,
                ..
            }
        ));
        assert_eq!(
            complete.payload().unwrap()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"],
            "{"
        );
    }
}

#[test]
fn json_completion_and_usage_only_sse_both_deliver_the_final_message() {
    let hub = Hub::default();
    let mut wire = chat_observer(&hub, "json");
    let json = json!({"id":"ok","choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}]});
    wire.feed_body(json.to_string().as_bytes());
    let events = wire.finish_body("", true, Some(StatusCode::OK));
    assert!(events.iter().any(|e| matches!(
        &e.event,
        ModelEvent::Message { text, .. } if text == "hello"
    )));
    assert!(matches!(
        events.last().unwrap().event,
        ModelEvent::Complete {
            status: ModelStatus::Completed,
            ..
        }
    ));
    let mut sse = chat_observer(&hub, "stream");
    for chunk in [
        json!({"id":"s","choices":[{"index":0,"delta":{"refusal":"declined"},"finish_reason":"stop"}]}),
        json!({"choices":[{"index":0,"delta":{},"finish_reason":""}]}),
        json!({"choices":null,"usage":{"total_tokens":3}}),
    ] {
        assert!(
            !sse.event(&StreamEvent::data(&chunk.to_string()))
                .iter()
                .any(|e| matches!(e.event, ModelEvent::CaptureError { .. }))
        );
    }
    let events = sse.event(&StreamEvent::data("[DONE]"));
    assert!(events.iter().any(|e| matches!(
        &e.event,
        ModelEvent::Message { text, .. } if text == "declined"
    )));
    assert!(matches!(
        events.last().unwrap().event,
        ModelEvent::Complete {
            status: ModelStatus::Completed,
            ..
        }
    ));
}

#[test]
fn empty_trailing_id_and_http_200_error_body_complete_cleanly() {
    let mut sse = chat_observer(&Hub::default(), "empty-id");
    for chunk in [
        json!({"id":"s1","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":"stop"}]}),
        json!({"id":"","choices":null,"usage":{"total_tokens":5}}),
    ] {
        assert!(
            !sse.event(&StreamEvent::data(&chunk.to_string()))
                .iter()
                .any(|e| matches!(e.event, ModelEvent::CaptureError { .. }))
        );
    }
    let done = sse.event(&StreamEvent::data("[DONE]"));
    assert!(matches!(
        done.last().unwrap().event,
        ModelEvent::Complete {
            status: ModelStatus::Completed,
            ..
        }
    ));

    let mut decoder = ChatCompletions.decoder();
    let failed = decoder
        .http_response(StatusCode::OK, br#"{"error":{"message":"rate limit"}}"#)
        .unwrap();
    assert!(matches!(failed[0], ModelEvent::CaptureError { .. }));
    assert!(matches!(
        failed[1],
        ModelEvent::Complete {
            status: ModelStatus::Failed,
            ..
        }
    ));
}

#[test]
fn selected_decoder_owns_payload_syntax_and_completion_sentinels() {
    let detector = RouteDetector::new().with_rule(RouteRule::host_path(
        "plain.example",
        "/plain",
        vec![Method::POST],
        Arc::new(PlainProtocol),
    ));
    let uri: Uri = "/plain".parse().unwrap();
    let headers = HeaderMap::new();
    let protocol = detector
        .detect(&RequestHead::new(
            &Method::POST,
            Some("plain.example"),
            &uri,
            &headers,
        ))
        .unwrap();
    assert_eq!(protocol.id(), "test.plain");
    let mut observer = observer(protocol.as_ref());
    observer.feed_body(b"plain request, not JSON");
    let request = observer.finish_body("identity", true, None);
    assert!(matches!(request[0].event, ModelEvent::Request { .. }));
    assert_eq!(request[0].payload(), Some("plain request, not JSON".into()));
    assert_eq!(request[0].context.scope.as_ref().unwrap().task_id, "t");
    assert_eq!(request[0].context.protocol.as_deref(), Some("test.plain"));
    let event = observer.event(&StreamEvent::data("[DONE]"));
    assert_eq!(event[0].payload(), Some("[DONE]".into()));
    assert_eq!(
        observer.websocket_request(b"plain frame")[0].payload(),
        Some("plain frame".into())
    );
    observer.event(&StreamEvent::data("finished"));
    assert!(observer.finish_response(true).is_empty());

    let mut unscoped = Observer::new(None, Hub::default(), protocol.as_ref());
    let events = unscoped.event(&StreamEvent::data("hello"));
    assert!(events[0].context.scope.is_none());
    assert_eq!(events[0].context.protocol.as_deref(), Some("test.plain"));
}

#[test]
fn streams_get_independent_decoder_state() {
    let mut first = observer(&PlainProtocol);
    let mut second = observer(&PlainProtocol);
    assert!(
        matches!(&first.event(&StreamEvent::data("first"))[0].event, ModelEvent::Message { item_id, .. } if item_id == "seq-1")
    );
    assert!(
        matches!(&first.event(&StreamEvent::data("second"))[0].event, ModelEvent::Message { item_id, .. } if item_id == "seq-2")
    );
    assert!(
        matches!(&second.event(&StreamEvent::data("first"))[0].event, ModelEvent::Message { item_id, .. } if item_id == "seq-1")
    );

    let protocol = detect_default(&Method::POST, "/v1/responses").unwrap();
    let mut first = observer(protocol.as_ref());
    let mut second = observer(protocol.as_ref());
    let data = r#"{"type":"response.output_item.done","item":{"id":"same-id","type":"message","content":[{"type":"output_text","text":"answer"}]}}"#;
    assert_eq!(first.event(&StreamEvent::data(data)).len(), 1);
    assert!(first.event(&StreamEvent::data(data)).is_empty());
    assert_eq!(second.event(&StreamEvent::data(data)).len(), 1);
    assert!(second.event(&StreamEvent::data("[DONE]")).is_empty());
}

#[test]
fn responses_detection_is_protocol_based_and_does_not_claim_other_operations() {
    for path in [
        "/v1/responses",
        "/backend-api/codex/responses",
        "/custom/responses/",
    ] {
        for method in [Method::GET, Method::POST] {
            assert!(detect_default(&method, path).is_some());
        }
    }
    for path in [
        "/v1/responses/compact",
        "/v1/messages",
        "/v1/not-responses",
        "/weather",
    ] {
        assert!(detect_default(&Method::POST, path).is_none());
    }
    assert!(detect_default(&Method::DELETE, "/v1/responses").is_none());
}

#[test]
fn chat_completions_streams_visible_text_and_completes_once() {
    let protocol = detect_default(&Method::POST, "/api/v3/chat/completions")
        .expect("registered Chat Completions protocol");
    let mut wire = observer(protocol.as_ref());
    wire.feed_body(br#"{"model":"fixture","messages":[],"stream":true}"#);
    assert!(matches!(
        wire.finish_body("", true, None)[0].event,
        ModelEvent::Request { .. }
    ));
    let first = wire.event(&StreamEvent::data(r#"{"id":"chat1","model":"fixture","choices":[{"index":0,"delta":{"content":"hello","reasoning_content":"internal"}}]}"#));
    assert!(matches!(first[0].event, ModelEvent::Started { .. }));
    assert_eq!(first[0].context.step_kind, Some(StepKind::Llm));
    let ModelEvent::MessageDelta {
        item_id: delta_item,
        delta,
        ..
    } = &first[1].event
    else {
        panic!("expected MessageDelta");
    };
    assert_eq!(delta, "hello");
    assert!(!delta.contains("internal"));
    wire.event(&StreamEvent::data(r#"{"id":"chat1","choices":[{"index":0,"delta":{"content":" world"},"finish_reason":"stop"}]}"#));
    wire.event(&StreamEvent::data(
        r#"{"id":"chat1","choices":[],"usage":{"total_tokens":7}}"#,
    ));
    let end = wire.event(&StreamEvent::data("[DONE]"));
    assert!(matches!(
        &end[0].event,
        ModelEvent::Reasoning { text, .. } if text == "internal"
    ));
    let ModelEvent::Message {
        item_id: msg_item,
        text,
        ..
    } = &end[1].event
    else {
        panic!("expected Message");
    };
    assert_eq!(text, "hello world");
    assert_eq!(delta_item, msg_item);
    let ModelEvent::Complete {
        usage: Some(Usage {
            total_tokens: Some(7),
            ..
        }),
        detail: Some(detail),
        ..
    } = &end[2].event
    else {
        panic!("expected Complete with usage and detail");
    };
    assert_eq!(detail["choices"][0]["message"]["content"], "hello world");
    assert_eq!(detail["choices"][0]["finish_reason"], "stop");
    assert_eq!(detail["usage"]["total_tokens"], 7);
    assert!(wire.event(&StreamEvent::data("[DONE]")).is_empty());
    assert!(wire.finish_response(true).is_empty());

    // Clean EOF without finish_reason flushes partial text and marks Incomplete.
    let mut truncated = observer(protocol.as_ref());
    truncated.event(&StreamEvent::data(
        r#"{"id":"chat2","choices":[{"index":0,"delta":{"content":"partial"}}]}"#,
    ));
    let flushed = truncated.finish_response(true);
    assert!(flushed.iter().any(|e| matches!(
        &e.event,
        ModelEvent::Message { text, message_kind: MessageKind::Unknown, .. } if text == "partial"
    )));
    assert!(matches!(
        flushed.last().map(|e| &e.event),
        Some(ModelEvent::Complete {
            status: ModelStatus::Incomplete,
            ..
        })
    ));

    // Interrupted EOF flushes Incomplete AND records a CaptureError.
    let mut interrupted = observer(protocol.as_ref());
    interrupted.event(&StreamEvent::data(
        r#"{"id":"chat3","choices":[{"index":0,"delta":{"content":"cut"}}]}"#,
    ));
    let cut = interrupted.finish_response(false);
    assert!(cut.iter().any(|e| matches!(
        e.event,
        ModelEvent::Complete {
            status: ModelStatus::Incomplete,
            ..
        }
    )));
    assert!(matches!(
        cut.last().map(|e| &e.event),
        Some(ModelEvent::CaptureError { .. })
    ));

    // Empty SSE stream without any chunks records CaptureError.
    let mut empty = observer(protocol.as_ref());
    assert!(matches!(
        empty.finish_response(true)[0].event,
        ModelEvent::CaptureError { .. }
    ));
}

#[test]
fn damaged_chat_stream_cannot_be_marked_completed_by_a_later_sentinel() {
    let protocol = detect_default(&Method::POST, "/v1/chat/completions").unwrap();
    let mut wire = observer(protocol.as_ref());
    wire.event(&StreamEvent::data(r#"{"id":"c1","choices":[{"index":0,"delta":{"content":"partial"},"finish_reason":"stop"}]}"#));
    let invalid = wire.event(&StreamEvent::data(r#"{"id":"different","choices":[]}"#));
    assert!(
        invalid
            .iter()
            .any(|event| matches!(event.event, ModelEvent::CaptureError { .. }))
    );
    assert!(wire.event(&StreamEvent::data("[DONE]")).is_empty());
    assert!(!invalid.iter().any(|event| matches!(
        event.event,
        ModelEvent::Complete {
            status: ModelStatus::Completed,
            ..
        }
    )));
}

#[test]
fn model_facts_preserve_bounded_upstream_diagnostics_without_outbound_credentials() {
    use agenttomo_box::agent::protocol::ERROR_SNIPPET_MAX_CHARS;

    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, "Bearer outbound-fixture".parse().unwrap());
    let uri = "/v1/chat/completions".parse().unwrap();
    let protocol = default_detector()
        .detect(&RequestHead::new(&Method::POST, None, &uri, &headers))
        .unwrap();
    let mut wire = observer(protocol.as_ref());
    let request = json!({"model":"test", "messages":[{"role":"user","content":"hello"}]});
    wire.feed_body(request.to_string().as_bytes());
    let requests = wire.finish_body("identity", true, None);
    assert!(requests.iter().any(|event| matches!(
        &event.event,
        ModelEvent::Request { body, .. } if body == &request
    )));

    let expected = "诊".repeat(ERROR_SNIPPET_MAX_CHARS);
    let message = format!("{expected}beyond-the-limit");
    wire.feed_body(json!({"error":{"message":message}}).to_string().as_bytes());
    let events = wire.finish_body("identity", true, Some(StatusCode::UNAUTHORIZED));
    assert!(events.iter().any(|event| matches!(
        &event.event,
        ModelEvent::CaptureError { status_code: Some(401), error, .. }
            if error == &format!("HTTP 401 Unauthorized: {expected}")
    )));
    assert!(events.iter().any(|event| matches!(
        &event.event,
        ModelEvent::Complete {
            status: ModelStatus::Failed,
            status_code: Some(401),
            detail: Some(detail),
            ..
        } if detail["error"] == expected
    )));
    let records: Vec<_> = requests
        .into_iter()
        .chain(events)
        .enumerate()
        .map(|(seq, e)| EventRecord::model(seq as u64, "box", 0, e.context, e.event))
        .collect();
    let serialized = serde_json::to_string(&records).unwrap();
    assert!(serialized.contains(&expected));
    assert!(!serialized.contains("beyond-the-limit"));
    assert!(!serialized.contains("outbound-fixture"));
}
