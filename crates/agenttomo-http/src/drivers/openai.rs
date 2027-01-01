//! Built-in OpenAI Chat Completions (`chat_completions`) and Responses (`responses`) providers.
use crate::{
    config::{
        ChatCompletionsParams, OPENAI_CHAT_COMPLETIONS_SUFFIX, OPENAI_RESPONSES_SUFFIX,
        PROVIDER_CHAT_COMPLETIONS, PROVIDER_RESPONSES, ResponsesParams, TargetConfig,
    },
    redact::SecretScrubber,
    session::{
        HttpSession, SessionInfo, TargetProvider, TaskOutcome,
        execute_protocol_exchange_cancellable,
    },
    transport::{HttpRequest, HttpTransport},
};
use agenttomo_core::{
    protocol::{
        ModelProtocol, StepKind,
        chat_completions::{self, ChatCompletions},
        responses::{self, Responses},
    },
    session::new_session_id,
    trajectory::TaskStatus,
};
use http::Method;
use serde_json::{Map, Value, json};
use std::{io, sync::Arc};
use tokio::time::Instant;

/// Bind the endpoint, body and matching decoder together. Credentials, retry
/// policy, deadlines and cancellation belong to the calling session or judge.
pub(crate) struct OpenAiRequest {
    request: HttpRequest,
    protocol: &'static dyn ModelProtocol,
    stream: bool,
}

impl OpenAiRequest {
    pub(crate) fn chat(
        config: &TargetConfig,
        params: &ChatCompletionsParams,
        messages: Vec<Value>,
    ) -> io::Result<Self> {
        let mut body: Map<String, Value> = params.extra_body.clone().unwrap_or_default();
        if params.stream && !body.contains_key("stream_options") {
            body.insert("stream_options".into(), json!({"include_usage": true}));
        }
        // Core protocol fields always take precedence over `extra_body`.
        body.insert("model".into(), Value::String(params.model.clone()));
        body.insert("messages".into(), Value::Array(messages));
        body.insert("stream".into(), Value::Bool(params.stream));
        params.apply_reasoning_effort(&mut body);

        Self::post(
            config,
            OPENAI_CHAT_COMPLETIONS_SUFFIX,
            &ChatCompletions,
            params.stream,
            body,
        )
    }

    pub(crate) fn responses(
        config: &TargetConfig,
        params: &ResponsesParams,
        prompt: &str,
        instructions: Option<&str>,
        previous_response_id: Option<&str>,
    ) -> io::Result<Self> {
        let mut body: Map<String, Value> = params.extra_body.clone().unwrap_or_default();
        // Core protocol fields always take precedence over `extra_body`.
        body.insert("model".into(), Value::String(params.model.clone()));
        body.insert("input".into(), Value::String(prompt.to_owned()));
        body.insert("stream".into(), Value::Bool(params.stream));
        if let Some(instr) = instructions {
            body.insert("instructions".into(), Value::String(instr.to_owned()));
        }
        if let Some(prev) = previous_response_id {
            body.insert(
                "previous_response_id".into(),
                Value::String(prev.to_owned()),
            );
        }
        params.apply_reasoning_effort(&mut body);

        Self::post(
            config,
            OPENAI_RESPONSES_SUFFIX,
            &Responses,
            params.stream,
            body,
        )
    }

    fn post(
        config: &TargetConfig,
        suffix: &str,
        protocol: &'static dyn ModelProtocol,
        stream: bool,
        body: Map<String, Value>,
    ) -> io::Result<Self> {
        let mut request = HttpRequest::new(Method::POST, config.openai_endpoint_url(suffix)?)
            .with_headers(config.static_headers())
            .with_header("content-type", "application/json")
            .with_body(serde_json::to_vec(&body)?);
        if stream {
            request = request.with_header("accept", "text/event-stream");
        }
        Ok(Self {
            request,
            protocol,
            stream,
        })
    }

    pub(crate) async fn send(
        self,
        transport: &HttpTransport,
        scrubber: &SecretScrubber,
        deadline: Instant,
        cancel: crate::CancelSignal,
    ) -> io::Result<TaskOutcome> {
        execute_protocol_exchange_cancellable(
            transport,
            scrubber,
            self.protocol,
            self.request,
            self.stream,
            deadline,
            cancel,
        )
        .await
    }
}

// Sessions share immutable target settings. Only the chat history or
// response ID is per-session, and the judge keeps its own transport.
struct OpenAiTarget<P> {
    config: TargetConfig,
    params: P,
    transport: HttpTransport,
    scrubber: SecretScrubber,
}

impl<P> OpenAiTarget<P> {
    async fn send(
        &self,
        request: OpenAiRequest,
        cancel: crate::CancelSignal,
    ) -> io::Result<TaskOutcome> {
        let deadline = Instant::now() + self.config.turn_timeout();
        request
            .send(&self.transport, &self.scrubber, deadline, cancel)
            .await
    }
}

pub struct ChatCompletionsProvider {
    target: Arc<OpenAiTarget<ChatCompletionsParams>>,
}

impl ChatCompletionsProvider {
    pub fn new(
        config: TargetConfig,
        params: ChatCompletionsParams,
        transport: HttpTransport,
        scrubber: SecretScrubber,
    ) -> Self {
        Self {
            target: Arc::new(OpenAiTarget {
                config,
                params,
                transport,
                scrubber,
            }),
        }
    }
}

impl TargetProvider for ChatCompletionsProvider {
    type Session = OpenAiChatSession;

    fn kind(&self) -> &'static str {
        PROVIDER_CHAT_COMPLETIONS
    }

    async fn open_session(&self) -> io::Result<Self::Session> {
        let mut history = Vec::new();
        if let Some(sys) = &self.target.params.system_prompt {
            history.push(json!({"role": "system", "content": sys}));
        }
        Ok(OpenAiChatSession {
            target: self.target.clone(),
            info: SessionInfo {
                session_id: new_session_id(),
                remote_session_id: None,
                protocol: chat_completions::PROTOCOL_ID.to_owned(),
            },
            history,
            closed: false,
        })
    }
}

pub struct OpenAiChatSession {
    target: Arc<OpenAiTarget<ChatCompletionsParams>>,
    info: SessionInfo,
    history: Vec<Value>,
    closed: bool,
}

impl HttpSession for OpenAiChatSession {
    fn info(&self) -> &SessionInfo {
        &self.info
    }

    fn step_kind(&self) -> StepKind {
        StepKind::Llm
    }

    async fn send_turn(&mut self, prompt: &str) -> io::Result<TaskOutcome> {
        self.send_turn_cancellable(prompt, crate::CancelSignal::never())
            .await
    }

    async fn send_turn_cancellable(
        &mut self,
        prompt: &str,
        cancel: crate::CancelSignal,
    ) -> io::Result<TaskOutcome> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "chat_completions session is closed",
            ));
        }

        let mut messages = self.history.clone();
        messages.push(json!({"role": "user", "content": prompt}));

        let request = OpenAiRequest::chat(&self.target.config, &self.target.params, messages)?;
        let outcome = self.target.send(request, cancel).await?;

        if outcome.status == TaskStatus::Completed {
            self.history
                .push(json!({"role": "user", "content": prompt}));
            if let Some(reply) = outcome.last_message_text() {
                self.history
                    .push(json!({"role": "assistant", "content": reply}));
            }
        }

        Ok(outcome)
    }

    async fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        self.history.clear();
        Ok(())
    }
}

pub struct ResponsesProvider {
    target: Arc<OpenAiTarget<ResponsesParams>>,
}

impl ResponsesProvider {
    pub fn new(
        config: TargetConfig,
        params: ResponsesParams,
        transport: HttpTransport,
        scrubber: SecretScrubber,
    ) -> Self {
        Self {
            target: Arc::new(OpenAiTarget {
                config,
                params,
                transport,
                scrubber,
            }),
        }
    }
}

impl TargetProvider for ResponsesProvider {
    type Session = OpenAiResponsesSession;

    fn kind(&self) -> &'static str {
        PROVIDER_RESPONSES
    }

    async fn open_session(&self) -> io::Result<Self::Session> {
        Ok(OpenAiResponsesSession {
            target: self.target.clone(),
            info: SessionInfo {
                session_id: new_session_id(),
                remote_session_id: None,
                protocol: responses::PROTOCOL_ID.to_owned(),
            },
            closed: false,
        })
    }
}

pub struct OpenAiResponsesSession {
    target: Arc<OpenAiTarget<ResponsesParams>>,
    info: SessionInfo,
    closed: bool,
}

impl HttpSession for OpenAiResponsesSession {
    fn info(&self) -> &SessionInfo {
        &self.info
    }

    fn step_kind(&self) -> StepKind {
        StepKind::Llm
    }

    async fn send_turn(&mut self, prompt: &str) -> io::Result<TaskOutcome> {
        self.send_turn_cancellable(prompt, crate::CancelSignal::never())
            .await
    }

    async fn send_turn_cancellable(
        &mut self,
        prompt: &str,
        cancel: crate::CancelSignal,
    ) -> io::Result<TaskOutcome> {
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "responses session is closed",
            ));
        }

        let request = OpenAiRequest::responses(
            &self.target.config,
            &self.target.params,
            prompt,
            self.target.params.instructions.as_deref(),
            self.info.remote_session_id.as_deref(),
        )?;
        let outcome = self.target.send(request, cancel).await?;

        if outcome.status == TaskStatus::Completed
            && let Some(rid) = outcome.last_response_id()
        {
            self.info.remote_session_id = Some(rid.to_owned());
        }

        Ok(outcome)
    }

    async fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::build_provider;
    use agenttomo_core::protocol::ModelEvent;
    use tokio::net::TcpListener;

    use crate::test_http::{read_json, write_response};

    #[tokio::test]
    async fn chat_completions_multi_turn_sse_preserves_history_usage_and_fresh_sessions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Session 1 Turn 1
            let (mut s1, _) = listener.accept().await.unwrap();
            let (_, _, b1) = read_json(&mut s1).await;
            assert_eq!(b1["model"], "gpt-4o-mini");
            assert_eq!(b1["stream"], true);
            assert_eq!(b1["temperature"], 0.2);
            assert_eq!(b1["stream_options"]["include_usage"], true);
            assert_eq!(b1["messages"].as_array().unwrap().len(), 2);
            assert_eq!(b1["messages"][0]["role"], "system");
            assert_eq!(b1["messages"][1]["content"], "first");
            let sse1 = concat!(
                "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"hello \"}}]}\n\n",
                "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"world\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: {\"id\":\"chatcmpl-1\",\"model\":\"gpt-4o-mini\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n",
                "data: [DONE]\n\n"
            );
            write_response(&mut s1, "text/event-stream", sse1).await;

            // Session 1 Turn 2 includes turn 1 user + assistant history
            let (mut s2, _) = listener.accept().await.unwrap();
            let (_, _, b2) = read_json(&mut s2).await;
            let msgs = b2["messages"].as_array().unwrap();
            assert_eq!(msgs.len(), 4);
            assert_eq!(msgs[2]["role"], "assistant");
            assert_eq!(msgs[2]["content"], "hello world");
            assert_eq!(msgs[3]["content"], "second");
            let sse2 = concat!(
                "data: {\"id\":\"chatcmpl-2\",\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            write_response(&mut s2, "text/event-stream", sse2).await;

            // Session 2 Turn 1 has clean isolated history
            let (mut s3, _) = listener.accept().await.unwrap();
            let (_, _, b3) = read_json(&mut s3).await;
            assert_eq!(b3["messages"].as_array().unwrap().len(), 2);
            assert_eq!(b3["messages"][1]["content"], "fresh");
            let sse3 = concat!(
                "data: {\"id\":\"chatcmpl-3\",\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"isolated\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            write_response(&mut s3, "text/event-stream", sse3).await;
        });

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": format!("http://{addr}"),
            "api_key": "sk-chat-secret-9999",
            "params": {
                "model": "gpt-4o-mini",
                "stream": true,
                "system_prompt": "be helpful",
                "extra_body": {"temperature": 0.2, "model": "must-be-overridden"}
            }
        }))
        .unwrap();

        let (provider, _scrubber) = build_provider(&cfg, None).unwrap();
        let mut s1 = provider.open_session().await.unwrap();
        assert_eq!(s1.info().protocol, chat_completions::PROTOCOL_ID);
        let t1 = s1.send_turn("first").await.unwrap();
        assert_eq!(t1.status, TaskStatus::Completed);
        assert_eq!(t1.last_message_text(), Some("hello world"));
        assert_eq!(t1.usage.as_ref().and_then(|u| u.total_tokens), Some(15));

        let t2 = s1.send_turn("second").await.unwrap();
        assert_eq!(t2.status, TaskStatus::Completed);
        assert_eq!(t2.last_message_text(), Some("done"));
        let sid1 = s1.info().session_id.clone();
        s1.close().await.unwrap();
        assert!(s1.send_turn("after close").await.is_err());

        let mut s2 = provider.open_session().await.unwrap();
        assert_ne!(s2.info().session_id, sid1);
        let t3 = s2.send_turn("fresh").await.unwrap();
        assert_eq!(t3.status, TaskStatus::Completed);
        assert_eq!(t3.last_message_text(), Some("isolated"));
        s2.close().await.unwrap();

        server.await.unwrap();
    }

    #[tokio::test]
    async fn responses_api_chains_previous_response_id_and_preserves_intermediate_messages() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let (_, _, b1) = read_json(&mut s1).await;
            assert_eq!(b1["model"], "gpt-4.1");
            assert_eq!(b1["stream"], false);
            assert_eq!(b1["instructions"], "stay concise");
            assert!(b1.get("previous_response_id").is_none());
            let body1 = json!({
                "id": "resp_001",
                "model": "gpt-4.1",
                "status": "completed",
                "output": [
                    {
                        "id": "msg_mid",
                        "type": "message",
                        "role": "assistant",
                        "phase": "commentary",
                        "content": [{"type": "output_text", "text": "intermediate note"}]
                    },
                    {
                        "id": "msg_1",
                        "type": "message",
                        "role": "assistant",
                        "phase": "final_answer",
                        "content": [{"type": "output_text", "text": "first reply"}]
                    }
                ],
                "usage": {"input_tokens": 7, "output_tokens": 3, "total_tokens": 10}
            })
            .to_string();
            write_response(&mut s1, "application/json", &body1).await;

            let (mut s2, _) = listener.accept().await.unwrap();
            let (_, _, b2) = read_json(&mut s2).await;
            assert_eq!(b2["previous_response_id"], "resp_001");
            let body2 = json!({
                "id": "resp_002",
                "model": "gpt-4.1",
                "status": "completed",
                "output": [{
                    "id": "msg_2",
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "second reply"}]
                }]
            })
            .to_string();
            write_response(&mut s2, "application/json", &body2).await;
        });

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "responses",
            "base_url": format!("http://{addr}"),
            "params": {
                "model": "gpt-4.1",
                "stream": false,
                "instructions": "stay concise"
            }
        }))
        .unwrap();

        let (provider, _) = build_provider(&cfg, None).unwrap();
        let mut session = provider.open_session().await.unwrap();
        assert_eq!(session.info().protocol, responses::PROTOCOL_ID);

        let t1 = session.send_turn("turn one").await.unwrap();
        assert_eq!(t1.status, TaskStatus::Completed);
        assert_eq!(t1.last_response_id(), Some("resp_001"));
        assert_eq!(t1.last_message_text(), Some("first reply"));
        // Verify intermediate message is preserved losslessly in TaskOutcome.events.
        let msg_count = t1
            .events
            .iter()
            .filter(|e| matches!(e, ModelEvent::Message { .. }))
            .count();
        assert_eq!(msg_count, 2);

        let t2 = session.send_turn("turn two").await.unwrap();
        assert_eq!(t2.status, TaskStatus::Completed);
        assert_eq!(t2.last_response_id(), Some("resp_002"));
        assert_eq!(t2.last_message_text(), Some("second reply"));
        session.close().await.unwrap();

        server.await.unwrap();
    }

    #[tokio::test]
    async fn reasoning_effort_maps_to_protocol_specific_wire_fields() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. chat_completions -> top-level `"reasoning_effort": "low"`
            let (mut s1, _) = listener.accept().await.unwrap();
            let (_, _, b1) = read_json(&mut s1).await;
            assert_eq!(b1["reasoning_effort"], "low");
            let body1 = json!({
                "id": "c1",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]
            })
            .to_string();
            write_response(&mut s1, "application/json", &body1).await;

            // 2. responses -> nested `"reasoning": {"effort": "low", "summary": "auto"}`
            let (mut s2, _) = listener.accept().await.unwrap();
            let (_, _, b2) = read_json(&mut s2).await;
            assert_eq!(b2["reasoning"]["effort"], "low");
            assert_eq!(b2["reasoning"]["summary"], "auto");
            let body2 = json!({
                "id": "r1",
                "status": "completed",
                "output": [{"id": "m1", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}]
            })
            .to_string();
            write_response(&mut s2, "application/json", &body2).await;
        });

        let chat_cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": format!("http://{addr}"),
            "params": {"model": "m", "stream": false, "reasoning_effort": "low"}
        }))
        .unwrap();
        let (chat_p, _) = build_provider(&chat_cfg, None).unwrap();
        let mut chat_s = chat_p.open_session().await.unwrap();
        assert_eq!(
            chat_s.send_turn("hi").await.unwrap().status,
            TaskStatus::Completed
        );
        chat_s.close().await.unwrap();

        let resp_cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "responses",
            "base_url": format!("http://{addr}"),
            "params": {
                "model": "m",
                "stream": false,
                "reasoning_effort": "low",
                "extra_body": {"reasoning": {"summary": "auto"}}
            }
        }))
        .unwrap();
        let (resp_p, _) = build_provider(&resp_cfg, None).unwrap();
        let mut resp_s = resp_p.open_session().await.unwrap();
        assert_eq!(
            resp_s.send_turn("hi").await.unwrap().status,
            TaskStatus::Completed
        );
        resp_s.close().await.unwrap();

        server.await.unwrap();
    }
}
