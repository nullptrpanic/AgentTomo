//! Built-in OpenAI Chat Completions (`chat_completions`) and Responses (`responses`) providers.
use crate::{
    config::{
        ChatCompletionsParams, OPENAI_CHAT_COMPLETIONS_SUFFIX, OPENAI_RESPONSES_SUFFIX,
        PROVIDER_CHAT_COMPLETIONS, PROVIDER_RESPONSES, ResponsesParams, TargetConfig,
    },
    redact::SecretScrubber,
    session::{HttpSession, SessionInfo, TargetProvider, TaskOutcome, execute_protocol_exchange},
    transport::{HttpRequest, HttpTransport},
};
use agenttomo_core::{
    protocol::{
        StepKind,
        chat_completions::{self, ChatCompletions},
        responses::{self, Responses},
    },
    session::new_session_id,
    trajectory::TaskStatus,
};
use http::Method;
use serde_json::{Map, Value, json};
use std::io;
use tokio::time::Instant;

pub struct ChatCompletionsProvider {
    config: TargetConfig,
    params: ChatCompletionsParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
}

impl ChatCompletionsProvider {
    pub fn new(
        config: TargetConfig,
        params: ChatCompletionsParams,
        transport: HttpTransport,
        scrubber: SecretScrubber,
    ) -> Self {
        Self {
            config,
            params,
            transport,
            scrubber,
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
        if let Some(sys) = &self.params.system_prompt {
            history.push(json!({"role": "system", "content": sys}));
        }
        Ok(OpenAiChatSession {
            config: self.config.clone(),
            params: self.params.clone(),
            transport: self.transport.clone(),
            scrubber: self.scrubber.clone(),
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
    config: TargetConfig,
    params: ChatCompletionsParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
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
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "chat_completions session is closed",
            ));
        }

        let mut messages = self.history.clone();
        messages.push(json!({"role": "user", "content": prompt}));

        let mut body: Map<String, Value> = self.params.extra_body.clone().unwrap_or_default();
        if self.params.stream && !body.contains_key("stream_options") {
            body.insert("stream_options".into(), json!({"include_usage": true}));
        }
        // Core protocol fields always take precedence over `extra_body`.
        body.insert("model".into(), Value::String(self.params.model.clone()));
        body.insert("messages".into(), Value::Array(messages));
        body.insert("stream".into(), Value::Bool(self.params.stream));
        self.params.apply_reasoning_effort(&mut body);

        let body_bytes = serde_json::to_vec(&Value::Object(body))?;
        let uri = self
            .config
            .openai_endpoint_url(OPENAI_CHAT_COMPLETIONS_SUFFIX)?;
        let mut request = HttpRequest::new(Method::POST, uri)
            .with_headers(self.config.static_headers())
            .with_header("content-type", "application/json")
            .with_body(body_bytes);
        if self.params.stream {
            request = request.with_header("accept", "text/event-stream");
        }

        let deadline = Instant::now() + self.config.turn_timeout();
        let outcome = execute_protocol_exchange(
            &self.transport,
            &self.scrubber,
            &ChatCompletions,
            request,
            self.params.stream,
            deadline,
        )
        .await?;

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
    config: TargetConfig,
    params: ResponsesParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
}

impl ResponsesProvider {
    pub fn new(
        config: TargetConfig,
        params: ResponsesParams,
        transport: HttpTransport,
        scrubber: SecretScrubber,
    ) -> Self {
        Self {
            config,
            params,
            transport,
            scrubber,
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
            config: self.config.clone(),
            params: self.params.clone(),
            transport: self.transport.clone(),
            scrubber: self.scrubber.clone(),
            info: SessionInfo {
                session_id: new_session_id(),
                remote_session_id: None,
                protocol: responses::PROTOCOL_ID.to_owned(),
            },
            previous_response_id: None,
            closed: false,
        })
    }
}

pub struct OpenAiResponsesSession {
    config: TargetConfig,
    params: ResponsesParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
    info: SessionInfo,
    previous_response_id: Option<String>,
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
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "responses session is closed",
            ));
        }

        let mut body: Map<String, Value> = self.params.extra_body.clone().unwrap_or_default();
        // Core protocol fields always take precedence over `extra_body`.
        body.insert("model".into(), Value::String(self.params.model.clone()));
        body.insert("input".into(), Value::String(prompt.to_owned()));
        body.insert("stream".into(), Value::Bool(self.params.stream));
        if let Some(instr) = &self.params.instructions {
            body.insert("instructions".into(), Value::String(instr.clone()));
        }
        if let Some(prev) = &self.previous_response_id {
            body.insert("previous_response_id".into(), Value::String(prev.clone()));
        }
        self.params.apply_reasoning_effort(&mut body);

        let body_bytes = serde_json::to_vec(&Value::Object(body))?;
        let uri = self.config.openai_endpoint_url(OPENAI_RESPONSES_SUFFIX)?;
        let mut request = HttpRequest::new(Method::POST, uri)
            .with_headers(self.config.static_headers())
            .with_header("content-type", "application/json")
            .with_body(body_bytes);
        if self.params.stream {
            request = request.with_header("accept", "text/event-stream");
        }

        let deadline = Instant::now() + self.config.turn_timeout();
        let outcome = execute_protocol_exchange(
            &self.transport,
            &self.scrubber,
            &Responses,
            request,
            self.params.stream,
            deadline,
        )
        .await?;

        if outcome.status == TaskStatus::Completed
            && let Some(rid) = outcome.last_response_id()
        {
            self.previous_response_id = Some(rid.to_owned());
            self.info.remote_session_id = Some(rid.to_owned());
        }

        Ok(outcome)
    }

    async fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        self.previous_response_id = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::build_provider;
    use agenttomo_core::protocol::ModelEvent;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> (String, Value) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = socket.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = socket.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap();
        (head, body)
    }

    #[tokio::test]
    async fn chat_completions_multi_turn_sse_preserves_history_usage_and_fresh_sessions() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Session 1 Turn 1
            let (mut s1, _) = listener.accept().await.unwrap();
            let (_h1, b1) = read_http_request(&mut s1).await;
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
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                sse1.len(),
                sse1
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            // Session 1 Turn 2 includes turn 1 user + assistant history
            let (mut s2, _) = listener.accept().await.unwrap();
            let (_h2, b2) = read_http_request(&mut s2).await;
            let msgs = b2["messages"].as_array().unwrap();
            assert_eq!(msgs.len(), 4);
            assert_eq!(msgs[2]["role"], "assistant");
            assert_eq!(msgs[2]["content"], "hello world");
            assert_eq!(msgs[3]["content"], "second");
            let sse2 = concat!(
                "data: {\"id\":\"chatcmpl-2\",\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"done\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                sse2.len(),
                sse2
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;

            // Session 2 Turn 1 has clean isolated history
            let (mut s3, _) = listener.accept().await.unwrap();
            let (_h3, b3) = read_http_request(&mut s3).await;
            assert_eq!(b3["messages"].as_array().unwrap().len(), 2);
            assert_eq!(b3["messages"][1]["content"], "fresh");
            let sse3 = concat!(
                "data: {\"id\":\"chatcmpl-3\",\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"isolated\"},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n"
            );
            let resp3 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                sse3.len(),
                sse3
            );
            s3.write_all(resp3.as_bytes()).await.unwrap();
            let _ = s3.shutdown().await;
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
            let (_h1, b1) = read_http_request(&mut s1).await;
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
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body1.len(),
                body1
            );
            s1.write_all(r1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            let (mut s2, _) = listener.accept().await.unwrap();
            let (_h2, b2) = read_http_request(&mut s2).await;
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
            let r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body2.len(),
                body2
            );
            s2.write_all(r2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;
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
            let (_h1, b1) = read_http_request(&mut s1).await;
            assert_eq!(b1["reasoning_effort"], "low");
            let body1 = json!({
                "id": "c1",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]
            })
            .to_string();
            s1.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body1.len(),
                    body1
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let _ = s1.shutdown().await;

            // 2. responses -> nested `"reasoning": {"effort": "low", "summary": "auto"}`
            let (mut s2, _) = listener.accept().await.unwrap();
            let (_h2, b2) = read_http_request(&mut s2).await;
            assert_eq!(b2["reasoning"]["effort"], "low");
            assert_eq!(b2["reasoning"]["summary"], "auto");
            let body2 = json!({
                "id": "r1",
                "status": "completed",
                "output": [{"id": "m1", "type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}]
            })
            .to_string();
            s2.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body2.len(),
                    body2
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let _ = s2.shutdown().await;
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
