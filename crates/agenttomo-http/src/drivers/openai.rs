//! Built-in OpenAI Chat Completions and OpenAI Responses drivers.
use crate::{
    config::{ProtocolConfig, TargetConfig},
    drivers::static_headers_vec,
    recorder::RunRecorder,
    session::{BoxFuture, HttpSession, SessionInfo, TurnSummary, execute_protocol_exchange},
    transport::{HttpRequest, HttpTransport},
};
use agenttomo_core::{
    observer::MemoryToolTracker,
    protocol::{
        chat_completions::{self, ChatCompletions},
        responses::{self, Responses},
    },
    session::{new_session_id, new_task_id},
    trajectory::{Scope, TaskStatus},
};
use http::Method;
use serde_json::{Map, Value, json};
use std::{io, sync::Arc};
use tokio::time::Instant;

pub struct OpenAiChatSession {
    config: TargetConfig,
    transport: HttpTransport,
    recorder: Arc<RunRecorder>,
    tracker: Arc<MemoryToolTracker>,
    session_id: String,
    history: Vec<Value>,
    last_error: Option<String>,
}

impl OpenAiChatSession {
    pub fn new(config: TargetConfig, transport: HttpTransport, recorder: Arc<RunRecorder>) -> Self {
        let mut history = Vec::new();
        if let ProtocolConfig::OpenAiChatCompletions {
            system_prompt: Some(sys),
            ..
        } = &config.protocol
        {
            history.push(json!({"role": "system", "content": sys}));
        }
        Self {
            config,
            transport,
            recorder,
            tracker: Arc::new(MemoryToolTracker::default()),
            session_id: new_session_id(),
            history,
            last_error: None,
        }
    }
}

impl HttpSession for OpenAiChatSession {
    fn open(&mut self) -> BoxFuture<'_, io::Result<SessionInfo>> {
        Box::pin(async move {
            Ok(SessionInfo {
                session_id: self.session_id.clone(),
                remote_session_id: None,
                protocol: chat_completions::PROTOCOL_ID.to_owned(),
            })
        })
    }

    fn send_turn(&mut self, prompt: &str) -> BoxFuture<'_, io::Result<TurnSummary>> {
        let prompt = prompt.to_owned();
        Box::pin(async move {
            let ProtocolConfig::OpenAiChatCompletions {
                path,
                model,
                stream,
                extra_body,
                ..
            } = &self.config.protocol
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected openai_chat_completions protocol",
                ));
            };

            let scope = Scope {
                session_id: self.session_id.clone(),
                task_id: new_task_id(),
            };

            let mut messages = self.history.clone();
            messages.push(json!({"role": "user", "content": prompt}));

            let mut body: Map<String, Value> = extra_body.clone().unwrap_or_default();
            if *stream && !body.contains_key("stream_options") {
                body.insert("stream_options".into(), json!({"include_usage": true}));
            }
            // Typed fields always take precedence over `extra_body`.
            body.insert("model".into(), Value::String(model.clone()));
            body.insert("messages".into(), Value::Array(messages));
            body.insert("stream".into(), Value::Bool(*stream));

            let body_bytes = serde_json::to_vec(&Value::Object(body))?;
            let uri = self.config.join_url(path)?;
            let mut request = HttpRequest::new(Method::POST, uri)
                .with_headers(static_headers_vec(&self.config))
                .with_header("content-type", "application/json")
                .with_body(body_bytes);
            if *stream {
                request = request.with_header("accept", "text/event-stream");
            }

            let deadline = Instant::now() + self.config.turn_timeout();
            let summary = execute_protocol_exchange(
                &self.transport,
                &self.recorder,
                &scope,
                None,
                &prompt,
                &ChatCompletions,
                self.tracker.clone(),
                request,
                *stream,
                deadline,
            )
            .await?;

            if summary.status == TaskStatus::Completed {
                self.history.push(json!({"role": "user", "content": prompt}));
                if let Some(reply) = &summary.final_text {
                    self.history
                        .push(json!({"role": "assistant", "content": reply}));
                }
            } else if let Some(err) = &summary.error {
                self.last_error = Some(err.clone());
            }

            Ok(summary)
        })
    }

    fn close(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.recorder.finish(self.last_error.as_deref()).await })
    }
}

pub struct OpenAiResponsesSession {
    config: TargetConfig,
    transport: HttpTransport,
    recorder: Arc<RunRecorder>,
    tracker: Arc<MemoryToolTracker>,
    session_id: String,
    previous_response_id: Option<String>,
    last_error: Option<String>,
}

impl OpenAiResponsesSession {
    pub fn new(config: TargetConfig, transport: HttpTransport, recorder: Arc<RunRecorder>) -> Self {
        Self {
            config,
            transport,
            recorder,
            tracker: Arc::new(MemoryToolTracker::default()),
            session_id: new_session_id(),
            previous_response_id: None,
            last_error: None,
        }
    }
}

impl HttpSession for OpenAiResponsesSession {
    fn open(&mut self) -> BoxFuture<'_, io::Result<SessionInfo>> {
        Box::pin(async move {
            Ok(SessionInfo {
                session_id: self.session_id.clone(),
                remote_session_id: self.previous_response_id.clone(),
                protocol: responses::PROTOCOL_ID.to_owned(),
            })
        })
    }

    fn send_turn(&mut self, prompt: &str) -> BoxFuture<'_, io::Result<TurnSummary>> {
        let prompt = prompt.to_owned();
        Box::pin(async move {
            let ProtocolConfig::OpenAiResponses {
                path,
                model,
                stream,
                instructions,
                extra_body,
            } = &self.config.protocol
            else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected openai_responses protocol",
                ));
            };

            let scope = Scope {
                session_id: self.session_id.clone(),
                task_id: new_task_id(),
            };

            let mut body: Map<String, Value> = extra_body.clone().unwrap_or_default();
            body.insert("model".into(), Value::String(model.clone()));
            body.insert("input".into(), Value::String(prompt.clone()));
            body.insert("stream".into(), Value::Bool(*stream));
            if let Some(instr) = instructions {
                body.insert("instructions".into(), Value::String(instr.clone()));
            }
            if let Some(prev) = &self.previous_response_id {
                body.insert("previous_response_id".into(), Value::String(prev.clone()));
            }

            let body_bytes = serde_json::to_vec(&Value::Object(body))?;
            let uri = self.config.join_url(path)?;
            let mut request = HttpRequest::new(Method::POST, uri)
                .with_headers(static_headers_vec(&self.config))
                .with_header("content-type", "application/json")
                .with_body(body_bytes);
            if *stream {
                request = request.with_header("accept", "text/event-stream");
            }

            let deadline = Instant::now() + self.config.turn_timeout();
            let summary = execute_protocol_exchange(
                &self.transport,
                &self.recorder,
                &scope,
                self.previous_response_id.as_deref(),
                &prompt,
                &Responses,
                self.tracker.clone(),
                request,
                *stream,
                deadline,
            )
            .await?;

            if summary.status == TaskStatus::Completed {
                if let Some(rid) = summary.response_id.as_deref().filter(|s| !s.is_empty()) {
                    self.previous_response_id = Some(rid.to_owned());
                }
            } else if let Some(err) = &summary.error {
                self.last_error = Some(err.clone());
            }

            Ok(summary)
        })
    }

    fn close(&mut self) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async move { self.recorder.finish(self.last_error.as_deref()).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::ResolvedAuth,
        drivers::create_session,
        redact::SecretScrubber,
    };
    use agenttomo_core::{
        observer::now_unix_ns,
        storage::{COLLECTION_STATUS_FILE, EVENTS_FILE, PAYLOAD_FILE},
    };
    use std::path::PathBuf;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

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
    async fn openai_chat_completions_multi_turn_sse_preserves_history_and_usage() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Turn 1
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

            // Turn 2 must include turn 1 user + assistant history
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
        });

        let dir = TempDir::new("agenttomo-http-openai-chat");
        let cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{addr}"),
            "protocol": {
                "kind": "openai_chat_completions",
                "model": "gpt-4o-mini",
                "system_prompt": "Be concise.",
                "extra_body": {
                    "model": "should-be-overridden",
                    "stream": false,
                    "temperature": 0.2
                }
            }
        }))
        .unwrap();
        let recorder = Arc::new(
            RunRecorder::create(&dir.0, SecretScrubber::default())
                .await
                .unwrap(),
        );
        let mut session = create_session(cfg, ResolvedAuth::default(), recorder, None).unwrap();
        let info = session.open().await.unwrap();
        assert_eq!(info.protocol, "openai.chat_completions");

        let t1 = session.send_turn("first").await.unwrap();
        assert_eq!(t1.status, TaskStatus::Completed);
        assert_eq!(t1.final_text.as_deref(), Some("hello world"));
        assert_eq!(
            t1.usage,
            agenttomo_core::trajectory::Usage::from_counts(Some(10), Some(5), Some(15))
        );

        let t2 = session.send_turn("second").await.unwrap();
        assert_eq!(t2.status, TaskStatus::Completed);
        assert_eq!(t2.final_text.as_deref(), Some("done"));
        session.close().await.unwrap();
        server.await.unwrap();

        let events: Vec<Value> = std::fs::read_to_string(dir.0.join(EVENTS_FILE))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert!(events.iter().any(|e| {
            e["kind"] == "agent.task.started" && e["data"]["source_mode"] == "http"
        }));
        assert!(events.iter().any(|e| {
            e["kind"] == "agent.model.request" && e["data"]["step_kind"] == "llm"
        }));
    }

    #[tokio::test]
    async fn openai_responses_tracks_previous_response_id_and_scrubs_401_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = "sk-responses-secret-999";

        let server = tokio::spawn(async move {
            // Turn 1: SSE completed with resp_1
            let (mut s1, _) = listener.accept().await.unwrap();
            let (_h1, b1) = read_http_request(&mut s1).await;
            assert!(b1.get("previous_response_id").is_none());
            let sse1 = concat!(
                "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"model\":\"gpt-5\",\"status\":\"in_progress\"}}\n\n",
                "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"delta\":\"ok\"}\n\n",
                "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"ok\"}]}}\n\n",
                "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":4,\"output_tokens\":2,\"total_tokens\":6}}}\n\n"
            );
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                sse1.len(),
                sse1
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            // Turn 2: verifies previous_response_id, responds 401 JSON echoing the secret
            // straddling BOTH the 1024-char Complete.error and 4096-char CaptureError
            // truncation boundaries AND inside a JSON object key.
            let (mut s2, _) = listener.accept().await.unwrap();
            let (_h2, b2) = read_http_request(&mut s2).await;
            assert_eq!(b2["previous_response_id"], "resp_1");
            let pad1 = "p".repeat(1014);
            let pad2 = "q".repeat(3062);
            let err_body = serde_json::to_string(&json!({
                "error": {
                    "message": format!("{pad1}{secret}{pad2}{secret}"),
                    "keys": { (secret): "revoked" }
                }
            }))
            .unwrap();
            let resp2 = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                err_body.len(),
                err_body
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;
        });

        let dir = TempDir::new("agenttomo-http-openai-responses");
        let cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": format!("http://{addr}"),
            "protocol": {
                "kind": "openai_responses",
                "model": "gpt-5"
            }
        }))
        .unwrap();
        let auth = ResolvedAuth {
            headers: vec![("authorization".into(), format!("Bearer {secret}"))],
            secrets: vec![secret.into()],
        };
        let scrubber = SecretScrubber::new(auth.secrets.clone());
        let recorder = Arc::new(RunRecorder::create(&dir.0, scrubber).await.unwrap());
        let mut session = create_session(cfg, auth, recorder, None).unwrap();
        session.open().await.unwrap();

        let t1 = session.send_turn("hi").await.unwrap();
        assert_eq!(t1.status, TaskStatus::Completed);
        assert_eq!(t1.response_id.as_deref(), Some("resp_1"));
        assert_eq!(t1.final_text.as_deref(), Some("ok"));

        let t2 = session.send_turn("next").await.unwrap();
        assert_eq!(t2.status, TaskStatus::Failed);
        assert!(t2.error.as_deref().unwrap().contains("[REDACTED]"));
        assert!(!t2.error.as_deref().unwrap().contains("sk-respons"));

        session.close().await.unwrap();
        server.await.unwrap();

        for file in [EVENTS_FILE, PAYLOAD_FILE, COLLECTION_STATUS_FILE] {
            let content = std::fs::read_to_string(dir.0.join(file)).unwrap();
            assert!(
                !content.contains("sk-respons"),
                "full or truncated secret leaked into {file}"
            );
        }
        let status: Value = serde_json::from_str(
            &std::fs::read_to_string(dir.0.join(COLLECTION_STATUS_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(status["state"], "failed");
    }
}
