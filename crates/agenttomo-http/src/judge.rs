//! Stateless, tool-free HTTP LLM judge (`HttpLlmJudge`) bridging `agenttomo-eval`'s
//! [`LlmJudge`] trait onto `agenttomo-http`'s isolated transport & OpenAI decoders.
//!
//! Security boundaries enforced here:
//! - Only `chat_completions` and `responses` endpoints are permitted (never Agent protocols).
//! - Dedicated `HttpTransport` and `SecretScrubber` completely isolated from target credentials.
//! - Zero tools, zero AgentLoop, single stateless turn with random nonce delimiter framing.
//! - Any HTTP/transport error, timeout, or malformed JSON degrades Fail-Closed (`Err`).

use std::{io, sync::Arc, time::Duration};

use agenttomo_core::{
    protocol::{chat_completions::ChatCompletions, responses::Responses},
    trajectory::TaskStatus,
};
use agenttomo_eval::{
    JudgeRequest, JudgeVerdict, LlmJudge, build_judge_prompts, parse_judge_verdict,
};
use http::Method;
use rustls::ClientConfig;
use serde_json::{Map, Value, json};
use tokio::time::Instant;

use crate::{
    config::{
        ChatCompletionsParams, DEFAULT_JUDGE_TIMEOUT_SECS, ParsedProviderParams, ResponsesParams,
        TargetConfig,
    },
    redact::SecretScrubber,
    session::execute_protocol_exchange,
    transport::{HttpRequest, HttpTransport},
};

#[derive(Clone, Debug)]
enum JudgeProtocol {
    ChatCompletions(ChatCompletionsParams),
    Responses(ResponsesParams),
}

/// Isolated, single-turn HTTP implementation of [`LlmJudge`].
#[derive(Clone)]
pub struct HttpLlmJudge {
    config: TargetConfig,
    protocol: JudgeProtocol,
    transport: HttpTransport,
    scrubber: SecretScrubber,
}

impl HttpLlmJudge {
    /// Validate `config` strictly as a plain-text, tool-free judge and build an
    /// isolated HTTP transport with its own [`SecretScrubber`].
    pub fn new(config: &TargetConfig, tls_override: Option<Arc<ClientConfig>>) -> io::Result<Self> {
        config.validate_as_judge()?;
        let protocol = match config.parse_params()? {
            ParsedProviderParams::ChatCompletions(p) => JudgeProtocol::ChatCompletions(p),
            ParsedProviderParams::Responses(p) => JudgeProtocol::Responses(p),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "judge must use `chat_completions` or `responses`",
                ));
            }
        };

        let scrubber = config.build_scrubber();
        let auth_headers = config.auth_headers()?;
        let mut transport = HttpTransport::new(
            config.proxy.clone(),
            config.connect_timeout(),
            config.request_timeout(),
        )?
        .with_auth_headers(auth_headers);
        if let Some(tls) = tls_override {
            transport = transport.with_tls_config(tls);
        }

        Ok(Self {
            config: config.clone(),
            protocol,
            transport,
            scrubber,
        })
    }

    pub fn scrubber(&self) -> &SecretScrubber {
        &self.scrubber
    }

    fn effective_timeout(&self) -> Duration {
        let configured = self.config.request_timeout();
        if configured.is_zero() {
            Duration::from_secs(DEFAULT_JUDGE_TIMEOUT_SECS)
        } else {
            configured
        }
    }
}

impl LlmJudge for HttpLlmJudge {
    async fn judge(&self, request: &JudgeRequest) -> io::Result<JudgeVerdict> {
        let (system_prompt, user_prompt) = build_judge_prompts(request);
        let deadline = Instant::now() + self.effective_timeout();

        let outcome = match &self.protocol {
            JudgeProtocol::ChatCompletions(params) => {
                let mut body: Map<String, Value> = params.extra_body.clone().unwrap_or_default();
                // Defense in depth: strip any tool fields even though config validation forbids them.
                for key in ["tools", "tool_choice", "functions", "function_call"] {
                    body.remove(key);
                }
                if params.stream && !body.contains_key("stream_options") {
                    body.insert("stream_options".into(), json!({"include_usage": true}));
                }
                body.insert("model".into(), Value::String(params.model.clone()));
                body.insert(
                    "messages".into(),
                    json!([
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt}
                    ]),
                );
                body.insert("stream".into(), Value::Bool(params.stream));

                let body_bytes = serde_json::to_vec(&Value::Object(body))?;
                let uri = self.config.join_url(&params.path)?;
                let mut req = HttpRequest::new(Method::POST, uri)
                    .with_headers(self.config.static_headers())
                    .with_header("content-type", "application/json")
                    .with_body(body_bytes);
                if params.stream {
                    req = req.with_header("accept", "text/event-stream");
                }
                execute_protocol_exchange(
                    &self.transport,
                    &self.scrubber,
                    &ChatCompletions,
                    req,
                    params.stream,
                    deadline,
                )
                .await
                .map_err(|err| {
                    io::Error::new(err.kind(), self.scrubber.scrub_str(&err.to_string()))
                })?
            }
            JudgeProtocol::Responses(params) => {
                let mut body: Map<String, Value> = params.extra_body.clone().unwrap_or_default();
                for key in [
                    "tools",
                    "tool_choice",
                    "functions",
                    "function_call",
                    "previous_response_id",
                ] {
                    body.remove(key);
                }
                body.insert("model".into(), Value::String(params.model.clone()));
                body.insert("instructions".into(), Value::String(system_prompt));
                body.insert("input".into(), Value::String(user_prompt));
                body.insert("stream".into(), Value::Bool(params.stream));

                let body_bytes = serde_json::to_vec(&Value::Object(body))?;
                let uri = self.config.join_url(&params.path)?;
                let mut req = HttpRequest::new(Method::POST, uri)
                    .with_headers(self.config.static_headers())
                    .with_header("content-type", "application/json")
                    .with_body(body_bytes);
                if params.stream {
                    req = req.with_header("accept", "text/event-stream");
                }
                execute_protocol_exchange(
                    &self.transport,
                    &self.scrubber,
                    &Responses,
                    req,
                    params.stream,
                    deadline,
                )
                .await
                .map_err(|err| {
                    io::Error::new(err.kind(), self.scrubber.scrub_str(&err.to_string()))
                })?
            }
        };

        let (eff_status, eff_err) = outcome.effective_status();
        if eff_status != TaskStatus::Completed {
            let msg = eff_err.unwrap_or_else(|| format!("judge call finished with {eff_status:?}"));
            return Err(io::Error::other(self.scrubber.scrub_str(&msg)));
        }

        let raw_text = outcome.last_message_text().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "judge returned empty response without message text",
            )
        })?;
        parse_judge_verdict(raw_text)
    }
}
