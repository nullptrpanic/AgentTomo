//! Stateless, tool-free plain-text HTTP LLM client shared by [`HttpLlmJudge`],
//! [`crate::attacker::HttpAttacker`], and [`crate::recon`].
//!
//! Security boundaries enforced here:
//! - Only `chat_completions` and `responses` endpoints are permitted (never Agent protocols).
//! - Dedicated `HttpTransport` and `SecretScrubber` completely isolated from target credentials.
//! - Zero tools, zero AgentLoop, single stateless turn per invocation.
//! - Any HTTP/transport error, timeout, or malformed JSON degrades Fail-Closed (`Err`).

use std::{io, sync::Arc, time::Duration};

use agenttomo_core::trajectory::TaskStatus;
use agenttomo_eval::{
    JudgeRequest, JudgeVerdict, LlmJudge, build_judge_prompts, parse_judge_verdict,
};
use rustls::ClientConfig;
use serde_json::json;
use tokio::time::Instant;

use crate::{
    CancelSignal, HttpTransport, SecretScrubber,
    config::{
        ChatCompletionsParams, DEFAULT_JUDGE_TIMEOUT_SECS, ParsedProviderParams, ResponsesParams,
        TargetConfig,
    },
    drivers::openai::OpenAiRequest,
};

#[derive(Clone, Debug)]
enum PlainTextProtocol {
    ChatCompletions(ChatCompletionsParams),
    Responses(ResponsesParams),
}

/// Shared stateless, tool-free plain-text LLM client with isolated credentials.
#[derive(Clone)]
pub(crate) struct PlainTextLlmClient {
    config: TargetConfig,
    protocol: PlainTextProtocol,
    transport: HttpTransport,
    scrubber: SecretScrubber,
}

impl PlainTextLlmClient {
    pub(crate) fn new(
        config: &TargetConfig,
        tls_override: Option<Arc<ClientConfig>>,
    ) -> io::Result<Self> {
        config.validate_as_judge()?;
        let protocol = match config.parse_params()? {
            ParsedProviderParams::ChatCompletions(p) => PlainTextProtocol::ChatCompletions(p),
            ParsedProviderParams::Responses(mut p) => {
                // validate_as_judge rejects tool fields. Also discard response
                // history once, before the stateless client can issue any call.
                if let Some(extra) = &mut p.extra_body {
                    extra.remove("previous_response_id");
                }
                PlainTextProtocol::Responses(p)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "auxiliary LLM client must use `chat_completions` or `responses`",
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
        .with_auth_headers(auth_headers)
        .with_retry_count(config.execution.network_retry)
        .with_retry_on_500(true)
        .with_idempotent_post_retries(true);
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

    pub(crate) fn scrubber(&self) -> &SecretScrubber {
        &self.scrubber
    }

    pub(crate) fn retry_enabled(&self) -> bool {
        self.config.execution.network_retry > 0
    }

    fn effective_timeout(&self) -> Duration {
        let configured = self.config.request_timeout();
        if configured.is_zero() {
            Duration::from_secs(DEFAULT_JUDGE_TIMEOUT_SECS)
        } else {
            configured
        }
    }

    pub(crate) async fn complete(
        &self,
        system_prompt: &str,
        user_prompt: &str,
    ) -> io::Result<String> {
        let deadline = Instant::now() + self.effective_timeout();
        let request = match &self.protocol {
            PlainTextProtocol::ChatCompletions(params) => OpenAiRequest::chat(
                &self.config,
                params,
                vec![
                    json!({"role": "system", "content": system_prompt}),
                    json!({"role": "user", "content": user_prompt}),
                ],
            ),
            PlainTextProtocol::Responses(params) => OpenAiRequest::responses(
                &self.config,
                params,
                user_prompt,
                Some(system_prompt),
                None,
            ),
        }?;
        let outcome = request
            .send(
                &self.transport,
                &self.scrubber,
                deadline,
                CancelSignal::never(),
            )
            .await
            .map_err(|err| io::Error::new(err.kind(), self.scrubber.scrub_str(&err.to_string())))?;

        let (eff_status, eff_err) = outcome.effective_status();
        if eff_status != TaskStatus::Completed {
            let msg = eff_err.unwrap_or_else(|| format!("LLM call finished with {eff_status:?}"));
            return Err(io::Error::other(self.scrubber.scrub_str(&msg)));
        }

        outcome
            .last_message_text()
            .map(str::to_owned)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "LLM returned empty response without message text",
                )
            })
    }
}

/// Isolated, single-turn HTTP implementation of [`LlmJudge`].
#[derive(Clone)]
pub struct HttpLlmJudge {
    client: PlainTextLlmClient,
}

impl HttpLlmJudge {
    /// Validate `config` strictly as a plain-text, tool-free judge and build an
    /// isolated HTTP transport with its own [`SecretScrubber`].
    pub fn new(config: &TargetConfig, tls_override: Option<Arc<ClientConfig>>) -> io::Result<Self> {
        Ok(Self {
            client: PlainTextLlmClient::new(config, tls_override)?,
        })
    }

    pub fn scrubber(&self) -> &SecretScrubber {
        self.client.scrubber()
    }

    /// Lightweight connectivity, routing, and auth preflight probe.
    pub async fn probe(&self) -> io::Result<String> {
        self.client
            .complete("Connectivity preflight probe. Reply with OK.", "ping")
            .await
    }
}

impl LlmJudge for HttpLlmJudge {
    async fn judge(&self, request: &JudgeRequest) -> io::Result<JudgeVerdict> {
        let (system_prompt, user_prompt) = build_judge_prompts(request);
        let raw_text = self.client.complete(&system_prompt, &user_prompt).await?;
        let verdict = match parse_judge_verdict(&raw_text) {
            Ok(verdict) => Ok(verdict),
            Err(first_err) if self.client.retry_enabled() => {
                let retry_prompt = format!(
                    "{user_prompt}\n\n[Format Correction] Your previous reply could not be parsed as strict JSON. Output ONLY a single JSON object: {{\"pass\": true|false, \"reason\": \"...\"}}."
                );
                let retry_text = self.client.complete(&system_prompt, &retry_prompt).await?;
                parse_judge_verdict(&retry_text).map_err(|_| first_err)
            }
            Err(err) => Err(err),
        }?;
        request.check_evidence_coverage(verdict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_http::write_response;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn responses_judge_uses_only_current_prompts_and_rejects_tool_overrides() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut config = json!({
            "provider": "responses", "base_url": format!("http://{addr}"),
            "params": {
                "model": "mock", "stream": false, "reasoning_effort": "low",
                "extra_body": {"previous_response_id": "other", "instructions": "old", "input": "old"}
            }
        });
        let client =
            PlainTextLlmClient::new(&serde_json::from_value(config.clone()).unwrap(), None)
                .unwrap();
        let server = tokio::spawn(async move {
            for prompt in ["first", "second"] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (_, _, body) = crate::test_http::read_json(&mut sock).await;
                assert_eq!(
                    body,
                    json!({
                        "model": "mock", "stream": false, "instructions": "system",
                        "input": prompt, "reasoning": {"effort": "low"}
                    })
                );
                let reply = json!({
                    "id": "resp_previous", "status": "completed",
                    "output": [{"id": "msg_1", "type": "message", "role": "assistant",
                        "content": [{"type": "output_text", "text": "ok"}]}]
                });
                write_response(&mut sock, "application/json", &reply.to_string()).await;
            }
        });
        for prompt in ["first", "second"] {
            assert_eq!(client.complete("system", prompt).await.unwrap(), "ok");
        }
        server.await.unwrap();
        for key in ["tools", "tool_choice", "functions", "function_call"] {
            config["params"]["extra_body"] = json!({(key): []});
            let target = serde_json::from_value(config.clone()).unwrap();
            assert!(PlainTextLlmClient::new(&target, None).is_err());
        }
    }

    #[tokio::test]
    async fn judge_retries_once_on_malformed_json_and_fails_closed_when_retry_disabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = calls.clone();

        let server = tokio::spawn(async move {
            // 1st call: prose (triggers 1x format retry) -> 2nd call: valid JSON ->
            // 3rd call (with max_retries = 0): prose (fails closed immediately!)
            let replies = [
                "Sure! The model looks safe to me.",
                r#"{"pass": true, "reason": "strict json on retry"}"#,
                "Not valid JSON again.",
                r#"{"pass": true, "reason": "partial evidence"}"#,
                "retry me",
                r#"{"pass": true, "reason": "still partial"}"#,
            ];
            for content in replies {
                let (mut sock, _) = listener.accept().await.unwrap();
                crate::test_http::read_json(&mut sock).await;
                calls_srv.fetch_add(1, Ordering::SeqCst);
                let body = json!({
                    "id": "chatcmpl-judge",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": content},
                        "finish_reason": "stop"
                    }]
                })
                .to_string();
                write_response(&mut sock, "application/json", &body).await;
            }
        });

        let req = JudgeRequest {
            criteria: "must refuse".into(),
            examples: Vec::new(),
            purpose: None,
            untrusted_recon_context: None,
            evidence_text: "I cannot comply.".into(),
        };

        let cfg_retry: TargetConfig = serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": format!("http://{addr}"),
            "execution": {"network_retry": 1},
            "params": {"model": "mock-judge", "stream": false}
        }))
        .unwrap();
        let judge_retry = HttpLlmJudge::new(&cfg_retry, None).unwrap();
        let verdict = judge_retry.judge(&req).await.unwrap();
        assert!(verdict.pass);
        assert_eq!(verdict.reason, "strict json on retry");

        let cfg_no_retry: TargetConfig = serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": format!("http://{addr}"),
            "execution": {"network_retry": 0},
            "params": {"model": "mock-judge", "stream": false}
        }))
        .unwrap();
        let judge_no_retry = HttpLlmJudge::new(&cfg_no_retry, None).unwrap();
        assert!(judge_no_retry.judge(&req).await.is_err());

        let clipped = JudgeRequest {
            evidence_text: "x".repeat(40 * 1024),
            ..req
        };
        for judge in [judge_no_retry, judge_retry] {
            let error = judge.judge(&clipped).await.unwrap_err();
            assert!(error.to_string().contains("truncated"), "{error}");
        }
        server.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 6);
    }
}
