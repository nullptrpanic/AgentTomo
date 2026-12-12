//! Host-side VeADK HTTP/SSE client driving an in-sandbox AgentKit server over
//! generic `SandboxClient` loopback HTTP primitives.

use std::io;

use agenttomo_core::protocol::MAX_CONTENT;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::sandbox::SandboxClient;

const APP_NAME: &str = "agentkit";
const USER_ID: &str = "local";
const MAX_CREATE_RESPONSE_BYTES: usize = 64 * 1024;

pub(super) struct VeAdkSession {
    handle_id: u64,
    session_id: String,
    created: bool,
}

impl VeAdkSession {
    pub(super) fn new(handle_id: u64) -> Self {
        Self {
            handle_id,
            session_id: Uuid::new_v4().to_string(),
            created: false,
        }
    }

    pub(super) fn handle_id(&self) -> u64 {
        self.handle_id
    }

    async fn create(&mut self, sandbox: &SandboxClient) -> io::Result<()> {
        sandbox.loopback_wait(self.handle_id, 20_000).await?;
        let path = format!("/apps/{APP_NAME}/users/{USER_ID}/sessions/{}", self.session_id);
        let mut response = sandbox
            .loopback_http(
                self.handle_id,
                "POST",
                &path,
                vec![("content-type".into(), "application/json".into())],
                Vec::new(),
            )
            .await?;
        if !(200..300).contains(&response.status) {
            return Err(io::Error::other(format!(
                "AgentKit {path} returned HTTP {}",
                response.status
            )));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunks.recv().await {
            let chunk = chunk?;
            if bytes.len() + chunk.len() > MAX_CREATE_RESPONSE_BYTES {
                return Err(io::Error::other("AgentKit session response is too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let session: Value = serde_json::from_slice(&bytes)?;
        if session["id"] != self.session_id {
            return Err(io::Error::other(
                "AgentKit did not create the requested session",
            ));
        }
        self.created = true;
        Ok(())
    }

    pub(super) async fn run(&mut self, sandbox: &SandboxClient, prompt: &str) -> io::Result<()> {
        if !self.created {
            self.create(sandbox).await?;
        }
        let body = serde_json::to_vec(&json!({
            "appName": APP_NAME,
            "userId": USER_ID,
            "sessionId": self.session_id,
            "streaming": true,
            "newMessage": {"role": "user", "parts": [{"text": prompt}]}
        }))?;
        let mut response = sandbox
            .loopback_http(
                self.handle_id,
                "POST",
                "/run_sse",
                vec![("content-type".into(), "application/json".into())],
                body,
            )
            .await?;
        if !(200..300).contains(&response.status) {
            return Err(io::Error::other(format!(
                "AgentKit /run_sse returned HTTP {}",
                response.status
            )));
        }
        let is_sse = response.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type")
                && value.split(';').next().is_some_and(|v| v.trim() == "text/event-stream")
        });
        if !is_sse {
            return Err(io::Error::other("AgentKit did not return an event stream"));
        }
        let mut parser = sse_parse::SseParser::new().max_buffer(MAX_CONTENT);
        let mut answered = false;
        let mut saw_partial_text = false;
        while let Some(chunk) = response.chunks.recv().await {
            let data = chunk?;
            parser.feed(&data);
            if parser.overflows() > 0 {
                let _ = sandbox.cancel_loopback(response.request_id).await;
                return Err(io::Error::other("AgentKit event is too large"));
            }
            while let Some(event) = parser.next_event() {
                match classify_text(&event.event, &event.data) {
                    Ok(TextChunk::Final) => answered = true,
                    Ok(TextChunk::Partial) => saw_partial_text = true,
                    Ok(TextChunk::None) => {}
                    Err(error) => {
                        let _ = sandbox.cancel_loopback(response.request_id).await;
                        return Err(error);
                    }
                }
            }
        }
        // Flush any tail SSE frame lacking a trailing blank line before EOF.
        parser.finish();
        if parser.overflows() > 0 {
            return Err(io::Error::other("AgentKit event is too large"));
        }
        while let Some(event) = parser.next_event() {
            match classify_text(&event.event, &event.data)? {
                TextChunk::Final => answered = true,
                TextChunk::Partial => saw_partial_text = true,
                TextChunk::None => {}
            }
        }
        if !answered && !saw_partial_text {
            return Err(io::Error::other(
                "AgentKit ended without a final text reply",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextChunk {
    None,
    Partial,
    Final,
}

fn classify_text(kind: &str, data: &str) -> io::Result<TextChunk> {
    let event: Value = serde_json::from_str(data)?;
    if kind == "error"
        || event
            .get("error")
            .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.is_empty()))
        || event["errorCode"].as_str().is_some_and(|v| !v.is_empty())
    {
        // Ark errors may include the upstream body. Only expose the HTTP status.
        let diagnostic = event["error"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| event["errorMessage"].as_str().filter(|s| !s.is_empty()))
            .unwrap_or("");
        let status = diagnostic
            .split_once("code: ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .or(event["errorCode"].as_str())
            .and_then(|code| code.parse::<u16>().ok())
            .filter(|n| (400..600).contains(n));
        return Err(io::Error::other(match status {
            Some(code) => format!("Model request failed (HTTP {code})"),
            None => "AgentKit reported a model error".into(),
        }));
    }
    let has_visible_text = event["content"]["role"] == "model"
        && event["content"]["parts"].as_array().is_some_and(|parts| {
            parts.iter().any(|part| {
                part["thought"] != true
                    && part["text"].as_str().is_some_and(|s| !s.trim().is_empty())
            })
        });
    if !has_visible_text {
        return Ok(TextChunk::None);
    }
    if event["partial"] == true {
        Ok(TextChunk::Partial)
    } else {
        Ok(TextChunk::Final)
    }
}

#[cfg(test)]
pub(super) fn final_text(kind: &str, data: &str) -> io::Result<bool> {
    Ok(classify_text(kind, data)? == TextChunk::Final)
}

#[cfg(test)]
mod tests {
    use super::final_text;

    #[test]
    fn runtime_requires_a_final_visible_answer_and_sanitizes_model_errors() {
        let partial = r#"{"partial":true,"content":{"role":"model","parts":[{"text":"first"}]}}"#;
        let thought = r#"{"content":{"role":"model","parts":[{"thought":true,"text":"internal"}]}}"#;
        let answer = r#"{"content":{"role":"model","parts":[{"text":"final"}]}}"#;
        assert!(!final_text("message", partial).unwrap());
        assert!(!final_text("message", thought).unwrap());
        assert!(final_text("message", answer).unwrap());
        let failure = r#"{"error":"generation failed: Error code: 401 - sensitive upstream body"}"#;
        let diagnostic = final_text("error", failure).unwrap_err().to_string();
        assert!(diagnostic.contains("401"));
        assert!(!diagnostic.contains("sensitive"));
        assert!(final_text("message", r#"{"errorCode":"server_error"}"#).is_err());
    }

    #[test]
    fn empty_error_field_falls_back_to_error_message_status() {
        let err = final_text(
            "message",
            r#"{"error":"","errorCode":"ERR_UPSTREAM","errorMessage":"upstream failed with code: 429 too many requests"}"#,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "Model request failed (HTTP 429)");
    }
}
