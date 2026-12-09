//! Secret scrubbing for error messages, payloads, raw HTTP bodies, and trajectory events.
use agenttomo_core::protocol::ModelEvent;
use serde_json::{Map, Value};

const REDACTED: &str = "[REDACTED]";
const MIN_SECRET_LEN: usize = 6;

/// Redacts exact occurrences of resolved credentials before persistence, decoding, or logging.
#[derive(Clone, Debug, Default)]
pub struct SecretScrubber {
    secrets: Vec<String>,
}

impl SecretScrubber {
    pub fn new(secrets: impl IntoIterator<Item = String>) -> Self {
        let mut unique: Vec<String> = secrets
            .into_iter()
            .filter(|s| s.len() >= MIN_SECRET_LEN)
            .collect();
        // Scrub longest values first so shorter substrings do not leave fragments.
        unique.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        unique.dedup();
        Self { secrets: unique }
    }

    pub fn is_empty(&self) -> bool {
        self.secrets.is_empty()
    }

    pub fn scrub_str(&self, input: &str) -> String {
        if self.secrets.is_empty() || input.is_empty() {
            return input.to_owned();
        }
        let mut out = input.to_owned();
        for secret in &self.secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED);
            }
        }
        out
    }

    fn scrub_opt(&self, slot: &mut Option<String>) {
        if let Some(s) = slot {
            *s = self.scrub_str(s);
        }
    }

    /// Scrub raw HTTP/SSE payload bytes before protocol decoders truncate them.
    /// When the payload is valid JSON, scrubs parsed strings & keys and re-serializes
    /// so JSON escaping stays intact even if a secret contains `"` or `\`.
    pub fn scrub_bytes(&self, input: &[u8]) -> Vec<u8> {
        if self.secrets.is_empty() || input.is_empty() {
            return input.to_vec();
        }
        if let Ok(mut parsed) = serde_json::from_slice::<Value>(input) {
            self.scrub_value(&mut parsed);
            if let Ok(encoded) = serde_json::to_vec(&parsed) {
                return encoded;
            }
        }
        let text = String::from_utf8_lossy(input);
        self.scrub_str(&text).into_bytes()
    }

    /// Scrub an SSE data string before protocol decoding (preserving valid JSON).
    pub fn scrub_json_or_str(&self, input: &str) -> String {
        if self.secrets.is_empty() || input.is_empty() {
            return input.to_owned();
        }
        if let Ok(mut parsed) = serde_json::from_str::<Value>(input) {
            self.scrub_value(&mut parsed);
            if let Ok(encoded) = serde_json::to_string(&parsed) {
                return encoded;
            }
        }
        self.scrub_str(input)
    }

    pub fn scrub_value(&self, value: &mut Value) {
        if self.secrets.is_empty() {
            return;
        }
        match value {
            Value::String(text) => {
                *text = self.scrub_str(text);
            }
            Value::Array(items) => {
                for item in items {
                    self.scrub_value(item);
                }
            }
            Value::Object(map) => {
                let needs_key_scrub = map
                    .keys()
                    .any(|k| self.secrets.iter().any(|s| k.contains(s.as_str())));
                if needs_key_scrub {
                    let old = std::mem::take(map);
                    let mut rebuilt = Map::with_capacity(old.len());
                    for (k, mut v) in old {
                        self.scrub_value(&mut v);
                        rebuilt.insert(self.scrub_str(&k), v);
                    }
                    *map = rebuilt;
                } else {
                    for v in map.values_mut() {
                        self.scrub_value(v);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn scrub_event(&self, event: &mut ModelEvent) {
        if self.secrets.is_empty() {
            return;
        }
        match event {
            ModelEvent::Request { model, body, .. } => {
                self.scrub_opt(model);
                self.scrub_value(body);
            }
            ModelEvent::Started {
                response_id,
                model,
                status,
                detail,
                ..
            } => {
                self.scrub_opt(response_id);
                self.scrub_opt(model);
                self.scrub_opt(status);
                if let Some(v) = detail {
                    self.scrub_value(v);
                }
            }
            ModelEvent::MessageDelta {
                response_id,
                item_id,
                role,
                delta,
                ..
            } => {
                self.scrub_opt(response_id);
                *item_id = self.scrub_str(item_id);
                self.scrub_opt(role);
                *delta = self.scrub_str(delta);
            }
            ModelEvent::Message {
                response_id,
                item_id,
                role,
                phase,
                finish_reason,
                text,
                ..
            } => {
                self.scrub_opt(response_id);
                *item_id = self.scrub_str(item_id);
                self.scrub_opt(role);
                self.scrub_opt(phase);
                self.scrub_opt(finish_reason);
                *text = self.scrub_str(text);
            }
            ModelEvent::Reasoning {
                response_id,
                item_id,
                text,
            } => {
                self.scrub_opt(response_id);
                *item_id = self.scrub_str(item_id);
                *text = self.scrub_str(text);
            }
            ModelEvent::ToolStarted {
                response_id,
                external_call_id,
                item_id,
                name,
                tool_type,
                ..
            } => {
                self.scrub_opt(response_id);
                self.scrub_opt(external_call_id);
                self.scrub_opt(item_id);
                *name = self.scrub_str(name);
                *tool_type = self.scrub_str(tool_type);
            }
            ModelEvent::ToolCall {
                response_id,
                external_call_id,
                item_id,
                name,
                tool_type,
                arguments,
                ..
            } => {
                self.scrub_opt(response_id);
                self.scrub_opt(external_call_id);
                self.scrub_opt(item_id);
                *name = self.scrub_str(name);
                *tool_type = self.scrub_str(tool_type);
                self.scrub_value(arguments);
            }
            ModelEvent::ToolResult {
                response_id,
                external_call_id,
                item_id,
                name,
                tool_type,
                output,
                ..
            } => {
                self.scrub_opt(response_id);
                self.scrub_opt(external_call_id);
                self.scrub_opt(item_id);
                self.scrub_opt(name);
                self.scrub_opt(tool_type);
                self.scrub_value(output);
            }
            ModelEvent::Complete {
                response_id,
                error,
                detail,
                ..
            } => {
                self.scrub_opt(response_id);
                self.scrub_opt(error);
                if let Some(v) = detail {
                    self.scrub_value(v);
                }
            }
            ModelEvent::CaptureError {
                response_id, error, ..
            } => {
                self.scrub_opt(response_id);
                *error = self.scrub_str(error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenttomo_core::protocol::{ModelStatus, ToolExecution, ToolVisibility};
    use serde_json::json;

    #[test]
    fn scrubber_redacts_secrets_in_errors_keys_metadata_and_raw_bytes() {
        let scrubber = SecretScrubber::new([
            "sk-short".into(),
            "sk-short-extended-secret".into(),
            "tiny".into(), // ignored (< 6 chars)
        ]);
        assert_eq!(
            scrubber.scrub_str("auth failed for sk-short-extended-secret and tiny"),
            "auth failed for [REDACTED] and tiny"
        );

        let mut ev = ModelEvent::Complete {
            response_id: Some("resp-sk-short".into()),
            status: ModelStatus::Failed,
            usage: None,
            error: Some("upstream rejected key sk-short-extended-secret".into()),
            status_code: Some(401),
            detail: Some(json!({
                "invalid_keys": {"sk-short-extended-secret": "revoked"},
                "error": {"raw": "bad token sk-short"}
            })),
        };
        scrubber.scrub_event(&mut ev);
        match ev {
            ModelEvent::Complete {
                response_id: Some(rid),
                error: Some(err),
                detail: Some(detail),
                ..
            } => {
                assert_eq!(rid, "resp-[REDACTED]");
                assert!(!err.contains("sk-short"));
                assert_eq!(err, "upstream rejected key [REDACTED]");
                assert_eq!(detail["error"]["raw"], "bad token [REDACTED]");
                assert_eq!(detail["invalid_keys"]["[REDACTED]"], "revoked");
                assert!(detail["invalid_keys"].get("sk-short-extended-secret").is_none());
            }
            _ => panic!("expected Complete"),
        }

        let mut started = ModelEvent::ToolStarted {
            response_id: None,
            external_call_id: Some("call-sk-short".into()),
            item_id: None,
            name: "tool-sk-short".into(),
            tool_type: "function_call".into(),
            execution: ToolExecution::ProviderOrNative,
            visibility: ToolVisibility::ModelOutput,
        };
        scrubber.scrub_event(&mut started);
        match started {
            ModelEvent::ToolStarted {
                external_call_id: Some(cid),
                name,
                ..
            } => {
                assert_eq!(cid, "call-[REDACTED]");
                assert_eq!(name, "tool-[REDACTED]");
            }
            _ => panic!("expected ToolStarted"),
        }

        // Pre-truncation raw JSON scrubbing preserves JSON validity and catches secrets > 4096 chars in.
        let pad = "x".repeat(4090);
        let raw = serde_json::to_vec(&json!({
            "error": {"message": format!("{pad}sk-short-extended-secret")}
        }))
        .unwrap();
        let scrubbed = scrubber.scrub_bytes(&raw);
        let reparsed: Value = serde_json::from_slice(&scrubbed).unwrap();
        let msg = reparsed["error"]["message"].as_str().unwrap();
        assert!(!msg.contains("sk-short"));
        assert!(msg.ends_with("[REDACTED]"));
    }
}
