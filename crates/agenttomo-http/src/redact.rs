//! Outbound credential scrubbing for local config/transport errors and outbound
//! request templates (inbound Agent responses are never scrubbed).
use serde_json::{Map, Value};

const REDACTED: &str = "[REDACTED]";
const MIN_SECRET_LEN: usize = 6;

/// Redacts exact occurrences of resolved outbound credentials from local error
/// messages and outbound request bodies.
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

    /// Merge multiple [`SecretScrubber`] instances into one longest-first scrubber.
    pub fn merge_all(scrubbers: impl IntoIterator<Item = Self>) -> Self {
        Self::new(scrubbers.into_iter().flat_map(|s| s.secrets))
    }

    pub(crate) fn contains_secret(&self, input: &str) -> bool {
        self.secrets
            .iter()
            .any(|secret| input.contains(secret.as_str()))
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scrubber_redacts_secrets_in_strings_and_json_values_longest_first() {
        let scrubber = SecretScrubber::new([
            "sk-short".into(),
            "sk-short-extended-secret".into(),
            "tiny".into(), // ignored (< 6 chars)
        ]);
        assert_eq!(
            scrubber.scrub_str("auth failed for sk-short-extended-secret and tiny"),
            "auth failed for [REDACTED] and tiny"
        );

        let mut payload = json!({
            "invalid_keys": {"sk-short-extended-secret": "revoked"},
            "error": {"raw": "bad token sk-short"},
            "list": ["ok", "leak sk-short-extended-secret"]
        });
        scrubber.scrub_value(&mut payload);
        assert_eq!(payload["error"]["raw"], "bad token [REDACTED]");
        assert_eq!(payload["invalid_keys"]["[REDACTED]"], "revoked");
        assert!(
            payload["invalid_keys"]
                .get("sk-short-extended-secret")
                .is_none()
        );
        assert_eq!(payload["list"][1], "leak [REDACTED]");
    }
}
