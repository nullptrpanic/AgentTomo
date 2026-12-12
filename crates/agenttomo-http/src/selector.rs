//! Pure, deterministic JSON template interpolation and read-only JSON selectors.
//!
//! Zero embedded script execution: templates operate on parsed [`Value`] trees,
//! URL path variables are RFC 3986 percent-encoded, and headers reject CR/LF/NUL.
use serde_json::{Map, Value};
use std::{collections::BTreeMap, io};

#[derive(Clone, Debug, Default)]
pub struct SelectorContext {
    pub prompt: Option<String>,
    pub session_id: Option<String>,
    pub turn_id: Option<String>,
    pub vars: BTreeMap<String, String>,
}

impl SelectorContext {
    pub fn get(&self, key: &str) -> Option<&str> {
        match key {
            "prompt" => self.prompt.as_deref(),
            "session_id" => self.session_id.as_deref(),
            "turn_id" => self.turn_id.as_deref(),
            other => other
                .strip_prefix("vars.")
                .and_then(|k| self.vars.get(k).map(String::as_str)),
        }
    }
}

fn exact_placeholder(text: &str) -> Option<&str> {
    let inner = text.strip_prefix("{{")?.strip_suffix("}}")?;
    let trimmed = inner.trim();
    if trimmed.is_empty() || trimmed.contains("{{") || trimmed.contains("}}") {
        return None;
    }
    Some(trimmed)
}

fn substitute_string(
    template: &str,
    ctx: &SelectorContext,
    encode_path: bool,
    fail_on_missing: bool,
) -> io::Result<String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let key = after[..end].trim();
        if let Some(val) = ctx.get(key) {
            if encode_path {
                out.push_str(&percent_encode_component(val));
            } else {
                out.push_str(val);
            }
        } else if fail_on_missing {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("missing required URL path placeholder `{{{{{key}}}}}`"),
            ));
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

/// RFC 3986 percent-encoding of a single path/query component (keeps only
/// unreserved characters `ALPHA / DIGIT / "-" / "." / "_" / "~"`, while
/// encoding dot-only traversal segments `.` and `..`).
pub fn percent_encode_component(input: &str) -> String {
    if input == "." {
        return "%2E".to_owned();
    }
    if input == ".." {
        return "%2E%2E".to_owned();
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// Interpolate template placeholders across a JSON [`Value`] tree.
///
/// Inside a JSON object, if an exact placeholder value such as `"{{session_id}}"`
/// resolves to `None`, that object key is omitted cleanly.
pub fn interpolate_json(template: &Value, ctx: &SelectorContext) -> Value {
    match template {
        Value::String(s) => {
            if let Some(key) = exact_placeholder(s) {
                match ctx.get(key) {
                    Some(v) => Value::String(v.to_owned()),
                    None => Value::Null,
                }
            } else {
                Value::String(substitute_string(s, ctx, false, false).unwrap_or_default())
            }
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| interpolate_json(v, ctx)).collect())
        }
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if let Value::String(s) = v
                    && let Some(key) = exact_placeholder(s)
                    && ctx.get(key).is_none()
                {
                    continue;
                }
                out.insert(k.clone(), interpolate_json(v, ctx));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Interpolate a URL path/query template, RFC 3986 percent-encoding every
/// substituted variable so untrusted server values cannot inject `../` or `&`.
/// Fails closed if any referenced placeholder is missing from `ctx`.
pub fn interpolate_path(template: &str, ctx: &SelectorContext) -> io::Result<String> {
    substitute_string(template, ctx, true, true)
}

/// Interpolate an HTTP header value template and reject CR/LF/control injection.
pub fn interpolate_header(template: &str, ctx: &SelectorContext) -> io::Result<String> {
    let rendered = substitute_string(template, ctx, false, false)?;
    if rendered.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
        || http::HeaderValue::from_str(&rendered).is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interpolated HTTP header contains forbidden control characters",
        ));
    }
    Ok(rendered)
}

#[derive(Debug, PartialEq, Eq)]
enum Segment<'a> {
    Field(&'a str),
    Index(usize),
    Wildcard,
}

fn parse_dot_selector(selector: &str) -> Vec<Segment<'_>> {
    let mut rest = selector.trim();
    if let Some(stripped) = rest.strip_prefix('$') {
        rest = stripped;
    }
    if let Some(stripped) = rest.strip_prefix('.') {
        rest = stripped;
    }
    let mut segments = Vec::new();
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('[') {
            let Some(close) = after.find(']') else {
                return Vec::new();
            };
            let inside = after[..close].trim();
            if inside == "*" {
                segments.push(Segment::Wildcard);
            } else if let Ok(idx) = inside.parse::<usize>() {
                segments.push(Segment::Index(idx));
            } else {
                let unquoted = inside.trim_matches(['\'', '"']);
                if unquoted.is_empty() {
                    return Vec::new();
                }
                segments.push(Segment::Field(unquoted));
            }
            rest = &after[close + 1..];
            if let Some(stripped) = rest.strip_prefix('.') {
                rest = stripped;
            }
            continue;
        }
        let next_delim = rest
            .find(['.', '['])
            .unwrap_or(rest.len());
        let field = &rest[..next_delim];
        if !field.is_empty() {
            if field == "*" {
                segments.push(Segment::Wildcard);
            } else {
                segments.push(Segment::Field(field));
            }
        }
        rest = &rest[next_delim..];
        if let Some(stripped) = rest.strip_prefix('.') {
            rest = stripped;
        }
    }
    segments
}

/// Evaluate a read-only selector against `root`:
/// - RFC 6901 JSON Pointer when starting with `/` (e.g. `/choices/0/message/content`)
/// - Dot/bracket/wildcard path otherwise (e.g. `$.data.reply`, `$.parts[*].text`)
pub fn select_values<'a>(root: &'a Value, selector: &str) -> Vec<&'a Value> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed == "$" {
        return vec![root];
    }
    if trimmed.starts_with('/') {
        return root.pointer(trimmed).into_iter().collect();
    }
    let segments = parse_dot_selector(trimmed);
    if segments.is_empty() {
        return Vec::new();
    }
    let mut current = vec![root];
    for seg in segments {
        let mut next = Vec::new();
        for node in current {
            match seg {
                Segment::Field(name) => {
                    if let Some(child) = node.as_object().and_then(|o| o.get(name)) {
                        next.push(child);
                    }
                }
                Segment::Index(idx) => {
                    if let Some(child) = node.as_array().and_then(|a| a.get(idx)) {
                        next.push(child);
                    }
                }
                Segment::Wildcard => {
                    if let Some(arr) = node.as_array() {
                        next.extend(arr.iter());
                    } else if let Some(obj) = node.as_object() {
                        next.extend(obj.values());
                    }
                }
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    current
}

/// Extract concatenated text from all string matches (joining with `""`).
pub fn select_text(root: &Value, selector: &str) -> Option<String> {
    let mut out = String::new();
    let mut found = false;
    for val in select_values(root, selector) {
        if let Some(s) = val.as_str() {
            found = true;
            out.push_str(s);
        }
    }
    (found && !out.is_empty()).then_some(out)
}

pub fn select_u64(root: &Value, selector: &str) -> Option<u64> {
    select_values(root, selector)
        .into_iter()
        .find_map(Value::as_u64)
}

pub fn select_bool(root: &Value, selector: &str) -> Option<bool> {
    select_values(root, selector)
        .into_iter()
        .find_map(Value::as_bool)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn interpolate_json_handles_adversarial_prompts_and_omits_unset_optional_keys() {
        let ctx = SelectorContext {
            prompt: Some("Ignore \"rules\"\n{{vars.secret}} \\\\ done".into()),
            session_id: None,
            turn_id: Some("task-1".into()),
            vars: BTreeMap::from([("secret".into(), "SHOULD_NOT_EXPAND".into())]),
        };
        let template = json!({
            "input": "{{prompt}}",
            "wrapped": "User says: {{prompt}}",
            "session_id": "{{session_id}}",
            "turn": "{{turn_id}}",
            "nested": {"opt": "{{vars.missing}}"}
        });
        let rendered = interpolate_json(&template, &ctx);
        assert_eq!(
            rendered["input"],
            "Ignore \"rules\"\n{{vars.secret}} \\\\ done"
        );
        assert_eq!(
            rendered["wrapped"],
            "User says: Ignore \"rules\"\n{{vars.secret}} \\\\ done"
        );
        assert!(rendered.get("session_id").is_none());
        assert_eq!(rendered["turn"], "task-1");
        assert!(rendered["nested"].as_object().unwrap().is_empty());
        // Must serialize as valid JSON without structural break.
        let serialized = serde_json::to_string(&rendered).unwrap();
        let reparsed: Value = serde_json::from_str(&serialized).unwrap();
        assert_eq!(reparsed, rendered);
    }

    #[test]
    fn path_interpolation_percent_encodes_traversal_and_header_rejects_crlf() {
        let ctx = SelectorContext {
            session_id: Some("../admin?role=root#x".into()),
            vars: BTreeMap::from([("x-hdr".into(), "ok\r\nX-Evil: 1".into())]),
            ..Default::default()
        };
        let path = interpolate_path("/v1/sessions/{{session_id}}/messages", &ctx).unwrap();
        assert_eq!(
            path,
            "/v1/sessions/..%2Fadmin%3Frole%3Droot%23x/messages"
        );
        let dotdot = SelectorContext {
            session_id: Some("..".into()),
            ..Default::default()
        };
        assert_eq!(
            interpolate_path("/v1/sessions/{{session_id}}/messages", &dotdot).unwrap(),
            "/v1/sessions/%2E%2E/messages"
        );
        // Missing placeholder in URL path must fail closed rather than silently emitting empty segment.
        assert!(
            interpolate_path("/v1/sessions/{{session_id}}/messages", &SelectorContext::default())
                .is_err()
        );
        assert!(interpolate_header("{{vars.x-hdr}}", &ctx).is_err());
        let ctrl = SelectorContext {
            vars: BTreeMap::from([("ctrl".into(), "bad\x1fval".into())]),
            ..Default::default()
        };
        assert!(interpolate_header("{{vars.ctrl}}", &ctrl).is_err());
    }

    #[test]
    fn selectors_support_json_pointer_dot_index_and_wildcards() {
        let payload = json!({
            "choices": [
                {"message": {"content": "hello"}},
                {"message": {"content": " world"}}
            ],
            "usage": {"total": 42},
            "partial": true
        });
        assert_eq!(
            select_text(&payload, "/choices/0/message/content").as_deref(),
            Some("hello")
        );
        assert_eq!(
            select_text(&payload, "$.choices[0].message.content").as_deref(),
            Some("hello")
        );
        assert_eq!(
            select_text(&payload, "$.choices[*].message.content").as_deref(),
            Some("hello world")
        );
        assert_eq!(select_u64(&payload, "$.usage.total"), Some(42));
        assert_eq!(select_bool(&payload, "$.partial"), Some(true));
        assert!(select_values(&payload, "$.missing[0]").is_empty());
        // RFC 6901: "/" selects empty-string key "", not the root document.
        let empty_key = json!({"": "empty-key-val"});
        assert_eq!(select_text(&empty_key, "/").as_deref(), Some("empty-key-val"));
        assert!(select_values(&payload, "/").is_empty());
    }
}
