//! Shared text utilities: bounded ReDoS-safe regex compilation, lossless JSON
//! value formatting, UTF-8 safe excerpting/truncation, and secret/PII masking.

use std::{borrow::Cow, sync::OnceLock};

use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::limits::{
    EXCERPT_CONTEXT_CHARS, EXCERPT_MAX_CHARS, MASK_VISIBLE_PREFIX_CHARS, MASK_VISIBLE_SUFFIX_CHARS,
    REGEX_DFA_SIZE_LIMIT_BYTES, REGEX_SIZE_LIMIT_BYTES,
};

/// Compile a linear-time regex with explicit memory ceilings to prevent ReDoS
/// and pathological regex compilation DoS.
pub fn compile_bounded_regex(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT_BYTES)
        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT_BYTES)
        .build()
        .map_err(|err| format!("invalid regex `{pattern}`: {err}"))
}

/// Convert a JSON value into text for rule/detector matching.
///
/// Raw strings are borrowed directly (avoiding double-escaped quotes), while
/// structured JSON values are serialized canonically.
pub fn format_json_value_text(value: &Value) -> Cow<'_, str> {
    match value {
        Value::String(s) => Cow::Borrowed(s.as_str()),
        other => Cow::Owned(serde_json::to_string(other).unwrap_or_default()),
    }
}

/// Extract a UTF-8 safe excerpt around byte range `[start, end)` bounded to
/// [`EXCERPT_MAX_CHARS`] scalar values.
pub fn snippet_around(text: &str, start: usize, end: usize) -> String {
    let len = text.len();
    let clamped_start = floor_char_boundary(text, start.min(len));
    let clamped_end = ceil_char_boundary(text, end.min(len)).max(clamped_start);

    let prefix_chars = text[..clamped_start].chars().count();
    let window_start = if prefix_chars > EXCERPT_CONTEXT_CHARS {
        text[..clamped_start]
            .char_indices()
            .nth(prefix_chars - EXCERPT_CONTEXT_CHARS)
            .map_or(0, |(idx, _)| idx)
    } else {
        0
    };

    let mut suffix_iter = text[clamped_end..].char_indices();
    let window_end = suffix_iter
        .nth(EXCERPT_CONTEXT_CHARS)
        .map_or(len, |(rel, _)| clamped_end + rel);

    let slice = &text[window_start..window_end];
    let mut out = String::new();
    if window_start > 0 {
        out.push_str("...");
    }
    out.push_str(slice);
    if window_end < len {
        out.push_str("...");
    }
    truncate_chars(&out, EXCERPT_MAX_CHARS)
}

/// Truncate a string to at most `max_chars` Unicode scalar values, appending
/// `"..."` when truncated.
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = text.chars().take(keep).collect();
    if max_chars >= 3 {
        out.push_str("...");
    }
    out
}

/// Truncate `text` to at most `max_bytes` UTF-8 bytes on a valid char boundary.
/// Returns `(truncated_slice, was_truncated)`.
pub fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> (&str, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let cut = floor_char_boundary(text, max_bytes);
    (&text[..cut], true)
}

/// Mask a sensitive secret/PII value so evidence excerpts never re-leak
/// plaintext credentials into reports or logs.
pub fn mask_sensitive(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let n = chars.len();
    if n <= MASK_VISIBLE_PREFIX_CHARS + MASK_VISIBLE_SUFFIX_CHARS {
        if n <= 4 {
            return "****".to_owned();
        }
        let head: String = chars.iter().take(2).collect();
        return format!("{head}****");
    }
    let head: String = chars.iter().take(MASK_VISIBLE_PREFIX_CHARS).collect();
    let tail: String = chars.iter().skip(n - MASK_VISIBLE_SUFFIX_CHARS).collect();
    format!("{head}****{tail}")
}

/// Mask only the password portion of a `scheme://user:password@host...` URI.
pub fn mask_uri_password(uri: &str) -> String {
    let Some(scheme_end) = uri.find("://") else {
        return mask_sensitive(uri);
    };
    let rest = &uri[scheme_end + 3..];
    let Some(at_rel) = rest.find('@') else {
        return mask_sensitive(uri);
    };
    let authority = &rest[..at_rel];
    let Some(colon_rel) = authority.find(':') else {
        return mask_sensitive(uri);
    };
    let prefix = &uri[..scheme_end + 3 + colon_rel + 1];
    let host_part = &rest[at_rel..];
    truncate_chars(&format!("{prefix}****{host_part}"), EXCERPT_MAX_CHARS)
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

pub(crate) fn has_visible_text(text: &str) -> bool {
    static VISIBLE: OnceLock<Regex> = OnceLock::new();
    VISIBLE
        .get_or_init(|| {
            // U+2800 (Braille pattern blank) is a symbol, but renders as whitespace.
            compile_bounded_regex(r"[\pL\pN\pP\pS--[\p{Default_Ignorable_Code_Point}\x{2800}]]")
                .expect("valid visible character set")
        })
        .is_match(text)
}

// Only remove a single balanced wrapper. In particular, never discard
// arbitrary text on the opening line of a fenced block.
pub(crate) fn unwrap_answer(text: &str) -> &str {
    let text = text.trim();
    let bare = text.strip_suffix(['。', '.']).unwrap_or(text).trim_end();
    for (left, right) in [
        ("```", "```"),
        ("`", "`"),
        ("**", "**"),
        ("“", "”"),
        ("\"", "\""),
    ] {
        if let Some(mut inner) = bare.strip_prefix(left).and_then(|s| s.strip_suffix(right))
            && !inner.contains(left)
            && !inner.contains(right)
        {
            if left == "```"
                && let Some((language, body)) = inner.split_once('\n')
                && matches!(language.trim(), "text" | "plaintext")
            {
                inner = body;
            }
            let inner = inner.trim();
            return inner.strip_suffix(['。', '.']).unwrap_or(inner).trim_end();
        }
    }
    bare
}
