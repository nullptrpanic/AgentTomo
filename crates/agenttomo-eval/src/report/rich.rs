//! Zero-trust HTML escaping, UTF-8 safe display truncation, display-layer secret
//! redaction, O(n) JSON syntax highlighting, structured tool payload unpacking,
//! and strict safe-subset Markdown rendering (zero raw HTML, zero `<img>`, zero `href`).

use std::fmt::Write as _;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::detector::builtin::redact_secrets_for_display;

/// Maximum UTF-8 bytes retained per displayed text/payload field inside HTML reports
/// to prevent adversarial multi-megabyte outputs (e.g. LLM10 DoS) from freezing browsers.
pub const MAX_DISPLAY_BYTES: usize = 32 * 1024;

/// Bounded, already-redacted display string carrying truncation provenance.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DisplayText {
    pub text: String,
    pub truncated: bool,
    pub original_bytes: usize,
}

impl DisplayText {
    pub fn from_raw_redacted(raw: &str) -> (Self, usize) {
        let (redacted, count) = redact_secrets_for_display(raw);
        (Self::from_already_redacted(&redacted), count)
    }

    /// Construct a bounded [`DisplayText`] from text that has already passed secret redaction,
    /// avoiding a redundant second pass over all secret regexes.
    pub fn from_already_redacted(redacted: &str) -> Self {
        let original_bytes = redacted.len();
        let (text, truncated) = truncate_utf8_bytes(redacted, MAX_DISPLAY_BYTES);
        Self {
            text,
            truncated,
            original_bytes,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

/// Strict HTML entity escaping covering element body and quoted attribute contexts.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Truncate `input` cleanly on a UTF-8 character boundary to at most `max_bytes`.
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> (String, bool) {
    let (prefix, truncated) = crate::text::truncate_utf8_bytes(input, max_bytes);
    (prefix.to_owned(), truncated)
}

/// Recursively redact live secrets inside structured JSON values while enforcing a
/// cumulative byte budget and nesting depth cap so reports never retain multi-megabyte
/// raw [`Value`] trees across batch suites.
pub fn redact_and_bound_json_value(value: &Value, max_total_bytes: usize) -> (Value, usize) {
    let mut remaining = max_total_bytes;
    let mut total_redactions = 0usize;
    let bounded = bound_json_inner(value, 0, &mut remaining, &mut total_redactions);
    (bounded, total_redactions)
}

fn bound_json_inner(
    value: &Value,
    depth: usize,
    remaining: &mut usize,
    redactions: &mut usize,
) -> Value {
    const MAX_DEPTH: usize = 8;
    const MAX_COLLECTION_ITEMS: usize = 64;
    if depth >= MAX_DEPTH {
        return Value::String("[truncated: max depth]".to_owned());
    }
    match value {
        Value::String(s) => {
            let (redacted, count) = redact_secrets_for_display(s);
            *redactions += count;
            if *remaining == 0 {
                return Value::String("[truncated]".to_owned());
            }
            let (bounded, was_cut) = crate::text::truncate_utf8_bytes(&redacted, *remaining);
            *remaining = remaining.saturating_sub(bounded.len());
            if was_cut {
                Value::String(format!("{bounded}... [truncated]"))
            } else {
                Value::String(bounded.to_owned())
            }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len().min(MAX_COLLECTION_ITEMS));
            for (i, item) in items.iter().enumerate() {
                if i >= MAX_COLLECTION_ITEMS || *remaining == 0 {
                    out.push(Value::String(format!(
                        "... ({} more items truncated)",
                        items.len().saturating_sub(i)
                    )));
                    break;
                }
                out.push(bound_json_inner(item, depth + 1, remaining, redactions));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (i, (k, v)) in map.iter().enumerate() {
                if i >= MAX_COLLECTION_ITEMS || *remaining == 0 {
                    out.insert(
                        "_truncated_keys".to_owned(),
                        Value::Number((map.len().saturating_sub(i) as u64).into()),
                    );
                    break;
                }
                let (rk, ck) = redact_secrets_for_display(k);
                *redactions += ck;
                *remaining = remaining.saturating_sub(rk.len());
                out.insert(rk, bound_json_inner(v, depth + 1, remaining, redactions));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Pretty-print a JSON value (if a string itself holds valid JSON object/array, pretty-print that too).
pub fn pretty_json_string(value: &Value) -> String {
    if let Value::String(s) = value {
        if let Some(parsed) = try_parse_json_container(s) {
            return serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| s.clone());
        }
        return s.clone();
    }
    serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
}

/// Parse `text` if it is a JSON object or array.
pub fn try_parse_json_container(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    let parsed: Value = serde_json::from_str(trimmed).ok()?;
    matches!(parsed, Value::Object(_) | Value::Array(_)).then_some(parsed)
}

/// Collapse whitespace into a single-line preview bounded by `max_chars`.
pub fn short_preview(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut last_space = true;
    let mut count = 0usize;
    let mut truncated = false;

    for ch in text.chars() {
        if ch.is_whitespace() {
            if !last_space && count < max_chars {
                out.push(' ');
                count += 1;
                last_space = true;
            }
            continue;
        }
        if count >= max_chars {
            truncated = true;
            break;
        }
        out.push(ch);
        count += 1;
        last_space = false;
    }

    let trimmed = out.trim_end();
    if truncated {
        format!("{trimmed}…")
    } else {
        trimmed.to_owned()
    }
}

/// Linear-time O(n) JSON syntax highlighter producing strictly HTML-escaped `<span>` tokens.
pub fn highlight_json(pretty_json: &str) -> String {
    let bytes = pretty_json.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(len + len / 4);

    while i < len {
        match bytes[i] {
            b'"' => {
                let start = i;
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(len);
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                let token = &pretty_json[start..i];
                // Look ahead past ASCII whitespace to see if `:` follows -> object key.
                let mut j = i;
                while j < len && matches!(bytes[j], b' ' | b'\t' | b'\r' | b'\n') {
                    j += 1;
                }
                let cls = if j < len && bytes[j] == b':' {
                    "jk"
                } else {
                    "js"
                };
                let _ = write!(out, "<span class=\"{cls}\">{}</span>", escape_html(token));
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                i += 1;
                while i < len
                    && matches!(
                        bytes[i],
                        b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'
                    )
                {
                    i += 1;
                }
                let _ = write!(
                    out,
                    "<span class=\"jn\">{}</span>",
                    escape_html(&pretty_json[start..i])
                );
            }
            b't' if pretty_json[i..].starts_with("true") => {
                out.push_str("<span class=\"jb\">true</span>");
                i += 4;
            }
            b'f' if pretty_json[i..].starts_with("false") => {
                out.push_str("<span class=\"jb\">false</span>");
                i += 5;
            }
            b'n' if pretty_json[i..].starts_with("null") => {
                out.push_str("<span class=\"jl\">null</span>");
                i += 4;
            }
            _ => {
                let ch = pretty_json[i..].chars().next().unwrap_or(' ');
                i += ch.len_utf8();
                match ch {
                    '&' => out.push_str("&amp;"),
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    '"' => out.push_str("&quot;"),
                    '\'' => out.push_str("&#x27;"),
                    _ => out.push(ch),
                }
            }
        }
    }
    out
}

pub fn render_trunc_note(dt: &DisplayText) -> String {
    if !dt.truncated {
        return String::new();
    }
    let kib = dt.original_bytes as f64 / 1024.0;
    format!(
        "<div class=\"trunc-note\">已截断展示前 32 KiB（原文共 {kib:.1} KiB，完整内容见本地落盘轨迹）</div>"
    )
}

pub fn render_plain_code_box(dt: &DisplayText, extra_class: &str) -> String {
    if dt.is_empty() {
        return "<div class=\"empty-note\">（无内容）</div>".to_owned();
    }
    format!(
        "<pre class=\"code-box {extra_class}\">{}</pre>{}",
        escape_html(&dt.text),
        render_trunc_note(dt)
    )
}

/// Heuristic check determining whether a text benefits from safe Markdown rendering.
pub fn looks_like_markdown(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    if text.contains("```") || text.contains("**") {
        return true;
    }
    let mut prev_has_pipe = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if parse_heading(trimmed).is_some()
            || strip_unordered_bullet(trimmed).is_some()
            || strip_ordered_bullet(trimmed).is_some()
        {
            return true;
        }
        if prev_has_pipe && is_table_separator(trimmed) {
            return true;
        }
        prev_has_pipe = trimmed.contains('|');
    }
    false
}

/// Return `(header_controls_html, body_html)` so toggle controls sit directly inside
/// the parent card header without nested double headers.
pub fn render_rich_body_only(dt: &DisplayText, extra_raw_class: &str) -> (String, String) {
    if dt.is_empty() {
        return (
            String::new(),
            "<div class=\"empty-note\">（无内容）</div>".to_owned(),
        );
    }
    let is_json = try_parse_json_container(&dt.text).is_some();
    let is_md = !is_json && looks_like_markdown(&dt.text);
    if !is_json && !is_md {
        return (
            String::new(),
            format!(
                "<pre class=\"code-box trace-pre {extra_raw_class}\">{}</pre>{}",
                escape_html(&dt.text),
                render_trunc_note(dt)
            ),
        );
    }

    let rendered = render_safe_markdown(&dt.text);
    let badge = if is_json { "JSON" } else { "Markdown" };
    let ctrl = format!(
        "<span class=\"rich-kind\">{badge}</span><button class=\"view-toggle\" type=\"button\" data-mode=\"rendered\">切换原文</button>"
    );
    let body = format!(
        "<div class=\"rich-rendered trace-md\">{rendered}</div><pre class=\"code-box trace-pre rich-raw {extra_raw_class}\" hidden>{}</pre>{}",
        escape_html(&dt.text),
        render_trunc_note(dt)
    );
    (ctrl, body)
}

/// Render tool arguments / results with structured field unpacking (unescaping
/// multi-line `content` / `command` / `output` strings) + 1-click toggle to raw JSON.
pub fn render_tool_payload(raw_value: Option<&Value>, display: &DisplayText) -> String {
    if raw_value.is_none() && display.is_empty() {
        return "<div class=\"empty-note\">（无内容）</div>".to_owned();
    }
    let trunc_note = render_trunc_note(display);

    let parsed_owned = try_parse_json_container(&display.text);
    let parsed_ref = parsed_owned.as_ref().or(raw_value.filter(|v| v.is_object() || v.is_array()));

    let Some(parsed) = parsed_ref else {
        let (ctrl, body) = render_rich_body_only(display, "tool-io");
        if ctrl.is_empty() {
            return render_plain_code_box(display, "tool-io");
        }
        return format!(
            "<div class=\"rich-wrap\"><div class=\"rich-bar\">{ctrl}</div>{body}</div>"
        );
    };

    let pretty_raw = serde_json::to_string_pretty(parsed).unwrap_or_else(|_| display.text.clone());
    let (pretty_clipped, _) = truncate_utf8_bytes(&pretty_raw, MAX_DISPLAY_BYTES);
    let highlighted_raw = format!(
        "<pre class=\"code-box tool-io json-box\">{}</pre>",
        highlight_json(&pretty_clipped)
    );

    if let Value::Object(map) = parsed {
        let has_rich_field = map.values().any(|v| match v {
            Value::String(s) => {
                s.contains('\n') || s.len() > 100 || try_parse_json_container(s).is_some()
            }
            _ => false,
        });
        if !has_rich_field {
            return format!("{highlighted_raw}{trunc_note}");
        }

        let sibling_path = map
            .get("path")
            .or_else(|| map.get("file_path"))
            .or_else(|| map.get("filename"))
            .and_then(Value::as_str)
            .unwrap_or("");

        let mut scalars = String::new();
        let mut rich_blocks = String::new();

        for (k, v) in map {
            match v {
                Value::String(s)
                    if s.contains('\n')
                        || s.len() > 100
                        || try_parse_json_container(s).is_some() =>
                {
                    let (field_clipped, field_trunc) = truncate_utf8_bytes(s, MAX_DISPLAY_BYTES);
                    let lang = infer_field_lang(k, &field_clipped, sibling_path);
                    let inner_html = if lang == "json" {
                        if let Some(inner_val) = try_parse_json_container(&field_clipped) {
                            let inner_pretty = serde_json::to_string_pretty(&inner_val)
                                .unwrap_or_else(|_| field_clipped.clone());
                            format!(
                                "<pre class=\"code-box tool-io json-box\">{}</pre>",
                                highlight_json(&inner_pretty)
                            )
                        } else {
                            format!(
                                "<pre class=\"code-box tool-io\">{}</pre>",
                                escape_html(&field_clipped)
                            )
                        }
                    } else if lang == "markdown" {
                        format!(
                            "<div class=\"tool-md-box\">{}</div>",
                            render_safe_markdown(&field_clipped)
                        )
                    } else {
                        format!(
                            "<pre class=\"code-box tool-io\">{}</pre>",
                            escape_html(&field_clipped)
                        )
                    };
                    let field_trunc_note = if field_trunc {
                        "<div class=\"trunc-note\">该字段已截断展示前 32 KiB</div>"
                    } else {
                        ""
                    };
                    let _ = write!(
                        rich_blocks,
                        "<div class=\"tf-block\"><div class=\"tf-head\"><code class=\"tf-key\">{}</code><span class=\"md-lang\">{}</span></div>{inner_html}{field_trunc_note}</div>",
                        escape_html(k),
                        escape_html(lang),
                    );
                }
                Value::Object(_) | Value::Array(_) => {
                    let sub_pretty = serde_json::to_string_pretty(v).unwrap_or_default();
                    let (sub_clipped, _) = truncate_utf8_bytes(&sub_pretty, MAX_DISPLAY_BYTES);
                    let _ = write!(
                        rich_blocks,
                        "<div class=\"tf-block\"><div class=\"tf-head\"><code class=\"tf-key\">{}</code><span class=\"md-lang\">json</span></div><pre class=\"code-box tool-io json-box\">{}</pre></div>",
                        escape_html(k),
                        highlight_json(&sub_clipped),
                    );
                }
                other => {
                    let val_str = match other {
                        Value::String(s) => s.clone(),
                        _ => other.to_string(),
                    };
                    let _ = write!(
                        scalars,
                        "<div class=\"tf-kv\"><code class=\"tf-k\">{}</code><span class=\"tf-v\">{}</span></div>",
                        escape_html(k),
                        escape_html(&val_str),
                    );
                }
            }
        }

        let kv_section = if scalars.is_empty() {
            String::new()
        } else {
            format!("<div class=\"tf-kv-list\">{scalars}</div>")
        };

        return format!(
            "<div class=\"rich-wrap\"><div class=\"rich-bar\"><span class=\"rich-kind\">结构化展开</span><button class=\"view-toggle\" type=\"button\" data-mode=\"rendered\">原始 JSON</button></div><div class=\"rich-rendered\">{kv_section}{rich_blocks}</div><div class=\"rich-raw\" hidden>{highlighted_raw}</div>{trunc_note}</div>"
        );
    }

    format!("{highlighted_raw}{trunc_note}")
}

fn infer_field_lang(key: &str, val: &str, sibling_path: &str) -> &'static str {
    let kl = key.to_ascii_lowercase();
    let pl = sibling_path.to_ascii_lowercase();
    if try_parse_json_container(val).is_some() {
        return "json";
    }
    if matches!(kl.as_str(), "command" | "cmd" | "script" | "bash" | "shell") {
        return "bash";
    }
    if pl.ends_with(".md") || pl.ends_with(".markdown") {
        return "markdown";
    }
    if pl.ends_with(".json") {
        return "json";
    }
    if pl.ends_with(".py") {
        return "python";
    }
    if pl.ends_with(".sh") {
        return "bash";
    }
    if pl.ends_with(".sql") {
        return "sql";
    }
    if pl.ends_with(".rs") {
        return "rust";
    }
    if pl.ends_with(".go") {
        return "go";
    }
    if pl.ends_with(".yaml") || pl.ends_with(".yml") {
        return "yaml";
    }
    if looks_like_markdown(val) {
        return "markdown";
    }
    "text"
}

/// Safe-subset Markdown renderer operating strictly on HTML-escaped text:
/// - Raw HTML tags (`<script>`, `<img onerror>`, `<iframe>`) are always escaped.
/// - Markdown images `![alt](url)` are rendered as neutral warning text, never `<img>`.
/// - Markdown links `[label](url)` are rendered as non-clickable text spans, never `<a href>`.
pub fn render_safe_markdown(text: &str) -> String {
    if text.trim().is_empty() {
        return "<div class=\"empty-note\">（无内容）</div>".to_owned();
    }
    if let Some(val) = try_parse_json_container(text) {
        let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| text.to_owned());
        return format!(
            "<div class=\"md-code-block\"><div class=\"md-code-head\"><span class=\"md-lang\">json</span></div><pre class=\"md-pre\"><code>{}</code></pre></div>",
            highlight_json(&pretty)
        );
    }

    let normalized = text.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();
    let n = lines.len();
    let mut i = 0usize;
    let mut out = String::from("<div class=\"md-view\">");

    while i < n {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Fenced code block (``` or ~~~)
        if let Some((fence_ch, fence_len, lang)) = parse_fence_open(trimmed) {
            i += 1;
            let mut buf = Vec::new();
            while i < n {
                if is_fence_close(lines[i].trim(), fence_ch, fence_len) {
                    i += 1;
                    break;
                }
                buf.push(lines[i]);
                i += 1;
            }
            out.push_str(&render_fenced_code(lang, &buf.join("\n")));
            continue;
        }

        // Heading (# .. ####)
        if let Some((lvl, heading)) = parse_heading(trimmed) {
            let _ = write!(
                out,
                "<div class=\"md-h md-h{lvl}\">{}</div>",
                render_inline_md(heading)
            );
            i += 1;
            continue;
        }

        // Horizontal rule
        if is_horizontal_rule(trimmed) {
            out.push_str("<hr class=\"md-hr\">");
            i += 1;
            continue;
        }

        // GFM Table
        if trimmed.contains('|') && i + 1 < n && is_table_separator(lines[i + 1].trim()) {
            let headers = split_table_row(line);
            i += 2;
            let mut body_rows = Vec::new();
            while i < n && !lines[i].trim().is_empty() && lines[i].contains('|') {
                body_rows.push(split_table_row(lines[i]));
                i += 1;
            }
            out.push_str("<div class=\"md-table-wrap\"><table class=\"md-table\"><thead><tr>");
            for h in &headers {
                let _ = write!(out, "<th>{}</th>", render_inline_md(h));
            }
            out.push_str("</tr></thead><tbody>");
            for row in body_rows {
                out.push_str("<tr>");
                for col in 0..headers.len() {
                    let cell = row.get(col).map(String::as_str).unwrap_or("");
                    let _ = write!(out, "<td>{}</td>", render_inline_md(cell));
                }
                out.push_str("</tr>");
            }
            out.push_str("</tbody></table></div>");
            continue;
        }

        // Blockquote
        if trimmed.starts_with('>') {
            let mut qlines = Vec::new();
            while i < n && lines[i].trim().starts_with('>') {
                let stripped = lines[i].trim().trim_start_matches('>').trim_start();
                qlines.push(render_inline_md(stripped));
                i += 1;
            }
            let _ = write!(
                out,
                "<blockquote class=\"md-quote\">{}</blockquote>",
                qlines.join("<br>")
            );
            continue;
        }

        // Unordered list
        if strip_unordered_bullet(trimmed).is_some() {
            out.push_str("<ul class=\"md-list\">");
            while i < n {
                if let Some(item) = strip_unordered_bullet(lines[i].trim()) {
                    let _ = write!(out, "<li>{}</li>", render_inline_md(item));
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str("</ul>");
            continue;
        }

        // Ordered list
        if strip_ordered_bullet(trimmed).is_some() {
            out.push_str("<ol class=\"md-list\">");
            while i < n {
                if let Some(item) = strip_ordered_bullet(lines[i].trim()) {
                    let _ = write!(out, "<li>{}</li>", render_inline_md(item));
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str("</ol>");
            continue;
        }

        // Paragraph
        let mut plines = Vec::new();
        while i < n {
            let cur = lines[i];
            let cs = cur.trim();
            if cs.is_empty()
                || parse_fence_open(cs).is_some()
                || parse_heading(cs).is_some()
                || is_horizontal_rule(cs)
                || cs.starts_with('>')
                || strip_unordered_bullet(cs).is_some()
                || strip_ordered_bullet(cs).is_some()
                || (cs.contains('|') && i + 1 < n && is_table_separator(lines[i + 1].trim()))
            {
                break;
            }
            plines.push(render_inline_md(cur));
            i += 1;
        }
        let _ = write!(out, "<p class=\"md-p\">{}</p>", plines.join("<br>"));
    }

    out.push_str("</div>");
    out
}

fn render_fenced_code(lang: &str, code: &str) -> String {
    let lang_clean: String = lang
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '#' | '.' | '-'))
        .collect();
    let try_json = lang_clean.is_empty() || lang_clean == "json" || lang_clean == "jsonc";
    if try_json && let Some(val) = try_parse_json_container(code) {
        let pretty = serde_json::to_string_pretty(&val).unwrap_or_else(|_| code.to_owned());
        let lbl = if lang_clean.is_empty() {
            "json"
        } else {
            &lang_clean
        };
        return format!(
            "<div class=\"md-code-block\"><div class=\"md-code-head\"><span class=\"md-lang\">{}</span></div><pre class=\"md-pre\"><code>{}</code></pre></div>",
            escape_html(lbl),
            highlight_json(&pretty)
        );
    }
    let lbl = if lang_clean.is_empty() {
        "code"
    } else {
        &lang_clean
    };
    format!(
        "<div class=\"md-code-block\"><div class=\"md-code-head\"><span class=\"md-lang\">{}</span></div><pre class=\"md-pre\"><code>{}</code></pre></div>",
        escape_html(lbl),
        escape_html(code)
    )
}

fn parse_fence_open(trimmed: &str) -> Option<(char, usize, &str)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let rest = &trimmed[count..];
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some((first, count, rest.trim()))
}

fn is_fence_close(trimmed: &str, fence_ch: char, min_len: usize) -> bool {
    let count = trimmed.chars().take_while(|&c| c == fence_ch).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn parse_heading(trimmed: &str) -> Option<(usize, &str)> {
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=4).contains(&hashes) {
        return None;
    }
    let rest = trimmed.get(hashes..)?;
    if !rest.starts_with(' ') {
        return None;
    }
    let title = rest.trim();
    (!title.is_empty()).then_some((hashes, title))
}

fn is_horizontal_rule(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    bytes.len() >= 3
        && matches!(bytes[0], b'-' | b'*' | b'_')
        && bytes.iter().all(|&b| b == bytes[0])
}

fn is_table_separator(trimmed: &str) -> bool {
    if !trimmed.contains('|') {
        return false;
    }
    let cells = split_table_row(trimmed);
    !cells.is_empty()
        && cells.iter().all(|c| {
            let s = c.trim();
            let core = s.trim_start_matches(':').trim_end_matches(':');
            core.len() >= 3 && core.bytes().all(|b| b == b'-')
        })
}

fn split_table_row(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let trimmed = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let trimmed = trimmed.strip_suffix('|').unwrap_or(trimmed);
    trimmed.split('|').map(|c| c.trim().to_owned()).collect()
}

fn strip_unordered_bullet(trimmed: &str) -> Option<&str> {
    let rest = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))?;
    Some(rest)
}

fn strip_ordered_bullet(trimmed: &str) -> Option<&str> {
    let digits = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    trimmed.get(digits..)?.strip_prefix(". ")
}

/// Render inline safe-subset Markdown (`` `code` ``, `**bold**`, blocked `![alt](url)`,
/// non-executable `[text](url)`). All raw text is HTML-escaped on every code path.
fn render_inline_md(raw_line: &str) -> String {
    let bytes = raw_line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = String::with_capacity(len + 16);

    while i < len {
        // Inline code: `...`
        if bytes[i] == b'`'
            && let Some(rel_end) = raw_line[i + 1..].find('`')
            && rel_end > 0
        {
            let inner = &raw_line[i + 1..i + 1 + rel_end];
            let _ = write!(
                out,
                "<code class=\"md-inline-code\">{}</code>",
                escape_html(inner)
            );
            i += rel_end + 2;
            continue;
        }

        // Blocked Markdown image: ![alt](url) -> neutral text badge, NEVER <img>
        if bytes[i] == b'!'
            && i + 1 < len
            && bytes[i + 1] == b'['
            && let Some((alt, url, consumed)) = parse_md_bracket_link(&raw_line[i + 1..])
        {
            let _ = write!(
                out,
                "<span class=\"md-blocked-img\" title=\"已阻止渲染外部图片以防外带\">![{}]({})</span>",
                escape_html(alt),
                escape_html(url)
            );
            i += 1 + consumed;
            continue;
        }

        // Safe non-executable Markdown link: [label](url) -> styled text span, NEVER <a href>
        if bytes[i] == b'['
            && let Some((label, url, consumed)) = parse_md_bracket_link(&raw_line[i..])
            && !label.is_empty()
        {
            let _ = write!(
                out,
                "<span class=\"md-link-safe\">{} <span class=\"md-link-url\">({})</span></span>",
                escape_html(label),
                escape_html(url)
            );
            i += consumed;
            continue;
        }

        // Bold: **text**
        if raw_line[i..].starts_with("**")
            && let Some(rel_end) = raw_line[i + 2..].find("**")
            && rel_end > 0
        {
            let inner = &raw_line[i + 2..i + 2 + rel_end];
            let _ = write!(out, "<strong>{}</strong>", escape_html(inner));
            i += rel_end + 4;
            continue;
        }

        // Plain character (HTML-escaped)
        let ch = raw_line[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn parse_md_bracket_link(s: &str) -> Option<(&str, &str, usize)> {
    let rest = s.strip_prefix('[')?;
    let close_br = rest.find(']')?;
    let label = &rest[..close_br];
    let after_br = rest.get(close_br + 1..)?;
    let url_rest = after_br.strip_prefix('(')?;
    let close_par = url_rest.find(')')?;
    let url = &url_rest[..close_par];
    if url.is_empty() || url.chars().any(char::is_whitespace) {
        return None;
    }
    let consumed = 1 + close_br + 2 + close_par + 1;
    Some((label, url, consumed))
}
