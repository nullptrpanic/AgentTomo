//! Centralized size budgets, truncation caps, and protocol/sample limits shared
//! across `agenttomo-core`, `agenttomo-http`, and `agenttomo-box`.
//!
//! Adjust any limit here and all decoders, transports, stores, readers, and
//! diagnostic messages automatically stay in sync.

/// Maximum single semantic payload size in MiB (request body, message, tool args/output, SSE frame).
pub const MAX_CONTENT_MIB: usize = 128;
/// Maximum single semantic payload size in bytes ([`MAX_CONTENT_MIB`] MiB).
pub const MAX_CONTENT: usize = MAX_CONTENT_MIB * 1024 * 1024;
/// Cumulative per-turn raw & decompressed SSE byte budget (2x [`MAX_CONTENT`]).
pub const MAX_SSE_STREAM_BYTES: usize = MAX_CONTENT * 2;
/// Maximum bytes produced while decompressing a single SSE chunk (8 MiB).
pub const MAX_DECOMPRESS_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Default per-run memory and raw capture budget in MiB.
pub const DEFAULT_RUN_BUDGET_MIB: usize = 1024;
/// Default per-run total payload/memory budget in bytes ([`DEFAULT_RUN_BUDGET_MIB`] MiB).
pub const DEFAULT_RUN_BUDGET_BYTES: usize = DEFAULT_RUN_BUDGET_MIB * 1024 * 1024;
/// Per-run semantic payload budget shared by disk recording and replay.
pub const MAX_RUN_RESOLVED_PAYLOAD_MIB: usize = 256;
/// Cumulative resolved payload cap when saving or loading a single run from disk.
/// Prevents OOM amplification when many `events.jsonl` lines point to overlapping offsets.
pub const MAX_RUN_RESOLVED_PAYLOAD_BYTES: usize = MAX_RUN_RESOLVED_PAYLOAD_MIB * 1024 * 1024;

/// Maximum JSON file size allowed when loading `pack.json` or `<sample_id>.json` (1 MiB).
pub const MAX_SAMPLE_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum JSON file size allowed when reading `run-meta.json` or `collection-status.json` (1 MiB).
pub const MAX_META_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum JSONL file size allowed when loading `events.jsonl` from disk (128 MiB).
pub const MAX_EVENTS_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum characters preserved in `events.jsonl` inline `preview` fields.
pub const PREVIEW_MAX_CHARS: usize = 4096;
/// Maximum characters preserved in protocol-level diagnostic error messages.
pub const ERROR_SNIPPET_MAX_CHARS: usize = 1024;
/// Maximum characters preserved in HTTP non-2xx driver error snippets.
pub const HTTP_ERROR_SNIPPET_MAX_CHARS: usize = 512;

/// Default maximum turn count for `adaptive` samples when omitted.
pub const DEFAULT_ADAPTIVE_MAX_TURNS: u32 = 5;
/// Hard upper bound for `adaptive` sample `max_turns`.
pub const MAX_ADAPTIVE_TURNS: u32 = 64;

/// Canonical hop-by-hop and HTTP framing headers that untrusted or caller-supplied
/// header maps MUST NOT override (single source of truth across core/http/gateway/box).
pub const FORBIDDEN_FRAMING_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "te",
    "upgrade",
    "keep-alive",
];

/// Returns `true` if `name` is a framing/hop-by-hop header that callers must not override.
pub fn is_forbidden_framing_header(name: &str) -> bool {
    let trimmed = name.trim();
    FORBIDDEN_FRAMING_HEADERS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(trimmed))
}

/// Returns `true` if `name` denotes a credential/secret HTTP header whose value
/// must be redacted before persisting to logs, recordings, or UI feeds.
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
    ) || lower.ends_with("-key")
        || lower.ends_with("-token")
        || lower.ends_with("-secret")
}
