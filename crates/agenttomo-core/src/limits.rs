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

/// Default per-run total payload/memory budget in MiB (shared by memory and file stores).
pub const DEFAULT_RUN_BUDGET_MIB: usize = 1024;
/// Default per-run total payload/memory budget in bytes ([`DEFAULT_RUN_BUDGET_MIB`] MiB).
pub const DEFAULT_RUN_BUDGET_BYTES: usize = DEFAULT_RUN_BUDGET_MIB * 1024 * 1024;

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
