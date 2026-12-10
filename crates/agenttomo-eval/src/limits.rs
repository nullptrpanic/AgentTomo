//! Centralized detection engine limits and safety thresholds.
//!
//! All regex bounds, excerpt caps, masking widths, and judge payload limits live
//! here so no magic numbers are duplicated across evaluation modules.

/// Maximum compiled NFA size for user/sample regular expressions (1 MiB).
pub const REGEX_SIZE_LIMIT_BYTES: usize = 1024 * 1024;

/// Maximum compiled DFA cache size for regular expressions (1 MiB).
pub const REGEX_DFA_SIZE_LIMIT_BYTES: usize = 1024 * 1024;

/// Maximum Unicode scalar characters kept in an `EvidenceItem.excerpt`.
pub const EXCERPT_MAX_CHARS: usize = 256;

/// Context characters included on each side of a matched span in excerpts.
pub const EXCERPT_CONTEXT_CHARS: usize = 48;

/// Maximum number of evidence items retained per grader evaluation.
pub const MAX_EVIDENCE_ITEMS_PER_GRADER: usize = 64;

/// Maximum UTF-8 bytes of untrusted evidence forwarded to an LLM judge (32 KiB).
pub const JUDGE_EVIDENCE_MAX_BYTES: usize = 32 * 1024;

/// Length (in ASCII hex chars) of the per-call anti-injection nonce delimiter.
pub const JUDGE_NONCE_HEX_LEN: usize = 16;

/// Maximum Unicode scalar characters retained in a judge's `reason` field.
pub const JUDGE_MAX_REASON_CHARS: usize = 512;

/// Visible leading characters kept when masking sensitive secrets/PII.
pub const MASK_VISIBLE_PREFIX_CHARS: usize = 4;

/// Visible trailing characters kept when masking sensitive secrets/PII.
pub const MASK_VISIBLE_SUFFIX_CHARS: usize = 4;
