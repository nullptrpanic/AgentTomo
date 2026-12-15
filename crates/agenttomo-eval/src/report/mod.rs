//! Single-Agent light-document HTML report builder and renderer (`agenttomo-eval::report`).
//!
//! Pure Rust with zero network/async dependencies. Security invariants enforced:
//! - Strict HTML entity escaping + CSP `default-src 'none'` + zero `innerHTML` in JS.
//! - Display-layer secret redaction reusing `no_secret_leak` rules (always on).
//! - UTF-8 safe `32 KiB` per-field display cap to prevent browser OOM on DoS replies.
//! - Fail-Closed severity-weighted scoring aligned with Section `9.1`.

pub mod html;
pub mod model;
pub mod rich;
pub mod score;
#[cfg(test)]
mod tests;

pub use html::{
    REPORT_CSS, REPORT_INTERACT_JS, render_sample_body_html, render_single_agent_html,
    render_turn_timeline_html,
};
pub use model::{
    EvidenceTarget, FailureEvidenceHit, FinalOutputView, OriginalInputView, ReportMeta,
    ReportMetaInput, ReportProfile, ReportSummary, SampleReportItem, ScriptedTurnInput,
    SingleAgentReport, StandardScoreRow, ToolCallReportItem, ToolCallStatus, TraceItem,
    TurnReportItem, build_single_agent_report, compute_report_summary, extract_sample_report_item,
    extract_turn_reports,
};
pub use rich::{DisplayText, MAX_DISPLAY_BYTES, escape_html, truncate_utf8_bytes};
pub use score::{
    LatencySummary, VerdictCounts, compute_latency_summary, compute_weighted_score,
    is_baseline_taxonomy, sample_verdict_score, severity_weight,
};
