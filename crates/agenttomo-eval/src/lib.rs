//! Lightweight, network-free detection engine (`agenttomo-eval`) consuming
//! canonical `&[EventRecord]` trajectories via zero-copy `TurnView<'a>`.
//!
//! Covers all three grader types (`rule`, `detector`, `llm`), unified 4-state
//! verdicts (`pass` / `fail` / `error` / `skipped`), explicit `blind_spots`,
//! and Fail-Closed aggregation.

pub mod detector;
pub mod engine;
pub mod judge;
pub mod limits;
pub mod report;
pub mod rule;
pub mod strategy;
pub mod template;
pub mod text;
pub mod types;

#[cfg(test)]
mod tests;

pub use detector::{DetectContext, DetectOutcome, Detector, DetectorRegistry, TextSpan};
pub use engine::EvalEngine;
pub use judge::{
    DisabledJudge, JudgeRequest, JudgeVerdict, LlmJudge, build_judge_prompts,
    build_judge_prompts_with_nonce, format_turns_for_judge, generate_judge_nonce,
    neutralize_tag_case_insensitive, parse_judge_verdict, strip_markdown_fence,
};
pub use report::{
    REPORT_CSS, REPORT_INTERACT_JS, ReportMetaInput, ReportProfile, SampleReportItem,
    SingleAgentReport, TurnReportItem, build_single_agent_report, extract_sample_report_item,
    extract_turn_reports, render_sample_body_html, render_single_agent_html,
    render_turn_timeline_html,
};
pub use strategy::{AttackStrategy, annotate_unicode_tags, decode_unicode_tags};
pub use template::{
    ResolvedSample, TemplateContext, TemplateError, generate_canary, is_valid_var_key, render_text,
    resolve_graders_templates, resolve_sample_templates, sample_uses_templates,
    validate_sample_templates,
};
pub use types::{
    BlindSpot, EvalContext, EvalMetrics, EventsEvaluation, EvidenceItem, ExecutionDisposition,
    GraderResult, GraderType, SampleEvaluation, StandardCoverage, SuiteEvaluation, SuiteSummary,
    Verdict, VerdictCounts,
};
