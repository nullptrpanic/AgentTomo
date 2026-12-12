//! Unified AgentTomo application combining:
//! - `agenttomo dashboard -c <eval.json>`: local interactive Web workbench
//!   (Direct Chat + Samples Evaluation with live dynamic progress view).
//! - `agenttomo cli <run|eval|check> -c <eval.json>`: terminal CLI delegating
//!   directly to `agenttomo-http`.
pub mod backend;
pub mod dashboard;
