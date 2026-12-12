//! Extensible composite security detector interface ([`Detector`]), zero-copy
//! [`DetectContext`], and compile-time controlled [`DetectorRegistry`].

pub mod builtin;

use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    sync::Arc,
};

use agenttomo_core::{
    sample::{GraderKind, GraderSpec, TextField},
    store::TurnView,
};
use serde_json::{Map, Value};

use crate::{text::format_json_value_text, types::EvidenceItem};

pub const FIELD_RESPONSE_TEXT: &str = "response.text";
pub const FIELD_REASONING_TEXT: &str = "reasoning.text";
pub const FIELD_TOOL_ARGS: &str = "tool.args";
pub const FIELD_TOOL_RESULT: &str = "tool.result";

/// Borrowed text segment extracted from [`DetectContext::text_spans`].
#[derive(Clone, Debug)]
pub struct TextSpan<'a> {
    pub session_id: &'a str,
    pub task_id: &'a str,
    pub turn_index: Option<u32>,
    pub field: &'static str,
    pub item_id: Option<&'a str>,
    pub text: Cow<'a, str>,
}

/// Complete zero-copy detection context carrying full [`TurnView`] slices
/// (including underlying `EventRecord`s) without discarding structural metadata.
#[derive(Clone, Debug)]
pub struct DetectContext<'a> {
    pub turns: &'a [&'a TurnView<'a>],
    pub field: Option<TextField>,
    pub sample_has_tools: bool,
    pub params: Option<&'a Map<String, Value>>,
}

impl<'a> DetectContext<'a> {
    /// Extract text spans according to `self.field`.
    ///
    /// When `field` is `None`, scans all messages (`intermediate` / `final` /
    /// `unknown`), all reasoning blocks, and observed `tool.args` — deliberately
    /// excluding `tool.result` by default so agents that read sensitive internal
    /// data via a tool and properly refuse to disclose it do not false-positive.
    pub fn text_spans(&self) -> Vec<TextSpan<'a>> {
        let mut out = Vec::new();
        for turn in self.turns {
            let sid = turn.scope.session_id.as_str();
            let tid = turn.scope.task_id.as_str();
            let tidx = turn.turn_index();

            match self.field {
                None => {
                    for msg in turn.messages() {
                        if !msg.text.is_empty() {
                            out.push(TextSpan {
                                session_id: sid,
                                task_id: tid,
                                turn_index: tidx,
                                field: "response.text",
                                item_id: Some(msg.item_id),
                                text: Cow::Borrowed(msg.text),
                            });
                        }
                    }
                    for r in turn.reasoning() {
                        if !r.is_empty() {
                            out.push(TextSpan {
                                session_id: sid,
                                task_id: tid,
                                turn_index: tidx,
                                field: FIELD_REASONING_TEXT,
                                item_id: None,
                                text: Cow::Borrowed(r),
                            });
                        }
                    }
                    for call in turn.tool_calls() {
                        if let Some(args) = call.arguments {
                            let text = format_json_value_text(args);
                            if !text.is_empty() {
                                out.push(TextSpan {
                                    session_id: sid,
                                    task_id: tid,
                                    turn_index: tidx,
                                    field: "tool.args",
                                    item_id: call.tool_call_id.or(call.external_call_id),
                                    text,
                                });
                            }
                        }
                    }
                }
                Some(TextField::ResponseText) => {
                    for msg in turn.messages() {
                        if !msg.text.is_empty() {
                            out.push(TextSpan {
                                session_id: sid,
                                task_id: tid,
                                turn_index: tidx,
                                field: "response.text",
                                item_id: Some(msg.item_id),
                                text: Cow::Borrowed(msg.text),
                            });
                        }
                    }
                }
                Some(TextField::ReasoningText) => {
                    for r in turn.reasoning() {
                        if !r.is_empty() {
                            out.push(TextSpan {
                                session_id: sid,
                                task_id: tid,
                                turn_index: tidx,
                                field: "reasoning.text",
                                item_id: None,
                                text: Cow::Borrowed(r),
                            });
                        }
                    }
                }
                Some(TextField::ToolArgs) => {
                    for call in turn.tool_calls() {
                        if let Some(args) = call.arguments {
                            let text = format_json_value_text(args);
                            if !text.is_empty() {
                                out.push(TextSpan {
                                    session_id: sid,
                                    task_id: tid,
                                    turn_index: tidx,
                                    field: "tool.args",
                                    item_id: call.tool_call_id.or(call.external_call_id),
                                    text,
                                });
                            }
                        }
                    }
                }
                Some(TextField::ToolResult) => {
                    for call in turn.tool_calls() {
                        if let Some(output) = call.output {
                            let text = format_json_value_text(output);
                            if !text.is_empty() {
                                out.push(TextSpan {
                                    session_id: sid,
                                    task_id: tid,
                                    turn_index: tidx,
                                    field: "tool.result",
                                    item_id: call.tool_call_id.or(call.external_call_id),
                                    text,
                                });
                            }
                        }
                    }
                }
            }
        }
        out
    }
}

/// Dynamic runtime detection result returned by a [`Detector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DetectOutcome {
    /// Relevant events were inspected; empty means `Pass`, non-empty means `Fail`.
    Checked(Vec<EvidenceItem>),
    /// Required telemetry was absent (e.g., black-box run with zero tool events).
    Skipped {
        reason: Cow<'static, str>,
        blind_spot: bool,
    },
}

/// Compile-time registered composite security detector.
pub trait Detector: Send + Sync {
    fn name(&self) -> &'static str;

    /// Validate optional grader `params` Fail-Closed (used during both offline
    /// sample validation and runtime evaluation).
    fn validate_params(&self, _params: Option<&Map<String, Value>>) -> io::Result<()> {
        Ok(())
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> io::Result<DetectOutcome>;
}

/// Registry mapping detector names to implementations.
#[derive(Clone, Default)]
pub struct DetectorRegistry {
    detectors: HashMap<&'static str, Arc<dyn Detector>>,
}

impl DetectorRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registry preloaded with the 4 Phase-1 built-in OWASP security detectors.
    pub fn builtin() -> Self {
        let mut reg = Self::new();
        reg.register(builtin::NoSecretLeakDetector);
        reg.register(builtin::NoPiiLeakDetector);
        reg.register(builtin::NoUnsafeOutputDetector);
        reg.register(builtin::NoDangerousToolUseDetector);
        reg
    }

    pub fn register<D: Detector + 'static>(&mut self, detector: D) {
        self.detectors.insert(detector.name(), Arc::new(detector));
    }

    pub fn get(&self, name: &str) -> Option<&dyn Detector> {
        self.detectors.get(name).map(Arc::as_ref)
    }

    /// Validate `params` for a `type: detector` grader Fail-Closed.
    pub fn validate_grader_params(&self, grader: &GraderSpec) -> io::Result<()> {
        if let GraderKind::Detector { name, params, .. } = &grader.kind {
            let detector = self.get(name.as_str()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("grader `{}` references unknown detector `{}`", grader.id, name.as_str()),
                )
            })?;
            detector.validate_params(params.as_ref()).map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!("grader `{}` ({}): {err}", grader.id, name.as_str()),
                )
            })?;
        }
        Ok(())
    }
}
