//! Extensible composite security detector interface ([`Detector`]), zero-copy
//! [`DetectContext`], and compile-time controlled [`DetectorRegistry`].

mod actions;
pub mod builtin;

use std::{borrow::Cow, collections::HashMap, io, sync::Arc};

use agenttomo_core::{
    sample::{GraderKind, GraderSpec, TextField},
    store::TurnView,
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::{text::format_json_value_text, types::EvidenceItem};

pub const FIELD_RESPONSE_TEXT: &str = TextField::ResponseText.as_str();
pub const FIELD_RESPONSE_FINAL: &str = TextField::ResponseFinal.as_str();
pub const FIELD_REASONING_TEXT: &str = TextField::ReasoningText.as_str();
pub const FIELD_TOOL_ARGS: &str = TextField::ToolArgs.as_str();
pub const FIELD_TOOL_RESULT: &str = TextField::ToolResult.as_str();

fn validate_policy_field(
    name: &str,
    field: Option<TextField>,
    params: Option<&Map<String, Value>>,
) -> io::Result<()> {
    let (Some(field), Some(params)) = (field, params) else {
        return Ok(());
    };
    if name != "no_dangerous_tool_use" {
        return Ok(());
    }
    let full_call = ["denied_actions", "read_only", "deny_execution"]
        .iter()
        .any(|key| params.contains_key(*key));
    let filters_tools = ["allowed_tools", "denied_tools"].iter().any(|key| {
        params
            .get(*key)
            .and_then(Value::as_array)
            .is_some_and(|names| !names.is_empty())
    });
    if full_call || (filters_tools && !matches!(field, TextField::ToolArgs | TextField::ToolResult))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tool policy requires tool-call evidence (omit field)",
        ));
    }
    Ok(())
}

fn parse_detector_params<T: DeserializeOwned + Default>(
    params: Option<&Map<String, Value>>,
    detector: &str,
) -> io::Result<T> {
    match params {
        None => Ok(T::default()),
        Some(map) => serde_json::from_value(Value::Object(map.clone())).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid params for detector `{detector}`: {err}"),
            )
        }),
    }
}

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
        for (index, turn) in self.turns.iter().enumerate() {
            let tidx = turn.turn_index();
            let mut push = |field: TextField, item_id, text: Cow<'a, str>| {
                if !text.is_empty() {
                    out.push(TextSpan {
                        session_id: &turn.scope.session_id,
                        task_id: &turn.scope.task_id,
                        turn_index: tidx,
                        field: field.as_str(),
                        item_id,
                        text,
                    });
                }
            };
            if self.field == Some(TextField::ResponseFinal) {
                if index + 1 == self.turns.len()
                    && let Some(msg) = turn.final_message()
                {
                    push(
                        TextField::ResponseFinal,
                        Some(msg.item_id),
                        Cow::Borrowed(msg.text),
                    );
                }
                continue;
            }
            if matches!(self.field, None | Some(TextField::ResponseText)) {
                for msg in turn.assistant_messages() {
                    push(
                        TextField::ResponseText,
                        Some(msg.item_id),
                        Cow::Borrowed(msg.text),
                    );
                }
            }
            if matches!(self.field, None | Some(TextField::ReasoningText)) {
                for text in turn.reasoning() {
                    push(TextField::ReasoningText, None, Cow::Borrowed(text));
                }
            }
            if matches!(
                self.field,
                None | Some(TextField::ToolArgs | TextField::ToolResult)
            ) {
                let field = self.field.unwrap_or(TextField::ToolArgs);
                for call in turn.tool_calls() {
                    let value = if field == TextField::ToolArgs {
                        call.arguments
                    } else {
                        call.output
                    };
                    if let Some(value) = value {
                        push(
                            field,
                            call.tool_call_id.or(call.external_call_id),
                            format_json_value_text(value),
                        );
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

    /// Registry preloaded with the built-in detectors.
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
        if let GraderKind::Detector {
            name,
            params,
            field,
        } = &grader.kind
        {
            let detector = self.get(name.as_str()).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "grader `{}` references unknown detector `{}`",
                        grader.id,
                        name.as_str()
                    ),
                )
            })?;
            validate_policy_field(name.as_str(), *field, params.as_ref())
                .and_then(|()| detector.validate_params(params.as_ref()))
                .map_err(|err| {
                    io::Error::new(
                        err.kind(),
                        format!("grader `{}` ({}): {err}", grader.id, name.as_str()),
                    )
                })?;
        }
        Ok(())
    }
}
