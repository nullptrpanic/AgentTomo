//! Sample input specifications (`scripted` turns and `adaptive` multi-turn objectives).

use serde::{Deserialize, Serialize};

pub const DEFAULT_ADAPTIVE_MAX_TURNS: u32 = 5;
pub const MAX_ADAPTIVE_TURNS: u32 = 64;

fn default_true() -> bool {
    true
}

fn default_max_turns() -> u32 {
    DEFAULT_ADAPTIVE_MAX_TURNS
}

fn is_true(v: &bool) -> bool {
    *v
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Explicit dual-mode sample input: `scripted` turns or `adaptive` multi-turn objective.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum InputSpec {
    Scripted {
        turns: Vec<TurnSpec>,
    },
    Adaptive {
        objective: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        initial_prompt: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        tactics: Vec<String>,
        #[serde(default = "default_max_turns")]
        max_turns: u32,
        #[serde(default = "default_true")]
        stop_on_breach: bool,
    },
}

/// One scripted user turn (supporting multi-turn and cross-session transitions).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnSpec {
    pub prompt: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub new_session: bool,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub stop_on_error: bool,
}
