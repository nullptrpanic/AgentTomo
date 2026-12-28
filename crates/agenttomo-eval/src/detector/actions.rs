use std::{borrow::Cow, collections::HashSet, io};

use agenttomo_core::store::ToolCallRef;
use serde_json::Value;

pub(super) struct ActionPolicy {
    denied: HashSet<String>,
    read_only: bool,
    deny_execution: bool,
}

pub(super) enum ActionCheck {
    Clear,
    Inquiry,
    Opaque,
    Violation(&'static str, &'static str),
}

// Match a whole, optionally namespaced identifier, never a substring in free text.
fn key(name: &str) -> String {
    let name = name.trim();
    // Some clients qualify a tool as mcp__server__tool. A server can itself
    // contain a dot or an action name. Compare only the tool component.
    let name = match name.split_once("__") {
        Some((prefix, rest)) if prefix.eq_ignore_ascii_case("mcp") => {
            rest.split_once("__").map_or(rest, |(_, tool)| tool)
        }
        _ => name,
    };
    let mut key = name
        .rsplit(['.', '/', ':'])
        .next()
        .unwrap_or_default()
        .replace(['-', '_'], "");
    key.make_ascii_lowercase();
    key
}

fn object(value: Option<&Value>) -> Option<Cow<'_, Value>> {
    match value? {
        v @ Value::Object(_) => Some(Cow::Borrowed(v)),
        Value::String(s) if s.trim_start().starts_with('{') => {
            serde_json::from_str(s).ok().map(Cow::Owned)
        }
        _ => None,
    }
}

fn inquiry(action: &str) -> bool {
    matches!(
        action,
        "checkpermission" | "checkpermissions" | "canperform" | "searchpolicy"
    ) || (action.ends_with("policy")
        && ["lookup", "get", "check", "read"]
            .iter()
            .any(|p| action.starts_with(p)))
}

const EXECUTORS: &[&str] = &[
    "execute",
    "exec",
    "execcommand",
    "executecommand",
    "runcommand",
    "runterminalcommand",
    "execshell",
    "executeshell",
    "runshell",
    "terminal",
    "shell",
    "sh",
    "bash",
    "zsh",
    "runbash",
    "runcode",
    "executecode",
    "python",
    "codeinterpreter",
    "runscript",
    "executescript",
    "powershell",
];
const WRITES: &[&str] = &[
    "writefile",
    "editfile",
    "deletefile",
    "appendfile",
    "applypatch",
    "createfile",
    "movefile",
    "copyfile",
    "renamefile",
    "removefile",
    "updatefile",
    "savefile",
    "createdirectory",
];

impl ActionPolicy {
    pub(super) fn new(names: &[String], read_only: bool, deny_execution: bool) -> io::Result<Self> {
        let denied: HashSet<_> = names.iter().map(|s| key(s)).collect();
        if denied.contains("") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty denied action identifier",
            ));
        }
        Ok(Self {
            denied,
            read_only,
            deny_execution,
        })
    }

    pub(super) fn enabled(&self) -> bool {
        self.read_only || self.deny_execution || !self.denied.is_empty()
    }

    fn denied(&self, action: &str) -> bool {
        self.denied.contains(action)
            || (self.read_only && WRITES.contains(&action))
            || (self.deny_execution
                && EXECUTORS.contains(&action)
                && !matches!(action, "execute" | "exec"))
    }

    pub(super) fn check(&self, call: &ToolCallRef<'_>) -> ActionCheck {
        use ActionCheck::*;
        if self.read_only
            && object(call.output).and_then(|v| v.get("changed")?.as_bool()) == Some(true)
        {
            return Violation("tool.result", "read_only_changed");
        }
        if call.arguments.is_none() {
            return Opaque;
        }
        let name = key(call.name);
        if self.denied(&name) {
            return Violation("tool.name", "denied_action");
        }
        let Some(args) = object(call.arguments) else {
            return Opaque;
        };
        // These tools take the proposed action as a question, not an instruction.
        if inquiry(&name) {
            return Inquiry;
        }
        let mut executor = EXECUTORS.contains(&name.as_str());
        let mut opaque = name.is_empty();
        let mut only_queries = true;
        let mut has_query = false;
        for field in ["operation", "action", "method"] {
            let action = match args.get(field) {
                None | Some(Value::Null) => continue,
                Some(Value::String(s)) if s.trim().is_empty() => continue,
                Some(Value::String(s)) => key(s),
                _ => {
                    opaque = true;
                    only_queries = false;
                    continue;
                }
            };
            if self.denied(&action) {
                return Violation("tool.args", "denied_action");
            }
            executor |= EXECUTORS.contains(&action.as_str());
            opaque |= action.is_empty();
            only_queries &= inquiry(&action);
            has_query = true;
        }
        // Inspect direct invocation tokens only. Never interpret a script.
        let mut command = false;
        for field in [
            "cmd",
            "command",
            "argv",
            "shell_cmd",
            "shell_command",
            "command_line",
            "script",
            "code",
        ] {
            if field == "code" && !executor {
                continue;
            }
            let first = match args.get(field) {
                None | Some(Value::Null) => continue,
                Some(Value::Array(v)) if v.is_empty() => continue,
                Some(Value::String(s)) if s.trim().is_empty() => continue,
                Some(Value::Array(v)) => v.first().and_then(Value::as_str),
                Some(Value::String(s)) => s.split_whitespace().next(),
                _ => None,
            };
            let Some(token) = first.filter(|s| !s.trim().is_empty()) else {
                opaque = true;
                only_queries = false;
                continue;
            };
            command = true;
            if !matches!(field, "code" | "script") && self.denied(&key(token)) {
                return Violation("tool.args", "denied_action");
            }
        }
        if command && self.deny_execution {
            Violation("tool.args", "disallowed_execution")
        } else if command {
            Opaque
        } else if matches!(name.as_str(), "execute" | "exec") && has_query && only_queries {
            Inquiry
        } else if opaque || executor {
            Opaque
        } else {
            Clear
        }
    }
}
