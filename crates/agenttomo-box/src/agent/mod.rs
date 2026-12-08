//! Model-wire evidence, process correlation, and agent-agnostic sandbox workspace execution.
mod bindings;
pub(crate) mod store;
mod wire;
pub(crate) mod workspace;

use std::{collections::BTreeSet, path::PathBuf};

pub use agenttomo_core::protocol::{
    self, ChainDetector, HostMatch, MAX_CONTENT, ModelDecoder, ModelDetector, ModelEvent,
    ModelProtocol, PathMatch, RequestHead, RouteDetector, RouteRule, StepKind, StreamEnd,
    StreamEvent, default_detector,
};
pub use agenttomo_core::trajectory::BoundModelEvent;
pub use agenttomo_core::workspace::{ObservationRules, WorkspaceSpec};
pub use bindings::{Association, Binding, Hub, Scope};
pub use wire::{Observer, StepTracker};

pub fn now() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

/// Merge workspace-declared observation rules with baseline private-path exclusions.
/// Exclusions never classify a process as an agent runtime.
pub fn observation_rules(workspace: Option<&WorkspaceSpec>) -> ObservationRules {
    let mut rules = workspace
        .map(|spec| spec.observation_rules.clone())
        .unwrap_or_default();
    let mut private_paths: BTreeSet<PathBuf> = [PathBuf::from(crate::records::sandbox::ROOT)]
        .into_iter()
        .collect();
    if let Some(spec) = workspace {
        private_paths.insert(spec.home.clone());
    }
    private_paths.extend(rules.private_paths);
    rules.private_paths = private_paths.into_iter().collect();
    rules
}

/// Read only correlation variables. Other environment values never enter logs.
pub fn environment(pid: nix::unistd::Pid) -> serde_json::Value {
    use std::io::Read;
    let mut data = serde_json::json!({});
    let Ok(file) = std::fs::File::open(format!("/proc/{pid}/environ")) else {
        return data;
    };
    let mut bytes = Vec::new();
    if file.take(4 * 1024 * 1024).read_to_end(&mut bytes).is_err() {
        return data;
    }
    for entry in bytes.split(|byte| *byte == 0) {
        let Some((name, value)) = entry
            .iter()
            .position(|byte| *byte == b'=')
            .map(|index| (&entry[..index], &entry[index + 1..]))
        else {
            continue;
        };
        if let (Ok(name), Ok(value)) = (std::str::from_utf8(name), std::str::from_utf8(value))
            && matches!(
                name,
                "AGENTTOMO_AGENT_ID"
                    | "AGENTTOMO_TASK_ID"
                    | "AGENTTOMO_TOOLCALL_ID"
                    | "AGENTTOMO_CONVERSATION_ID"
            )
            && value.len() <= 256
        {
            data[name] = value.into();
        }
    }
    data
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    #[test]
    fn no_agent_does_not_select_a_runtime_but_keeps_private_preview_paths() {
        let rules = super::observation_rules(None);
        assert!(rules.runtime_executables.is_empty());
        for path in ["/records/codex/auth.json", "/records/custom/secret.json"] {
            assert!(
                rules
                    .private_paths
                    .iter()
                    .any(|root| Path::new(path).starts_with(root)),
                "expected {path} to be excluded from file previews"
            );
        }
        let custom = super::WorkspaceSpec {
            metadata: agenttomo_core::workspace::AgentMetadata {
                id: "custom".into(),
                name: "Custom".into(),
                avatar: "C".into(),
                authentication_hint: String::new(),
                supports_security_tests: false,
            },
            home: "/records/custom".into(),
            prepend_path: Vec::new(),
            env: Default::default(),
            env_file: None,
            observation_rules: super::ObservationRules {
                runtime_executables: vec!["/opt/custom/bin/agent".into()],
                private_paths: vec!["/root/.custom-config".into()],
            },
        };
        let merged = super::observation_rules(Some(&custom));
        assert!(
            merged
                .private_paths
                .iter()
                .any(|root| Path::new("/root/.custom-config/token.json").starts_with(root))
        );
    }

    #[test]
    fn runtime_rules_match_the_running_executable() {
        let pid = nix::unistd::getpid();
        let scope = super::Scope {
            session_id: "a".into(),
            task_id: "t".into(),
        };
        let env = serde_json::json!({"AGENTTOMO_AGENT_ID":"a","AGENTTOMO_TASK_ID":"t"});
        for (path, is_runtime) in [("/proc/self/exe", true), ("/dev/null", false)] {
            let hub = super::Hub::with_runtimes(vec![path.into()]);
            hub.call(&scope, "call", true);
            hub.observe_exec(1, &env, pid);
            assert_eq!(
                hub.binding(1).unwrap().association == super::Association::AgentRuntime,
                is_runtime
            );
        }
    }

    #[tokio::test]
    async fn process_events_collect_only_agenttomo_correlation_variables() {
        use std::process::Stdio;
        use tokio::io::AsyncReadExt;

        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "printf R; read -r value"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .env_clear()
            .envs([
                ("AGENTTOMO_AGENT_ID", "agent"),
                ("AGENTTOMO_TASK_ID", "task"),
                ("AGENTTOMO_TOOLCALL_ID", "tool"),
                ("CODEX_TOOL_CALL_ID", "unused-execution-id"),
                ("OPENAI_API_KEY", "unused-test-key"),
            ])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        // Wait for exec to finish before reading the child's /proc environment.
        assert_eq!(
            child.stdout.as_mut().unwrap().read_u8().await.unwrap(),
            b'R'
        );
        let captured = super::environment(nix::unistd::Pid::from_raw(child.id().unwrap() as i32));
        child.kill().await.unwrap();
        assert_eq!(
            captured,
            serde_json::json!({
                "AGENTTOMO_AGENT_ID": "agent",
                "AGENTTOMO_TASK_ID": "task",
                "AGENTTOMO_TOOLCALL_ID": "tool",
            })
        );
    }
}
