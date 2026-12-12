//! Pure agent-agnostic sandbox specification and host↔sandbox workspace RPC contract.
//!
//! Host-side adapters (`agenttomo-playground::agents` or downstream custom crates) and control
//! planes (`agenttomo-playground`) drive generic OS primitives inside `agenttomo-box`
//! without compiling any vendor-specific agent protocol or security sample logic
//! into the sandbox binary.

use std::{
    collections::BTreeMap,
    io,
    path::{Component, Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::trajectory::{Scope, TaskStatus};

/// Compact base64 serde helper for binary IPC byte vectors (`1.33x` overhead vs
/// `4x` for JSON integer arrays), accepting legacy integer arrays on deserialize.
pub mod serde_base64 {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct BytesVisitor;
        impl<'de> de::Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("base64 string or byte array")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                STANDARD.decode(v).map_err(E::custom)
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_any(BytesVisitor)
    }

    pub mod opt {
        use super::*;
        use serde::Deserialize;

        pub fn serialize<S: Serializer>(
            bytes: &Option<Vec<u8>>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match bytes {
                Some(b) => super::serialize(b, serializer),
                None => serializer.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Vec<u8>>, D::Error> {
            #[derive(Deserialize)]
            #[serde(transparent)]
            struct Helper(#[serde(with = "super")] Vec<u8>);
            Option::<Helper>::deserialize(deserializer).map(|o| o.map(|h| h.0))
        }
    }
}

/// Display and capability metadata exposed to control planes (such as Playground UI).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentMetadata {
    pub id: String,
    pub name: String,
    pub avatar: String,
    pub authentication_hint: String,
    pub supports_security_tests: bool,
}

/// Collector-side observation rules: executable paths treated as agent runtime
/// hosts, and private directories/files excluded from file-content previews.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ObservationRules {
    #[serde(default)]
    pub runtime_executables: Vec<String>,
    #[serde(default)]
    pub private_paths: Vec<PathBuf>,
}

/// Declarative sandbox environment emitted by a host `AgentAdapter`.
///
/// Contains only environment setup and collector observation rules—no agent
/// framework turn protocols or CLI output parsers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceSpec {
    pub metadata: AgentMetadata,
    /// Private writable directory directly beneath `/records/<name>`.
    pub home: PathBuf,
    /// Directories prepended to `PATH` for both the interactive terminal and spawned agent processes.
    #[serde(default)]
    pub prepend_path: Vec<PathBuf>,
    /// Environment variables applied to both the interactive terminal and spawned agent processes.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional JSON filename under `home` containing `Vec<(String, String)>` extra
    /// environment variables (e.g., sanitized placeholder credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_file: Option<String>,
    /// Collector-side runtime classification and private preview exclusions.
    #[serde(default)]
    pub observation_rules: ObservationRules,
}

impl WorkspaceSpec {
    /// Validate that all sandbox paths stay strictly inside the disposable `/records` root.
    pub fn validate(&self, records_root: &Path) -> io::Result<()> {
        validate_home(&self.home, records_root)?;
        if let Some(env_file) = &self.env_file {
            validate_filename(env_file)?;
        }
        Ok(())
    }
}

/// Generic file-mutation watch armed on the collector during a task.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileWatchSpec {
    pub path: PathBuf,
    pub marker: String,
    /// Optional JSON field name to match `marker` against (when `None`, checks raw UTF-8 substring).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_field: Option<String>,
}

/// Generic host → sandbox control requests routed through the collector to `__workspace`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WorkspaceRequest {
    /// Arm collector task tracking (and optional generic file-mutation watch) for a turn.
    BeginTask {
        scope: Scope,
        #[serde(default)]
        reusable_runtime: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_watch: Option<FileWatchSpec>,
    },
    /// Record `agent.task.started` once the agent turn has actually begun.
    MarkTaskStarted {
        scope: Scope,
        prompt: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context_reset: Option<bool>,
    },
    /// Emit a live `agent.task.diagnostic` notice for the active task.
    TaskDiagnostic { scope: Scope, error: String },
    /// Reject a task that failed before starting (clears collector binding & watch).
    RejectTask {
        scope: Scope,
        error: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context_reset: Option<bool>,
    },
    /// Finish an armed file-mutation watch and return collected evidence without ending the task yet.
    FinishFileWatch { scope: Scope },
    /// Complete a task, disarm collector tracking, and return any remaining armed file-watch evidence.
    FinishTask {
        scope: Scope,
        status: TaskStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context_reset: Option<bool>,
    },
    /// Immediately cancel the active task (collector kills ptrace-tracked PIDs; workspace kills child groups).
    CancelTask {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<Scope>,
    },
    /// Record a host-supplied structured observation event (e.g., `security.sample.*`) into the session journal.
    EmitEvent {
        scope: Scope,
        kind: String,
        data: Value,
    },
    /// Spawn a traced child process directly under `__workspace`.
    SpawnProcess {
        handle_id: u64,
        scope: Scope,
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "serde_base64::opt")]
        stdin: Option<Vec<u8>>,
        #[serde(default)]
        capture_stdout: bool,
        #[serde(default)]
        capture_stderr: bool,
        /// Bind an ephemeral `127.0.0.1:0` port and replace `{loopback_port}` in `args`.
        #[serde(default)]
        reserve_loopback_port: bool,
        /// Arm extra seccomp syscalls for file-mutation watching on this child tree.
        #[serde(default)]
        observe_file_writes: bool,
        /// Set `AGENTTOMO_CONVERSATION_ID` to bind a reusable runtime across turns.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conversation_id_env: Option<String>,
    },
    /// Terminate a spawned child process group (`SIGKILL`).
    KillProcess { handle_id: u64 },
    /// Wait until the spawned process owns a `LISTEN` socket on its reserved loopback port.
    LoopbackWait {
        request_id: u64,
        handle_id: u64,
        timeout_ms: u64,
    },
    /// Send a raw HTTP/1.1 request to a child-owned loopback port (re-verifying socket ownership after connect).
    LoopbackHttp {
        request_id: u64,
        handle_id: u64,
        method: String,
        path: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default, with = "serde_base64")]
        body: Vec<u8>,
    },
    /// Abort an in-flight `LoopbackHttp` or `LoopbackWait` request.
    CancelLoopback { request_id: u64 },
    /// Create a workspace directory exclusively under `/home` and report whether `/home` is an OverlayFS mount.
    CreateDir {
        request_id: u64,
        path: PathBuf,
        #[serde(default)]
        subdirs: Vec<String>,
    },
    /// Write a new file exclusively (`O_CREAT | O_EXCL`, `0600`) under a `/home` workspace directory.
    WriteFile {
        request_id: u64,
        root: PathBuf,
        relative: String,
        #[serde(with = "serde_base64")]
        contents: Vec<u8>,
    },
    /// Read a regular file under `/home` without following symlinks (`O_NOFOLLOW`), bounded by `max_bytes`.
    ReadFile {
        request_id: u64,
        path: PathBuf,
        max_bytes: usize,
    },
}

/// Generic sandbox → host events routed from `__workspace` / `__collector` to the host controller.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WorkspaceEvent {
    TaskBegun {
        scope: Scope,
    },
    TaskBusy {
        scope: Scope,
        error: String,
    },
    TaskCancelled {
        scope: Scope,
    },
    FileWatchResult {
        scope: Scope,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        evidence: Option<Vec<Value>>,
    },
    TaskFinished {
        scope: Scope,
        status: TaskStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_watch_evidence: Option<Vec<Value>>,
    },
    ProcessStarted {
        handle_id: u64,
        pid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        loopback_port: Option<u16>,
    },
    ProcessStartFailed {
        handle_id: u64,
        error: String,
    },
    ProcessStdout {
        handle_id: u64,
        #[serde(with = "serde_base64")]
        bytes: Vec<u8>,
    },
    ProcessStderr {
        handle_id: u64,
        #[serde(with = "serde_base64")]
        bytes: Vec<u8>,
    },
    ProcessExited {
        handle_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    LoopbackReady {
        request_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    LoopbackHttpHead {
        request_id: u64,
        status: u16,
        headers: Vec<(String, String)>,
    },
    LoopbackHttpChunk {
        request_id: u64,
        #[serde(with = "serde_base64")]
        bytes: Vec<u8>,
    },
    LoopbackHttpEnd {
        request_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    DirCreated {
        request_id: u64,
        overlay: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    FileWritten {
        request_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    FileRead {
        request_id: u64,
        #[serde(default)]
        found: bool,
        #[serde(default, with = "serde_base64")]
        bytes: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/// Ensure an agent's sandbox home is a direct safe child of `records_root`
/// (e.g. `/records/codex`), never escaping `/records` or colliding with `/records/control`.
pub fn validate_home(home: &Path, records_root: &Path) -> io::Result<()> {
    let relative = home
        .strip_prefix(records_root)
        .map_err(|_| io::Error::other("agent home must reside under the records root"))?;
    let mut components = relative.components();
    let Some(Component::Normal(name)) = components.next() else {
        return Err(io::Error::other("agent home must name a single directory"));
    };
    if components.next().is_some() {
        return Err(io::Error::other(
            "agent home must be a direct child of the records root",
        ));
    }
    let name = name
        .to_str()
        .ok_or_else(|| io::Error::other("agent home name must be UTF-8"))?;
    if name.is_empty()
        || name == "control"
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(io::Error::other("invalid agent home directory name"));
    }
    Ok(())
}

/// Ensure a staged configuration filename is a single safe path segment without separators.
pub fn validate_filename(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(io::Error::other("invalid configuration filename"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_safe_sandbox_homes_and_rejects_escapes() {
        let root = Path::new("/records");
        assert!(validate_home(Path::new("/records/codex"), root).is_ok());
        assert!(validate_home(Path::new("/records/my_agent-1"), root).is_ok());
        assert!(validate_home(Path::new("/records/control"), root).is_err());
        assert!(validate_home(Path::new("/records/a/b"), root).is_err());
        assert!(validate_home(Path::new("/records/../etc"), root).is_err());
        assert!(validate_home(Path::new("/etc/codex"), root).is_err());
    }

    #[test]
    fn validates_single_segment_configuration_filenames() {
        assert!(validate_filename("config.toml").is_ok());
        assert!(validate_filename("agenttomo-environment.json").is_ok());
        assert!(validate_filename("").is_err());
        assert!(validate_filename("..").is_err());
        assert!(validate_filename("sub/file.toml").is_err());
        assert!(validate_filename("../auth.json").is_err());
    }

    #[test]
    fn workspace_spec_and_rpc_round_trip_through_json() {
        let spec = WorkspaceSpec {
            metadata: AgentMetadata {
                id: "custom".into(),
                name: "Custom Agent".into(),
                avatar: "CA".into(),
                authentication_hint: "Configure host credentials.".into(),
                supports_security_tests: true,
            },
            home: PathBuf::from("/records/custom"),
            prepend_path: vec![PathBuf::from("/opt/custom/bin")],
            env: [("CUSTOM_HOME".into(), "/records/custom".into())].into(),
            env_file: Some("agenttomo-environment.json".into()),
            observation_rules: ObservationRules {
                runtime_executables: vec!["/opt/custom/bin/custom".into()],
                private_paths: vec![PathBuf::from("/records/custom")],
            },
        };
        spec.validate(Path::new("/records")).unwrap();
        let json = serde_json::to_vec(&spec).unwrap();
        let decoded: WorkspaceSpec = serde_json::from_slice(&json).unwrap();
        assert_eq!(decoded, spec);

        let request = WorkspaceRequest::SpawnProcess {
            handle_id: 7,
            scope: Scope {
                session_id: "s".into(),
                task_id: "t".into(),
            },
            program: "/bin/echo".into(),
            args: vec!["hi".into()],
            env: BTreeMap::new(),
            stdin: Some(b"prompt".to_vec()),
            capture_stdout: true,
            capture_stderr: true,
            reserve_loopback_port: false,
            observe_file_writes: false,
            conversation_id_env: None,
        };
        let encoded = serde_json::to_vec(&request).unwrap();
        let _: WorkspaceRequest = serde_json::from_slice(&encoded).unwrap();

        // 64 KiB binary chunk encodes compactly (~88 KiB via base64 vs >256 KiB as JSON int array).
        let chunk = vec![0xABu8; 64 * 1024];
        let event = WorkspaceEvent::ProcessStdout {
            handle_id: 9,
            bytes: chunk.clone(),
        };
        let encoded_evt = serde_json::to_vec(&event).unwrap();
        assert!(
            encoded_evt.len() < 100 * 1024,
            "base64 IPC frame too large: {} bytes",
            encoded_evt.len()
        );
        let decoded_evt: WorkspaceEvent = serde_json::from_slice(&encoded_evt).unwrap();
        assert!(matches!(
            decoded_evt,
            WorkspaceEvent::ProcessStdout { handle_id: 9, bytes } if bytes == chunk
        ));

        // Legacy integer-array payloads remain accepted on deserialize.
        let legacy = br#"{"event":"process_stdout","handle_id":3,"bytes":[104,105]}"#;
        let legacy_evt: WorkspaceEvent = serde_json::from_slice(legacy).unwrap();
        assert!(matches!(
            legacy_evt,
            WorkspaceEvent::ProcessStdout { handle_id: 3, bytes } if bytes == b"hi"
        ));
    }
}
