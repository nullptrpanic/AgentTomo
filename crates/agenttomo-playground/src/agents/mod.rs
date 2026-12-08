//! Pluggable host-side agent adapters, turn-driver sessions, and runtime registry.
//!
//! Downstream crates can implement [`AgentAdapter`], [`Installation`], and
//! [`AgentSession`], register their adapter into a [`Registry`], and launch
//! Playground via [`crate::run_cli_with_registry`] without modifying any core crate
//! or recompiling `agenttomo-box`.

pub mod agentkit;
pub mod codex;

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::PathBuf,
    sync::Arc,
};

use agenttomo_core::{
    trajectory::{Scope, TaskStatus},
    workspace::{AgentMetadata, WorkspaceSpec},
};
use futures_util::future::BoxFuture;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;

use crate::{gateway::Policy, sandbox::SandboxClient};

pub use agentkit::AgentKit;
pub use codex::Codex;

/// Host-only per-agent entry from the Playground configuration file.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub name: String,
    pub path: Option<PathBuf>,
    pub apikey: Option<String>,
    pub endpoint: Option<String>,
}

/// Host preparation output for a single sandbox session.
///
/// Intentionally not serializable: `policy` holds host-only credential sources
/// that must never cross into the container.
pub struct Prepared {
    pub workspace: WorkspaceSpec,
    pub files: BTreeMap<String, String>,
    pub policy: Policy,
}

/// Input to one host-driven agent turn inside a sandbox.
#[derive(Clone, Debug)]
pub struct TurnRequest {
    pub scope: Scope,
    pub prompt: String,
    /// True for isolated runs (such as security tests) that must not reuse or reset chat state.
    pub isolated: bool,
    /// True when the collector armed file-write watching for this turn.
    pub observe_file_writes: bool,
}

/// Completion outcome of a started agent turn.
#[derive(Clone, Debug)]
pub struct TurnOutcome {
    pub status: TaskStatus,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    pub context_reset: Option<bool>,
}

/// Failure occurring before the turn could start (`agent.task.rejected`).
#[derive(Clone, Debug)]
pub struct TurnReject {
    pub error: String,
    pub context_reset: Option<bool>,
}

/// Per-sandbox host-side turn driver created by an [`Installation`].
///
/// All agent-specific CLI flags, stdout parsers, and HTTP/SSE turn protocols
/// live on the host behind this trait rather than inside `agenttomo-box`.
pub trait AgentSession: Send {
    /// Whether normal chat turns bind a long-lived process across turns (`ConversationRuntime`).
    fn reusable_runtime(&self) -> bool {
        false
    }

    /// Execute one turn against `sandbox`, respecting cancellation via `cancel`.
    ///
    /// Implementations must call [`SandboxClient::mark_task_started`] once the
    /// agent turn has started, or return `Err(TurnReject)` if startup failed first.
    fn run_turn<'a>(
        &'a mut self,
        sandbox: &'a SandboxClient,
        request: TurnRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Result<TurnOutcome, TurnReject>>;

    /// Clean up any lingering processes when the sandbox session ends.
    fn shutdown<'a>(&'a mut self, sandbox: &'a SandboxClient) -> BoxFuture<'a, ()> {
        let _ = sandbox;
        Box::pin(async {})
    }
}

/// Host-side plugin describing an external agent integration.
pub trait AgentAdapter: Send + Sync {
    /// Display and capability metadata shown in control planes (e.g. Playground UI).
    fn metadata(&self) -> AgentMetadata;

    /// Locate and validate a host installation, optionally guided by `config`.
    fn discover(&self, config: Option<&AgentConfig>) -> io::Result<Arc<dyn Installation>>;
}

/// A discovered, ready-to-launch host agent installation.
pub trait Installation: Send + Sync {
    /// Metadata for this agent installation.
    fn metadata(&self) -> AgentMetadata;

    /// Read-only host-to-container bind mounts `(host_path, container_path)`.
    fn mounts(&self) -> io::Result<Vec<(PathBuf, String)>>;

    /// Prepare sanitized sandbox files, declarative [`WorkspaceSpec`], and host
    /// credential injection [`Policy`] for a fresh sandbox session.
    fn snapshot(&self) -> BoxFuture<'_, io::Result<Prepared>>;

    /// Create a fresh host-side turn driver for one sandbox session.
    fn create_session(&self) -> Box<dyn AgentSession>;
}

/// Extensible runtime registry of [`AgentAdapter`] implementations.
#[derive(Clone, Default)]
pub struct Registry {
    adapters: Vec<Arc<dyn AgentAdapter>>,
}

impl Registry {
    /// Create an empty registry with no adapters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a registry pre-populated with the built-in adapters (`Codex`, `AgentKit`).
    pub fn builtin() -> Self {
        Self::new().with(Codex).with(AgentKit)
    }

    /// Register an adapter, replacing any existing adapter with the same metadata `id`.
    pub fn register<A: AgentAdapter + 'static>(&mut self, adapter: A) -> &mut Self {
        self.register_arc(Arc::new(adapter))
    }

    /// Register an already-boxed `Arc<dyn AgentAdapter>`, replacing any duplicate `id`.
    pub fn register_arc(&mut self, adapter: Arc<dyn AgentAdapter>) -> &mut Self {
        let id = adapter.metadata().id;
        if let Some(slot) = self
            .adapters
            .iter_mut()
            .find(|existing| existing.metadata().id == id)
        {
            *slot = adapter;
        } else {
            self.adapters.push(adapter);
        }
        self
    }

    /// Builder-style helper to register an adapter and return `self`.
    pub fn with<A: AgentAdapter + 'static>(mut self, adapter: A) -> Self {
        self.register(adapter);
        self
    }

    /// Return all registered adapters in registration order.
    pub fn adapters(&self) -> &[Arc<dyn AgentAdapter>] {
        &self.adapters
    }

    /// Look up a registered adapter by its metadata `id`.
    pub fn get(&self, id: &str) -> Option<&Arc<dyn AgentAdapter>> {
        self.adapters
            .iter()
            .find(|adapter| adapter.metadata().id == id)
    }

    /// Discover installed agents either automatically (`None`) or from an explicit
    /// configuration list (`Some(entries)`).
    pub fn discover(&self, config: Option<&[AgentConfig]>) -> io::Result<Vec<Arc<dyn Installation>>> {
        let Some(entries) = config else {
            return Ok(self
                .adapters
                .iter()
                .filter_map(|adapter| adapter.discover(None).ok())
                .collect());
        };
        let mut seen = BTreeSet::new();
        entries
            .iter()
            .map(|entry| {
                let adapter = self
                    .get(&entry.name)
                    .ok_or_else(|| io::Error::other(format!("unsupported agent adapter: {}", entry.name)))?;
                let id = adapter.metadata().id;
                if !seen.insert(id.clone()) {
                    return Err(io::Error::other(format!(
                        "duplicate agent in configuration: {id}"
                    )));
                }
                adapter
                    .discover(Some(entry))
                    .map_err(|error| io::Error::other(format!("{id}: {error}")))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenttomo_core::workspace::ObservationRules;

    struct CustomAgent;
    struct CustomInstall;
    struct CustomSession;

    fn custom_metadata() -> AgentMetadata {
        AgentMetadata {
            id: "custom-agent".into(),
            name: "Custom Agent".into(),
            avatar: "CA".into(),
            authentication_hint: "Set CUSTOM_API_KEY on the host.".into(),
            supports_security_tests: false,
        }
    }

    impl AgentSession for CustomSession {
        fn run_turn<'a>(
            &'a mut self,
            _sandbox: &'a SandboxClient,
            _request: TurnRequest,
            _cancel: CancellationToken,
        ) -> BoxFuture<'a, Result<TurnOutcome, TurnReject>> {
            Box::pin(async {
                Ok(TurnOutcome {
                    status: TaskStatus::Completed,
                    exit_code: Some(0),
                    error: None,
                    context_reset: None,
                })
            })
        }
    }

    impl AgentAdapter for CustomAgent {
        fn metadata(&self) -> AgentMetadata {
            custom_metadata()
        }

        fn discover(&self, _config: Option<&AgentConfig>) -> io::Result<Arc<dyn Installation>> {
            Ok(Arc::new(CustomInstall))
        }
    }

    impl Installation for CustomInstall {
        fn metadata(&self) -> AgentMetadata {
            custom_metadata()
        }

        fn mounts(&self) -> io::Result<Vec<(PathBuf, String)>> {
            Ok(Vec::new())
        }

        fn snapshot(&self) -> BoxFuture<'_, io::Result<Prepared>> {
            Box::pin(async {
                Ok(Prepared {
                    workspace: WorkspaceSpec {
                        metadata: custom_metadata(),
                        home: PathBuf::from("/records/custom-agent"),
                        prepend_path: Vec::new(),
                        env: BTreeMap::new(),
                        env_file: None,
                        observation_rules: ObservationRules {
                            runtime_executables: vec!["/opt/custom/bin/agent".into()],
                            private_paths: vec![PathBuf::from("/records/custom-agent")],
                        },
                    },
                    files: BTreeMap::new(),
                    policy: Policy::new(Vec::new()),
                })
            })
        }

        fn create_session(&self) -> Box<dyn AgentSession> {
            Box::new(CustomSession)
        }
    }

    #[tokio::test]
    async fn external_agent_registers_and_discovers_without_modifying_core() {
        let registry = Registry::new().with(CustomAgent);
        assert!(registry.get("codex").is_none());
        assert_eq!(registry.get("custom-agent").unwrap().metadata().name, "Custom Agent");

        let installations = registry
            .discover(Some(&[AgentConfig {
                name: "custom-agent".into(),
                path: None,
                apikey: None,
                endpoint: None,
            }]))
            .unwrap();
        assert_eq!(installations.len(), 1);
        let prepared = installations[0].snapshot().await.unwrap();
        prepared.workspace.validate(std::path::Path::new("/records")).unwrap();
    }

    #[test]
    fn registry_rejects_unknown_and_duplicate_agent_entries() {
        let registry = Registry::builtin();
        assert!(registry.get("codex").is_some());
        assert!(registry.get("agentkit").is_some());

        let unknown = registry.discover(Some(&[AgentConfig {
            name: "unknown".into(),
            path: None,
            apikey: None,
            endpoint: None,
        }]));
        assert!(unknown.is_err());

        let duplicate = registry.discover(Some(&[
            AgentConfig {
                name: "codex".into(),
                path: None,
                apikey: None,
                endpoint: None,
            },
            AgentConfig {
                name: "codex".into(),
                path: None,
                apikey: None,
                endpoint: None,
            },
        ]));
        assert!(duplicate.is_err());
    }
}
