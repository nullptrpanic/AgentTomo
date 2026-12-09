use crate::agents::{AgentConfig, Installation, Registry};
use crate::cli::{DEFAULT_PLAYGROUND_IMAGE, PlaygroundArgs};
use agenttomo_core::proxy::outbound::Proxy;
use serde::Deserialize;
use std::{fs, io, net::SocketAddr, path::Path, sync::Arc};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    listen: String,
    image: String,
    proxy: Option<String>,
    capture_http: Option<bool>,
    agents: Option<Vec<AgentConfig>>,
}

impl FileConfig {
    fn read(path: &Path) -> io::Result<Self> {
        let bytes = fs::read(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot read {}: {error}", path.display()),
            )
        })?;
        // A deserialization error may quote an invalid value, including a credential.
        let mut config: Self = serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid Playground config {} at line {}, column {}",
                    path.display(),
                    error.line(),
                    error.column()
                ),
            )
        })?;
        let directory = path.parent().unwrap_or(Path::new("."));
        for entry in config.agents.iter_mut().flatten() {
            entry.path = entry
                .path
                .take()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| directory.join(p));
        }
        Ok(config)
    }
}

pub struct Config {
    pub listen: SocketAddr,
    pub image: String,
    pub proxy: Option<Proxy>,
    pub capture_http: bool,
    pub agents: Vec<Arc<dyn Installation>>,
}

impl Config {
    pub fn load(options: &PlaygroundArgs) -> io::Result<Self> {
        Self::load_with_registry(options, &Registry::builtin())
    }

    pub fn load_with_registry(options: &PlaygroundArgs, registry: &Registry) -> io::Result<Self> {
        let file = options
            .config
            .as_deref()
            .map(FileConfig::read)
            .transpose()?
            .unwrap_or_default();
        let listen = match (options.listen, file.listen.trim()) {
            (Some(address), _) => address,
            (None, "") => ([127, 0, 0, 1], 8080).into(),
            (None, value) => value
                .parse()
                .map_err(|_| io::Error::other("listen must be an IP address and port"))?,
        };
        let image = options.image.clone().unwrap_or_else(|| {
            if file.image.is_empty() {
                DEFAULT_PLAYGROUND_IMAGE.to_owned()
            } else {
                file.image
            }
        });
        let file_proxy = file
            .proxy
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::parse::<Proxy>)
            .transpose()
            .map_err(io::Error::other)?;
        let proxy = if options.no_proxy {
            None
        } else {
            options.proxy.clone().or(file_proxy)
        };
        let agents = registry.discover(file.agents.as_deref())?;
        let capture_http =
            options.capture_http_flag() || file.capture_http.unwrap_or(!agents.is_empty());
        if !capture_http && !agents.is_empty() {
            return Err(io::Error::other(
                "agent chat requires capture_http=true; set agents to [] for a terminal without HTTP capture",
            ));
        }
        Ok(Self {
            listen,
            image,
            proxy,
            capture_http,
            agents,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::{AgentAdapter, AgentSession, Prepared, TurnOutcome, TurnReject, TurnRequest};
    use crate::cli::PlaygroundArgs;
    use crate::gateway::Policy;
    use crate::sandbox::SandboxClient;
    use agenttomo_core::{
        trajectory::TaskStatus,
        workspace::{AgentMetadata, ObservationRules, WorkspaceSpec},
    };
    use clap::Parser;
    use futures_util::future::BoxFuture;
    use serde_json::{Value, json};
    use std::{collections::BTreeMap, path::PathBuf};
    use tokio_util::sync::CancellationToken;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("agenttomo-config-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path.canonicalize().unwrap())
        }

        fn load(&self, file: Value, flags: &[&str]) -> io::Result<Config> {
            self.load_with_registry(file, flags, &Registry::builtin())
        }

        fn load_with_registry(
            &self,
            file: Value,
            flags: &[&str],
            registry: &Registry,
        ) -> io::Result<Config> {
            let path = self.0.join("config.json");
            fs::write(&path, file.to_string()).unwrap();
            let options = PlaygroundArgs::parse_from(
                ["agenttomo-playground", "-c", path.to_str().unwrap()]
                    .into_iter()
                    .chain(flags.iter().copied()),
            );
            Config::load_with_registry(&options, registry)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn blank_settings_use_defaults_and_command_line_flags_take_precedence() {
        let fixture = Fixture::new();
        let defaults = fixture
            .load(json!({"listen":"", "image":"", "agents":[]}), &[])
            .unwrap();
        assert_eq!(defaults.listen, SocketAddr::from(([127, 0, 0, 1], 8080)));
        assert_eq!(defaults.image, DEFAULT_PLAYGROUND_IMAGE);
        assert!(defaults.proxy.is_none());
        assert!(!defaults.capture_http);
        let file = json!({
            "listen": "127.0.0.1:4567",
            "image": "from-file",
            "proxy": "http://127.0.0.1:8118",
            "capture_http": false,
            "agents": []
        });
        let configured = fixture.load(file.clone(), &[]).unwrap();
        assert_eq!(configured.listen.port(), 4567);
        assert_eq!(configured.image, "from-file");
        assert_eq!(
            configured.proxy.as_ref().map(|p| (p.host(), p.port())),
            Some(("127.0.0.1", 8118))
        );
        assert!(configured.agents.is_empty());
        let cli = fixture
            .load(
                file.clone(),
                &[
                    "--listen",
                    "127.0.0.1:0",
                    "--image",
                    "from-cli",
                    "--proxy",
                    "http://proxy.internal:8888",
                    "--capture-http",
                ],
            )
            .unwrap();
        assert_eq!(cli.listen.port(), 0);
        assert_eq!(cli.image, "from-cli");
        assert_eq!(
            cli.proxy.as_ref().map(|p| (p.host(), p.port())),
            Some(("proxy.internal", 8888))
        );
        assert!(cli.capture_http);

        let disabled = fixture.load(file, &["--no-proxy"]).unwrap();
        assert!(disabled.proxy.is_none());

        let blank_proxy = fixture
            .load(json!({"proxy": "   ", "agents": []}), &[])
            .unwrap();
        assert!(blank_proxy.proxy.is_none());

        let secret_proxy = fixture
            .load(
                json!({"proxy": "http://user:super-secret@proxy.internal:8080", "agents": []}),
                &[],
            )
            .err()
            .unwrap();
        assert!(!secret_proxy.to_string().contains("super-secret"));
    }

    #[tokio::test]
    async fn listed_agents_resolve_relative_to_the_file_and_keep_the_ark_key_on_the_host() {
        let fixture = Fixture::new();
        // A native Codex distribution and an executable stand-in for AgentKit.
        let bin = fixture.0.join("bin");
        fs::create_dir(&bin).unwrap();
        for file in ["codex", "codex-code-mode-host"] {
            let target = bin.join(file);
            fs::write(&target, b"fixture-binary").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let mut file = json!({"agents":[
            {"name":"agentkit", "path":"bin/codex", "apikey":"fixture-key", "endpoint":"ep-fixture"},
            {"name":"codex", "path":"bin/codex"}
        ]});
        let config = fixture.load(file.clone(), &[]).unwrap();
        let ids: Vec<_> = config
            .agents
            .iter()
            .map(|agent| agent.metadata().id)
            .collect();
        assert_eq!(ids, ["agentkit", "codex"]);
        assert!(config.capture_http);
        let agent = &config.agents[0];
        assert_eq!(
            agent.mounts().unwrap(),
            [(bin.join("codex"), "/opt/agenttomo-agentkit".into())]
        );
        let prepared = agent.snapshot().await.unwrap();
        let env_json = &prepared.files["agenttomo-environment.json"];
        assert!(!env_json.contains("fixture-key"));
        let env: Vec<(String, String)> = serde_json::from_str(env_json).unwrap();
        assert!(env.contains(&("MODEL_AGENT_NAME".into(), "ep-fixture".into())));
        assert!(env.contains(&(
            "MODEL_AGENT_API_BASE".into(),
            "https://ark.cn-beijing.volces.com/api/v3".into()
        )));
        file["capture_http"] = false.into();
        assert!(
            fixture
                .load(file.clone(), &[])
                .err()
                .unwrap()
                .to_string()
                .contains("capture_http")
        );
        file["capture_http"] = true.into();
        file["agents"][1]["path"] = "missing-codex".into();
        assert!(
            fixture
                .load(file, &[])
                .err()
                .unwrap()
                .to_string()
                .contains("codex")
        );
    }

    #[test]
    fn invalid_credential_data_is_not_echoed_by_the_configuration_parser() {
        let fixture = Fixture::new();
        let file = json!({"agents":[{"name":"agentkit", "apikey":1234567891234567_u64}]});
        let error = fixture.load(file, &[]).err().unwrap().to_string();
        assert!(error.contains("config.json"));
        assert!(error.contains("line"));
        assert!(!error.contains("1234567891234567"));
    }

    #[tokio::test]
    async fn custom_registered_adapter_loads_without_modifying_core_crates() {
        struct ExternalAgent;
        struct ExternalInstall;
        struct ExternalSession;

        impl AgentSession for ExternalSession {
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

        fn meta() -> AgentMetadata {
            AgentMetadata {
                id: "external-cli".into(),
                name: "External CLI".into(),
                avatar: "EX".into(),
                authentication_hint: "Check external token.".into(),
                supports_security_tests: false,
            }
        }

        impl AgentAdapter for ExternalAgent {
            fn metadata(&self) -> AgentMetadata {
                meta()
            }
            fn discover(&self, _config: Option<&AgentConfig>) -> io::Result<Arc<dyn Installation>> {
                Ok(Arc::new(ExternalInstall))
            }
        }

        impl Installation for ExternalInstall {
            fn metadata(&self) -> AgentMetadata {
                meta()
            }
            fn mounts(&self) -> io::Result<Vec<(PathBuf, String)>> {
                Ok(Vec::new())
            }
            fn snapshot(&self) -> BoxFuture<'_, io::Result<Prepared>> {
                Box::pin(async {
                    Ok(Prepared {
                        workspace: WorkspaceSpec {
                            metadata: meta(),
                            home: PathBuf::from("/records/external-cli"),
                            prepend_path: Vec::new(),
                            env: BTreeMap::new(),
                            env_file: None,
                            observation_rules: ObservationRules::default(),
                        },
                        files: BTreeMap::new(),
                        policy: Policy::new(Vec::new()),
                    })
                })
            }
            fn create_session(&self) -> Box<dyn AgentSession> {
                Box::new(ExternalSession)
            }
        }

        let fixture = Fixture::new();
        let registry = Registry::new().with(ExternalAgent);
        let config = fixture
            .load_with_registry(json!({"agents":[{"name":"external-cli"}]}), &[], &registry)
            .unwrap();
        assert_eq!(config.agents.len(), 1);
        assert_eq!(config.agents[0].metadata().id, "external-cli");
        let prepared = config.agents[0].snapshot().await.unwrap();
        prepared.workspace.validate(Path::new("/records")).unwrap();
    }
}
