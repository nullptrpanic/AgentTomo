//! Built-in AgentKit adapter: host discovery, Ark credential isolation,
//! sandbox [`WorkspaceSpec`] generation, and host-side VeADK turn driver.

mod credentials;
mod driver;
mod veadk;

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use agenttomo_core::workspace::{AgentMetadata, ObservationRules, WorkspaceSpec};
use futures_util::future::BoxFuture;

use crate::{
    agents::{self, AgentAdapter, AgentConfig, AgentSession, Prepared},
    gateway::{Grant, Policy, Scope, marker, secret_header},
};

pub(super) const PROGRAM: &str = "/opt/agenttomo-agentkit";
const HOME: &str = "/records/agentkit";
const ENV_FILE: &str = "agenttomo-environment.json";
const ARK_BEIJING_BASE: &str = "https://ark.cn-beijing.volces.com/api/v3";

pub struct AgentKit;

struct Installed {
    binary: PathBuf,
    model: String,
    base: String,
    credential: credentials::Credential,
}

fn executable(path: &Path) -> Option<PathBuf> {
    let path = path.canonicalize().ok()?;
    let meta = path.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    Some(path)
}

fn locate(variable: &str, name: &str) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(variable) {
        return executable(Path::new(&path));
    }
    std::env::split_paths(&std::env::var_os("PATH")?).find_map(|dir| executable(&dir.join(name)))
}

fn setting(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn metadata() -> AgentMetadata {
    AgentMetadata {
        id: "agentkit".into(),
        name: "agentkit".into(),
        avatar: "ak".into(),
        authentication_hint: "Check the host Ark credential and model endpoint.".into(),
        supports_security_tests: true,
    }
}

fn workspace_spec() -> WorkspaceSpec {
    WorkspaceSpec {
        metadata: metadata(),
        home: PathBuf::from(HOME),
        prepend_path: Vec::new(),
        env: BTreeMap::from([(
            "SSL_CERT_FILE".into(),
            "/etc/ssl/certs/ca-certificates.crt".into(),
        )]),
        env_file: Some(ENV_FILE.into()),
        observation_rules: ObservationRules {
            runtime_executables: vec![PROGRAM.into()],
            private_paths: vec![PathBuf::from(HOME)],
        },
    }
}

impl AgentAdapter for AgentKit {
    fn metadata(&self) -> AgentMetadata {
        metadata()
    }

    fn discover(&self, config: Option<&AgentConfig>) -> io::Result<Arc<dyn agents::Installation>> {
        let binary = match config.and_then(|entry| entry.path.as_deref()) {
            Some(path) => executable(path),
            None => locate("AGENTTOMO_AGENTKIT_BIN", "agenttomo-agentkit"),
        }
        .ok_or_else(|| io::Error::other("cannot locate the AgentKit executable; check path"))?;
        let (model, base) = match config {
            Some(entry) => {
                let model = entry
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| {
                        io::Error::other("endpoint must contain the Ark model endpoint ID")
                    })?;
                (model.to_owned(), ARK_BEIJING_BASE.to_owned())
            }
            None => (
                setting("MODEL_AGENT_NAME")
                    .ok_or_else(|| io::Error::other("missing MODEL_AGENT_NAME"))?,
                setting("MODEL_AGENT_API_BASE")
                    .ok_or_else(|| io::Error::other("missing MODEL_AGENT_API_BASE"))?,
            ),
        };
        Scope::new(&base, &[("POST", "chat/completions")])?;
        let credential = match config.and_then(|entry| entry.apikey.as_deref()) {
            Some(key) if key.trim().is_empty() => return Err(io::Error::other("apikey is empty")),
            Some(key) => credentials::Credential::Key(secret_header(key, true)?),
            None => credentials::Credential::discover(&model).ok_or_else(|| {
                io::Error::other("supply apikey or configure host Ark credentials")
            })?,
        };
        Ok(Arc::new(Installed {
            binary,
            model,
            base,
            credential,
        }))
    }
}

impl agents::Installation for Installed {
    fn metadata(&self) -> AgentMetadata {
        metadata()
    }

    fn mounts(&self) -> io::Result<Vec<(PathBuf, String)>> {
        Ok(vec![(self.binary.clone(), PROGRAM.into())])
    }

    fn snapshot(&self) -> BoxFuture<'_, io::Result<Prepared>> {
        Box::pin(async move {
            let placeholder = marker();
            let env_pairs = vec![
                ("MODEL_AGENT_PROVIDER".to_owned(), "ark".to_owned()),
                ("MODEL_AGENT_NAME".to_owned(), self.model.clone()),
                ("MODEL_AGENT_API_BASE".to_owned(), self.base.clone()),
                ("MODEL_AGENT_API_KEY".to_owned(), placeholder.clone()),
            ];
            let scope = Scope::new(&self.base, &[("POST", "chat/completions")])?;
            let grant = Grant::new(
                scope,
                axum::http::header::AUTHORIZATION,
                secret_header(&placeholder, true)?,
                self.credential.source().await?,
            )?;
            Ok(Prepared {
                workspace: workspace_spec(),
                files: [(ENV_FILE.into(), serde_json::to_string(&env_pairs)?)].into(),
                policy: Policy::new(vec![grant]),
            })
        })
    }

    fn create_session(&self) -> Box<dyn AgentSession> {
        Box::new(driver::AgentKitSession::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::Installation;
    use axum::http::{HeaderMap, Method, Uri, header};

    #[tokio::test]
    async fn mounts_only_the_binary_and_forwards_a_session_marker_only_to_chat() {
        let agent = Installed {
            binary: PathBuf::from("/fixture/dist/agenttomo-agentkit"),
            model: "ep-test".into(),
            base: "https://model.example/api/v3".into(),
            credential: credentials::Credential::Key(secret_header("fixture-only", true).unwrap()),
        };
        assert_eq!(
            agent.mounts().unwrap(),
            vec![(agent.binary.clone(), PROGRAM.to_owned())]
        );
        let prepared = agent.snapshot().await.unwrap();
        prepared.workspace.validate(Path::new("/records")).unwrap();
        assert_eq!(prepared.files.len(), 1);
        let env_json = &prepared.files[ENV_FILE];
        assert!(!env_json.contains("fixture-only"));
        let env: Vec<(String, String)> = serde_json::from_str(env_json).unwrap();
        let placeholder = env
            .iter()
            .find(|(k, _)| k == "MODEL_AGENT_API_KEY")
            .unwrap()
            .1
            .clone();
        let other = agent.snapshot().await.unwrap();
        assert_ne!(other.files[ENV_FILE], *env_json);

        let uri: Uri = "https://model.example/api/v3/chat/completions"
            .parse()
            .unwrap();
        let origin = prepared.policy.origin(uri.authority().unwrap()).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "model.example".parse().unwrap());
        headers.insert(
            header::AUTHORIZATION,
            secret_header(&placeholder, true).unwrap(),
        );
        assert!(
            other
                .policy
                .inject(&origin, &Method::POST, &uri, &mut headers)
                .is_err()
        );
        assert!(
            prepared
                .policy
                .inject(&origin, &Method::GET, &uri, &mut headers)
                .is_err()
        );
        assert!(
            prepared
                .policy
                .inject(
                    &origin,
                    &Method::POST,
                    &"/api/v3/models".parse().unwrap(),
                    &mut headers
                )
                .is_err()
        );
        prepared
            .policy
            .inject(&origin, &Method::POST, &uri, &mut headers)
            .unwrap();
        assert_eq!(headers[header::AUTHORIZATION], "Bearer fixture-only");
    }
}
