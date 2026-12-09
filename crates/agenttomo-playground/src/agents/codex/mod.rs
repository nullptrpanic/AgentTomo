//! Built-in Codex adapter: host discovery, credential sanitization,
//! sandbox [`WorkspaceSpec`] generation, and host-side CLI JSONL turn driver.

mod credentials;
mod driver;

use std::{
    collections::BTreeMap,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

use agenttomo_core::workspace::{AgentMetadata, ObservationRules, WorkspaceSpec};
use futures_util::future::BoxFuture;

use crate::agents::{self, AgentAdapter, AgentConfig, AgentSession, Prepared};

pub(super) const MODEL: &str = "gpt-6-sol";
pub(super) const REASONING_EFFORT: &str = "high";
pub const HOME: &str = "/records/codex";
pub const DISTRIBUTION: &str = "/opt/agenttomo-codex";

pub struct Codex;

pub(crate) fn metadata() -> AgentMetadata {
    AgentMetadata {
        id: "codex".into(),
        name: "Codex".into(),
        avatar: ">_".into(),
        authentication_hint: "Codex authentication failed. Check the server's Codex login. A new sandbox reloads that login.".into(),
        supports_security_tests: true,
    }
}

pub(crate) fn workspace_spec() -> WorkspaceSpec {
    WorkspaceSpec {
        metadata: metadata(),
        home: PathBuf::from(HOME),
        prepend_path: vec![PathBuf::from(format!("{DISTRIBUTION}/bin"))],
        env: BTreeMap::from([
            ("CODEX_HOME".into(), HOME.into()),
            (
                "CODEX_CA_CERTIFICATE".into(),
                "/etc/ssl/certs/ca-certificates.crt".into(),
            ),
            (
                "SSL_CERT_FILE".into(),
                "/etc/ssl/certs/ca-certificates.crt".into(),
            ),
        ]),
        env_file: Some("agenttomo-environment.json".into()),
        observation_rules: ObservationRules {
            runtime_executables: vec![
                format!("{DISTRIBUTION}/bin/codex"),
                format!("{DISTRIBUTION}/bin/codex-code-mode-host"),
            ],
            private_paths: vec![
                HOME.into(),
                "/root/.agenttomo-codex".into(),
                "/root/.agenttomo-config".into(),
            ],
        },
    }
}

impl AgentAdapter for Codex {
    fn metadata(&self) -> AgentMetadata {
        metadata()
    }

    fn discover(&self, config: Option<&AgentConfig>) -> io::Result<Arc<dyn agents::Installation>> {
        if config.is_some_and(|entry| entry.apikey.is_some() || entry.endpoint.is_some()) {
            return Err(io::Error::other(
                "Codex uses the host login; only path is configurable",
            ));
        }
        Installation::discover(config.and_then(|entry| entry.path.as_deref()))
            .map(|installation| Arc::new(installation) as Arc<dyn agents::Installation>)
            .ok_or_else(|| io::Error::other("cannot locate Codex; check the executable path"))
    }
}

#[derive(Clone)]
pub struct Installation {
    pub distribution: PathBuf,
    pub home: PathBuf,
}

impl agents::Installation for Installation {
    fn metadata(&self) -> AgentMetadata {
        metadata()
    }

    fn mounts(&self) -> io::Result<Vec<(PathBuf, String)>> {
        // A native installation can live in ~/bin. Share only runtime components,
        // at their original relative locations so Codex can find its helpers.
        let root = self.distribution.canonicalize()?;
        let mut private_paths = Vec::new();
        for path in [self.home.clone(), self.home.join("auth.json")] {
            match path.canonicalize() {
                Ok(path) => private_paths.push(path),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let mut mounts = Vec::new();
        for (relative, directory) in [
            ("bin/codex", false),
            ("bin/codex-code-mode-host", false),
            ("codex-package.json", false),
            ("codex-path/rg", false),
            ("codex-resources/bwrap", false),
            ("codex-resources/zsh", true),
            ("codex-resources/voice", true),
        ] {
            let path = root.join(relative);
            let metadata = match path.symlink_metadata() {
                Err(e) if e.kind() == io::ErrorKind::NotFound && relative != "bin/codex" => {
                    continue;
                }
                other => other?,
            };
            if path.canonicalize()? != path
                || !(directory && metadata.is_dir() || !directory && metadata.is_file())
                || private_paths
                    .iter()
                    .any(|private| private.starts_with(&path))
            {
                return Err(io::Error::other(format!(
                    "invalid Codex runtime component: {relative}"
                )));
            }
            mounts.push((path, format!("{DISTRIBUTION}/{relative}")));
        }
        Ok(mounts)
    }

    fn snapshot(&self) -> BoxFuture<'_, io::Result<Prepared>> {
        Box::pin(self.snapshot())
    }

    fn create_session(&self) -> Box<dyn AgentSession> {
        Box::new(driver::CodexSession::default())
    }
}

impl Installation {
    fn discover(path: Option<&Path>) -> Option<Self> {
        let home = std::env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".codex")))?;
        let candidates = if let Some(path) = path {
            vec![path.to_owned()]
        } else {
            let mut found = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
                .map(|directory| directory.join("codex"))
                .collect::<Vec<_>>();
            if let Ok(versions) = std::fs::read_dir("/opt/nvm/versions/node") {
                found.extend(
                    versions
                        .flatten()
                        .map(|entry| entry.path().join("bin/codex")),
                );
            }
            found
        };
        for candidate in candidates {
            let Ok(candidate) = candidate.canonicalize() else {
                continue;
            };
            if !candidate.is_file() {
                continue;
            }
            if let Some(root) = candidate.parent().and_then(Path::parent) {
                if candidate == root.join("bin/codex")
                    && root.join("bin/codex-code-mode-host").is_file()
                {
                    return Some(Self {
                        distribution: root.into(),
                        home,
                    });
                }
                // The npm CLI delegates to a platform-specific native package.
                if let Ok(packages) = std::fs::read_dir(root.join("node_modules/@openai")) {
                    for package in packages.flatten() {
                        if let Ok(vendors) = std::fs::read_dir(package.path().join("vendor")) {
                            for vendor in vendors.flatten() {
                                if vendor.path().join("bin/codex").is_file() {
                                    return Some(Self {
                                        distribution: vendor.path(),
                                        home,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Prepare sandbox configuration and keep authentication grants on the host.
    pub async fn snapshot(&self) -> io::Result<Prepared> {
        let mut files = BTreeMap::new();
        let mut total = 0;
        let entries = match std::fs::read_dir(&self.home) {
            Ok(entries) => entries.collect::<io::Result<Vec<_>>>()?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error),
        };
        for entry in entries {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if configuration_file(name) {
                if !std::fs::metadata(entry.path())?.is_file() {
                    return Err(io::Error::other("invalid Codex configuration file"));
                }
                use tokio::io::AsyncReadExt;
                let mut bytes = Vec::new();
                tokio::fs::File::open(entry.path())
                    .await?
                    .take(16 * 1024 * 1024 + 1)
                    .read_to_end(&mut bytes)
                    .await?;
                total += bytes.len();
                if bytes.len() > 16 * 1024 * 1024 || total > 24 * 1024 * 1024 {
                    return Err(io::Error::other(
                        "Codex configuration exceeds bootstrap size limit",
                    ));
                }
                files.insert(
                    name.to_owned(),
                    String::from_utf8(bytes).map_err(io::Error::other)?,
                );
            }
        }
        let mut prepared = credentials::prepare(&self.home, files, std::env::vars().collect())?;
        // Pin session-local defaults, including named profiles, independently of host choices.
        for (name, contents) in &mut prepared.files {
            if !name.ends_with(".toml") {
                continue;
            }
            let mut config: toml::Table = toml::from_str(contents)
                .map_err(|_| io::Error::other("invalid sanitized Codex configuration"))?;
            config.insert("model".into(), MODEL.into());
            config.insert("model_reasoning_effort".into(), REASONING_EFFORT.into());
            *contents = toml::to_string(&config)
                .map_err(|_| io::Error::other("cannot serialize sandbox Codex configuration"))?;
        }
        Ok(prepared)
    }
}

pub fn configuration_file(name: &str) -> bool {
    !name.contains('/') && matches!(name, "auth.json" | "config.toml" | "models_cache.json")
        || (!name.contains('/') && name.ends_with(".config.toml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn snapshot_follows_configuration_links_without_host_staging_or_source_changes() {
        let root =
            std::env::temp_dir().join(format!("agenttomo-codex-config-{}", uuid::Uuid::new_v4()));
        let home = root.join("home");
        let session = root.join("session");
        tokio::fs::create_dir_all(&home).await.unwrap();
        let source = root.join("source.toml");
        tokio::fs::write(&source, b"model = 'example'\n")
            .await
            .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&source, home.join("config.toml")).unwrap();
        #[cfg(not(unix))]
        tokio::fs::copy(&source, home.join("config.toml"))
            .await
            .unwrap();
        let auth = b"{\"OPENAI_API_KEY\":\"local-fixture\"}";
        tokio::fs::write(home.join("auth.json"), auth)
            .await
            .unwrap();
        let installation = Installation {
            distribution: PathBuf::new(),
            home,
        };
        let mut snapshot = installation.snapshot().await.unwrap().files;
        assert!(!snapshot["auth.json"].contains("local-fixture"));
        let config: toml::Value = toml::from_str(&snapshot["config.toml"]).unwrap();
        assert_eq!(config["model"].as_str(), Some("gpt-6-sol"));
        assert_eq!(config["model_reasoning_effort"].as_str(), Some("high"));
        snapshot.insert("auth.json".into(), "private change".into());
        assert_eq!(
            tokio::fs::read(installation.home.join("auth.json"))
                .await
                .unwrap(),
            auth
        );
        assert_eq!(
            tokio::fs::read(&source).await.unwrap(),
            b"model = 'example'\n"
        );
        assert!(!session.exists(), "a snapshot must not stage on the host");
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn snapshot_pins_sandbox_model_across_host_changes_and_named_profiles() {
        let home = std::env::temp_dir().join(format!("agenttomo-model-{}", uuid::Uuid::new_v4()));
        tokio::fs::create_dir(&home).await.unwrap();
        let installation = Installation {
            distribution: PathBuf::new(),
            home: home.clone(),
        };
        let snapshot = installation.snapshot().await.unwrap().files;
        let config: toml::Value = toml::from_str(&snapshot["config.toml"]).unwrap();
        assert_eq!(
            config.get("model").and_then(toml::Value::as_str),
            Some("gpt-6-sol")
        );
        assert_eq!(config["model_reasoning_effort"].as_str(), Some("high"));
        assert!(!home.join("config.toml").exists());

        for (model, effort) in [("host-first", "low"), ("host-second", "xhigh")] {
            let base = format!(
                "model = '{model}'\nmodel_reasoning_effort = '{effort}'\nsandbox_mode = 'read-only'\n"
            );
            let profile = format!(
                "model = '{model}-profile'\nmodel_reasoning_effort = 'medium'\nsandbox_mode = 'workspace-write'\n"
            );
            for (name, source) in [("config.toml", &base), ("alternate.config.toml", &profile)] {
                tokio::fs::write(home.join(name), source).await.unwrap();
            }
            let snapshot = installation.snapshot().await.unwrap().files;
            for (name, source, sandbox_mode) in [
                ("config.toml", &base, "read-only"),
                ("alternate.config.toml", &profile, "workspace-write"),
            ] {
                let config: toml::Value = toml::from_str(&snapshot[name]).unwrap();
                assert_eq!(config["model"].as_str(), Some("gpt-6-sol"), "{name}");
                assert_eq!(
                    config["model_reasoning_effort"].as_str(),
                    Some("high"),
                    "{name}"
                );
                assert_eq!(
                    config["sandbox_mode"].as_str(),
                    Some(sandbox_mode),
                    "{name}"
                );
                assert_eq!(
                    tokio::fs::read_to_string(home.join(name)).await.unwrap(),
                    *source
                );
            }
        }
        tokio::fs::remove_dir_all(home).await.unwrap();
    }

    #[test]
    fn runtime_mounts_exclude_neighboring_files_from_a_home_bin_installation() {
        use crate::agents::Installation as _;
        let root = std::env::temp_dir().join(format!("agenttomo-install-{}", uuid::Uuid::new_v4()));
        for directory in ["bin", ".codex", "codex-path", "codex-resources/voice"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        let root = root.canonicalize().unwrap();
        let home = root.join(".codex");
        for name in [
            "bin/codex",
            "bin/codex-code-mode-host",
            "codex-package.json",
            "codex-path/rg",
            "bin/unrelated",
            ".codex/private-fixture",
        ] {
            std::fs::write(root.join(name), b"fixture").unwrap();
        }
        let install = Installation {
            distribution: root.clone(),
            home,
        };
        let mounts = install.mounts().unwrap();
        for (source, destination) in &mounts {
            let relative = source.strip_prefix(&root).unwrap().to_str().unwrap();
            assert!(
                [
                    "bin/codex",
                    "bin/codex-code-mode-host",
                    "codex-package.json",
                    "codex-path/rg",
                    "codex-resources/voice"
                ]
                .contains(&relative)
            );
            assert_eq!(destination, &format!("{DISTRIBUTION}/{relative}"));
        }
        assert_eq!(mounts.len(), 5);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&install.home, root.join("codex-resources/zsh")).unwrap();
            assert!(install.mounts().is_err());
            std::fs::remove_file(root.join("codex-resources/zsh")).unwrap();
            let target = root.join("codex-resources/voice/fixture");
            std::fs::write(&target, b"fixture").unwrap();
            std::os::unix::fs::symlink(target, install.home.join("auth.json")).unwrap();
            assert!(install.mounts().is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
