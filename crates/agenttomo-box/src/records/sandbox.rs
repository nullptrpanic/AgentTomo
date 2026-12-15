//! Container-only initialization. Configuration crosses stdin, never a host mount.
use std::{collections::BTreeMap, io, path::Path};

use agenttomo_core::workspace::{WorkspaceSpec, validate_filename};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ROOT: &str = "/records";
pub const WORKSPACE_SPEC: &str = "/records/control/workspace.json";
const MAX_BOOTSTRAP: usize = 32 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Bootstrap {
    pub metadata: Value,
    #[serde(default)]
    pub workspace: Option<WorkspaceSpec>,
    pub configuration: BTreeMap<String, String>,
    pub proxy: Option<crate::proxy::outbound::Proxy>,
    pub proxy_ca: Option<String>,
}

pub async fn send(output: &mut (impl AsyncWrite + Unpin), bootstrap: &Bootstrap) -> io::Result<()> {
    let bytes = serde_json::to_vec(bootstrap)?;
    if bytes.len() > MAX_BOOTSTRAP {
        return Err(io::Error::other("session bootstrap exceeds 32 MiB"));
    }
    output.write_u32(bytes.len() as u32).await?;
    output.write_all(&bytes).await?;
    output.flush().await
}

pub fn stdin() -> io::Result<tokio::net::unix::pipe::Receiver> {
    // Dup fd 0 so bootstrap cannot close the collector's subsequent IPC input.
    tokio::net::unix::pipe::Receiver::from_owned_fd(nix::unistd::dup(std::io::stdin())?)
}

pub async fn initialize(
    id: &str,
) -> io::Result<(Option<crate::proxy::outbound::Proxy>, Option<WorkspaceSpec>)> {
    if !super::valid_session(id) {
        return Err(io::Error::other("invalid session id"));
    }
    let mut input = stdin()?;
    let length = input.read_u32().await? as usize;
    if length > MAX_BOOTSTRAP {
        return Err(io::Error::other("session bootstrap exceeds 32 MiB"));
    }
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes).await?;
    let bootstrap: Bootstrap = serde_json::from_slice(&bytes)?;
    if bootstrap.workspace.is_none() && !bootstrap.configuration.is_empty() {
        return Err(io::Error::other(
            "agent configuration requires a workspace specification",
        ));
    }
    if let Some(workspace) = &bootstrap.workspace {
        workspace.validate(Path::new(ROOT))?;
    }
    let directory = Path::new(ROOT).join(id);
    tokio::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .await?;
    let mut metadata = crate::recording::create_log(&directory, "session.json").await?;
    metadata
        .write_all(&serde_json::to_vec(&bootstrap.metadata)?)
        .await?;
    metadata.flush().await?;
    if let Some(workspace) = &bootstrap.workspace {
        tokio::fs::DirBuilder::new()
            .mode(0o700)
            .create(&workspace.home)
            .await?;
    }
    let control = Path::new(ROOT).join("control");
    tokio::fs::DirBuilder::new()
        .mode(0o700)
        .create(&control)
        .await?;
    if let Some(workspace) = &bootstrap.workspace {
        let mut spec_file = crate::recording::create_log(&control, "workspace.json").await?;
        spec_file
            .write_all(&serde_json::to_vec(workspace)?)
            .await?;
        spec_file.flush().await?;
    }
    if let Some(certificate) = bootstrap.proxy_ca {
        let mut bundle = tokio::fs::read("/etc/ssl/certs/ca-certificates.crt").await?;
        bundle.push(b'\n');
        bundle.extend_from_slice(certificate.as_bytes());
        let mut file = crate::recording::create_log(&control, "upstream-certs.pem").await?;
        file.write_all(&bundle).await?;
        file.flush().await?;
    }
    for (name, contents) in bootstrap.configuration {
        let workspace = bootstrap.workspace.as_ref().ok_or_else(|| {
            io::Error::other("agent configuration requires a workspace specification")
        })?;
        validate_filename(&name)?;
        let mut file = crate::recording::create_log(&workspace.home, &name).await?;
        file.write_all(contents.as_bytes()).await?;
        // Tokio write_all may only enqueue the last write. Configuration must
        // be fully visible (or fail) before any agent process is launched.
        file.flush().await?;
    }
    Ok((bootstrap.proxy, bootstrap.workspace))
}

pub async fn completed(id: &str) -> io::Result<()> {
    if !super::valid_session(id) {
        return Err(io::Error::other("invalid session id"));
    }
    let directory = Path::new(ROOT).join(id);
    let run = directory.join("run");
    let status =
        tokio::task::spawn_blocking(move || agenttomo_core::store::read_collection_status(&run))
            .await??;
    if status.state != "complete"
        || status.error.is_some()
        || status.collector_pid != Some(std::process::id())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected collector completion status",
        ));
    }
    let body = serde_json::to_vec(&json!({"reason":"completed", "status":status}))?;
    agenttomo_core::storage::atomic_write_private(&directory.join("session-result.json"), &body)
        .await?;
    // Preserve tmpfs and its final tail until the owner consumes completion and
    // removes Docker. Merely exiting here would unmount tmpfs before that read.
    std::future::pending::<io::Result<()>>().await
}
