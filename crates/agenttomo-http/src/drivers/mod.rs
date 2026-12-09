//! Built-in and declarative HTTP protocol drivers.
pub mod agentkit;
pub mod generic;
pub mod ma_infra;
pub mod openai;

use crate::{
    config::{ProtocolConfig, ResolvedAuth, TargetConfig},
    recorder::RunRecorder,
    session::HttpSession,
    transport::HttpTransport,
};
use rustls::ClientConfig;
use std::{io, sync::Arc};

/// Construct the concrete [`HttpSession`] implementation for a validated [`TargetConfig`].
pub fn create_session(
    config: TargetConfig,
    auth: ResolvedAuth,
    recorder: Arc<RunRecorder>,
    tls_override: Option<Arc<ClientConfig>>,
) -> io::Result<Box<dyn HttpSession>> {
    config.validate()?;
    let mut transport = HttpTransport::new(
        config.proxy.clone(),
        config.connect_timeout(),
        config.request_timeout(),
    )?
    .with_auth_headers(auth.headers);
    if let Some(tls) = tls_override {
        transport = transport.with_tls_config(tls);
    }

    match &config.protocol {
        ProtocolConfig::OpenAiChatCompletions { .. } => Ok(Box::new(
            openai::OpenAiChatSession::new(config, transport, recorder),
        )),
        ProtocolConfig::OpenAiResponses { .. } => Ok(Box::new(
            openai::OpenAiResponsesSession::new(config, transport, recorder),
        )),
        ProtocolConfig::AgentKitRunSse { .. } => Ok(Box::new(
            agentkit::AgentKitRunSseSession::new(config, transport, recorder),
        )),
        ProtocolConfig::VolcengineMaInfra { .. } => Ok(Box::new(
            ma_infra::MaInfraSession::new(config, transport, recorder),
        )),
        ProtocolConfig::GenericHttp(_) => Ok(Box::new(
            generic::GenericHttpSession::new(config, transport, recorder),
        )),
    }
}

pub(crate) fn static_headers_vec(config: &TargetConfig) -> Vec<(String, String)> {
    config
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

pub(crate) fn validate_captured_header_value(name: &str, raw: &str) -> io::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("captured header `{name}` is empty"),
        ));
    }
    if trimmed.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("captured header `{name}` contains forbidden control characters"),
        ));
    }
    http::HeaderValue::from_str(trimmed).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("captured header `{name}` is not a valid HTTP header value"),
        )
    })?;
    Ok(trimmed.to_owned())
}
