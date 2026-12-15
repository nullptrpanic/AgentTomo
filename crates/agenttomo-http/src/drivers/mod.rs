//! Built-in and thin-adapted HTTP protocol providers.
pub mod agentkit;
pub mod generic;
pub mod ma_infra;
pub mod openai;

use crate::{
    config::{ParsedProviderParams, TargetConfig},
    redact::SecretScrubber,
    session::{HttpSession, SessionInfo, TargetProvider, TaskOutcome},
    transport::HttpTransport,
};
use agenttomo_core::protocol::StepKind;
use rustls::ClientConfig;
use std::{io, sync::Arc};

/// Static-dispatch enum covering built-in providers (`chat_completions`,
/// `responses`, `agentkit`) and thin legacy adapters (`generic_http`, `ma_infra`).
pub enum BuiltInProvider {
    ChatCompletions(openai::ChatCompletionsProvider),
    Responses(openai::ResponsesProvider),
    AgentKit(agentkit::AgentKitProvider),
    GenericHttp(Box<generic::GenericHttpProvider>),
    MaInfra(ma_infra::MaInfraProvider),
}

pub enum BuiltInSession {
    ChatCompletions(openai::OpenAiChatSession),
    Responses(openai::OpenAiResponsesSession),
    AgentKit(agentkit::AgentKitSession),
    GenericHttp(Box<generic::GenericHttpSession>),
    MaInfra(ma_infra::MaInfraSession),
}

impl TargetProvider for BuiltInProvider {
    type Session = BuiltInSession;

    fn kind(&self) -> &'static str {
        match self {
            Self::ChatCompletions(p) => p.kind(),
            Self::Responses(p) => p.kind(),
            Self::AgentKit(p) => p.kind(),
            Self::GenericHttp(p) => p.kind(),
            Self::MaInfra(p) => p.kind(),
        }
    }

    fn supports_isolated_sessions(&self) -> bool {
        match self {
            Self::MaInfra(p) => p.supports_isolated_sessions(),
            _ => true,
        }
    }

    async fn open_session(&self) -> io::Result<Self::Session> {
        match self {
            Self::ChatCompletions(p) => {
                Ok(BuiltInSession::ChatCompletions(p.open_session().await?))
            }
            Self::Responses(p) => Ok(BuiltInSession::Responses(p.open_session().await?)),
            Self::AgentKit(p) => Ok(BuiltInSession::AgentKit(p.open_session().await?)),
            Self::GenericHttp(p) => Ok(BuiltInSession::GenericHttp(Box::new(
                p.open_session().await?,
            ))),
            Self::MaInfra(p) => Ok(BuiltInSession::MaInfra(p.open_session().await?)),
        }
    }
}

impl HttpSession for BuiltInSession {
    fn info(&self) -> &SessionInfo {
        match self {
            Self::ChatCompletions(s) => s.info(),
            Self::Responses(s) => s.info(),
            Self::AgentKit(s) => s.info(),
            Self::GenericHttp(s) => s.info(),
            Self::MaInfra(s) => s.info(),
        }
    }

    fn step_kind(&self) -> StepKind {
        match self {
            Self::ChatCompletions(s) => s.step_kind(),
            Self::Responses(s) => s.step_kind(),
            Self::AgentKit(s) => s.step_kind(),
            Self::GenericHttp(s) => s.step_kind(),
            Self::MaInfra(s) => s.step_kind(),
        }
    }

    async fn send_turn(&mut self, prompt: &str) -> io::Result<TaskOutcome> {
        self.send_turn_cancellable(prompt, crate::CancelSignal::never())
            .await
    }

    async fn send_turn_cancellable(
        &mut self,
        prompt: &str,
        cancel: crate::CancelSignal,
    ) -> io::Result<TaskOutcome> {
        match self {
            Self::ChatCompletions(s) => s.send_turn_cancellable(prompt, cancel).await,
            Self::Responses(s) => s.send_turn_cancellable(prompt, cancel).await,
            Self::AgentKit(s) => s.send_turn_cancellable(prompt, cancel).await,
            Self::GenericHttp(s) => s.send_turn_cancellable(prompt, cancel).await,
            Self::MaInfra(s) => s.send_turn_cancellable(prompt, cancel).await,
        }
    }

    async fn close(&mut self) -> io::Result<()> {
        match self {
            Self::ChatCompletions(s) => s.close().await,
            Self::Responses(s) => s.close().await,
            Self::AgentKit(s) => s.close().await,
            Self::GenericHttp(s) => s.close().await,
            Self::MaInfra(s) => s.close().await,
        }
    }
}

/// Validate [`TargetConfig`], automatically register all sensitive credentials into
/// [`SecretScrubber`], and construct the matching [`BuiltInProvider`].
pub fn build_provider(
    config: &TargetConfig,
    tls_override: Option<Arc<ClientConfig>>,
) -> io::Result<(BuiltInProvider, SecretScrubber)> {
    config.validate()?;
    let parsed = config.parse_params()?;
    let scrubber = config.build_scrubber();
    let auth_headers = config.auth_headers()?;

    let mut transport = HttpTransport::new(
        config.proxy.clone(),
        config.connect_timeout(),
        config.request_timeout(),
    )?
    .with_auth_headers(auth_headers)
    .with_retry_count(config.execution.network_retry);
    if let Some(tls) = tls_override {
        transport = transport.with_tls_config(tls);
    }

    let provider = match parsed {
        ParsedProviderParams::ChatCompletions(params) => {
            BuiltInProvider::ChatCompletions(openai::ChatCompletionsProvider::new(
                config.clone(),
                params,
                transport,
                scrubber.clone(),
            ))
        }
        ParsedProviderParams::Responses(params) => BuiltInProvider::Responses(
            openai::ResponsesProvider::new(config.clone(), params, transport, scrubber.clone()),
        ),
        ParsedProviderParams::AgentKit(params) => BuiltInProvider::AgentKit(
            agentkit::AgentKitProvider::new(config.clone(), params, transport, scrubber.clone()),
        ),
        ParsedProviderParams::GenericHttp(params) => BuiltInProvider::GenericHttp(Box::new(
            generic::GenericHttpProvider::new(config.clone(), *params, transport, scrubber.clone()),
        )),
        ParsedProviderParams::MaInfra(params) => BuiltInProvider::MaInfra(
            ma_infra::MaInfraProvider::new(config.clone(), params, transport, scrubber.clone()),
        ),
    };

    Ok((provider, scrubber))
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
