//! Declarative target, authentication, and protocol configuration for `agenttomo-http`.
use agenttomo_core::{proxy::outbound::Proxy, trajectory::StepKind};
use http::{
    HeaderName, HeaderValue, Uri,
    uri::{Authority, PathAndQuery, Scheme},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fs, io, path::Path, time::Duration};

const RESERVED_AUTH_HEADERS: &[&str] = &["authorization", "proxy-authorization", "cookie"];
pub(crate) const FORBIDDEN_FRAMING_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "proxy-connection",
    "te",
    "upgrade",
    "keep-alive",
];

/// Resolves secret values referenced by environment variable name in [`AuthConfig`].
pub trait SecretResolver: Send + Sync {
    fn resolve(&self, name: &str) -> Option<String>;
}

/// Default [`SecretResolver`] reading non-empty values from process environment variables.
#[derive(Clone, Copy, Default)]
pub struct EnvSecretResolver;

impl SecretResolver for EnvSecretResolver {
    fn resolve(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.trim().is_empty())
    }
}

/// Resolved outbound authentication headers paired with raw secrets for scrubbing.
#[derive(Clone, Debug, Default)]
pub struct ResolvedAuth {
    pub headers: Vec<(String, String)>,
    pub secrets: Vec<String>,
}

impl ResolvedAuth {
    pub fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderEnvAuth {
    pub header: String,
    pub env: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default = "default_true")]
    pub required: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthConfig {
    #[default]
    None,
    BearerEnv {
        env: String,
    },
    HeaderEnv {
        header: String,
        env: String,
        #[serde(default)]
        prefix: String,
        #[serde(default = "default_true")]
        required: bool,
    },
    HeadersEnv {
        items: Vec<HeaderEnvAuth>,
    },
}

impl AuthConfig {
    pub fn configured_header_names(&self) -> Vec<String> {
        match self {
            Self::None => Vec::new(),
            Self::BearerEnv { .. } => vec!["authorization".to_owned()],
            Self::HeaderEnv { header, .. } => vec![header.to_ascii_lowercase()],
            Self::HeadersEnv { items } => items
                .iter()
                .map(|item| item.header.to_ascii_lowercase())
                .collect(),
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        let validate_entry = |header: &str, env: &str, prefix: &str| -> io::Result<()> {
            validate_header_name(header)?;
            let lower = header.to_ascii_lowercase();
            if FORBIDDEN_FRAMING_HEADERS.contains(&lower.as_str()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("auth header `{header}` is reserved for transport framing"),
                ));
            }
            if env.trim().is_empty()
                || !env
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "auth env variable name must be non-empty ASCII alphanumeric/underscore",
                ));
            }
            validate_header_fragment(prefix)?;
            Ok(())
        };
        match self {
            Self::None => Ok(()),
            Self::BearerEnv { env } => validate_entry("authorization", env, "Bearer "),
            Self::HeaderEnv {
                header,
                env,
                prefix,
                ..
            } => validate_entry(header, env, prefix),
            Self::HeadersEnv { items } => {
                for item in items {
                    validate_entry(&item.header, &item.env, &item.prefix)?;
                }
                Ok(())
            }
        }
    }

    pub fn resolve(&self, resolver: &dyn SecretResolver) -> io::Result<ResolvedAuth> {
        self.validate()?;
        let mut resolved = ResolvedAuth::default();
        let mut push_entry =
            |header: &str, env: &str, prefix: &str, required: bool| -> io::Result<()> {
                let value = resolver.resolve(env).filter(|v| !v.trim().is_empty());
                let Some(secret) = value else {
                    if required {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("missing required auth secret environment variable `{env}`"),
                        ));
                    }
                    return Ok(());
                };
                if secret.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("auth secret `{env}` contains invalid header characters"),
                    ));
                }
                let full = format!("{prefix}{secret}");
                HeaderValue::from_str(&full).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("auth secret `{env}` cannot form a valid HTTP header"),
                    )
                })?;
                resolved.headers.push((header.to_owned(), full));
                resolved.secrets.push(secret);
                Ok(())
            };
        match self {
            Self::None => {}
            Self::BearerEnv { env } => push_entry("authorization", env, "Bearer ", true)?,
            Self::HeaderEnv {
                header,
                env,
                prefix,
                required,
            } => push_entry(header, env, prefix, *required)?,
            Self::HeadersEnv { items } => {
                for item in items {
                    push_entry(&item.header, &item.env, &item.prefix, item.required)?;
                }
            }
        }
        Ok(resolved)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    #[serde(default)]
    pub name: Option<String>,
    pub base_url: String,
    #[serde(default)]
    pub proxy: Option<Proxy>,
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_turn_timeout_secs")]
    pub turn_timeout_secs: u64,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    #[serde(default)]
    pub auth: AuthConfig,
    pub protocol: ProtocolConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProtocolConfig {
    #[serde(rename = "openai_chat_completions")]
    OpenAiChatCompletions {
        #[serde(default = "default_chat_path")]
        path: String,
        model: String,
        #[serde(default = "default_true")]
        stream: bool,
        #[serde(default)]
        system_prompt: Option<String>,
        #[serde(default)]
        extra_body: Option<Map<String, Value>>,
    },
    #[serde(rename = "openai_responses")]
    OpenAiResponses {
        #[serde(default = "default_responses_path")]
        path: String,
        model: String,
        #[serde(default = "default_true")]
        stream: bool,
        #[serde(default)]
        instructions: Option<String>,
        #[serde(default)]
        extra_body: Option<Map<String, Value>>,
    },
    #[serde(rename = "agentkit_run_sse")]
    AgentKitRunSse {
        #[serde(default = "default_agentkit_app")]
        app_name: String,
        #[serde(default = "default_agentkit_user")]
        user_id: String,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default)]
        agent_id: Option<String>,
        #[serde(default)]
        environment_id: Option<String>,
        #[serde(default)]
        agent_version: Option<u64>,
        #[serde(default)]
        refresh_snapshot: bool,
        #[serde(default)]
        harness: Option<Map<String, Value>>,
        #[serde(default = "default_true")]
        streaming: bool,
    },
    VolcengineMaInfra {
        #[serde(default = "default_ma_beta")]
        beta_header: String,
        #[serde(default)]
        agent_id: Option<String>,
        #[serde(default)]
        environment_id: Option<String>,
        #[serde(default)]
        runtime_template_id: Option<String>,
        #[serde(default)]
        session_id: Option<String>,
        #[serde(default = "default_ma_title")]
        title: String,
        #[serde(default = "default_poll_interval_ms")]
        poll_interval_ms: u64,
        #[serde(default = "default_max_poll_interval_ms")]
        max_poll_interval_ms: u64,
        #[serde(default = "default_true")]
        archive_on_close: bool,
    },
    GenericHttp(Box<GenericHttpConfig>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GenericMode {
    Json,
    Sse,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericHttpConfig {
    pub mode: GenericMode,
    #[serde(default = "default_agent_step_kind")]
    pub step_kind: StepKind,
    #[serde(default)]
    pub session: Option<GenericSessionConfig>,
    pub request: GenericRequestTemplate,
    pub response: GenericResponseMapping,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericSessionConfig {
    #[serde(default)]
    pub create: Option<GenericSessionCreateConfig>,
    #[serde(default)]
    pub close: Option<GenericSessionCloseConfig>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericSessionCreateConfig {
    #[serde(default = "default_post")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<Value>,
    #[serde(default)]
    pub session_id_selector: Option<String>,
    #[serde(default)]
    pub capture_headers: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericSessionCloseConfig {
    #[serde(default = "default_post")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericRequestTemplate {
    #[serde(default = "default_post")]
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericToolCallMapping {
    pub items: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub arguments: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericToolResultMapping {
    pub items: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericUsageMapping {
    #[serde(default)]
    pub input_tokens: Option<String>,
    #[serde(default)]
    pub output_tokens: Option<String>,
    #[serde(default)]
    pub total_tokens: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericResponseMapping {
    #[serde(default)]
    pub text_selector: Option<String>,
    #[serde(default)]
    pub delta_selector: Option<String>,
    #[serde(default)]
    pub reasoning_selector: Option<String>,
    #[serde(default)]
    pub error_selector: Option<String>,
    #[serde(default)]
    pub partial_selector: Option<String>,
    #[serde(default = "default_done_sentinel")]
    pub done_sentinel: String,
    #[serde(default)]
    pub tool_call_selector: Option<GenericToolCallMapping>,
    #[serde(default)]
    pub tool_result_selector: Option<GenericToolResultMapping>,
    #[serde(default)]
    pub usage_selector: Option<GenericUsageMapping>,
}

/// Parsed validated origin & base path prefix from [`TargetConfig::base_url`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedBaseUrl {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub authority: Authority,
    pub base_path: String,
}

impl TargetConfig {
    pub fn from_file(path: &Path) -> io::Result<Self> {
        let bytes = fs::read(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot read target config {}: {error}", path.display()),
            )
        })?;
        // Avoid echoing potentially sensitive values on JSON parse failures.
        let config: Self = serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid target config {} at line {}, column {}",
                    path.display(),
                    error.line(),
                    error.column()
                ),
            )
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn parse_base_url(&self) -> io::Result<ParsedBaseUrl> {
        let trimmed = self.base_url.trim();
        let uri: Uri = trimmed.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid target base_url")
        })?;
        let scheme = uri
            .scheme()
            .filter(|s| *s == &Scheme::HTTP || *s == &Scheme::HTTPS)
            .cloned()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "target base_url must use http:// or https://",
                )
            })?;
        if uri.query().is_some() || trimmed.contains('#') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target base_url must not contain query parameters or fragments",
            ));
        }
        let authority = uri.authority().cloned().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "target base_url missing host")
        })?;
        if authority.as_str().contains('@') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target base_url must not embed userinfo credentials",
            ));
        }
        if authority.port_u16().is_none() && authority.as_str().len() != authority.host().len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target base_url has an empty or malformed port",
            ));
        }
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        if host.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target base_url missing host",
            ));
        }
        let port = match authority.port_u16() {
            Some(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "target base_url port must be non-zero",
                ));
            }
            Some(port) => port,
            None => {
                if scheme == Scheme::HTTPS {
                    443
                } else {
                    80
                }
            }
        };
        let base_path = uri.path().trim_end_matches('/').to_owned();
        Ok(ParsedBaseUrl {
            scheme,
            host,
            port,
            authority,
            base_path,
        })
    }

    pub fn join_url(&self, relative_path: &str) -> io::Result<Uri> {
        let base = self.parse_base_url()?;
        let rel = if relative_path.starts_with('/') {
            relative_path.to_owned()
        } else {
            format!("/{relative_path}")
        };
        let combined = if base.base_path.is_empty() {
            rel
        } else {
            format!("{}{}", base.base_path, rel)
        };
        let pq: PathAndQuery = combined.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid target request path")
        })?;
        Uri::builder()
            .scheme(base.scheme)
            .authority(base.authority)
            .path_and_query(pq)
            .build()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "failed to build target URI"))
    }

    pub fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs.max(1))
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs.max(1))
    }

    pub fn turn_timeout(&self) -> Duration {
        Duration::from_secs(self.turn_timeout_secs.max(1))
    }

    pub fn validate(&self) -> io::Result<()> {
        self.parse_base_url()?;
        self.auth.validate()?;
        if self.connect_timeout_secs == 0
            || self.request_timeout_secs == 0
            || self.turn_timeout_secs == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "timeouts must be positive integers",
            ));
        }
        let auth_headers = self.auth.configured_header_names();
        validate_header_map(&self.headers, &auth_headers)?;
        match &self.protocol {
            ProtocolConfig::OpenAiChatCompletions { model, .. }
            | ProtocolConfig::OpenAiResponses { model, .. } => {
                if model.trim().is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "OpenAI protocol requires a non-empty `model`",
                    ));
                }
            }
            ProtocolConfig::AgentKitRunSse {
                app_name,
                user_id,
                agent_version,
                refresh_snapshot,
                ..
            } => {
                if app_name.trim().is_empty() || user_id.trim().is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "agentkit_run_sse requires non-empty `app_name` and `user_id`",
                    ));
                }
                if *refresh_snapshot && agent_version.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "agentkit_run_sse cannot set both `refresh_snapshot` and `agent_version`",
                    ));
                }
            }
            ProtocolConfig::VolcengineMaInfra {
                session_id,
                agent_id,
                environment_id,
                poll_interval_ms,
                max_poll_interval_ms,
                beta_header,
                ..
            } => {
                validate_header_fragment(beta_header)?;
                if session_id.as_deref().unwrap_or("").trim().is_empty()
                    && (agent_id.as_deref().unwrap_or("").trim().is_empty()
                        || environment_id.as_deref().unwrap_or("").trim().is_empty())
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "volcengine_ma_infra requires `session_id` or both `agent_id` and `environment_id`",
                    ));
                }
                if *poll_interval_ms == 0 || *max_poll_interval_ms < *poll_interval_ms {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "volcengine_ma_infra poll intervals must satisfy 0 < poll_interval_ms <= max_poll_interval_ms",
                    ));
                }
            }
            ProtocolConfig::GenericHttp(generic) => {
                validate_http_method(&generic.request.method)?;
                if generic.request.path.trim().is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "generic_http requires a non-empty `request.path`",
                    ));
                }
                validate_header_map(&generic.request.headers, &auth_headers)?;
                if let Some(session) = &generic.session {
                    if let Some(create) = &session.create {
                        validate_http_method(&create.method)?;
                        if create.path.trim().is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "generic_http session.create requires a non-empty `path`",
                            ));
                        }
                        validate_header_map(&create.headers, &auth_headers)?;
                        for h in &create.capture_headers {
                            validate_header_name(h)?;
                        }
                    }
                    if let Some(close) = &session.close {
                        validate_http_method(&close.method)?;
                        if close.path.trim().is_empty() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "generic_http session.close requires a non-empty `path`",
                            ));
                        }
                        validate_header_map(&close.headers, &auth_headers)?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn validate_http_method(method: &str) -> io::Result<()> {
    match method.to_ascii_uppercase().as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported HTTP method `{method}`"),
        )),
    }
}

fn validate_header_map(headers: &BTreeMap<String, String>, auth_headers: &[String]) -> io::Result<()> {
    for (name, value) in headers {
        validate_header_name(name)?;
        validate_header_fragment(value)?;
        let lower = name.to_ascii_lowercase();
        if RESERVED_AUTH_HEADERS.contains(&lower.as_str())
            || auth_headers.iter().any(|h| h == &lower)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "static header `{name}` conflicts with auth or reserved credential headers; use `auth` instead"
                ),
            ));
        }
        if FORBIDDEN_FRAMING_HEADERS.contains(&lower.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("static header `{name}` is reserved for transport framing"),
            ));
        }
    }
    Ok(())
}

fn validate_header_name(name: &str) -> io::Result<()> {
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid HTTP header name `{name}`"),
        )
    })?;
    Ok(())
}

fn validate_header_fragment(value: &str) -> io::Result<()> {
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0))
        || HeaderValue::from_str(value).is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP header value contains forbidden control characters",
        ));
    }
    Ok(())
}

fn default_true() -> bool {
    true
}
fn default_connect_timeout_secs() -> u64 {
    15
}
fn default_request_timeout_secs() -> u64 {
    60
}
fn default_turn_timeout_secs() -> u64 {
    180
}
fn default_chat_path() -> String {
    "/v1/chat/completions".to_owned()
}
fn default_responses_path() -> String {
    "/v1/responses".to_owned()
}
fn default_agentkit_app() -> String {
    "harness_agent".to_owned()
}
fn default_agentkit_user() -> String {
    "agenttomo".to_owned()
}
fn default_ma_beta() -> String {
    "managed-agents-2026-04-01".to_owned()
}
fn default_ma_title() -> String {
    "AgentTomo HTTP Session".to_owned()
}
fn default_poll_interval_ms() -> u64 {
    1000
}
fn default_max_poll_interval_ms() -> u64 {
    3000
}
fn default_agent_step_kind() -> StepKind {
    StepKind::Agent
}
fn default_post() -> String {
    "POST".to_owned()
}
fn default_done_sentinel() -> String {
    "[DONE]".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct MapResolver(BTreeMap<String, String>);
    impl SecretResolver for MapResolver {
        fn resolve(&self, name: &str) -> Option<String> {
            self.0.get(name).cloned()
        }
    }

    fn base_target(base_url: &str) -> TargetConfig {
        serde_json::from_value(json!({
            "base_url": base_url,
            "protocol": {
                "kind": "openai_chat_completions",
                "model": "gpt-4o-mini"
            }
        }))
        .unwrap()
    }

    #[test]
    fn all_five_protocol_kind_tags_deserialize_with_spec_names() {
        for payload in [
            json!({"base_url": "https://a.example", "protocol": {"kind": "openai_chat_completions", "model": "m"}}),
            json!({"base_url": "https://a.example", "protocol": {"kind": "openai_responses", "model": "m"}}),
            json!({"base_url": "https://a.example", "protocol": {"kind": "agentkit_run_sse"}}),
            json!({"base_url": "https://a.example", "protocol": {"kind": "volcengine_ma_infra", "session_id": "ses_1"}}),
            json!({
                "base_url": "https://a.example",
                "protocol": {
                    "kind": "generic_http",
                    "mode": "json",
                    "request": {"path": "/chat"},
                    "response": {
                        "text_selector": "$.reply",
                        "tool_call_selector": {"items": "$.tools[*]", "id": "$.id", "name": "$.name", "arguments": "$.args"},
                        "tool_result_selector": {"items": "$.results[*]", "id": "$.id", "name": "$.name", "output": "$.out"},
                        "usage_selector": {"input_tokens": "$.in", "output_tokens": "$.out", "total_tokens": "$.total"}
                    }
                }
            }),
        ] {
            let cfg: TargetConfig = serde_json::from_value(payload).unwrap();
            cfg.validate().unwrap();
        }
    }

    #[test]
    fn base_url_validation_and_prefix_joining() {
        for bad in [
            "ftp://example.com",
            "https://user:pass@example.com",
            "https://example.com/api?k=v",
            "https://example.com/api#frag",
            "https://example.com:0/api",
            "https://example.com:/api",
        ] {
            assert!(base_target(bad).validate().is_err(), "{bad}");
        }

        let cfg = base_target("https://ark.cn-beijing.volces.com/api/v3/");
        cfg.validate().unwrap();
        assert_eq!(
            cfg.join_url("/chat/completions").unwrap().to_string(),
            "https://ark.cn-beijing.volces.com/api/v3/chat/completions"
        );
        assert_eq!(
            cfg.join_url("chat/completions?foo=1").unwrap().to_string(),
            "https://ark.cn-beijing.volces.com/api/v3/chat/completions?foo=1"
        );
    }

    #[test]
    fn static_headers_reject_reserved_and_conflicting_auth_headers() {
        let mut cfg: TargetConfig = serde_json::from_value(json!({
            "base_url": "https://example.com",
            "headers": {"Authorization": "Bearer leaked"},
            "protocol": {"kind": "openai_chat_completions", "model": "m"}
        }))
        .unwrap();
        assert!(cfg.validate().is_err());

        cfg.headers.clear();
        cfg.headers.insert("x-api-key".into(), "plain".into());
        cfg.auth = AuthConfig::HeaderEnv {
            header: "X-Api-Key".into(),
            env: "MY_API_KEY".into(),
            prefix: String::new(),
            required: true,
        };
        assert!(cfg.validate().is_err());

        cfg.headers.clear();
        cfg.headers.insert("x-tag".into(), "ok\x07bell".into());
        assert!(cfg.validate().is_err());

        cfg.headers.clear();
        cfg.auth = AuthConfig::HeaderEnv {
            header: "Host".into(),
            env: "MY_HOST".into(),
            prefix: String::new(),
            required: true,
        };
        assert!(cfg.validate().is_err());

        cfg.auth = AuthConfig::None;
        cfg.headers.insert("x-tag".into(), "ok".into());
        cfg.validate().unwrap();
    }

    #[test]
    fn auth_resolution_handles_required_optional_and_empty_secrets() {
        let auth = AuthConfig::HeadersEnv {
            items: vec![
                HeaderEnvAuth {
                    header: "x-api-key".into(),
                    env: "MA_KEY".into(),
                    prefix: String::new(),
                    required: true,
                },
                HeaderEnvAuth {
                    header: "x-ark-key".into(),
                    env: "ARK_KEY".into(),
                    prefix: String::new(),
                    required: false,
                },
            ],
        };
        let resolver = MapResolver(BTreeMap::from([
            ("MA_KEY".into(), "secret-ma-token".into()),
            ("ARK_KEY".into(), "   ".into()),
        ]));
        let resolved = auth.resolve(&resolver).unwrap();
        assert_eq!(resolved.headers.len(), 1);
        assert_eq!(resolved.header_value("x-api-key"), Some("secret-ma-token"));
        assert_eq!(resolved.secrets, ["secret-ma-token"]);

        let missing = auth.resolve(&MapResolver(BTreeMap::new())).unwrap_err();
        assert!(missing.to_string().contains("MA_KEY"));
    }
}
