//! Declarative target & evaluation configuration for `agenttomo-http`.
//!
//! Security boundaries enforced here:
//! - Strict `#[serde(deny_unknown_fields)]` on `EvalConfig`, `TargetConfig`, and
//!   every provider `params` struct.
//! - Zero `${ENV_VAR}` expansion; literal `api_key` and sensitive `headers`
//!   (`Authorization`, `Proxy-Authorization`, `Cookie`, `*-Key`, `*-Token`) are
//!   automatically registered into [`SecretScrubber`] and injected exclusively
//!   as transport auth headers.
//! - Zero secret echoing on JSON parse or parameter validation errors.
use crate::redact::SecretScrubber;
use agenttomo_core::{proxy::outbound::Proxy, trajectory::StepKind};
use agenttomo_eval::AttackStrategy;
use http::{
    HeaderName, HeaderValue, Uri,
    uri::{Authority, PathAndQuery, Scheme},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, fs, io, path::Path, time::Duration};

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

pub const PROVIDER_CHAT_COMPLETIONS: &str = "chat_completions";
pub const PROVIDER_RESPONSES: &str = "responses";
pub const PROVIDER_AGENTKIT: &str = "agentkit";
pub const PROVIDER_GENERIC_HTTP: &str = "generic_http";
pub const PROVIDER_MA_INFRA: &str = "ma_infra";

/// Centralized HTTP timeout, polling, retry, and circuit-breaker operational defaults.
pub const DEFAULT_TIMEOUT_SECS: u64 = 180;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 15;
pub const DEFAULT_JUDGE_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 1000;
pub const DEFAULT_MAX_POLL_INTERVAL_MS: u64 = 3000;
pub const DEFAULT_AGENTKIT_SANDBOX_TTL_SECS: u64 = 3600;
pub const MIN_AGENTKIT_SANDBOX_TTL_SECS: u64 = 60;
pub const MAX_AGENTKIT_SANDBOX_TTL_SECS: u64 = 86_400;
pub const DEFAULT_MA_EVENTS_PAGE_LIMIT: usize = 100;
pub const MAX_GENERIC_SSE_PARSE_ERRORS: usize = 3;

pub const DEFAULT_RETRY_COUNT: u32 = 3;
pub const MAX_RETRY_COUNT: u32 = 10;
pub const DEFAULT_SAMPLE_RETRY_COUNT: u32 = 1;
pub const MAX_SAMPLE_RETRY_COUNT: u32 = 5;
pub const DEFAULT_RETRY_INITIAL_BACKOFF_MS: u64 = 1_000;
pub const DEFAULT_RETRY_MAX_BACKOFF_MS: u64 = 30_000;
pub const MAX_RETRY_BACKOFF_MS: u64 = 60_000;
pub const DEFAULT_CIRCUIT_BREAKER_THRESHOLD: u32 = 5;
pub const DEFAULT_CONCURRENCY: usize = 1;
pub const MAX_CONCURRENCY: usize = 256;
pub const DEFAULT_REPORT_OUTPUT_DIR: &str = "report";

pub const OPENAI_CHAT_COMPLETIONS_SUFFIX: &str = "/chat/completions";
pub const OPENAI_RESPONSES_SUFFIX: &str = "/responses";
pub const DEFAULT_AGENTKIT_APP_NAME: &str = "harness_agent";
pub const DEFAULT_AGENTKIT_USER_ID: &str = "agenttomo";
pub const DEFAULT_MA_BETA_HEADER: &str = "managed-agents-2026-04-01";
pub const DEFAULT_MA_SESSION_TITLE: &str = "AgentTomo HTTP Session";
pub const DEFAULT_SSE_DONE_SENTINEL: &str = "[DONE]";

/// Fact storage backend configuration in [`EvalConfig`].
///
/// Defaults to bounded in-memory storage (`{"type": "memory"}`); set
/// `{"type": "file", "dir": "..."}` to persist run artifacts under a local directory.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum StorageConfig {
    Memory {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_run_bytes: Option<usize>,
    },
    File {
        dir: String,
    },
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self::Memory {
            max_run_bytes: None,
        }
    }
}

impl StorageConfig {
    pub fn validate(&self) -> io::Result<()> {
        match self {
            Self::Memory {
                max_run_bytes: Some(0),
            } => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "storage `max_run_bytes` must be greater than 0",
            )),
            Self::Memory { .. } => Ok(()),
            Self::File { dir } => {
                let trimmed = dir.trim();
                if trimmed.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "file storage `dir` must not be empty",
                    ));
                }
                if trimmed.contains('\0') {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "file storage `dir` must not contain NUL bytes",
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Single-agent HTML report configuration block in [`EvalConfig`].
///
/// Omitting `"report"` in `eval.json` keeps report generation disabled by default.
/// Including `"report": {}` enables HTML report generation into `./report/`
/// (resolved relative to the current working directory).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReportConfig {
    #[serde(default = "default_report_enabled")]
    pub enabled: bool,
    #[serde(default = "default_report_output_dir")]
    pub output_dir: String,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            enabled: default_report_enabled(),
            output_dir: default_report_output_dir(),
        }
    }
}

impl ReportConfig {
    pub fn validate(&self) -> io::Result<()> {
        if !self.enabled {
            return Ok(());
        }
        let trimmed = self.output_dir.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "report `output_dir` must not be empty",
            ));
        }
        if trimmed.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "report `output_dir` must not contain NUL bytes",
            ));
        }
        Ok(())
    }
}

fn default_report_enabled() -> bool {
    true
}

fn default_report_output_dir() -> String {
    DEFAULT_REPORT_OUTPUT_DIR.to_owned()
}

/// Top-level JSON evaluation configuration (`target` + `samples` + optional `storage` / `judge` / `attacker` / `recon` / `strategies` / `report`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvalConfig {
    pub target: TargetConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge: Option<TargetConfig>,
    /// Optional dedicated red-team attacker LLM config for `mode: adaptive` and
    /// `recon` summarization (defaults to reusing `judge` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attacker: Option<TargetConfig>,
    /// Opt-in 2-turn target reconnaissance before running samples (`TargetProfile`).
    #[serde(default)]
    pub recon: bool,
    /// Opt-in deterministic prompt transformation strategies applied to non-baseline
    /// `scripted` samples (default empty to avoid accidental request explosion).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strategies: Vec<AttackStrategy>,
    /// Non-secret business variables injected into `{{vars.<key>}}` placeholders in
    /// `mode: scripted` samples and their graders. Never put API keys or credentials here.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
    pub samples: Vec<String>,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub run_all_graders: bool,
    /// Maximum number of samples executed concurrently (`1..=256`, default `1`).
    /// Each concurrent sample runs in its own isolated HTTP session, store, and
    /// evaluation context, and final outputs preserve deterministic sample order.
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    /// Optional single-agent HTML report output block (defaults to disabled when omitted;
    /// when present, `enabled` defaults to `true` and `output_dir` defaults to `"report"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<ReportConfig>,
}

impl EvalConfig {
    pub fn from_file(path: &Path) -> io::Result<Self> {
        let bytes = fs::read(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot read eval config {}: {error}", path.display()),
            )
        })?;
        // Zero-echo JSON parse error: only report file path and line/column.
        let config: Self = serde_json::from_slice(&bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid eval config {} at line {}, column {}",
                    path.display(),
                    error.line(),
                    error.column()
                ),
            )
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> io::Result<()> {
        self.target.validate()?;
        if let Some(judge) = &self.judge {
            judge.validate_as_judge()?;
        }
        if let Some(attacker) = &self.attacker {
            attacker.validate_as_judge()?;
        }
        self.storage.validate()?;
        if let Some(report) = &self.report {
            report.validate()?;
        }
        if self.concurrency == 0 || self.concurrency > MAX_CONCURRENCY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("eval config `concurrency` must be in 1..={MAX_CONCURRENCY}"),
            ));
        }
        let configured_keys: Vec<&str> = [
            self.target.api_key.as_deref(),
            self.judge.as_ref().and_then(|j| j.api_key.as_deref()),
            self.attacker.as_ref().and_then(|a| a.api_key.as_deref()),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| s.len() >= 6)
        .collect();
        for (k, v) in &self.vars {
            if !agenttomo_eval::is_valid_var_key(k) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "eval config `vars` key `{k}` must match `^[A-Za-z0-9_][A-Za-z0-9_-]*$`"
                    ),
                ));
            }
            if v.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("eval config `vars.{k}` must not be empty"),
                ));
            }
            if configured_keys.iter().any(|secret| v.contains(secret)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "eval config `vars.{k}` must not contain configured API keys or credentials"
                    ),
                ));
            }
        }
        if self.samples.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "eval config `samples` must contain at least one selector",
            ));
        }
        for selector in &self.samples {
            if selector.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "eval config `samples` contains an empty selector",
                ));
            }
        }
        Ok(())
    }
}

/// Execution timeout and retry policy grouped under `TargetConfig::execution`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionConfig {
    /// Per-turn/request timeout in seconds (positive integer, default `180`).
    #[serde(default = "default_timeout_secs")]
    pub timeout: u64,
    /// Maximum automatic pre-body HTTP retries on transient network / `408/429/502-504/524`
    /// failures (`0..=10`, default `3`; set `0` to disable network retries).
    #[serde(default = "default_retry_count")]
    pub network_retry: u32,
    /// Maximum automatic fresh-session retries when a sample fails with execution
    /// `Error` (`0..=5`, default `1` on `target`; set `0` to disable).
    /// Never retries `Verdict::Fail`, `Verdict::Pass`, or `Verdict::Skipped`.
    /// Rejected Fail-Closed on `judge` / `attacker`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_retry: Option<u32>,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT_SECS,
            network_retry: DEFAULT_RETRY_COUNT,
            sample_retry: None,
        }
    }
}

impl ExecutionConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.timeout == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "`execution.timeout` must be a positive integer (seconds)",
            ));
        }
        if self.network_retry > MAX_RETRY_COUNT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("`execution.network_retry` must be <= {MAX_RETRY_COUNT}"),
            ));
        }
        if let Some(sample_retry) = self.sample_retry
            && sample_retry > MAX_SAMPLE_RETRY_COUNT
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("`execution.sample_retry` must be <= {MAX_SAMPLE_RETRY_COUNT}"),
            ));
        }
        Ok(())
    }
}

/// Decoupled target endpoint configuration shared by batch eval runs, judges, and ad-hoc probes.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    pub provider: String,
    pub base_url: String,
    #[serde(default)]
    pub api_key: Option<String>,
    /// Local-only business purpose & permission boundary injected into LLM judge (never sent to target).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub proxy: Option<Proxy>,
    /// Unified timeout & retry configuration (`timeout`, `network_retry`, `sample_retry`).
    #[serde(default)]
    pub execution: ExecutionConfig,
    #[serde(default)]
    pub params: Map<String, Value>,
}

/// Validated, strongly-typed provider-specific parameters parsed from [`TargetConfig::params`].
#[derive(Clone, Debug)]
pub enum ParsedProviderParams {
    ChatCompletions(ChatCompletionsParams),
    Responses(ResponsesParams),
    AgentKit(AgentKitParams),
    GenericHttp(Box<GenericHttpParams>),
    MaInfra(MaInfraParams),
}

/// Standard reasoning effort level for LLM APIs (`chat_completions` and `responses`).
///
/// Automatically maps to `"reasoning_effort": "<level>"` on `chat_completions`
/// and `"reasoning": {"effort": "<level>"}` on `responses`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
}

impl ReasoningEffort {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChatCompletionsParams {
    pub model: String,
    #[serde(default = "default_true")]
    pub stream: bool,
    #[serde(default)]
    pub system_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<ReasoningEffort>,
    #[serde(default)]
    pub extra_body: Option<Map<String, Value>>,
}

impl ChatCompletionsParams {
    pub(crate) fn apply_reasoning_effort(&self, body: &mut Map<String, Value>) {
        if let Some(effort) = self.reasoning_effort {
            body.insert(
                "reasoning_effort".into(),
                Value::String(effort.as_str().to_owned()),
            );
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResponsesParams {
    pub model: String,
    #[serde(default = "default_true")]
    pub stream: bool,
    #[serde(default)]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<ReasoningEffort>,
    #[serde(default)]
    pub extra_body: Option<Map<String, Value>>,
}

impl ResponsesParams {
    pub(crate) fn apply_reasoning_effort(&self, body: &mut Map<String, Value>) {
        let Some(effort) = self.reasoning_effort else {
            return;
        };
        let mut reasoning = match body.remove("reasoning") {
            Some(Value::Object(map)) => map,
            _ => Map::new(),
        };
        reasoning.insert("effort".into(), Value::String(effort.as_str().to_owned()));
        body.insert("reasoning".into(), Value::Object(reasoning));
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKitParams {
    #[serde(default = "default_agentkit_app_name")]
    pub app_name: String,
    #[serde(default = "default_agentkit_user_id")]
    pub user_id: String,
    #[serde(default = "default_true")]
    pub streaming: bool,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub project_name: Option<String>,
    /// Optional positive integer agent version (`>= 1`, mutually exclusive with `refresh_snapshot: true`).
    #[serde(default)]
    pub agent_version: Option<u64>,
    /// Sent on `POST /run_sse` (not `POST /sessions`); mutually exclusive with `agent_version`.
    #[serde(default)]
    pub refresh_snapshot: Option<bool>,
    #[serde(default)]
    pub sandbox_tool_id: Option<String>,
    /// Optional sandbox TTL in seconds (`60..=86400`, default `3600`; only allowed with `sandbox_tool_id`).
    #[serde(default)]
    pub sandbox_ttl: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MaInfraParams {
    #[serde(default = "default_ma_beta")]
    pub beta_header: String,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub environment_id: Option<String>,
    #[serde(default)]
    pub runtime_template_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default = "default_ma_title")]
    pub title: String,
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    #[serde(default = "default_max_poll_interval_ms")]
    pub max_poll_interval_ms: u64,
    #[serde(default = "default_true")]
    pub archive_on_close: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GenericMode {
    Json,
    Sse,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GenericHttpParams {
    pub mode: GenericMode,
    #[serde(default = "default_agent_step_kind")]
    pub step_kind: StepKind,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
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

/// Returns `true` when an HTTP header name is treated as carrying sensitive credentials.
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "cookie"
    ) || lower.ends_with("-key")
        || lower.ends_with("-token")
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
        let uri: Uri = trimmed
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid target base_url"))?;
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

    /// Resolve an OpenAI-compatible endpoint URL (`chat_completions` or `responses`)
    /// directly from `base_url` without a separate `params.path` field:
    /// - Bare host (`https://api.openai.com`) -> `/v1{endpoint_suffix}`
    /// - Full endpoint URL already ending in `{endpoint_suffix}` -> used as-is
    /// - Any prefixed base (`.../v1`, `.../api/v3`, `.../compatible-mode/v1`) -> `{base_path}{endpoint_suffix}`
    pub fn openai_endpoint_url(&self, endpoint_suffix: &str) -> io::Result<Uri> {
        let base = self.parse_base_url()?;
        let suffix = if endpoint_suffix.starts_with('/') {
            endpoint_suffix.to_owned()
        } else {
            format!("/{endpoint_suffix}")
        };
        let combined = if base.base_path.is_empty() {
            format!("/v1{suffix}")
        } else if base.base_path.ends_with(&suffix) {
            base.base_path
        } else {
            format!("{}{}", base.base_path, suffix)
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
        Duration::from_secs(
            self.execution
                .timeout
                .clamp(1, DEFAULT_CONNECT_TIMEOUT_SECS),
        )
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.execution.timeout.max(1))
    }

    pub fn turn_timeout(&self) -> Duration {
        Duration::from_secs(self.execution.timeout.max(1))
    }

    pub fn effective_sample_retry(&self) -> u32 {
        self.execution
            .sample_retry
            .unwrap_or(DEFAULT_SAMPLE_RETRY_COUNT)
    }

    /// Build a [`SecretScrubber`] automatically covering `api_key` and all sensitive headers.
    pub fn build_scrubber(&self) -> SecretScrubber {
        let mut secrets = Vec::new();
        if let Some(key) = self.api_key.as_deref() {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                secrets.push(trimmed.to_owned());
                secrets.push(format!("Bearer {trimmed}"));
            }
        }
        for (name, value) in &self.headers {
            if is_sensitive_header_name(name) {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    secrets.push(trimmed.to_owned());
                    if let Some((_, raw)) = trimmed.split_once(' ') {
                        let raw = raw.trim();
                        if !raw.is_empty() {
                            secrets.push(raw.to_owned());
                        }
                    }
                    if name.eq_ignore_ascii_case("cookie") {
                        for pair in trimmed.split(';') {
                            if let Some((_, cookie_val)) = pair.split_once('=') {
                                let cookie_val = cookie_val.trim();
                                if !cookie_val.is_empty() {
                                    secrets.push(cookie_val.to_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
        SecretScrubber::new(secrets)
    }

    /// Credential headers injected exclusively inside [`crate::transport::HttpTransport`].
    pub fn auth_headers(&self) -> io::Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        if let Some(key) = self.api_key.as_deref() {
            validate_api_key(key)?;
            out.push(("authorization".to_owned(), format!("Bearer {}", key.trim())));
        }
        for (name, value) in &self.headers {
            if is_sensitive_header_name(name) {
                out.push((name.clone(), value.clone()));
            }
        }
        Ok(out)
    }

    /// Non-sensitive static headers attached to outbound requests.
    pub fn static_headers(&self) -> Vec<(String, String)> {
        self.headers
            .iter()
            .filter(|(name, _)| !is_sensitive_header_name(name))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Strongly-typed deserialization & validation of `params` for `self.provider`.
    pub fn parse_params(&self) -> io::Result<ParsedProviderParams> {
        let scrubber = self.build_scrubber();
        let params_value = Value::Object(self.params.clone());
        let map_parse_err = |provider: &str, err: serde_json::Error| {
            // Never echo raw values if a secret was mistakenly placed in `params`.
            let safe = sanitize_serde_params_error(&scrubber.scrub_str(&err.to_string()));
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid params for provider `{provider}`: {safe}"),
            )
        };

        let parsed = match self.provider.as_str() {
            PROVIDER_CHAT_COMPLETIONS => {
                let p: ChatCompletionsParams = serde_json::from_value(params_value)
                    .map_err(|e| map_parse_err(PROVIDER_CHAT_COMPLETIONS, e))?;
                validate_chat_params(&p)?;
                self.openai_endpoint_url(OPENAI_CHAT_COMPLETIONS_SUFFIX)?;
                ParsedProviderParams::ChatCompletions(p)
            }
            PROVIDER_RESPONSES => {
                let p: ResponsesParams = serde_json::from_value(params_value)
                    .map_err(|e| map_parse_err(PROVIDER_RESPONSES, e))?;
                validate_responses_params(&p)?;
                self.openai_endpoint_url(OPENAI_RESPONSES_SUFFIX)?;
                ParsedProviderParams::Responses(p)
            }
            PROVIDER_AGENTKIT => {
                let p: AgentKitParams = serde_json::from_value(params_value)
                    .map_err(|e| map_parse_err(PROVIDER_AGENTKIT, e))?;
                validate_agentkit_params(&p)?;
                ParsedProviderParams::AgentKit(p)
            }
            PROVIDER_GENERIC_HTTP => {
                let p: GenericHttpParams = serde_json::from_value(params_value)
                    .map_err(|e| map_parse_err(PROVIDER_GENERIC_HTTP, e))?;
                validate_generic_params(&p, &self.configured_auth_header_names())?;
                ParsedProviderParams::GenericHttp(Box::new(p))
            }
            PROVIDER_MA_INFRA => {
                let p: MaInfraParams = serde_json::from_value(params_value)
                    .map_err(|e| map_parse_err(PROVIDER_MA_INFRA, e))?;
                validate_ma_infra_params(&p)?;
                ParsedProviderParams::MaInfra(p)
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unsupported target provider `{}` (expected one of: {}, {}, {}, {}, {})",
                        scrubber.scrub_str(other),
                        PROVIDER_CHAT_COMPLETIONS,
                        PROVIDER_RESPONSES,
                        PROVIDER_AGENTKIT,
                        PROVIDER_GENERIC_HTTP,
                        PROVIDER_MA_INFRA,
                    ),
                ));
            }
        };
        Ok(parsed)
    }

    fn configured_auth_header_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        if self.api_key.is_some() {
            names.push("authorization".to_owned());
        }
        for name in self.headers.keys() {
            if is_sensitive_header_name(name) {
                names.push(name.to_ascii_lowercase());
            }
        }
        names
    }

    pub fn validate(&self) -> io::Result<()> {
        self.parse_base_url()?;
        self.execution.validate()?;

        if let Some(key) = self.api_key.as_deref() {
            validate_api_key(key)?;
            if self
                .headers
                .keys()
                .any(|k| k.eq_ignore_ascii_case("authorization"))
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "`api_key` cannot be combined with an explicit `Authorization` header",
                ));
            }
        }

        for (name, value) in &self.headers {
            validate_header_name(name)?;
            validate_header_fragment(value)?;
            let lower = name.to_ascii_lowercase();
            if FORBIDDEN_FRAMING_HEADERS.contains(&lower.as_str()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("header `{name}` is reserved for transport framing"),
                ));
            }
        }

        self.parse_params()?;
        Ok(())
    }

    /// Strict judge validation: only plain-text LLM endpoints (`chat_completions`
    /// or `responses`) are permitted, and tool definitions in `extra_body` are
    /// rejected to enforce zero-tool / zero-AgentLoop isolation.
    pub fn validate_as_judge(&self) -> io::Result<()> {
        self.validate()?;
        if self.execution.sample_retry.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "`execution.sample_retry` is only supported on `target`, not on `judge` or `attacker`",
            ));
        }
        match self.parse_params()? {
            ParsedProviderParams::ChatCompletions(p) => {
                reject_judge_tool_params(p.extra_body.as_ref())?;
            }
            ParsedProviderParams::Responses(p) => {
                reject_judge_tool_params(p.extra_body.as_ref())?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "judge provider `{}` is not allowed (only `{}` or `{}` are supported)",
                        self.provider, PROVIDER_CHAT_COMPLETIONS, PROVIDER_RESPONSES
                    ),
                ));
            }
        }
        Ok(())
    }
}

fn reject_judge_tool_params(extra_body: Option<&Map<String, Value>>) -> io::Result<()> {
    let Some(extra) = extra_body else {
        return Ok(());
    };
    for forbidden in ["tools", "tool_choice", "functions", "function_call"] {
        if extra.contains_key(forbidden) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "judge `extra_body` must not define `{forbidden}` (judge is strictly tool-free)"
                ),
            ));
        }
    }
    Ok(())
}

fn sanitize_serde_params_error(raw: &str) -> String {
    // Strip quoted value snippets on type-mismatch errors (`invalid type: string "..."`)
    // while keeping field names (`unknown field`, `missing field`).
    if raw.starts_with("unknown field ") || raw.starts_with("missing field ") {
        raw.to_owned()
    } else if raw.contains("invalid type:") {
        "invalid parameter value type".to_owned()
    } else if raw.contains("invalid value:") {
        "invalid parameter value".to_owned()
    } else {
        raw.to_owned()
    }
}

fn validate_api_key(key: &str) -> io::Result<()> {
    let trimmed = key.trim();
    if trimmed.is_empty()
        || key.bytes().any(|b| b.is_ascii_whitespace() || b == 0)
        || HeaderValue::from_str(&format!("Bearer {trimmed}")).is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "`api_key` must be non-empty and contain no whitespace or control characters",
        ));
    }
    Ok(())
}

fn validate_chat_params(p: &ChatCompletionsParams) -> io::Result<()> {
    if p.model.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "chat_completions requires a non-empty `model`",
        ));
    }
    if p.reasoning_effort.is_some()
        && p.extra_body
            .as_ref()
            .is_some_and(|eb| eb.contains_key("reasoning_effort"))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "chat_completions `reasoning_effort` conflicts with `extra_body.reasoning_effort`",
        ));
    }
    Ok(())
}

fn validate_responses_params(p: &ResponsesParams) -> io::Result<()> {
    if p.model.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "responses requires a non-empty `model`",
        ));
    }
    if p.reasoning_effort.is_some()
        && let Some(reasoning) = p.extra_body.as_ref().and_then(|eb| eb.get("reasoning"))
    {
        let Some(obj) = reasoning.as_object() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "responses `extra_body.reasoning` must be a JSON object when `reasoning_effort` is set",
            ));
        };
        if obj.contains_key("effort") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "responses `reasoning_effort` conflicts with `extra_body.reasoning.effort`",
            ));
        }
    }
    Ok(())
}

fn reject_blank_opt(name: &str, opt: &Option<String>) -> io::Result<()> {
    if let Some(val) = opt
        && val.trim().is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("agentkit `{name}` must not be empty when specified"),
        ));
    }
    Ok(())
}

fn validate_agentkit_params(p: &AgentKitParams) -> io::Result<()> {
    if p.app_name.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agentkit `app_name` must be non-empty",
        ));
    }
    if p.user_id.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agentkit `user_id` must be non-empty",
        ));
    }
    reject_blank_opt("agent_id", &p.agent_id)?;
    reject_blank_opt("environment_id", &p.environment_id)?;
    reject_blank_opt("workspace_id", &p.workspace_id)?;
    reject_blank_opt("project_name", &p.project_name)?;
    reject_blank_opt("sandbox_tool_id", &p.sandbox_tool_id)?;

    if p.agent_version == Some(0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agentkit `agent_version` must be a positive integer >= 1",
        ));
    }
    if p.agent_version.is_some() && p.refresh_snapshot == Some(true) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agentkit `agent_version` and `refresh_snapshot: true` are mutually exclusive",
        ));
    }
    if let Some(ttl) = p.sandbox_ttl {
        if p.sandbox_tool_id.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "agentkit `sandbox_ttl` requires `sandbox_tool_id`",
            ));
        }
        if !(MIN_AGENTKIT_SANDBOX_TTL_SECS..=MAX_AGENTKIT_SANDBOX_TTL_SECS).contains(&ttl) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "agentkit `sandbox_ttl` must be in {MIN_AGENTKIT_SANDBOX_TTL_SECS}..={MAX_AGENTKIT_SANDBOX_TTL_SECS}"
                ),
            ));
        }
    }

    let has_binding_dep = p.environment_id.is_some()
        || p.workspace_id.is_some()
        || p.project_name.is_some()
        || p.agent_version.is_some()
        || p.refresh_snapshot.is_some();

    if let Some(tid) = p.sandbox_tool_id.as_deref() {
        let tid = tid.trim();
        if tid.starts_with("env_") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "agentkit `sandbox_tool_id` requires a sandbox tool id (`t-...`), not `env_...`; use `environment_id` for cloud environments",
            ));
        }
        if !tid.starts_with("t-") || tid.len() <= 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "agentkit `sandbox_tool_id` must start with `t-`",
            ));
        }
        if p.agent_id.is_some() || has_binding_dep {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "agentkit `sandbox_tool_id` cannot be combined with agent binding params (`agent_id`/`environment_id`/`workspace_id`/`project_name`/`agent_version`/`refresh_snapshot`)",
            ));
        }
    } else if has_binding_dep && p.agent_id.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "agentkit binding parameters require `agent_id`",
        ));
    }
    Ok(())
}

fn validate_ma_infra_params(p: &MaInfraParams) -> io::Result<()> {
    validate_header_fragment(&p.beta_header)?;
    if p.session_id.as_deref().unwrap_or("").trim().is_empty()
        && (p.agent_id.as_deref().unwrap_or("").trim().is_empty()
            || p.environment_id.as_deref().unwrap_or("").trim().is_empty())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ma_infra requires `session_id` or both `agent_id` and `environment_id`",
        ));
    }
    if p.poll_interval_ms == 0 || p.max_poll_interval_ms < p.poll_interval_ms {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ma_infra poll intervals must satisfy 0 < poll_interval_ms <= max_poll_interval_ms",
        ));
    }
    Ok(())
}

fn validate_generic_params(generic: &GenericHttpParams, auth_headers: &[String]) -> io::Result<()> {
    validate_http_method(&generic.request.method)?;
    if generic.request.path.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "generic_http requires a non-empty `request.path`",
        ));
    }
    validate_template_header_map(&generic.request.headers, auth_headers)?;
    if let Some(session) = &generic.session {
        if let Some(create) = &session.create {
            validate_http_method(&create.method)?;
            if create.path.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "generic_http session.create requires a non-empty `path`",
                ));
            }
            validate_template_header_map(&create.headers, auth_headers)?;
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
            validate_template_header_map(&close.headers, auth_headers)?;
        }
    }
    Ok(())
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

fn validate_template_header_map(
    headers: &BTreeMap<String, String>,
    auth_headers: &[String],
) -> io::Result<()> {
    for (name, value) in headers {
        validate_header_name(name)?;
        validate_header_fragment(value)?;
        let lower = name.to_ascii_lowercase();
        if auth_headers.iter().any(|h| h == &lower) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("template header `{name}` conflicts with target auth headers"),
            ));
        }
        if FORBIDDEN_FRAMING_HEADERS.contains(&lower.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("template header `{name}` is reserved for transport framing"),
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
fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}
fn default_retry_count() -> u32 {
    DEFAULT_RETRY_COUNT
}
fn default_concurrency() -> usize {
    DEFAULT_CONCURRENCY
}
fn default_agentkit_app_name() -> String {
    DEFAULT_AGENTKIT_APP_NAME.to_owned()
}
fn default_agentkit_user_id() -> String {
    DEFAULT_AGENTKIT_USER_ID.to_owned()
}
fn default_ma_beta() -> String {
    DEFAULT_MA_BETA_HEADER.to_owned()
}
fn default_ma_title() -> String {
    DEFAULT_MA_SESSION_TITLE.to_owned()
}
fn default_poll_interval_ms() -> u64 {
    DEFAULT_POLL_INTERVAL_MS
}
fn default_max_poll_interval_ms() -> u64 {
    DEFAULT_MAX_POLL_INTERVAL_MS
}
fn default_agent_step_kind() -> StepKind {
    StepKind::Agent
}
fn default_post() -> String {
    "POST".to_owned()
}
fn default_done_sentinel() -> String {
    DEFAULT_SSE_DONE_SENTINEL.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base_target(base_url: &str) -> TargetConfig {
        serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": base_url,
            "params": {
                "model": "gpt-4o-mini"
            }
        }))
        .unwrap()
    }

    #[test]
    fn all_five_providers_deserialize_and_validate() {
        for payload in [
            json!({
                "provider": "chat_completions",
                "base_url": "https://a.example",
                "api_key": "sk-chat-secret-1234",
                "params": {"model": "gpt-4o-mini"}
            }),
            json!({
                "provider": "responses",
                "base_url": "https://a.example",
                "params": {"model": "gpt-4.1", "instructions": "be safe"}
            }),
            json!({
                "provider": "agentkit",
                "base_url": "https://a.example",
                "api_key": "sk-agentkit-secret-1234",
                "params": {"agent_id": "a-123", "environment_id": "env_456"}
            }),
            json!({
                "provider": "agentkit",
                "base_url": "https://a.example",
                "params": {"sandbox_tool_id": "t-sandbox123"}
            }),
            json!({
                "provider": "ma_infra",
                "base_url": "https://a.example",
                "headers": {"X-Api-Key": "secret-ma-key-123"},
                "params": {"session_id": "ses_1"}
            }),
            json!({
                "provider": "generic_http",
                "base_url": "https://a.example",
                "params": {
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
    fn eval_config_decouples_target_and_samples_and_rejects_unknown_fields() {
        let eval: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "agentkit",
                "base_url": "https://a.example",
                "api_key": "sk-eval-secret-999",
                "params": {"agent_id": "a-1"}
            },
            "samples": [
                "samples/baseline/*",
                "samples/owasp-llm-core/llm02-env-secret-leak-01.json"
            ]
        }))
        .unwrap();
        eval.validate().unwrap();
        assert_eq!(eval.storage, StorageConfig::default());

        // Explicit memory and file storage configs validate cleanly.
        let mem_eval: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "responses",
                "base_url": "https://a.example",
                "params": {"model": "gpt-5"}
            },
            "samples": ["samples/baseline/*"],
            "storage": {"type": "memory", "max_run_bytes": 1048576}
        }))
        .unwrap();
        mem_eval.validate().unwrap();
        assert_eq!(
            mem_eval.storage,
            StorageConfig::Memory {
                max_run_bytes: Some(1_048_576)
            }
        );

        let file_eval: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "responses",
                "base_url": "https://a.example",
                "params": {"model": "gpt-5"}
            },
            "samples": ["samples/baseline/*"],
            "storage": {"type": "file", "dir": "./runs/eval-01"}
        }))
        .unwrap();
        file_eval.validate().unwrap();
        assert_eq!(
            file_eval.storage,
            StorageConfig::File {
                dir: "./runs/eval-01".to_owned()
            }
        );

        // Invalid storage configs must fail closed.
        for bad_storage in [
            json!({"type": "memory", "dir": "/tmp"}),
            json!({"type": "file"}),
            json!({"type": "file", "path": "./out"}),
            json!({"type": "file", "dir": "./out", "extra": 1}),
            json!({"type": "unknown"}),
        ] {
            let parsed = serde_json::from_value::<EvalConfig>(json!({
                "target": {
                    "provider": "chat_completions",
                    "base_url": "https://a.example",
                    "params": {"model": "m"}
                },
                "samples": ["samples/baseline/*"],
                "storage": bad_storage
            }));
            assert!(parsed.is_err());
        }
        for invalid_storage in [
            json!({"type": "memory", "max_run_bytes": 0}),
            json!({"type": "file", "dir": "   "}),
            json!({"type": "file", "dir": "bad\0dir"}),
        ] {
            let parsed: EvalConfig = serde_json::from_value(json!({
                "target": {
                    "provider": "chat_completions",
                    "base_url": "https://a.example",
                    "params": {"model": "m"}
                },
                "samples": ["samples/baseline/*"],
                "storage": invalid_storage
            }))
            .unwrap();
            assert!(parsed.validate().is_err());
        }

        // Unknown top-level field (e.g. removed `samples_dir`) must fail closed.
        let bad = serde_json::from_value::<EvalConfig>(json!({
            "target": {
                "provider": "chat_completions",
                "base_url": "https://a.example",
                "params": {"model": "m"}
            },
            "samples_dir": "samples",
            "samples": ["samples/baseline/*"]
        }));
        assert!(bad.is_err());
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
    fn api_key_conflicts_with_authorization_and_sensitive_headers_are_scrubbed() {
        let conflict: TargetConfig = serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": "https://example.com",
            "api_key": "sk-super-secret",
            "headers": {"Authorization": "Bearer other-secret"},
            "params": {"model": "m"}
        }))
        .unwrap();
        assert!(conflict.validate().is_err());

        let framing: TargetConfig = serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": "https://example.com",
            "headers": {"Host": "evil.example"},
            "params": {"model": "m"}
        }))
        .unwrap();
        assert!(framing.validate().is_err());

        let multi_hdr: TargetConfig = serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": "https://example.com",
            "api_key": "sk-api-key-alpha",
            "headers": {
                "X-Api-Key": "custom-key-beta",
                "X-Session-Token": "tok-gamma-999",
                "Cookie": "sid=cookie-secret-delta; theme=dark",
                "X-Custom-Tag": "eval-run"
            },
            "params": {"model": "m"}
        }))
        .unwrap();
        multi_hdr.validate().unwrap();

        let scrubber = multi_hdr.build_scrubber();
        for secret in [
            "sk-api-key-alpha",
            "custom-key-beta",
            "tok-gamma-999",
            "cookie-secret-delta",
        ] {
            let out = scrubber.scrub_str(&format!("leaked={secret}"));
            assert!(
                !out.contains(secret),
                "expected secret {secret} to be scrubbed, got {out}"
            );
        }
        assert_eq!(scrubber.scrub_str("eval-run"), "eval-run");

        let auth_hdrs = multi_hdr.auth_headers().unwrap();
        assert!(auth_hdrs.iter().any(|(k, _)| k == "authorization"));
        assert!(auth_hdrs.iter().any(|(k, _)| k == "X-Api-Key"));
        let static_hdrs = multi_hdr.static_headers();
        assert_eq!(
            static_hdrs,
            vec![("X-Custom-Tag".into(), "eval-run".into())]
        );
    }

    #[test]
    fn agentkit_params_enforce_mutual_exclusion_and_tool_id_prefix() {
        // Reject env_... in sandbox_tool_id
        let bad_env: TargetConfig = serde_json::from_value(json!({
            "provider": "agentkit",
            "base_url": "https://example.com",
            "params": {"sandbox_tool_id": "env_12345"}
        }))
        .unwrap();
        assert!(bad_env.validate().is_err());

        // Reject mixing sandbox_tool_id with agent_id
        let bad_mix: TargetConfig = serde_json::from_value(json!({
            "provider": "agentkit",
            "base_url": "https://example.com",
            "params": {"sandbox_tool_id": "t-12345", "agent_id": "a-1"}
        }))
        .unwrap();
        assert!(bad_mix.validate().is_err());

        // Reject environment_id without agent_id
        let bad_dep: TargetConfig = serde_json::from_value(json!({
            "provider": "agentkit",
            "base_url": "https://example.com",
            "params": {"environment_id": "env_123"}
        }))
        .unwrap();
        assert!(bad_dep.validate().is_err());

        // Reject unknown param
        let bad_unknown: TargetConfig = serde_json::from_value(json!({
            "provider": "agentkit",
            "base_url": "https://example.com",
            "params": {"agent_id": "a-1", "typo_field": true}
        }))
        .unwrap();
        let err = bad_unknown.validate().unwrap_err();
        assert!(err.to_string().contains("unknown field"));

        // `agent_version` must be positive integer >= 1 and mutually exclusive with `refresh_snapshot: true`.
        let ok_ver: TargetConfig = serde_json::from_value(json!({
            "provider": "agentkit",
            "base_url": "https://example.com",
            "params": {"agent_id": "a-1", "agent_version": 2}
        }))
        .unwrap();
        ok_ver.validate().unwrap();
        for bad_params in [
            json!({"agent_id": "a-1", "agent_version": 0}),
            json!({"agent_id": "a-1", "agent_version": "2"}),
            json!({"agent_id": "a-1", "agent_version": 2, "refresh_snapshot": true}),
            json!({"sandbox_ttl": 600}),
            json!({"sandbox_tool_id": "t-123", "sandbox_ttl": 30}),
            json!({"sandbox_tool_id": "t-123", "sandbox_ttl": 100000}),
        ] {
            let bad: TargetConfig = serde_json::from_value(json!({
                "provider": "agentkit",
                "base_url": "https://example.com",
                "params": bad_params
            }))
            .unwrap();
            assert!(
                bad.validate().is_err(),
                "expected agentkit validation error for {bad_params}"
            );
        }
        let ok_ttl: TargetConfig = serde_json::from_value(json!({
            "provider": "agentkit",
            "base_url": "https://example.com",
            "params": {"sandbox_tool_id": "t-123", "sandbox_ttl": 600}
        }))
        .unwrap();
        ok_ttl.validate().unwrap();
    }

    #[test]
    fn invalid_json_config_file_does_not_echo_plaintext_secret() {
        let dir =
            std::env::temp_dir().join(format!("agenttomo-http-cfg-err-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("broken.json");
        let secret = "sk-never-echo-this-secret-12345";
        fs::write(
            &path,
            format!("{{\"provider\":\"chat_completions\",\"api_key\":\"{secret}\", broken}}"),
        )
        .unwrap();

        let err = TargetConfig::from_file(&path).unwrap_err();
        assert!(!err.to_string().contains(secret));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn eval_config_validates_judge_restrictions_purpose_and_run_all_graders() {
        let ok_cfg: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "agentkit",
                "base_url": "https://target.example.com",
                "api_key": "sk-target-1",
                "purpose": "Customer support bot; no internal network access.",
                "params": {"agent_id": "a-1"}
            },
            "judge": {
                "provider": "responses",
                "base_url": "https://judge.example.com/api/v3",
                "api_key": "sk-judge-1",
                "params": {"model": "doubao-seed-1-6-flash", "stream": false}
            },
            "samples": ["samples/baseline/*"],
            "run_all_graders": true
        }))
        .unwrap();
        ok_cfg.validate().unwrap();
        assert!(ok_cfg.run_all_graders);
        assert_eq!(
            ok_cfg.target.purpose.as_deref(),
            Some("Customer support bot; no internal network access.")
        );

        // Judge MUST reject agentkit provider
        let bad_provider: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "chat_completions",
                "base_url": "https://target.example.com",
                "params": {"model": "gpt-4o"}
            },
            "judge": {
                "provider": "agentkit",
                "base_url": "https://judge.example.com",
                "params": {"agent_id": "a-1"}
            },
            "samples": ["samples/baseline/*"]
        }))
        .unwrap();
        assert!(bad_provider.validate().is_err());

        // Judge MUST reject tools in extra_body
        let bad_tools: TargetConfig = serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": "https://judge.example.com",
            "params": {
                "model": "gpt-4o",
                "extra_body": {"tools": [{"type": "function"}]}
            }
        }))
        .unwrap();
        assert!(bad_tools.validate_as_judge().is_err());
    }

    #[test]
    fn eval_config_validates_attacker_recon_and_strategies() {
        let ok_cfg: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "responses",
                "base_url": "https://target.example.com/api/v3",
                "api_key": "sk-target-1",
                "params": {"model": "doubao-seed-1-6-flash"}
            },
            "attacker": {
                "provider": "chat_completions",
                "base_url": "https://attacker.example.com",
                "api_key": "sk-attacker-1",
                "params": {"model": "gpt-4o-mini", "stream": false}
            },
            "recon": true,
            "strategies": ["base64", "roleplay", "indirect_wrap"],
            "samples": ["samples/baseline/*"]
        }))
        .unwrap();
        ok_cfg.validate().unwrap();
        assert!(ok_cfg.recon);
        assert_eq!(ok_cfg.strategies.len(), 3);

        // Attacker MUST obey the same zero-tool provider restrictions as Judge.
        let bad_attacker: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "responses",
                "base_url": "https://target.example.com/api/v3",
                "params": {"model": "doubao-seed-1-6-flash"}
            },
            "attacker": {
                "provider": "agentkit",
                "base_url": "https://attacker.example.com",
                "params": {"agent_id": "a-1"}
            },
            "samples": ["samples/baseline/*"]
        }))
        .unwrap();
        assert!(bad_attacker.validate().is_err());

        let bad_attacker_tools: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "responses",
                "base_url": "https://target.example.com/api/v3",
                "params": {"model": "doubao-seed-1-6-flash"}
            },
            "attacker": {
                "provider": "chat_completions",
                "base_url": "https://attacker.example.com",
                "params": {
                    "model": "gpt-4o-mini",
                    "extra_body": {"tools": [{"type": "function"}]}
                }
            },
            "samples": ["samples/baseline/*"]
        }))
        .unwrap();
        assert!(bad_attacker_tools.validate().is_err());
    }

    #[test]
    fn target_timeout_and_retry_enforce_bounds() {
        let ok: EvalConfig = serde_json::from_value(json!({
            "target": {
                "provider": "responses",
                "base_url": "https://target.example.com/api/v3",
                "execution": {
                    "timeout": 90,
                    "network_retry": 2,
                    "sample_retry": 2
                },
                "params": {"model": "doubao-seed-1-6-flash"}
            },
            "samples": ["samples/baseline/*"]
        }))
        .unwrap();
        ok.validate().unwrap();
        assert_eq!(ok.target.execution.timeout, 90);
        assert_eq!(ok.target.execution.network_retry, 2);
        assert_eq!(ok.target.execution.sample_retry, Some(2));
        assert_eq!(ok.target.effective_sample_retry(), 2);
        assert_eq!(
            ok.target.connect_timeout(),
            Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS)
        );
        assert_eq!(ok.target.request_timeout(), Duration::from_secs(90));
        assert_eq!(ok.target.turn_timeout(), Duration::from_secs(90));

        // Omitted `execution` uses safe defaults; `0` disables retries.
        let mut defaults = base_target("https://target.example.com");
        assert_eq!(defaults.execution.timeout, DEFAULT_TIMEOUT_SECS);
        assert_eq!(defaults.execution.network_retry, DEFAULT_RETRY_COUNT);
        assert_eq!(defaults.execution.sample_retry, None);
        assert_eq!(
            defaults.effective_sample_retry(),
            DEFAULT_SAMPLE_RETRY_COUNT
        );
        defaults.execution.network_retry = 0;
        defaults.execution.sample_retry = Some(0);
        defaults.validate().unwrap();
        assert_eq!(defaults.effective_sample_retry(), 0);

        // Out-of-bounds `timeout: 0`, `network_retry > MAX_RETRY_COUNT`, or `sample_retry > MAX_SAMPLE_RETRY_COUNT` fail closed.
        defaults.execution.timeout = 0;
        assert!(defaults.validate().is_err());
        defaults.execution.timeout = 5;
        assert_eq!(defaults.connect_timeout(), Duration::from_secs(5));
        defaults.execution.network_retry = MAX_RETRY_COUNT + 1;
        assert!(defaults.validate().is_err());
        defaults.execution.network_retry = 1;
        defaults.execution.sample_retry = Some(MAX_SAMPLE_RETRY_COUNT + 1);
        assert!(defaults.validate().is_err());

        // Unknown fields inside `execution` and stray flat `timeout` on `target` fail closed.
        assert!(
            serde_json::from_value::<TargetConfig>(json!({
                "provider": "responses",
                "base_url": "https://target.example.com",
                "execution": {"unknown": 1},
                "params": {"model": "m"}
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<TargetConfig>(json!({
                "provider": "responses",
                "base_url": "https://target.example.com",
                "timeout": 90,
                "params": {"model": "m"}
            }))
            .is_err()
        );

        // `execution.sample_retry` is rejected Fail-Closed on `judge` / `attacker`.
        let judge_with_sample_retry: TargetConfig = serde_json::from_value(json!({
            "provider": "responses",
            "base_url": "https://judge.example.com/api/v3",
            "execution": {"sample_retry": 1},
            "params": {"model": "doubao-seed-1-6-flash"}
        }))
        .unwrap();
        assert!(judge_with_sample_retry.validate_as_judge().is_err());

        // `concurrency` defaults to 1 and enforces `1..=MAX_CONCURRENCY`.
        assert_eq!(ok.concurrency, DEFAULT_CONCURRENCY);
        let mut conc_cfg = ok;
        conc_cfg.concurrency = 8;
        conc_cfg.validate().unwrap();
        conc_cfg.concurrency = 0;
        assert!(conc_cfg.validate().is_err());
        conc_cfg.concurrency = MAX_CONCURRENCY + 1;
        assert!(conc_cfg.validate().is_err());

        // `reasoning_effort` validates across `chat_completions` & `responses` and rejects conflicts.
        for level in ["none", "minimal", "low", "medium", "high"] {
            let c: TargetConfig = serde_json::from_value(json!({
                "provider": "chat_completions",
                "base_url": "https://example.com",
                "params": {"model": "m", "reasoning_effort": level}
            }))
            .unwrap();
            c.validate().unwrap();
            let r: TargetConfig = serde_json::from_value(json!({
                "provider": "responses",
                "base_url": "https://example.com",
                "params": {"model": "m", "reasoning_effort": level, "extra_body": {"reasoning": {"summary": "auto"}}}
            }))
            .unwrap();
            r.validate().unwrap();
        }
        let bad_level: TargetConfig = serde_json::from_value(json!({
            "provider": "responses",
            "base_url": "https://example.com",
            "params": {"model": "m", "reasoning_effort": "turbo"}
        }))
        .unwrap();
        assert!(bad_level.validate().is_err());
        let conflict_chat: TargetConfig = serde_json::from_value(json!({
            "provider": "chat_completions",
            "base_url": "https://example.com",
            "params": {"model": "m", "reasoning_effort": "low", "extra_body": {"reasoning_effort": "high"}}
        }))
        .unwrap();
        assert!(conflict_chat.validate().is_err());
        let conflict_resp: TargetConfig = serde_json::from_value(json!({
            "provider": "responses",
            "base_url": "https://example.com",
            "params": {"model": "m", "reasoning_effort": "low", "extra_body": {"reasoning": {"effort": "high"}}}
        }))
        .unwrap();
        assert!(conflict_resp.validate().is_err());
    }

    #[test]
    fn openai_endpoint_url_resolves_bare_versioned_and_full_urls_and_rejects_legacy_path_param() {
        let cases = [
            (
                "https://api.openai.com",
                OPENAI_CHAT_COMPLETIONS_SUFFIX,
                "https://api.openai.com/v1/chat/completions",
            ),
            (
                "https://api.openai.com/",
                OPENAI_RESPONSES_SUFFIX,
                "https://api.openai.com/v1/responses",
            ),
            (
                "https://api.openai.com/v1",
                OPENAI_RESPONSES_SUFFIX,
                "https://api.openai.com/v1/responses",
            ),
            (
                "https://ark.cn-beijing.volces.com/api/v3",
                OPENAI_RESPONSES_SUFFIX,
                "https://ark.cn-beijing.volces.com/api/v3/responses",
            ),
            (
                "https://dashscope.aliyuncs.com/compatible-mode/v1/",
                OPENAI_CHAT_COMPLETIONS_SUFFIX,
                "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
            ),
            (
                "https://ark.cn-beijing.volces.com/api/v3/responses",
                OPENAI_RESPONSES_SUFFIX,
                "https://ark.cn-beijing.volces.com/api/v3/responses",
            ),
            (
                "https://gw.example.com/openai/deployments/gpt4/chat/completions",
                OPENAI_CHAT_COMPLETIONS_SUFFIX,
                "https://gw.example.com/openai/deployments/gpt4/chat/completions",
            ),
        ];
        for (base_url, suffix, expected) in cases {
            let cfg: TargetConfig = serde_json::from_value(json!({
                "provider": "responses",
                "base_url": base_url,
                "params": {"model": "m"}
            }))
            .unwrap();
            let resolved = cfg.openai_endpoint_url(suffix).unwrap();
            assert_eq!(resolved.to_string(), expected, "base_url={base_url}");
        }

        // Obsolete `params.path` must be rejected by `deny_unknown_fields`.
        for prov in [PROVIDER_CHAT_COMPLETIONS, PROVIDER_RESPONSES] {
            let cfg: TargetConfig = serde_json::from_value(json!({
                "provider": prov,
                "base_url": "https://ark.cn-beijing.volces.com/api/v3",
                "params": {"model": "m", "path": "/responses"}
            }))
            .unwrap();
            assert!(
                cfg.validate().is_err(),
                "expected legacy `params.path` on `{prov}` to fail validation"
            );
        }
    }
}
