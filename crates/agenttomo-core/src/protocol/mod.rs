//! Model protocols normalize wire data without knowing which agent sent it.
pub mod agentkit;
pub mod chat_completions;
pub mod responses;

use http::{HeaderMap, Method, StatusCode, Uri, uri::Authority};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{io, sync::Arc};

pub use crate::trajectory::{
    MessageKind, ModelStatus, StepKind, ToolExecution, ToolVisibility, Usage, kind,
};

pub use crate::limits::{
    DEFAULT_RUN_BUDGET_BYTES, DEFAULT_RUN_BUDGET_MIB, MAX_CONTENT, MAX_CONTENT_MIB,
    MAX_SSE_STREAM_BYTES,
};

/// Strongly-typed semantic event produced by a [`ModelDecoder`].
///
/// Protocol decoders normalize vendor wire syntax into this closed set of
/// semantic variants. Only genuinely unstructured model payloads (full request
/// bodies, tool arguments/results, complete response snapshots) remain [`Value`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum ModelEvent {
    #[serde(rename = "agent.model.request")]
    Request {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parallel_tool_calls: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generate: Option<bool>,
        #[serde(default)]
        body: Value,
    },
    #[serde(rename = "agent.model.started")]
    Started {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<Value>,
    },
    #[serde(rename = "agent.message.delta")]
    MessageDelta {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        item_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        #[serde(default)]
        delta: String,
        #[serde(default)]
        delta_truncated: bool,
    },
    #[serde(rename = "agent.message")]
    Message {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        item_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        #[serde(default)]
        message_kind: MessageKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        phase: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        finish_reason: Option<String>,
        #[serde(default)]
        text: String,
    },
    #[serde(rename = "agent.reasoning")]
    Reasoning {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        item_id: String,
        #[serde(default)]
        text: String,
    },
    #[serde(rename = "agent.tool.started")]
    ToolStarted {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        external_call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        #[serde(default)]
        name: String,
        #[serde(default)]
        tool_type: String,
        #[serde(default)]
        execution: ToolExecution,
        #[serde(default)]
        visibility: ToolVisibility,
    },
    #[serde(rename = "agent.tool.call")]
    ToolCall {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        external_call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        #[serde(default)]
        name: String,
        #[serde(default)]
        tool_type: String,
        #[serde(default)]
        execution: ToolExecution,
        #[serde(default)]
        visibility: ToolVisibility,
        #[serde(default)]
        arguments: Value,
    },
    #[serde(rename = "agent.tool.result")]
    ToolResult {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        external_call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        execution: Option<ToolExecution>,
        #[serde(default)]
        visibility: ToolVisibility,
        #[serde(default)]
        output: Value,
    },
    #[serde(rename = "agent.model.complete")]
    Complete {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        status: ModelStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage: Option<Usage>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<Value>,
    },
    #[serde(rename = "agent.capture.error")]
    CaptureError {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response_id: Option<String>,
        #[serde(default)]
        error: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status_code: Option<u16>,
    },
}

impl ModelEvent {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Request { .. } => kind::MODEL_REQUEST,
            Self::Started { .. } => kind::MODEL_STARTED,
            Self::MessageDelta { .. } => kind::MESSAGE_DELTA,
            Self::Message { .. } => kind::MESSAGE,
            Self::Reasoning { .. } => kind::REASONING,
            Self::ToolStarted { .. } => kind::TOOL_STARTED,
            Self::ToolCall { .. } => kind::TOOL_CALL,
            Self::ToolResult { .. } => kind::TOOL_RESULT,
            Self::Complete { .. } => kind::MODEL_COMPLETE,
            Self::CaptureError { .. } => kind::CAPTURE_ERROR,
        }
    }

    pub fn response_id(&self) -> Option<&str> {
        match self {
            Self::Request { .. } => None,
            Self::Started { response_id, .. }
            | Self::MessageDelta { response_id, .. }
            | Self::Message { response_id, .. }
            | Self::Reasoning { response_id, .. }
            | Self::ToolStarted { response_id, .. }
            | Self::ToolCall { response_id, .. }
            | Self::ToolResult { response_id, .. }
            | Self::Complete { response_id, .. }
            | Self::CaptureError { response_id, .. } => response_id.as_deref(),
        }
    }

    pub fn set_response_id(&mut self, id: String) {
        match self {
            Self::Request { .. } => {}
            Self::Started { response_id, .. }
            | Self::MessageDelta { response_id, .. }
            | Self::Message { response_id, .. }
            | Self::Reasoning { response_id, .. }
            | Self::ToolStarted { response_id, .. }
            | Self::ToolCall { response_id, .. }
            | Self::ToolResult { response_id, .. }
            | Self::Complete { response_id, .. }
            | Self::CaptureError { response_id, .. } => *response_id = Some(id),
        }
    }

    pub fn set_response_id_if_missing(&mut self, id: &str) {
        if self.response_id().is_none() {
            self.set_response_id(id.to_owned());
        }
    }

    pub fn set_status_code(&mut self, code: u16) {
        match self {
            Self::Started { status_code, .. }
            | Self::Complete { status_code, .. }
            | Self::CaptureError { status_code, .. } => *status_code = Some(code),
            _ => {}
        }
    }

    pub fn external_call_id(&self) -> Option<&str> {
        match self {
            Self::ToolStarted {
                external_call_id, ..
            }
            | Self::ToolCall {
                external_call_id, ..
            }
            | Self::ToolResult {
                external_call_id, ..
            } => external_call_id.as_deref(),
            _ => None,
        }
    }

    pub fn tool_execution(&self) -> Option<ToolExecution> {
        match self {
            Self::ToolStarted { execution, .. } | Self::ToolCall { execution, .. } => {
                Some(*execution)
            }
            Self::ToolResult { execution, .. } => *execution,
            _ => None,
        }
    }

    pub fn truncate_delta(&mut self, max_chars: usize) {
        if let Self::MessageDelta {
            delta,
            delta_truncated,
            ..
        } = self
        {
            let prefix = delta.chars().take(max_chars).collect::<String>();
            if prefix.len() < delta.len() {
                *delta_truncated = true;
                *delta = prefix;
            }
        }
    }

    /// Primary JSON field name holding this variant's large semantic payload
    /// when offloaded to `agent-payloads.bin`.
    pub fn payload_field_name(&self) -> Option<&'static str> {
        match self {
            Self::Request { .. } => Some("body"),
            Self::Message { .. } | Self::Reasoning { .. } => Some("text"),
            Self::ToolCall { .. } => Some("arguments"),
            Self::ToolResult { .. } => Some("output"),
            Self::Started { .. } | Self::Complete { .. } => Some("detail"),
            Self::MessageDelta { .. } | Self::ToolStarted { .. } | Self::CaptureError { .. } => {
                None
            }
        }
    }

    /// Returns `true` if `kind` matches one of [`ModelEvent`]'s canonical `agent.*` kinds.
    pub fn is_model_event_kind(event_kind: &str) -> bool {
        matches!(
            event_kind,
            kind::MODEL_REQUEST
                | kind::MODEL_STARTED
                | kind::MESSAGE_DELTA
                | kind::MESSAGE
                | kind::REASONING
                | kind::TOOL_STARTED
                | kind::TOOL_CALL
                | kind::TOOL_RESULT
                | kind::MODEL_COMPLETE
                | kind::CAPTURE_ERROR
        )
    }

    /// Serialize this variant's fields into a flat JSON object map (without the `"kind"` tag).
    pub fn to_data_map(&self, omit_offloaded_payload: bool) -> Map<String, Value> {
        let mut map = match serde_json::to_value(self).expect("ModelEvent serialization cannot fail")
        {
            Value::Object(map) => map,
            _ => unreachable!("tagged ModelEvent always serializes to a JSON object"),
        };
        map.remove("kind");
        if omit_offloaded_payload && let Some(field) = self.payload_field_name() {
            map.remove(field);
        }
        map
    }

    /// Deserialize a [`ModelEvent`] from its external `kind` tag and flat JSON `data` object.
    pub fn from_kind_and_data(event_kind: &str, data: &Value) -> Result<Self, serde_json::Error> {
        let mut map = match data {
            Value::Object(obj) => obj.clone(),
            _ => Map::new(),
        };
        map.insert("kind".to_owned(), Value::String(event_kind.to_owned()));
        serde_json::from_value(Value::Object(map))
    }

    /// Borrow/clone the out-of-band payload value for inspection or tests.
    pub fn payload(&self) -> Option<Value> {
        match self {
            Self::Request { body, .. } => Some(body.clone()),
            Self::Started { detail, .. } | Self::Complete { detail, .. } => detail.clone(),
            Self::Message { text, .. } | Self::Reasoning { text, .. } => {
                Some(Value::String(text.clone()))
            }
            Self::ToolCall { arguments, .. } => Some(arguments.clone()),
            Self::ToolResult { output, .. } => Some(output.clone()),
            Self::MessageDelta { .. }
            | Self::ToolStarted { .. }
            | Self::CaptureError { .. } => None,
        }
    }

    /// Move out the large out-of-band payload value prior to persistence and serialization.
    pub fn take_payload(&mut self) -> Option<Value> {
        match self {
            Self::Request { body, .. } => Some(std::mem::replace(body, Value::Null)),
            Self::Started { detail, .. } | Self::Complete { detail, .. } => detail.take(),
            Self::Message { text, .. } | Self::Reasoning { text, .. } => {
                Some(Value::String(std::mem::take(text)))
            }
            Self::ToolCall { arguments, .. } => Some(std::mem::replace(arguments, Value::Null)),
            Self::ToolResult { output, .. } => Some(std::mem::replace(output, Value::Null)),
            Self::MessageDelta { .. }
            | Self::ToolStarted { .. }
            | Self::CaptureError { .. } => None,
        }
    }

    /// Restore a previously offloaded payload (e.g., read back from `agent-payloads.bin`).
    pub fn set_payload(&mut self, value: Value) {
        match self {
            Self::Request { body, .. } => *body = value,
            Self::Started { detail, .. } | Self::Complete { detail, .. } => *detail = Some(value),
            Self::Message { text, .. } | Self::Reasoning { text, .. } => {
                *text = match value {
                    Value::String(s) => s,
                    other => other.to_string(),
                };
            }
            Self::ToolCall { arguments, .. } => *arguments = value,
            Self::ToolResult { output, .. } => *output = value,
            Self::MessageDelta { .. }
            | Self::ToolStarted { .. }
            | Self::CaptureError { .. } => {}
        }
    }
}

/// Normalize a host or `host:port` authority into lowercase host-only form
/// (without port, IPv6 brackets, or trailing dot). Rejects userinfo (`@`) and
/// malformed authority syntax.
pub fn normalize_host(authority: &str) -> Option<String> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.contains('@') {
        return None;
    }
    let parsed: Authority = trimmed.parse().ok()?;
    if parsed.as_str().contains('@')
        || (parsed.port_u16().is_none() && parsed.as_str().len() != parsed.host().len())
    {
        return None;
    }
    let host = parsed
        .host()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// Connection-verified HTTP request metadata supplied to a [`ModelDetector`].
#[derive(Clone, Copy, Debug)]
pub struct RequestHead<'a> {
    pub method: &'a Method,
    /// Verified lowercase host without port or trailing dot.
    pub host: Option<&'a str>,
    pub uri: &'a Uri,
    pub headers: &'a HeaderMap,
}

impl<'a> RequestHead<'a> {
    pub fn new(
        method: &'a Method,
        host: Option<&'a str>,
        uri: &'a Uri,
        headers: &'a HeaderMap,
    ) -> Self {
        Self {
            method,
            host,
            uri,
            headers,
        }
    }

    pub fn path(&self) -> &str {
        self.uri.path()
    }
}

/// One framed stream event delivered to a [`ModelDecoder`] (e.g. an SSE frame
/// or a WebSocket text message).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamEvent<'a> {
    pub event: Option<&'a str>,
    pub id: Option<&'a str>,
    pub data: &'a str,
}

impl<'a> StreamEvent<'a> {
    pub fn data(data: &'a str) -> Self {
        Self {
            event: None,
            id: None,
            data,
        }
    }
}

/// How an underlying streaming response ended when finalizing a [`ModelDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamEnd {
    /// Transport reached a clean EOF (e.g. chunked `0\r\n\r\n` or normal close).
    Complete,
    /// Transport was aborted, reset, or truncated before clean EOF.
    Interrupted,
}

/// Stateless model wire-format descriptor (`id`, step kind, SSE fallback hint, decoder factory).
pub trait ModelProtocol: Send + Sync {
    /// Canonical protocol format identifier (e.g. `"openai.responses"`, `"openai.chat_completions"`).
    fn id(&self) -> &str;
    /// Allocate a fresh stateful decoder for one observed HTTP/WebSocket exchange.
    fn decoder(&self) -> Box<dyn ModelDecoder>;
    /// Whether a 2xx response omitting `Content-Type` should fall back to SSE parsing.
    fn expects_sse(&self) -> bool {
        false
    }
    /// Whether this protocol invokes a direct LLM API or a remote Agent endpoint.
    fn step_kind(&self) -> StepKind {
        StepKind::Llm
    }
}

/// Receives decompressed bodies and framed payloads. Payload syntax and vendor
/// sentinels belong here; forwarding, limits and evidence correlation do not.
pub trait ModelDecoder: Send {
    fn request(&mut self, bytes: &[u8]) -> io::Result<Vec<ModelEvent>>;
    fn http_response(&mut self, status: StatusCode, bytes: &[u8]) -> io::Result<Vec<ModelEvent>>;
    fn event(&mut self, event: &StreamEvent<'_>) -> io::Result<Vec<ModelEvent>>;
    fn websocket_request(&mut self, bytes: &[u8]) -> io::Result<Vec<ModelEvent>>;
    /// Finalize a streaming response when the transport ends without an earlier
    /// terminal event. Protocols with explicit terminal events (e.g. OpenAI
    /// Responses) keep this as a no-op.
    fn finish(&mut self, _end: StreamEnd) -> io::Result<Vec<ModelEvent>> {
        Ok(Vec::new())
    }
}

/// Unified recognition plugin deciding whether an HTTP request carries a model protocol
/// and which [`ModelProtocol`] handles it.
///
/// Built-in URL matching, declarative `host + path` routing, and custom upper-layer
/// overrides all implement this single trait.
pub trait ModelDetector: Send + Sync {
    fn detect(&self, request: &RequestHead<'_>) -> Option<Arc<dyn ModelProtocol>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostMatch {
    Any,
    Exact(String),
    /// Matches the domain itself or any subdomain on a dot boundary (e.g. `"volces.com"`).
    Suffix(String),
}

impl HostMatch {
    pub fn exact(host: impl AsRef<str>) -> Self {
        Self::Exact(
            host.as_ref()
                .trim()
                .trim_matches(['[', ']'])
                .trim_end_matches('.')
                .to_ascii_lowercase(),
        )
    }

    pub fn suffix(domain: impl AsRef<str>) -> Self {
        Self::Suffix(
            domain
                .as_ref()
                .trim()
                .trim_matches('.')
                .to_ascii_lowercase(),
        )
    }

    fn matches(&self, host: Option<&str>) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(expected) => !expected.is_empty() && host == Some(expected.as_str()),
            Self::Suffix(suffix) => {
                if suffix.is_empty() {
                    return false;
                }
                let Some(actual) = host else {
                    return false;
                };
                actual == suffix
                    || (actual.len() > suffix.len()
                        && actual.ends_with(suffix.as_str())
                        && actual.as_bytes()[actual.len() - suffix.len() - 1] == b'.')
            }
        }
    }
}

fn normalize_path(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathMatch {
    Exact(String),
    Prefix(String),
    Suffix(String),
}

impl PathMatch {
    pub fn exact(path: impl AsRef<str>) -> Self {
        Self::Exact(normalize_path(path.as_ref()).to_owned())
    }

    pub fn prefix(path: impl AsRef<str>) -> Self {
        Self::Prefix(normalize_path(path.as_ref()).to_owned())
    }

    pub fn suffix(path: impl AsRef<str>) -> Self {
        Self::Suffix(normalize_path(path.as_ref()).to_owned())
    }

    fn matches(&self, raw_path: &str) -> bool {
        let actual = normalize_path(raw_path);
        match self {
            Self::Exact(expected) => actual == expected,
            Self::Prefix(prefix) => {
                if prefix == "/" {
                    return actual.starts_with('/');
                }
                actual == prefix
                    || (actual.len() > prefix.len()
                        && actual.starts_with(prefix.as_str())
                        && actual.as_bytes()[prefix.len()] == b'/')
            }
            Self::Suffix(suffix) => actual.ends_with(suffix.as_str()),
        }
    }
}

/// One declarative route rule inside a [`RouteDetector`].
#[derive(Clone)]
pub struct RouteRule {
    pub host: HostMatch,
    pub path: PathMatch,
    pub methods: Vec<Method>,
    pub protocol: Arc<dyn ModelProtocol>,
}

impl RouteRule {
    pub fn new(
        host: HostMatch,
        path: PathMatch,
        methods: Vec<Method>,
        protocol: Arc<dyn ModelProtocol>,
    ) -> Self {
        Self {
            host,
            path,
            methods,
            protocol,
        }
    }

    pub fn host_path(
        host: impl AsRef<str>,
        path: impl AsRef<str>,
        methods: Vec<Method>,
        protocol: Arc<dyn ModelProtocol>,
    ) -> Self {
        Self::new(HostMatch::exact(host), PathMatch::exact(path), methods, protocol)
    }

    pub fn path_suffix(
        suffix: impl AsRef<str>,
        methods: Vec<Method>,
        protocol: Arc<dyn ModelProtocol>,
    ) -> Self {
        Self::new(HostMatch::Any, PathMatch::suffix(suffix), methods, protocol)
    }

    pub fn matches(&self, request: &RequestHead<'_>) -> bool {
        (self.methods.is_empty() || self.methods.iter().any(|m| m == request.method))
            && self.host.matches(request.host)
            && self.path.matches(request.path())
    }
}

/// Built-in [`ModelDetector`] plugin matching ordered `(host, path, method)` rules.
#[derive(Clone, Default)]
pub struct RouteDetector {
    rules: Vec<RouteRule>,
}

impl RouteDetector {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Built-in default URL-suffix plugin matching OpenAI Responses, Chat Completions,
    /// and Volcengine AgentKit `/run_sse`.
    pub fn builtin() -> Self {
        Self {
            rules: vec![
                RouteRule::path_suffix(
                    "/responses",
                    vec![Method::POST, Method::GET],
                    Arc::new(responses::Responses),
                ),
                RouteRule::path_suffix(
                    "/chat/completions",
                    vec![Method::POST],
                    Arc::new(chat_completions::ChatCompletions),
                ),
                RouteRule::path_suffix(
                    "/run_sse",
                    vec![Method::POST],
                    Arc::new(agentkit::AgentKitRunSse),
                ),
            ],
        }
    }

    pub fn with_rule(mut self, rule: RouteRule) -> Self {
        self.rules.push(rule);
        self
    }

    pub fn prepend_rule(mut self, rule: RouteRule) -> Self {
        self.rules.insert(0, rule);
        self
    }
}

impl ModelDetector for RouteDetector {
    fn detect(&self, request: &RequestHead<'_>) -> Option<Arc<dyn ModelProtocol>> {
        self.rules
            .iter()
            .find(|rule| rule.matches(request))
            .map(|rule| rule.protocol.clone())
    }
}

/// Composes multiple [`ModelDetector`] plugins in priority order (first match wins).
#[derive(Clone, Default)]
pub struct ChainDetector {
    detectors: Vec<Arc<dyn ModelDetector>>,
}

impl ChainDetector {
    pub fn new(detectors: Vec<Arc<dyn ModelDetector>>) -> Self {
        Self { detectors }
    }

    pub fn with(mut self, detector: Arc<dyn ModelDetector>) -> Self {
        self.detectors.push(detector);
        self
    }
}

impl ModelDetector for ChainDetector {
    fn detect(&self, request: &RequestHead<'_>) -> Option<Arc<dyn ModelProtocol>> {
        self.detectors
            .iter()
            .find_map(|detector| detector.detect(request))
    }
}

/// Returns the default built-in [`ModelDetector`] plugin.
pub fn default_detector() -> Arc<dyn ModelDetector> {
    Arc::new(RouteDetector::builtin())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    struct CustomProtocol;
    struct DummyDecoder;

    impl ModelProtocol for CustomProtocol {
        fn id(&self) -> &str {
            "custom.messages"
        }
        fn decoder(&self) -> Box<dyn ModelDecoder> {
            Box::new(DummyDecoder)
        }
    }

    impl ModelDecoder for DummyDecoder {
        fn request(&mut self, _: &[u8]) -> io::Result<Vec<ModelEvent>> {
            Ok(Vec::new())
        }
        fn http_response(&mut self, _: StatusCode, _: &[u8]) -> io::Result<Vec<ModelEvent>> {
            Ok(Vec::new())
        }
        fn event(&mut self, _: &StreamEvent<'_>) -> io::Result<Vec<ModelEvent>> {
            Ok(Vec::new())
        }
        fn websocket_request(&mut self, _: &[u8]) -> io::Result<Vec<ModelEvent>> {
            Ok(Vec::new())
        }
    }

    struct HeaderPlugin;
    impl ModelDetector for HeaderPlugin {
        fn detect(&self, request: &RequestHead<'_>) -> Option<Arc<dyn ModelProtocol>> {
            (request.method == Method::POST
                && request.headers.contains_key("x-custom-model")
                && request.path() == "/v1/messages")
            .then(|| Arc::new(CustomProtocol) as Arc<dyn ModelProtocol>)
        }
    }

    #[test]
    fn default_detector_matches_responses_and_chat_completions_endpoints() {
        let detector = default_detector();
        let headers = HeaderMap::new();
        let check = |method: Method, uri: &str| {
            let uri: Uri = uri.parse().unwrap();
            detector
                .detect(&RequestHead::new(&method, Some("api.openai.com"), &uri, &headers))
                .map(|p| p.id().to_owned())
        };
        assert_eq!(
            check(Method::POST, "/v1/chat/completions").as_deref(),
            Some(chat_completions::PROTOCOL_ID)
        );
        assert_eq!(
            check(Method::POST, "/v1/responses").as_deref(),
            Some(responses::PROTOCOL_ID)
        );
        assert_eq!(
            check(Method::GET, "/v1/responses/").as_deref(),
            Some(responses::PROTOCOL_ID)
        );
        assert_eq!(
            check(Method::POST, "/run_sse").as_deref(),
            Some(agentkit::PROTOCOL_ID)
        );
        assert_eq!(
            detector
                .detect(&RequestHead::new(
                    &Method::POST,
                    Some("gw.apigateway-cn-beijing.volceapi.com"),
                    &"/run_sse".parse::<Uri>().unwrap(),
                    &headers,
                ))
                .unwrap()
                .step_kind(),
            StepKind::Agent
        );
        assert_eq!(check(Method::GET, "/run_sse"), None);
        assert_eq!(check(Method::POST, "/v1/messages"), None);
        assert_eq!(check(Method::DELETE, "/v1/responses"), None);
    }

    #[test]
    fn route_detector_supports_host_path_rules_and_suffix_boundaries() {
        let chat: Arc<dyn ModelProtocol> = Arc::new(chat_completions::ChatCompletions);
        let detector = RouteDetector::new()
            .with_rule(RouteRule::host_path(
                "gw.corp.internal",
                "/ai/v2/invoke",
                vec![Method::POST],
                chat.clone(),
            ))
            .with_rule(RouteRule::new(
                HostMatch::suffix("volces.com"),
                PathMatch::prefix("/api/v3"),
                vec![Method::POST],
                chat,
            ));
        let headers = HeaderMap::new();
        let detect = |host: Option<&str>, path: &str| {
            let uri: Uri = path.parse().unwrap();
            detector
                .detect(&RequestHead::new(&Method::POST, host, &uri, &headers))
                .map(|p| p.id().to_owned())
        };

        assert_eq!(
            detect(Some("gw.corp.internal"), "/ai/v2/invoke").as_deref(),
            Some(chat_completions::PROTOCOL_ID)
        );
        assert_eq!(detect(Some("other.corp.internal"), "/ai/v2/invoke"), None);
        assert_eq!(
            detect(Some("ark.cn-beijing.volces.com"), "/api/v3/chat/completions").as_deref(),
            Some(chat_completions::PROTOCOL_ID)
        );
        // Domain suffix and path prefix must respect dot and slash boundaries.
        assert_eq!(detect(Some("evilvolces.com"), "/api/v3/chat/completions"), None);
        assert_eq!(detect(Some("ark.cn-beijing.volces.com"), "/api/v30/other"), None);
        // Strict allowlist overrides default URL suffix matching.
        assert_eq!(detect(Some("example.com"), "/v1/responses"), None);
    }

    #[test]
    fn chain_detector_allows_custom_plugins_to_extend_or_override_builtin() {
        let detector = ChainDetector::new(vec![Arc::new(HeaderPlugin), default_detector()]);
        let mut headers = HeaderMap::new();
        headers.insert("x-custom-model", HeaderValue::from_static("1"));
        let messages_uri: Uri = "/v1/messages".parse().unwrap();
        let hit = detector
            .detect(&RequestHead::new(
                &Method::POST,
                Some("custom.example"),
                &messages_uri,
                &headers,
            ))
            .unwrap();
        assert_eq!(hit.id(), "custom.messages");

        let responses_uri: Uri = "/v1/responses".parse().unwrap();
        let fallback = detector
            .detect(&RequestHead::new(
                &Method::POST,
                Some("api.openai.com"),
                &responses_uri,
                &HeaderMap::new(),
            ))
            .unwrap();
        assert_eq!(fallback.id(), responses::PROTOCOL_ID);
    }

    #[test]
    fn normalize_host_strips_ports_brackets_trailing_dots_and_rejects_userinfo() {
        assert_eq!(
            normalize_host("API.OpenAI.COM.:443").as_deref(),
            Some("api.openai.com")
        );
        assert_eq!(normalize_host("[2001:DB8::1]:8443").as_deref(), Some("2001:db8::1"));
        assert_eq!(normalize_host("user@api.openai.com:443"), None);
        assert_eq!(normalize_host(""), None);
        assert_eq!(normalize_host("api.openai.com:"), None);
    }
}
