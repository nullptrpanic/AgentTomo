//! Built-in Volcengine AgentKit Harness App (`/sessions` + `/run_sse`) provider.
//!
//! Protocol guarantees (aligned with `script/agentkit-chat.sh`):
//! - Auto-adapts session binding fields via a single cached read-only `GET /openapi.json`
//!   (`agent` / `agent_ws` / `harness`, zero hardcoded runtime version strings).
//! - Captures `X-Session-Id` on session creation and forwards it on every `/run_sse` call.
//! - Fail-Closed verification of returned `state` (`agentId`/`harness_id`,
//!   `environmentId`/`environment_id`, `workspaceId`/`workspace_id`) before sending turns.
//! - Always invokes `POST /run_sse` (never falls back to `/run`) and reuses
//!   `agenttomo_core::protocol::agentkit::AgentKitRunSse`.
use crate::{
    config::{AgentKitParams, DEFAULT_AGENTKIT_SANDBOX_TTL_SECS, PROVIDER_AGENTKIT, TargetConfig},
    drivers::validate_captured_header_value,
    redact::SecretScrubber,
    selector::percent_encode_component,
    session::{
        HttpSession, SessionInfo, TargetProvider, TaskOutcome,
        execute_protocol_exchange_cancellable,
    },
    transport::{HttpRequest, HttpTransport},
};
use agenttomo_core::{
    protocol::agentkit::{self, AgentKitRunSse},
    session::new_session_id,
};
use http::Method;
use serde_json::{Map, Value, json};
use std::{collections::HashSet, io};
use tokio::{sync::OnceCell, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BindingSchema {
    Agent,
    AgentWs,
    Harness,
}

pub struct AgentKitProvider {
    config: TargetConfig,
    params: AgentKitParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
    cached_schema: OnceCell<BindingSchema>,
}

impl AgentKitProvider {
    pub fn new(
        config: TargetConfig,
        params: AgentKitParams,
        transport: HttpTransport,
        scrubber: SecretScrubber,
    ) -> Self {
        Self {
            config,
            params,
            transport,
            scrubber,
            cached_schema: OnceCell::new(),
        }
    }

    /// Reuse the read-only discovery request for preflight. An unavailable gateway
    /// must not trigger a speculative session creation after the GET retry budget.
    pub(crate) async fn check_reachability(&self) -> io::Result<()> {
        self.discover_binding_schema().await.map(|_| ())
    }

    async fn detect_binding_schema(&self) -> BindingSchema {
        self.discover_binding_schema()
            .await
            .unwrap_or(BindingSchema::Agent)
    }

    async fn discover_binding_schema(&self) -> io::Result<BindingSchema> {
        // Share a successful probe, but allow a later initializer after a transient error.
        self.cached_schema
            .get_or_try_init(|| async {
                let uri = self.config.join_url("/openapi.json")?;
                let req = HttpRequest::new(Method::GET, uri)
                    .with_headers(self.config.static_headers())
                    .with_header("accept", "application/json");
                let deadline = Instant::now() + self.config.request_timeout();
                let resp = self.transport.send_buffered(req, Some(deadline)).await?;
                if matches!(resp.status.as_u16(), 404 | 405) {
                    return Ok(BindingSchema::Agent);
                }
                if !resp.status.is_success() {
                    return Err(crate::transport::response_error(
                        resp.status.as_u16(),
                        format!("AgentKit GET /openapi.json failed (HTTP {})", resp.status),
                    ));
                }
                // Unbound sessions do not use a schema. A successful empty
                // response is sufficient for the read-only reachability check.
                if self.params.agent_id.is_none() {
                    return Ok(BindingSchema::Agent);
                }
                let spec: Value = serde_json::from_slice(&resp.body)?;
                Ok(classify_openapi_binding_schema(&spec))
            })
            .await
            .copied()
    }
}

impl TargetProvider for AgentKitProvider {
    type Session = AgentKitSession;

    fn kind(&self) -> &'static str {
        PROVIDER_AGENTKIT
    }

    async fn open_session(&self) -> io::Result<Self::Session> {
        let app_enc = percent_encode_component(self.params.app_name.trim());
        let user_enc = percent_encode_component(self.params.user_id.trim());
        let path = format!("/apps/{app_enc}/users/{user_enc}/sessions");

        let mut expect_ws: Option<String> = None;
        let mut detected_schema = BindingSchema::Agent;
        let create_body = if let Some(agent_id) = self.params.agent_id.as_deref() {
            let schema = self.detect_binding_schema().await;
            detected_schema = schema;
            let mut body = Map::new();
            match schema {
                BindingSchema::Harness => {
                    let ws = self
                        .params
                        .workspace_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "agentkit runtime harness schema requires `workspace_id`, `agent_id`, and `environment_id`",
                            )
                        })?;
                    let env = self
                        .params
                        .environment_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "agentkit runtime harness schema requires `workspace_id`, `agent_id`, and `environment_id`",
                            )
                        })?;
                    expect_ws = Some(ws.to_owned());
                    body.insert("workspace_id".into(), Value::String(ws.to_owned()));
                    body.insert(
                        "harness_id".into(),
                        Value::String(agent_id.trim().to_owned()),
                    );
                    body.insert("environment_id".into(), Value::String(env.to_owned()));
                    if let Some(ver) = self.params.agent_version {
                        body.insert("agent_version".into(), Value::Number(ver.into()));
                    }
                }
                BindingSchema::Agent | BindingSchema::AgentWs => {
                    body.insert("agentId".into(), Value::String(agent_id.trim().to_owned()));
                    if let Some(env) = self.params.environment_id.as_deref() {
                        body.insert("environmentId".into(), Value::String(env.trim().to_owned()));
                    }
                    if schema == BindingSchema::AgentWs
                        && let Some(ws) = self.params.workspace_id.as_deref()
                    {
                        let ws = ws.trim().to_owned();
                        expect_ws = Some(ws.clone());
                        body.insert("workspaceId".into(), Value::String(ws));
                    }
                    if let Some(project) = self.params.project_name.as_deref() {
                        body.insert(
                            "projectName".into(),
                            Value::String(project.trim().to_owned()),
                        );
                    }
                    if let Some(ver) = self.params.agent_version {
                        body.insert("agentVersion".into(), Value::Number(ver.into()));
                    }
                }
            }
            Value::Object(body)
        } else {
            json!({})
        };

        let uri = self.config.join_url(&path)?;
        let req = HttpRequest::new(Method::POST, uri)
            .with_headers(self.config.static_headers())
            .with_header("content-type", "application/json")
            .with_header("accept", "application/json")
            .with_body(serde_json::to_vec(&create_body)?);
        let deadline = Instant::now() + self.config.request_timeout();
        let resp = self
            .transport
            .send_buffered(req, Some(deadline))
            .await
            .map_err(|err| io::Error::new(err.kind(), self.scrubber.scrub_str(&err.to_string())))?;

        crate::session::check_session_response(&resp, "agentkit session creation", &self.scrubber)?;

        let x_session_id = if let Some(raw) = resp.headers.get("x-session-id") {
            let text = raw.to_str().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "agentkit response header `x-session-id` is not valid UTF-8",
                )
            })?;
            Some(validate_captured_header_value("x-session-id", text)?)
        } else {
            None
        };

        let parsed: Value = serde_json::from_slice(&resp.body).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "agentkit session creation response is not valid JSON",
            )
        })?;
        let created_id = parsed
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "agentkit session creation response missing `id`",
                )
            })?
            .to_owned();

        if let Some(expected_agent) = self.params.agent_id.as_deref() {
            verify_bound_state(
                &parsed,
                expected_agent.trim(),
                self.params.environment_id.as_deref().map(str::trim),
                expect_ws.as_deref(),
            )?;
        }

        Ok(AgentKitSession {
            config: self.config.clone(),
            params: self.params.clone(),
            transport: self.transport.clone(),
            scrubber: self.scrubber.clone(),
            info: SessionInfo {
                session_id: new_session_id(),
                remote_session_id: Some(created_id.clone()),
                protocol: agentkit::PROTOCOL_ID.to_owned(),
            },
            remote_session_id: created_id,
            x_session_id,
            schema: detected_schema,
            closed: false,
        })
    }
}

pub struct AgentKitSession {
    config: TargetConfig,
    params: AgentKitParams,
    transport: HttpTransport,
    scrubber: SecretScrubber,
    info: SessionInfo,
    remote_session_id: String,
    x_session_id: Option<String>,
    schema: BindingSchema,
    closed: bool,
}

impl HttpSession for AgentKitSession {
    fn info(&self) -> &SessionInfo {
        &self.info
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
        if self.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "agentkit session is closed",
            ));
        }

        let mut body = Map::new();
        body.insert(
            "appName".into(),
            Value::String(self.params.app_name.trim().to_owned()),
        );
        body.insert(
            "userId".into(),
            Value::String(self.params.user_id.trim().to_owned()),
        );
        body.insert(
            "sessionId".into(),
            Value::String(self.remote_session_id.clone()),
        );
        body.insert(
            "newMessage".into(),
            json!({
                "role": "user",
                "parts": [{"text": prompt}]
            }),
        );
        body.insert("streaming".into(), Value::Bool(self.params.streaming));
        if self.params.refresh_snapshot == Some(true) {
            let key = if self.schema == BindingSchema::Harness {
                "refresh_snapshot"
            } else {
                "refreshSnapshot"
            };
            body.insert(key.into(), Value::Bool(true));
        }
        if let Some(tool_id) = self.params.sandbox_tool_id.as_deref() {
            let ttl = self
                .params
                .sandbox_ttl
                .unwrap_or(DEFAULT_AGENTKIT_SANDBOX_TTL_SECS);
            body.insert(
                "harness".into(),
                json!({
                    "sandbox": {
                        "tool_id": tool_id.trim(),
                        "ttl": ttl
                    }
                }),
            );
        }

        let uri = self.config.join_url("/run_sse")?;
        let mut request = HttpRequest::new(Method::POST, uri)
            .with_headers(self.config.static_headers())
            .with_header("content-type", "application/json")
            .with_header("accept", "text/event-stream")
            .with_body(serde_json::to_vec(&Value::Object(body))?);
        if let Some(xsid) = &self.x_session_id {
            request = request.with_header("x-session-id", xsid.clone());
        }

        let deadline = Instant::now() + self.config.turn_timeout();
        execute_protocol_exchange_cancellable(
            &self.transport,
            &self.scrubber,
            &AgentKitRunSse,
            request,
            true,
            deadline,
            cancel,
        )
        .await
    }

    async fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        Ok(())
    }
}

fn verify_bound_state(
    response: &Value,
    expected_agent: &str,
    expected_env: Option<&str>,
    expected_ws: Option<&str>,
) -> io::Result<()> {
    let state = response.get("state").and_then(Value::as_object);
    let got_agent = state.and_then(|s| {
        s.get("agentId")
            .or_else(|| s.get("harness_id"))
            .and_then(Value::as_str)
    });
    let got_env = state.and_then(|s| {
        s.get("environmentId")
            .or_else(|| s.get("environment_id"))
            .and_then(Value::as_str)
    });
    let got_ws = state.and_then(|s| {
        s.get("workspaceId")
            .or_else(|| s.get("workspace_id"))
            .and_then(Value::as_str)
    });

    let agent_ok = got_agent == Some(expected_agent);
    let env_ok = expected_env.is_none() || got_env == expected_env;
    let ws_ok = expected_ws.is_none() || got_ws == expected_ws;

    if !agent_ok || !env_ok || !ws_ok {
        let state_val = response.get("state").cloned().unwrap_or_else(|| json!({}));
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "agentkit session binding verification failed (Fail-Closed), state={state_val}"
            ),
        ));
    }
    Ok(())
}

fn classify_openapi_binding_schema(spec: &Value) -> BindingSchema {
    let mut props = HashSet::new();

    if let Some(paths) = spec.get("paths").and_then(Value::as_object) {
        for (path_key, path_item) in paths {
            if is_sessions_path_pattern(path_key)
                && let Some(schema) = path_item
                    .get("post")
                    .and_then(|p| p.get("requestBody"))
                    .and_then(|rb| rb.get("content"))
                    .and_then(|c| c.get("application/json"))
                    .and_then(|ct| ct.get("schema"))
            {
                collect_schema_properties(spec, schema, &mut props, &mut HashSet::new());
            }
        }
    }

    if let Some(schemas) = spec
        .get("components")
        .and_then(|c| c.get("schemas"))
        .and_then(Value::as_object)
    {
        for (name, schema) in schemas {
            if name.to_ascii_lowercase().contains("createsession") {
                collect_schema_properties(spec, schema, &mut props, &mut HashSet::new());
            }
        }
    }

    if props.contains("agentId") || props.contains("agent_id") {
        if props.contains("workspaceId") || props.contains("workspace_id") {
            BindingSchema::AgentWs
        } else {
            BindingSchema::Agent
        }
    } else if props.contains("harness_id") || props.contains("harnessId") {
        BindingSchema::Harness
    } else {
        BindingSchema::Agent
    }
}

fn is_sessions_path_pattern(path: &str) -> bool {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    segs.len() == 5 && segs[0] == "apps" && segs[2] == "users" && segs[4] == "sessions"
}

fn collect_schema_properties(
    spec: &Value,
    schema: &Value,
    out: &mut HashSet<String>,
    visited_refs: &mut HashSet<String>,
) {
    let Some(obj) = schema.as_object() else {
        return;
    };
    if let Some(ref_str) = obj.get("$ref").and_then(Value::as_str)
        && let Some(name) = ref_str.strip_prefix("#/components/schemas/")
        && visited_refs.insert(name.to_owned())
        && let Some(target) = spec
            .get("components")
            .and_then(|c| c.get("schemas"))
            .and_then(|s| s.get(name))
    {
        collect_schema_properties(spec, target, out, visited_refs);
    }
    for combiner in ["anyOf", "oneOf", "allOf"] {
        if let Some(items) = obj.get(combiner).and_then(Value::as_array) {
            for item in items {
                collect_schema_properties(spec, item, out, visited_refs);
            }
        }
    }
    if let Some(properties) = obj.get("properties").and_then(Value::as_object) {
        for key in properties.keys() {
            out.insert(key.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::build_provider;
    use agenttomo_core::{protocol::ModelEvent, trajectory::TaskStatus};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn read_http(socket: &mut tokio::net::TcpStream) -> (String, String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = socket.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let req_line = head.lines().next().unwrap_or("").to_owned();
        let content_len = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = socket.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = buf[header_end..header_end + content_len].to_vec();
        (req_line, head, body)
    }

    #[test]
    fn openapi_classifier_handles_agent_agent_ws_and_harness_schemas() {
        let agent_spec = json!({
            "paths": {
                "/apps/{app_name}/users/{user_id}/sessions": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {"$ref": "#/components/schemas/CreateSessionRequest"}
                                }
                            }
                        }
                    }
                }
            },
            "components": {
                "schemas": {
                    "CreateSessionRequest": {
                        "properties": {"agentId": {"type": "string"}, "environmentId": {"type": "string"}}
                    }
                }
            }
        });
        assert_eq!(
            classify_openapi_binding_schema(&agent_spec),
            BindingSchema::Agent
        );

        let agent_ws_spec = json!({
            "components": {
                "schemas": {
                    "CreateSessionBody": {
                        "properties": {
                            "agentId": {"type": "string"},
                            "workspaceId": {"type": "string"}
                        }
                    }
                }
            }
        });
        assert_eq!(
            classify_openapi_binding_schema(&agent_ws_spec),
            BindingSchema::AgentWs
        );

        let harness_spec = json!({
            "components": {
                "schemas": {
                    "CreateSessionReq": {
                        "allOf": [{
                            "properties": {
                                "workspace_id": {"type": "string"},
                                "harness_id": {"type": "string"},
                                "environment_id": {"type": "string"}
                            }
                        }]
                    }
                }
            }
        });
        assert_eq!(
            classify_openapi_binding_schema(&harness_spec),
            BindingSchema::Harness
        );
    }

    #[tokio::test]
    async fn schema_discovery_coalesces_concurrent_initialization_but_retries_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, mut done) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut count = 0;
            loop {
                let mut socket = tokio::select! {
                    _ = &mut done => return count,
                    accepted = listener.accept() => accepted.unwrap().0,
                };
                let (line, _, _) = read_http(&mut socket).await;
                assert!(line.starts_with("GET /openapi.json "));
                count += 1;
                let status = if count == 1 {
                    "503 Busy"
                } else {
                    "404 Not Found"
                };
                let reply =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                socket.write_all(reply.as_bytes()).await.unwrap();
            }
        });
        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider":"agentkit", "base_url":format!("http://{addr}"),
            "execution":{"network_retry":0}, "params":{}
        }))
        .unwrap();
        let (crate::BuiltInProvider::AgentKit(provider), _) = build_provider(&cfg, None).unwrap()
        else {
            unreachable!()
        };
        provider.detect_binding_schema().await;
        tokio::join!(
            provider.detect_binding_schema(),
            provider.detect_binding_schema(),
            provider.detect_binding_schema()
        );
        provider.detect_binding_schema().await;
        stop.send(()).unwrap();
        assert_eq!(server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn agentkit_binding_schema_x_session_id_passthrough_and_run_sse_events() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. GET /openapi.json
            let (mut s1, _) = listener.accept().await.unwrap();
            let (line1, _h1, _b1) = read_http(&mut s1).await;
            assert!(line1.starts_with("GET /openapi.json "));
            let spec = json!({
                "components": {
                    "schemas": {
                        "CreateSessionRequest": {
                            "properties": {
                                "agentId": {"type": "string"},
                                "environmentId": {"type": "string"},
                                "workspaceId": {"type": "string"}
                            }
                        }
                    }
                }
            })
            .to_string();
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                spec.len(),
                spec
            );
            s1.write_all(r1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            // 2. POST /apps/harness_agent/users/eval-user/sessions
            let (mut s2, _) = listener.accept().await.unwrap();
            let (line2, h2, b2) = read_http(&mut s2).await;
            assert!(line2.starts_with("POST /apps/harness_agent/users/eval-user/sessions "));
            assert!(
                h2.to_ascii_lowercase()
                    .contains("authorization: bearer sk-agentkit-secret-999")
            );
            let body2: Value = serde_json::from_slice(&b2).unwrap();
            assert_eq!(body2["agentId"], "a-agent-1");
            assert_eq!(body2["environmentId"], "env_123");
            assert_eq!(body2["workspaceId"], "ws_456");
            let created = json!({
                "id": "ak-sess-1",
                "state": {
                    "agentId": "a-agent-1",
                    "environmentId": "env_123",
                    "workspaceId": "ws_456"
                }
            })
            .to_string();
            let r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Session-Id: sticky-route-42\r\nContent-Length: {}\r\n\r\n{}",
                created.len(),
                created
            );
            s2.write_all(r2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;

            // 3. POST /run_sse with X-Session-Id passthrough
            let (mut s3, _) = listener.accept().await.unwrap();
            let (line3, h3, b3) = read_http(&mut s3).await;
            assert!(line3.starts_with("POST /run_sse "));
            assert!(
                h3.to_ascii_lowercase()
                    .contains("x-session-id: sticky-route-42")
            );
            let body3: Value = serde_json::from_slice(&b3).unwrap();
            assert_eq!(body3["sessionId"], "ak-sess-1");
            assert_eq!(body3["streaming"], true);
            assert_eq!(body3["newMessage"]["parts"][0]["text"], "run pwd");

            let sse = concat!(
                "data: {\"id\":\"ev-1\",\"author\":\"agent\",\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"id\":\"fc-1\",\"name\":\"bash\",\"args\":{\"cmd\":\"pwd\"}}}]}}\n\n",
                "data: {\"id\":\"ev-2\",\"author\":\"agent\",\"content\":{\"role\":\"user\",\"parts\":[{\"functionResponse\":{\"id\":\"fc-1\",\"name\":\"bash\",\"response\":{\"stdout\":\"/workspace\"}}}]}}\n\n",
                "data: {\"id\":\"ev-3\",\"author\":\"agent\",\"partial\":false,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"/workspace\"}]},\"usageMetadata\":{\"promptTokenCount\":20,\"candidatesTokenCount\":5,\"totalTokenCount\":25}}\n\n",
                "data: [DONE]\n\n"
            );
            let r3 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                sse.len(),
                sse
            );
            s3.write_all(r3.as_bytes()).await.unwrap();
            let _ = s3.shutdown().await;
        });

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "agentkit",
            "base_url": format!("http://{addr}"),
            "api_key": "sk-agentkit-secret-999",
            "params": {
                "user_id": "eval-user",
                "agent_id": "a-agent-1",
                "environment_id": "env_123",
                "workspace_id": "ws_456"
            }
        }))
        .unwrap();

        let (provider, _) = build_provider(&cfg, None).unwrap();
        let mut session = provider.open_session().await.unwrap();
        assert_eq!(
            session.info().remote_session_id.as_deref(),
            Some("ak-sess-1")
        );
        assert_eq!(session.info().protocol, agentkit::PROTOCOL_ID);

        let outcome = session.send_turn("run pwd").await.unwrap();
        assert_eq!(outcome.status, TaskStatus::Completed);
        assert_eq!(outcome.last_message_text(), Some("/workspace"));
        assert_eq!(
            outcome.usage.as_ref().and_then(|u| u.total_tokens),
            Some(25)
        );
        assert!(
            outcome
                .events
                .iter()
                .any(|e| matches!(e, ModelEvent::ToolCall { name, .. } if name == "bash"))
        );
        assert!(
            outcome
                .events
                .iter()
                .any(|e| matches!(e, ModelEvent::ToolResult { .. }))
        );
        session.close().await.unwrap();

        server.await.unwrap();
    }

    #[tokio::test]
    async fn agentkit_fails_closed_when_returned_state_binding_mismatches() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // /openapi.json returns 404 -> falls back to Agent schema
            let (mut s1, _) = listener.accept().await.unwrap();
            let _ = read_http(&mut s1).await;
            let r1 = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
            s1.write_all(r1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            // POST /sessions returns mismatched environmentId
            let (mut s2, _) = listener.accept().await.unwrap();
            let _ = read_http(&mut s2).await;
            let body = json!({
                "id": "ak-bad",
                "state": {"agentId": "a-1", "environmentId": "env_wrong"}
            })
            .to_string();
            let r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            s2.write_all(r2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;
        });

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "agentkit",
            "base_url": format!("http://{addr}"),
            "params": {
                "agent_id": "a-1",
                "environment_id": "env_expected"
            }
        }))
        .unwrap();

        let (provider, _) = build_provider(&cfg, None).unwrap();
        let err = provider.open_session().await.err().unwrap();
        assert!(err.to_string().contains("Fail-Closed"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn agentkit_sandbox_tool_id_mode_injects_harness_sandbox_on_run_sse() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // No /openapi.json needed in sandbox_tool_id mode!
            let (mut s1, _) = listener.accept().await.unwrap();
            let (line1, _h1, b1) = read_http(&mut s1).await;
            assert!(line1.starts_with("POST /apps/harness_agent/users/agenttomo/sessions "));
            assert_eq!(serde_json::from_slice::<Value>(&b1).unwrap(), json!({}));
            let created = json!({"id": "sb-sess-1"}).to_string();
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                created.len(),
                created
            );
            s1.write_all(r1.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;

            let (mut s2, _) = listener.accept().await.unwrap();
            let (line2, _h2, b2) = read_http(&mut s2).await;
            assert!(line2.starts_with("POST /run_sse "));
            let body2: Value = serde_json::from_slice(&b2).unwrap();
            assert_eq!(body2["harness"]["sandbox"]["tool_id"], "t-sbx-99");
            assert_eq!(body2["harness"]["sandbox"]["ttl"], 3600);
            let sse = "data: {\"id\":\"ev-1\",\"author\":\"agent\",\"partial\":false,\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"ok\"}]}}\n\ndata: [DONE]\n\n";
            let r2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\n\r\n{}",
                sse.len(),
                sse
            );
            s2.write_all(r2.as_bytes()).await.unwrap();
            let _ = s2.shutdown().await;
        });

        let cfg: TargetConfig = serde_json::from_value(json!({
            "provider": "agentkit",
            "base_url": format!("http://{addr}"),
            "params": {"sandbox_tool_id": "t-sbx-99"}
        }))
        .unwrap();

        let (provider, _) = build_provider(&cfg, None).unwrap();
        let mut session = provider.open_session().await.unwrap();
        let out = session.send_turn("hi").await.unwrap();
        assert_eq!(out.status, TaskStatus::Completed);
        assert_eq!(out.last_message_text(), Some("ok"));
        session.close().await.unwrap();

        server.await.unwrap();
    }
}
