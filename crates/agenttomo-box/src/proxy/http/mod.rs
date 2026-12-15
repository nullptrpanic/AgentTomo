//! HTTP/1.1 and task-CA TLS inspection, independent of ptrace and the UI.
mod body;
mod io;
mod semantic;
mod streams;
pub use agenttomo_core::proxy::transport;

use crate::{
    proxy::{
        tcp::{Context, transfer},
        tls::Authority,
    },
    recording::{
        Observation,
        http::{Limits, Store},
    },
};
use axum::{
    body::Bytes,
    http::{HeaderMap, Method, Request, Response, StatusCode},
};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use io::{BoxIo, Counters, Metered};
use serde_json::{Value, json};
use std::{
    io as stdio,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{Mutex, mpsc},
    time::timeout_at,
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    pub enabled: bool,
    pub limits: Limits,
    pub streams: crate::recording::streams::Limits,
}
impl Options {
    pub fn arguments(self) -> Vec<String> {
        let mut args = vec![
            "--http-body-max-bytes".into(),
            self.limits.max_bytes.to_string(),
            "--http-body-total-bytes".into(),
            self.limits.total_bytes.to_string(),
            "--stream-message-max-bytes".into(),
            self.streams.message_bytes.to_string(),
            "--stream-window-bytes".into(),
            self.streams.window_bytes.to_string(),
            "--stream-window-messages".into(),
            self.streams.window_messages.to_string(),
        ];
        if self.enabled {
            args.push("--capture-http".into());
        }
        args
    }
}

pub struct Inspection {
    pub authority: Authority,
    store: Arc<Store>,
    streams: Arc<crate::recording::streams::Store>,
    ids: AtomicU64,
    agents: crate::agent::Hub,
    detector: Arc<dyn crate::agent::ModelDetector>,
    semantic: semantic::Writer<SemanticDestination>,
}
impl Inspection {
    pub async fn create(
        directory: &Path,
        options: Options,
        agents: crate::agent::Hub,
    ) -> stdio::Result<Option<Arc<Self>>> {
        Self::create_with_detector(directory, options, agents, crate::agent::default_detector())
            .await
    }

    pub async fn create_with_detector(
        directory: &Path,
        options: Options,
        agents: crate::agent::Hub,
        detector: Arc<dyn crate::agent::ModelDetector>,
    ) -> stdio::Result<Option<Arc<Self>>> {
        if !options.enabled {
            return Ok(None);
        }
        let authority = Authority::new()?;
        Ok(Some(Arc::new(Self {
            authority,
            store: Store::create(directory, options.limits).await?,
            streams: crate::recording::streams::Store::create(directory, options.streams).await?,
            ids: AtomicU64::new(1),
            agents,
            detector,
            semantic: {
                let store = Arc::new(crate::agent::store::Store::create(directory).await?);
                semantic::Writer::new(
                    semantic::MAX_BATCHES,
                    agenttomo_core::limits::MAX_RUN_RESOLVED_PAYLOAD_BYTES,
                    move |destination: SemanticDestination, events| {
                        destination.write(store.clone(), events)
                    },
                )
            },
        })))
    }
}

impl Inspection {
    pub async fn flush(&self) -> stdio::Result<()> {
        let semantic = self.semantic.flush().await;
        semantic.and(self.streams.flush().await)
    }
}

fn now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}
fn headers(headers: &HeaderMap) -> Value {
    // Header values are bytes. Preserve every byte with an explicit Latin-1
    // representation (duplicate fields included; never combine Set-Cookie),
    // while redacting credential/secret headers so plaintext keys/tokens/cookies
    // are never persisted to `events.jsonl` or UI feeds.
    json!(
        headers
            .iter()
            .map(|(name, value)| {
                let raw = name.as_str();
                let rendered = if agenttomo_core::limits::is_sensitive_header_name(raw) {
                    format!("[REDACTED len={}]", value.as_bytes().len())
                } else {
                    value
                        .as_bytes()
                        .iter()
                        .map(|b| char::from(*b))
                        .collect::<String>()
                };
                (raw, rendered)
            })
            .collect::<Vec<_>>()
    )
}

fn header_token(headers: &HeaderMap, name: &str, expected: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|value| value.trim().eq_ignore_ascii_case(expected))
}

#[derive(Clone)]
struct Session {
    inspection: Arc<Inspection>,
    context: Arc<Context>,
    events: mpsc::Sender<Observation>,
    writes: TaskTracker,
    finished: CancellationToken,
    scheme: &'static str,
    verified_host: Option<String>,
}
#[derive(Clone)]
struct MessageContext {
    session: Session,
    request_id: u64,
    steps: Arc<crate::agent::StepTracker>,
    start: Instant,
    unix_ns: u128,
    status: Option<StatusCode>,
    connect: bool,
    agent: Option<crate::agent::Scope>,
    model_protocol: Option<Arc<dyn crate::agent::ModelProtocol>>,
    model_observer: Option<Arc<std::sync::Mutex<crate::agent::Observer>>>,
    encoding: String,
}
impl MessageContext {
    fn shared_model_observer(&self) -> Option<Arc<std::sync::Mutex<crate::agent::Observer>>> {
        self.model_observer.clone()
    }
    fn new_model_observer(&self) -> Option<crate::agent::Observer> {
        self.model_protocol.as_deref().map(|protocol| {
            crate::agent::Observer::with_steps(
                self.agent.clone(),
                self.session.inspection.agents.clone(),
                protocol,
                self.steps.clone(),
            )
        })
    }
    fn semantic(&self, events: Vec<crate::agent::BoundModelEvent>) {
        if !events.is_empty() {
            self.session.inspection.semantic.submit(
                &self.session.writes,
                SemanticDestination {
                    context: self.session.context.clone(),
                    events: self.session.events.clone(),
                    request_id: self.request_id,
                },
                events,
            );
        }
    }
    async fn emit(&self, kind: &'static str, mut data: Value) -> stdio::Result<()> {
        data["request_id"] = self.request_id.into();
        data["started_unix_ns"] = json!(self.unix_ns);
        data["start_source"] = "proxy_request_headers".into();
        if !self.connect {
            data["scheme"] = self.session.scheme.into();
        }
        self.session
            .events
            .send(self.session.context.event(kind, data))
            .await
            .map_err(stdio::Error::other)
    }
    async fn emit_body(
        self,
        body: Value,
        trailers: Value,
        completed: u128,
        duration: u128,
    ) -> stdio::Result<()> {
        self.emit(if self.status.is_some() { "network.http.response.body" } else { "network.http.request.body" }, json!({"body":body,"trailers":trailers,"completed_unix_ns":completed,"duration_ns":duration})).await
    }
}

struct SemanticDestination {
    context: Arc<Context>,
    events: mpsc::Sender<Observation>,
    request_id: u64,
}

impl SemanticDestination {
    async fn write(
        self,
        store: Arc<crate::agent::store::Store>,
        events: Vec<crate::agent::BoundModelEvent>,
    ) -> stdio::Result<()> {
        for mut bound in events {
            let kind = bound.kind();
            if let Some(raw) = bound.take_payload() {
                let preview = if let Some(text) = raw.as_str() {
                    text.chars()
                        .take(agenttomo_core::limits::PREVIEW_MAX_CHARS)
                        .collect::<String>()
                } else {
                    "Structured content".to_owned()
                };
                let reference = match store.save(&raw).await {
                    Ok(reference) => reference,
                    Err(error) => {
                        agenttomo_core::trajectory::PayloadRef::unavailable(error.to_string())
                    }
                };
                bound.context.preview = Some(preview);
                bound.context.payload = Some(reference);
            }
            let mut data = agenttomo_core::fact::EventData::Model {
                context: Box::new(bound.context),
                event: bound.event,
            }
            .to_json_value();
            if let Some(obj) = data.as_object_mut() {
                obj.insert("transport_request_id".into(), self.request_id.into());
            }
            self.events
                .send(self.context.event(kind, data))
                .await
                .map_err(stdio::Error::other)?;
        }
        Ok(())
    }
}

pub(crate) async fn forward(
    client: BoxIo,
    upstream: BoxIo,
    inspection: Arc<Inspection>,
    context: &Context,
    events: &mpsc::Sender<Observation>,
    finished: CancellationToken,
) -> stdio::Result<transfer::Outcome> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut client = BufReader::new(client);
    let mut upstream = BufReader::new(upstream);
    let tls = tokio::select! {
        biased;
        bytes = client.fill_buf() => bytes?.first() == Some(&0x16),
        bytes = upstream.fill_buf() => { bytes?; false },
        _ = finished.cancelled() => false,
    };
    let counts = Arc::new(Counters::default());
    let client: BoxIo = Box::new(Metered {
        io: client,
        counts: counts.clone(),
    });
    let (client, upstream, scheme, inspect, verified_host): (BoxIo, BoxIo, _, _, Option<String>) =
        if tls {
            let (client, upstream, inspect, verified_host) = decrypt(
                client,
                Box::new(upstream),
                &inspection,
                context,
                events,
                &finished,
                None,
            )
            .await?;
            (client, upstream, "https", inspect, verified_host)
        } else {
            (client, Box::new(upstream), "http", true, None)
        };
    let (is_http, client, upstream) = if inspect {
        io::detect(client, upstream, &finished).await?
    } else {
        (false, client, upstream)
    };
    if is_http {
        let session = Session {
            inspection,
            context: Arc::new(context.clone()),
            events: events.clone(),
            writes: TaskTracker::new(),
            finished: finished.clone(),
            scheme,
            verified_host,
        };
        let error = bridge(client, upstream, session).await.err();
        Ok(transfer::Outcome {
            up: counts.up.load(Ordering::Relaxed),
            down: Some(counts.down.load(Ordering::Relaxed)),
            reason: if error.is_some() { "failed" } else { "closed" },
            error,
        })
    } else {
        // No HTTP parser sees opaque protocols. Existing passive SNI/Host
        // observation and half-close behavior stay available in this branch.
        let mut outcome = transfer::copy(client, upstream, finished, context, events).await?;
        if tls {
            // The outer TCP record counts encrypted bytes, including the handshake.
            outcome.up = counts.up.load(Ordering::Relaxed);
        }
        outcome.down = Some(counts.down.load(Ordering::Relaxed));
        Ok(outcome)
    }
}

// Both direct TLS and HTTP CONNECT tunnels use the same task CA and verifier.
async fn decrypt(
    client: BoxIo,
    upstream: BoxIo,
    inspection: &Arc<Inspection>,
    context: &Context,
    events: &mpsc::Sender<Observation>,
    finished: &CancellationToken,
    connect_host: Option<&str>,
) -> stdio::Result<(BoxIo, BoxIo, bool, Option<String>)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let handshake = async {
        let start =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), client)
                .await?;
        let (name, name_source) = start
            .client_hello()
            .server_name()
            .map(|name| (name.to_owned(), "tls_sni"))
            .or_else(|| {
                connect_host.map(|host| {
                    (
                        host.trim_matches(['[', ']']).to_owned(),
                        "connect_authority",
                    )
                })
            })
            .unwrap_or_else(|| (context.key.destination.ip().to_string(), "destination_ip"));
        let server_name =
            rustls::pki_types::ServerName::try_from(name.clone()).map_err(stdio::Error::other)?;
        let offered: Vec<Vec<u8>> = start
            .client_hello()
            .alpn()
            .into_iter()
            .flatten()
            .map(<[u8]>::to_vec)
            .collect();
        let inspect = offered.is_empty() || offered.iter().any(|p| p == b"http/1.1");
        let mut outbound = inspection.authority.client.clone();
        if offered.is_empty() {
            Arc::make_mut(&mut outbound).alpn_protocols.clear();
        } else if !inspect {
            Arc::make_mut(&mut outbound).alpn_protocols = offered;
        }
        let remote = tokio_rustls::TlsConnector::from(outbound)
            .connect(server_name, upstream)
            .await?;
        let mut inbound = inspection.authority.server(&name)?;
        if !inspect {
            Arc::make_mut(&mut inbound).alpn_protocols = remote
                .get_ref()
                .1
                .alpn_protocol()
                .map(<[u8]>::to_vec)
                .into_iter()
                .collect();
        }
        let local = start.into_stream(inbound).await?;
        let alpn = local
            .get_ref()
            .1
            .alpn_protocol()
            .map(String::from_utf8_lossy);
        let upstream_alpn = remote
            .get_ref()
            .1
            .alpn_protocol()
            .map(String::from_utf8_lossy);
        let verified_host = agenttomo_core::protocol::normalize_host(&name);
        events.send(context.event("network.protocol", json!({"protocol":"tls","domain":name,"domain_source":name_source,"scope":"connection_preface","tls_intercepted":true,"alpn":alpn,"upstream_alpn":upstream_alpn}))).await.map_err(stdio::Error::other)?;
        Ok::<_, stdio::Error>((
            Box::new(local) as BoxIo,
            Box::new(remote) as BoxIo,
            inspect,
            verified_host,
        ))
    };
    let result = tokio::select! {
        result = timeout_at(deadline, handshake) => result.map_err(stdio::Error::other).and_then(|result| result),
        _ = finished.cancelled() => Err(stdio::Error::other("task ended during TLS handshake")),
    };
    match result {
        Ok(pair) => Ok(pair),
        Err(error) => {
            events
                .send(context.event(
                    "network.tls.error",
                    json!({"error":error.to_string(),"stage":"handshake","tls_intercepted":false}),
                ))
                .await
                .map_err(stdio::Error::other)?;
            Err(error)
        }
    }
}

pub use crate::proxy::HttpBody;
fn bridge(
    client: BoxIo,
    upstream: BoxIo,
    session: Session,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = stdio::Result<()>> + Send>> {
    Box::pin(async move {
        transport::bridge(
            client,
            upstream,
            session.finished.clone(),
            session.writes.clone(),
            move |request, sender| handle(request, sender, session.clone()),
        )
        .await
    })
}

async fn tunnel(
    client: BoxIo,
    upstream: BoxIo,
    mut session: Session,
    connect_host: Option<String>,
) -> stdio::Result<()> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let mut client = BufReader::new(client);
    let mut upstream = BufReader::new(upstream);
    let tls = tokio::select! {
        bytes = client.fill_buf() => bytes?.first() == Some(&0x16),
        bytes = upstream.fill_buf() => { bytes?; false },
        _ = session.finished.cancelled() => return Ok(()),
    };
    session.scheme = if tls { "https" } else { "http" };
    let (client, upstream, inspect, verified_host): (BoxIo, BoxIo, bool, Option<String>) = if tls {
        decrypt(
            Box::new(client),
            Box::new(upstream),
            &session.inspection,
            &session.context,
            &session.events,
            &session.finished,
            connect_host.as_deref(),
        )
        .await?
    } else {
        (
            Box::new(client),
            Box::new(upstream),
            true,
            connect_host
                .as_deref()
                .and_then(agenttomo_core::protocol::normalize_host),
        )
    };
    session.verified_host = verified_host;
    if !inspect {
        return io::opaque(client, upstream, &session.finished).await;
    }
    let (http, client, upstream) = io::detect(client, upstream, &session.finished).await?;
    if http {
        bridge(client, upstream, session).await
    } else {
        io::opaque(client, upstream, &session.finished).await
    }
}

fn verified_request_host(session: &Session, request: &Request<Incoming>) -> Option<String> {
    if let Some(host) = &session.verified_host {
        return Some(host.clone());
    }
    let mut hosts = request.headers().get_all("host").iter();
    let header_host = match (hosts.next(), hosts.next()) {
        (Some(_), Some(_)) => return None,
        (Some(value), None) => value
            .to_str()
            .ok()
            .and_then(agenttomo_core::protocol::normalize_host),
        (None, _) => None,
    };
    let uri_host = request
        .uri()
        .authority()
        .and_then(|authority| agenttomo_core::protocol::normalize_host(authority.as_str()));
    match (uri_host, header_host) {
        (Some(u), Some(h)) if u == h => Some(u),
        (Some(_), Some(_)) => None,
        (Some(u), None) => Some(u),
        (None, Some(h)) => Some(h),
        (None, _) => None,
    }
}

async fn handle(
    mut request: Request<Incoming>,
    sender: Arc<Mutex<hyper::client::conn::http1::SendRequest<body::Observed>>>,
    session: Session,
) -> Result<Response<HttpBody>, stdio::Error> {
    let request_host = verified_request_host(&session, &request);
    let head = crate::agent::RequestHead::new(
        request.method(),
        request_host.as_deref(),
        request.uri(),
        request.headers(),
    );
    let model_protocol = session.inspection.detector.detect(&head);
    let mut session = session;
    let context = Arc::make_mut(&mut session.context);
    let agent = context.metadata.as_mut().and_then(|metadata| {
        if metadata.actors.is_empty() {
            return None;
        }
        // A persistent connection can carry several turns. Freeze each request
        // when headers arrive, including its later body and stream events.
        // Multiple actors sharing a socket retain attribution when all belong
        // to the same task scope.
        let bindings: Vec<_> = metadata
            .actors
            .iter()
            .filter_map(|actor| session.inspection.agents.binding(actor.process_instance_id))
            .collect();
        if bindings.len() != metadata.actors.len() {
            metadata.agent = None;
            return None;
        }
        let first = bindings[0].clone();
        if bindings.iter().all(|binding| binding.scope == first.scope) {
            metadata.agent = Some(first.clone());
            Some(first.scope)
        } else {
            metadata.agent = None;
            None
        }
    });
    let encoding = agenttomo_core::content_encoding::header(request.headers());
    let connect = request.method() == Method::CONNECT;
    let request_id = session.inspection.ids.fetch_add(1, Ordering::Relaxed);
    let steps = Arc::new(crate::agent::StepTracker::new(request_id));
    let model_observer = model_protocol.as_deref().map(|protocol| {
        Arc::new(std::sync::Mutex::new(crate::agent::Observer::with_steps(
            agent.clone(),
            session.inspection.agents.clone(),
            protocol,
            steps.clone(),
        )))
    });
    let message = MessageContext {
        request_id,
        steps,
        session,
        start: Instant::now(),
        unix_ns: now(),
        status: None,
        connect,
        agent,
        model_protocol,
        model_observer,
        encoding,
    };
    let authority = request
        .uri()
        .authority()
        .map(|value| value.to_string())
        .or_else(|| {
            request
                .headers()
                .get("host")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| message.session.context.key.destination.to_string());
    let url = if connect || request.uri().scheme().is_some() {
        request.uri().to_string()
    } else {
        format!(
            "{}://{}{}",
            message.session.scheme,
            authority,
            request.uri()
        )
    };
    message.emit("network.http.request", json!({"method":request.method().as_str(),"url":url,"domain":authority,"version":format!("{:?}",request.version()),"headers":headers(request.headers()),"header_encoding":"latin1"})).await?;
    let connect_host = request.uri().host().map(str::to_owned);
    let upgrade_requested = connect || request.headers().contains_key("upgrade");
    let websocket_accept = (request.method() == Method::GET
        && header_token(request.headers(), "upgrade", "websocket")
        && header_token(request.headers(), "connection", "upgrade")
        && request
            .headers()
            .get("sec-websocket-version")
            .is_some_and(|value| value == "13"))
    .then(|| {
        request
            .headers()
            .get("sec-websocket-key")
            .map(|key| tungstenite::handshake::derive_accept_key(key.as_bytes()))
    })
    .flatten();
    let client_upgrade = upgrade_requested.then(|| hyper::upgrade::on(&mut request));
    let request =
        request.map(|inner| body::Observed::new(inner, message.clone(), body::Format::Model));
    let result = transport::send(sender, request).await;
    let mut response = match result {
        Ok(response) => response,
        Err(error) => {
            message.emit("network.http.error", json!({"error":error.to_string(),"completed_unix_ns":now(),"duration_ns":message.start.elapsed().as_nanos()})).await?;
            return Ok(Response::builder()
                .status(502)
                .header("connection", "close")
                .body(
                    Full::new(Bytes::from_static(
                        b"AgentTomo: upstream HTTP exchange failed\n",
                    ))
                    .map_err(|never| match never {})
                    .boxed_unsync(),
                )
                .unwrap());
        }
    };
    message.emit("network.http.response", json!({"status_code":response.status().as_u16(),"version":format!("{:?}",response.version()),"headers":headers(response.headers()),"header_encoding":"latin1","response_started_unix_ns":now()})).await?;
    if (response.status() == StatusCode::SWITCHING_PROTOCOLS
        || connect && response.status().is_success())
        && let Some(client_upgrade) = client_upgrade
    {
        let upstream_upgrade = hyper::upgrade::on(&mut response);
        let finished = message.session.finished.clone();
        let websocket = response.status() == StatusCode::SWITCHING_PROTOCOLS
            && header_token(response.headers(), "upgrade", "websocket")
            && header_token(response.headers(), "connection", "upgrade")
            && websocket_accept.as_ref().is_some_and(|expected| {
                response
                    .headers()
                    .get("sec-websocket-accept")
                    .is_some_and(|actual| actual.as_bytes() == expected.as_bytes())
            });
        let extensions = response
            .headers()
            .get_all("sec-websocket-extensions")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect::<Vec<_>>()
            .join(",");
        if websocket {
            message.emit("network.stream.open", json!({"protocol":"websocket","extensions":extensions,"retention":"sliding_window"})).await?;
        }
        let upgraded_message = message.clone();
        message.session.writes.spawn(async move {
            let mut complete = false;
            if let Ok((mut client, mut upstream)) =
                transport::upgraded(client_upgrade, upstream_upgrade).await
            {
                if websocket {
                    client =
                        streams::websocket::observe(client, &upgraded_message, &extensions, true);
                    upstream = streams::websocket::observe(
                        upstream,
                        &upgraded_message,
                        &extensions,
                        false,
                    );
                }
                complete = if connect {
                    let session = Session {
                        scheme: "https",
                        verified_host: None,
                        writes: TaskTracker::new(),
                        ..upgraded_message.session.clone()
                    };
                    tunnel(client, upstream, session, connect_host)
                        .await
                        .is_ok()
                } else {
                    io::opaque(client, upstream, &finished).await.is_ok()
                } && !finished.is_cancelled();
            }
            if websocket {
                streams::closed(upgraded_message, "websocket", complete).await;
            }
        });
    }
    let response_message = MessageContext {
        status: Some(response.status()),
        encoding: agenttomo_core::content_encoding::header(response.headers()),
        ..message
    };
    let format = body::Format::response(
        response.headers(),
        response.status(),
        response_message.model_protocol.as_deref(),
        upgrade_requested,
    );
    if format == body::Format::Sse {
        response_message
            .emit(
                "network.stream.open",
                json!({"protocol":"sse","content_encoding":response_message.encoding,"retention":"sliding_window"}),
            )
            .await?;
    }
    Ok(response.map(|inner| body::Observed::new(inner, response_message, format).boxed_unsync()))
}
