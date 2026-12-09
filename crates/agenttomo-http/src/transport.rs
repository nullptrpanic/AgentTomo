//! HTTP/1.1 + optional TLS transport built directly on workspace `hyper`,
//! `tokio-rustls`, and `agenttomo_core::proxy::outbound::connect_host`.
//!
//! Security boundaries enforced here:
//! - Never reads host `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` env vars.
//! - Refuses all HTTP 3xx redirects explicitly (never forwards auth headers).
//! - Rejects framing/hop-by-hop headers in both request headers and auth headers.
//! - Caps buffered bodies at `MAX_CONTENT` (32 MiB) and cumulative SSE streams
//!   at `MAX_SSE_STREAM_BYTES` (64 MiB raw wire & 64 MiB decompressed).
//! - Decompresses buffered responses once via `ContentEncoding` and streams
//!   compressed 2xx SSE incrementally via `SseDecoder` -> `SseParser`.
//! - Routes every 4xx/5xx response on streaming calls to `HttpError` (never `SseParser`).
use crate::config::FORBIDDEN_FRAMING_HEADERS;
use agenttomo_core::{
    content_encoding::{self, ContentEncoding, SseDecoder},
    protocol::{MAX_CONTENT, StreamEvent},
    proxy::{
        BoxIo,
        outbound::{Proxy, connect_host},
        tls::native_client_config,
    },
};
use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri,
    header::{ACCEPT_ENCODING, CONNECTION, HOST, USER_AGENT},
    uri::Scheme,
};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, pki_types::ServerName};
use sse_parse::SseParser;
use std::{fmt, io, sync::Arc, time::Duration};
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsConnector;
use tokio_util::task::AbortOnDropHandle;

const DEFAULT_USER_AGENT: &str = "agenttomo-http/0.1";

/// Cumulative per-turn raw & decompressed SSE byte budget (64 MiB) blocking
/// cross-chunk decompression bombs and unbounded stream OOMs.
pub const MAX_SSE_STREAM_BYTES: usize = 64 * 1024 * 1024;

/// Outbound HTTP request without embedded credentials (auth headers are injected
/// exclusively inside [`HttpTransport`] at send time).
#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: Method,
    pub uri: Uri,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn new(method: Method, uri: Uri) -> Self {
        Self {
            method,
            uri,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn with_headers(mut self, headers: impl IntoIterator<Item = (String, String)>) -> Self {
        self.headers.extend(headers);
        self
    }

    pub fn with_body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }
}

/// Complete, bounded, single-pass decompressed HTTP response.
#[derive(Clone, Debug)]
pub struct BufferedResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// Owned SSE frame yielded incrementally by [`SseStream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedStreamEvent {
    pub event: Option<String>,
    pub id: Option<String>,
    pub data: String,
}

impl OwnedStreamEvent {
    pub fn as_stream_event(&self) -> StreamEvent<'_> {
        StreamEvent {
            event: self.event.as_deref(),
            id: self.id.as_deref(),
            data: &self.data,
        }
    }
}

/// One incremental step returned by [`SseStream::next_batch`].
#[derive(Debug, PartialEq, Eq)]
pub enum SseReadStep {
    /// One or more SSE frames were appended to the caller's batch vector.
    Events,
    /// The stream reached clean EOF (and any final buffered frame was drained).
    Complete,
    /// The stream terminated abnormally (timeout, budget exceeded, transport or codec error).
    Interrupted(String),
}

/// Pull-based incremental SSE stream backed by `SseDecoder` + `SseParser` with
/// cumulative raw & decompressed byte budgets.
pub struct SseStream {
    status: StatusCode,
    headers: HeaderMap,
    body: Incoming,
    _driver: AbortOnDropHandle<()>,
    decoder: Option<SseDecoder>,
    stream_ended: bool,
    parser: SseParser,
    request_timeout: Duration,
    deadline: Option<Instant>,
    max_stream_bytes: usize,
    wire_bytes: usize,
    decoded_bytes: usize,
    done: bool,
}

impl fmt::Debug for SseStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SseStream")
            .field("status", &self.status)
            .field("wire_bytes", &self.wire_bytes)
            .field("decoded_bytes", &self.decoded_bytes)
            .finish()
    }
}

impl SseStream {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Read the next network chunk and decode any complete SSE events into `out`.
    pub async fn next_batch(&mut self, out: &mut Vec<OwnedStreamEvent>) -> SseReadStep {
        if self.done {
            return SseReadStep::Complete;
        }
        loop {
            let step_timeout = match effective_timeout(self.request_timeout, self.deadline) {
                Ok(dur) => dur,
                Err(err) => {
                    self.done = true;
                    return SseReadStep::Interrupted(err.to_string());
                }
            };
            let next = match timeout(step_timeout, self.body.frame()).await {
                Ok(frame) => frame,
                Err(_) => {
                    self.done = true;
                    return SseReadStep::Interrupted(
                        "timed out waiting for SSE chunk".to_owned(),
                    );
                }
            };
            let Some(frame_result) = next else {
                self.done = true;
                if self.decoder.is_some() && !self.stream_ended {
                    return SseReadStep::Interrupted(
                        "incomplete compressed SSE stream".to_owned(),
                    );
                }
                self.parser.finish();
                drain_owned_events(&mut self.parser, out);
                return if !out.is_empty() {
                    // Deliver final flushed events first; subsequent call returns Complete.
                    SseReadStep::Events
                } else {
                    SseReadStep::Complete
                };
            };
            let frame = match frame_result {
                Ok(frame) => frame,
                Err(error) => {
                    self.done = true;
                    return SseReadStep::Interrupted(format!(
                        "SSE transport read failed: {error}"
                    ));
                }
            };
            let Some(data) = frame.data_ref() else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            if data.len() > self.max_stream_bytes.saturating_sub(self.wire_bytes) {
                self.done = true;
                return SseReadStep::Interrupted(
                    "SSE stream exceeded cumulative wire byte budget".to_owned(),
                );
            }
            self.wire_bytes += data.len();

            for slice in data.chunks(8192) {
                let mut stream_err: Option<String> = None;
                let max_bytes = self.max_stream_bytes;
                let decoded_bytes = &mut self.decoded_bytes;
                let parser = &mut self.parser;

                let mut handle_plain = |plain: &[u8]| {
                    if stream_err.is_some() {
                        return;
                    }
                    if plain.len() > max_bytes.saturating_sub(*decoded_bytes) {
                        stream_err =
                            Some("SSE stream exceeded cumulative decoded byte budget".to_owned());
                        return;
                    }
                    *decoded_bytes += plain.len();
                    let before = parser.overflows();
                    parser.feed(plain);
                    drain_owned_events(parser, out);
                    if parser.overflows() != before {
                        stream_err = Some("SSE frame exceeded 32 MiB limit".to_owned());
                    }
                };

                if let Some(dec) = self.decoder.as_mut() {
                    if let Err(error) = dec.feed(slice, &mut self.stream_ended, handle_plain) {
                        self.done = true;
                        return SseReadStep::Interrupted(error);
                    }
                } else {
                    handle_plain(slice);
                }

                if let Some(error) = stream_err {
                    self.done = true;
                    return SseReadStep::Interrupted(error);
                }
            }

            if !out.is_empty() {
                return SseReadStep::Events;
            }
        }
    }
}

/// Result of opening an SSE endpoint via [`HttpTransport::open_sse`].
#[derive(Debug)]
pub enum SseResponse {
    /// Server responded 2xx with SSE framing; pull batches incrementally.
    Stream(Box<SseStream>),
    /// Server responded 2xx with a non-SSE `Content-Type` (e.g. JSON fallback).
    Buffered(BufferedResponse),
    /// Server responded with a non-2xx (4xx/5xx) error body; NEVER routed to `SseParser`.
    HttpError(BufferedResponse),
}

/// Summary outcome returned by [`HttpTransport::send_sse`].
#[derive(Debug)]
pub enum SseOutcome {
    Complete {
        status: StatusCode,
        headers: HeaderMap,
    },
    Interrupted {
        status: StatusCode,
        headers: HeaderMap,
        error: String,
    },
    Buffered(BufferedResponse),
    HttpError(BufferedResponse),
}

#[derive(Clone)]
pub struct HttpTransport {
    proxy: Option<Proxy>,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_sse_bytes: usize,
    tls_config: Arc<ClientConfig>,
    auth_headers: Vec<(String, String)>,
}

impl fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTransport")
            .field("proxy", &self.proxy)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_sse_bytes", &self.max_sse_bytes)
            .field("auth_header_count", &self.auth_headers.len())
            .finish()
    }
}

impl HttpTransport {
    pub fn new(
        proxy: Option<Proxy>,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> io::Result<Self> {
        let tls_config = native_client_config()?;
        Ok(Self {
            proxy,
            connect_timeout,
            request_timeout,
            max_sse_bytes: MAX_SSE_STREAM_BYTES,
            tls_config,
            auth_headers: Vec::new(),
        })
    }

    pub fn with_tls_config(mut self, tls_config: Arc<ClientConfig>) -> Self {
        self.tls_config = tls_config;
        self
    }

    pub fn with_auth_headers(mut self, auth_headers: Vec<(String, String)>) -> Self {
        self.auth_headers = auth_headers;
        self
    }

    pub fn with_max_sse_bytes(mut self, max_sse_bytes: usize) -> Self {
        self.max_sse_bytes = max_sse_bytes.max(1);
        self
    }

    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Execute an HTTP exchange and read a bounded, single-pass decompressed response body.
    pub async fn send_buffered(
        &self,
        request: HttpRequest,
        deadline: Option<Instant>,
    ) -> io::Result<BufferedResponse> {
        let (response, _driver) = self.send_head(request, deadline).await?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = self
            .read_bounded_body(response.into_body(), &headers, deadline)
            .await?;
        Ok(BufferedResponse {
            status,
            headers,
            body,
        })
    }

    /// Open an SSE request and return an incremental [`SseStream`] (or buffered/error body):
    /// - 3xx redirects return `Err` immediately.
    /// - 4xx/5xx responses are read as bounded bodies into [`SseResponse::HttpError`].
    /// - 2xx responses with a non-SSE `Content-Type` return [`SseResponse::Buffered`].
    /// - 2xx SSE responses return [`SseResponse::Stream`] for incremental consumption.
    pub async fn open_sse(
        &self,
        request: HttpRequest,
        deadline: Option<Instant>,
    ) -> io::Result<SseResponse> {
        let (response, driver) = self.send_head(request, deadline).await?;
        let status = response.status();
        let headers = response.headers().clone();

        if !status.is_success() {
            let body = self
                .read_bounded_body(response.into_body(), &headers, deadline)
                .await?;
            return Ok(SseResponse::HttpError(BufferedResponse {
                status,
                headers,
                body,
            }));
        }

        if !is_sse_content_type(&headers) {
            let body = self
                .read_bounded_body(response.into_body(), &headers, deadline)
                .await?;
            return Ok(SseResponse::Buffered(BufferedResponse {
                status,
                headers,
                body,
            }));
        }

        let encoding_header = content_encoding::header(&headers);
        let encoding = ContentEncoding::parse(&encoding_header)
            .ok_or_else(|| io::Error::other("unsupported SSE Content-Encoding"))?;
        let decoder = SseDecoder::new(encoding)?;

        Ok(SseResponse::Stream(Box::new(SseStream {
            status,
            headers,
            body: response.into_body(),
            _driver: driver,
            decoder,
            stream_ended: false,
            parser: SseParser::new().max_buffer(MAX_CONTENT),
            request_timeout: self.request_timeout,
            deadline,
            max_stream_bytes: self.max_sse_bytes,
            wire_bytes: 0,
            decoded_bytes: 0,
            done: false,
        })))
    }

    /// Convenience callback wrapper over [`HttpTransport::open_sse`].
    pub async fn send_sse<F>(
        &self,
        request: HttpRequest,
        deadline: Option<Instant>,
        mut on_event: F,
    ) -> io::Result<SseOutcome>
    where
        F: FnMut(StreamEvent<'_>),
    {
        match self.open_sse(request, deadline).await? {
            SseResponse::HttpError(resp) => Ok(SseOutcome::HttpError(resp)),
            SseResponse::Buffered(resp) => Ok(SseOutcome::Buffered(resp)),
            SseResponse::Stream(mut stream) => {
                let mut batch = Vec::new();
                loop {
                    batch.clear();
                    match stream.next_batch(&mut batch).await {
                        SseReadStep::Events => {
                            for ev in &batch {
                                on_event(ev.as_stream_event());
                            }
                        }
                        SseReadStep::Complete => {
                            return Ok(SseOutcome::Complete {
                                status: stream.status(),
                                headers: stream.headers().clone(),
                            });
                        }
                        SseReadStep::Interrupted(error) => {
                            for ev in &batch {
                                on_event(ev.as_stream_event());
                            }
                            return Ok(SseOutcome::Interrupted {
                                status: stream.status(),
                                headers: stream.headers().clone(),
                                error,
                            });
                        }
                    }
                }
            }
        }
    }

    async fn send_head(
        &self,
        request: HttpRequest,
        deadline: Option<Instant>,
    ) -> io::Result<(hyper::Response<Incoming>, AbortOnDropHandle<()>)> {
        let target = ParsedTarget::from_uri(&request.uri)?;
        let connect_dur = effective_timeout(self.connect_timeout, deadline)?;

        let io = timeout(connect_dur, self.dial_target(&target))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out connecting to target"))??;

        let req_dur = effective_timeout(self.request_timeout, deadline)?;
        let (mut sender, conn) = timeout(
            req_dur,
            hyper::client::conn::http1::Builder::new()
                .handshake::<_, Full<Bytes>>(TokioIo::new(io)),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "timed out during HTTP handshake"))?
        .map_err(|error| io::Error::other(format!("HTTP handshake failed: {error}")))?;

        let driver = AbortOnDropHandle::new(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let hyper_request = self.build_hyper_request(&target, request)?;
        let send_dur = effective_timeout(self.request_timeout, deadline)?;
        let response = timeout(send_dur, sender.send_request(hyper_request))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for HTTP response headers",
                )
            })?
            .map_err(|error| io::Error::other(format!("HTTP request failed: {error}")))?;

        if response.status().is_redirection() {
            return Err(io::Error::other(format!(
                "HTTP {} redirect not followed",
                response.status().as_u16()
            )));
        }

        Ok((response, driver))
    }

    async fn dial_target(&self, target: &ParsedTarget) -> io::Result<BoxIo> {
        let stream = connect_host(&target.host, target.port, self.proxy.as_ref()).await?;
        if !target.is_https {
            return Ok(stream);
        }
        let server_name = ServerName::try_from(target.host.clone()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name")
        })?;
        let tls = TlsConnector::from(self.tls_config.clone())
            .connect(server_name, stream)
            .await
            .map_err(|error| io::Error::other(format!("TLS handshake failed: {error}")))?;
        Ok(Box::new(tls))
    }

    fn build_hyper_request(
        &self,
        target: &ParsedTarget,
        request: HttpRequest,
    ) -> io::Result<Request<Full<Bytes>>> {
        let mut builder = Request::builder()
            .method(request.method)
            .uri(&target.path_and_query);
        let headers = builder
            .headers_mut()
            .ok_or_else(|| io::Error::other("failed to construct HTTP request headers"))?;

        headers.insert(
            HOST,
            HeaderValue::from_str(&target.host_header)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid Host header"))?,
        );
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
        headers.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_USER_AGENT));
        headers.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate, zstd"),
        );

        for (name, value) in &request.headers {
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid HTTP header name `{name}`"),
                )
            })?;
            if FORBIDDEN_FRAMING_HEADERS.contains(&header_name.as_str()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("header `{name}` is managed by transport"),
                ));
            }
            let header_value = HeaderValue::from_str(value).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid HTTP header value for `{name}`"),
                )
            })?;
            headers.insert(header_name, header_value);
        }

        // Inject resolved credentials exclusively at send time, never allowing
        // framing-header overrides.
        for (name, value) in &self.auth_headers {
            let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid auth header name")
            })?;
            if FORBIDDEN_FRAMING_HEADERS.contains(&header_name.as_str()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("auth header `{name}` is reserved for transport framing"),
                ));
            }
            let header_value = HeaderValue::from_str(value).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid auth header value")
            })?;
            headers.insert(header_name, header_value);
        }

        builder
            .body(Full::new(Bytes::from(request.body)))
            .map_err(|error| io::Error::other(format!("failed to build HTTP request: {error}")))
    }

    async fn read_bounded_body(
        &self,
        mut body: Incoming,
        headers: &HeaderMap,
        deadline: Option<Instant>,
    ) -> io::Result<Vec<u8>> {
        let mut raw = Vec::new();
        while let Some(frame_result) = timeout(
            effective_timeout(self.request_timeout, deadline)?,
            body.frame(),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out reading HTTP response body",
            )
        })? {
            let frame = frame_result
                .map_err(|error| io::Error::other(format!("HTTP body read failed: {error}")))?;
            if let Some(chunk) = frame.data_ref() {
                if chunk.len() > MAX_CONTENT.saturating_sub(raw.len()) {
                    return Err(io::Error::other(
                        "HTTP response body exceeded 32 MiB limit",
                    ));
                }
                raw.extend_from_slice(chunk);
            }
        }
        let encoding_header = content_encoding::header(headers);
        let encoding = ContentEncoding::parse(&encoding_header)
            .ok_or_else(|| io::Error::other("unsupported HTTP Content-Encoding"))?;
        if encoding == ContentEncoding::Identity {
            return Ok(raw);
        }
        let mut decoded = Vec::new();
        encoding.read(&raw, MAX_CONTENT + 1, &mut decoded)?;
        if decoded.len() > MAX_CONTENT {
            return Err(io::Error::other(
                "decoded HTTP response body exceeded 32 MiB limit",
            ));
        }
        Ok(decoded)
    }
}

fn drain_owned_events(parser: &mut SseParser, out: &mut Vec<OwnedStreamEvent>) {
    while let Some(ev) = parser.next_event() {
        out.push(OwnedStreamEvent {
            event: (!ev.event.is_empty()).then_some(ev.event),
            id: (!ev.id.is_empty()).then_some(ev.id),
            data: ev.data,
        });
    }
}

fn is_sse_content_type(headers: &HeaderMap) -> bool {
    let Some(value) = headers.get("content-type") else {
        return true;
    };
    let Ok(text) = value.to_str() else {
        return false;
    };
    let mime = text.split(';').next().unwrap_or("").trim();
    mime.is_empty() || mime.eq_ignore_ascii_case("text/event-stream")
}

fn effective_timeout(step: Duration, deadline: Option<Instant>) -> io::Result<Duration> {
    let Some(deadline) = deadline else {
        return Ok(step);
    };
    let now = Instant::now();
    if now >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "turn deadline exceeded",
        ));
    }
    Ok(step.min(deadline.saturating_duration_since(now)))
}

struct ParsedTarget {
    is_https: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

impl ParsedTarget {
    fn from_uri(uri: &Uri) -> io::Result<Self> {
        let scheme = uri
            .scheme()
            .filter(|s| *s == &Scheme::HTTP || *s == &Scheme::HTTPS)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "request URI must use http:// or https://",
                )
            })?;
        let is_https = *scheme == Scheme::HTTPS;
        let authority = uri
            .authority()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "request URI missing host"))?;
        if authority.as_str().contains('@') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request URI must not contain userinfo",
            ));
        }
        if authority.port_u16().is_none() && authority.as_str().len() != authority.host().len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request URI has an empty or malformed port",
            ));
        }
        let host = authority.host().trim_matches(['[', ']']).to_owned();
        if host.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request URI missing host",
            ));
        }
        let default_port = if is_https { 443 } else { 80 };
        let port = match authority.port_u16() {
            Some(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "request URI port must be non-zero",
                ));
            }
            Some(p) => p,
            None => default_port,
        };
        let host_display = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let host_header = if port == default_port {
            host_display
        } else {
            format!("{host_display}:{port}")
        };
        let path_and_query = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_owned())
            .unwrap_or_else(|| "/".to_owned());
        Ok(Self {
            is_https,
            host,
            port,
            host_header,
            path_and_query,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use rcgen::{CertificateParams, KeyPair};
    use rustls::{RootCertStore, ServerConfig, pki_types::PrivatePkcs8KeyDer};
    use std::io::Write;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    async fn spawn_raw_server(response: Vec<u8>) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut req_text = String::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                req_text.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            socket.write_all(&response).await.unwrap();
            let _ = socket.shutdown().await;
            req_text
        });
        (format!("http://{addr}"), task)
    }

    #[tokio::test]
    async fn refuses_3xx_redirects_and_decompresses_gzip_and_zstd_buffered() {
        let (base, _task) = spawn_raw_server(
            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n"
                .to_vec(),
        )
        .await;
        let transport = HttpTransport::new(None, Duration::from_secs(5), Duration::from_secs(5))
            .unwrap()
            .with_auth_headers(vec![("authorization".into(), "Bearer secret-tok".into())]);
        let err = transport
            .send_buffered(
                HttpRequest::new(Method::GET, format!("{base}/x").parse().unwrap()),
                None,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("302 redirect not followed"), "{err}");

        // Auth headers must never override transport framing headers.
        let bad_auth = HttpTransport::new(None, Duration::from_secs(5), Duration::from_secs(5))
            .unwrap()
            .with_auth_headers(vec![("host".into(), "evil.example".into())]);
        let (base_ok, _t_ok) =
            spawn_raw_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()).await;
        assert!(
            bad_auth
                .send_buffered(
                    HttpRequest::new(Method::GET, format!("{base_ok}/x").parse().unwrap()),
                    None
                )
                .await
                .is_err()
        );

        // Gzip buffered response
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(br#"{"ok":"gzip"}"#).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let mut raw_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_bytes.len()
        )
        .into_bytes();
        raw_resp.extend_from_slice(&gz_bytes);
        let (base, req_task) = spawn_raw_server(raw_resp).await;
        let resp = transport
            .send_buffered(
                HttpRequest::new(Method::GET, format!("{base}/gz").parse().unwrap()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body, br#"{"ok":"gzip"}"#);
        let captured_req = req_task.await.unwrap();
        assert!(captured_req.to_ascii_lowercase().contains("authorization: bearer secret-tok"));

        // Zstd buffered response
        let zstd_bytes = zstd::stream::encode_all(&br#"{"ok":"zstd"}"#[..], 1).unwrap();
        let mut raw_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: zstd\r\nContent-Length: {}\r\n\r\n",
            zstd_bytes.len()
        )
        .into_bytes();
        raw_resp.extend_from_slice(&zstd_bytes);
        let (base, _task) = spawn_raw_server(raw_resp).await;
        let resp = transport
            .send_buffered(
                HttpRequest::new(Method::GET, format!("{base}/zstd").parse().unwrap()),
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp.body, br#"{"ok":"zstd"}"#);
    }

    #[tokio::test]
    async fn sse_routes_401_to_http_error_decompresses_gzip_and_enforces_cumulative_budget() {
        // 401 JSON body on streaming endpoint -> SseOutcome::HttpError (NEVER SseParser)
        let body = br#"{"error":{"message":"invalid key sk-test-secret"}}"#;
        let raw_resp = format!(
            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        )
        .into_bytes();
        let (base, _task) = spawn_raw_server(raw_resp).await;
        let transport =
            HttpTransport::new(None, Duration::from_secs(5), Duration::from_secs(5)).unwrap();
        let mut called = false;
        let outcome = transport
            .send_sse(
                HttpRequest::new(Method::POST, format!("{base}/sse").parse().unwrap()),
                None,
                |_| called = true,
            )
            .await
            .unwrap();
        assert!(!called);
        match outcome {
            SseOutcome::HttpError(err_resp) => {
                assert_eq!(err_resp.status, StatusCode::UNAUTHORIZED);
                assert_eq!(err_resp.body, body);
            }
            other => panic!("expected HttpError, got {other:?}"),
        }

        // 200 gzipped SSE stream
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(b"event: delta\ndata: {\"t\":\"hi\"}\n\ndata: [DONE]\n\n")
            .unwrap();
        let gz_bytes = gz.finish().unwrap();
        let mut raw_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_bytes.len()
        )
        .into_bytes();
        raw_resp.extend_from_slice(&gz_bytes);
        let (base, _task) = spawn_raw_server(raw_resp).await;
        let mut events = Vec::new();
        let outcome = transport
            .send_sse(
                HttpRequest::new(Method::POST, format!("{base}/sse").parse().unwrap()),
                None,
                |ev| events.push((ev.event.map(str::to_owned), ev.data.to_owned())),
            )
            .await
            .unwrap();
        assert!(matches!(outcome, SseOutcome::Complete { .. }));
        assert_eq!(
            events,
            vec![
                (Some("delta".into()), r#"{"t":"hi"}"#.into()),
                (Some("message".into()), "[DONE]".into()),
            ]
        );

        // Cumulative decoded SSE byte budget blocks cross-chunk gzip expansion bombs.
        let mut gz_big = GzEncoder::new(Vec::new(), Compression::best());
        for _ in 0..20 {
            gz_big.write_all(b"data: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\n").unwrap();
        }
        let big_bytes = gz_big.finish().unwrap();
        let mut raw_big = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            big_bytes.len()
        )
        .into_bytes();
        raw_big.extend_from_slice(&big_bytes);
        let (base_big, _task_big) = spawn_raw_server(raw_big).await;
        let capped = transport.clone().with_max_sse_bytes(256);
        let outcome = capped
            .send_sse(
                HttpRequest::new(Method::POST, format!("{base_big}/sse").parse().unwrap()),
                None,
                |_| {},
            )
            .await
            .unwrap();
        match outcome {
            SseOutcome::Interrupted { error, .. } => {
                assert!(error.contains("budget"), "{error}");
            }
            other => panic!("expected Interrupted on budget cap, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn supports_mock_https_with_injected_tls_and_explicit_connect_proxy() {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let mut client_cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let server_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (sock, _) = origin.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            let mut buf = [0u8; 512];
            let _ = tls.read(&mut buf).await.unwrap();
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let _ = tls.shutdown().await;
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy: Proxy = format!("http://{}", proxy_listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut client);
            let mut first = String::new();
            reader.read_line(&mut first).await.unwrap();
            assert_eq!(first, format!("CONNECT {origin_addr} HTTP/1.1\r\n"));
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line == "\r\n" {
                    break;
                }
            }
            let mut upstream = tokio::net::TcpStream::connect(origin_addr).await.unwrap();
            client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let transport = HttpTransport::new(
            Some(proxy),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .unwrap()
        .with_tls_config(Arc::new(client_cfg));

        let resp = transport
            .send_buffered(
                HttpRequest::new(
                    Method::GET,
                    format!("https://{origin_addr}/ping").parse().unwrap(),
                ),
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body, b"ok");
        origin_task.await.unwrap();
        proxy_task.await.unwrap();
    }
}
