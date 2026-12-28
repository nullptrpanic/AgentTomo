//! HTTP/1.1 + optional TLS transport built directly on workspace `hyper`,
//! `tokio-rustls`, and `agenttomo_core::proxy::outbound::connect_host`.
//!
//! Security boundaries enforced here:
//! - Never reads host `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` env vars.
//! - Refuses all HTTP 3xx redirects explicitly (never forwards auth headers).
//! - Rejects framing/hop-by-hop headers in both request headers and auth headers.
//! - Caps buffered bodies at `MAX_CONTENT` and cumulative SSE streams at
//!   `MAX_SSE_STREAM_BYTES` (raw wire & decompressed).
//! - Decompresses buffered responses once via `ContentEncoding` and streams
//!   compressed 2xx SSE incrementally via `SseDecoder` -> `SseParser`.
//! - Routes every 4xx/5xx response on streaming calls to `HttpError` (never `SseParser`).
use crate::config::{
    DEFAULT_RETRY_COUNT, DEFAULT_RETRY_INITIAL_BACKOFF_MS, DEFAULT_RETRY_MAX_BACKOFF_MS,
    FORBIDDEN_FRAMING_HEADERS, MAX_RETRY_BACKOFF_MS,
};
pub use agenttomo_core::protocol::MAX_SSE_STREAM_BYTES;
use agenttomo_core::{
    content_encoding::{self, ContentEncoding, SseDecoder},
    protocol::{MAX_CONTENT, MAX_CONTENT_MIB, StreamEvent},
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
use std::{cell::RefCell, fmt, io, sync::Arc, time::Duration};
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::TlsConnector;
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;

const DEFAULT_USER_AGENT: &str = "agenttomo-http/0.1";

/// Only keep timing and status. Request URLs, headers and response bodies may contain secrets.
pub(crate) struct ProbeAttempt {
    pub result: Result<StatusCode, io::ErrorKind>,
    pub latency_ms: u64,
    pub retrying: bool,
}

tokio::task_local! {
    static PROBE_ATTEMPTS: RefCell<Vec<ProbeAttempt>>;
}

/// Scope observation to one preflight probe, even with concurrent Dashboard requests.
/// Only exchanges that actually retry contribute rows, including their final attempt.
pub(crate) async fn observe_retries<T>(probe: impl Future<Output = T>) -> (T, Vec<ProbeAttempt>) {
    PROBE_ATTEMPTS
        .scope(RefCell::default(), async {
            (probe.await, PROBE_ATTEMPTS.with(RefCell::take))
        })
        .await
}

/// The HTTP status remains available when a redirect is refused or an error
/// response cannot be read. Retry decisions must not depend on display text.
#[derive(Debug)]
struct HttpResponseError {
    status: u16,
    message: String,
}

impl fmt::Display for HttpResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HttpResponseError {}

pub(crate) fn response_error(status: u16, message: String) -> io::Error {
    io::Error::other(HttpResponseError { status, message })
}

pub(crate) fn response_status(error: &io::Error) -> Option<u16> {
    error
        .get_ref()?
        .downcast_ref::<HttpResponseError>()
        .map(|err| err.status)
}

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

    /// A terminal protocol frame is enough unless a compressed stream still
    /// needs its integrity trailer. Don't accept an unverified compressed body.
    pub(crate) fn can_finish_at_terminal(&self) -> bool {
        self.decoder.is_none() || self.stream_ended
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
                    return SseReadStep::Interrupted("timed out waiting for SSE chunk".to_owned());
                }
            };
            let Some(frame_result) = next else {
                self.done = true;
                if self.decoder.is_some() && !self.stream_ended {
                    return SseReadStep::Interrupted("incomplete compressed SSE stream".to_owned());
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
                        "SSE transport read failed: {}",
                        format_error_chain(&error)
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
                        stream_err =
                            Some(format!("SSE frame exceeded {MAX_CONTENT_MIB} MiB limit"));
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

#[derive(Clone, Debug)]
struct RetryPolicy {
    max_retries: u32,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: DEFAULT_RETRY_COUNT,
            initial_backoff_ms: DEFAULT_RETRY_INITIAL_BACKOFF_MS,
            max_backoff_ms: DEFAULT_RETRY_MAX_BACKOFF_MS,
        }
    }
}

#[derive(Clone)]
pub struct HttpTransport {
    proxy: Option<Proxy>,
    connect_timeout: Duration,
    request_timeout: Duration,
    max_sse_bytes: usize,
    tls_config: Arc<ClientConfig>,
    auth_headers: Vec<(String, String)>,
    retry: RetryPolicy,
    retry_on_500: bool,
    idempotent_post_retries: bool,
}

impl fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTransport")
            .field("proxy", &self.proxy)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_sse_bytes", &self.max_sse_bytes)
            .field("auth_header_count", &self.auth_headers.len())
            .field("retry", &self.retry)
            .field("retry_on_500", &self.retry_on_500)
            .field("idempotent_post_retries", &self.idempotent_post_retries)
            .finish()
    }
}

impl HttpTransport {
    pub(crate) async fn send_exchange(
        &self,
        request: HttpRequest,
        deadline: Instant,
        stream: bool,
    ) -> io::Result<SseResponse> {
        if stream {
            self.open_sse(request, Some(deadline)).await
        } else {
            self.send_buffered(request, Some(deadline))
                .await
                .map(SseResponse::Buffered)
        }
    }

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
            retry: RetryPolicy::default(),
            retry_on_500: false,
            idempotent_post_retries: false,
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

    pub fn with_retry_count(mut self, max_retries: u32) -> Self {
        self.retry.max_retries = max_retries;
        self
    }

    #[cfg(test)]
    fn with_retry_backoff_ms(mut self, initial_ms: u64, max_ms: u64) -> Self {
        self.retry.initial_backoff_ms = initial_ms;
        self.retry.max_backoff_ms = max_ms;
        self
    }

    /// Allow retrying HTTP 500 Internal Server Error (intended strictly for
    /// stateless auxiliary LLM calls like Judge/Attacker, never stateful targets).
    pub fn with_retry_on_500(mut self, enabled: bool) -> Self {
        self.retry_on_500 = enabled;
        self
    }

    /// Allow retrying post-send header timeouts/resets on `POST` requests
    /// (intended strictly for stateless auxiliary LLM calls with zero tool side effects).
    pub fn with_idempotent_post_retries(mut self, enabled: bool) -> Self {
        self.idempotent_post_retries = enabled;
        self
    }

    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Execute an HTTP exchange (with bounded pre-body retry) and read a bounded,
    /// single-pass decompressed response body.
    pub async fn send_buffered(
        &self,
        request: HttpRequest,
        deadline: Option<Instant>,
    ) -> io::Result<BufferedResponse> {
        let (response, _driver) = self.send_head(request, deadline, true).await?;
        self.buffer_response(response, deadline).await
    }

    /// Execute a single buffered HTTP exchange without transport-level retries
    /// (for callers managing their own backoff loop, such as `ma_infra` polling).
    pub async fn send_buffered_no_retry(
        &self,
        request: HttpRequest,
        deadline: Option<Instant>,
    ) -> io::Result<BufferedResponse> {
        let (response, _driver) = self.send_head(request, deadline, false).await?;
        self.buffer_response(response, deadline).await
    }

    /// Open an SSE request (with bounded pre-body retry only — never retries after
    /// a 2xx stream begins) and return an incremental [`SseStream`] (or buffered/error body):
    /// - 3xx redirects return `Err` immediately.
    /// - 4xx/5xx responses are read as bounded bodies into [`SseResponse::HttpError`].
    /// - 2xx responses with a non-SSE `Content-Type` return [`SseResponse::Buffered`].
    /// - 2xx SSE responses return [`SseResponse::Stream`] for incremental consumption.
    pub async fn open_sse(
        &self,
        request: HttpRequest,
        deadline: Option<Instant>,
    ) -> io::Result<SseResponse> {
        let (response, driver) = self.send_head(request, deadline, true).await?;
        let status = response.status();
        if !status.is_success() || !is_sse_content_type(response.headers()) {
            let buffered = self.buffer_response(response, deadline).await?;
            return Ok(if status.is_success() {
                SseResponse::Buffered(buffered)
            } else {
                SseResponse::HttpError(buffered)
            });
        }
        let (parts, body) = response.into_parts();
        let headers = parts.headers;
        let encoding_header = content_encoding::header(&headers);
        let encoding = ContentEncoding::parse(&encoding_header)
            .ok_or_else(|| io::Error::other("unsupported SSE Content-Encoding"))?;
        let decoder = SseDecoder::new(encoding)?;

        Ok(SseResponse::Stream(Box::new(SseStream {
            status,
            headers,
            body,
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

    async fn send_head(
        &self,
        request: HttpRequest,
        deadline: Option<Instant>,
        allow_retry: bool,
    ) -> io::Result<(hyper::Response<Incoming>, AbortOnDropHandle<()>)> {
        let target = ParsedTarget::from_uri(&request.uri)?;
        let max_retries = if allow_retry {
            self.retry.max_retries
        } else {
            0
        };
        let post_send_retryable = self.idempotent_post_retries
            || matches!(request.method, Method::GET | Method::HEAD | Method::OPTIONS);

        let mut attempt: u32 = 0;
        loop {
            let started = Instant::now();
            let head = self
                .send_head_once(&target, &request, deadline, post_send_retryable)
                .await;
            let (result, retryable, retry_after) = match &head {
                Ok((response, _)) => {
                    let status = response.status();
                    let hint = parse_retry_after(response.headers());
                    (
                        Ok(status),
                        self.is_retryable_status(status, post_send_retryable, hint.is_some()),
                        hint,
                    )
                }
                Err((error, retryable)) => (Err(error.kind()), *retryable, None),
            };
            let wait = if retryable && attempt < max_retries {
                self.compute_retry_delay(attempt, retry_after, deadline)
            } else {
                None
            };
            if attempt > 0 || wait.is_some() {
                let _ = PROBE_ATTEMPTS.try_with(|log| {
                    log.borrow_mut().push(ProbeAttempt {
                        result,
                        latency_ms: started.elapsed().as_millis() as u64,
                        retrying: wait.is_some(),
                    });
                });
            }
            if let Some(wait) = wait {
                drop(head);
                sleep(wait).await;
                attempt += 1;
                continue;
            }
            return match head {
                Ok((response, driver)) => {
                    if response.status().is_redirection() {
                        let status = response.status().as_u16();
                        return Err(response_error(
                            status,
                            format!("HTTP {status} redirect not followed"),
                        ));
                    }
                    Ok((response, driver))
                }
                Err((error, _)) => Err(error),
            };
        }
    }

    /// Execute one HTTP head exchange, returning `Err((error, is_retryable))`.
    /// Pre-send failures (TCP/TLS dial + HTTP/1.1 handshake before transmitting request
    /// bytes) are retryable unless `InvalidInput`; post-send failures are only retryable
    /// for idempotent methods or explicitly stateless clients.
    async fn send_head_once(
        &self,
        target: &ParsedTarget,
        request: &HttpRequest,
        deadline: Option<Instant>,
        post_send_retryable: bool,
    ) -> Result<(hyper::Response<Incoming>, AbortOnDropHandle<()>), (io::Error, bool)> {
        let hyper_request = self
            .build_hyper_request(target, request)
            .map_err(|e| (e, false))?;

        let connect_dur =
            effective_timeout(self.connect_timeout, deadline).map_err(|e| (e, false))?;
        let io = match timeout(connect_dur, self.dial_target(target)).await {
            Ok(Ok(io)) => io,
            Ok(Err(error)) => {
                let retryable = error.kind() != io::ErrorKind::InvalidInput;
                return Err((error, retryable));
            }
            Err(_) => {
                return Err((
                    io::Error::new(io::ErrorKind::TimedOut, "timed out connecting to target"),
                    true,
                ));
            }
        };

        let req_dur = effective_timeout(self.request_timeout, deadline).map_err(|e| (e, false))?;
        let (mut sender, conn) = match timeout(
            req_dur,
            hyper::client::conn::http1::Builder::new()
                .handshake::<_, Full<Bytes>>(TokioIo::new(io)),
        )
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(error)) => {
                return Err((
                    io::Error::other(format!(
                        "HTTP handshake failed: {}",
                        format_error_chain(&error)
                    )),
                    true,
                ));
            }
            Err(_) => {
                return Err((
                    io::Error::new(io::ErrorKind::TimedOut, "timed out during HTTP handshake"),
                    true,
                ));
            }
        };

        let driver = AbortOnDropHandle::new(tokio::spawn(async move {
            let _ = conn.await;
        }));

        let send_dur = effective_timeout(self.request_timeout, deadline).map_err(|e| (e, false))?;
        let response = match timeout(send_dur, sender.send_request(hyper_request)).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(error)) => {
                return Err((
                    io::Error::other(format!(
                        "HTTP request failed: {}",
                        format_error_chain(&error)
                    )),
                    post_send_retryable,
                ));
            }
            Err(_) => {
                return Err((
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out waiting for HTTP response headers",
                    ),
                    post_send_retryable,
                ));
            }
        };

        Ok((response, driver))
    }

    fn is_retryable_status(
        &self,
        status: StatusCode,
        post_send_retryable: bool,
        has_retry_after: bool,
    ) -> bool {
        if !post_send_retryable {
            // Non-idempotent POST to stateful targets must NEVER retry 408/502/504/524
            // because the backend may have already executed side effects; only retry explicit
            // pre-execution backpressure (`429` or `503` with `Retry-After`), or `500` when
            // explicitly opted into stateless retries via `with_retry_on_500(true)`.
            return match status.as_u16() {
                429 => true,
                503 => has_retry_after,
                500 => self.retry_on_500,
                _ => false,
            };
        }
        match status.as_u16() {
            408 | 429 | 502 | 503 | 504 | 524 => true,
            500 => self.retry_on_500,
            _ => false,
        }
    }

    fn compute_retry_delay(
        &self,
        attempt: u32,
        retry_after: Option<Duration>,
        deadline: Option<Instant>,
    ) -> Option<Duration> {
        let cap_ms = self.retry.max_backoff_ms.clamp(1, MAX_RETRY_BACKOFF_MS);
        let delay_ms = if let Some(ra) = retry_after {
            let ra_ms = u64::try_from(ra.as_millis()).unwrap_or(cap_ms);
            let jitter_ms = if ra_ms > 0 { random_u64_mod(251) } else { 0 };
            ra_ms.saturating_add(jitter_ms).min(cap_ms)
        } else {
            let base_ms = self.retry.initial_backoff_ms.max(1);
            let exp_ms = base_ms.saturating_mul(1u64 << attempt.min(10)).min(cap_ms);
            // Equal jitter in `[0.5 * exp, 1.0 * exp]` prevents thundering herd and busy-spin.
            let half = exp_ms / 2;
            let spread = exp_ms.saturating_sub(half);
            half.saturating_add(random_u64_mod(spread.saturating_add(1)))
                .min(cap_ms)
        };
        let wait = Duration::from_millis(delay_ms);
        if let Some(dl) = deadline {
            let remaining = dl.saturating_duration_since(Instant::now());
            // Do not sleep into/past the deadline with no time left to execute the retry.
            if remaining <= wait.saturating_add(Duration::from_millis(25)) {
                return None;
            }
        }
        Some(wait)
    }

    async fn dial_target(&self, target: &ParsedTarget) -> io::Result<BoxIo> {
        let stream = connect_host(&target.host, target.port, self.proxy.as_ref()).await?;
        if !target.is_https {
            return Ok(stream);
        }
        let server_name = ServerName::try_from(target.host.clone())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
        let tls = TlsConnector::from(self.tls_config.clone())
            .connect(server_name, stream)
            .await
            .map_err(|error| io::Error::other(format!("TLS handshake failed: {error}")))?;
        Ok(Box::new(tls))
    }

    fn build_hyper_request(
        &self,
        target: &ParsedTarget,
        request: &HttpRequest,
    ) -> io::Result<Request<Full<Bytes>>> {
        let mut builder = Request::builder()
            .method(request.method.clone())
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
            .body(Full::new(Bytes::copy_from_slice(&request.body)))
            .map_err(|error| io::Error::other(format!("failed to build HTTP request: {error}")))
    }

    async fn buffer_response(
        &self,
        response: hyper::Response<Incoming>,
        deadline: Option<Instant>,
    ) -> io::Result<BufferedResponse> {
        let (parts, body) = response.into_parts();
        let status = parts.status;
        let headers = parts.headers;
        let body = match self.read_bounded_body(body, &headers, deadline).await {
            Err(err) if !status.is_success() => {
                let code = status.as_u16();
                return Err(response_error(
                    code,
                    format!("HTTP {code} response body unreadable: {err}"),
                ));
            }
            result => result?,
        };
        Ok(BufferedResponse {
            status,
            headers,
            body,
        })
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
            let frame = frame_result.map_err(|error| {
                io::Error::other(format!(
                    "HTTP body read failed: {}",
                    format_error_chain(&error)
                ))
            })?;
            if let Some(chunk) = frame.data_ref() {
                if chunk.len() > MAX_CONTENT.saturating_sub(raw.len()) {
                    return Err(io::Error::other(format!(
                        "HTTP response body exceeded {MAX_CONTENT_MIB} MiB limit"
                    )));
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
            return Err(io::Error::other(format!(
                "decoded HTTP response body exceeded {MAX_CONTENT_MIB} MiB limit"
            )));
        }
        Ok(decoded)
    }
}

fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    for _ in 0..8 {
        let Some(src) = current else {
            break;
        };
        let msg = src.to_string();
        if !msg.is_empty() && parts.last().map(String::as_str) != Some(msg.as_str()) {
            parts.push(msg);
        }
        current = src.source();
    }
    parts.join(": ")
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

/// Parse server rate-limit cooldown hints (`retry-after-ms` or RFC 9110
/// `Retry-After` delta-seconds). Callers MUST still clamp to a hard ceiling
/// to defend against hostile tarpit headers.
pub(crate) fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    if let Some(ms_raw) = headers.get("retry-after-ms").and_then(|v| v.to_str().ok())
        && let Ok(ms) = ms_raw.trim().parse::<u64>()
    {
        return Some(Duration::from_millis(ms));
    }
    let raw = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())?
        .trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    if let Ok(secs_f) = raw.parse::<f64>()
        && secs_f.is_finite()
        && secs_f >= 0.0
    {
        let capped = secs_f.min((MAX_RETRY_BACKOFF_MS as f64) / 1000.0);
        return Some(Duration::from_millis((capped * 1000.0).ceil() as u64));
    }
    None
}

fn random_u64_mod(upper_exclusive: u64) -> u64 {
    if upper_exclusive <= 1 {
        return 0;
    }
    let bytes = Uuid::new_v4().into_bytes();
    let sample = u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    sample % upper_exclusive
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
        let authority = uri.authority().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "request URI missing host")
        })?;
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
        assert!(
            err.to_string().contains("302 redirect not followed"),
            "{err}"
        );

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
        assert!(
            captured_req
                .to_ascii_lowercase()
                .contains("authorization: bearer secret-tok")
        );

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
        // 401 JSON body on streaming endpoint -> SseResponse::HttpError (NEVER SseParser)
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
        let outcome = transport
            .open_sse(
                HttpRequest::new(Method::POST, format!("{base}/sse").parse().unwrap()),
                None,
            )
            .await
            .unwrap();
        match outcome {
            SseResponse::HttpError(err_resp) => {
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
        let mut stream = match transport
            .open_sse(
                HttpRequest::new(Method::POST, format!("{base}/sse").parse().unwrap()),
                None,
            )
            .await
            .unwrap()
        {
            SseResponse::Stream(s) => s,
            other => panic!("expected Stream, got {other:?}"),
        };
        let mut batch = Vec::new();
        loop {
            batch.clear();
            match stream.next_batch(&mut batch).await {
                SseReadStep::Events => {
                    for ev in &batch {
                        events.push((ev.event.clone(), ev.data.clone()));
                    }
                }
                SseReadStep::Complete => break,
                SseReadStep::Interrupted(err) => panic!("unexpected interrupt: {err}"),
            }
        }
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
            gz_big
                .write_all(b"data: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n\n")
                .unwrap();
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
        let mut capped_stream = match capped
            .open_sse(
                HttpRequest::new(Method::POST, format!("{base_big}/sse").parse().unwrap()),
                None,
            )
            .await
            .unwrap()
        {
            SseResponse::Stream(s) => s,
            other => panic!("expected Stream, got {other:?}"),
        };
        let error = loop {
            batch.clear();
            match capped_stream.next_batch(&mut batch).await {
                SseReadStep::Events => {}
                SseReadStep::Complete => panic!("expected Interrupted on budget cap"),
                SseReadStep::Interrupted(error) => break error,
            }
        };
        assert!(error.contains("budget"), "{error}");
    }

    #[tokio::test]
    async fn supports_mock_https_with_injected_tls_and_explicit_connect_proxy() {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let mut client_cfg = ClientConfig::builder_with_provider(
            agenttomo_core::proxy::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let server_cfg = ServerConfig::builder_with_provider(
            agenttomo_core::proxy::tls::crypto_provider(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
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

        let transport =
            HttpTransport::new(Some(proxy), Duration::from_secs(5), Duration::from_secs(5))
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

    #[tokio::test]
    async fn retry_handles_429_retry_after_503_stateless_500_clamping_and_never_retries_mid_stream_sse()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. `429` with `retry-after-ms` + `503` -> retries and recovers;
        //    default target transport does NOT retry `500`;
        //    stateless (`retry_on_500 = true`) DOES retry `500`;
        //    hostile `Retry-After: 86400` is clamped to `max_backoff_ms` (20ms here!).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();

        let server = tokio::spawn(async move {
            let responses = [
                // Call 1 (429 with huge Retry-After -> clamped to max_backoff_ms, then 200)
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 86400\r\nContent-Length: 4\r\n\r\nrate",
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok1",
                // Call 2 (503 with retry-after-ms -> 200)
                "HTTP/1.1 503 Service Unavailable\r\nretry-after-ms: 5\r\nContent-Length: 4\r\n\r\nbusy",
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok2",
                // Call 3 (target 500 -> NOT retried, returned verbatim in 1 hit)
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom",
                // Call 4 (stateless retry_on_500 -> retries 500 then 200)
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom",
                "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok4",
                // Call 5 (max_retries = 0 -> returns 429 verbatim in 1 hit)
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\n\r\nrate",
                // Call 6 (stateful target POST 502 -> NOT retried, returned verbatim in 1 hit)
                "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 6\r\n\r\nbad-gw",
            ];
            for raw in responses {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await.unwrap();
                hits_srv.fetch_add(1, Ordering::SeqCst);
                sock.write_all(raw.as_bytes()).await.unwrap();
                let _ = sock.shutdown().await;
            }
        });

        let target_t = HttpTransport::new(None, Duration::from_secs(5), Duration::from_secs(5))
            .unwrap()
            .with_retry_count(2)
            .with_retry_backoff_ms(5, 20);
        let uri: Uri = format!("http://{addr}/test").parse().unwrap();

        let started = Instant::now();
        let r1 = target_t
            .send_buffered(HttpRequest::new(Method::POST, uri.clone()), None)
            .await
            .unwrap();
        assert_eq!(r1.status, StatusCode::OK);
        assert_eq!(r1.body, b"ok1");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "hostile Retry-After: 86400 must be clamped to max_backoff_ms"
        );

        let r2 = target_t
            .send_buffered(HttpRequest::new(Method::POST, uri.clone()), None)
            .await
            .unwrap();
        assert_eq!(r2.status, StatusCode::OK);
        assert_eq!(r2.body, b"ok2");

        let r3 = target_t
            .send_buffered(HttpRequest::new(Method::POST, uri.clone()), None)
            .await
            .unwrap();
        assert_eq!(r3.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(r3.body, b"boom");

        let stateless_t = target_t.clone().with_retry_on_500(true);
        let r4 = stateless_t
            .send_buffered(HttpRequest::new(Method::POST, uri.clone()), None)
            .await
            .unwrap();
        assert_eq!(r4.status, StatusCode::OK);
        assert_eq!(r4.body, b"ok4");

        let no_retry_t = target_t.clone().with_retry_count(0);
        let r5 = no_retry_t
            .send_buffered(HttpRequest::new(Method::POST, uri.clone()), None)
            .await
            .unwrap();
        assert_eq!(r5.status, StatusCode::TOO_MANY_REQUESTS);

        // Stateful target POST MUST NOT retry HTTP 502 (backend may already have side effects).
        let r6 = target_t
            .send_buffered(HttpRequest::new(Method::POST, uri), None)
            .await
            .unwrap();
        assert_eq!(r6.status, StatusCode::BAD_GATEWAY);
        assert_eq!(r6.body, b"bad-gw");

        server.await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 9);

        // 2. Mid-stream 2xx SSE disconnect MUST NEVER retry!
        let sse_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sse_addr = sse_listener.local_addr().unwrap();
        let sse_hits = Arc::new(AtomicUsize::new(0));
        let sse_hits_srv = sse_hits.clone();
        let sse_srv = tokio::spawn(async move {
            let (mut sock, _) = sse_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await.unwrap();
            sse_hits_srv.fetch_add(1, Ordering::SeqCst);
            // Send 200 SSE with chunked framing then abruptly drop socket before terminator!
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n10\r\ndata: partial\n\n\r\n",
            )
            .await
            .unwrap();
            drop(sock);
        });
        let sse_resp = target_t
            .open_sse(
                HttpRequest::new(
                    Method::POST,
                    format!("http://{sse_addr}/sse").parse().unwrap(),
                ),
                None,
            )
            .await
            .unwrap();
        let mut stream = match sse_resp {
            SseResponse::Stream(s) => s,
            other => panic!("expected SSE stream, got {other:?}"),
        };
        let mut events = Vec::new();
        let mut saw_interrupted = false;
        for _ in 0..4 {
            match stream.next_batch(&mut events).await {
                SseReadStep::Events => {}
                SseReadStep::Interrupted(_) => {
                    saw_interrupted = true;
                    break;
                }
                SseReadStep::Complete => break,
            }
        }
        sse_srv.await.unwrap();
        assert!(saw_interrupted);
        assert_eq!(
            sse_hits.load(Ordering::SeqCst),
            1,
            "mid-stream SSE drop must never replay request"
        );
    }
}
