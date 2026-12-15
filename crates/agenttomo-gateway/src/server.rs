//! Host-only forwarding. Credential policy is applied after container capture.

use super::{Origin, Policy, invalid};
use agenttomo_core::proxy::{
    BoxIo, HttpBody as Body,
    outbound::{self, Proxy},
    tls::Authority,
    transport,
};
use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri, uri::Authority as HttpAuthority};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

pub struct Gateway {
    authority: Authority,
    sessions: Mutex<HashMap<String, Arc<Policy>>>,
}
impl Gateway {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            authority: Authority::new()?,
            sessions: Mutex::new(HashMap::new()),
        })
    }
    pub fn certificate(&self) -> String {
        self.authority.pem.clone()
    }
    pub fn register(&self, name: String, policy: Policy) {
        if let Some(previous) = self.sessions.lock().unwrap().insert(name, Arc::new(policy)) {
            previous.lifetime.cancel();
        }
    }
    pub fn remove(&self, name: &str) {
        if let Some(policy) = self.sessions.lock().unwrap().remove(name) {
            policy.lifetime.cancel();
        }
    }

    pub async fn serve(
        self: Arc<Self>,
        client: TcpStream,
        owner: String,
        proxy: Option<Proxy>,
        shutdown: CancellationToken,
    ) -> io::Result<()> {
        let policy = self
            .sessions
            .lock()
            .unwrap()
            .get(&owner)
            .cloned()
            .ok_or_else(|| invalid("credential session is unavailable"))?;
        let jobs = TaskTracker::new();
        let stop = shutdown.child_token();
        let _cancel = stop.clone().drop_guard();
        let handler_stop = stop.clone();
        let handler_jobs = jobs.clone();
        let handler_policy = policy.clone();
        let handler = self.clone();
        let service = service_fn(move |mut request: Request<Incoming>| {
            let jobs = handler_jobs.clone();
            let policy = handler_policy.clone();
            let gateway = handler.clone();
            let proxy = proxy.clone();
            let stop = handler_stop.clone();
            async move {
                if request.method() != "CONNECT" {
                    return Ok::<_, Infallible>(failure(
                        StatusCode::METHOD_NOT_ALLOWED,
                        "expected a TCP CONNECT request",
                    ));
                }
                let Some(target) = request.uri().authority().cloned().filter(|target| {
                    !target.as_str().contains('@')
                        && target.port_u16().is_some_and(|port| port != 0)
                }) else {
                    return Ok(failure(
                        StatusCode::BAD_REQUEST,
                        "invalid CONNECT destination",
                    ));
                };
                let origin = policy.origin(&target);
                let upstream = match timeout(
                    Duration::from_secs(15),
                    connect(&target, proxy.as_ref(), policy.direct_allowed(&target)),
                )
                .await
                {
                    Ok(Ok(upstream)) => upstream,
                    _ => {
                        return Ok(failure(
                            StatusCode::BAD_GATEWAY,
                            "cannot establish the host upstream connection",
                        ));
                    }
                };
                let upgraded = hyper::upgrade::on(&mut request);
                jobs.spawn(async move {
                    let forward = async {
                        let client: BoxIo =
                            Box::new(TokioIo::new(upgraded.await.map_err(io::Error::other)?));
                        match origin {
                            Some(origin) => {
                                let (client, upstream) =
                                    gateway.transport(client, upstream, &origin).await?;
                                forward_http(client, upstream, policy.clone(), origin).await
                            }
                            None => transport::opaque(client, upstream, &stop).await,
                        }
                    };
                    tokio::select! {
                        result = forward => { let _ = result; },
                        _ = policy.lifetime.cancelled() => {},
                        _ = stop.cancelled() => {},
                    }
                });
                Ok(Response::new(empty()))
            }
        });
        let connection = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(15))
            .max_buf_size(16384)
            .serve_connection(TokioIo::new(client), service)
            .with_upgrades();
        let running = async {
            connection.await.map_err(io::Error::other)?;
            jobs.close();
            jobs.wait().await;
            Ok(())
        };
        tokio::select! {
            result = running => result,
            _ = shutdown.cancelled() => Err(invalid("host forwarding has stopped")),
            _ = policy.lifetime.cancelled() => Err(invalid("credential session has ended")),
        }
    }

    async fn transport(
        &self,
        client: BoxIo,
        upstream: BoxIo,
        origin: &Origin,
    ) -> io::Result<(BoxIo, BoxIo)> {
        if !origin.tls {
            return Ok((client, upstream));
        }
        let name = rustls::pki_types::ServerName::try_from(origin.host.clone())
            .map_err(io::Error::other)?;
        let server = tokio_rustls::TlsAcceptor::from(self.authority.server(&origin.host)?);
        let connector = tokio_rustls::TlsConnector::from(self.authority.client.clone());
        let handshake = async {
            let (client, upstream) =
                tokio::try_join!(server.accept(client), connector.connect(name, upstream))?;
            let sni = client.get_ref().1.server_name();
            if !sni.is_some_and(|name| {
                name.trim_end_matches('.')
                    .eq_ignore_ascii_case(origin.host.trim_end_matches('.'))
            }) && origin.host.parse::<IpAddr>().is_err()
            {
                return Err(invalid(
                    "credential TLS name does not match the CONNECT destination",
                ));
            }
            Ok((Box::new(client) as BoxIo, Box::new(upstream) as BoxIo))
        };
        timeout(Duration::from_secs(15), handshake)
            .await
            .map_err(io::Error::other)?
    }
}

#[cfg(unix)]
fn local_interface_ips() -> io::Result<Vec<IpAddr>> {
    use std::net::Ipv6Addr;

    struct IfAddrs(*mut libc::ifaddrs);
    impl Drop for IfAddrs {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { libc::freeifaddrs(self.0) };
            }
        }
    }

    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = IfAddrs(head);

    let mut local = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let ifa = unsafe { &*current };
        if !ifa.ifa_addr.is_null() {
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            if family == libc::AF_INET {
                let addr =
                    unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                local.push(IpAddr::V4(Ipv4Addr::from(
                    addr.sin_addr.s_addr.to_ne_bytes(),
                )));
            } else if family == libc::AF_INET6 {
                let addr =
                    unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                local.push(IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)).to_canonical());
            }
        }
        current = ifa.ifa_next;
    }
    Ok(local)
}

#[cfg(not(unix))]
fn local_interface_ips() -> io::Result<Vec<IpAddr>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "local network interface enumeration is unsupported on this platform",
    ))
}

async fn connect(
    target: &HttpAuthority,
    proxy: Option<&Proxy>,
    configured: bool,
) -> io::Result<BoxIo> {
    let host = target.host().trim_matches(['[', ']']);
    let port = target
        .port_u16()
        .ok_or_else(|| invalid("CONNECT port is required"))?;
    connect_resolving(
        host,
        port,
        proxy,
        configured,
        tokio::net::lookup_host((host, port)),
    )
    .await
}

async fn connect_resolving<I: Iterator<Item = SocketAddr>>(
    host: &str,
    port: u16,
    proxy: Option<&Proxy>,
    configured: bool,
    lookup: impl Future<Output = io::Result<I>>,
) -> io::Result<BoxIo> {
    if let Some(proxy) = proxy {
        let pinned_ip = outbound::parse_ip_literal(host);
        if !configured {
            let local = local_interface_ips()?;
            let allowed =
                |ip: IpAddr| public_destination(ip) && !local.contains(&ip.to_canonical());
            if let Some(ip) = pinned_ip {
                if !allowed(ip) {
                    return Err(invalid("proxied destination is restricted"));
                }
            } else {
                let normalized = host.trim_end_matches('.');
                if outbound::is_local_hostname(normalized) || !normalized.contains('.') {
                    return Err(invalid("proxied destination is restricted"));
                }
                let resolved = timeout(Duration::from_secs(2), lookup)
                    .await
                    .map_err(|_| invalid("proxied destination DNS lookup timed out"))?
                    .map_err(|_| invalid("proxied destination DNS resolution failed"))?;
                let addrs: Vec<SocketAddr> = resolved.collect();
                if addrs.is_empty() || addrs.iter().any(|addr| !allowed(addr.ip())) {
                    return Err(invalid("proxied destination is restricted"));
                }
                // Validate the full answer before sending any CONNECT. Keep the original
                // port and resolver order, without resolving the hostname on the proxy.
                let first = addrs[0].ip();
                let next = addrs
                    .iter()
                    .map(SocketAddr::ip)
                    .find(|ip| ip.to_canonical() != first.to_canonical());
                return outbound::connect_pinned(proxy, SocketAddr::new(first, port), next).await;
            }
        }
        let ip = pinned_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let domain = pinned_ip.is_none().then_some(host);
        outbound::connect(SocketAddr::new(ip, port), Some(proxy), domain).await
    } else {
        let local = if configured {
            Vec::new()
        } else {
            local_interface_ips()?
        };
        let addresses: Vec<_> = lookup
            .await?
            .filter(|addr| {
                configured
                    || (public_destination(addr.ip()) && !local.contains(&addr.ip().to_canonical()))
            })
            .collect();
        if addresses.is_empty() {
            return Err(invalid("direct destination is restricted"));
        }
        Ok(Box::new(TcpStream::connect(&addresses[..]).await?))
    }
}

fn public_destination(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && matches!(b, 18 | 19)))
        }
        IpAddr::V6(v6) => {
            let [first, second, ..] = v6.segments();
            // Accept native global unicast, excluding transition and documentation ranges.
            first & 0xe000 == 0x2000
                && first != 0x2002
                && !(first == 0x2001 && (second < 0x200 || second == 0xdb8))
        }
    }
}

async fn forward_http(
    client: BoxIo,
    upstream: BoxIo,
    policy: Arc<Policy>,
    origin: Origin,
) -> io::Result<()> {
    let jobs = TaskTracker::new();
    let stop = CancellationToken::new();
    let _cancel = stop.clone().drop_guard();
    let handler_stop = stop.clone();
    let handler_jobs = jobs.clone();
    let handler = move |mut request: Request<Incoming>,
                        sender: Arc<
        tokio::sync::Mutex<hyper::client::conn::http1::SendRequest<Incoming>>,
    >| {
        let policy = policy.clone();
        let origin = origin.clone();
        let jobs = handler_jobs.clone();
        let stop = handler_stop.clone();
        async move {
            let uri = request.uri().clone();
            let method = request.method().clone();
            if let Err(error) = policy.inject(&origin, &method, &uri, request.headers_mut()) {
                return Ok::<_, io::Error>(failure(StatusCode::BAD_GATEWAY, &error.to_string()));
            }
            let client_upgrade = hyper::upgrade::on(&mut request);
            *request.uri_mut() = uri
                .path_and_query()
                .cloned()
                .map(Uri::from)
                .unwrap_or_else(|| Uri::from_static("/"));
            let response = transport::send(sender, request).await;
            let mut response = match response {
                Ok(response) => response,
                Err(_) => {
                    return Ok(failure(
                        StatusCode::BAD_GATEWAY,
                        "host model forwarding failed",
                    ));
                }
            };
            if response.status() == StatusCode::SWITCHING_PROTOCOLS {
                let upstream_upgrade = hyper::upgrade::on(&mut response);
                jobs.spawn(async move {
                    let copy = async {
                        if let Ok((client, upstream)) =
                            transport::upgraded(client_upgrade, upstream_upgrade).await
                        {
                            let _ = transport::opaque(client, upstream, &stop).await;
                        }
                    };
                    tokio::select! { _ = copy => {}, _ = stop.cancelled() => {} }
                });
            }
            Ok(response.map(BodyExt::boxed_unsync))
        }
    };
    transport::bridge(client, upstream, stop, jobs, handler).await
}

fn empty() -> Body {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed_unsync()
}
fn failure(status: StatusCode, message: &str) -> Response<Body> {
    let body =
        serde_json::json!({"error":{"message":message,"type":"agenttomo_credential_gateway"}})
            .to_string();
    Response::builder()
        .status(status)
        .header("connection", "close")
        .header("content-type", "application/json")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::super::{Grant, Scope, Source, marker, secret_header};
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, pem::PemObject},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::oneshot,
    };

    struct Harness {
        gateway: Arc<Gateway>,
        proxy: Proxy,
        destination: SocketAddr,
        header: String,
        worker: tokio::task::JoinHandle<io::Result<()>>,
    }
    impl Harness {
        async fn start(destination: SocketAddr, upstream_ca: Option<&Authority>) -> Self {
            let scheme = if upstream_ca.is_some() {
                "https"
            } else {
                "http"
            };
            let header = format!("Bearer {}", marker());
            let policy = Policy::new(vec![
                Grant::new(
                    Scope::new(
                        &format!("{scheme}://{destination}/v1"),
                        &[("POST", "responses"), ("GET", "responses")],
                    )
                    .unwrap(),
                    "authorization".parse().unwrap(),
                    header.parse().unwrap(),
                    Source::Static(secret_header("host-only-test-secret", true).unwrap()),
                )
                .unwrap(),
            ]);
            let mut gateway = Gateway::new().unwrap();
            if let Some(authority) = upstream_ca {
                gateway.authority.client = client_trust(authority);
            }
            gateway.register("test-owner".into(), policy);
            let gateway = Arc::new(gateway);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy: Proxy = format!("http://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let handler = gateway.clone();
            let worker = tokio::spawn(async move {
                let (client, _) = listener.accept().await?;
                handler
                    .serve(client, "test-owner".into(), None, CancellationToken::new())
                    .await
            });
            Self {
                gateway,
                proxy,
                destination,
                header,
                worker,
            }
        }
        async fn tunnel(&self, tls: bool) -> BoxIo {
            let tunnel = outbound::connect(self.destination, Some(&self.proxy), None)
                .await
                .unwrap();
            if !tls {
                return tunnel;
            }
            let connector = tokio_rustls::TlsConnector::from(client_trust(&self.gateway.authority));
            let name = rustls::pki_types::ServerName::from(self.destination.ip());
            Box::new(connector.connect(name, tunnel).await.unwrap())
        }
    }
    impl Drop for Harness {
        fn drop(&mut self) {
            self.gateway.remove("test-owner");
            self.worker.abort();
        }
    }
    fn client_trust(authority: &Authority) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(authority.pem.as_bytes()).unwrap())
            .unwrap();
        Arc::new(
            ClientConfig::builder_with_provider(agenttomo_core::proxy::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }
    async fn headers(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() < 16384);
        }
        String::from_utf8(bytes).unwrap()
    }

    #[tokio::test]
    async fn gateway_injects_http_and_https_headers_and_streams_before_completion() {
        for tls in [false, true] {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = upstream.local_addr().unwrap();
            let authority = tls.then(|| Authority::new().unwrap());
            let harness = Harness::start(address, authority.as_ref()).await;
            let (sent, received) = oneshot::channel();
            let (release, released) = oneshot::channel();
            let server = tokio::spawn(async move {
                let (stream, _) = upstream.accept().await.unwrap();
                let mut stream: BoxIo = if let Some(authority) = authority {
                    Box::new(
                        tokio_rustls::TlsAcceptor::from(authority.server("127.0.0.1").unwrap())
                            .accept(stream)
                            .await
                            .unwrap(),
                    )
                } else {
                    Box::new(stream)
                };
                sent.send(headers(&mut stream).await).unwrap();
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 11\r\n\r\nfirst").await.unwrap();
                stream.flush().await.unwrap();
                let _ = released.await;
                stream.write_all(b"second").await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let mut client = harness.tunnel(tls).await;
            client.write_all(format!("GET /v1/responses HTTP/1.1\r\nHost: {address}\r\nAuthorization: {}\r\nConnection: close\r\n\r\n", harness.header).as_bytes()).await.unwrap();
            let sent = timeout(Duration::from_secs(3), received)
                .await
                .unwrap()
                .unwrap()
                .to_ascii_lowercase();
            assert!(sent.contains("authorization: bearer host-only-test-secret\r\n"));
            assert!(!sent.contains("agenttomo-credential-"));
            assert!(headers(&mut client).await.starts_with("HTTP/1.1 200"));
            let mut first = [0; 5];
            timeout(Duration::from_secs(3), client.read_exact(&mut first))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&first, b"first");
            release.send(()).unwrap();
            let mut second = [0; 6];
            client.read_exact(&mut second).await.unwrap();
            assert_eq!(&second, b"second");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn revoking_a_session_closes_its_active_response_stream() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let harness = Harness::start(address, None).await;
        let server = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            headers(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\nfirst")
                .await
                .unwrap();
            let mut byte = [0];
            let _ = stream.read(&mut byte).await;
        });
        let mut client = harness.tunnel(false).await;
        client
            .write_all(
                format!(
                    "GET /v1/responses HTTP/1.1\r\nHost: {address}\r\nAuthorization: {}\r\n\r\n",
                    harness.header
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        headers(&mut client).await;
        let mut first = [0; 5];
        client.read_exact(&mut first).await.unwrap();
        harness.gateway.remove("test-owner");
        let result = timeout(Duration::from_secs(3), client.read_u8())
            .await
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn websocket_upgrade_keeps_bidirectional_messages_and_upstream_authentication() {
        use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let harness = Harness::start(address, None).await;
        let server = tokio::spawn(async move {
            let (stream, _) = upstream.accept().await.unwrap();
            #[allow(clippy::result_large_err)]
            let callback = |request: &tungstenite::handshake::server::Request, response| {
                assert_eq!(
                    request.headers()["authorization"],
                    "Bearer host-only-test-secret"
                );
                Ok(response)
            };
            let mut websocket = tokio_tungstenite::accept_hdr_async(stream, callback)
                .await
                .unwrap();
            assert_eq!(
                websocket.next().await.unwrap().unwrap(),
                Message::Text("client-message".into())
            );
            websocket
                .send(Message::Text("server-message".into()))
                .await
                .unwrap();
        });
        let tunnel = harness.tunnel(false).await;
        let mut request = format!("ws://{address}/v1/responses")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("authorization", harness.header.parse().unwrap());
        let (mut websocket, _) = tokio_tungstenite::client_async(request, tunnel)
            .await
            .unwrap();
        websocket
            .send(Message::Text("client-message".into()))
            .await
            .unwrap();
        assert_eq!(
            timeout(Duration::from_secs(3), websocket.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            Message::Text("server-message".into())
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn unrelated_tcp_keeps_server_first_bytes_and_half_close() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = upstream.local_addr().unwrap();
        let mut harness = Harness::start("192.0.2.1:443".parse().unwrap(), None).await;
        let mut policy = Policy::new(Vec::new());
        policy.allow_configured(&[Scope::new(&format!("http://{address}"), &[]).unwrap()]);
        harness.gateway.register("test-owner".into(), policy);
        harness.destination = address;
        let server = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            stream.write_all(b"server-first").await.unwrap();
            let mut body = Vec::new();
            stream.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"client-data");
            stream.write_all(b"final-reply").await.unwrap();
        });
        let mut client = harness.tunnel(false).await;
        let mut greeting = [0; 12];
        timeout(Duration::from_secs(3), client.read_exact(&mut greeting))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&greeting, b"server-first");
        client.write_all(b"client-data").await.unwrap();
        client.shutdown().await.unwrap();
        let mut body = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"final-reply");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn credential_requests_cannot_use_header_echo_methods_or_unrelated_endpoints() {
        for (method, path) in [("TRACE", "/v1/responses"), ("POST", "/v1/debug/headers")] {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = upstream.local_addr().unwrap();
            let harness = Harness::start(address, None).await;
            let server = tokio::spawn(async move {
                let (mut stream, _) = upstream.accept().await.unwrap();
                let mut bytes = Vec::new();
                while let Ok(byte) = stream.read_u8().await {
                    bytes.push(byte);
                    if bytes.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if !bytes.is_empty() {
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        bytes.len()
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                    stream.write_all(&bytes).await.unwrap();
                }
            });
            let mut client = harness.tunnel(false).await;
            client.write_all(format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: {}\r\nConnection: close\r\n\r\n", harness.header).as_bytes()).await.unwrap();
            let mut response = String::new();
            timeout(Duration::from_secs(3), client.read_to_string(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert!(!response.contains("host-only-test-secret"));
            assert!(response.starts_with("HTTP/1.1 502"));
            timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn local_interface_enumeration_includes_loopback() {
        let ips = local_interface_ips().unwrap();
        assert!(
            ips.iter().any(|ip| ip.is_loopback()),
            "expected at least one loopback address, got {ips:?}"
        );
    }

    #[test]
    fn direct_routes_check_the_resolved_address_including_mapped_ipv4() {
        for ip in [
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "::1",
            "169.254.1.1",
            "10.0.0.1",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(!public_destination(ip.parse().unwrap()));
        }
    }

    #[tokio::test]
    async fn proxy_fallback_uses_only_the_next_distinct_verified_ip() {
        for status in ["502 Bad Gateway", "504 Gateway Timeout"] {
            let rejection = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            let (result, requests) = proxy_attempts(
                false,
                &["2001:db9::1", "2001:db9::1", "192.0.2.20"],
                &[
                    &rejection,
                    "HTTP/1.1 200 Connection Established\r\n\r\nhello",
                ],
            )
            .await;
            assert_eq!(
                requests,
                [
                    "CONNECT [2001:db9::1]:443 HTTP/1.1",
                    "CONNECT 192.0.2.20:443 HTTP/1.1"
                ]
            );
            let mut tunnel = result.unwrap();
            let mut data = [0; 5];
            tunnel.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"hello");
        }
    }

    async fn proxy_attempts(
        configured: bool,
        addresses: &[&str],
        replies: &[&str],
    ) -> (io::Result<BoxIo>, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy: Proxy = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let lookup = async {
            assert!(!configured, "configured hosts must go to the proxy by name");
            Ok(addresses
                .iter()
                .map(|ip| SocketAddr::new(ip.parse().unwrap(), 443)))
        };
        let mut requests = vec![];
        let server = async {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = headers(&mut stream).await;
                let reply = replies
                    .get(requests.len())
                    .expect("unexpected extra proxy attempt");
                requests.push(request.lines().next().unwrap().to_owned());
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        };
        let result = timeout(Duration::from_secs(2), async {
            tokio::select! {
                result = connect_resolving("origin.example", 443, Some(&proxy), configured, lookup) => result,
                () = server => unreachable!(),
            }
        }).await.unwrap();
        (result, requests)
    }

    #[tokio::test]
    async fn proxy_fallback_releases_the_stalled_second_tunnel_at_the_callers_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy: Proxy = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let server = async {
            let (mut first, _) = listener.accept().await.unwrap();
            assert!(
                headers(&mut first)
                    .await
                    .starts_with("CONNECT 192.0.2.10:443 ")
            );
            first
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            let (mut second, _) = listener.accept().await.unwrap();
            assert!(
                headers(&mut second)
                    .await
                    .starts_with("CONNECT 192.0.2.20:443 ")
            );
            // Neither socket may outlive its CONNECT attempt.
            for stream in [&mut first, &mut second] {
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            }
        };
        let lookup = async {
            Ok(["192.0.2.10:443", "192.0.2.20:443"]
                .into_iter()
                .map(|ip| ip.parse().unwrap()))
        };
        let attempt = connect_resolving("origin.example", 443, Some(&proxy), false, lookup);
        let (result, ()) = timeout(Duration::from_secs(2), async {
            tokio::join!(timeout(Duration::from_millis(300), attempt), server)
        })
        .await
        .expect("proxy sockets remained open");
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn proxy_fallback_is_bounded_and_never_retries_policy_or_ambiguous_errors() {
        let ips = ["192.0.2.10", "192.0.2.20", "192.0.2.30"];
        let gateway_error = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
        let (result, requests) = proxy_attempts(false, &ips, &[gateway_error, gateway_error]).await;
        assert!(result.is_err());
        assert_eq!(requests.len(), 2);
        let (result, requests) = proxy_attempts(
            false,
            &["192.0.2.10", "::ffff:192.0.2.10"],
            &[gateway_error],
        )
        .await;
        assert!(result.is_err());
        assert_eq!(requests.len(), 1);
        for rejection in [
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 502 Blocked\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nProxy-Status: corp; error=destination_ip_prohibited\r\n\r\n",
            "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nX-Squid-Error: ERR_ACCESS_DENIED\r\n\r\n",
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nProxy-Authenticate: Basic\r\n\r\n",
            "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 6\r\n\r\ndenied",
            "HTTP/1.1 502 Bad Gateway\r\n\r\n",
            "not an HTTP response",
            "",
        ] {
            let (result, requests) = proxy_attempts(false, &ips, &[rejection]).await;
            assert!(result.is_err(), "{rejection}");
            assert_eq!(requests, ["CONNECT 192.0.2.10:443 HTTP/1.1"]);
        }
        let (result, requests) = proxy_attempts(true, &ips, &[gateway_error]).await;
        assert!(result.is_err());
        assert_eq!(requests, ["CONNECT origin.example:443 HTTP/1.1"]);
    }

    #[tokio::test]
    async fn proxy_fallback_checks_every_address_before_sending_any_connect() {
        for restricted in [
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "fd00::10",
        ] {
            let (result, requests) =
                proxy_attempts(false, &["192.0.2.10", "192.0.2.20", restricted], &[]).await;
            assert!(result.is_err());
            assert!(requests.is_empty());
        }
    }

    #[tokio::test]
    async fn proxied_routes_reject_unconfigured_local_and_private_destinations() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy: Proxy = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        for destination in [
            "127.0.0.1:8080",
            "127.1:8080",
            "0177.0.0.1:8080",
            "2130706433:8080",
            "169.254.169.254:80",
            "10.0.0.1:443",
            "[::1]:8080",
            "[::ffff:127.0.0.1]:8080",
            "localhost:8080",
            "LOCALHOST.:8080",
            "localhost.localdomain:8080",
            "metadata.google.internal:80",
            "intranet:80",
        ] {
            let authority: HttpAuthority = destination.parse().unwrap();
            assert!(
                connect(&authority, Some(&proxy), false).await.is_err(),
                "{destination}"
            );
        }
        // A failed lookup must not delegate resolution to the proxy.
        let failed = async { Err::<std::iter::Empty<SocketAddr>, _>(io::Error::other("NXDOMAIN")) };
        assert!(
            connect_resolving("nonexistent.invalid", 443, Some(&proxy), false, failed)
                .await
                .is_err()
        );
        let accept = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = headers(&mut socket).await;
            assert!(request.starts_with("CONNECT 127.0.0.1:8080 HTTP/1.1\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
        });
        let authority: HttpAuthority = "127.0.0.1:8080".parse().unwrap();
        connect(&authority, Some(&proxy), true).await.unwrap();
        accept.await.unwrap();
    }
}
