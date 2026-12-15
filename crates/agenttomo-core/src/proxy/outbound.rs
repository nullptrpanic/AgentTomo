//! Establish upstream transport before protocol inspection. CONNECT belongs to
//! the proxy layer, so its headers never enter the application's traffic/evidence.
use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    str::FromStr,
    time::Duration,
};

use bytes::Bytes;
use http::{Request, StatusCode, Uri};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::TcpStream;
use tokio_util::task::AbortOnDropHandle;

use super::BoxIo;

/// Proxy environment variable names cleared inside sandboxes (when box owns the
/// upstream proxy) and blocked in credential bindings to prevent conflicting or
/// spoofed application-level proxy settings.
pub const ENVIRONMENT_NAMES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

pub fn parse_ip_literal(host: &str) -> Option<IpAddr> {
    let host = host.trim_matches(['[', ']']).trim_end_matches('.');
    host.parse::<IpAddr>()
        .ok()
        .or_else(|| parse_ipv4_literal(host).map(IpAddr::V4))
}

fn parse_ipv4_literal(host: &str) -> Option<Ipv4Addr> {
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    let mut parts = [0u32; 4];
    let mut count = 0;
    for part in host.split('.') {
        if count == 4 {
            return None;
        }
        parts[count] = parse_ipv4_part(part)?;
        count += 1;
    }
    let addr = match count {
        1 => parts[0],
        2 if parts[0] <= 0xff && parts[1] <= 0x00ff_ffff => (parts[0] << 24) | parts[1],
        3 if parts[0] <= 0xff && parts[1] <= 0xff && parts[2] <= 0x0000_ffff => {
            (parts[0] << 24) | (parts[1] << 16) | parts[2]
        }
        4 if parts.iter().all(|&part| part <= 0xff) => {
            (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr))
}

fn parse_ipv4_part(part: &str) -> Option<u32> {
    if part.is_empty() {
        return None;
    }
    if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        return u32::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
            return None;
        }
        return u32::from_str_radix(part, 8).ok();
    }
    if !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    part.parse::<u32>().ok()
}

pub fn is_local_hostname(hostname: &str) -> bool {
    let host = hostname
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    host.is_empty()
        || host == "localhost"
        || host == "localhost.localdomain"
        || host == "ip6-localhost"
        || host == "ip6-loopback"
        || host.ends_with(".localhost")
        || host.ends_with(".localhost.localdomain")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.contains('%')
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Proxy(Uri);

impl FromStr for Proxy {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let uri: Uri = value.parse().map_err(|_| "invalid upstream proxy URL")?;
        if uri.scheme_str() != Some("http") || uri.host().is_none() {
            return Err("--proxy requires an HTTP CONNECT proxy: http://host:port".into());
        }
        if uri
            .authority()
            .is_some_and(|value| value.as_str().contains('@'))
        {
            return Err(
                "proxy authentication is not supported; use an unauthenticated HTTP CONNECT endpoint"
                    .into(),
            );
        }
        if !matches!(uri.path(), "" | "/")
            || uri.query().is_some()
            || uri.port_u16() == Some(0)
            || uri
                .authority()
                .is_some_and(|a| a.port_u16().is_none() && a.as_str().len() != a.host().len())
        {
            return Err("proxy URL must contain only http://host[:port]".into());
        }
        Ok(Self(uri))
    }
}
impl TryFrom<String> for Proxy {
    type Error = String;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}
impl From<Proxy> for String {
    fn from(value: Proxy) -> Self {
        value.to_string()
    }
}
impl fmt::Display for Proxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}
impl Proxy {
    pub fn host(&self) -> &str {
        self.0.host().unwrap().trim_matches(['[', ']'])
    }
    pub fn port(&self) -> u16 {
        self.0.port_u16().unwrap_or(80)
    }
}

fn format_authority(host: &str, port: u16) -> io::Result<(String, String)> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || port == 0
        || !trimmed.is_ascii()
        || trimmed.bytes().any(|b| {
            b.is_ascii_whitespace()
                || b.is_ascii_control()
                || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#')
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid upstream host or port",
        ));
    }
    let (raw, is_bracketed) =
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            (inner, true)
        } else if trimmed.contains('[') || trimmed.contains(']') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "malformed bracketed upstream host",
            ));
        } else {
            (trimmed, false)
        };
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid upstream host or port",
        ));
    }
    let authority = if is_bracketed || raw.contains(':') {
        let ip: std::net::Ipv6Addr = raw.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 upstream host")
        })?;
        format!("[{ip}]:{port}")
    } else {
        format!("{raw}:{port}")
    };
    Ok((raw.to_owned(), authority))
}

const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

fn configure_outbound_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    let _ = SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

// Only a plain, bodyless gateway failure is eligible. Extra headers or a custom
// reason can signal a policy decision. Never parse or expose the rejection body.
fn plain_gateway_failure(response: &http::Response<hyper::body::Incoming>) -> bool {
    matches!(
        response.status(),
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT
    ) && response
        .extensions()
        .get::<hyper::ext::ReasonPhrase>()
        .is_none()
        && response
            .headers()
            .get("content-length")
            .is_some_and(|len| len == "0")
        && response.headers().keys().all(|name| {
            matches!(
                name.as_str(),
                "content-length" | "connection" | "date" | "server" | "via"
            )
        })
}

/// CONNECT to a verified IP, with at most one distinct, pre-verified alternative.
/// The caller's deadline covers both attempts. The proxy endpoint stays pinned too.
pub async fn connect_pinned(
    proxy: &Proxy,
    destination: SocketAddr,
    alternate: Option<IpAddr>,
) -> io::Result<BoxIo> {
    let next = alternate.map(|ip| SocketAddr::new(ip, destination.port()));
    connect_via_proxy(proxy, destination.to_string(), next).await
}

async fn connect_via_proxy(
    proxy: &Proxy,
    mut authority: String,
    alternate: Option<SocketAddr>,
) -> io::Result<BoxIo> {
    let mut stream = TcpStream::connect((proxy.host(), proxy.port()))
        .await
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot reach upstream proxy: {error}"),
            )
        })?;
    let mut retry = alternate.and_then(|next| stream.peer_addr().ok().map(|peer| (next, peer)));
    loop {
        configure_outbound_socket(&stream);
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(16384)
            .handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        // Dropping a timed-out connect must also drop its connection driver/socket.
        let driver = AbortOnDropHandle::new(tokio::spawn(connection.with_upgrades()));
        let request = Request::builder()
            .method("CONNECT")
            .uri(&authority)
            .header("host", authority)
            .body(Empty::new())
            .map_err(io::Error::other)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| io::Error::other(format!("upstream proxy CONNECT failed: {error}")))?;
        if !response.status().is_success() {
            if let Some((next, peer)) = retry.take()
                && plain_gateway_failure(&response)
            {
                drop(driver);
                authority = next.to_string();
                stream = TcpStream::connect(peer).await?;
                continue;
            }
            return Err(io::Error::other(format!(
                "upstream proxy CONNECT rejected: {}",
                response.status()
            )));
        }
        // Hyper's upgrade preserves bytes read after the response headers, which
        // matters for server-first protocols. Never discard them by taking the FD.
        let tunnel = hyper::upgrade::on(response)
            .await
            .map_err(io::Error::other)?;
        return Ok(Box::new(TokioIo::new(tunnel)));
    }
}

/// Connect to an upstream `(host, port)` either directly or through an explicit
/// HTTP CONNECT proxy (without requiring local DNS resolution when proxied).
pub async fn connect_host(host: &str, port: u16, proxy: Option<&Proxy>) -> io::Result<BoxIo> {
    let (raw_host, authority) = format_authority(host, port)?;
    if let Some(proxy) = proxy {
        return connect_via_proxy(proxy, authority, None).await;
    }
    let stream = TcpStream::connect((raw_host.as_str(), port)).await?;
    configure_outbound_socket(&stream);
    Ok(Box::new(stream))
}

pub async fn connect(
    destination: SocketAddr,
    proxy: Option<&Proxy>,
    domain: Option<&str>,
) -> io::Result<BoxIo> {
    let Some(proxy) = proxy else {
        let stream = TcpStream::connect(destination).await?;
        configure_outbound_socket(&stream);
        return Ok(Box::new(stream));
    };
    let authority = match domain {
        Some(host) => format_authority(host, destination.port())?.1,
        None => destination.to_string(),
    };
    connect_via_proxy(proxy, authority, None).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        time::{Duration, timeout},
    };

    #[test]
    fn configuration_rejects_unsupported_or_ambiguous_endpoints() {
        for url in [
            "socks5://localhost:1080",
            "https://localhost:8118",
            "localhost:8118",
            "http://user:secret@localhost",
            "http://localhost/path",
            "http://localhost?key=secret",
            "http://localhost:0",
        ] {
            assert!(url.parse::<Proxy>().is_err(), "{url}");
        }
        let proxy: Proxy = "http://[::1]:8118".parse().unwrap();
        assert_eq!(proxy.host(), "::1");
        assert_eq!(proxy.port(), 8118);
    }

    #[tokio::test]
    async fn tunnel_preserves_server_first_bytes_ipv6_authority_and_half_close() {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy: Proxy = format!("http://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                let mut line = String::new();
                socket.read_line(&mut line).await.unwrap();
                assert_eq!(line, "CONNECT [2001:db8::1]:25 HTTP/1.1\r\n");
                loop {
                    line.clear();
                    socket.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                }
                socket
                    .write_all(b"HTTP/1.1 200 OK\r\n\r\nserver-first")
                    .await
                    .unwrap();
                let mut input = Vec::new();
                socket.read_to_end(&mut input).await.unwrap();
                assert_eq!(input, b"client-data");
                socket.write_all(b"after-half-close").await.unwrap();
                socket.shutdown().await.unwrap();
            });
            let mut tunnel = connect("[2001:db8::1]:25".parse().unwrap(), Some(&proxy), None)
                .await
                .unwrap();
            let mut first = [0; 12];
            tunnel.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"server-first");
            tunnel.write_all(b"client-data").await.unwrap();
            tunnel.shutdown().await.unwrap();
            let mut tail = Vec::new();
            tunnel.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"after-half-close");
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rejection_does_not_connect_directly_or_leak_the_proxy_response() {
        timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy: Proxy = format!("http://{}", listener.local_addr().unwrap())
                .parse()
                .unwrap();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut socket = BufReader::new(socket);
                loop {
                    let mut line = String::new();
                    assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                socket
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 6\r\n\r\nsecret",
                    )
                    .await
                    .unwrap();
            });
            let error = connect(origin.local_addr().unwrap(), Some(&proxy), None)
                .await
                .err()
                .unwrap();
            assert!(error.to_string().contains("407"));
            assert!(!error.to_string().contains("secret"));
            assert!(timeout(Duration::from_millis(100), origin.accept()).await.is_err());
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn connect_host_validates_hosts_and_brackets_ipv6_for_connect() {
        for bad in [
            "",
            "evil@host",
            "host/path",
            "host\r\nX-Inject: 1",
            "not:ipv6:host",
            "[example.com]",
            "[::1",
        ] {
            assert!(connect_host(bad, 443, None).await.is_err(), "{bad}");
        }
        assert!(connect_host("example.com", 0, None).await.is_err());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy: Proxy = format!("http://{}", listener.local_addr().unwrap())
            .parse()
            .unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut request_line = String::new();
            reader.read_line(&mut request_line).await.unwrap();
            assert_eq!(request_line, "CONNECT [2001:db8::1]:443 HTTP/1.1\r\n");
            let mut saw_host = false;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                if line.eq_ignore_ascii_case("host: [2001:db8::1]:443\r\n") {
                    saw_host = true;
                }
                if line == "\r\n" {
                    break;
                }
            }
            assert!(saw_host);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nPING")
                .await
                .unwrap();
        });
        let mut tunnel = connect_host("2001:db8::1", 443, Some(&proxy))
            .await
            .unwrap();
        let mut buf = [0u8; 4];
        tunnel.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"PING");
        proxy_task.await.unwrap();
    }
}
