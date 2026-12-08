//! Generic child-owned loopback socket verification and raw HTTP/1.1 streaming client.
//!
//! Contains no agent-framework routes, JSON schemas, or SSE parsers.

use agenttomo_core::workspace::WorkspaceEvent;
use axum::{
    body::Bytes,
    http::{Method, Request, header},
};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_util::task::AbortOnDropHandle;

const CHUNK_SIZE: usize = 8192;
const MAX_WAIT_MS: u64 = 30_000;

/// Verify via `/proc/net/tcp` and `/proc/<pid>/fd` that `pid` owns the `LISTEN`
/// socket on `127.0.0.1:<port>`. Prevents leaking prompts to a reused port.
pub(super) async fn owns_listening_socket(pid: u32, port: u16) -> io::Result<bool> {
    let loopback = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let endpoint = format!("{loopback:08X}:{port:04X}");
    let tcp = tokio::fs::read_to_string("/proc/net/tcp").await?;
    let inode = tcp.lines().find_map(|line| {
        let mut fields = line.split_whitespace().skip(1);
        let local = fields.next()?;
        let state = fields.nth(1)?;
        let inode = fields.nth(5)?;
        (local == endpoint && state == "0A").then_some(inode)
    });
    let Some(inode) = inode else {
        return Ok(false);
    };
    let socket = format!("socket:[{inode}]");
    let mut fds = match tokio::fs::read_dir(format!("/proc/{pid}/fd")).await {
        Ok(fds) => fds,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    while let Some(fd) = fds.next_entry().await? {
        if tokio::fs::read_link(fd.path())
            .await
            .is_ok_and(|path| path == Path::new(&socket))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn wait_listening(pid: u32, port: u16, timeout_ms: u64) -> io::Result<()> {
    let limit = Duration::from_millis(timeout_ms.clamp(100, MAX_WAIT_MS));
    timeout(limit, async {
        while !owns_listening_socket(pid, port).await? {
            sleep(Duration::from_millis(50)).await;
        }
        Ok::<_, io::Error>(())
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "child process did not open its loopback listening socket",
        )
    })?
}

pub(super) struct HttpRequest<'a> {
    pub address: SocketAddr,
    pub pid: u32,
    pub method: &'a str,
    pub path: &'a str,
    pub headers: &'a [(String, String)],
    pub body: Vec<u8>,
    pub request_id: u64,
}

pub(super) async fn http_request(
    req: HttpRequest<'_>,
    events: &mpsc::Sender<WorkspaceEvent>,
) -> io::Result<()> {
    let HttpRequest {
        address,
        pid,
        method,
        path,
        headers,
        body,
        request_id,
    } = req;
    let method = Method::from_bytes(method.as_bytes()).map_err(io::Error::other)?;
    for (name, _) in headers {
        if matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "host" | "connection" | "content-length" | "transfer-encoding"
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "loopback request cannot override transport headers",
            ));
        }
    }
    let socket = timeout(Duration::from_secs(10), TcpStream::connect(address)).await??;
    // Verify socket ownership after connecting and before writing any request bytes.
    if !owns_listening_socket(pid, address.port()).await? {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "child process no longer owns its listening socket",
        ));
    }
    let (mut tx, connection) = http1::handshake(TokioIo::new(socket))
        .await
        .map_err(io::Error::other)?;
    let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, address.to_string())
        .header(header::CONNECTION, "close");
    for (name, value) in headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(io::Error::other)?;
    let response = timeout(Duration::from_secs(120), tx.send_request(request))
        .await?
        .map_err(io::Error::other)?;
    let status = response.status().as_u16();
    let response_headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_owned(), v.to_owned()))
        })
        .collect();
    events
        .send(WorkspaceEvent::LoopbackHttpHead {
            request_id,
            status,
            headers: response_headers,
        })
        .await
        .map_err(io::Error::other)?;
    let mut incoming = response.into_body();
    while let Some(frame) = timeout(Duration::from_secs(120), incoming.frame()).await? {
        if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
            for chunk in data.chunks(CHUNK_SIZE) {
                events
                    .send(WorkspaceEvent::LoopbackHttpChunk {
                        request_id,
                        bytes: chunk.to_vec(),
                    })
                    .await
                    .map_err(io::Error::other)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_reused_port_cannot_receive_a_loopback_request_after_the_child_exits() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let other_service = tokio::spawn(async move {
            let Ok(accepted) =
                tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
            else {
                return 0;
            };
            let (mut socket, _) = accepted.unwrap();
            let mut bytes = [0; 1024];
            let count = socket.read(&mut bytes).await.unwrap();
            if count > 0 {
                socket
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
            count
        });
        let (tx, _rx) = mpsc::channel(8);
        let result = http_request(
            HttpRequest {
                address: addr,
                pid: u32::MAX,
                method: "POST",
                path: "/test",
                headers: &[("content-type".into(), "application/json".into())],
                body: b"private follow-up".to_vec(),
                request_id: 1,
            },
            &tx,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(other_service.await.unwrap(), 0);
    }

    #[tokio::test]
    async fn loopback_request_rejects_reserved_transport_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _accept = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let (tx, _rx) = mpsc::channel(8);
        let result = http_request(
            HttpRequest {
                address: addr,
                pid: std::process::id(),
                method: "POST",
                path: "/test",
                headers: &[("Host".into(), "evil.example".into())],
                body: Vec::new(),
                request_id: 2,
            },
            &tx,
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
