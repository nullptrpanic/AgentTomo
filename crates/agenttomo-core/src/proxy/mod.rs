//! Cross-platform HTTP/1.1 framing, ephemeral TLS authority, and upstream CONNECT transport.
//!
//! Shared by `agenttomo-gateway`, `agenttomo-box`, and future HTTP access engines
//! without pulling in Linux-only sandbox or web-server dependencies.

pub mod outbound;
pub mod tls;
pub mod transport;

use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;

pub trait Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Stream for T {}
pub type BoxIo = Box<dyn Stream>;

pub type HttpBody = UnsyncBoxBody<Bytes, hyper::Error>;
