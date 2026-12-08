//! Independent protocol services; lifecycle coordination belongs to execution.
pub mod http;
mod replay;
pub(crate) mod tcp;
pub(crate) mod udp;

pub use agenttomo_core::proxy::{BoxIo, HttpBody, Stream, outbound, tls};
