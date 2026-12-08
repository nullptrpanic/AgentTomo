//! Namespace transport plumbing. Collection and forwarding policy live elsewhere.
pub(crate) mod address;
pub(crate) mod association;
pub(crate) mod namespace;
pub(crate) mod packet;
pub mod socket;

pub(crate) struct Endpoints {
    pub tcp: Vec<std::net::TcpListener>,
    pub udp: Vec<(std::net::UdpSocket, std::os::fd::OwnedFd)>,
}
