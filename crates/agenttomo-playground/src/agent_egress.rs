//! Reach a configured host-loopback proxy from owned Docker sessions without host networking.
use agenttomo_core::proxy::outbound::Proxy;
use agenttomo_gateway::Gateway;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};
use tokio::{
    net::{TcpListener, TcpStream},
    process::Command,
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

const MAX_TOTAL_CONNECTIONS: usize = 256;
const MAX_CONNECTIONS_PER_OWNER: usize = 64;

struct OwnerSlot(Arc<Mutex<HashMap<String, usize>>>, String);
impl OwnerSlot {
    fn acquire(counts: &Arc<Mutex<HashMap<String, usize>>>, owner: String) -> Option<Self> {
        let mut map = counts.lock().unwrap();
        let n = map.entry(owner.clone()).or_insert(0);
        (*n < MAX_CONNECTIONS_PER_OWNER).then(|| {
            *n += 1;
            Self(counts.clone(), owner)
        })
    }
}
impl Drop for OwnerSlot {
    fn drop(&mut self) {
        let mut map = self.0.lock().unwrap();
        if let Some(n) = map.get_mut(&self.1) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.1);
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct Peers(Arc<Mutex<HashMap<String, HashSet<IpAddr>>>>);
impl Peers {
    pub async fn register(&self, container: &str) -> io::Result<()> {
        // docker start --attach and inspect are separate processes. Docker may
        // not have assigned an IP yet. The bootstrap writer bounds this wait.
        let ips = loop {
            let output = super::docker::execute(Command::new("docker").args([
                "inspect",
                "--format",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                container,
            ]))
            .await?;
            if !output.status.success() {
                return Err(io::Error::other("cannot inspect the owned sandbox network"));
            }
            let ips: HashSet<IpAddr> = String::from_utf8_lossy(&output.stdout)
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<HashSet<IpAddr>, _>>()
                .map_err(io::Error::other)?;
            if !ips.is_empty() {
                break ips;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        let mut owners = self.0.lock().unwrap();
        // Docker can release an address on an unexpected stop, before host cleanup runs.
        for previous in owners.values_mut() {
            previous.retain(|ip| !ips.contains(ip));
        }
        owners.insert(container.to_owned(), ips);
        Ok(())
    }
    pub fn remove(&self, container: &str) {
        self.0.lock().unwrap().remove(container);
    }
    fn owner(&self, ip: IpAddr) -> Option<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|(_, peers)| peers.contains(&ip))
            .map(|(owner, _)| owner.clone())
    }
}

pub async fn configure(
    proxy: Option<Proxy>,
    peers: Peers,
    shutdown: CancellationToken,
    gateway: Option<Arc<Gateway>>,
) -> io::Result<Option<Proxy>> {
    if let Some(gateway) = gateway {
        let listener = TcpListener::bind(SocketAddr::new(bridge_gateway().await?, 0)).await?;
        let address = listener.local_addr()?;
        tokio::spawn(credential_relay(
            listener,
            proxy,
            peers,
            gateway,
            shutdown.child_token(),
        ));
        return Ok(Some(
            format!("http://{address}")
                .parse()
                .map_err(io::Error::other)?,
        ));
    }
    let Some(proxy) = proxy else { return Ok(None) };
    let host = proxy.host();
    let loopback = host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if !loopback {
        return Ok(Some(proxy));
    }
    let targets: Vec<_> = tokio::net::lookup_host((host, proxy.port()))
        .await?
        .filter(|addr| addr.ip().is_loopback())
        .collect();
    if targets.is_empty() {
        return Err(io::Error::other(
            "loopback upstream has no loopback address",
        ));
    }
    let targets: Arc<[SocketAddr]> = targets.into();
    let listener = TcpListener::bind(SocketAddr::new(bridge_gateway().await?, 0)).await?;
    let address = listener.local_addr()?;
    tokio::spawn(relay(listener, targets, peers, shutdown.child_token()));
    Ok(Some(
        format!("http://{address}")
            .parse()
            .map_err(io::Error::other)?,
    ))
}

async fn credential_relay(
    listener: TcpListener,
    proxy: Option<Proxy>,
    peers: Peers,
    gateway: Arc<Gateway>,
    shutdown: CancellationToken,
) {
    let mut connections = JoinSet::new();
    let owner_counts: Arc<Mutex<HashMap<String, usize>>> = Default::default();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = agenttomo_box::network::socket::accept(&listener), if connections.len() < MAX_TOTAL_CONNECTIONS => {
                let Ok((client, source)) = accepted else { break };
                let Some(owner) = peers.owner(source.ip()) else { continue };
                let Some(slot) = OwnerSlot::acquire(&owner_counts, owner.clone()) else { continue };
                let gateway = gateway.clone();
                let proxy = proxy.clone();
                let token = shutdown.child_token();
                connections.spawn(async move {
                    let _slot = slot;
                    gateway.serve(client, owner, proxy, token).await;
                });
            },
            _ = connections.join_next(), if !connections.is_empty() => {},
        }
    }
}

async fn bridge_gateway() -> io::Result<IpAddr> {
    let output = super::docker::execute(Command::new("docker").args([
        "network",
        "inspect",
        "bridge",
        "--format",
        "{{(index .IPAM.Config 0).Gateway}}",
    ]))
    .await?;
    if !output.status.success() {
        return Err(io::Error::other(
            "cannot find Docker bridge gateway for the host proxy",
        ));
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .map_err(io::Error::other)
}

async fn relay(
    listener: TcpListener,
    targets: Arc<[SocketAddr]>,
    peers: Peers,
    shutdown: CancellationToken,
) {
    let mut connections = JoinSet::new();
    let owner_counts: Arc<Mutex<HashMap<String, usize>>> = Default::default();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = agenttomo_box::network::socket::accept(&listener), if connections.len() < MAX_TOTAL_CONNECTIONS => {
                let Ok((mut client, source)) = accepted else { break };
                let Some(owner) = peers.owner(source.ip()) else { continue };
                let Some(slot) = OwnerSlot::acquire(&owner_counts, owner) else { continue };
                let targets = targets.clone();
                connections.spawn(async move {
                    let _slot = slot;
                    if let Ok(Ok(mut upstream)) = tokio::time::timeout(std::time::Duration::from_secs(15), TcpStream::connect(&targets[..])).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                });
            },
            _ = connections.join_next(), if !connections.is_empty() => {},
        }
    }
}
