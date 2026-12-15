//! Reach a configured host-loopback proxy from owned Docker sessions without host networking.
use agenttomo_core::proxy::outbound::Proxy;
use agenttomo_gateway::Gateway;
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};
#[cfg(target_os = "linux")]
use tokio::process::Command;
use tokio::{
    net::{TcpListener, TcpStream},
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
    #[cfg(target_os = "linux")]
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

#[derive(Clone)]
enum Upstream {
    Credentials(Arc<Gateway>, Option<Proxy>),
    Loopback(Arc<[SocketAddr]>),
}

impl Upstream {
    async fn forward(
        self,
        mut client: TcpStream,
        owner: String,
        stop: CancellationToken,
    ) -> io::Result<()> {
        match self {
            Self::Credentials(gateway, proxy) => gateway.serve(client, owner, proxy, stop).await,
            Self::Loopback(targets) => {
                let mut upstream = tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    TcpStream::connect(&targets[..]),
                )
                .await??;
                tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
                Ok(())
            }
        }
    }
}

pub struct Relay {
    listener: TcpListener,
    upstream: Upstream,
    peers: Peers,
}

#[cfg(target_os = "linux")]
impl Relay {
    pub async fn run(self, shutdown: CancellationToken) -> io::Result<()> {
        relay(
            async || agenttomo_box::network::socket::accept(&self.listener).await,
            |client, owner, stop| self.upstream.clone().forward(client, owner, stop),
            self.peers,
            shutdown,
        )
        .await
        .map(|_| ())
    }
}

#[cfg(target_os = "linux")]
pub async fn configure(
    proxy: Option<Proxy>,
    peers: Peers,
    gateway: Option<Arc<Gateway>>,
) -> io::Result<(Option<Proxy>, Option<Relay>)> {
    let upstream = if let Some(gateway) = gateway {
        Upstream::Credentials(gateway, proxy)
    } else {
        let Some(proxy) = proxy else {
            return Ok((None, None));
        };
        let host = proxy.host();
        let loopback = host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !loopback {
            return Ok((Some(proxy), None));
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
        Upstream::Loopback(targets.into())
    };
    let listener = TcpListener::bind(SocketAddr::new(bridge_gateway().await?, 0)).await?;
    let address = listener.local_addr()?;
    let proxy = format!("http://{address}")
        .parse()
        .map_err(io::Error::other)?;
    Ok((
        Some(proxy),
        Some(Relay {
            listener,
            upstream,
            peers,
        }),
    ))
}

#[cfg(target_os = "linux")]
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

async fn relay<C, F>(
    mut accept: impl AsyncFnMut() -> io::Result<(C, SocketAddr)>,
    mut forward: impl FnMut(C, String, CancellationToken) -> F,
    peers: Peers,
    shutdown: CancellationToken,
) -> io::Result<HashMap<io::ErrorKind, u64>>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let mut connections = JoinSet::<io::Result<()>>::new();
    let owner_counts = Default::default();
    let mut failures = HashMap::<io::ErrorKind, u64>::new();
    let result = loop {
        tokio::select! {
            biased;
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                let kind = match result {
                    Ok(Ok(())) => continue,
                    Ok(Err(error)) => error.kind(),
                    Err(_) => io::ErrorKind::Other,
                };
                let count = failures.entry(kind).or_default();
                *count = count.saturating_add(1);
                // Limit repeated reports and never log a destination, header or raw error.
                if count.is_power_of_two() {
                    eprintln!("agenttomo-playground: proxy forwarding failed ({kind:?}, count {count})");
                }
            }
            _ = shutdown.cancelled() => break Ok(failures),
            accepted = accept(), if connections.len() < MAX_TOTAL_CONNECTIONS => {
                let (client, source) = match accepted {
                    Ok(pair) => pair,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => break Err(io::Error::new(error.kind(),
                        format!("proxy listener stopped ({:?})", error.kind()))),
                };
                let Some(owner) = peers.owner(source.ip()) else { continue };
                let Some(slot) = OwnerSlot::acquire(&owner_counts, owner.clone()) else { continue };
                let task = forward(client, owner, shutdown.child_token());
                connections.spawn(async move {
                    let _slot = slot;
                    task.await
                });
            },
        }
    };
    connections.shutdown().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn terminal_accept_failure_reaches_the_server_without_private_details() {
        let result = relay(
            async || {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "private endpoint",
                ))
            },
            |_: (), _, _| async { Ok(()) },
            Peers::default(),
            CancellationToken::new(),
        )
        .await;
        let error = result.expect_err("terminal listener failure was swallowed");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(!error.to_string().contains("private"));
    }

    #[tokio::test]
    async fn interrupted_accept_recovers_and_counts_forwarding_failures() {
        use tokio::io::{AsyncWriteExt, duplex};
        let address: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let peers = Peers::default();
        peers
            .0
            .lock()
            .unwrap()
            .insert("owner".into(), HashSet::from([address.ip()]));
        let shutdown = CancellationToken::new();
        let (tx, mut incoming) = tokio::sync::mpsc::channel(2);
        let (client, peer) = duplex(8);
        drop(peer);
        tx.send(Err(io::Error::from(io::ErrorKind::Interrupted)))
            .await
            .unwrap();
        tx.send(Ok((client, address))).await.unwrap();
        let stop = shutdown.clone();
        let run = relay(
            async || incoming.recv().await.unwrap(),
            move |mut stream, _, _| {
                let stop = stop.clone();
                async move {
                    let result = stream.write_all(b"data").await;
                    stop.cancel();
                    result
                }
            },
            peers,
            shutdown,
        );
        let result = tokio::time::timeout(std::time::Duration::from_secs(1), run)
            .await
            .unwrap();
        assert_eq!(result.unwrap().get(&io::ErrorKind::BrokenPipe), Some(&1));
    }
}
