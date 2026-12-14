//! UDP and TCP listener for the stub on one caller-given address, with
//! request size limits, a cap on concurrent work, a per-client rate limit
//! and graceful shutdown.

mod rate;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

pub use self::rate::RateLimit;
use self::rate::RateLimiter;
use crate::resolver::{Resolver, Transport};
use crate::stats::Counters;

/// Listener limits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ServerConfig {
    /// Largest UDP request accepted, bytes; larger datagrams are dropped.
    pub max_udp_request: usize,
    /// Largest TCP request accepted, bytes; a larger length prefix closes
    /// the connection.
    pub max_tcp_request: u16,
    /// UDP requests being resolved at once; more are dropped.
    pub max_inflight_udp: usize,
    /// Open TCP connections; more are closed on accept.
    pub max_tcp_connections: usize,
    /// A TCP connection with no complete request for this long is closed.
    pub tcp_idle_timeout: Duration,
    /// Per-client rate limit; `None` disables it.
    pub rate_limit: Option<RateLimit>,
    /// How long shutdown waits for queries in progress.
    pub shutdown_grace: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_udp_request: 4096,
            max_tcp_request: 4096,
            max_inflight_udp: 1024,
            max_tcp_connections: 128,
            tcp_idle_timeout: Duration::from_secs(10),
            rate_limit: Some(RateLimit::default()),
            shutdown_grace: Duration::from_secs(3),
        }
    }
}

/// Why the server could not start.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// The UDP or TCP socket could not be bound.
    #[error("cannot bind DNS {transport} socket on {addr}")]
    Bind {
        /// `"UDP"` or `"TCP"`.
        transport: &'static str,
        /// Requested address.
        addr: SocketAddr,
        /// Cause.
        #[source]
        source: io::Error,
    },
}

/// Attempts at finding a port free for both UDP and TCP when the caller
/// asks for port 0.
const EPHEMERAL_BIND_ATTEMPTS: usize = 16;

/// A running stub listener. Dropping it without [`Server::shutdown`] stops
/// accepting immediately and aborts queries in progress.
#[derive(Debug)]
pub struct Server {
    local_addr: SocketAddr,
    shutdown: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

/// State every listener task shares.
#[derive(Debug)]
struct Shared {
    resolver: Arc<Resolver>,
    config: ServerConfig,
    limiter: Option<RateLimiter>,
}

impl Shared {
    fn allowed(&self, peer: SocketAddr) -> bool {
        let allowed = self
            .limiter
            .as_ref()
            .is_none_or(|limiter| limiter.allow(peer.ip(), std::time::Instant::now()));
        if !allowed {
            Counters::bump(&self.resolver.counters().rate_limited);
        }
        allowed
    }
}

impl Server {
    /// Binds UDP and TCP on `addr` and starts serving `resolver`. With port
    /// 0 both sockets get the same OS-chosen port.
    ///
    /// # Errors
    ///
    /// [`ServerError::Bind`] when either socket cannot be bound.
    pub async fn bind(
        addr: SocketAddr,
        resolver: Arc<Resolver>,
        config: ServerConfig,
    ) -> Result<Self, ServerError> {
        let (udp, tcp) = bind_pair(addr).await?;
        let local_addr = udp.local_addr().map_err(|source| ServerError::Bind {
            transport: "UDP",
            addr,
            source,
        })?;
        let shared = Arc::new(Shared {
            resolver,
            config,
            limiter: config.rate_limit.map(RateLimiter::new),
        });
        let (shutdown, signal) = watch::channel(false);
        let mut tasks = JoinSet::new();
        tasks.spawn(serve_udp(
            Arc::new(udp),
            Arc::clone(&shared),
            signal.clone(),
        ));
        tasks.spawn(serve_tcp(tcp, shared, signal));
        tracing::info!(%local_addr, "DNS stub listening");
        Ok(Self {
            local_addr,
            shutdown,
            tasks,
        })
    }

    /// Address the stub listens on (UDP and TCP).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting, lets queries in progress finish within the
    /// configured grace period and closes the sockets.
    pub async fn shutdown(mut self) {
        self.shutdown.send_replace(true);
        while let Some(result) = self.tasks.join_next().await {
            if let Err(error) = result {
                tracing::warn!(%error, "DNS listener task failed");
            }
        }
        tracing::info!(local_addr = %self.local_addr, "DNS stub stopped");
    }
}

async fn bind_pair(addr: SocketAddr) -> Result<(UdpSocket, TcpListener), ServerError> {
    let attempts = if addr.port() == 0 {
        EPHEMERAL_BIND_ATTEMPTS
    } else {
        1
    };
    let mut last_error = None;
    for _ in 0..attempts {
        let udp = UdpSocket::bind(addr)
            .await
            .map_err(|source| ServerError::Bind {
                transport: "UDP",
                addr,
                source,
            })?;
        let bound = udp.local_addr().map_err(|source| ServerError::Bind {
            transport: "UDP",
            addr,
            source,
        })?;
        match TcpListener::bind(bound).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(source) => {
                last_error = Some(ServerError::Bind {
                    transport: "TCP",
                    addr: bound,
                    source,
                });
            }
        }
    }
    Err(last_error.unwrap_or_else(|| ServerError::Bind {
        transport: "TCP",
        addr,
        source: io::Error::from(io::ErrorKind::AddrInUse),
    }))
}

/// Waits for the tasks, aborting whatever outlives `grace`.
async fn drain(mut tasks: JoinSet<()>, grace: Duration) {
    let finished = timeout(grace, async { while tasks.join_next().await.is_some() {} }).await;
    if finished.is_err() {
        tracing::debug!(
            remaining = tasks.len(),
            "aborting DNS queries after the grace period"
        );
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) {
    let inflight = Arc::new(Semaphore::new(shared.config.max_inflight_udp));
    let mut tasks = JoinSet::new();
    // One spare byte tells an oversized datagram from one of exactly the
    // maximum size.
    let mut buffer = vec![0u8; shared.config.max_udp_request + 1];
    let counters = shared.resolver.counters();
    loop {
        // Both branches are cancellation safe: `changed` and `recv_from`
        // lose nothing when the other one completes first.
        tokio::select! {
            _ = shutdown.changed() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            received = socket.recv_from(&mut buffer) => {
                let (len, peer) = match received {
                    Ok(received) => received,
                    Err(error) => {
                        // E.g. ICMP port unreachable surfacing on Windows.
                        tracing::debug!(%error, "UDP receive failed");
                        continue;
                    }
                };
                let Some(request) = buffer.get(..len).filter(|_| len <= shared.config.max_udp_request) else {
                    Counters::bump(&counters.dropped);
                    continue;
                };
                if !shared.allowed(peer) {
                    continue;
                }
                let Ok(permit) = Arc::clone(&inflight).try_acquire_owned() else {
                    Counters::bump(&counters.dropped);
                    continue;
                };
                let request = request.to_vec();
                let socket = Arc::clone(&socket);
                let shared = Arc::clone(&shared);
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Some(response) = shared.resolver.handle(&request, Transport::Udp).await
                        && let Err(error) = socket.send_to(&response, peer).await
                    {
                        tracing::debug!(%error, "UDP send failed");
                    }
                });
            }
        }
    }
    drain(tasks, shared.config.shutdown_grace).await;
}

async fn serve_tcp(
    listener: TcpListener,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) {
    let connections = Arc::new(Semaphore::new(shared.config.max_tcp_connections));
    let mut tasks = JoinSet::new();
    let counters = shared.resolver.counters();
    loop {
        // `accept` and `changed` are cancellation safe.
        tokio::select! {
            _ = shutdown.changed() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        tracing::debug!(%error, "TCP accept failed");
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                    Counters::bump(&counters.dropped);
                    continue;
                };
                let shared = Arc::clone(&shared);
                let shutdown = shutdown.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Err(error) = serve_connection(stream, peer, &shared, shutdown).await {
                        tracing::debug!(%error, "TCP connection ended with an error");
                    }
                });
            }
        }
    }
    drain(tasks, shared.config.shutdown_grace).await;
}

/// Serves length-prefixed requests one after another until the client
/// closes, goes idle, sends an oversized request or the server shuts down.
async fn serve_connection(
    mut stream: TcpStream,
    peer: SocketAddr,
    shared: &Shared,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let config = shared.config;
    loop {
        // Not cancellation safe (a partly read prefix is lost), which is
        // fine: the connection is closed whenever this select is left early.
        let len = tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            len = timeout(config.tcp_idle_timeout, stream.read_u16()) => match len {
                Ok(Ok(len)) => len,
                // Idle timeout or the client closed the connection.
                Ok(Err(_)) | Err(_) => return Ok(()),
            },
        };
        if len > config.max_tcp_request || len < 12 {
            Counters::bump(&shared.resolver.counters().dropped);
            return Ok(());
        }
        let mut request = vec![0u8; usize::from(len)];
        if timeout(config.tcp_idle_timeout, stream.read_exact(&mut request))
            .await
            .is_err()
        {
            return Ok(());
        }
        if !shared.allowed(peer) {
            return Ok(());
        }
        let Some(response) = shared.resolver.handle(&request, Transport::Tcp).await else {
            continue;
        };
        let Ok(response_len) = u16::try_from(response.len()) else {
            continue;
        };
        let mut framed = Vec::with_capacity(response.len() + 2);
        framed.extend_from_slice(&response_len.to_be_bytes());
        framed.extend_from_slice(&response);
        timeout(config.tcp_idle_timeout, stream.write_all(&framed))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    }
}
