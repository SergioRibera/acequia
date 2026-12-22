//! The metrics listener: `GET /metrics` on an address of its own, answered
//! only to clients in an allowlist.
//!
//! Not on the `[web]` endpoint: that one sits behind the organization's
//! public TLS proxy, so a path there is public unless every proxy filters
//! it, and behind a proxy on the same host the peer address is the
//! proxy's, which an allowlist of loopback would wave through. A listener
//! of its own (loopback by default) has nothing in front of it, so the
//! TCP peer is the client.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use acequia_core::IpNetwork;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::Format;
use crate::model::Clock;
use crate::service::Coordinator;
use crate::web::{respond, text};

/// Scrapes served at once.
const MAX_CONNECTIONS: usize = 16;

/// Time a scraper may take to send its request head.
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// Default address of the listener.
pub const DEFAULT_METRICS_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9447);

/// Where and to whom metrics are served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricsSettings {
    /// The listener's address.
    pub listen: SocketAddr,
    /// Client networks answered; everyone else gets 403.
    pub allow: Vec<IpNetwork>,
}

impl Default for MetricsSettings {
    fn default() -> Self {
        Self {
            listen: DEFAULT_METRICS_LISTEN,
            allow: vec![
                IpNetwork::host(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                IpNetwork::host(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            ],
        }
    }
}

impl MetricsSettings {
    /// Whether `client` may scrape.
    #[must_use]
    pub fn allows(&self, client: IpAddr) -> bool {
        self.allow.iter().any(|network| network.contains(client))
    }
}

/// Why the metrics listener stopped.
#[derive(Debug, thiserror::Error)]
pub enum MetricsError {
    /// The address could not be bound.
    #[error("cannot listen for metrics on {addr}")]
    Bind {
        /// The address.
        addr: SocketAddr,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The bound address could not be read.
    #[error("cannot read the metrics listener's address")]
    LocalAddr(#[source] std::io::Error),
}

/// A bound metrics listener.
#[derive(Debug)]
pub struct MetricsServer {
    listener: TcpListener,
    settings: Arc<MetricsSettings>,
}

impl MetricsServer {
    /// Binds `settings.listen`.
    ///
    /// # Errors
    ///
    /// [`MetricsError::Bind`].
    pub async fn bind(settings: MetricsSettings) -> Result<Self, MetricsError> {
        let addr = settings.listen;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| MetricsError::Bind { addr, source })?;
        Ok(Self {
            listener,
            settings: Arc::new(settings),
        })
    }

    /// The bound address.
    ///
    /// # Errors
    ///
    /// [`MetricsError::LocalAddr`].
    pub fn local_addr(&self) -> Result<SocketAddr, MetricsError> {
        self.listener.local_addr().map_err(MetricsError::LocalAddr)
    }

    /// Serves `coordinator`'s metrics until `shutdown` completes.
    pub async fn run<C: Clock + 'static>(
        self,
        coordinator: Arc<Coordinator<C>>,
        shutdown: impl Future<Output = ()>,
    ) {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut connections = JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            let permit = tokio::select! {
                () = &mut shutdown => break,
                permit = Arc::clone(&slots).acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };
            let accepted = tokio::select! {
                () = &mut shutdown => break,
                accepted = self.listener.accept() => accepted,
            };
            while connections.try_join_next().is_some() {}
            let Ok((stream, peer)) = accepted else {
                continue;
            };
            let coordinator = Arc::clone(&coordinator);
            let settings = Arc::clone(&self.settings);
            connections.spawn(async move {
                let _permit = permit;
                let service = hyper::service::service_fn(move |request| {
                    let answer = handle(&coordinator, &settings, &request, peer.ip());
                    async move { Ok::<_, Infallible>(answer) }
                });
                let served = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
                if let Err(error) = served {
                    tracing::debug!(%error, "metrics connection failed");
                }
            });
        }
        connections.shutdown().await;
    }
}

fn handle<C: Clock>(
    coordinator: &Coordinator<C>,
    settings: &MetricsSettings,
    request: &Request<Incoming>,
    peer: IpAddr,
) -> Response<Full<Bytes>> {
    if !settings.allows(peer) {
        return text(StatusCode::FORBIDDEN, "forbidden");
    }
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    if request.uri().path() != "/metrics" {
        return text(StatusCode::NOT_FOUND, "not found");
    }
    let accept = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok());
    let format = Format::negotiate(accept);
    let body = coordinator.metrics().render(coordinator.store(), format);
    respond(StatusCode::OK, Bytes::from(body), format.content_type())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_scrapes_by_default() {
        let settings = MetricsSettings::default();
        assert!(settings.allows(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(settings.allows(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!settings.allows(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!settings.allows("2001:db8::1".parse().expect("address")));
        assert!(DEFAULT_METRICS_LISTEN.ip().is_loopback());
    }
}
