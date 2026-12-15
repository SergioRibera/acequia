//! Turning the coordinator endpoints of an invite link into the address a
//! session connects to.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use acequia_core::{CoordinatorEndpoint, EndpointHost};

/// How long resolving a link's endpoints may take by default: well inside
/// the time an IPC caller waits for an answer.
pub const DEFAULT_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// Resolves coordinator endpoints, in the order the link lists them.
#[derive(Clone, Copy, Debug)]
pub struct CoordinatorResolver {
    /// How long all endpoints together may take.
    pub timeout: Duration,
}

impl Default for CoordinatorResolver {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_RESOLVE_TIMEOUT,
        }
    }
}

/// No endpoint of a link resolved.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// The link lists no endpoint.
    #[error("no coordinator endpoint to resolve")]
    NoEndpoint,
    /// The system resolver failed for the last endpoint tried.
    #[error("cannot resolve the coordinator {endpoint}")]
    Lookup {
        /// The endpoint.
        endpoint: String,
        /// What the resolver said.
        #[source]
        source: io::Error,
    },
    /// The last endpoint tried resolved to no address.
    #[error("the coordinator {endpoint} has no address")]
    NoAddress {
        /// The endpoint.
        endpoint: String,
    },
    /// The endpoints did not resolve in time.
    #[error("resolving the coordinator timed out")]
    Timeout,
}

impl CoordinatorResolver {
    /// The first address of the first endpoint that resolves: literal
    /// addresses as they are, names through the system resolver.
    ///
    /// # Errors
    ///
    /// [`ResolveError`] for the last endpoint when none resolves, or
    /// [`ResolveError::Timeout`].
    pub async fn resolve(
        &self,
        endpoints: &[CoordinatorEndpoint],
    ) -> Result<SocketAddr, ResolveError> {
        tokio::time::timeout(self.timeout, Self::first(endpoints))
            .await
            .map_err(|_| ResolveError::Timeout)?
    }

    async fn first(endpoints: &[CoordinatorEndpoint]) -> Result<SocketAddr, ResolveError> {
        let mut last = ResolveError::NoEndpoint;
        for endpoint in endpoints {
            let name = match endpoint.host() {
                EndpointHost::Ip(ip) => return Ok(SocketAddr::new(*ip, endpoint.port().get())),
                EndpointHost::Name(name) => name,
            };
            last = match tokio::net::lookup_host((name.as_str(), endpoint.port().get())).await {
                Ok(mut addresses) => match addresses.next() {
                    Some(address) => return Ok(address),
                    None => ResolveError::NoAddress {
                        endpoint: endpoint.to_string(),
                    },
                },
                Err(source) => ResolveError::Lookup {
                    endpoint: endpoint.to_string(),
                    source,
                },
            };
            tracing::debug!(error = %last, "coordinator endpoint did not resolve");
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literal_addresses_need_no_resolver_and_names_fall_through() {
        let resolver = CoordinatorResolver::default();
        let endpoints: Vec<CoordinatorEndpoint> = ["unresolvable.invalid:7447", "192.0.2.1:7447"]
            .iter()
            .map(|text| text.parse().unwrap())
            .collect();
        assert_eq!(
            resolver.resolve(&endpoints).await.unwrap(),
            "192.0.2.1:7447".parse::<SocketAddr>().unwrap()
        );
        assert!(resolver.resolve(&endpoints[..1]).await.is_err());
        assert!(matches!(
            resolver.resolve(&[]).await,
            Err(ResolveError::NoEndpoint)
        ));
    }
}
