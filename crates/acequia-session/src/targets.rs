//! The coordinators a session may reach, in the order to try them.
//!
//! The session keeps one current target. It stays on it for as long as
//! connections to it succeed, so a replica that comes back after the node
//! moved away does not pull the node back. Any connection that ends, or
//! fails to open, moves on to the next target; the backoff of the driver
//! paces the attempts.

use std::net::SocketAddr;
use std::time::Duration;

use acequia_core::CoordinatorEndpoint;
use acequia_core::control::CoordinatorList;

/// Targets kept at most: one list from a coordinator plus the address the
/// session was configured with and the one it is connected to.
const MAX_TARGETS: usize = CoordinatorList::MAX + 2;

/// Where a coordinator is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// A literal address.
    Address(SocketAddr),
    /// A name, resolved on every attempt.
    Endpoint(CoordinatorEndpoint),
}

impl Target {
    fn from_endpoint(endpoint: &CoordinatorEndpoint) -> Self {
        endpoint
            .socket_addr()
            .map_or_else(|| Self::Endpoint(endpoint.clone()), Self::Address)
    }

    /// The address to dial, resolving a name within `timeout`; `None` when
    /// it does not resolve.
    pub(crate) async fn resolve(&self, timeout: Duration) -> Option<SocketAddr> {
        match self {
            Self::Address(address) => Some(*address),
            Self::Endpoint(endpoint) => {
                let lookup = crate::CoordinatorResolver { timeout }
                    .resolve(std::slice::from_ref(endpoint))
                    .await;
                match lookup {
                    Ok(address) => Some(address),
                    Err(error) => {
                        tracing::debug!(%error, "coordinator endpoint did not resolve");
                        None
                    }
                }
            }
        }
    }

    fn endpoint(&self) -> Option<CoordinatorEndpoint> {
        match self {
            Self::Address(address) => CoordinatorEndpoint::try_from(*address).ok(),
            Self::Endpoint(endpoint) => Some(endpoint.clone()),
        }
    }
}

/// The ordered targets and the one tried next.
#[derive(Clone, Debug)]
pub(crate) struct Targets {
    list: Vec<Target>,
    current: usize,
}

impl Targets {
    /// `primary` first, then `others` in order, without repeats.
    pub(crate) fn new(primary: SocketAddr, others: &[CoordinatorEndpoint]) -> Self {
        let mut targets = Self {
            list: vec![Target::Address(primary)],
            current: 0,
        };
        for endpoint in others {
            targets.push(Target::from_endpoint(endpoint));
        }
        targets
    }

    fn push(&mut self, target: Target) {
        if self.list.len() < MAX_TARGETS && !self.list.contains(&target) {
            self.list.push(target);
        }
    }

    /// How many targets there are.
    pub(crate) fn len(&self) -> usize {
        self.list.len()
    }

    /// The target to try next.
    pub(crate) fn current(&self) -> &Target {
        // `list` is never empty and `current` stays in range.
        &self.list[self.current % self.list.len()]
    }

    /// The current target failed or its connection ended: the next one is
    /// tried.
    pub(crate) fn advance(&mut self) {
        self.current = (self.current + 1) % self.list.len();
    }

    /// The coordinator at `connected` listed the organization's
    /// coordinators: they become the targets after it, followed by those
    /// known before that it did not list (a coordinator may not know every
    /// public endpoint, for instance one only a link named). The connected
    /// one stays current.
    pub(crate) fn learn(&mut self, connected: SocketAddr, list: &CoordinatorList) {
        let before = std::mem::replace(&mut self.list, vec![Target::Address(connected)]);
        self.current = 0;
        for endpoint in list.endpoints.iter().take(CoordinatorList::MAX) {
            self.push(Target::from_endpoint(endpoint));
        }
        for target in before {
            self.push(target);
        }
    }

    /// Every target as an endpoint, in order, for the host to keep.
    pub(crate) fn endpoints(&self) -> Vec<CoordinatorEndpoint> {
        self.list.iter().filter_map(Target::endpoint).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    fn endpoint(text: &str) -> CoordinatorEndpoint {
        text.parse().unwrap()
    }

    #[test]
    fn targets_rotate_from_the_primary() {
        let mut targets = Targets::new(
            addr(1),
            &[
                endpoint("192.0.2.1:2"),
                endpoint("192.0.2.1:1"),
                endpoint("b.example:3"),
            ],
        );
        assert_eq!(targets.len(), 3);
        assert_eq!(targets.current(), &Target::Address(addr(1)));
        targets.advance();
        assert_eq!(targets.current(), &Target::Address(addr(2)));
        targets.advance();
        assert_eq!(
            targets.current(),
            &Target::Endpoint(endpoint("b.example:3"))
        );
        targets.advance();
        assert_eq!(targets.current(), &Target::Address(addr(1)));
    }

    #[test]
    fn a_learned_list_keeps_the_connected_target_current() {
        let mut targets = Targets::new(addr(1), &[endpoint("link.example")]);
        targets.advance();
        targets.learn(
            addr(2),
            &CoordinatorList {
                endpoints: vec![endpoint("192.0.2.1:2"), endpoint("192.0.2.1:3")],
            },
        );
        assert_eq!(targets.current(), &Target::Address(addr(2)));
        assert_eq!(
            targets.endpoints(),
            [
                endpoint("192.0.2.1:2"),
                endpoint("192.0.2.1:3"),
                endpoint("192.0.2.1:1"),
                endpoint("link.example"),
            ]
        );
    }

    #[test]
    fn long_lists_are_bounded() {
        let mut targets = Targets::new(addr(1), &[]);
        let endpoints = (10..100)
            .map(|port| endpoint(&format!("192.0.2.1:{port}")))
            .collect();
        targets.learn(addr(2), &CoordinatorList { endpoints });
        assert!(targets.len() <= MAX_TARGETS);
        assert_eq!(targets.current(), &Target::Address(addr(2)));
    }
}
