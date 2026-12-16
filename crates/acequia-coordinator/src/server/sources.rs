//! Where unauthenticated traffic comes from, for limits that hold before a
//! device is known: the IPv4 `/24` or IPv6 `/56` of a node's address (what
//! one host or customer can cheaply rotate within), or the static key of a
//! relayed peer.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use zudp::PeerAddr;

/// A source of handshakes and redemptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Source {
    /// The first three octets of an IPv4 address.
    V4([u8; 3]),
    /// The first seven bytes of an IPv6 address.
    V6([u8; 7]),
    /// A peer reached through a relay, by its static key.
    Relayed([u8; 32]),
}

impl From<PeerAddr> for Source {
    fn from(peer: PeerAddr) -> Self {
        match peer {
            PeerAddr::Direct(addr) => match addr.ip().to_canonical() {
                IpAddr::V4(ip) => {
                    let [a, b, c, _] = ip.octets();
                    Self::V4([a, b, c])
                }
                IpAddr::V6(ip) => {
                    let mut prefix = [0; 7];
                    prefix.copy_from_slice(&ip.octets()[..7]);
                    Self::V6(prefix)
                }
            },
            PeerAddr::Relayed { key, .. } => Self::Relayed(key),
        }
    }
}

/// Failures per source in a fixed window: a source past `max` failures is
/// refused until its window ends.
#[derive(Debug)]
pub(super) struct FailureLimit {
    max: u32,
    window: Duration,
    /// Failures and the start of their window, per source; bounded by
    /// [`FailureLimit::SOURCES`].
    failures: Mutex<HashMap<Source, (u32, Instant)>>,
}

impl FailureLimit {
    /// Sources tracked at once; past it, expired windows are dropped and,
    /// if that is not enough, everything is (the limit fails open rather
    /// than growing without bound).
    const SOURCES: usize = 65_536;

    pub(super) fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            failures: Mutex::default(),
        }
    }

    /// Whether `source` used up its failures in its current window.
    pub(super) fn exhausted(&self, source: Source) -> bool {
        let failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        failures
            .get(&source)
            .is_some_and(|&(count, since)| count >= self.max && since.elapsed() < self.window)
    }

    /// Counts a failure of `source`.
    pub(super) fn failed(&self, source: Source) {
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        if failures.len() >= Self::SOURCES && !failures.contains_key(&source) {
            failures.retain(|_, (_, since)| since.elapsed() < self.window);
            if failures.len() >= Self::SOURCES {
                failures.clear();
            }
        }
        let entry = failures.entry(source).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= self.window {
            *entry = (0, Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
    }
}

/// Attempts per source in a fixed window, successful or not: a source past
/// `max` attempts is refused until its window ends.
#[derive(Debug)]
pub(super) struct RateLimit(FailureLimit);

impl RateLimit {
    pub(super) fn new(max: u32, window: Duration) -> Self {
        Self(FailureLimit::new(max, window))
    }

    /// Counts an attempt of `source`; `false` (and not counted) when it
    /// used up its window.
    pub(super) fn take(&self, source: Source) -> bool {
        if self.0.exhausted(source) {
            return false;
        }
        self.0.failed(source);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources_group_prefixes_and_unmap_ipv4() {
        let source = |text: &str| Source::from(PeerAddr::Direct(text.parse().unwrap()));
        assert_eq!(source("192.0.2.1:1"), source("192.0.2.200:9"));
        assert_ne!(source("192.0.2.1:1"), source("192.0.3.1:1"));
        assert_eq!(source("[::ffff:192.0.2.1]:1"), source("192.0.2.7:1"));
        assert_eq!(
            source("[2001:db8:0:aa::1]:1"),
            source("[2001:db8:0:bb::2]:1")
        );
        assert_ne!(source("[2001:db8:0:100::1]:1"), source("[2001:db8:1::1]:1"));
    }

    #[test]
    fn failures_exhaust_a_source_for_its_window() {
        let limit = FailureLimit::new(2, Duration::from_secs(60));
        let a = Source::V4([192, 0, 2]);
        let b = Source::V4([198, 51, 100]);
        limit.failed(a);
        assert!(!limit.exhausted(a));
        limit.failed(a);
        assert!(limit.exhausted(a));
        assert!(!limit.exhausted(b));
        let expired = FailureLimit::new(1, Duration::ZERO);
        expired.failed(a);
        assert!(!expired.exhausted(a));
    }

    #[test]
    fn rates_count_every_attempt() {
        let limit = RateLimit::new(2, Duration::from_secs(60));
        let a = Source::V4([192, 0, 2]);
        assert!(limit.take(a));
        assert!(limit.take(a));
        assert!(!limit.take(a));
        assert!(limit.take(Source::V4([192, 0, 3])));
    }
}
