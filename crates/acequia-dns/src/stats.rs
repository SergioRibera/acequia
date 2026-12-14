//! Resolver counters. Cheap enough to bump on every query; read as a
//! [`Stats`] snapshot by the UI or a metrics exporter.

use std::sync::atomic::{AtomicU64, Ordering};

/// Counters since the resolver started.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Stats {
    /// Queries handled (answered or refused).
    pub queries: u64,
    /// Answered from the mesh zones.
    pub mesh: u64,
    /// Answered with the blocked response (including DoH endpoints).
    pub blocked: u64,
    /// Firefox canary queries answered.
    pub canary: u64,
    /// Answered from the cache.
    pub cache_hits: u64,
    /// Sent to an upstream resolver.
    pub forwarded: u64,
    /// Forwarded queries no upstream answered (SERVFAIL to the client).
    pub upstream_failures: u64,
    /// Upstream exchanges retried over TCP after a truncated UDP answer.
    pub tcp_fallbacks: u64,
    /// Packets dropped while waiting for an upstream answer because their
    /// source, id or question did not match (possible spoofing).
    pub rejected_responses: u64,
    /// Requests refused or dropped by the per-client rate limit.
    pub rate_limited: u64,
    /// Requests dropped for size or concurrency limits, or malformed.
    pub dropped: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) queries: AtomicU64,
    pub(crate) mesh: AtomicU64,
    pub(crate) blocked: AtomicU64,
    pub(crate) canary: AtomicU64,
    pub(crate) cache_hits: AtomicU64,
    pub(crate) forwarded: AtomicU64,
    pub(crate) upstream_failures: AtomicU64,
    pub(crate) tcp_fallbacks: AtomicU64,
    pub(crate) rejected_responses: AtomicU64,
    pub(crate) rate_limited: AtomicU64,
    pub(crate) dropped: AtomicU64,
}

impl Counters {
    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> Stats {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        Stats {
            queries: read(&self.queries),
            mesh: read(&self.mesh),
            blocked: read(&self.blocked),
            canary: read(&self.canary),
            cache_hits: read(&self.cache_hits),
            forwarded: read(&self.forwarded),
            upstream_failures: read(&self.upstream_failures),
            tcp_fallbacks: read(&self.tcp_fallbacks),
            rejected_responses: read(&self.rejected_responses),
            rate_limited: read(&self.rate_limited),
            dropped: read(&self.dropped),
        }
    }
}
