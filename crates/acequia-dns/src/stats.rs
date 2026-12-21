//! Resolver counters. Cheap enough to bump on every query; read as a
//! [`Stats`] snapshot by the UI or a metrics exporter.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Counters since the resolver started.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Stats {
    /// Queries handled (answered or refused).
    pub queries: u64,
    /// Answered from the mesh zones.
    pub mesh: u64,
    /// Answered with the blocked response (including DoH endpoints).
    pub blocked: u64,
    /// Of `blocked`, those in the last 24 hours (by the hour: the current
    /// hour and the 23 before it).
    pub blocked_last_day: u64,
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
    pub(crate) blocked_hourly: Hourly,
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
            blocked_last_day: self.blocked_hourly.last_day(current_hour()),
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

/// Hours since the Unix epoch, now.
pub(crate) fn current_hour() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / 3_600)
}

/// Hours [`Hourly`] keeps.
const HOURS: usize = 24;

/// A count per hour over the last [`HOURS`] hours: one slot per hour of the
/// day, reset when a new hour first lands in it. Concurrent bumps across an
/// hour boundary may lose a count; it is a display figure.
#[derive(Debug, Default)]
pub(crate) struct Hourly {
    slots: [(AtomicU64, AtomicU64); HOURS],
}

impl Hourly {
    /// Counts one at `hour` (hours since the epoch).
    pub(crate) fn bump(&self, hour: u64) {
        let Some((stamp, count)) = self.slots.get(slot(hour)) else {
            return;
        };
        let seen = stamp.load(Ordering::Relaxed);
        if seen != hour
            && stamp
                .compare_exchange(seen, hour, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            count.store(0, Ordering::Relaxed);
        }
        count.fetch_add(1, Ordering::Relaxed);
    }

    /// The counts of `hour` and the 23 hours before it.
    pub(crate) fn last_day(&self, hour: u64) -> u64 {
        let oldest = hour.saturating_sub(HOURS as u64 - 1);
        self.slots
            .iter()
            .filter(|(stamp, _)| (oldest..=hour).contains(&stamp.load(Ordering::Relaxed)))
            .map(|(_, count)| count.load(Ordering::Relaxed))
            .sum()
    }
}

fn slot(hour: u64) -> usize {
    usize::try_from(hour % HOURS as u64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hourly_counts_the_last_day_only() {
        let hourly = Hourly::default();
        let start = 500_000;
        hourly.bump(start);
        hourly.bump(start);
        hourly.bump(start + 5);
        assert_eq!(hourly.last_day(start + 5), 3);
        // 23 hours later the first hour still counts, a day later not.
        assert_eq!(hourly.last_day(start + 23), 3);
        assert_eq!(hourly.last_day(start + 24), 1);
        // A new day reuses the slot from zero.
        hourly.bump(start + 24);
        assert_eq!(hourly.last_day(start + 24), 2);
        assert_eq!(hourly.last_day(start + 60), 0);
    }
}
