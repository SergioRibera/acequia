//! Per-client token bucket.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// Per-client request rate limit (token bucket per source address).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RateLimit {
    /// Sustained requests per second per client.
    pub per_second: u32,
    /// Requests a client may send in a burst.
    pub burst: u32,
    /// Clients tracked at once. When full, idle clients are forgotten; if
    /// none is idle, requests from new clients are refused until some are.
    pub max_clients: usize,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            per_second: 500,
            burst: 1000,
            max_clients: 4096,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn refill(&mut self, limit: RateLimit, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens =
            (self.tokens + elapsed * f64::from(limit.per_second)).min(f64::from(limit.burst));
        self.last = now;
    }

    fn is_full(&self, limit: RateLimit) -> bool {
        self.tokens >= f64::from(limit.burst)
    }
}

#[derive(Debug)]
pub(crate) struct RateLimiter {
    limit: RateLimit,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl RateLimiter {
    pub(crate) fn new(limit: RateLimit) -> Self {
        Self {
            limit,
            buckets: Mutex::default(),
        }
    }

    /// Takes one token for `client`; `false` when it has none left.
    pub(crate) fn allow(&self, client: IpAddr, now: Instant) -> bool {
        let limit = self.limit;
        // Each update leaves the map consistent; a poisoned lock is safe.
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if !buckets.contains_key(&client) && buckets.len() >= limit.max_clients {
            buckets.retain(|_, bucket| {
                bucket.refill(limit, now);
                !bucket.is_full(limit)
            });
            if buckets.len() >= limit.max_clients {
                return false;
            }
        }
        let bucket = buckets.entry(client).or_insert(Bucket {
            tokens: f64::from(limit.burst),
            last: now,
        });
        bucket.refill(limit, now);
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    #[test]
    fn burst_then_refill() {
        let limiter = RateLimiter::new(RateLimit {
            per_second: 10,
            burst: 3,
            max_clients: 8,
        });
        let now = Instant::now();
        assert!((0..3).all(|_| limiter.allow(CLIENT, now)));
        assert!(!limiter.allow(CLIENT, now));
        assert!(limiter.allow(CLIENT, now + Duration::from_millis(100)));
        assert!(!limiter.allow(CLIENT, now + Duration::from_millis(100)));
    }

    #[test]
    fn clients_are_limited_separately_and_bounded() {
        let limiter = RateLimiter::new(RateLimit {
            per_second: 1,
            burst: 1,
            max_clients: 2,
        });
        let now = Instant::now();
        let a = IpAddr::from([127, 0, 0, 2]);
        let b = IpAddr::from([127, 0, 0, 3]);
        let c = IpAddr::from([127, 0, 0, 4]);
        assert!(limiter.allow(a, now));
        assert!(limiter.allow(b, now));
        // Both tracked clients are busy: a third is refused.
        assert!(!limiter.allow(c, now));
        // Once they are idle again, the third gets a bucket.
        assert!(limiter.allow(c, now + Duration::from_secs(2)));
    }
}
