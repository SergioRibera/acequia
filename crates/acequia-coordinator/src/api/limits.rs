//! Request budgets of the API, kept in each replica's memory: per token,
//! and failed authentications per client address.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Keys a limiter tracks before it forgets full buckets.
const MAX_KEYS: usize = 16_384;

/// A token bucket per key: `burst` requests at once, refilled at `rate`
/// per minute.
#[derive(Debug)]
pub(super) struct Limiter<K> {
    burst: f64,
    per_sec: f64,
    buckets: Mutex<HashMap<K, Bucket>>,
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl<K: Eq + Hash + Copy> Limiter<K> {
    pub(super) fn new(per_minute: u32, burst: u32) -> Self {
        Self {
            burst: f64::from(burst.max(1)),
            per_sec: f64::from(per_minute.max(1)) / 60.0,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn refilled(&self, bucket: Bucket, now: Instant) -> Bucket {
        let elapsed = now.saturating_duration_since(bucket.at).as_secs_f64();
        Bucket {
            tokens: (bucket.tokens + elapsed * self.per_sec).min(self.burst),
            at: now,
        }
    }

    /// Takes one request from `key`'s budget; `Err` with the time until
    /// one is available when it is empty.
    pub(super) fn take(&self, key: K) -> Result<(), Duration> {
        self.spend(key, true)
    }

    /// Whether `key` has a request left, without spending it.
    pub(super) fn check(&self, key: K) -> Result<(), Duration> {
        self.spend(key, false)
    }

    fn spend(&self, key: K, spend: bool) -> Result<(), Duration> {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if buckets.len() >= MAX_KEYS && !buckets.contains_key(&key) {
            let burst = self.burst;
            buckets.retain(|_, bucket| {
                let elapsed = now.saturating_duration_since(bucket.at).as_secs_f64();
                bucket.tokens + elapsed * self.per_sec < burst
            });
        }
        let full = Bucket {
            tokens: self.burst,
            at: now,
        };
        let bucket = buckets
            .get(&key)
            .map_or(full, |&bucket| self.refilled(bucket, now));
        if bucket.tokens < 1.0 {
            buckets.insert(key, bucket);
            let wait = (1.0 - bucket.tokens) / self.per_sec;
            return Err(Duration::from_secs_f64(wait.max(0.0)));
        }
        let tokens = if spend {
            bucket.tokens - 1.0
        } else {
            bucket.tokens
        };
        buckets.insert(key, Bucket { tokens, at: now });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_then_a_refusal() {
        let limiter = Limiter::new(60, 3);
        for _ in 0..3 {
            assert!(limiter.take(1_u8).is_ok());
        }
        let wait = limiter.take(1).unwrap_err();
        assert!(wait <= Duration::from_secs(1));
        assert!(limiter.take(2).is_ok());
        assert!(limiter.check(1).is_err());
    }
}
