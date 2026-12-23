//! Request budgets of the HTTP servers, kept in each replica's memory and
//! counting what the others granted: per token, and failed authentications
//! per client address.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use acequia_core::control::SpendingLimit;

use crate::limits::{Caller, Reporter, Shared, SharedLimits};

/// Keys a limiter tracks before it forgets full buckets.
const MAX_KEYS: usize = 16_384;

/// A token bucket per key: `burst` requests at once, refilled at `rate`
/// per minute.
#[derive(Debug)]
pub(crate) struct Limiter {
    burst: f64,
    per_sec: f64,
    buckets: Mutex<HashMap<Caller, Bucket>>,
    /// Tells the other replicas; none on a replica without links.
    reporter: Option<Reporter>,
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Limiter {
    pub(crate) fn new(per_minute: u32, burst: u32) -> Self {
        Self {
            burst: f64::from(burst.max(1)),
            per_sec: f64::from(per_minute.max(1)) / 60.0,
            buckets: Mutex::new(HashMap::new()),
            reporter: None,
        }
    }

    /// Counts `limit` together with the other replicas, through `limits`.
    pub(crate) fn shared(mut self, limits: &SharedLimits, limit: SpendingLimit) -> Arc<Self> {
        self.reporter = Some(limits.reporter(limit));
        let limiter = Arc::new(self);
        limits.join(limit, &limiter);
        limiter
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
    pub(crate) fn take(&self, key: Caller) -> Result<(), Duration> {
        self.spend(key, true)?;
        if let Some(reporter) = &self.reporter {
            reporter.spent(key);
        }
        Ok(())
    }

    /// Whether `key` has a request left, without spending it.
    pub(crate) fn check(&self, key: Caller) -> Result<(), Duration> {
        self.spend(key, false)
    }

    fn spend(&self, key: Caller, spend: bool) -> Result<(), Duration> {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let bucket = self.bucket(&mut buckets, key, now);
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

    /// The bucket of `key` now, with room for it.
    fn bucket(&self, buckets: &mut HashMap<Caller, Bucket>, key: Caller, now: Instant) -> Bucket {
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
        buckets
            .get(&key)
            .map_or(full, |&bucket| self.refilled(bucket, now))
    }
}

impl Shared for Limiter {
    /// The bucket may go below empty, by one burst at most: what replicas
    /// granted at the same time is made up for before the next request.
    fn spent_elsewhere(&self, caller: Caller, count: u32) {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let bucket = self.bucket(&mut buckets, caller, now);
        let tokens = (bucket.tokens - f64::from(count)).max(-self.burst);
        buckets.insert(caller, Bucket { tokens, at: now });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(n: u8) -> Caller {
        Caller::new("test", &[n])
    }

    #[test]
    fn a_burst_then_a_refusal() {
        let limiter = Limiter::new(60, 3);
        for _ in 0..3 {
            assert!(limiter.take(caller(1)).is_ok());
        }
        let wait = limiter.take(caller(1)).unwrap_err();
        assert!(wait <= Duration::from_secs(1));
        assert!(limiter.take(caller(2)).is_ok());
        assert!(limiter.check(caller(1)).is_err());
    }

    #[test]
    fn requests_on_another_replica_spend_the_same_budget() {
        let limiter = Limiter::new(60, 3);
        assert!(limiter.take(caller(1)).is_ok());
        limiter.spent_elsewhere(caller(1), 2);
        assert!(limiter.take(caller(1)).is_err());
        // Never more than a burst behind.
        limiter.spent_elsewhere(caller(1), 1_000);
        let wait = limiter.take(caller(1)).unwrap_err();
        assert!(wait <= Duration::from_secs(4), "{wait:?}");
        assert!(limiter.take(caller(2)).is_ok());
    }
}
