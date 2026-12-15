//! What measuring the impact of a change may cost a replica.
//!
//! Measuring a membership change or an exit-node approval compiles the
//! whole directory again (about 0.9 s at 10 000 devices), and a policy
//! change compares every node it touches. That work runs on the blocking
//! pool, off the netmap snapshot's lock and off the runtime's workers, one
//! measurement at a time per replica, so sessions keep syncing while an
//! administrator previews. Results are kept per change and snapshot, so a
//! preview, the submission after it and approvers opening the request
//! compute it once; and each administrator gets a small budget of
//! measurements nothing had computed yet.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use acequia_core::UserId;
use acequia_core::control::admin::Change;
use tokio::sync::{Semaphore, SemaphorePermit};

/// Measurements kept.
const CACHED: usize = 32;
/// Measurements nothing had computed yet one administrator may ask for per
/// second, sustained.
const COMPUTED_PER_SEC: f64 = 0.5;
/// ... and in a burst.
const COMPUTED_BURST: f64 = 4.0;

/// What a measurement depends on: the change, the policy version it was
/// prepared against and the snapshot it was measured on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::service) struct PreviewKey {
    pub(in crate::service) change: Change,
    pub(in crate::service) version: u64,
    pub(in crate::service) revision: u64,
    pub(in crate::service) epoch: i64,
}

/// A replica's measurements: one at a time, the latest kept, and a budget
/// per administrator.
#[derive(Debug)]
pub(in crate::service) struct Previews {
    turn: Semaphore,
    cache: Mutex<VecDeque<(PreviewKey, acequia_policy::Impact)>>,
    budgets: Mutex<HashMap<UserId, Budget>>,
    computed: AtomicU64,
}

impl Default for Previews {
    fn default() -> Self {
        Self {
            turn: Semaphore::new(1),
            cache: Mutex::default(),
            budgets: Mutex::default(),
            computed: AtomicU64::new(0),
        }
    }
}

impl Previews {
    /// The measurement of `key`, if kept.
    pub(in crate::service) fn cached(&self, key: &PreviewKey) -> Option<acequia_policy::Impact> {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(kept, _)| kept == key)
            .map(|(_, impact)| impact.clone())
    }

    /// Keeps the measurement of `key`, dropping the oldest past
    /// [`CACHED`].
    pub(in crate::service) fn keep(&self, key: PreviewKey, impact: acequia_policy::Impact) {
        self.computed.fetch_add(1, Ordering::Relaxed);
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() == CACHED {
            cache.pop_front();
        }
        cache.push_back((key, impact));
    }

    /// Takes one measurement from `user`'s budget; false when it is spent.
    pub(in crate::service) fn allow(&self, user: UserId) -> bool {
        self.budgets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(user)
            .or_default()
            .take()
    }

    /// Waits for this replica's turn to measure.
    pub(in crate::service) async fn turn(&self) -> Option<SemaphorePermit<'_>> {
        // The semaphore is never closed.
        self.turn.acquire().await.ok()
    }

    /// Measurements computed so far (not served from the cache).
    pub(in crate::service) fn computed(&self) -> u64 {
        self.computed.load(Ordering::Relaxed)
    }
}

/// A token bucket of measurements.
#[derive(Debug)]
struct Budget {
    tokens: f64,
    at: Instant,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            tokens: COMPUTED_BURST,
            at: Instant::now(),
        }
    }
}

impl Budget {
    fn take(&mut self) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.at).as_secs_f64() * COMPUTED_PER_SEC;
        self.tokens = (self.tokens + refill).min(COMPUTED_BURST);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}
