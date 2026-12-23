//! What each caller spent of the limits all replicas share.
//!
//! Limits are counted in every replica's memory, so a request never waits
//! for the database. So that an organization with three replicas does not
//! grant three times each limit, a replica tells the others what it counted
//! ([`acequia_core::control::ReplicaMessage::Spent`], every
//! [`SHARE_INTERVAL`]) and they count it too. Between two rounds, and while
//! a link is down, a caller can spend what each replica still allows.
//!
//! Callers go over the link as digests: the replicas only compare them.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use acequia_core::control::{Spending, SpendingLimit};

/// How often replicas tell each other what was spent.
pub(crate) const SHARE_INTERVAL: Duration = Duration::from_millis(250);

/// Callers with something to share at once; past it, further ones are only
/// counted here.
const MAX_PENDING: usize = 16_384;

/// Who a limit counts, the same on every replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Caller([u8; 32]);

impl Caller {
    /// The caller `kind` (what the bytes are) with `id`.
    pub(crate) fn new(kind: &str, id: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[u8::try_from(kind.len()).unwrap_or(u8::MAX)]);
        hasher.update(kind.as_bytes());
        hasher.update(id);
        Self(*hasher.finalize().as_bytes())
    }
}

/// A limit that counts what other replicas granted.
pub(crate) trait Shared: Send + Sync {
    /// `caller` spent `count` on another replica.
    fn spent_elsewhere(&self, caller: Caller, count: u32);
}

type Pending = Mutex<HashMap<(SpendingLimit, Caller), u32>>;

/// Where one limit writes down what it granted.
#[derive(Clone, Debug)]
pub(crate) struct Reporter {
    limit: SpendingLimit,
    pending: Arc<Pending>,
}

impl Reporter {
    /// `caller` spent one here.
    pub(crate) fn spent(&self, caller: Caller) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let full = pending.len() >= MAX_PENDING;
        match pending.get_mut(&(self.limit, caller)) {
            Some(count) => *count = count.saturating_add(1),
            None if full => {}
            None => {
                pending.insert((self.limit, caller), 1);
            }
        }
    }
}

/// The shared limits of one replica.
#[derive(Default)]
pub(crate) struct SharedLimits {
    pending: Arc<Pending>,
    limits: Mutex<HashMap<SpendingLimit, Weak<dyn Shared>>>,
}

impl std::fmt::Debug for SharedLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedLimits").finish_non_exhaustive()
    }
}

impl SharedLimits {
    /// Where `limit` writes down what it grants.
    pub(crate) fn reporter(&self, limit: SpendingLimit) -> Reporter {
        Reporter {
            limit,
            pending: Arc::clone(&self.pending),
        }
    }

    /// `counter` counts what other replicas granted of `limit`, as long as
    /// it is alive.
    pub(crate) fn join<L: Shared + 'static>(&self, limit: SpendingLimit, counter: &Arc<L>) {
        let counter: Weak<L> = Arc::downgrade(counter);
        self.limits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(limit, counter);
    }

    /// Takes what was spent here since the last call.
    pub(crate) fn take(&self) -> Vec<Spending> {
        std::mem::take(&mut *self.pending.lock().unwrap_or_else(PoisonError::into_inner))
            .into_iter()
            .map(|((limit, Caller(caller)), count)| Spending {
                limit: limit.code(),
                caller,
                count,
            })
            .collect()
    }

    /// Counts what another replica granted. Limits this build does not
    /// know are left out.
    pub(crate) fn spent_elsewhere(&self, spent: &[Spending]) {
        let limits = self.limits.lock().unwrap_or_else(PoisonError::into_inner);
        for spending in spent {
            let counter = SpendingLimit::from_code(spending.limit)
                .and_then(|limit| limits.get(&limit))
                .and_then(Weak::upgrade);
            if let Some(counter) = counter {
                counter.spent_elsewhere(Caller(spending.caller), spending.count);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Counter(Mutex<HashMap<Caller, u32>>);

    impl Shared for Counter {
        fn spent_elsewhere(&self, caller: Caller, count: u32) {
            *self.0.lock().unwrap().entry(caller).or_default() += count;
        }
    }

    #[test]
    fn what_one_replica_grants_the_other_counts() {
        let (here, there) = (SharedLimits::default(), SharedLimits::default());
        let counter = Arc::new(Counter::default());
        there.join(SpendingLimit::Logins, &counter);
        let caller = Caller::new("v4", &[192, 0, 2]);
        let logins = here.reporter(SpendingLimit::Logins);
        logins.spent(caller);
        logins.spent(caller);
        // Nobody counts this one there.
        here.reporter(SpendingLimit::Enrollments).spent(caller);
        let mut spent = here.take();
        assert_eq!(here.take(), Vec::new());
        spent.push(Spending {
            limit: 200,
            caller: [0; 32],
            count: 1,
        });
        there.spent_elsewhere(&spent);
        assert_eq!(*counter.0.lock().unwrap(), HashMap::from([(caller, 2)]));
        assert_eq!(there.take(), Vec::new(), "what is heard is not said again");
    }

    #[test]
    fn callers_of_one_kind_are_not_those_of_another() {
        assert_ne!(Caller::new("a", b"bc"), Caller::new("ab", b"c"));
    }
}
