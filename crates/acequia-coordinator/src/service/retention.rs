//! How long the organization's own records are kept: the admin audit log,
//! and the history of rule changes and decided requests. Nothing is
//! deleted unless the configuration says so.

use std::time::Duration;

use super::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Timestamp};

/// The shortest retention accepted, in days: undoing a recent change,
/// pending requests and the daily analytics facts read the last weeks.
pub const RETENTION_DAYS_MIN: u32 = 30;

/// How long records are kept; `None`: forever.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Retention {
    /// Entries of the admin audit log.
    pub audit: Option<Duration>,
    /// Policy versions other than the one in force, and decided change
    /// requests.
    pub history: Option<Duration>,
}

/// What a sweep deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pruned {
    /// Audit log entries.
    pub audit: u64,
    /// Policy versions.
    pub versions: u64,
    /// Decided change requests.
    pub requests: u64,
    /// Answered asks of members.
    pub asks: u64,
}

impl<C: Clock> Coordinator<C> {
    /// Sets how long the organization's records are kept.
    #[must_use]
    pub const fn with_retention(mut self, retention: Retention) -> Self {
        self.retention = retention;
        self
    }

    /// Deletes the audit entries, policy versions and decided requests past
    /// their retention. Every replica calls it: the second one finds
    /// nothing to do.
    ///
    /// The version in force always stays, and so does every version a
    /// pending request must still be compared with.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn sweep_records(&self) -> Result<Pruned, Error> {
        let Retention { audit, history } = self.retention;
        if audit.is_none() && history.is_none() {
            return Ok(Pruned::default());
        }
        let now = self.now();
        let cutoff = |kept: Duration| {
            Timestamp(
                now.0
                    .saturating_sub(i64::try_from(kept.as_secs()).unwrap_or(i64::MAX)),
            )
        };
        let mut pruned = Pruned::default();
        let mut tx = self.store.write().await?;
        if let Some(kept) = audit {
            pruned.audit = tx.prune_audit(self.org, cutoff(kept)).await?;
        }
        if let Some(kept) = history {
            // Requests are created and decided under this lock.
            tx.lock_requests(self.org).await?;
            pruned.requests = tx.prune_requests(self.org, cutoff(kept)).await?;
            pruned.asks = tx.prune_asks(self.org, cutoff(kept)).await?;
            pruned.versions = tx.prune_versions(self.org, cutoff(kept)).await?;
        }
        tx.commit().await?;
        if pruned != Pruned::default() {
            tracing::info!(
                audit = pruned.audit,
                versions = pruned.versions,
                requests = pruned.requests,
                asks = pruned.asks,
                "records past their retention deleted"
            );
        }
        Ok(pruned)
    }
}
