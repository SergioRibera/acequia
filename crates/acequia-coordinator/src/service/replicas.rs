//! The registry through which replicas find each other's control address.

use std::net::SocketAddr;
use std::time::Duration;

use acequia_core::control::ReplicaId;

use super::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Timestamp};

impl<C: Clock> Coordinator<C> {
    /// Records that replica `id` is alive at `address`, deletes replicas
    /// silent for longer than `expiry`, and returns the other live ones.
    /// Rows hold no device data and do not move the directory revision.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn heartbeat_replica(
        &self,
        id: ReplicaId,
        address: SocketAddr,
        expiry: Duration,
    ) -> Result<Vec<(ReplicaId, SocketAddr)>, Error> {
        let now = self.now();
        let secs = i64::try_from(expiry.as_secs()).unwrap_or(i64::MAX);
        let mut tx = self.store.write().await?;
        tx.heartbeat_replica(self.org, id, &address.to_string(), now)
            .await?;
        tx.expire_replicas(self.org, Timestamp(now.0.saturating_sub(secs)))
            .await?;
        let rows = tx.replicas(self.org).await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .filter(|row| row.id != id)
            .filter_map(|row| {
                let parsed = row.address.parse().ok();
                if parsed.is_none() {
                    tracing::warn!(replica = %row.id, "replica registered with an unreadable address");
                }
                parsed.map(|address| (row.id, address))
            })
            .collect())
    }

    /// Removes replica `id` from the registry.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn forget_replica(&self, id: ReplicaId) -> Result<(), Error> {
        let mut tx = self.store.write().await?;
        tx.forget_replica(self.org, id).await?;
        tx.commit().await?;
        Ok(())
    }
}
