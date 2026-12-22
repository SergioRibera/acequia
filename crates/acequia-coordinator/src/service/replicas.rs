//! The registry through which replicas find each other's control address.

use std::net::SocketAddr;
use std::time::Duration;

use acequia_core::CoordinatorEndpoint;
use acequia_core::control::ReplicaId;

use super::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Timestamp};

/// Another replica found live in the registry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveReplica {
    /// Its id.
    pub id: ReplicaId,
    /// The control address replicas reach it at.
    pub address: SocketAddr,
    /// Its public control endpoint, when it advertises one.
    pub public: Option<CoordinatorEndpoint>,
}

impl<C: Clock> Coordinator<C> {
    /// Records that replica `id` is alive at `address` (reached by nodes at
    /// `public`, when given), deletes replicas silent for longer than
    /// `expiry`, and returns the other live ones. Rows hold no device data
    /// and do not move the directory revision.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn heartbeat_replica(
        &self,
        id: ReplicaId,
        address: SocketAddr,
        public: Option<&CoordinatorEndpoint>,
        expiry: Duration,
    ) -> Result<Vec<LiveReplica>, Error> {
        let now = self.now();
        let secs = i64::try_from(expiry.as_secs()).unwrap_or(i64::MAX);
        let public = public.map(ToString::to_string);
        let mut tx = self.store.write().await?;
        tx.heartbeat_replica(self.org, id, &address.to_string(), public.as_deref(), now)
            .await?;
        tx.expire_replicas(self.org, Timestamp(now.0.saturating_sub(secs)))
            .await?;
        let rows = tx.replicas(self.org).await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .filter(|row| row.id != id)
            .filter_map(|row| {
                let Ok(address) = row.address.parse() else {
                    tracing::warn!(replica = %row.id, "replica registered with an unreadable address");
                    return None;
                };
                // An unreadable public endpoint only loses that endpoint.
                let public = row.public_address.and_then(|text| text.parse().ok());
                Some(LiveReplica {
                    id: row.id,
                    address,
                    public,
                })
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
