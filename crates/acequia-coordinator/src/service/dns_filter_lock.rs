//! Who may not turn the DNS filter of their devices off: what owners see
//! and edit, and what each device is told.

use acequia_core::DeviceId;
use acequia_core::control::DnsFilterLock;
use acequia_core::control::admin::{
    AdminError, AdminReply, DnsFilterLockSpec, DnsFilterLockView, Field, Target,
};

use super::Coordinator;
use super::admin::invalid;
use super::netmap::Snapshot;
use crate::error::Error;
use crate::model::Clock;

impl Snapshot {
    fn dns_filter_lock_view(
        &self,
        org: acequia_core::OrgId,
        mut lock: DnsFilterLockSpec,
    ) -> DnsFilterLockView {
        lock.who.any_of.retain(|target| self.exists(*target));
        lock.who.except.retain(|target| self.exists(*target));
        let (people, devices) = self.dns_reach(org, &lock.who);
        DnsFilterLockView {
            lock,
            people,
            devices,
        }
    }
}

impl<C: Clock> Coordinator<C> {
    pub(super) async fn dns_filter_lock_view(&self) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let lock = tx.dns_filter_lock(self.org).await?;
        tx.commit().await?;
        let org = self.org;
        let view = self
            .on_snapshot(move |snapshot| snapshot.dns_filter_lock_view(org, lock))
            .await?;
        Ok(AdminReply::DnsFilterLock(Box::new(view)))
    }

    pub(super) async fn set_dns_filter_lock(
        &self,
        lock: DnsFilterLockSpec,
    ) -> Result<AdminReply, AdminError> {
        if lock.who.except.contains(&Target::Org(self.org)) {
            return Err(invalid(Field::Who, "the lock would be for nobody"));
        }
        let mut tx = self.directory_write().await?;
        let who = self.existing_who(&mut tx, &lock.who).await?;
        if lock.enabled && who.any_of.is_empty() {
            return Err(invalid(Field::Who, "choose whom the lock is for"));
        }
        let lock = DnsFilterLockSpec {
            enabled: lock.enabled,
            who,
        };
        if tx.dns_filter_lock(self.org).await? != lock {
            tx.put_dns_filter_lock(self.org, &lock).await?;
            tx.commit().await?;
        }
        self.dns_filter_lock_view().await
    }

    /// Whether the person using `node` may turn its DNS filter off.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn dns_filter_lock_of(&self, node: DeviceId) -> Result<DnsFilterLock, Error> {
        self.on_snapshot(move |snapshot| DnsFilterLock {
            locked: snapshot.dns_filter_locked(node),
        })
        .await
    }
}
