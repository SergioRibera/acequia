//! The organization's Cedar policy.

use acequia_policy::Policy;

use super::Coordinator;
use super::netmap::{PolicyReport, Snapshot};
use crate::error::Error;
use crate::model::{Clock, PolicyRevision};

impl<C: Clock> Coordinator<C> {
    /// Validates `source` and saves it as the next policy version.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPolicy`] when the text does not parse or validate
    /// (nothing is saved), [`Error::Store`].
    pub async fn set_policy(&self, source: &str) -> Result<PolicyRevision, Error> {
        Policy::parse(source).map_err(Error::InvalidPolicy)?;
        let mut tx = self.directory_write().await?;
        let revision = tx.insert_policy(self.org, source, self.now()).await?;
        tx.commit().await?;
        tracing::info!(version = revision.version, "policy saved");
        Ok(revision)
    }

    /// The current policy, if one was saved. Without one, no device reaches
    /// any other.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn policy(&self) -> Result<Option<PolicyRevision>, Error> {
        let mut tx = self.store.read().await?;
        let policy = tx.policy(self.org).await?;
        tx.commit().await?;
        Ok(policy)
    }

    /// Validates `source` and evaluates it over the current directory
    /// without saving it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPolicy`], [`Error::Compile`], [`Error::Store`].
    pub async fn check_policy(&self, source: &str) -> Result<PolicyReport, Error> {
        let policy = Policy::parse(source).map_err(Error::InvalidPolicy)?;
        let mut tx = self.store.read().await?;
        let snapshot = Snapshot::load(&mut tx, self.org, |record| self.sign(record)).await?;
        tx.commit().await?;
        snapshot.with_policy(policy).report()
    }
}
