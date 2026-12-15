//! The organization's Cedar policy.

use acequia_policy::Policy;

use super::Coordinator;
use super::netmap::PolicyReport;
use crate::error::Error;
use crate::model::{Clock, PolicyRevision};
use crate::store::VersionMeta;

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
        let now = self.now();
        let revision = tx.insert_policy(self.org, source, now).await?;
        // The new text's schedules are evaluated from now.
        tx.set_schedule_epoch(self.org, now.0).await?;
        let meta = VersionMeta {
            note: "replaced with the coordinator CLI".to_owned(),
            summary: "Replaced the whole policy.".to_owned(),
            // Every pending rule request is stale against new text.
            subject: Some("rules:*".to_owned()),
            ..VersionMeta::default()
        };
        tx.insert_version_meta(self.org, revision.version, &meta)
            .await?;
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
        self.report_for(&policy).await
    }
}
