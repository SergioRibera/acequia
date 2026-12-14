//! Blocklists assigned to groups; members' nodes apply them.

use acequia_core::{BlocklistRef, GroupId};

use super::Coordinator;
use crate::error::Error;
use crate::model::{Clock, GroupBlocklist};

impl<C: Clock> Coordinator<C> {
    /// Assigns `blocklist` to `group`, replacing the pinned hash and format
    /// of a list with the same URL.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidBlocklist`] for a URL that is not `https://` or
    /// `http://`, [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn assign_blocklist(
        &self,
        group: GroupId,
        blocklist: BlocklistRef,
    ) -> Result<(), Error> {
        let blocklist = BlocklistRef {
            url: blocklist.url.trim().to_owned(),
            ..blocklist
        };
        let url = blocklist.url.as_str();
        let valid = ["https://", "http://"]
            .iter()
            .any(|scheme| url.len() > scheme.len() && url.starts_with(scheme));
        if !valid || url.chars().any(char::is_whitespace) {
            return Err(Error::InvalidBlocklist(
                "the URL must be http(s):// without spaces",
            ));
        }
        let mut tx = self.directory_write().await?;
        self.load_group(&mut tx, group).await?;
        tx.upsert_group_blocklist(group, &blocklist).await?;
        tx.commit().await?;
        tracing::info!(%group, url = %blocklist.url, "blocklist assigned");
        Ok(())
    }

    /// Removes the list at `url` from `group`; `false` when it was not
    /// assigned.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn unassign_blocklist(&self, group: GroupId, url: &str) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        self.load_group(&mut tx, group).await?;
        let removed = tx.delete_group_blocklist(group, url).await?;
        tx.commit().await?;
        Ok(removed)
    }

    /// Every assignment.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn blocklists(&self) -> Result<Vec<GroupBlocklist>, Error> {
        let mut tx = self.store.read().await?;
        let lists = tx.group_blocklists(self.org).await?;
        tx.commit().await?;
        Ok(lists)
    }
}
