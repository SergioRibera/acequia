//! Suspending people.
//!
//! A suspended person keeps their account, devices, groups and roles, and
//! none of it gives access: their devices leave every netmap (like expired
//! ones, their sessions stay to be let back in), they cannot sign in,
//! register devices or administer, the API tokens they created are refused
//! and the invitations they issued admit nobody. Lifting it restores all of
//! that as it was.
//!
//! An organization always keeps an owner who is not suspended.

use acequia_core::UserId;
use acequia_core::control::LoginRejection;
use acequia_core::control::admin::{EventType, SuspendedUser};

use super::webhooks::{Actor, EventData, actor};
use super::{Coordinator, Reach};
use crate::error::Error;
use crate::model::{Clock, Suspended, User};
use crate::store::Tx;

impl<C: Clock> Coordinator<C> {
    /// Suspends `user`, as the operator; `false` when an administrator
    /// already had. Someone the directory suspended stays suspended even
    /// after the directory lets them back in. The operator decides about
    /// people the directory manages too: a broken identity provider locks
    /// nobody out for good.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::LastOwner`] for the last owner who
    /// is not suspended, [`Error::Store`].
    pub async fn suspend_user(&self, user: UserId) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        let found = self.load_user(&mut tx, user).await?;
        if !self.suspend_in(&mut tx, &found, false).await? {
            return Ok(false);
        }
        tx.audit(
            self.operator(),
            "user.suspend",
            &user.to_string(),
            self.now(),
        )
        .await?;
        tx.commit().await?;
        tracing::info!(%user, "user suspended");
        Ok(true)
    }

    /// Lifts the suspension of `user`, whoever suspended them, as the
    /// operator (also when it is the directory's, which says nothing more
    /// until it changes its mind about them); `false` when they were not suspended.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::Store`].
    pub async fn reactivate_user(&self, user: UserId) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        let found = self.load_user(&mut tx, user).await?;
        if !self.reactivate_in(&mut tx, &found).await? {
            return Ok(false);
        }
        tx.audit(
            self.operator(),
            "user.reactivate",
            &user.to_string(),
            self.now(),
        )
        .await?;
        tx.commit().await?;
        tracing::info!(%user, "user reactivated");
        Ok(true)
    }

    /// [`Self::suspend_user`] for an administrator within `reach`.
    pub(crate) async fn suspend_user_within(
        &self,
        user: UserId,
        reach: Reach,
    ) -> Result<(), Error> {
        let mut tx = self.directory_write().await?;
        let found = self.load_user(&mut tx, user).await?;
        self.check_reach(&mut tx, user, reach).await?;
        self.check_may_suspend(&mut tx, &found).await?;
        if self.suspend_in(&mut tx, &found, false).await? {
            tx.commit().await?;
            tracing::info!(%user, "user suspended");
        }
        Ok(())
    }

    /// [`Self::reactivate_user`] for an administrator within `reach`.
    pub(crate) async fn reactivate_user_within(
        &self,
        user: UserId,
        reach: Reach,
    ) -> Result<(), Error> {
        let mut tx = self.directory_write().await?;
        let found = self.load_user(&mut tx, user).await?;
        self.check_reach(&mut tx, user, reach).await?;
        self.check_may_reactivate(&mut tx, &found).await?;
        if self.reactivate_in(&mut tx, &found).await? {
            tx.commit().await?;
            tracing::info!(%user, "user reactivated");
        }
        Ok(())
    }

    /// Suspends `user` inside `tx`. The operator's suspension replaces the
    /// directory's, never the other way round; administrators suspend
    /// nobody the directory manages ([`Self::check_may_suspend`]). `false`
    /// when nothing changed.
    pub(super) async fn suspend_in(
        &self,
        tx: &mut Tx,
        user: &User,
        by_directory: bool,
    ) -> Result<bool, Error> {
        let since = match user.suspended {
            Some(held) if by_directory || !held.by_directory => return Ok(false),
            Some(held) => held.since,
            None => {
                self.keep_an_owner(tx, user.id).await?;
                self.now()
            }
        };
        tx.set_suspended(
            user.id,
            Some(Suspended {
                since,
                by_directory,
            }),
        )
        .await?;
        if user.suspended.is_none() {
            let data = suspension_event(user, by_directory);
            self.emit(tx, EventType::UserSuspended, data).await?;
        }
        Ok(true)
    }

    /// Lifts the suspension of `user` inside `tx`; `false` when there is
    /// none.
    pub(super) async fn reactivate_in(&self, tx: &mut Tx, user: &User) -> Result<bool, Error> {
        let Some(held) = user.suspended else {
            return Ok(false);
        };
        tx.set_suspended(user.id, None).await?;
        let data = suspension_event(user, held.by_directory);
        self.emit(tx, EventType::UserReactivated, data).await?;
        Ok(true)
    }

    /// Refuses, inside `tx`, what would take the last owner who is not
    /// suspended out of that role: suspending them, deleting them, taking
    /// the role away.
    ///
    /// # Errors
    ///
    /// [`Error::LastOwner`], [`Error::Store`].
    pub(super) async fn keep_an_owner(&self, tx: &mut Tx, user: UserId) -> Result<(), Error> {
        let owners = tx.active_owners(self.org).await?;
        if owners.contains(&user) && owners.len() == 1 {
            return Err(Error::LastOwner);
        }
        Ok(())
    }

    /// Suspended people, by name.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn suspended_users(&self) -> Result<Vec<SuspendedUser>, Error> {
        Ok(self
            .users()
            .await?
            .into_iter()
            .filter_map(|user| {
                user.suspended.map(|held| SuspendedUser {
                    user: user.id,
                    name: user.name.to_string(),
                    since: held.since.0,
                    by_directory: held.by_directory,
                })
            })
            .collect())
    }
}

impl User {
    /// Refuses the sign-in of a suspended person.
    pub(super) fn may_sign_in(&self) -> Result<(), Error> {
        if self.suspended.is_some() {
            tracing::info!(user = %self.id, "sign-in of a suspended person refused");
            return Err(Error::Login(LoginRejection::NotAllowed));
        }
        Ok(())
    }
}

fn suspension_event(user: &User, by_directory: bool) -> EventData {
    let reason = match actor() {
        Some(Actor::Token(_)) => "token",
        Some(Actor::Directory) => "scim",
        None if by_directory => "scim",
        Some(Actor::User(_)) | None => "admin",
    };
    EventData {
        user: Some(super::webhooks::Named::new(user.id, user.name.to_string())),
        reason: Some(reason.to_owned()),
        ..EventData::default()
    }
}
