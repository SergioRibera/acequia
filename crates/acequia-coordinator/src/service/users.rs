//! Users, placeholders and their group memberships.

use std::collections::BTreeSet;

use acequia_core::{GroupId, LocalId, UserId};

use acequia_core::control::admin::Role;
use acequia_policy::rules::Target;

use super::{Coordinator, Reach, is_id};
use crate::error::Error;
use crate::model::{Clock, ExternalIdentity, User, UserKind, UserName};
use crate::store::{Changed, Tx};

/// Attempts at a free random placeholder name before giving up.
const RANDOM_NAME_ATTEMPTS: usize = 8;

/// Who takes over a placeholder's devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimTarget {
    /// An existing member absorbs the placeholder.
    User(UserId),
    /// The person logged in with this provider account: the account's user
    /// absorbs the placeholder, or the placeholder becomes that user when
    /// the account is new.
    Identity {
        /// The provider account.
        identity: ExternalIdentity,
        /// New name when the placeholder is converted; `None` keeps it.
        name: Option<UserName>,
    },
}

impl<C: Clock> Coordinator<C> {
    /// Creates a member.
    ///
    /// # Errors
    ///
    /// [`Error::UserNameTaken`], [`Error::IdentityTaken`], [`Error::Store`].
    pub async fn create_user(
        &self,
        name: UserName,
        admin: bool,
        identity: Option<ExternalIdentity>,
    ) -> Result<User, Error> {
        let mut tx = self.directory_write().await?;
        if let Some(identity) = &identity {
            self.check_identity_free(&mut tx, identity).await?;
        }
        let user = self
            .insert_user(&mut tx, name, UserKind::Member { identity }, admin)
            .await?;
        tx.commit().await?;
        tracing::info!(user = %user.id, name = %user.name, "user created");
        Ok(user)
    }

    /// Every user, by name.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn users(&self) -> Result<Vec<User>, Error> {
        let mut tx = self.store.read().await?;
        let users = tx.users(self.org).await?;
        tx.commit().await?;
        Ok(users)
    }

    /// The user named or identified by `text` (`<org>/<local>`).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::Store`].
    pub async fn user(&self, text: &str) -> Result<User, Error> {
        let mut tx = self.store.read().await?;
        let user = self.find_user(&mut tx, text).await?;
        tx.commit().await?;
        Ok(user)
    }

    /// Renames a user.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::UserNameTaken`], [`Error::Store`].
    pub async fn rename_user(&self, user: UserId, name: UserName) -> Result<User, Error> {
        self.rename_user_within(user, name, Reach::Anyone).await
    }

    /// Renames a user within `reach`.
    pub(crate) async fn rename_user_within(
        &self,
        user: UserId,
        name: UserName,
        reach: Reach,
    ) -> Result<User, Error> {
        let mut tx = self.directory_write().await?;
        let mut current = self.load_user(&mut tx, user).await?;
        self.check_reach(&mut tx, user, reach).await?;
        if current.name != name {
            self.check_name_free(&mut tx, &name).await?;
            current.name = name;
            tx.update_user(&current).await?;
            // Netmaps carry the names of their peers' owners.
            tx.record(Changed::User(user));
        }
        tx.commit().await?;
        Ok(current)
    }

    /// Grants or removes organization admin rights.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::Store`].
    pub async fn set_admin(&self, user: UserId, admin: bool) -> Result<User, Error> {
        let mut tx = self.directory_write().await?;
        let mut current = self.load_user(&mut tx, user).await?;
        current.admin = admin;
        tx.update_user(&current).await?;
        tx.commit().await?;
        tracing::info!(%user, admin, "admin rights changed");
        Ok(current)
    }

    /// Deletes a user without live devices (its revoked devices go too), as
    /// the server operator: whatever rules name them.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::UserOwnsDevices`], [`Error::Store`].
    pub async fn delete_user(&self, user: UserId) -> Result<(), Error> {
        let mut tx = self.directory_write().await?;
        self.load_user(&mut tx, user).await?;
        let count = tx.live_device_count(user).await?;
        if count > 0 {
            return Err(Error::UserOwnsDevices { user, count });
        }
        tx.delete_user(user).await?;
        tx.commit().await?;
        tracing::info!(%user, "user deleted");
        Ok(())
    }

    /// Deletes a user without live devices, without roles and named by no
    /// rule, as the admin API does: roles are taken away first by a role
    /// change (approved like any other), so deleting an account never
    /// removes rights unseen, and the organization always keeps an owner;
    /// rules naming the person are edited first. Decided in the deleting
    /// transaction, so concurrent deletions cannot race past it.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::LastOwner`], [`Error::HoldsRoles`],
    /// [`Error::UserOwnsDevices`], [`Error::NamedByRules`], [`Error::Store`].
    pub(crate) async fn delete_member(&self, user: UserId) -> Result<(), Error> {
        let mut tx = self.directory_write().await?;
        self.load_user(&mut tx, user).await?;
        let roles = tx.roles_of(user).await?;
        if roles.contains(&Role::Owner) {
            self.keep_an_owner(&mut tx, user).await?;
        }
        if !roles.is_empty() {
            return Err(Error::HoldsRoles(user));
        }
        let count = tx.live_device_count(user).await?;
        if count > 0 {
            return Err(Error::UserOwnsDevices { user, count });
        }
        self.check_unnamed(&mut tx, Target::User(user)).await?;
        tx.delete_user(user).await?;
        tx.commit().await?;
        tracing::info!(%user, "user deleted");
        Ok(())
    }

    /// Adds `user` to `group`; `false` when it already was a member.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::UnknownGroup`],
    /// [`Error::GroupManagedByDirectory`], [`Error::Store`].
    pub async fn add_user_to_group(&self, user: UserId, group: GroupId) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        self.load_user(&mut tx, user).await?;
        self.load_group(&mut tx, group).await?;
        self.check_group_unmanaged(&mut tx, group).await?;
        let added = tx.add_user_group(user, group).await?;
        tx.commit().await?;
        Ok(added)
    }

    /// Removes `user` from `group`; `false` when it was not a member.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::UnknownGroup`],
    /// [`Error::GroupManagedByDirectory`], [`Error::Store`].
    pub async fn remove_user_from_group(
        &self,
        user: UserId,
        group: GroupId,
    ) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        self.load_user(&mut tx, user).await?;
        self.load_group(&mut tx, group).await?;
        self.check_group_unmanaged(&mut tx, group).await?;
        let removed = tx.remove_user_group(user, group).await?;
        tx.commit().await?;
        Ok(removed)
    }

    /// Replaces a placeholder with a real identity; its devices, group
    /// memberships and pending invites stay. Returns the surviving user.
    ///
    /// Policies that name the placeholder's id directly stop matching when it
    /// is merged into another user; group-based policies keep working.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::NotPlaceholder`],
    /// [`Error::PlaceholderTarget`], [`Error::UserNameTaken`],
    /// [`Error::UserSuspended`] when the placeholder is, [`Error::Store`].
    pub async fn claim_placeholder(
        &self,
        placeholder: UserId,
        target: ClaimTarget,
    ) -> Result<User, Error> {
        let mut tx = self.directory_write().await?;
        let survivor = self.claim_in(&mut tx, placeholder, target).await?;
        tx.commit().await?;
        tracing::info!(%placeholder, user = %survivor.id, "placeholder claimed");
        Ok(survivor)
    }

    /// [`Self::claim_placeholder`] inside `tx`.
    pub(super) async fn claim_in(
        &self,
        tx: &mut Tx,
        placeholder: UserId,
        target: ClaimTarget,
    ) -> Result<User, Error> {
        let mut current = self.load_user(tx, placeholder).await?;
        if current.kind != UserKind::Placeholder {
            return Err(Error::NotPlaceholder(placeholder));
        }
        if current.suspended.is_some() {
            // Their devices would come back with whoever takes them over.
            return Err(Error::UserSuspended(placeholder));
        }
        match target {
            ClaimTarget::User(user) => {
                let survivor = self.load_user(tx, user).await?;
                Self::absorb(tx, placeholder, survivor).await
            }
            ClaimTarget::Identity { identity, name } => {
                if let Some(survivor) = tx.user_by_identity(self.org, &identity).await? {
                    Self::absorb(tx, placeholder, survivor).await
                } else {
                    if let Some(name) = name
                        && name != current.name
                    {
                        self.check_name_free(tx, &name).await?;
                        current.name = name;
                    }
                    current.kind = UserKind::Member {
                        identity: Some(identity),
                    };
                    tx.update_user(&current).await?;
                    Ok(current)
                }
            }
        }
    }

    /// Moves everything of `placeholder` to the member `survivor` and
    /// deletes the placeholder.
    async fn absorb(tx: &mut Tx, placeholder: UserId, survivor: User) -> Result<User, Error> {
        if survivor.kind == UserKind::Placeholder {
            return Err(Error::PlaceholderTarget(survivor.id));
        }
        tx.reassign_user(placeholder, survivor.id).await?;
        tx.delete_user(placeholder).await?;
        tx.user(survivor.id)
            .await?
            .ok_or_else(|| Error::UnknownUser(survivor.id.to_string()))
    }

    /// Creates a placeholder named `name`, or returns the existing
    /// placeholder of that name.
    pub(super) async fn named_placeholder(
        &self,
        tx: &mut Tx,
        name: UserName,
    ) -> Result<User, Error> {
        match tx.user_by_name(self.org, &name).await? {
            Some(user) if user.kind == UserKind::Placeholder => Ok(user),
            Some(_) => Err(Error::UserNameTaken(name)),
            None => {
                self.insert_user(tx, name, UserKind::Placeholder, false)
                    .await
            }
        }
    }

    /// Creates a placeholder with a fresh `guest-…` name.
    pub(super) async fn random_placeholder(&self, tx: &mut Tx) -> Result<User, Error> {
        let mut attempts = 0;
        loop {
            let suffix = LocalId::random().map_err(Error::Randomness)?.to_string();
            let name = UserName::try_from(format!("guest-{}", &suffix[..8]))
                .expect("invariant: `guest-` plus hex digits is a valid user name");
            if tx.user_by_name(self.org, &name).await?.is_none() {
                return self
                    .insert_user(tx, name, UserKind::Placeholder, false)
                    .await;
            }
            attempts += 1;
            if attempts == RANDOM_NAME_ATTEMPTS {
                return Err(Error::UserNameTaken(name));
            }
        }
    }

    pub(super) async fn find_user(&self, tx: &mut Tx, text: &str) -> Result<User, Error> {
        let unknown = || Error::UnknownUser(text.to_owned());
        let user = if is_id(text) {
            let id: UserId = text.parse().map_err(|_| unknown())?;
            if id.org() == self.org {
                tx.user(id).await?
            } else {
                None
            }
        } else {
            let name = UserName::try_from(text).map_err(|_| unknown())?;
            tx.user_by_name(self.org, &name).await?
        };
        user.ok_or_else(unknown)
    }

    pub(super) async fn load_user(&self, tx: &mut Tx, id: UserId) -> Result<User, Error> {
        if id.org() != self.org {
            return Err(Error::UnknownUser(id.to_string()));
        }
        tx.user(id)
            .await?
            .ok_or_else(|| Error::UnknownUser(id.to_string()))
    }

    pub(super) async fn insert_user(
        &self,
        tx: &mut Tx,
        name: UserName,
        kind: UserKind,
        admin: bool,
    ) -> Result<User, Error> {
        self.check_name_free(tx, &name).await?;
        let user = User {
            id: UserId::random(self.org).map_err(Error::Randomness)?,
            name,
            kind,
            admin,
            groups: BTreeSet::new(),
            created_at: self.now(),
            suspended: None,
        };
        tx.insert_user(&user).await?;
        let data = super::webhooks::EventData {
            user: Some(super::webhooks::Named::new(user.id, user.name.to_string())),
            ..super::webhooks::EventData::default()
        };
        self.emit(
            tx,
            acequia_core::control::admin::EventType::UserCreated,
            data,
        )
        .await?;
        Ok(user)
    }

    /// `wanted` made into a user name nobody has: as is when free, else
    /// with `-2` to `-9`, else with a random suffix; `None` when `wanted`
    /// is not a name at all.
    pub(super) async fn free_name(
        &self,
        tx: &mut Tx,
        wanted: &str,
    ) -> Result<Option<UserName>, Error> {
        let base: String = wanted.trim().chars().take(56).collect();
        let Ok(name) = UserName::try_from(base.as_str()) else {
            return Ok(None);
        };
        if tx.user_by_name(self.org, &name).await?.is_none() {
            return Ok(Some(name));
        }
        for n in 2..=9 {
            let candidate = UserName::try_from(format!("{base}-{n}"))
                .map_err(|_| Error::UserNameTaken(name.clone()))?;
            if tx.user_by_name(self.org, &candidate).await?.is_none() {
                return Ok(Some(candidate));
            }
        }
        for _ in 0..RANDOM_NAME_ATTEMPTS {
            let suffix = LocalId::random().map_err(Error::Randomness)?.to_string();
            let candidate = UserName::try_from(format!("{base}-{}", &suffix[..6]))
                .map_err(|_| Error::UserNameTaken(name.clone()))?;
            if tx.user_by_name(self.org, &candidate).await?.is_none() {
                return Ok(Some(candidate));
            }
        }
        Err(Error::UserNameTaken(name))
    }

    async fn check_name_free(&self, tx: &mut Tx, name: &UserName) -> Result<(), Error> {
        if tx.user_by_name(self.org, name).await?.is_some() {
            return Err(Error::UserNameTaken(name.clone()));
        }
        Ok(())
    }

    async fn check_identity_free(
        &self,
        tx: &mut Tx,
        identity: &ExternalIdentity,
    ) -> Result<(), Error> {
        if tx.user_by_identity(self.org, identity).await?.is_some() {
            return Err(Error::IdentityTaken {
                provider: identity.provider.clone(),
                subject: identity.subject.clone(),
            });
        }
        Ok(())
    }
}
