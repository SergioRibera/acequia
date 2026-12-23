//! The directory's people and their accounts.

use acequia_core::{LocalId, UserId};

use super::{
    OnDeactivate, PEOPLE_MAX, SCIM_PAGE_MAX, ScimError, ScimEventKind, ScimPerson, ScimTarget,
    ScimUser,
};
use crate::error::Error;
use crate::model::{Clock, ExternalIdentity, InviteTarget, User, UserKind, UserName};
use crate::service::Coordinator;
use crate::service::webhooks::{Actor, acting};
use crate::store::{Changed, ScimKey, Tx};

/// Longest text the directory may set.
const TEXT_MAX: usize = 255;

impl<C: Clock> Coordinator<C> {
    /// The people `key` selects, after the first `skip`, at most `limit`;
    /// and how many it selects in all.
    pub(crate) async fn scim_users(
        &self,
        key: ScimKey<'_>,
        skip: u32,
        limit: u32,
    ) -> Result<(Vec<ScimUser>, u32), ScimError> {
        let mut tx = self.store.read().await?;
        let total = tx.count_scim_users(self.org, key).await?;
        let users = tx
            .scim_users(self.org, key, skip, limit.min(SCIM_PAGE_MAX))
            .await?;
        tx.commit().await?;
        Ok((users, total))
    }

    /// People an administrator has to tell from accounts that exist.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn scim_unlinked(&self) -> Result<Vec<ScimUser>, Error> {
        let mut tx = self.store.read().await?;
        let users = tx.unlinked_scim_users(self.org).await?;
        tx.commit().await?;
        Ok(users)
    }

    /// Adds a person: an account of their own, one the directory had told
    /// about before, or a record that waits for an administrator.
    pub(crate) async fn scim_create_user(&self, person: ScimPerson) -> Result<ScimUser, ScimError> {
        let subject = person.user_name.clone();
        let done = acting(Actor::Directory, self.create_person(person)).await;
        self.note_refusal(&subject, done).await
    }

    /// Changes a person as `edit` says.
    pub(crate) async fn scim_update_user(
        &self,
        id: LocalId,
        edit: impl FnOnce(&mut ScimPerson) -> Result<(), ScimError>,
    ) -> Result<ScimUser, ScimError> {
        let mut subject = String::new();
        let done = acting(Actor::Directory, async {
            let mut tx = self.directory_write().await?;
            let before = self.live_person(&mut tx, id).await?;
            subject.clone_from(&before.person.user_name);
            let mut after = before.clone();
            edit(&mut after.person)?;
            after.person.check()?;
            if after == before {
                return Ok(before);
            }
            self.check_person_free(&mut tx, &after).await?;
            after.updated_at = self.now();
            tx.put_scim_user(self.org, &after).await?;
            self.follow_person(&mut tx, &before.person, &after).await?;
            tx.commit().await?;
            Ok(after)
        })
        .await;
        self.note_refusal(&subject, done).await
    }

    /// Deletes a person: they lose their access as when turned off, and the
    /// account stays.
    pub(crate) async fn scim_delete_user(&self, id: LocalId) -> Result<(), ScimError> {
        let mut subject = String::new();
        let done = acting(Actor::Directory, async {
            let mut tx = self.directory_write().await?;
            let before = self.live_person(&mut tx, id).await?;
            subject.clone_from(&before.person.user_name);
            for group in tx.scim_groups_with(self.org, id).await? {
                tx.set_scim_member(self.org, group.id, id, false).await?;
                if let (ScimTarget::Group(target), Some(account)) = (group.target, before.account) {
                    tx.remove_user_group(account, target).await?;
                }
            }
            if before.account.is_none() {
                tx.delete_scim_user(self.org, id).await?;
                tx.commit().await?;
                return Ok(());
            }
            let mut after = before.clone();
            after.person.active = false;
            after.deleted_at = Some(self.now());
            tx.put_scim_user(self.org, &after).await?;
            self.follow_person(&mut tx, &before.person, &after).await?;
            tx.commit().await?;
            Ok(())
        })
        .await;
        self.note_refusal(&subject, done).await
    }

    /// Says that the person `text` (their id or user name) is the account
    /// that shares their address: the directory manages it from now on, and
    /// what it says about them applies at once.
    ///
    /// # Errors
    ///
    /// [`ScimError::NotFound`] when nobody waits by that name or the
    /// account is gone, [`ScimError::LastOwner`], [`ScimError::Other`].
    pub async fn scim_link(&self, text: &str) -> Result<(ScimUser, User), ScimError> {
        let mut tx = self.directory_write().await?;
        self.live_connection(&mut tx).await?;
        let mut person = self.unlinked_person(&mut tx, text).await?;
        let candidate = person.candidate.take().ok_or(ScimError::NotFound)?;
        let account = tx.user(candidate).await?.ok_or(ScimError::NotFound)?;
        self.link_person(&mut tx, &mut person, &account).await?;
        self.scim_audit(&mut tx, "scim.link", &account.id.to_string())
            .await?;
        tx.commit().await?;
        Ok((person, account))
    }

    /// Says that the person `text` is somebody else than the account that
    /// shares their address: they get an account of their own.
    ///
    /// # Errors
    ///
    /// [`ScimError::NotFound`], [`ScimError::Other`].
    pub async fn scim_separate(&self, text: &str) -> Result<(ScimUser, User), ScimError> {
        let mut tx = self.directory_write().await?;
        self.live_connection(&mut tx).await?;
        let mut person = self.unlinked_person(&mut tx, text).await?;
        person.candidate = None;
        let account = self.open_account(&mut tx, &mut person).await?;
        self.scim_audit(&mut tx, "scim.separate", &account.id.to_string())
            .await?;
        tx.commit().await?;
        Ok((person, account))
    }

    async fn create_person(&self, person: ScimPerson) -> Result<ScimUser, ScimError> {
        person.check()?;
        let now = self.now();
        let mut tx = self.directory_write().await?;
        if tx.count_scim_users(self.org, ScimKey::All).await? >= PEOPLE_MAX {
            return Err(ScimError::TooMany("people"));
        }
        let known = match &person.external_id {
            Some(external) => tx.scim_user_by_external_id(self.org, external).await?,
            None => None,
        };
        if let Some(mut known) = known {
            if known.deleted_at.is_none() {
                return Err(taken("externalId"));
            }
            // The same person again: the account they had.
            let before = std::mem::replace(&mut known.person, person);
            known.deleted_at = None;
            known.updated_at = now;
            self.check_person_free(&mut tx, &known).await?;
            tx.put_scim_user(self.org, &known).await?;
            self.follow_person(&mut tx, &before, &known).await?;
            tx.commit().await?;
            return Ok(known);
        }
        let mut user = ScimUser {
            id: LocalId::random().map_err(Error::Randomness)?,
            account: None,
            candidate: None,
            person,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.check_person_free(&mut tx, &user).await?;
        if let Some(account) = self.account_signing_in_as(&mut tx, &user.person).await? {
            self.link_person(&mut tx, &mut user, &account).await?;
            tx.commit().await?;
            return Ok(user);
        }
        let alike = tx.accounts_like(self.org, &user.person.addresses()).await?;
        if let Some(&candidate) = alike.first() {
            user.candidate = Some(candidate);
            tx.put_scim_user(self.org, &user).await?;
            self.scim_event(
                &mut tx,
                ScimEventKind::UserUnlinked,
                &user.person.user_name,
                format!("the account {candidate} shares their address or name"),
                0,
            )
            .await?;
        } else {
            self.open_account(&mut tx, &mut user).await?;
        }
        tx.commit().await?;
        Ok(user)
    }

    /// The account that signs in as this person, when the operator said
    /// which sign-in provider has the same ids as the directory.
    async fn account_signing_in_as(
        &self,
        tx: &mut Tx,
        person: &ScimPerson,
    ) -> Result<Option<User>, Error> {
        let Some(identity) = self.sign_in_identity(person) else {
            return Ok(None);
        };
        let Some(account) = tx.user_by_identity(self.org, &identity).await? else {
            return Ok(None);
        };
        let managed = tx
            .scim_user_of(account.id)
            .await?
            .is_some_and(|other| other.deleted_at.is_none());
        Ok((!managed).then_some(account))
    }

    fn sign_in_identity(&self, person: &ScimPerson) -> Option<ExternalIdentity> {
        Some(ExternalIdentity {
            provider: self.scim_identities.clone()?,
            subject: person.external_id.clone()?,
        })
    }

    /// Creates the account of a new person.
    async fn open_account(&self, tx: &mut Tx, user: &mut ScimUser) -> Result<User, ScimError> {
        let name = match self.free_name(tx, &user.person.user_name).await? {
            Some(name) => name,
            None => self
                .free_name(tx, "user")
                .await?
                .expect("invariant: `user` is a valid user name"),
        };
        let mut identity = self.sign_in_identity(&user.person);
        if let Some(wanted) = &identity
            && tx.user_by_identity(self.org, wanted).await?.is_some()
        {
            identity = None;
        }
        let account = self
            .insert_user(tx, name, UserKind::Member { identity }, false)
            .await?;
        user.account = Some(account.id);
        tx.put_scim_user(self.org, user).await?;
        self.scim_audit(tx, "scim.user-create", &account.id.to_string())
            .await?;
        self.scim_event(
            tx,
            ScimEventKind::UserCreated,
            &user.person.user_name,
            format!("account {}", account.id),
            0,
        )
        .await?;
        self.apply_backlog(tx, user, &account).await?;
        Ok(account)
    }

    /// Makes `account` the account of `user`.
    async fn link_person(
        &self,
        tx: &mut Tx,
        user: &mut ScimUser,
        account: &User,
    ) -> Result<(), ScimError> {
        if let Some(former) = tx.scim_user_of(account.id).await? {
            if former.deleted_at.is_none() {
                return Err(taken("account"));
            }
            tx.delete_scim_user(self.org, former.id).await?;
        }
        user.account = Some(account.id);
        user.updated_at = self.now();
        tx.put_scim_user(self.org, user).await?;
        self.scim_event(
            tx,
            ScimEventKind::UserLinked,
            &user.person.user_name,
            format!("account {}", account.id),
            0,
        )
        .await?;
        self.apply_backlog(tx, user, account).await
    }

    /// Applies to a new or newly linked account what the directory said
    /// about its person meanwhile.
    async fn apply_backlog(
        &self,
        tx: &mut Tx,
        user: &ScimUser,
        account: &User,
    ) -> Result<(), ScimError> {
        for group in tx.scim_groups_with(self.org, user.id).await? {
            if let ScimTarget::Group(target) = group.target {
                tx.add_user_group(account.id, target).await?;
            }
        }
        self.follow_access(tx, user).await
    }

    /// Applies to the account what changed in its person since `before`.
    /// Only a change of `active` touches their access: an identity provider
    /// repeating what it said before does not undo the operator.
    async fn follow_person(
        &self,
        tx: &mut Tx,
        before: &ScimPerson,
        after: &ScimUser,
    ) -> Result<(), ScimError> {
        let Some(account) = after.account else {
            return Ok(());
        };
        if before.user_name != after.person.user_name {
            self.follow_name(tx, account, before, &after.person).await?;
        }
        let details = ScimPerson {
            active: before.active,
            ..after.person.clone()
        };
        if details != *before {
            let kind = ScimEventKind::UserUpdated;
            self.scim_event(tx, kind, &after.person.user_name, "", 0)
                .await?;
        }
        if before.active == after.person.active {
            return Ok(());
        }
        self.follow_access(tx, after).await
    }

    /// Renames the account with its person, unless it goes by another name
    /// than the directory's or the new one is taken.
    async fn follow_name(
        &self,
        tx: &mut Tx,
        account: UserId,
        before: &ScimPerson,
        after: &ScimPerson,
    ) -> Result<(), Error> {
        let mut user = self.load_user(tx, account).await?;
        let Ok(name) = UserName::try_from(after.user_name.as_str()) else {
            return Ok(());
        };
        if user.name.as_str() != before.user_name
            || tx.user_by_name(self.org, &name).await?.is_some()
        {
            return Ok(());
        }
        user.name = name;
        tx.update_user(&user).await?;
        tx.record(Changed::User(account));
        Ok(())
    }

    /// Lets the account of `user` in or keeps it out, as the directory says
    /// now.
    async fn follow_access(&self, tx: &mut Tx, user: &ScimUser) -> Result<(), ScimError> {
        let Some(account) = user.account else {
            return Ok(());
        };
        let found = self.load_user(tx, account).await?;
        let subject = &user.person.user_name;
        let id = account.to_string();
        let devices = tx.live_device_count(account).await?;
        if user.person.active {
            // An administrator's suspension is theirs to lift.
            if found.suspended.is_some_and(|held| held.by_directory)
                && self.reactivate_in(tx, &found).await?
            {
                self.scim_audit(tx, "user.reactivate", &id).await?;
                let kind = ScimEventKind::UserReactivated;
                self.scim_event(tx, kind, subject, "", devices).await?;
            }
            return Ok(());
        }
        let suspended = match self.suspend_in(tx, &found, true).await {
            Err(Error::LastOwner) => return Err(ScimError::LastOwner),
            suspended => suspended?,
        };
        if suspended {
            self.scim_audit(tx, "user.suspend", &id).await?;
        }
        match self.live_connection(tx).await?.on_deactivate {
            OnDeactivate::Suspend if !suspended => {}
            OnDeactivate::Suspend => {
                let kind = ScimEventKind::UserSuspended;
                self.scim_event(tx, kind, subject, "", devices).await?;
            }
            OnDeactivate::Revoke => {
                self.revoke_everything_of(tx, account).await?;
                let kind = ScimEventKind::UserRevoked;
                self.scim_event(tx, kind, subject, "", devices).await?;
            }
        }
        Ok(())
    }

    /// Revokes the devices of `account` and the invitations that would add
    /// others.
    async fn revoke_everything_of(&self, tx: &mut Tx, account: UserId) -> Result<(), Error> {
        let now = self.now();
        for device in tx.devices(self.org).await? {
            if device.owner == account && device.revoked_at.is_none() {
                let id = device.id.to_string();
                self.revoke_in(tx, device, "scim", now).await?;
                self.scim_audit(tx, "device.revoke", &id).await?;
            }
        }
        for invite in tx.invites(self.org).await? {
            if invite.target == InviteTarget::User(account) && invite.revoked_at.is_none() {
                let id = invite.id.to_string();
                self.revoke_invite_in(tx, invite).await?;
                self.scim_audit(tx, "invite.revoke", &id).await?;
            }
        }
        Ok(())
    }

    async fn live_person(&self, tx: &mut Tx, id: LocalId) -> Result<ScimUser, ScimError> {
        tx.scim_users(self.org, ScimKey::Id(id), 0, 1)
            .await?
            .pop()
            .ok_or(ScimError::NotFound)
    }

    async fn unlinked_person(&self, tx: &mut Tx, text: &str) -> Result<ScimUser, ScimError> {
        let name = text.to_lowercase();
        tx.unlinked_scim_users(self.org)
            .await?
            .into_iter()
            .find(|user| user.id.to_string() == text || user.person.name_key() == name)
            .ok_or(ScimError::NotFound)
    }

    /// Nobody else in the directory has the user name or external id of
    /// `user`.
    async fn check_person_free(&self, tx: &mut Tx, user: &ScimUser) -> Result<(), ScimError> {
        let key = user.person.name_key();
        let named = tx
            .scim_users(self.org, ScimKey::UserName(&key), 0, 1)
            .await?;
        if named.iter().any(|other| other.id != user.id) {
            return Err(taken("userName"));
        }
        if let Some(external) = &user.person.external_id
            && tx
                .scim_user_by_external_id(self.org, external)
                .await?
                .is_some_and(|other| other.id != user.id)
        {
            return Err(taken("externalId"));
        }
        Ok(())
    }

    /// Records a refusal somebody has to look at.
    pub(super) async fn note_refusal<T>(
        &self,
        subject: &str,
        done: Result<T, ScimError>,
    ) -> Result<T, ScimError> {
        if let Err(
            error @ (ScimError::LastOwner | ScimError::Uniqueness(_) | ScimError::TooMany(_)),
        ) = &done
        {
            self.scim_rejected(subject, error).await;
        }
        done
    }
}

pub(super) fn taken(what: &str) -> ScimError {
    ScimError::Uniqueness(format!("another resource has that {what}"))
}

/// Refuses text that is empty, too long or carries control characters.
pub(super) fn check_text(what: &str, text: &str) -> Result<(), ScimError> {
    if text.trim().is_empty() || text.len() > TEXT_MAX || text.chars().any(char::is_control) {
        return Err(ScimError::InvalidValue(format!(
            "{what} must have 1 to {TEXT_MAX} bytes and no control characters"
        )));
    }
    Ok(())
}

impl ScimPerson {
    fn check(&self) -> Result<(), ScimError> {
        check_text("userName", &self.user_name)?;
        for (what, value) in [
            ("externalId", &self.external_id),
            ("displayName", &self.display_name),
            ("name.givenName", &self.given_name),
            ("name.familyName", &self.family_name),
            ("emails.value", &self.email),
        ] {
            if let Some(value) = value {
                check_text(what, value)?;
            }
        }
        Ok(())
    }
}
