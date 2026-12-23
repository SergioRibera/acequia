//! The organization's directory: people and groups an identity provider
//! keeps in step over SCIM 2.0 ([`crate::scim`] speaks the protocol).
//!
//! What the provider says is kept in records of its own, next to the
//! accounts and groups it is about:
//!
//! - **People.** A new person becomes an account, unless an account with
//!   their address or name exists: then an administrator says whether it is
//!   the same person, and until then the record changes nothing. A person
//!   the provider turns off, or deletes, is suspended ([`super::suspension`])
//!   or, when the operator chose so, also loses devices and invitations.
//!   Accounts are never deleted.
//! - **Groups.** They change nothing until the operator maps one to a group,
//!   whose people are then the provider's.
//! - **Roles** are never the provider's to give or take.
//!
//! The provider never takes away the last owner's access, lifts only the
//! suspensions it made, and manages nobody once disconnected.

mod groups;
mod people;

pub use groups::MapTo;

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use acequia_core::control::admin::{AdminEvent, EventType, Notice, Role};
use acequia_core::{GroupId, LocalId, ScimToken, TokenVerifier, UserId};

use super::Coordinator;
use super::admin::{Audience, Dispatch};
use super::webhooks::{Actor, EventData, actor};
use crate::error::Error;
use crate::model::{Clock, Timestamp, User};
use crate::store::{ConnectionRow, ScimKey, StoreError, Tx};

/// The token before a rotation works for this long.
pub const SCIM_ROTATION_GRACE_SECS: i64 = 3_600;
/// Refused tokens in a row that make a connection failing.
pub const SCIM_FAILURES: u32 = 5;
/// A connection is failing this long after a refused token without a good
/// call since.
pub const SCIM_FAILING_AFTER_SECS: i64 = 2 * 3_600;
/// Directory events are kept this long.
pub const SCIM_EVENT_RETENTION_SECS: i64 = 90 * 86_400;
/// People or groups in one page at most.
pub const SCIM_PAGE_MAX: u32 = 200;
/// Directory groups mapped to a group at most.
pub const SCIM_MAPPED_MAX: usize = 2_000;
/// People and groups a directory may hold.
const PEOPLE_MAX: u32 = 100_000;
const GROUPS_MAX: u32 = 10_000;
/// The time of the last good call is written at most this often.
const SEEN_EVERY_SECS: i64 = 60;

/// Text that names none of a fixed set of values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("must be {0}")]
pub struct UnknownValue(&'static str);

/// Whose directory it is, for people to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScimProvider {
    /// Okta.
    Okta,
    /// Microsoft Entra ID.
    Entra,
    /// Authentik.
    Authentik,
    /// Any other SCIM 2.0 client.
    Generic,
}

impl ScimProvider {
    /// Its stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Okta => "okta",
            Self::Entra => "entra",
            Self::Authentik => "authentik",
            Self::Generic => "generic",
        }
    }
}

impl FromStr for ScimProvider {
    type Err = UnknownValue;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        [Self::Okta, Self::Entra, Self::Authentik, Self::Generic]
            .into_iter()
            .find(|provider| provider.as_str() == text)
            .ok_or(UnknownValue("okta, entra, authentik or generic"))
    }
}

impl fmt::Display for ScimProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What happens to somebody the directory turns off or deletes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnDeactivate {
    /// They are suspended: everything returns with them.
    #[default]
    Suspend,
    /// They are suspended, and their devices and invitations revoked: only
    /// the account returns.
    Revoke,
}

impl OnDeactivate {
    /// Its stored spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Revoke => "revoke",
        }
    }
}

impl FromStr for OnDeactivate {
    type Err = UnknownValue;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        [Self::Suspend, Self::Revoke]
            .into_iter()
            .find(|what| what.as_str() == text)
            .ok_or(UnknownValue("suspend or revoke"))
    }
}

/// How the connection does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScimState {
    /// No good call yet.
    Waiting,
    /// The last calls were good.
    Connected,
    /// The provider's calls carry a token that is no longer good.
    Failing,
    /// Disconnected: the records stay and manage nobody.
    Disconnected,
}

impl ScimState {
    /// For people to read.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting for the first call",
            Self::Connected => "connected",
            Self::Failing => "failing",
            Self::Disconnected => "disconnected",
        }
    }
}

/// The connection and what it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScimStatus {
    /// Whose directory it is.
    pub provider: ScimProvider,
    /// How it does.
    pub state: ScimState,
    /// What happens to people it turns off.
    pub on_deactivate: OnDeactivate,
    /// When it was connected.
    pub created_at: Timestamp,
    /// The last good call.
    pub last_success_at: Option<Timestamp>,
    /// People it told about.
    pub people: u32,
    /// Of them, waiting for an administrator to say whose account they are.
    pub unlinked: usize,
    /// Groups it told about.
    pub groups: u32,
}

/// A person as the directory describes them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScimPerson {
    /// The provider's id.
    pub external_id: Option<String>,
    /// Their sign-in name, usually an address; unique whatever its case.
    pub user_name: String,
    /// Their name as shown.
    pub display_name: Option<String>,
    /// Given name.
    pub given_name: Option<String>,
    /// Family name.
    pub family_name: Option<String>,
    /// Their primary address.
    pub email: Option<String>,
    /// Whether they have access.
    pub active: bool,
}

impl ScimPerson {
    /// The user name for comparisons.
    pub(crate) fn name_key(&self) -> String {
        self.user_name.to_lowercase()
    }

    fn addresses(&self) -> BTreeSet<String> {
        [Some(self.user_name.as_str()), self.email.as_deref()]
            .into_iter()
            .flatten()
            .map(str::to_lowercase)
            .collect()
    }

    /// Everything that names them.
    pub(crate) fn names(&self) -> impl Iterator<Item = &str> {
        [
            Some(self.user_name.as_str()),
            self.external_id.as_deref(),
            self.display_name.as_deref(),
            self.email.as_deref(),
        ]
        .into_iter()
        .flatten()
    }
}

/// A person of the directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScimUser {
    /// The id the provider knows them by.
    pub id: LocalId,
    /// Their account; `None` while an administrator has to say whether it
    /// is `candidate`.
    pub account: Option<UserId>,
    /// An account that shares their address or name.
    pub candidate: Option<UserId>,
    /// What the provider says.
    pub person: ScimPerson,
    /// First told about.
    pub created_at: Timestamp,
    /// Last changed.
    pub updated_at: Timestamp,
    /// When the provider deleted them.
    pub deleted_at: Option<Timestamp>,
}

/// What a directory group is mapped to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScimTarget {
    /// Nothing yet.
    Unassigned,
    /// Nothing, by choice.
    Ignored,
    /// The group whose people are this one's.
    Group(GroupId),
}

/// A group of the directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScimGroup {
    /// The id the provider knows it by.
    pub id: LocalId,
    /// The provider's id.
    pub external_id: Option<String>,
    /// Its name.
    pub display_name: String,
    /// Its people ([`ScimUser::id`]).
    pub members: BTreeSet<LocalId>,
    /// What it is mapped to.
    pub target: ScimTarget,
    /// First told about.
    pub created_at: Timestamp,
    /// Last changed.
    pub updated_at: Timestamp,
}

macro_rules! event_kinds {
    ($($variant:ident $name:literal $doc:literal,)*) => {
        /// What the directory did.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum ScimEventKind {
            $(#[doc = $doc] $variant,)*
        }

        impl ScimEventKind {
            /// Its stored spelling.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            pub(crate) fn from_stored(text: &str) -> Option<Self> {
                match text {
                    $($name => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

event_kinds! {
    UserCreated "user_created" "An account was created.",
    UserUpdated "user_updated" "A person's details changed.",
    UserSuspended "user_suspended" "A person was suspended.",
    UserReactivated "user_reactivated" "A person's suspension was lifted.",
    UserRevoked "user_revoked" "A person was suspended and lost devices and invitations.",
    UserLinked "user_linked" "A person was linked to an account that existed.",
    UserUnlinked "user_unlinked" "A person waits for an administrator to say whose account they are.",
    GroupMembers "group_members" "A mapped group's people changed.",
    GroupUnassigned "group_unassigned" "A group arrived that nothing is mapped to.",
    Rejected "rejected" "A change was refused.",
}

/// Something the directory did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScimEvent {
    /// When.
    pub at: Timestamp,
    /// What.
    pub kind: ScimEventKind,
    /// The person's user name or the group's name.
    pub subject: String,
    /// More about it.
    pub detail: String,
    /// Devices that lost or got back their access.
    pub devices: u32,
}

impl ScimEvent {
    /// An id that sorts after those given before it: a synchronisation
    /// records many events within the second `at` tells apart.
    fn next_id() -> Result<LocalId, Error> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let mut id = *LocalId::random().map_err(Error::Randomness)?.as_bytes();
        let nanos = u64::try_from(nanos).unwrap_or(u64::MAX).to_be_bytes();
        for (byte, time) in id.iter_mut().zip(nanos) {
            *byte = time;
        }
        Ok(LocalId::from(id))
    }
}

/// Why a directory call was refused.
#[derive(Debug, thiserror::Error)]
pub enum ScimError {
    /// There is no such person or group.
    #[error("there is no such resource")]
    NotFound,
    /// Another person or group has that name or external id.
    #[error("{0}")]
    Uniqueness(String),
    /// A value is not valid.
    #[error("{0}")]
    InvalidValue(String),
    /// A filter is not one of those supported.
    #[error("{0}")]
    InvalidFilter(String),
    /// A path names nothing that can be changed.
    #[error("{0}")]
    InvalidPath(String),
    /// The body is not what the call takes.
    #[error("{0}")]
    InvalidSyntax(String),
    /// The value never changes.
    #[error("{0} cannot be changed")]
    Mutability(&'static str),
    /// The organization would be left without an owner with access.
    #[error("the organization's last owner with access keeps it")]
    LastOwner,
    /// The directory holds as much as it may.
    #[error("too many {0}")]
    TooMany(&'static str),
    /// Anything else.
    #[error(transparent)]
    Other(#[from] Error),
}

impl From<StoreError> for ScimError {
    fn from(error: StoreError) -> Self {
        Self::Other(error.into())
    }
}

/// How the operator disconnects the directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disconnect {
    /// Whoever it suspended stays suspended; administrators may lift it.
    KeepSuspended,
    /// Whoever it suspended gets their access back.
    Reactivate,
}

/// Whether the directory's calls are served here, and at which URL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ScimServer {
    pub(crate) enabled: bool,
    pub(crate) url: Option<String>,
}

impl<C: Clock> Coordinator<C> {
    /// The sign-in provider, as accounts name it, whose subjects are the
    /// directory's external ids: people the directory creates are the ones
    /// who sign in with it.
    #[must_use]
    pub fn with_scim_identities(mut self, provider: Option<String>) -> Self {
        self.scim_identities = provider;
        self
    }

    /// Whether this coordinator serves the directory's calls, and the URL
    /// to give the provider, for administrators to see.
    #[must_use]
    pub fn with_scim_server(mut self, enabled: bool, url: Option<String>) -> Self {
        self.scim_server = ScimServer { enabled, url };
        self
    }

    /// Connects the organization's directory and returns its token, shown
    /// once. Records of an earlier connection to the same provider are used
    /// again; those of another provider are forgotten.
    ///
    /// # Errors
    ///
    /// [`Error::DirectoryConnected`], [`Error::Store`].
    pub async fn scim_connect(
        &self,
        provider: ScimProvider,
        on_deactivate: OnDeactivate,
    ) -> Result<ScimToken, Error> {
        let mut tx = self.directory_write().await?;
        if let Some(former) = tx.scim_connection(self.org).await? {
            if former.disconnected_at.is_none() {
                return Err(Error::DirectoryConnected);
            }
            if former.provider != provider {
                tx.forget_scim_records(self.org).await?;
            }
        }
        let id = LocalId::random().map_err(Error::Randomness)?;
        let token = ScimToken::generate(id).map_err(Error::Randomness)?;
        let row = ConnectionRow {
            id,
            provider,
            verifier: token.verifier(),
            previous: None,
            on_deactivate,
            created_at: self.now(),
            last_success_at: None,
            failures: 0,
            failing_since: None,
            failing_told: false,
            disconnected_at: None,
        };
        tx.put_scim_connection(self.org, &row).await?;
        self.scim_audit(&mut tx, "scim.connect", provider.as_str())
            .await?;
        tx.commit().await?;
        tracing::info!(%provider, "directory connected");
        Ok(token)
    }

    /// Replaces the directory's token; the previous one works for
    /// [`SCIM_ROTATION_GRACE_SECS`] more.
    ///
    /// # Errors
    ///
    /// [`Error::NoDirectory`], [`Error::Store`].
    pub async fn scim_rotate(&self) -> Result<ScimToken, Error> {
        let mut tx = self.directory_write().await?;
        let mut row = self.live_connection(&mut tx).await?;
        let token = ScimToken::generate(row.id).map_err(Error::Randomness)?;
        let until = Timestamp(self.now().0.saturating_add(SCIM_ROTATION_GRACE_SECS));
        row.previous = Some((row.verifier, until));
        row.verifier = token.verifier();
        tx.put_scim_connection(self.org, &row).await?;
        self.scim_audit(&mut tx, "scim.rotate", row.provider.as_str())
            .await?;
        tx.commit().await?;
        Ok(token)
    }

    /// Changes what happens to people the directory turns off from now on.
    ///
    /// # Errors
    ///
    /// [`Error::NoDirectory`], [`Error::Store`].
    pub async fn scim_set_on_deactivate(&self, what: OnDeactivate) -> Result<(), Error> {
        let mut tx = self.directory_write().await?;
        let mut row = self.live_connection(&mut tx).await?;
        row.on_deactivate = what;
        tx.put_scim_connection(self.org, &row).await?;
        self.scim_audit(&mut tx, "scim.on-deactivate", what.as_str())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Disconnects the directory: its token stops working, and people and
    /// groups are administered here again. Nothing is deleted. Returns who
    /// got their access back.
    ///
    /// # Errors
    ///
    /// [`Error::NoDirectory`], [`Error::Store`].
    pub async fn scim_disconnect(&self, how: Disconnect) -> Result<Vec<UserId>, Error> {
        let mut tx = self.directory_write().await?;
        let mut row = self.live_connection(&mut tx).await?;
        row.disconnected_at = Some(self.now());
        row.previous = None;
        tx.put_scim_connection(self.org, &row).await?;
        let mut back = Vec::new();
        if how == Disconnect::Reactivate {
            for id in tx.suspended_by_directory(self.org).await? {
                let user = self.load_user(&mut tx, id).await?;
                if self.reactivate_in(&mut tx, &user).await? {
                    self.scim_audit(&mut tx, "user.reactivate", &id.to_string())
                        .await?;
                    back.push(id);
                }
            }
        }
        self.scim_audit(&mut tx, "scim.disconnect", row.provider.as_str())
            .await?;
        tx.commit().await?;
        tracing::info!(reactivated = back.len(), "directory disconnected");
        Ok(back)
    }

    /// The directory's connection, if there ever was one.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn scim_status(&self) -> Result<Option<ScimStatus>, Error> {
        let mut tx = self.store.read().await?;
        let Some(row) = tx.scim_connection(self.org).await? else {
            return Ok(None);
        };
        let status = ScimStatus {
            provider: row.provider,
            state: row.state(self.now()),
            on_deactivate: row.on_deactivate,
            created_at: row.created_at,
            last_success_at: row.last_success_at,
            people: tx.count_scim_users(self.org, ScimKey::All).await?,
            unlinked: tx.unlinked_scim_users(self.org).await?.len(),
            groups: tx.count_scim_groups(self.org, ScimKey::All).await?,
        };
        tx.commit().await?;
        Ok(Some(status))
    }

    /// The newest `limit` things the directory did.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn scim_events(&self, limit: u32) -> Result<Vec<ScimEvent>, Error> {
        let mut tx = self.store.read().await?;
        let events = tx.scim_events(self.org, limit).await?;
        tx.commit().await?;
        Ok(events)
    }

    /// Whether `token` is the directory's. One that names the connection
    /// with another secret counts as a failure of it; any other says
    /// nothing about it.
    pub(crate) async fn scim_authenticate(&self, token: &ScimToken) -> Result<bool, Error> {
        let now = self.now();
        let mut tx = self.store.read().await?;
        let row = tx.scim_connection(self.org).await?;
        tx.commit().await?;
        let Some(row) =
            row.filter(|row| row.disconnected_at.is_none() && row.id == token.connection())
        else {
            return Ok(false);
        };
        if !row.accepts(&token.verifier(), now) {
            self.touch_connection(|row| {
                row.failures = row.failures.saturating_add(1);
                row.failing_since.get_or_insert(now);
            })
            .await?;
            return Ok(false);
        }
        let stale = row
            .last_success_at
            .is_none_or(|at| now.0.saturating_sub(at.0) >= SEEN_EVERY_SECS);
        if stale || row.failures > 0 {
            self.touch_connection(|row| {
                row.last_success_at = Some(now);
                row.failures = 0;
                row.failing_since = None;
                row.failing_told = false;
            })
            .await?;
        }
        Ok(true)
    }

    /// Changes the connection's record of its calls. Under the directory's
    /// lock, so a rotation in between is never written over.
    async fn touch_connection(&self, change: impl FnOnce(&mut ConnectionRow)) -> Result<(), Error> {
        let mut tx = self.directory_write().await?;
        let Some(mut row) = tx.scim_connection(self.org).await? else {
            return Ok(());
        };
        change(&mut row);
        tx.put_scim_connection(self.org, &row).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Tells webhooks and returns a notice, once per failing period, that
    /// the directory's calls stopped working, and forgets events past [`SCIM_EVENT_RETENTION_SECS`].
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn sweep_scim(&self) -> Result<Vec<Dispatch>, Error> {
        let now = self.now();
        let mut tx = self.store.read().await?;
        let row = tx.scim_connection(self.org).await?;
        tx.commit().await?;
        let Some(row) = row else {
            return Ok(Vec::new());
        };
        let mut notices = Vec::new();
        if row.state(now) == ScimState::Failing && !row.failing_told {
            notices.extend(self.tell_failing().await?);
        }
        let mut tx = self.store.write().await?;
        let before = Timestamp(now.0.saturating_sub(SCIM_EVENT_RETENTION_SECS));
        tx.prune_scim_events(self.org, before).await?;
        tx.commit().await?;
        Ok(notices)
    }

    /// Marks the failing connection as told, unless another replica did or
    /// it works again.
    async fn tell_failing(&self) -> Result<Option<Dispatch>, Error> {
        let now = self.now();
        let mut tx = self.directory_write().await?;
        let Some(mut row) = tx.scim_connection(self.org).await? else {
            return Ok(None);
        };
        if row.state(now) != ScimState::Failing || row.failing_told {
            return Ok(None);
        }
        row.failing_told = true;
        tx.put_scim_connection(self.org, &row).await?;
        let data = EventData {
            provider: Some(row.provider.as_str().to_owned()),
            last_error: Some("401 invalid token".to_owned()),
            ..EventData::default()
        };
        self.emit(&mut tx, EventType::ScimFailing, data).await?;
        tx.commit().await?;
        tracing::warn!(provider = %row.provider, "the directory's calls carry a token that is not good");
        Ok(Some(Dispatch {
            audience: Audience::Approvers {
                role: Role::PeopleAdmin,
                except: None,
            },
            notice: Notice::Admin(AdminEvent::ScimFailing {
                provider: super::admin::scim::provider(row.provider),
                since: row.failing_since.unwrap_or(now).0,
            }),
        }))
    }

    async fn live_connection(&self, tx: &mut Tx) -> Result<ConnectionRow, Error> {
        tx.scim_connection(self.org)
            .await?
            .filter(|row| row.disconnected_at.is_none())
            .ok_or(Error::NoDirectory)
    }

    async fn directory_connected(&self, tx: &mut Tx) -> Result<bool, Error> {
        Ok(tx
            .scim_connection(self.org)
            .await?
            .is_some_and(|row| row.disconnected_at.is_none()))
    }

    /// Whether the directory decides about the access of `user`: it has
    /// them, or it suspended them and has deleted them since.
    async fn user_is_managed(&self, tx: &mut Tx, user: &User) -> Result<bool, Error> {
        if !self.directory_connected(tx).await? {
            return Ok(false);
        }
        Ok(user.suspended.is_some_and(|held| held.by_directory)
            || tx
                .scim_user_of(user.id)
                .await?
                .is_some_and(|found| found.deleted_at.is_none()))
    }

    /// Refuses an administrator's suspension of somebody the directory
    /// manages: it would take the place of the directory's, and lifting it
    /// would undo that.
    pub(super) async fn check_may_suspend(&self, tx: &mut Tx, user: &User) -> Result<(), Error> {
        if self.user_is_managed(tx, user).await? {
            return Err(Error::UserManagedByDirectory(user.id));
        }
        Ok(())
    }

    /// Refuses an administrator lifting the suspension of somebody the
    /// directory keeps out. One that an administrator or the operator
    /// imposed on somebody the directory lets in is theirs to lift.
    pub(super) async fn check_may_reactivate(&self, tx: &mut Tx, user: &User) -> Result<(), Error> {
        if !self.directory_connected(tx).await? {
            return Ok(());
        }
        let kept_out = user.suspended.is_some_and(|held| held.by_directory)
            || tx
                .scim_user_of(user.id)
                .await?
                .is_some_and(|found| !found.person.active);
        if kept_out {
            return Err(Error::UserManagedByDirectory(user.id));
        }
        Ok(())
    }

    /// Whether the directory decides who is in `group`.
    pub(super) async fn group_is_managed(
        &self,
        tx: &mut Tx,
        group: GroupId,
    ) -> Result<bool, Error> {
        Ok(tx.scim_group_of(group).await?.is_some() && self.directory_connected(tx).await?)
    }

    /// Refuses a change to the people of a group the directory manages.
    pub(super) async fn check_group_unmanaged(
        &self,
        tx: &mut Tx,
        group: GroupId,
    ) -> Result<(), Error> {
        if self.group_is_managed(tx, group).await? {
            return Err(Error::GroupManagedByDirectory(group));
        }
        Ok(())
    }

    /// Records something the directory, or whoever administers it, did.
    async fn scim_audit(&self, tx: &mut Tx, action: &str, subject: &str) -> Result<(), Error> {
        let by = match actor() {
            Some(Actor::User(user)) => user,
            Some(Actor::Token(_) | Actor::Directory) | None => self.operator(),
        };
        tx.audit(by, action, subject, self.now()).await?;
        Ok(())
    }

    async fn scim_event(
        &self,
        tx: &mut Tx,
        kind: ScimEventKind,
        subject: &str,
        detail: impl Into<String>,
        devices: u32,
    ) -> Result<(), Error> {
        let event = ScimEvent {
            at: self.now(),
            kind,
            subject: subject.to_owned(),
            detail: detail.into(),
            devices,
        };
        tx.insert_scim_event(self.org, ScimEvent::next_id()?, &event)
            .await?;
        Ok(())
    }

    /// Records that a change about `subject` was refused because of
    /// `error`, once its transaction was rolled back.
    async fn scim_rejected(&self, subject: &str, error: &ScimError) {
        let recorded = async {
            let mut tx = self.store.write().await?;
            let kind = ScimEventKind::Rejected;
            self.scim_event(&mut tx, kind, subject, error.to_string(), 0)
                .await?;
            tx.commit().await?;
            Ok::<_, Error>(())
        };
        if let Err(error) = recorded.await {
            tracing::warn!(%error, "a refused directory change is not recorded");
        }
    }
}

impl ConnectionRow {
    fn accepts(&self, verifier: &TokenVerifier, now: Timestamp) -> bool {
        self.verifier == *verifier
            || self
                .previous
                .is_some_and(|(previous, until)| now < until && previous == *verifier)
    }

    fn state(&self, now: Timestamp) -> ScimState {
        if self.disconnected_at.is_some() {
            return ScimState::Disconnected;
        }
        let long = self
            .failing_since
            .is_some_and(|since| now.0.saturating_sub(since.0) >= SCIM_FAILING_AFTER_SECS);
        if self.failures >= SCIM_FAILURES || long {
            ScimState::Failing
        } else if self.last_success_at.is_some() {
            ScimState::Connected
        } else {
            ScimState::Waiting
        }
    }
}
