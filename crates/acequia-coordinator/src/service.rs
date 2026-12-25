//! The coordinator's operations over the shared database.
//!
//! [`Coordinator`] holds no state the database does not have (only a cache
//! keyed by the directory revision), so any number of replicas can serve the
//! same organization.

mod admin;
pub(crate) mod analytics;
mod blocklists;
mod bulk;
pub(crate) mod convert;
mod devices;
mod dns_filter_lock;
mod dns_lists;
mod dns_rules;
mod erase;
mod export;
mod groups;
mod invites;
mod login;
mod netmap;
mod policy;
mod replicas;
mod retention;
pub(crate) mod scim;
mod suspension;
mod upkeep;
mod users;
pub(crate) mod webhooks;

use std::collections::BTreeSet;
use std::sync::Arc;

use acequia_core::control::admin::Member;
use acequia_core::{
    DeviceRecord, GroupId, OrgDomain, OrgId, OrgPublicKey, OrgSigningKey, SignedDeviceRecord,
    UserId,
};
use acequia_policy::Policy;
use acequia_policy::rules::{RuleSet, Target};

pub use admin::{
    ACTIVITY_RETENTION_SECS, AdminOutcome, ApiCall, ApiCaller, ApiInvite, ApiInviteTarget,
    ApiUserOrigin, Audience, CLAIM_WINDOW_SECS, CONTACT_EMAIL_MAX, Caller, Dispatch,
    EXTERNAL_REF_MAX, InviteMade, KEY_RETENTION_SECS, MAX_LIVE_TOKENS, MAX_PENDING_PER_AUTHOR,
    MemberChange, PEER_CAP, POSTURE_INTERVAL_SECS, TOKEN_RETENTION_SECS, TokenRefusal, UserFilter,
    Via,
};
pub use blocklists::{
    BLOCKLIST_REFRESH_INTERVAL, RefreshOutcome, RefreshReport, RefreshScope, SourceRefresh,
};
pub use bulk::{DeviceSelection, RevocationPlan, Revoked, SelectedDevice};
pub use erase::{Erased, ErasureOptions, ErasurePlan, Mention};
pub use export::{DIRECTORY_FORMAT, DirectoryExport, EXPORT_VERSION, PERSON_FORMAT, PersonExport};
pub use groups::GroupMembers;
pub use invites::{Admission, InviteLinks, NewInvite, NewInviteTarget};
pub use login::{CallbackOutcome, CallbackQuery, Enrollment, LOGIN_TTL, MAX_LOGINS_PER_KEY};
pub use netmap::{
    Affected, DEFAULT_INCREMENTAL_LIMIT, NetmapCacheStats, NetmapUpdate, PolicyReport,
};
pub use replicas::LiveReplica;
pub use retention::{Pruned, RETENTION_DAYS_MIN, Retention};
pub use scim::{
    Disconnect, MapTo, OnDeactivate, SCIM_EVENT_RETENTION_SECS, SCIM_FAILING_AFTER_SECS,
    SCIM_FAILURES, SCIM_MAPPED_MAX, SCIM_PAGE_MAX, SCIM_ROTATION_GRACE_SECS, ScimError, ScimEvent,
    ScimEventKind, ScimGroup, ScimPerson, ScimProvider, ScimState, ScimStatus, ScimTarget,
    ScimUser, UnknownValue,
};
pub use upkeep::{KeyRotation, Upkeep};
pub use users::ClaimTarget;
pub use webhooks::{
    DELIVERY_RETENTION_SECS, DeliveryRound, FAILING_NOTICE_AFTER_SECS, HELD_MAX, LEASE_SECS,
    MAX_ATTEMPTS, PAUSE_AFTER_EVENTS, PAUSE_AFTER_SECS, PAYLOAD_MAX, REPLICA_IN_FLIGHT,
    RETRY_DELAYS, ROTATION_GRACE_SECS, RUNTIME_WINDOW_SECS, Reseal, SECRET_CLAIM_SECS,
    WEBHOOK_IN_FLIGHT, WebhookDestinations, next_delay, secret as webhook_secret,
};

use crate::error::Error;
use crate::keys::OrgKeyFile;
use crate::model::{Clock, Org, SystemClock, Timestamp};
use crate::store::{Store, Tx};

/// One coordinator replica: the organization's key and a connection to its
/// database.
pub struct Coordinator<C = SystemClock> {
    store: Store,
    org: OrgId,
    domain: OrgDomain,
    key: OrgSigningKey,
    clock: C,
    netmaps: netmap::Cache,
    /// Woken when a block list waits for its download.
    lists_due: tokio::sync::Notify,
    /// What invite links carry besides the code; `None`: no links.
    links: Option<InviteLinks>,
    /// How devices join without an invite, and the identity providers.
    enrollment: login::Enrollment,
    /// Impact measurements: one at a time, kept, budgeted per admin.
    previews: admin::Previews,
    /// When network admins last heard each kind of notice about each exit
    /// node, for [`EXIT_NOTICE_COOLDOWN_SECS`].
    exit_notices: std::sync::Mutex<
        std::collections::HashMap<(acequia_core::DeviceId, ExitNotice), Timestamp>,
    >,
    /// The key webhook secrets are sealed under and where webhooks may
    /// deliver.
    webhooks: webhooks::Settings,
    /// This replica's operations metrics.
    metrics: Arc<crate::metrics::Metrics>,
    /// Organization analytics: the store reports land in; `None` when this
    /// replica has none.
    analytics: Option<Arc<analytics::State>>,
    /// When devices replace their keys.
    rotation: upkeep::KeyRotation,
    /// The sign-in provider whose subjects are the directory's ids.
    scim_identities: Option<String>,
    /// Whether and where the directory's calls are served.
    scim_server: scim::ScimServer,
    /// How long audit entries and history are kept.
    retention: retention::Retention,
}

impl<C> std::fmt::Debug for Coordinator<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Coordinator")
            .field("org", &self.org)
            .field("domain", &self.domain)
            .field("backend", &self.store.backend())
            .finish_non_exhaustive()
    }
}

impl<C: Clock> Coordinator<C> {
    /// Creates the organization: generates its key, writes the key file and
    /// stores the organization. Fails if the database already holds one.
    ///
    /// # Errors
    ///
    /// [`Error::AlreadyInitialized`], [`Error::Key`] when the key file exists
    /// or cannot be written, [`Error::Store`] on database failures.
    pub async fn init(
        store: Store,
        domain: OrgDomain,
        key_file: &OrgKeyFile,
        clock: C,
    ) -> Result<Self, Error> {
        let mut tx = store.write().await?;
        if let Some(org) = tx.org().await? {
            return Err(Error::AlreadyInitialized { domain: org.domain });
        }
        let key = OrgSigningKey::generate().map_err(Error::Randomness)?;
        tx.insert_org(&domain, &key.public_key(), clock.now())
            .await?;
        key_file.create(&key)?;
        if let Err(error) = tx.commit().await {
            // Do not leave a key behind for an organization that does not exist.
            if let Err(cleanup) = key_file.remove() {
                tracing::error!(error = %cleanup, "cannot remove the key file of a failed init");
            }
            return Err(error.into());
        }
        let org = key.public_key().org_id();
        tracing::info!(%org, %domain, key_file = %key_file.path().display(), "organization created");
        Ok(Self::assemble(store, org, domain, key, clock))
    }

    /// Opens the organization stored in the database with its key file.
    ///
    /// # Errors
    ///
    /// [`Error::NotInitialized`], [`Error::Key`] when the key file is
    /// missing, unsafe or malformed, [`Error::ForeignKey`] when it holds
    /// another organization's key.
    pub async fn open(store: Store, key_file: &OrgKeyFile, clock: C) -> Result<Self, Error> {
        let mut tx = store.read().await?;
        let org = tx.org().await?.ok_or(Error::NotInitialized)?;
        tx.commit().await?;
        let key = key_file.load()?;
        if key.public_key() != org.public_key {
            return Err(Error::ForeignKey { domain: org.domain });
        }
        Ok(Self::assemble(store, org.id, org.domain, key, clock))
    }

    fn assemble(store: Store, org: OrgId, domain: OrgDomain, key: OrgSigningKey, clock: C) -> Self {
        Self {
            store,
            org,
            domain,
            key,
            clock,
            netmaps: netmap::Cache::default(),
            lists_due: tokio::sync::Notify::new(),
            links: None,
            enrollment: login::Enrollment::default(),
            previews: admin::Previews::default(),
            exit_notices: std::sync::Mutex::default(),
            webhooks: webhooks::Settings::default(),
            metrics: Arc::default(),
            analytics: None,
            rotation: upkeep::KeyRotation::default(),
            scim_identities: None,
            scim_server: scim::ScimServer::default(),
            retention: retention::Retention::default(),
        }
    }

    /// This replica's operations metrics.
    #[must_use]
    pub const fn metrics(&self) -> &Arc<crate::metrics::Metrics> {
        &self.metrics
    }

    /// Sets how many changed entities this replica applies in place before
    /// reloading the whole directory instead
    /// ([`DEFAULT_INCREMENTAL_LIMIT`] by default).
    #[must_use]
    pub fn with_incremental_limit(mut self, limit: usize) -> Self {
        self.netmaps = netmap::Cache::with_limit(limit);
        self
    }

    /// The organization as stored now (with its current revision).
    ///
    /// # Errors
    ///
    /// [`Error::Store`] on database failures.
    pub async fn org(&self) -> Result<Org, Error> {
        let mut tx = self.store.read().await?;
        let org = tx.org().await?.ok_or(Error::NotInitialized)?;
        tx.commit().await?;
        Ok(org)
    }

    /// Organization id.
    #[must_use]
    pub const fn org_id(&self) -> OrgId {
        self.org
    }

    /// Organization domain.
    #[must_use]
    pub const fn domain(&self) -> &OrgDomain {
        &self.domain
    }

    /// Organization public key.
    #[must_use]
    pub fn org_key(&self) -> OrgPublicKey {
        self.key.public_key()
    }

    /// The database.
    #[must_use]
    pub const fn store(&self) -> &Store {
        &self.store
    }

    pub(crate) fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// Starts a transaction that changes the directory: bumps the revision
    /// first, which also serializes writers on Postgres. Every
    /// [`PRUNE_INTERVAL`] revisions it also prunes the change log to the
    /// last [`CHANGES_RETAINED`] revisions.
    async fn directory_write(&self) -> Result<Tx, Error> {
        let mut tx = self.store.write().await?;
        let revision = tx.bump_revision(self.org).await?;
        if revision % PRUNE_INTERVAL == 0 && revision > CHANGES_RETAINED {
            tx.prune_changes(self.org, revision - CHANGES_RETAINED)
                .await?;
        }
        Ok(tx)
    }

    /// Drops the change log up to `retain` revisions before the current
    /// one. Replicas whose cache is older than what is left reload the
    /// directory on their next netmap; nothing else changes.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn prune_changes(&self, retain: u64) -> Result<(), Error> {
        let mut tx = self.store.write().await?;
        let revision = tx.revision(self.org).await?;
        tx.prune_changes(self.org, revision.saturating_sub(retain))
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Checks, inside `tx`, that an action reaching `user`'s account or
    /// devices is within `reach`.
    ///
    /// # Errors
    ///
    /// [`Error::RoleHolder`] when `user` holds a role and `reach` is
    /// [`Reach::Unprivileged`], [`Error::Store`].
    async fn check_reach(&self, tx: &mut Tx, user: UserId, reach: Reach) -> Result<(), Error> {
        match reach {
            Reach::Anyone => Ok(()),
            Reach::Unprivileged if tx.roles_of(user).await?.is_empty() => Ok(()),
            Reach::Unprivileged => Err(Error::RoleHolder(user)),
        }
    }

    /// Checks, inside `tx`, that an action changing `group` (renaming,
    /// deleting, nesting or un-nesting it) is within `reach`: a people admin
    /// reaches only groups holding no role holder, directly or through a
    /// nested group, as a user (devices or not) or as the owner of a
    /// member device.
    ///
    /// # Errors
    ///
    /// [`Error::GroupHoldsRoleHolder`], [`Error::Store`].
    async fn check_group_reach(
        &self,
        tx: &mut Tx,
        group: GroupId,
        reach: Reach,
    ) -> Result<(), Error> {
        if reach == Reach::Anyone {
            return Ok(());
        }
        let holders: BTreeSet<UserId> = tx
            .role_members(self.org)
            .await?
            .into_iter()
            .map(|(_, user, _)| user)
            .collect();
        let nesting = tx.all_group_parents(self.org).await?;
        let mut pending = vec![group];
        let mut seen = BTreeSet::new();
        while let Some(at) = pending.pop() {
            if !seen.insert(at) {
                continue;
            }
            let (users, devices) = tx.group_members(at).await?;
            if users.iter().any(|user| holders.contains(user)) {
                return Err(Error::GroupHoldsRoleHolder(group));
            }
            for device in devices {
                if tx
                    .device(device)
                    .await?
                    .is_some_and(|found| holders.contains(&found.owner))
                {
                    return Err(Error::GroupHoldsRoleHolder(group));
                }
            }
            pending.extend(
                nesting
                    .iter()
                    .filter(|(_, parents)| parents.contains(&at))
                    .map(|(&child, _)| child),
            );
        }
        Ok(())
    }

    /// Groups holding a role holder, directly or through a nested group,
    /// as a user or as the owner of a member device: the groups only owners
    /// rename, delete or hand out with an invite (what
    /// [`Self::check_group_reach`] decides for one group).
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    async fn owner_only_groups(&self, tx: &mut Tx) -> Result<BTreeSet<GroupId>, Error> {
        let holders: BTreeSet<UserId> = tx
            .role_members(self.org)
            .await?
            .into_iter()
            .map(|(_, user, _)| user)
            .collect();
        let mut pending: Vec<GroupId> = Vec::new();
        for user in tx.users(self.org).await? {
            if holders.contains(&user.id) {
                pending.extend(user.groups);
            }
        }
        for device in tx.devices(self.org).await? {
            if holders.contains(&device.owner) {
                pending.extend(device.groups);
            }
        }
        let nesting = tx.all_group_parents(self.org).await?;
        let mut holding = BTreeSet::new();
        while let Some(group) = pending.pop() {
            if holding.insert(group)
                && let Some(parents) = nesting.get(&group)
            {
                pending.extend(parents.iter().copied());
            }
        }
        Ok(holding)
    }

    /// Checks, inside `tx`, that a membership change of `member` is within
    /// `reach`: a people admin changes the groups of people without roles
    /// only (their own included), of their devices, and nests or un-nests
    /// only groups holding no role holder.
    ///
    /// # Errors
    ///
    /// [`Error::RoleHolder`], [`Error::GroupHoldsRoleHolder`],
    /// [`Error::Store`].
    async fn check_member_reach(
        &self,
        tx: &mut Tx,
        member: Member,
        reach: Reach,
    ) -> Result<(), Error> {
        match member {
            Member::User(user) => self.check_reach(tx, user, reach).await,
            Member::Device(device) => match tx.device(device).await? {
                Some(found) if device.org() == self.org => {
                    self.check_reach(tx, found.owner, reach).await
                }
                Some(_) | None => Ok(()),
            },
            Member::Group(child) => self.check_group_reach(tx, child, reach).await,
        }
    }

    /// Checks, inside `tx`, that adding `member` to `group` (`join`) or
    /// removing it is within `reach`: the member must be within reach (see
    /// [`Self::check_member_reach`]) and, when joining, so must the group,
    /// so a people admin adds nobody to a group holding a role holder (the
    /// rule renames, deletions and invitations follow).
    ///
    /// # Errors
    ///
    /// [`Error::RoleHolder`], [`Error::GroupHoldsRoleHolder`],
    /// [`Error::GroupManagedByDirectory`], [`Error::Store`].
    async fn check_membership_reach(
        &self,
        tx: &mut Tx,
        group: GroupId,
        member: Member,
        join: bool,
        reach: Reach,
    ) -> Result<(), Error> {
        self.check_member_reach(tx, member, reach).await?;
        if matches!(member, Member::User(_)) {
            self.check_group_unmanaged(tx, group).await?;
        }
        if join {
            self.check_group_reach(tx, group, reach).await?;
        }
        Ok(())
    }

    /// Names of the rules of the current policy naming `target` (ids for
    /// rules without a name), read inside `tx`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPolicy`] when the stored policy does not parse,
    /// [`Error::Store`].
    async fn rules_naming(&self, tx: &mut Tx, target: Target) -> Result<Vec<String>, Error> {
        let Some(stored) = tx.policy(self.org).await? else {
            return Ok(Vec::new());
        };
        let policy = Policy::parse(&stored.source).map_err(Error::InvalidPolicy)?;
        Ok(RuleSet::recognise(&policy, self.org)
            .entries()
            .iter()
            .filter(|entry| entry.names(target))
            .map(|entry| match (entry.name(), entry.id()) {
                (Some(name), _) => name.to_owned(),
                (None, Some(id)) => id.to_string(),
                (None, None) => "an unnamed rule".to_owned(),
            })
            .collect())
    }

    /// Refuses, inside `tx`, deleting what rules name: the rules would
    /// silently stop (or start) matching. They are edited first, through a
    /// reviewed rule change.
    ///
    /// # Errors
    ///
    /// [`Error::NamedByRules`], [`Error::InvalidPolicy`], [`Error::Store`].
    async fn check_unnamed(&self, tx: &mut Tx, target: Target) -> Result<(), Error> {
        let mut rules = self.rules_naming(tx, target).await?;
        rules.extend(
            self.dns_rules_naming(tx, convert::wire_target(target))
                .await?,
        );
        if rules.is_empty() {
            Ok(())
        } else {
            Err(Error::NamedByRules { rules })
        }
    }

    /// Signs a record read from this organization's database.
    fn sign(&self, record: DeviceRecord) -> SignedDeviceRecord {
        record
            .sign(&self.key)
            .expect("invariant: stored devices belong to the organization whose key we hold")
    }
}

/// Whose accounts and devices an action may reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Anyone's: owners and the server operator.
    Anyone,
    /// Only those of people holding no role: what people admins reach, so
    /// they cannot take over or disable an account with more rights.
    Unprivileged,
}

/// Kinds of exit-node notices kept apart by the cooldown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ExitNotice {
    /// Advertised (or moved to another region) and waiting for approval.
    Advertised,
    /// Down past the grace period.
    Down,
}

/// Least time between two notices about one exit node going pending or
/// down: a device withdrawing and advertising itself, or a flapping
/// connection, would otherwise page every network admin each time.
pub const EXIT_NOTICE_COOLDOWN_SECS: i64 = 3_600;

/// Revisions of change log kept by the pruning that directory writes do.
/// Replicas lagging further behind reload the directory.
pub const CHANGES_RETAINED: u64 = 10_000;

/// Directory writes prune the change log once every this many revisions.
const PRUNE_INTERVAL: u64 = 1_000;

/// Whether `text` names an entity by id (`<org>/<local>`) rather than name.
fn is_id(text: &str) -> bool {
    text.contains('/')
}
