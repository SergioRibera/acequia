//! Reads of the admin API and the direct (unversioned) directory edits:
//! people, groups, devices, invitations, rules, posture, access checks,
//! history, roles, exit nodes, DNS, shares and settings.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use acequia_core::control::admin::{
    self as wire, AdminError, AdminReply, DeviceView, DnsGroupView, DnsList, DnsProfileSpec,
    DnsProfileView, ExitNodeView, ExitState, Field, GroupView, INTERNET_HIT_PREFIX,
    INVITE_GROUPS_MAX, InviteTargetSpec, InviteView, ListState, OrgSettings, PAGE_MAX,
    PROFILE_LISTS_MAX, PendingDeviceView, PostureView, QUERY_MAX, RoleMember, RuleFilter,
    RuleSummary, RuleView, SEARCH_MAX, SearchHit, SearchScope, SelfTarget, ShareView, UserView,
    VersionView,
};
use acequia_core::{
    DeviceId, DnsProfileId, GroupId, PostureSource, Protocol, RuleId, Transport, UserId,
};
use acequia_policy::rules::{Catalog, RuleEntry, RuleSet, Selector, Target};
use acequia_policy::{Directory, Requirements};

use super::super::convert;
use super::super::netmap::Snapshot;
use super::super::{ExitNotice, Reach};
use super::{Audience, Caller, Dispatch, bounded, invalid};
use crate::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Device, GroupName, InviteStatus, Timestamp, UserName};
use crate::service::dns_rules::shown;
use crate::service::{NewInvite, NewInviteTarget};
use crate::store::{ProfileRow, Settings, StoredLock};

/// Longest region label of an exit node.
const REGION_MAX: usize = 32;

/// What rule validation needs, read from a netmap snapshot.
pub(super) struct SnapshotCatalog<'a> {
    pub(super) org: acequia_core::OrgId,
    pub(super) directory: &'a Directory,
    /// Partner groups received through shares.
    pub(super) shared: &'a BTreeSet<GroupId>,
}

impl Catalog for SnapshotCatalog<'_> {
    fn contains(&self, target: &Target) -> bool {
        match *target {
            Target::Org(org) => org == self.org,
            Target::Group(group) => self.directory.contains_group(group),
            Target::User(user) => self.directory.contains_user(user),
            Target::Device(device) | Target::Internet { exit: device } => {
                self.directory.contains_device(device)
            }
            Target::Shared { share } => self.shared.contains(&share.group()),
            Target::OwnDevices => true,
        }
    }

    fn is_exit_node(&self, device: DeviceId) -> bool {
        self.directory.is_exit_node(device)
    }
}

/// Names of everything a rule may name, for sentences and pickers.
#[derive(Default)]
pub(in crate::service) struct Names {
    pub(in crate::service) users: HashMap<UserId, String>,
    pub(in crate::service) groups: HashMap<GroupId, String>,
    pub(in crate::service) devices: HashMap<DeviceId, String>,
    pub(in crate::service) domain: String,
}

impl Names {
    pub(in crate::service) fn of(&self, target: &Target) -> String {
        let unknown = || "(deleted)".to_owned();
        match target {
            Target::Org(_) => format!("everyone in {}", self.domain),
            Target::Group(group) => self.groups.get(group).cloned().unwrap_or_else(unknown),
            Target::User(user) => self.users.get(user).cloned().unwrap_or_else(unknown),
            Target::Device(device) => self.devices.get(device).cloned().unwrap_or_else(unknown),
            Target::OwnDevices => "their own devices".to_owned(),
            Target::Internet { exit } => format!(
                "the internet through {}",
                self.devices.get(exit).cloned().unwrap_or_else(unknown)
            ),
            Target::Shared { share } => format!("shared group {}", share.group()),
        }
    }
}

/// The devices a selector covers now (own devices count nothing: they
/// depend on who connects).
pub(in crate::service) fn covered(
    snapshot: &Snapshot,
    org: acequia_core::OrgId,
    selector: &Selector,
) -> BTreeSet<DeviceId> {
    let one = |target: &Target| -> BTreeSet<DeviceId> {
        match *target {
            Target::Org(id) if id == org => snapshot.directory.devices().collect(),
            Target::Org(_) | Target::OwnDevices | Target::Shared { .. } => BTreeSet::new(),
            Target::Group(group) => snapshot.compiler.devices_in(group),
            Target::User(user) => snapshot
                .directory
                .devices()
                .filter(|&device| snapshot.directory.owner(device) == Some(user))
                .collect(),
            Target::Device(device) | Target::Internet { exit: device } => {
                if snapshot.directory.contains_device(device) {
                    BTreeSet::from([device])
                } else {
                    BTreeSet::new()
                }
            }
        }
    };
    let mut devices: BTreeSet<DeviceId> = selector.any_of.iter().flat_map(one).collect();
    for except in &selector.except {
        for device in one(except) {
            devices.remove(&device);
        }
    }
    devices
}

fn count(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

fn matches(name: &str, query: &str) -> bool {
    query.is_empty() || name.to_lowercase().contains(&query.to_lowercase())
}

fn check_query(query: &str) -> Result<(), AdminError> {
    bounded(query, QUERY_MAX, Field::Request, false)
}

impl<C: Clock> Coordinator<C> {
    pub(super) async fn names(&self) -> Result<Names, Error> {
        let mut tx = self.store.read().await?;
        let names = Names {
            users: tx
                .users(self.org)
                .await?
                .into_iter()
                .map(|user| (user.id, user.name.to_string()))
                .collect(),
            groups: tx
                .groups(self.org)
                .await?
                .into_iter()
                .map(|group| (group.id, group.name.to_string()))
                .collect(),
            devices: tx
                .devices(self.org)
                .await?
                .into_iter()
                .filter(Device::is_live)
                .map(|device| (device.id, device.name.to_string()))
                .collect(),
            domain: self.domain.to_string(),
        };
        tx.commit().await?;
        Ok(names)
    }

    pub(super) async fn received_shares(&self) -> Result<BTreeSet<GroupId>, Error> {
        let mut tx = self.store.read().await?;
        let shares = tx.shares(self.org).await?;
        tx.commit().await?;
        Ok(shares
            .into_iter()
            .filter(|share| share.direction == wire::ShareDirection::Received && share.enabled)
            .map(|share| share.group)
            .collect())
    }

    // --- People, groups, devices ---

    pub(super) async fn user_views(
        &self,
        query: &str,
        cursor: Option<UserId>,
    ) -> Result<AdminReply, AdminError> {
        check_query(query)?;
        let mut tx = self.store.read().await?;
        let users = tx.users(self.org).await?;
        let devices = tx.devices(self.org).await?;
        let roles = tx.role_members(self.org).await?;
        tx.commit().await?;
        let mut owned: HashMap<UserId, u32> = HashMap::new();
        for device in devices.iter().filter(|device| device.is_live()) {
            *owned.entry(device.owner).or_default() += 1;
        }
        let mut held: HashMap<UserId, Vec<wire::Role>> = HashMap::new();
        for (role, user, _) in roles {
            held.entry(user).or_default().push(role);
        }
        let mut matching: Vec<_> = users
            .into_iter()
            .filter(|user| matches(user.name.as_str(), query))
            .collect();
        matching.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        let start = cursor
            .and_then(|cursor| matching.iter().position(|user| user.id == cursor))
            .map_or(0, |at| at + 1);
        Ok(AdminReply::Users(
            matching
                .into_iter()
                .skip(start)
                .take(PAGE_MAX)
                .map(|user| UserView {
                    id: user.id,
                    name: user.name.to_string(),
                    placeholder: matches!(user.kind, crate::model::UserKind::Placeholder),
                    roles: held.remove(&user.id).unwrap_or_default(),
                    groups: user.groups.into_iter().collect(),
                    devices: owned.get(&user.id).copied().unwrap_or_default(),
                })
                .collect(),
        ))
    }

    pub(super) async fn one_user(&self, user: UserId) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let found = self.load_user(&mut tx, user).await?;
        let roles = tx.roles_of(user).await?;
        let devices = tx.live_device_count(user).await?;
        tx.commit().await?;
        Ok(AdminReply::User(UserView {
            id: found.id,
            name: found.name.to_string(),
            placeholder: matches!(found.kind, crate::model::UserKind::Placeholder),
            roles: roles.into_iter().collect(),
            groups: found.groups.into_iter().collect(),
            devices,
        }))
    }

    pub(super) async fn admin_create_user(&self, name: &str) -> Result<AdminReply, AdminError> {
        let name =
            UserName::try_from(name).map_err(|error| invalid(Field::Name, &error.to_string()))?;
        let user = self.create_user(name, false, None).await?;
        self.one_user(user.id).await
    }

    pub(super) async fn admin_rename_user(
        &self,
        user: UserId,
        name: &str,
        reach: Reach,
    ) -> Result<AdminReply, AdminError> {
        let name =
            UserName::try_from(name).map_err(|error| invalid(Field::Name, &error.to_string()))?;
        self.rename_user_within(user, name, reach).await?;
        self.one_user(user).await
    }

    pub(super) async fn group_views(
        &self,
        query: &str,
        cursor: Option<GroupId>,
    ) -> Result<AdminReply, AdminError> {
        check_query(query)?;
        let mut groups: Vec<_> = self
            .groups()
            .await?
            .into_iter()
            .filter(|group| matches(group.name.as_str(), query))
            .collect();
        groups.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        let start = cursor
            .and_then(|cursor| groups.iter().position(|group| group.id == cursor))
            .map_or(0, |at| at + 1);
        let page: Vec<_> = groups.into_iter().skip(start).take(PAGE_MAX).collect();
        let owner_only = {
            let mut tx = self.store.read().await?;
            let groups = self.owner_only_groups(&mut tx).await?;
            tx.commit().await?;
            groups
        };
        let counts: Vec<u32> = self
            .on_snapshot(|snapshot| {
                page.iter()
                    .map(|group| count(snapshot.compiler.devices_in(group.id).len()))
                    .collect()
            })
            .await?;
        Ok(AdminReply::Groups(
            page.into_iter()
                .zip(counts)
                .map(|(group, devices)| GroupView {
                    owner_only: owner_only.contains(&group.id),
                    id: group.id,
                    name: group.name.to_string(),
                    parents: group.parents.into_iter().collect(),
                    devices,
                })
                .collect(),
        ))
    }

    pub(super) async fn admin_create_group(&self, name: &str) -> Result<AdminReply, AdminError> {
        let name =
            GroupName::try_from(name).map_err(|error| invalid(Field::Name, &error.to_string()))?;
        let group = self.create_group(name, BTreeSet::new()).await?;
        Ok(AdminReply::Group(GroupView {
            id: group.id,
            name: group.name.to_string(),
            parents: Vec::new(),
            devices: 0,
            owner_only: false,
        }))
    }

    pub(super) async fn admin_rename_group(
        &self,
        group: GroupId,
        name: &str,
        reach: Reach,
    ) -> Result<AdminReply, AdminError> {
        let name =
            GroupName::try_from(name).map_err(|error| invalid(Field::Name, &error.to_string()))?;
        let renamed = self.rename_group_within(group, name, reach).await?;
        let devices = self
            .on_snapshot(|snapshot| count(snapshot.compiler.devices_in(group).len()))
            .await?;
        let mut tx = self.store.read().await?;
        let owner_only = self.owner_only_groups(&mut tx).await?.contains(&group);
        tx.commit().await?;
        Ok(AdminReply::Group(GroupView {
            id: renamed.id,
            name: renamed.name.to_string(),
            parents: renamed.parents.into_iter().collect(),
            devices,
            owner_only,
        }))
    }

    pub(super) fn view_of(device: Device, exits: &BTreeMap<DeviceId, ExitState>) -> DeviceView {
        DeviceView {
            id: device.id,
            exit: exits.get(&device.id).copied(),
            name: device.name,
            owner: device.owner,
            groups: device.groups.into_iter().collect(),
            created_at: device.created_at.0,
            revoked_at: device.revoked_at.map(|at| at.0),
            pending: device.pending,
        }
    }

    pub(super) async fn exit_states(&self) -> Result<BTreeMap<DeviceId, ExitState>, Error> {
        let mut tx = self.store.read().await?;
        let exits = tx.exit_nodes(self.org).await?;
        tx.commit().await?;
        Ok(exits
            .into_iter()
            .map(|exit| (exit.device, exit.state))
            .collect())
    }

    pub(super) async fn device_views(
        &self,
        query: &str,
        cursor: Option<DeviceId>,
    ) -> Result<AdminReply, AdminError> {
        check_query(query)?;
        let exits = self.exit_states().await?;
        let mut devices: Vec<_> = self
            .devices()
            .await?
            .into_iter()
            .filter(|device| matches(device.name.as_str(), query))
            .collect();
        devices.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        let start = cursor
            .and_then(|cursor| devices.iter().position(|device| device.id == cursor))
            .map_or(0, |at| at + 1);
        Ok(AdminReply::Devices(
            devices
                .into_iter()
                .skip(start)
                .take(PAGE_MAX)
                .map(|device| Self::view_of(device, &exits))
                .collect(),
        ))
    }

    pub(super) async fn device_view(&self, device: Device) -> Result<AdminReply, AdminError> {
        let exits = self.exit_states().await?;
        Ok(AdminReply::Device(Self::view_of(device, &exits)))
    }

    // --- Posture ---

    pub(super) async fn posture_view(&self, device: DeviceId) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        self.load_device(&mut tx, device).await?;
        let row = tx.posture(device).await?;
        let settings = tx.settings(self.org).await?;
        tx.commit().await?;
        let now = self.now();
        let view = match row {
            None => PostureView {
                device,
                values: Vec::new(),
                collected_at: None,
                received_at: None,
                age: None,
                satisfied: Vec::new(),
                stale: true,
                source: PostureSource::SelfReported,
            },
            Some(row) => PostureView {
                device,
                values: row.values,
                collected_at: Some(row.collected_at.0),
                received_at: Some(row.received_at.0),
                age: Some(now.0.saturating_sub(row.received_at.0)),
                satisfied: convert::parse_class(&row.class),
                stale: now.0.saturating_sub(row.received_at.0) > settings.posture_stale_secs,
                source: PostureSource::SelfReported,
            },
        };
        Ok(AdminReply::Posture(Box::new(view)))
    }

    // --- Search ---

    #[expect(clippy::too_many_lines, reason = "one block per kind of picker result")]
    pub(super) async fn search(
        &self,
        query: &str,
        scope: SearchScope,
        limit: u8,
    ) -> Result<AdminReply, AdminError> {
        check_query(query)?;
        let limit = usize::from(limit).clamp(1, SEARCH_MAX);
        let names = self.names().await?;
        let mut tx = self.store.read().await?;
        let users = tx.users(self.org).await?;
        let shares = tx.shares(self.org).await?;
        tx.commit().await?;
        let mut people_in: HashMap<GroupId, u32> = HashMap::new();
        for user in &users {
            for group in &user.groups {
                *people_in.entry(*group).or_default() += 1;
            }
        }
        let org = self.org;
        let mut hits: Vec<(u8, SearchHit)> = self
            .on_snapshot(|snapshot| {
                let mut hits = Vec::new();
                let rank =
                    |name: &str| u8::from(!name.to_lowercase().starts_with(&query.to_lowercase()));
                for (&group, name) in &names.groups {
                    if matches(name, query) {
                        hits.push((
                            rank(name),
                            SearchHit {
                                target: wire::Target::Group(group),
                                name: name.clone(),
                                devices: count(snapshot.compiler.devices_in(group).len()),
                                people: people_in.get(&group).copied().unwrap_or_default(),
                                partner_domain: None,
                            },
                        ));
                    }
                }
                let mut owned: HashMap<UserId, u32> = HashMap::new();
                for device in snapshot.directory.devices() {
                    if let Some(owner) = snapshot.directory.owner(device) {
                        *owned.entry(owner).or_default() += 1;
                    }
                }
                for (&user, name) in &names.users {
                    if matches(name, query) {
                        hits.push((
                            rank(name),
                            SearchHit {
                                target: wire::Target::User(user),
                                name: name.clone(),
                                devices: owned.get(&user).copied().unwrap_or_default(),
                                people: 1,
                                partner_domain: None,
                            },
                        ));
                    }
                }
                for (&device, name) in &names.devices {
                    if matches(name, query) {
                        hits.push((
                            rank(name),
                            SearchHit {
                                target: wire::Target::Device(device),
                                name: name.clone(),
                                devices: 1,
                                people: 1,
                                partner_domain: None,
                            },
                        ));
                    }
                    if scope == SearchScope::Reaches
                        && snapshot.directory.is_exit_node(device)
                        && matches(name, query)
                    {
                        hits.push((
                            rank(name),
                            SearchHit {
                                target: wire::Target::Internet { exit: device },
                                name: format!("{INTERNET_HIT_PREFIX}{name}"),
                                devices: 1,
                                people: 0,
                                partner_domain: None,
                            },
                        ));
                    }
                }
                let everyone = format!("everyone in {}", names.domain);
                if matches(&everyone, query) || query.is_empty() {
                    hits.push((
                        0,
                        SearchHit {
                            target: wire::Target::Org(org),
                            name: everyone,
                            devices: count(snapshot.directory.devices().count()),
                            people: count(users.len()),
                            partner_domain: None,
                        },
                    ));
                }
                if scope == SearchScope::Reaches {
                    let own = "their own devices".to_owned();
                    if matches(&own, query) || query.is_empty() {
                        hits.push((
                            0,
                            SearchHit {
                                target: wire::Target::OwnDevices,
                                name: own,
                                devices: 0,
                                people: 0,
                                partner_domain: None,
                            },
                        ));
                    }
                    for share in shares
                        .iter()
                        .filter(|share| share.direction == wire::ShareDirection::Received)
                    {
                        if matches(&share.partner_domain, query) {
                            hits.push((
                                1,
                                SearchHit {
                                    target: wire::Target::Shared { group: share.group },
                                    name: share.partner_domain.clone(),
                                    devices: 0,
                                    people: 0,
                                    partner_domain: Some(share.partner_domain.clone()),
                                },
                            ));
                        }
                    }
                }
                hits
            })
            .await?;
        hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name.cmp(&b.1.name)));
        let total = count(hits.len());
        Ok(AdminReply::Search {
            hits: hits.into_iter().take(limit).map(|(_, hit)| hit).collect(),
            total,
        })
    }

    // --- Invitations ---

    pub(super) async fn invite_views(&self) -> Result<AdminReply, AdminError> {
        let now = self.now();
        let invites = self.invites().await?;
        let mut tx = self.store.read().await?;
        let mut origins = tx.invite_origins(self.org).await?;
        tx.commit().await?;
        Ok(AdminReply::Invites(
            invites
                .into_iter()
                .map(|invite| {
                    let mut view = invite_view(&invite, now);
                    if let Some(origin) = origins.remove(&invite.id) {
                        view.created_by_token = origin
                            .token
                            .map(|(id, name)| name.unwrap_or_else(|| id.local().to_string()));
                        view.external_ref = origin.note;
                    }
                    view
                })
                .collect(),
        ))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the fields of an invite call plus where it came from"
    )]
    pub(super) async fn admin_create_invite(
        &self,
        caller: &Caller,
        target: InviteTargetSpec,
        max_uses: Option<u32>,
        ttl_secs: u32,
        groups: Vec<GroupId>,
        approval: bool,
        origin: &crate::service::invites::InviteOrigin,
    ) -> Result<AdminReply, AdminError> {
        if groups.len() > INVITE_GROUPS_MAX {
            return Err(invalid(
                Field::Request,
                &format!("an invitation names at most {INVITE_GROUPS_MAX} groups"),
            ));
        }
        if groups.iter().any(|group| group.org() != self.org) {
            return Err(AdminError::NotFound);
        }
        if ttl_secs == 0 || ttl_secs > 90 * 86_400 {
            return Err(invalid(
                Field::Request,
                "invitations last 1 second to 90 days",
            ));
        }
        if max_uses == Some(0) {
            return Err(invalid(
                Field::Request,
                "an invitation needs at least one use",
            ));
        }
        let target = match target {
            InviteTargetSpec::User(user) => {
                if user.org() != self.org {
                    return Err(AdminError::NotFound);
                }
                NewInviteTarget::User(user)
            }
            InviteTargetSpec::Placeholder(name) => NewInviteTarget::NamedPlaceholder(
                UserName::try_from(name.as_str())
                    .map_err(|error| invalid(Field::Name, &error.to_string()))?,
            ),
            InviteTargetSpec::Guest => NewInviteTarget::RandomPlaceholder,
        };
        let (invite, code) = self
            .create_invite_as(
                NewInvite {
                    target,
                    max_uses,
                    ttl: Duration::from_secs(u64::from(ttl_secs)),
                    groups,
                    approval: if approval {
                        crate::model::InviteApproval::Required
                    } else {
                        crate::model::InviteApproval::None
                    },
                },
                Some(caller),
                origin,
            )
            .await?;
        let mut invite = invite_view(&invite, self.now());
        invite.external_ref.clone_from(&origin.external_ref);
        if let Some(token) = caller.token() {
            let mut tx = self.store.read().await?;
            invite.created_by_token = tx.token(token).await?.map(|row| row.name);
            tx.commit().await?;
        }
        Ok(AdminReply::Invite {
            invite,
            link: self.invite_link(&code).map(Box::new),
            web_host: self.invite_web_host().cloned(),
            code,
        })
    }

    // --- Device approvals ---

    pub(super) async fn pending_device_views(&self) -> Result<AdminReply, AdminError> {
        let pending = self.pending_devices().await?;
        Ok(AdminReply::PendingDevices(
            pending
                .into_iter()
                .map(|(device, invite)| PendingDeviceView {
                    device: device.id,
                    name: device.name,
                    owner: device.owner,
                    invite: device.invite,
                    created_at: device.created_at.0,
                    other_approver: invite.as_ref().is_some_and(|invite| {
                        invite.approval == crate::model::InviteApproval::OtherApprover
                    }),
                    groups: invite
                        .map(|invite| invite.groups.into_iter().collect())
                        .unwrap_or_default(),
                })
                .collect(),
        ))
    }

    pub(super) async fn admin_decide_device(
        &self,
        caller: &Caller,
        device: DeviceId,
        approve: bool,
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        if device.org() != self.org {
            return Err(AdminError::NotFound);
        }
        let (decided, notice) = self
            .decide_device(device, approve, Some(caller.user), caller.reach())
            .await?;
        notices.push(notice);
        self.device_view(decided).await
    }

    // --- Rules ---

    /// The rules of the current policy with what the list shows next to
    /// each, and the current version.
    pub(super) async fn summaries(&self) -> Result<(Vec<RuleSummary>, u64), AdminError> {
        let names = self.names().await?;
        let shared = self.received_shares().await?;
        let mut tx = self.store.read().await?;
        let history = tx.rule_history(self.org).await?;
        let version = tx
            .policy(self.org)
            .await?
            .map_or(0, |policy| policy.version);
        let pending = tx.requests(self.org, true, 10_000).await?;
        tx.commit().await?;
        let pending: BTreeMap<String, acequia_core::ChangeRequestId> = pending
            .into_iter()
            .map(|request| (request.subject, request.id))
            .collect();
        let org = self.org;
        let summaries = self
            .on_snapshot(|snapshot| {
                let set = RuleSet::recognise(snapshot.compiler.policy(), org);
                let catalog = SnapshotCatalog {
                    org,
                    directory: &snapshot.directory,
                    shared: &shared,
                };
                set.entries()
                    .iter()
                    .map(|entry| {
                        let id = entry.id().map(convert::wire_rule_id);
                        let (created_by, updated_at, last) = id
                            .and_then(|id| history.get(&id))
                            .map_or((None, None, None), |&(author, at, version)| {
                                (author, Some(at.0), Some(version))
                            });
                        let pending = id
                            .and_then(|id| pending.get(&super::changes::rule_subject(id)).copied());
                        summary(
                            snapshot, &catalog, &names, entry, org, created_by, updated_at, last,
                            pending,
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .await?;
        Ok((summaries, version))
    }

    pub(super) async fn rule_views(
        &self,
        filter: RuleFilter,
        query: &str,
        cursor: u32,
    ) -> Result<AdminReply, AdminError> {
        check_query(query)?;
        let (rules, version) = self.summaries().await?;
        let rules = rules
            .into_iter()
            .filter(|rule| {
                let name = match &rule.rule {
                    RuleView::Visual { rule, .. } => rule.name.as_str(),
                    RuleView::Advanced { name, .. } => name.as_deref().unwrap_or(""),
                };
                let kind = match filter {
                    RuleFilter::All => true,
                    RuleFilter::Blocks => matches!(
                        &rule.rule,
                        RuleView::Visual { rule, .. } if rule.effect == wire::Effect::Block
                    ),
                    RuleFilter::Errors => rule.broken,
                    RuleFilter::Pending => rule.pending.is_some(),
                };
                kind && matches(name, query)
            })
            .skip(usize::try_from(cursor).unwrap_or(usize::MAX))
            .take(PAGE_MAX)
            .collect();
        Ok(AdminReply::Rules { rules, version })
    }

    pub(super) async fn rule_view(&self, id: RuleId) -> Result<AdminReply, AdminError> {
        let (rules, _) = self.summaries().await?;
        rules
            .into_iter()
            .find(|rule| match &rule.rule {
                RuleView::Visual { id: found, .. } => *found == id,
                RuleView::Advanced { id: found, .. } => *found == Some(id),
            })
            .map(|rule| AdminReply::Rule(Box::new(rule)))
            .ok_or(AdminError::NotFound)
    }

    // --- Access ---

    async fn posture_age(&self, device: DeviceId) -> Result<Option<i64>, Error> {
        let mut tx = self.store.read().await?;
        let row = tx.posture(device).await?;
        tx.commit().await?;
        Ok(row.map(|row| self.now().0.saturating_sub(row.received_at.0)))
    }

    fn own(&self, device: DeviceId) -> Result<(), AdminError> {
        if device.org() == self.org {
            Ok(())
        } else {
            Err(AdminError::NotFound)
        }
    }

    pub(super) async fn explain_pair(
        &self,
        from: DeviceId,
        to: DeviceId,
        port: Option<(Protocol, u16)>,
        at: Option<i64>,
    ) -> Result<AdminReply, AdminError> {
        self.own(from)?;
        self.own(to)?;
        let transport = match port {
            None | Some((Protocol::Any, _)) => None,
            Some((Protocol::Tcp, port)) => Some(Transport::Tcp(port)),
            Some((Protocol::Udp, port)) => Some(Transport::Udp(port)),
            Some((Protocol::Icmp, _)) => Some(Transport::Icmp),
        };
        let at = acequia_policy::Timestamp::from_unix_seconds(at.unwrap_or(self.now().0));
        let age = self.posture_age(from).await?;
        let org = self.org;
        self.on_snapshot(|snapshot| {
            let explanation = snapshot
                .compiler
                .explain(from, to, transport, Some(at))
                .map_err(|_| AdminError::NotFound)?;
            self.count_explained(verdict_name(explanation.verdict), "admin");
            let names = rule_names(snapshot, org);
            Ok(AdminReply::Explanation(Box::new(convert::explanation(
                &explanation,
                &|key| names.get(key).cloned(),
                age,
            ))))
        })
        .await?
    }

    pub(super) async fn explain_exit_pair(
        &self,
        from: DeviceId,
        exit: DeviceId,
        at: Option<i64>,
    ) -> Result<AdminReply, AdminError> {
        self.own(from)?;
        self.own(exit)?;
        let at = acequia_policy::Timestamp::from_unix_seconds(at.unwrap_or(self.now().0));
        let age = self.posture_age(from).await?;
        let org = self.org;
        self.on_snapshot(|snapshot| {
            let explanation = snapshot
                .compiler
                .explain_exit(from, exit, Some(at))
                .map_err(|_| AdminError::NotFound)?;
            self.count_explained(verdict_name(explanation.verdict), "admin");
            let names = rule_names(snapshot, org);
            Ok(AdminReply::Explanation(Box::new(convert::explanation(
                &explanation,
                &|key| names.get(key).cloned(),
                age,
            ))))
        })
        .await?
    }

    /// The member view: only what the caller's own device lacks.
    pub(super) async fn explain_self(
        &self,
        caller: &Caller,
        target: SelfTarget,
    ) -> Result<AdminReply, AdminError> {
        let at = acequia_policy::Timestamp::from_unix_seconds(self.now().0);
        let from = caller.device()?;
        self.on_snapshot(|snapshot| {
            let explanation = match target {
                SelfTarget::Device(to) => snapshot.compiler.explain(from, to, None, Some(at)),
                SelfTarget::Exit(exit) => snapshot.compiler.explain_exit(from, exit, Some(at)),
            };
            // Unknown targets look like targets without access.
            self.count_explained(
                explanation
                    .as_ref()
                    .map_or("no_rule", |explanation| verdict_name(explanation.verdict)),
                "self",
            );
            Ok(AdminReply::SelfAccess(
                explanation.map_or(wire::SelfAccess::NoAccess, |explanation| {
                    convert::self_access(&explanation)
                }),
            ))
        })
        .await?
    }

    // --- History ---

    pub(super) async fn history(
        &self,
        before: Option<u64>,
        rule: Option<RuleId>,
        author: Option<UserId>,
    ) -> Result<AdminReply, AdminError> {
        if rule.is_some_and(|rule| rule.org() != self.org)
            || author.is_some_and(|author| author.org() != self.org)
        {
            return Ok(AdminReply::History(Vec::new()));
        }
        let mut tx = self.store.read().await?;
        let versions = tx
            .policy_versions(self.org, before, rule, author, PAGE_MAX)
            .await?;
        tx.commit().await?;
        Ok(AdminReply::History(
            versions.into_iter().map(version_view).collect(),
        ))
    }

    pub(super) async fn version_view(&self, number: u64) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let row = tx.policy_version(self.org, number).await?;
        tx.commit().await?;
        let row = row.ok_or(AdminError::NotFound)?;
        let source = row.source.clone();
        Ok(AdminReply::Version {
            version: Box::new(version_view(row)),
            source,
        })
    }

    // --- Roles ---

    pub(super) async fn role_views(&self) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let members = tx.role_members(self.org).await?;
        tx.commit().await?;
        Ok(AdminReply::Roles(
            members
                .into_iter()
                .map(|(role, user, since)| RoleMember {
                    role,
                    user,
                    since: since.0,
                })
                .collect(),
        ))
    }

    // --- Exit nodes ---

    pub(super) async fn exit_views(
        &self,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
    ) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let exits = tx.exit_nodes(self.org).await?;
        let devices: HashMap<DeviceId, Device> = tx
            .devices(self.org)
            .await?
            .into_iter()
            .map(|device| (device.id, device))
            .collect();
        tx.commit().await?;
        let (rules, _) = self.summaries().await?;
        Ok(AdminReply::ExitNodes(
            exits
                .into_iter()
                .filter_map(|exit| {
                    let device = devices.get(&exit.device)?;
                    let naming = rules
                        .iter()
                        .filter_map(|rule| match &rule.rule {
                            RuleView::Visual { id, rule } => rule
                                .reaches
                                .any_of
                                .contains(&wire::Target::Internet { exit: exit.device })
                                .then_some(*id),
                            RuleView::Advanced { .. } => None,
                        })
                        .collect();
                    Some(ExitNodeView {
                        device: exit.device,
                        name: device.name.clone(),
                        region: exit.region,
                        state: exit.state,
                        advertised_at: exit.advertised_at.0,
                        approved_by: exit.approved_by,
                        approved_at: exit.approved_at.map(|at| at.0),
                        online: online(exit.device),
                        rules: naming,
                    })
                })
                .collect(),
        ))
    }

    /// The caller's device offers itself as an exit node; network admins
    /// hear of it.
    pub(super) async fn advertise_exit(
        &self,
        caller: &Caller,
        region: &str,
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        bounded(region, REGION_MAX, Field::Name, false)?;
        if region.trim().is_empty() {
            return Err(invalid(Field::Name, "the region needs a name"));
        }
        let region = region.trim();
        let device = caller.device()?;
        let mut tx = self.store.read().await?;
        let previous = tx.exit_node(device).await?;
        tx.commit().await?;
        // A rejection sticks; an approval holds for the region it was given
        // for, so a new region needs approving again (and the node leaves
        // every netmap's exits meanwhile).
        let (state, notify) = match &previous {
            None => (ExitState::Pending, true),
            Some(previous) => match previous.state {
                ExitState::Rejected => (ExitState::Rejected, false),
                ExitState::Approved if previous.region == region => (ExitState::Approved, false),
                ExitState::Approved => (ExitState::Pending, true),
                ExitState::Pending => (ExitState::Pending, previous.region != region),
            },
        };
        let unapproved = previous
            .as_ref()
            .is_some_and(|previous| previous.state == ExitState::Approved)
            && state != ExitState::Approved;
        let mut tx = if unapproved {
            self.directory_write().await?
        } else {
            self.store.write().await?
        };
        tx.advertise_exit(device, region, state, self.now()).await?;
        if unapproved {
            tx.record(crate::store::Changed::Device(device));
        }
        tx.commit().await?;
        // Losing an approval is always told; new and moved advertisements at
        // most once per cooldown.
        if notify && (unapproved || self.exit_notice_due(device, ExitNotice::Advertised)) {
            notices.push(Dispatch {
                audience: Audience::Approvers {
                    role: wire::Role::NetworkAdmin,
                    except: None,
                },
                notice: wire::Notice::Admin(wire::AdminEvent::ExitNodeAdvertised {
                    device,
                    region: region.to_owned(),
                }),
            });
        }
        Ok(AdminReply::Done)
    }

    /// The caller's device stops offering itself; an approved node leaves
    /// every netmap's exits.
    pub(super) async fn withdraw_exit(&self, caller: &Caller) -> Result<AdminReply, AdminError> {
        let device = caller.device()?;
        let mut tx = self.store.write().await?;
        let previous = tx.exit_node(device).await?;
        drop(tx);
        let approved = previous.is_some_and(|previous| previous.state == ExitState::Approved);
        let mut tx = if approved {
            self.directory_write().await?
        } else {
            self.store.write().await?
        };
        tx.delete_exit_node(device).await?;
        if approved {
            tx.record(crate::store::Changed::Device(device));
        }
        tx.commit().await?;
        Ok(AdminReply::Done)
    }

    /// What network admins hear when an approved exit node's session
    /// starts (`up`) or ends.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn exit_presence(&self, device: DeviceId, up: bool) -> Result<Vec<Dispatch>, Error> {
        let mut tx = self.store.read().await?;
        let exit = tx.exit_node(device).await?;
        tx.commit().await?;
        let Some(exit) = exit.filter(|exit| exit.state == ExitState::Approved) else {
            return Ok(Vec::new());
        };
        let exit = Some(exit);
        // An exit node coming back is told only after it was told down (the
        // server keeps that); going down at most once per cooldown.
        if !up && !self.exit_notice_due(device, ExitNotice::Down) {
            return Ok(Vec::new());
        }
        let users_now = self
            .on_snapshot(|snapshot| {
                snapshot
                    .compiler
                    .exit_users(device)
                    .map(|users| users.len())
            })
            .await?
            .ok()
            .and_then(|users| u32::try_from(users).ok());
        let mut tx = self.store.read().await?;
        let found = tx.device(device).await?;
        tx.commit().await?;
        let data = crate::service::webhooks::EventData {
            exit: Some(crate::service::webhooks::Exit {
                device: crate::service::webhooks::id(device),
                name: found.map(|found| found.name.to_string()),
                region: exit.map(|exit| exit.region),
            }),
            users_now,
            ..crate::service::webhooks::EventData::default()
        };
        let kind = if up {
            wire::EventType::ExitUp
        } else {
            wire::EventType::ExitDown
        };
        self.emit_runtime(&format!("exit:{}", device.local()), kind, data)
            .await?;
        let event = if up {
            wire::AdminEvent::ExitNodeUp { device }
        } else {
            wire::AdminEvent::ExitNodeDown { device }
        };
        Ok(vec![Dispatch {
            audience: Audience::Approvers {
                role: wire::Role::NetworkAdmin,
                except: None,
            },
            notice: wire::Notice::Admin(event),
        }])
    }

    /// Whether network admins may hear about `device` now: not within
    /// [`crate::service::EXIT_NOTICE_COOLDOWN_SECS`] of the last notice.
    /// Records the notice when it is due.
    fn exit_notice_due(&self, device: DeviceId, kind: ExitNotice) -> bool {
        let now = self.now();
        let mut last = self
            .exit_notices
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let due = last.get(&(device, kind)).is_none_or(|at| {
            now.0.saturating_sub(at.0) >= crate::service::EXIT_NOTICE_COOLDOWN_SECS
        });
        if due {
            // Bounded by the devices that ever advertised; drop old entries.
            last.retain(|_, at| {
                now.0.saturating_sub(at.0) < crate::service::EXIT_NOTICE_COOLDOWN_SECS
            });
            last.insert((device, kind), now);
        }
        due
    }

    // --- DNS ---

    pub(super) async fn dns_profile_views(&self) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let profiles = tx.dns_profiles(self.org).await?;
        tx.commit().await?;
        Ok(AdminReply::DnsProfiles(
            profiles.into_iter().map(profile_view).collect(),
        ))
    }

    pub(super) async fn create_dns_profile(
        &self,
        profile: DnsProfileSpec,
    ) -> Result<AdminReply, AdminError> {
        bounded(&profile.name, 64, Field::Name, false)?;
        if profile.name.trim().is_empty() {
            return Err(invalid(Field::Name, "the profile needs a name"));
        }
        if profile.lists.len() > PROFILE_LISTS_MAX {
            return Err(invalid(Field::Request, "too many lists"));
        }
        for list in &profile.lists {
            let url = list.url.as_str();
            if url.len() > 2048 || !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(invalid(Field::Request, "lists are http(s) URLs"));
            }
        }
        let row = ProfileRow {
            id: DnsProfileId::random(self.org).map_err(Error::Randomness)?,
            name: profile.name.trim().to_owned(),
            block_doh: profile.block_doh,
            builtin: false,
            lists: profile
                .lists
                .iter()
                .map(|list| (list.url.clone(), list.format))
                .collect(),
        };
        let mut tx = self.store.write().await?;
        if let Err(error) = tx.insert_dns_profile(&row, self.now()).await {
            return Err(if error.is_unique_violation() {
                AdminError::NameTaken
            } else {
                Error::from(error).into()
            });
        }
        tx.commit().await?;
        Ok(AdminReply::DnsProfile(profile_view(row)))
    }

    pub(super) async fn dns_group_view(&self, group: GroupId) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        self.load_group(&mut tx, group).await?;
        let profile = tx.group_dns_profile(group).await?;
        let domains = tx.allowed_domains(self.org, Some(group)).await?;
        let lists = tx.group_blocklists(self.org).await?;
        tx.commit().await?;
        Ok(AdminReply::DnsGroup(Box::new(DnsGroupView {
            group,
            profile,
            lists: lists
                .into_iter()
                .filter(|list| list.group == group)
                .map(|list| ListState {
                    list: DnsList {
                        url: list.url.clone(),
                        format: list.format,
                    },
                    pinned_at: list.pin.map(|pin| pin.pinned_at.0),
                    checked_at: list.checked_at.map(|at| at.0),
                })
                .collect(),
            allowed_domains: domains
                .get(&group)
                .map(|domains| domains.iter().cloned().collect())
                .unwrap_or_default(),
        })))
    }

    // --- Shares ---

    pub(super) async fn share_views(&self) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let shares = tx.shares(self.org).await?;
        tx.commit().await?;
        Ok(AdminReply::Shares(
            shares
                .into_iter()
                .map(|share| ShareView {
                    id: share.id,
                    direction: share.direction,
                    share: wire::ShareSpec {
                        group: share.group,
                        partner: share.partner,
                        partner_domain: share.partner_domain,
                        ports: share.ports,
                        enabled: share.enabled,
                    },
                    created_at: share.created_at.0,
                })
                .collect(),
        ))
    }

    // --- Settings ---

    pub(super) async fn settings_view(&self) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let settings = tx.settings(self.org).await?;
        tx.commit().await?;
        Ok(AdminReply::Settings(settings_wire(settings)))
    }

    pub(super) async fn set_settings(
        &self,
        settings: OrgSettings,
    ) -> Result<AdminReply, AdminError> {
        if !(3_600..=30 * 86_400).contains(&settings.posture_stale_secs)
            || !(3_600..=90 * 86_400).contains(&settings.request_expiry_secs)
        {
            return Err(invalid(
                Field::Request,
                "posture staleness 1 hour to 30 days, request expiry 1 hour to 90 days",
            ));
        }
        let lock = &settings.connection_lock;
        if lock.exempt_users.len() > wire::LOCK_EXEMPT_USERS_MAX {
            return Err(invalid(
                Field::Request,
                "the connection lock exempts at most 64 people by name",
            ));
        }
        let lock = StoredLock {
            enabled: lock.enabled,
            exempt_roles: lock.exempt_roles.iter().copied().collect(),
            exempt_users: lock.exempt_users.iter().copied().collect(),
        };
        let mut tx = self.store.write().await?;
        // The lock is part of every netmap: changing it moves the revision,
        // and replicas reload their snapshot when they see another lock.
        if tx.stored_lock(self.org).await? != lock {
            tx.bump_revision(self.org).await?;
        }
        for &user in &lock.exempt_users {
            if user.org() != self.org || tx.user(user).await?.is_none() {
                return Err(AdminError::NotFound);
            }
        }
        tx.set_settings(
            self.org,
            Settings {
                posture_stale_secs: i64::from(settings.posture_stale_secs),
                request_expiry_secs: i64::from(settings.request_expiry_secs),
                people_admins_create_tokens: settings.people_admins_create_tokens,
                lock,
            },
        )
        .await?;
        let saved = settings_wire(tx.settings(self.org).await?);
        tx.commit().await?;
        Ok(AdminReply::Settings(saved))
    }
}

fn settings_wire(settings: Settings) -> OrgSettings {
    OrgSettings {
        posture_stale_secs: u32::try_from(settings.posture_stale_secs).unwrap_or(u32::MAX),
        request_expiry_secs: u32::try_from(settings.request_expiry_secs).unwrap_or(u32::MAX),
        people_admins_create_tokens: settings.people_admins_create_tokens,
        connection_lock: wire::ConnectionLock {
            enabled: settings.lock.enabled,
            exempt_roles: settings.lock.exempt_roles.into_iter().collect(),
            exempt_users: settings.lock.exempt_users.into_iter().collect(),
        },
    }
}

fn profile_view(row: ProfileRow) -> DnsProfileView {
    DnsProfileView {
        id: row.id,
        profile: DnsProfileSpec {
            name: row.name,
            lists: row
                .lists
                .into_iter()
                .map(|(url, format)| DnsList { url, format })
                .collect(),
            block_doh: row.block_doh,
        },
        builtin: row.builtin,
    }
}

fn invite_view(invite: &crate::model::Invite, now: Timestamp) -> InviteView {
    InviteView {
        id: invite.id,
        user: match invite.target {
            crate::model::InviteTarget::User(user) => Some(user),
            crate::model::InviteTarget::RandomPlaceholder => None,
        },
        max_uses: invite.max_uses,
        uses: invite.uses,
        expires_at: invite.expires_at.0,
        status: match invite.status(now) {
            InviteStatus::Active => wire::InviteStatus::Active,
            InviteStatus::Expired => wire::InviteStatus::Expired,
            InviteStatus::Exhausted => wire::InviteStatus::Exhausted,
            InviteStatus::Revoked => wire::InviteStatus::Revoked,
        },
        groups: invite.groups.iter().copied().collect(),
        approval: invite.approval.required(),
        created_by_token: None,
        external_ref: None,
    }
}

pub(super) fn version_view(row: crate::store::VersionRow) -> VersionView {
    VersionView {
        version: row.version,
        author: row.meta.author,
        approver: row.meta.approver,
        request: row.meta.request,
        summary: row.meta.summary,
        note: row.meta.note,
        impact: row.meta.impact,
        change: row.meta.change.map(shown),
        created_at: row.created_at.0,
    }
}

/// Names of the rules of the snapshot's policy, by key.
/// A verdict's name in analytics (`explain.usage`).
const fn verdict_name(verdict: acequia_policy::Verdict) -> &'static str {
    match verdict {
        acequia_policy::Verdict::Allowed => "allowed",
        acequia_policy::Verdict::BlockedByRule => "blocked",
        acequia_policy::Verdict::NoRule => "no_rule",
        acequia_policy::Verdict::NotNow => "not_now",
    }
}

fn rule_names(
    snapshot: &Snapshot,
    org: acequia_core::OrgId,
) -> HashMap<acequia_policy::rules::RuleKey, String> {
    RuleSet::recognise(snapshot.compiler.policy(), org)
        .entries()
        .iter()
        .filter_map(|entry| {
            Some((
                acequia_policy::rules::RuleKey::Rule(entry.id()?),
                entry.name()?.to_owned(),
            ))
        })
        .collect()
}

#[expect(
    clippy::too_many_arguments,
    reason = "one row of the rule list, assembled in one place"
)]
fn summary(
    snapshot: &Snapshot,
    catalog: &SnapshotCatalog<'_>,
    names: &Names,
    entry: &RuleEntry,
    org: acequia_core::OrgId,
    created_by: Option<UserId>,
    updated_at: Option<i64>,
    version: Option<u64>,
    pending: Option<acequia_core::ChangeRequestId>,
) -> RuleSummary {
    match entry {
        RuleEntry::Visual(rule) => {
            let who = covered(snapshot, org, &rule.who);
            let requirements =
                Requirements::try_from_checks(rule.requires.iter().copied()).unwrap_or_default();
            let compliant = who
                .iter()
                .filter(|&&device| {
                    requirements.satisfied_by(&snapshot.directory.compliance(device))
                })
                .count();
            let broken = rule
                .who
                .any_of
                .iter()
                .chain(&rule.who.except)
                .chain(&rule.reaches.any_of)
                .any(|target| !catalog.contains(target));
            RuleSummary {
                sentence: rule.sentence(|target| names.of(target)),
                rule: RuleView::Visual {
                    id: convert::wire_rule_id(rule.id),
                    rule: convert::wire_rule(rule),
                },
                created_by,
                updated_at,
                version,
                pending,
                who_devices: count(who.len()),
                reaches_devices: count(covered(snapshot, org, &rule.reaches).len()),
                compliant: count(compliant),
                broken,
            }
        }
        RuleEntry::Advanced(rule) => RuleSummary {
            sentence: "Hand-written rule.".to_owned(),
            rule: RuleView::Advanced {
                id: rule.id.map(convert::wire_rule_id),
                name: rule.name.clone(),
                enabled: rule.enabled,
                source: rule.source.clone(),
            },
            created_by,
            updated_at,
            version,
            pending,
            who_devices: 0,
            reaches_devices: 0,
            compliant: 0,
            broken: false,
        },
    }
}
