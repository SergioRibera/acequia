//! What the IPC backend remembers between calls: the small ids the screens
//! use for the coordinator's ids, the directory names rules and requests
//! are shown with, and who the device's owner is.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use acequia_core::control::admin::{
    DeviceView, DirectoryCounts, DirectoryEntries, DirectoryRefs, ExitNodeView, GroupEntry,
    GroupView, RESOLVE_MAX, Role, RoleMember, UserView, WhoAmI,
};
use acequia_core::control::{DnsFilterLock, Reauthentication, Suspension};
use acequia_core::{ChangeRequestId, ClientVersion, InviteId, RuleId, ShareId};

use crate::backend::types::{self as app, AdminRoles};

/// How long directory names are reused before they are read again.
pub(super) const DIRECTORY_TTL: Duration = Duration::from_secs(30);
/// How long the owner's roles are reused before they are read again.
pub(super) const ACCOUNT_TTL: Duration = Duration::from_secs(60);

/// Hands out small ids for large ones, both ways. Ids start at 1 and are
/// never reused while the app runs.
#[derive(Debug)]
pub(super) struct Interner<T> {
    values: Vec<T>,
    index: HashMap<T, u32>,
}

impl<T> Default for Interner<T> {
    fn default() -> Self {
        Self {
            values: Vec::new(),
            index: HashMap::new(),
        }
    }
}

impl<T: Copy + Eq + Hash> Interner<T> {
    /// The small id of `value`, assigning one the first time.
    pub(super) fn local(&mut self, value: T) -> u32 {
        if let Some(id) = self.index.get(&value) {
            return *id;
        }
        self.values.push(value);
        let id = u32::try_from(self.values.len()).unwrap_or(u32::MAX);
        self.index.insert(value, id);
        id
    }

    /// The value behind a small id, if it was handed out.
    #[must_use]
    pub(super) fn remote(&self, id: u32) -> Option<T> {
        self.values
            .get(usize::try_from(id).ok()?.checked_sub(1)?)
            .copied()
    }
}

/// A rule as the list names it: advanced rules may have no id yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum RuleSlot {
    /// A rule with an id.
    Id(RuleId),
    /// An advanced rule without `@rule`, by the hash of its text.
    Unassigned(u64),
}

/// Small ids of every kind the screens hold.
#[derive(Debug, Default)]
pub(super) struct Ids {
    pub(super) devices: Interner<acequia_core::DeviceId>,
    pub(super) users: Interner<acequia_core::UserId>,
    pub(super) groups: Interner<acequia_core::GroupId>,
    pub(super) rules: Interner<RuleSlot>,
    pub(super) requests: Interner<ChangeRequestId>,
    pub(super) invites: Interner<InviteId>,
    pub(super) shares: Interner<ShareId>,
    pub(super) tokens: Interner<acequia_core::TokenId>,
    pub(super) webhooks: Interner<acequia_core::WebhookId>,
    pub(super) asks: Interner<acequia_core::AskId>,
    /// The minimum version a rule's `client-version` check asks for, as
    /// the screens keep only the check.
    pub(super) client_versions: HashMap<app::RuleId, ClientVersion>,
}

impl Ids {
    pub(super) fn device(&mut self, id: acequia_core::DeviceId) -> app::DeviceId {
        app::DeviceId(self.devices.local(id))
    }
    pub(super) fn user(&mut self, id: acequia_core::UserId) -> app::UserId {
        app::UserId(self.users.local(id))
    }
    pub(super) fn group(&mut self, id: acequia_core::GroupId) -> app::GroupId {
        app::GroupId(self.groups.local(id))
    }
    pub(super) fn rule(&mut self, slot: RuleSlot) -> app::RuleId {
        app::RuleId(self.rules.local(slot))
    }
    pub(super) fn request(&mut self, id: ChangeRequestId) -> app::RequestId {
        app::RequestId(self.requests.local(id))
    }
    pub(super) fn invite(&mut self, id: InviteId) -> app::InviteId {
        app::InviteId(self.invites.local(id))
    }
    pub(super) fn share(&mut self, id: ShareId) -> app::ShareId {
        app::ShareId(self.shares.local(id))
    }
    pub(super) fn token(&mut self, id: acequia_core::TokenId) -> app::TokenId {
        app::TokenId(self.tokens.local(id))
    }
    pub(super) fn webhook(&mut self, id: acequia_core::WebhookId) -> app::WebhookId {
        app::WebhookId(self.webhooks.local(id))
    }
    pub(super) fn ask(&mut self, id: acequia_core::AskId) -> app::AskId {
        app::AskId(self.asks.local(id))
    }
}

/// Ids of directory entries.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Refs {
    pub(super) users: BTreeSet<acequia_core::UserId>,
    pub(super) groups: BTreeSet<acequia_core::GroupId>,
    pub(super) devices: BTreeSet<acequia_core::DeviceId>,
}

impl Refs {
    #[must_use]
    pub(super) fn is_empty(&self) -> bool {
        self.users.is_empty() && self.groups.is_empty() && self.devices.is_empty()
    }

    /// Takes the next ids to ask for, as many as one request names;
    /// `None` once there are none left.
    pub(super) fn next(&mut self) -> Option<DirectoryRefs> {
        fn take<T: Ord>(from: &mut BTreeSet<T>, room: &mut usize) -> Vec<T> {
            let taken: Vec<T> = std::iter::from_fn(|| from.pop_first())
                .take(*room)
                .collect();
            *room = room.saturating_sub(taken.len());
            taken
        }
        let mut room = RESOLVE_MAX;
        let refs = DirectoryRefs {
            users: take(&mut self.users, &mut room),
            groups: take(&mut self.groups, &mut room),
            devices: take(&mut self.devices, &mut room),
        };
        (!refs.is_empty()).then_some(refs)
    }
}

/// The part of the organization's directory the screens showed lately.
///
/// Entries are read by id when something names them: a lookup of an entry
/// not here notes the id as wanted, the backend reads what is wanted and
/// converts again ([`super::admin::Admin::names`]). An organization of any
/// size costs what its screens show.
#[derive(Debug, Default)]
pub(super) struct Directory {
    users: HashMap<acequia_core::UserId, UserView>,
    groups: HashMap<acequia_core::GroupId, GroupEntry>,
    devices: HashMap<acequia_core::DeviceId, DeviceView>,
    /// Ids the coordinator answered nothing for: what they named no longer
    /// exists.
    missing: Refs,
    wanted: RefCell<Refs>,
    pub(super) exits: HashMap<acequia_core::DeviceId, ExitNodeView>,
    pub(super) roles: Vec<RoleMember>,
    /// People who are suspended.
    pub(super) suspended: HashSet<acequia_core::UserId>,
    pub(super) counts: DirectoryCounts,
    pub(super) loaded: Option<Instant>,
}

impl Directory {
    #[must_use]
    pub(super) fn fresh(&self) -> bool {
        self.loaded.is_some_and(|at| at.elapsed() < DIRECTORY_TTL)
    }

    /// The person `id`; wanted when not read yet.
    #[must_use]
    pub(super) fn user(&self, id: acequia_core::UserId) -> Option<&UserView> {
        let found = self.users.get(&id);
        if found.is_none() && !self.missing.users.contains(&id) {
            self.wanted.borrow_mut().users.insert(id);
        }
        found
    }

    /// The group `id`; wanted when not read yet.
    #[must_use]
    pub(super) fn group(&self, id: acequia_core::GroupId) -> Option<&GroupView> {
        self.group_entry(id).map(|entry| &entry.group)
    }

    fn group_entry(&self, id: acequia_core::GroupId) -> Option<&GroupEntry> {
        let found = self.groups.get(&id);
        if found.is_none() && !self.missing.groups.contains(&id) {
            self.wanted.borrow_mut().groups.insert(id);
        }
        found
    }

    /// The device `id`; wanted when not read yet.
    #[must_use]
    pub(super) fn device(&self, id: acequia_core::DeviceId) -> Option<&DeviceView> {
        let found = self.devices.get(&id);
        if found.is_none() && !self.missing.devices.contains(&id) {
            self.wanted.borrow_mut().devices.insert(id);
        }
        found
    }

    /// Whether the coordinator said there is no such person.
    #[must_use]
    pub(super) fn lacks_user(&self, id: acequia_core::UserId) -> bool {
        self.missing.users.contains(&id)
    }

    /// Whether the coordinator said there is no such group.
    #[must_use]
    pub(super) fn lacks_group(&self, id: acequia_core::GroupId) -> bool {
        self.missing.groups.contains(&id)
    }

    /// Whether the coordinator said there is no such device.
    #[must_use]
    pub(super) fn lacks_device(&self, id: acequia_core::DeviceId) -> bool {
        self.missing.devices.contains(&id)
    }

    /// The ids looked up and not found since the last call.
    #[must_use]
    pub(super) fn take_wanted(&self) -> Refs {
        self.wanted.take()
    }

    /// Records the coordinator's answer to `asked`.
    pub(super) fn learn(&mut self, asked: DirectoryRefs, found: DirectoryEntries) {
        self.missing.users.extend(asked.users);
        self.missing.groups.extend(asked.groups);
        self.missing.devices.extend(asked.devices);
        for user in found.users {
            self.missing.users.remove(&user.id);
            self.users.insert(user.id, user);
        }
        for entry in found.groups {
            self.missing.groups.remove(&entry.group.id);
            self.groups.insert(entry.group.id, entry);
        }
        for device in found.devices {
            self.missing.devices.remove(&device.id);
            self.devices.insert(device.id, device);
        }
    }

    #[must_use]
    pub(super) fn user_name(&self, id: acequia_core::UserId) -> String {
        self.user(id)
            .map_or_else(|| short(&id.to_string()), |user| user.name.clone())
    }

    #[must_use]
    pub(super) fn device_name(&self, id: acequia_core::DeviceId) -> String {
        if let Some(exit) = self.exits.get(&id) {
            return exit.name.to_string();
        }
        self.device(id)
            .map_or_else(|| short(&id.to_string()), |device| device.name.to_string())
    }

    #[must_use]
    pub(super) fn group_name(&self, id: acequia_core::GroupId) -> String {
        self.group(id)
            .map_or_else(|| short(&id.to_string()), |group| group.name.clone())
    }

    /// People in a group directly.
    #[must_use]
    pub(super) fn people_in(&self, group: acequia_core::GroupId) -> u32 {
        self.group_entry(group).map_or(0, |entry| entry.people)
    }

    /// Members of `role`.
    pub(super) fn members_of(&self, role: Role) -> impl Iterator<Item = acequia_core::UserId> + '_ {
        self.roles
            .iter()
            .filter(move |member| member.role == role)
            .map(|member| member.user)
    }
}

/// The last characters of an id, for something the directory does not name.
#[must_use]
pub(super) fn short(id: &str) -> String {
    let start = id.len().saturating_sub(8);
    id.get(start..).unwrap_or(id).to_owned()
}

/// The device's owner as the coordinator sees them.
#[derive(Debug, Default)]
pub(super) struct Account {
    pub(super) me: Option<WhoAmI>,
    pub(super) approvals: u32,
    pub(super) loaded: Option<Instant>,
}

impl Account {
    #[must_use]
    pub(super) fn fresh(&self) -> bool {
        self.loaded.is_some_and(|at| at.elapsed() < ACCOUNT_TTL)
    }

    /// The roles as the interface shows them; `None` for a member.
    #[must_use]
    pub(super) fn roles(&self) -> Option<AdminRoles> {
        let me = self.me.as_ref()?;
        if me.roles.is_empty() {
            return None;
        }
        Some(AdminRoles {
            owner: me.roles.contains(&Role::Owner),
            network: me.roles.contains(&Role::NetworkAdmin),
            people: me.roles.contains(&Role::PeopleAdmin),
            auditor: me.roles.contains(&Role::Auditor),
        })
    }
}

/// What the status line shows besides the service's status, read with it
/// (and on every state event): the selected exit node's name and the
/// names the DNS filter blocked in the last day.
#[derive(Debug, Clone, Default)]
pub(super) struct StatusExtras {
    pub(super) exits: Vec<acequia_ipc::ExitNodeInfo>,
    pub(super) blocked_day: Option<u32>,
    pub(super) reauthentication: Reauthentication,
    pub(super) suspension: Suspension,
    pub(super) dns_filter_lock: DnsFilterLock,
}

/// Everything the backend shares between calls and its event threads.
#[derive(Debug, Default)]
pub(super) struct Context {
    ids: Mutex<Ids>,
    directory: Mutex<Directory>,
    account: Mutex<Account>,
    /// The organization's domain, from the service's status.
    domain: Mutex<String>,
    /// Saved networks, as the service listed them last: with networks
    /// saved and none active the app shows the switcher, not onboarding.
    saved: Mutex<usize>,
    extras: Mutex<StatusExtras>,
    /// What the person was last told about signing in again.
    told: Mutex<Reauthentication>,
    /// What the person was last told about being suspended.
    suspension_told: Mutex<Suspension>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Context {
    pub(super) fn ids(&self) -> MutexGuard<'_, Ids> {
        lock(&self.ids)
    }
    pub(super) fn directory(&self) -> MutexGuard<'_, Directory> {
        lock(&self.directory)
    }
    pub(super) fn account(&self) -> MutexGuard<'_, Account> {
        lock(&self.account)
    }
    /// Records that the owner could not be read (not the operator, or no
    /// coordinator), so callers do not ask again until it expires.
    pub(super) fn forget_account(&self) {
        let mut account = self.account();
        account.me = None;
        account.loaded = Some(Instant::now());
    }
    pub(super) fn domain(&self) -> String {
        lock(&self.domain).clone()
    }
    pub(super) fn set_domain(&self, domain: String) {
        *lock(&self.domain) = domain;
    }
    pub(super) fn saved(&self) -> usize {
        *lock(&self.saved)
    }
    pub(super) fn set_saved(&self, saved: usize) {
        *lock(&self.saved) = saved;
    }
    pub(super) fn extras(&self) -> StatusExtras {
        lock(&self.extras).clone()
    }
    pub(super) fn set_extras(&self, extras: StatusExtras) {
        *lock(&self.extras) = extras;
    }
    pub(super) fn set_reauthentication(&self, state: Reauthentication) {
        lock(&self.extras).reauthentication = state;
    }
    /// What to tell the person about signing in again, once per date and
    /// when access is lost: `None` when nothing is due or they know.
    pub(super) fn reauthentication_news(&self) -> Option<Reauthentication> {
        let state = lock(&self.extras).reauthentication;
        if state.due.is_none() && !state.expired {
            return None;
        }
        (std::mem::replace(&mut *lock(&self.told), state) != state).then_some(state)
    }
    pub(super) fn set_suspension(&self, state: Suspension) {
        lock(&self.extras).suspension = state;
    }
    pub(super) fn set_dns_filter_lock(&self, state: DnsFilterLock) {
        lock(&self.extras).dns_filter_lock = state;
    }
    /// What to tell the person about being suspended, once when they are
    /// and once when they no longer are.
    pub(super) fn suspension_news(&self) -> Option<Suspension> {
        let state = lock(&self.extras).suspension;
        (std::mem::replace(&mut *lock(&self.suspension_told), state) != state).then_some(state)
    }
    /// Forgets what the coordinator said, so the next read asks again.
    pub(super) fn invalidate(&self) {
        self.directory().loaded = None;
        self.account().loaded = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn org() -> acequia_core::OrgId {
        acequia_core::OrgId::from([7; 32])
    }

    fn user(n: u16) -> acequia_core::UserId {
        let mut id = [0; 16];
        id[..2].copy_from_slice(&n.to_be_bytes());
        acequia_core::UserId::new(org(), acequia_core::LocalId::from(id))
    }

    #[test]
    fn a_lookup_wants_an_entry_until_it_is_answered() {
        let mut dir = Directory::default();
        assert_eq!(dir.user_name(user(1)).len(), 8, "its short id meanwhile");
        let _ = dir.user_name(user(2));
        let asked = dir.take_wanted().next().unwrap();
        assert_eq!(asked.users, [user(1), user(2)]);
        assert!(!dir.lacks_user(user(2)), "not asked yet");
        dir.learn(
            asked,
            DirectoryEntries {
                users: vec![UserView {
                    id: user(1),
                    name: "Ana".to_owned(),
                    placeholder: false,
                    roles: Vec::new(),
                    groups: Vec::new(),
                    devices: 0,
                }],
                ..DirectoryEntries::default()
            },
        );
        assert_eq!(dir.user_name(user(1)), "Ana");
        assert!(dir.lacks_user(user(2)), "deleted");
        let _ = dir.user_name(user(2));
        assert!(dir.take_wanted().is_empty(), "nothing is asked twice");
    }

    #[test]
    fn wanted_ids_are_asked_in_bounded_requests() {
        let mut wanted = Refs {
            users: (0..450).map(user).collect(),
            ..Refs::default()
        };
        let sizes: Vec<usize> = std::iter::from_fn(|| wanted.next())
            .map(|refs| refs.len())
            .collect();
        assert_eq!(sizes, [RESOLVE_MAX, RESOLVE_MAX, 50]);
    }

    #[test]
    fn interned_ids_round_trip_and_start_at_one() {
        let mut interner = Interner::default();
        assert_eq!(interner.local("a"), 1);
        assert_eq!(interner.local("b"), 2);
        assert_eq!(interner.local("a"), 1);
        assert_eq!(interner.remote(2), Some("b"));
        assert_eq!(interner.remote(0), None);
        assert_eq!(interner.remote(3), None);
    }
}
