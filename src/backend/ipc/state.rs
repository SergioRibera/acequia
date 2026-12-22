//! What the IPC backend remembers between calls: the small ids the screens
//! use for the coordinator's ids, the directory names rules and requests
//! are shown with, and who the device's owner is.

use acequia_core::control::Reauthentication;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use acequia_core::control::admin::{
    DeviceView, ExitNodeView, GroupView, Role, RoleMember, UserView, WhoAmI,
};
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
}

/// Directory names and counts, read page by page.
#[derive(Debug, Default)]
pub(super) struct Directory {
    pub(super) users: HashMap<acequia_core::UserId, UserView>,
    pub(super) groups: HashMap<acequia_core::GroupId, GroupView>,
    pub(super) devices: HashMap<acequia_core::DeviceId, DeviceView>,
    pub(super) exits: HashMap<acequia_core::DeviceId, ExitNodeView>,
    pub(super) roles: Vec<RoleMember>,
    /// Every page was read (no listing hit the page cap): an id not found
    /// names something that no longer exists.
    pub(super) complete: bool,
    pub(super) loaded: Option<Instant>,
}

impl Directory {
    #[must_use]
    pub(super) fn fresh(&self) -> bool {
        self.loaded.is_some_and(|at| at.elapsed() < DIRECTORY_TTL)
    }

    #[must_use]
    pub(super) fn user_name(&self, id: acequia_core::UserId) -> String {
        self.users
            .get(&id)
            .map_or_else(|| short(&id.to_string()), |user| user.name.clone())
    }

    #[must_use]
    pub(super) fn device_name(&self, id: acequia_core::DeviceId) -> String {
        self.devices.get(&id).map_or_else(
            || {
                self.exits
                    .get(&id)
                    .map_or_else(|| short(&id.to_string()), |exit| exit.name.to_string())
            },
            |device| device.name.to_string(),
        )
    }

    #[must_use]
    pub(super) fn group_name(&self, id: acequia_core::GroupId) -> String {
        self.groups
            .get(&id)
            .map_or_else(|| short(&id.to_string()), |group| group.name.clone())
    }

    /// People in a group directly.
    #[must_use]
    pub(super) fn people_in(&self, group: acequia_core::GroupId) -> u32 {
        let count = self
            .users
            .values()
            .filter(|user| user.groups.contains(&group))
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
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
    /// Forgets what the coordinator said, so the next read asks again.
    pub(super) fn invalidate(&self) {
        self.directory().loaded = None;
        self.account().loaded = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
