//! Parts of the directory for screens over large organizations: the
//! entries behind a few ids, its sizes, a group's members, a person's
//! devices and the groups whose DNS is filtered.

use std::collections::BTreeSet;

use acequia_core::control::admin::{
    AdminError, AdminReply, DirectoryEntries, DirectoryRefs, DnsGroupView, DnsList, Field,
    GroupEntry, GroupMember, GroupView, ListState, MemberView, PAGE_MAX, RESOLVE_MAX, UserView,
};
use acequia_core::{GroupId, UserId};

use super::invalid;
use crate::Coordinator;
use crate::model::{Clock, GroupBlocklist, UserKind};

/// The part of `items` a page starting after `skip` entries holds.
fn page<T>(items: impl IntoIterator<Item = T>, skip: u32) -> impl Iterator<Item = T> {
    items
        .into_iter()
        .skip(usize::try_from(skip).unwrap_or(usize::MAX))
        .take(PAGE_MAX)
}

fn list_state(list: &GroupBlocklist) -> ListState {
    ListState {
        list: DnsList {
            url: list.url.clone(),
            format: list.format,
        },
        pinned_at: list.pin.map(|pin| pin.pinned_at.0),
        checked_at: list.checked_at.map(|at| at.0),
    }
}

impl<C: Clock> Coordinator<C> {
    /// The entries behind `refs`; what does not exist is left out.
    pub(super) async fn resolve(&self, refs: DirectoryRefs) -> Result<AdminReply, AdminError> {
        if refs.len() > RESOLVE_MAX {
            return Err(invalid(
                Field::Request,
                &format!("at most {RESOLVE_MAX} entries at once"),
            ));
        }
        let own = |org| org == self.org;
        let exits = if refs.devices.is_empty() {
            std::collections::BTreeMap::default()
        } else {
            self.exit_states().await?
        };
        let mut found = DirectoryEntries::default();
        let mut groups = Vec::new();
        let mut tx = self.store.read().await?;
        for user in refs.users.into_iter().filter(|user| own(user.org())) {
            let Some(user) = tx.user(user).await? else {
                continue;
            };
            found.users.push(UserView {
                id: user.id,
                name: user.name.to_string(),
                placeholder: matches!(user.kind, UserKind::Placeholder),
                roles: tx.roles_of(user.id).await?.into_iter().collect(),
                devices: tx.live_device_count(user.id).await?,
                groups: user.groups.into_iter().collect(),
            });
        }
        for device in refs.devices.into_iter().filter(|device| own(device.org())) {
            if let Some(device) = tx.device(device).await? {
                found.devices.push(Self::view_of(device, &exits));
            }
        }
        for group in refs.groups.into_iter().filter(|group| own(group.org())) {
            if let Some(group) = tx.group(group).await? {
                let people = tx.people_in(group.id).await?;
                groups.push((group, people));
            }
        }
        let owner_only = if groups.is_empty() {
            BTreeSet::new()
        } else {
            self.owner_only_groups(&mut tx).await?
        };
        tx.commit().await?;
        if groups.is_empty() {
            return Ok(AdminReply::Resolved(Box::new(found)));
        }
        let devices: Vec<usize> = self
            .on_snapshot(|snapshot| {
                groups
                    .iter()
                    .map(|(group, _)| snapshot.compiler.devices_in(group.id).len())
                    .collect()
            })
            .await?;
        found.groups = groups
            .into_iter()
            .zip(devices)
            .map(|((group, people), devices)| GroupEntry {
                people,
                group: GroupView {
                    owner_only: owner_only.contains(&group.id),
                    id: group.id,
                    name: group.name.to_string(),
                    parents: group.parents.into_iter().collect(),
                    devices: u32::try_from(devices).unwrap_or(u32::MAX),
                },
            })
            .collect();
        Ok(AdminReply::Resolved(Box::new(found)))
    }

    pub(super) async fn directory_counts(&self) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let counts = tx.directory_counts(self.org).await?;
        tx.commit().await?;
        Ok(AdminReply::DirectoryCounts(counts))
    }

    pub(super) async fn group_member_views(
        &self,
        group: GroupId,
        skip: u32,
    ) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        self.load_group(&mut tx, group).await?;
        let (users, devices) = tx.group_members(group).await?;
        let mut members = Vec::with_capacity(users.len().saturating_add(devices.len()));
        if !users.is_empty() {
            let people = tx.users(self.org).await?;
            members.extend(
                people
                    .into_iter()
                    .filter(|user| users.contains(&user.id))
                    .map(|user| MemberView {
                        member: GroupMember::User(user.id),
                        name: user.name.to_string(),
                    }),
            );
        }
        for device in devices {
            if let Some(device) = tx
                .device(device)
                .await?
                .filter(crate::model::Device::is_live)
            {
                members.push(MemberView {
                    member: GroupMember::Device(device.id),
                    name: device.name.to_string(),
                });
            }
        }
        tx.commit().await?;
        // Names may repeat between people and devices: the id settles it,
        // so pages never overlap.
        let id = |member: &GroupMember| match member {
            GroupMember::User(id) => id.local(),
            GroupMember::Device(id) => id.local(),
        };
        members.sort_by(|a, b| {
            (&a.name, id(&a.member))
                .partial_cmp(&(&b.name, id(&b.member)))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let total = u32::try_from(members.len()).unwrap_or(u32::MAX);
        Ok(AdminReply::GroupMembers {
            members: page(members, skip).collect(),
            total,
        })
    }

    pub(super) async fn user_device_views(
        &self,
        user: UserId,
        skip: u32,
    ) -> Result<AdminReply, AdminError> {
        let exits = self.exit_states().await?;
        let mut tx = self.store.read().await?;
        self.load_user(&mut tx, user).await?;
        let owned = tx.devices_owned_by(user).await?;
        let mut devices = Vec::new();
        for device in page(owned, skip) {
            // Read again for its groups.
            if let Some(device) = tx.device(device.id).await? {
                devices.push(Self::view_of(device, &exits));
            }
        }
        tx.commit().await?;
        Ok(AdminReply::Devices(devices))
    }

    pub(super) async fn dns_group_views(&self, skip: u32) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let groups = tx.groups(self.org).await?;
        let profiles = tx.all_group_dns_profiles(self.org).await?;
        let lists = tx.group_blocklists(self.org).await?;
        let mut domains = tx.allowed_domains(self.org, None).await?;
        tx.commit().await?;
        let mut filtered: Vec<_> = groups
            .into_iter()
            .filter(|group| {
                profiles.contains_key(&group.id)
                    || domains.contains_key(&group.id)
                    || lists.iter().any(|list| list.group == group.id)
            })
            .collect();
        filtered.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        Ok(AdminReply::DnsGroups(
            page(filtered, skip)
                .map(|group| DnsGroupView {
                    group: group.id,
                    profile: profiles.get(&group.id).copied(),
                    lists: lists
                        .iter()
                        .filter(|list| list.group == group.id)
                        .map(list_state)
                        .collect(),
                    allowed_domains: domains
                        .remove(&group.id)
                        .map(|domains| domains.into_iter().collect())
                        .unwrap_or_default(),
                })
                .collect(),
        ))
    }
}
