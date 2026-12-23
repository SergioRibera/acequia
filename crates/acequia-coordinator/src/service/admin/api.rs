//! Calls only the HTTP admin API makes. Each checks the caller's role with
//! the same [`Caller::require`] and reach rules as the control session's
//! calls, and the writes go through the same service functions; what is
//! added is what HTTP clients need that the app's screens do not: one
//! entity by id, filters, invite origins and placeholders with a contact
//! address.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use acequia_core::control::admin::{
    AdminError, AdminReply, Change, DeviceView, Field, INVITE_GROUPS_MAX, InviteTargetSpec,
    InviteView, Member, PAGE_MAX, Submitted, UserView,
};
use acequia_core::{DeviceId, GroupId, HostName, InviteCode, InviteId, InviteLink, UserId};

use super::{Caller, Dispatch, Permission, invalid};
use crate::Coordinator;
use crate::model::{Clock, UserKind, UserName};
use crate::service::invites::InviteOrigin;

/// Longest external reference of an invite.
pub const EXTERNAL_REF_MAX: usize = 128;
/// Longest contact address of a placeholder.
pub const CONTACT_EMAIL_MAX: usize = 254;

/// Who an invite made through the API registers devices for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApiInviteTarget {
    /// An existing person.
    User(UserId),
    /// A placeholder, named or named after its contact address.
    Placeholder {
        /// Its name.
        name: Option<String>,
        /// Its contact address.
        contact_email: Option<String>,
    },
    /// A fresh guest per use.
    Guest,
}

/// An invite asked for through the API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiInvite {
    /// Who devices belong to.
    pub target: ApiInviteTarget,
    /// Groups the owner of each admitted device joins.
    pub groups: Vec<GroupId>,
    /// Uses; `None` for unlimited.
    pub uses: Option<u32>,
    /// Days until it expires, 1 to 30.
    pub expires_in_days: u32,
    /// Devices wait for an admin's approval.
    pub requires_approval: bool,
    /// The asking system's reference.
    pub external_ref: Option<String>,
}

/// A new invite and the only copy of its code.
#[derive(Debug)]
pub struct InviteMade {
    /// The invite.
    pub invite: InviteView,
    /// Its code.
    pub code: InviteCode,
    /// Its link, when the coordinator writes links.
    pub link: Option<InviteLink>,
    /// The host of the page links open on, when configured.
    pub web_host: Option<HostName>,
}

/// What the API shows of a person besides [`UserView`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApiUserOrigin {
    /// The token that created the placeholder, by name.
    pub created_by_token: Option<String>,
    /// The placeholder's contact address.
    pub contact_email: Option<String>,
    /// Since when they are suspended.
    pub suspended_at: Option<i64>,
}

/// One membership change asked for by a member list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberChange {
    /// The person.
    pub user: UserId,
    /// Joined, otherwise left.
    pub join: bool,
    /// Applied as a version, or waiting as a request.
    pub outcome: Submitted,
}

fn printable(text: &str, max: usize, what: &str) -> Result<(), AdminError> {
    if text.is_empty() || text.len() > max || !text.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Err(invalid(
            Field::Request,
            &format!("{what}: 1 to {max} printable ASCII characters"),
        ));
    }
    Ok(())
}

fn check_email(email: &str) -> Result<(), AdminError> {
    printable(email, CONTACT_EMAIL_MAX, "contact_email")?;
    match email.split_once('@') {
        Some((local, domain))
            if !local.is_empty() && domain.contains('.') && !email.contains(' ') =>
        {
            Ok(())
        }
        _ => Err(invalid(Field::Request, "contact_email is not an address")),
    }
}

/// A user name from a contact address's local part.
fn name_from_email(email: &str) -> Result<UserName, AdminError> {
    let local = email
        .split('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let name: String = local
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    UserName::try_from(name.trim_matches('-'))
        .map_err(|error| invalid(Field::Name, &error.to_string()))
}

impl<C: Clock> Coordinator<C> {
    /// Creates an invite for an API token (or any caller), with the
    /// caller's permissions and reach, recording the token and reference.
    ///
    /// # Errors
    ///
    /// What creating an invite from the app gives ([`AdminError`]).
    pub async fn api_create_invite(
        &self,
        caller: &Caller,
        asked: ApiInvite,
    ) -> Result<InviteMade, AdminError> {
        caller.require(Permission::People)?;
        if !(1..=30).contains(&asked.expires_in_days) {
            return Err(invalid(Field::Request, "expires_in_days is 1 to 30"));
        }
        if asked.uses.is_some_and(|uses| !(1..=1_000).contains(&uses)) {
            return Err(invalid(Field::Request, "uses is 1 to 1000, or null"));
        }
        if asked.groups.len() > INVITE_GROUPS_MAX.min(20) {
            return Err(invalid(Field::Request, "at most 20 groups"));
        }
        if let Some(reference) = &asked.external_ref {
            printable(reference, EXTERNAL_REF_MAX, "external_ref")?;
        }
        let (target, contact_email) = match asked.target {
            ApiInviteTarget::User(user) => (InviteTargetSpec::User(user), None),
            ApiInviteTarget::Guest => (InviteTargetSpec::Guest, None),
            ApiInviteTarget::Placeholder {
                name,
                contact_email,
            } => {
                if let Some(email) = &contact_email {
                    check_email(email)?;
                }
                let name = match (name, &contact_email) {
                    (Some(name), _) => name,
                    (None, Some(email)) => name_from_email(email)?.to_string(),
                    (None, None) => {
                        return Err(invalid(
                            Field::Name,
                            "a placeholder needs a name or a contact_email",
                        ));
                    }
                };
                (InviteTargetSpec::Placeholder(name), contact_email)
            }
        };
        let origin = InviteOrigin {
            external_ref: asked.external_ref,
            contact_email,
        };
        let ttl = Duration::from_secs(u64::from(asked.expires_in_days) * 86_400);
        let reply = self
            .admin_create_invite(
                caller,
                target,
                asked.uses,
                u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX),
                asked.groups,
                asked.requires_approval,
                &origin,
            )
            .await?;
        let AdminReply::Invite {
            invite,
            code,
            link,
            web_host,
        } = reply
        else {
            return Err(AdminError::Internal);
        };
        if let Err(error) = self
            .record_audit(caller, "invite.create", &invite.id.to_string())
            .await
        {
            tracing::error!(%error, "cannot record an admin action");
        }
        Ok(InviteMade {
            invite,
            code,
            link: link.map(|link| *link),
            web_host,
        })
    }

    /// One invite, without its secret.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`], [`AdminError::NotFound`].
    pub async fn api_invite(
        &self,
        caller: &Caller,
        id: InviteId,
    ) -> Result<InviteView, AdminError> {
        self.api_invites(caller)
            .await?
            .into_iter()
            .find(|invite| invite.id == id)
            .ok_or(AdminError::NotFound)
    }

    /// Every invite, newest first.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`].
    pub async fn api_invites(&self, caller: &Caller) -> Result<Vec<InviteView>, AdminError> {
        caller.require(Permission::Read)?;
        match self.invite_views().await? {
            AdminReply::Invites(invites) => Ok(invites),
            _ => Err(AdminError::Internal),
        }
    }

    /// People matching every filter given (name substring, contact
    /// address, direct group), by name, [`PAGE_MAX`] per page.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`].
    pub async fn api_users(
        &self,
        caller: &Caller,
        filter: &UserFilter,
        cursor: Option<UserId>,
    ) -> Result<Vec<(UserView, ApiUserOrigin)>, AdminError> {
        caller.require(Permission::Read)?;
        let mut tx = self.store.read().await?;
        let users = tx.users(self.org).await?;
        let devices = tx.devices(self.org).await?;
        let roles = tx.role_members(self.org).await?;
        let mut origins = self.user_origin_map(&mut tx).await?;
        tx.commit().await?;
        let mut owned: HashMap<UserId, u32> = HashMap::new();
        for device in devices.iter().filter(|device| device.is_live()) {
            *owned.entry(device.owner).or_default() += 1;
        }
        let mut held: HashMap<UserId, Vec<acequia_core::control::admin::Role>> = HashMap::new();
        for (role, user, _) in roles {
            held.entry(user).or_default().push(role);
        }
        let mut matching: Vec<_> = users
            .into_iter()
            .filter(|user| {
                filter.name.as_ref().is_none_or(|name| {
                    user.name
                        .as_str()
                        .to_lowercase()
                        .contains(&name.to_lowercase())
                }) && filter
                    .group
                    .is_none_or(|group| user.groups.contains(&group))
                    && filter.email.as_ref().is_none_or(|email| {
                        origins.get(&user.id).is_some_and(|origin| {
                            origin
                                .contact_email
                                .as_ref()
                                .is_some_and(|found| found.eq_ignore_ascii_case(email))
                        })
                    })
            })
            .collect();
        matching.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        let start = cursor
            .and_then(|cursor| matching.iter().position(|user| user.id == cursor))
            .map_or(0, |at| at + 1);
        Ok(matching
            .into_iter()
            .skip(start)
            .take(PAGE_MAX)
            .map(|user| {
                let mut origin = origins.remove(&user.id).unwrap_or_default();
                origin.suspended_at = user.suspended.map(|held| held.since.0);
                (
                    UserView {
                        id: user.id,
                        name: user.name.to_string(),
                        placeholder: matches!(user.kind, UserKind::Placeholder),
                        roles: held.remove(&user.id).unwrap_or_default(),
                        groups: user.groups.into_iter().collect(),
                        devices: owned.get(&user.id).copied().unwrap_or_default(),
                    },
                    origin,
                )
            })
            .collect())
    }

    /// One person.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`], [`AdminError::NotFound`].
    pub async fn api_user(
        &self,
        caller: &Caller,
        id: UserId,
    ) -> Result<(UserView, ApiUserOrigin), AdminError> {
        caller.require(Permission::Read)?;
        let AdminReply::User(view) = self.one_user(id).await? else {
            return Err(AdminError::Internal);
        };
        let mut tx = self.store.read().await?;
        let mut origin = self
            .user_origin_map(&mut tx)
            .await?
            .remove(&id)
            .unwrap_or_default();
        origin.suspended_at = self
            .load_user(&mut tx, id)
            .await?
            .suspended
            .map(|held| held.since.0);
        tx.commit().await?;
        Ok((view, origin))
    }

    async fn user_origin_map(
        &self,
        tx: &mut crate::store::Tx,
    ) -> Result<BTreeMap<UserId, ApiUserOrigin>, AdminError> {
        Ok(tx
            .user_origins(self.org)
            .await?
            .into_iter()
            .map(|(user, origin)| {
                (
                    user,
                    ApiUserOrigin {
                        created_by_token: origin
                            .token
                            .map(|(id, name)| name.unwrap_or_else(|| id.local().to_string())),
                        contact_email: origin.note,
                        suspended_at: None,
                    },
                )
            })
            .collect())
    }

    /// Creates a placeholder (or finds the placeholder of that name) with
    /// a contact address.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`], [`AdminError::NameTaken`] when a member
    /// holds the name, [`AdminError::Invalid`].
    pub async fn api_create_placeholder(
        &self,
        caller: &Caller,
        name: Option<&str>,
        contact_email: Option<&str>,
    ) -> Result<(UserView, ApiUserOrigin), AdminError> {
        caller.require(Permission::People)?;
        if let Some(email) = contact_email {
            check_email(email)?;
        }
        let name = match (name, contact_email) {
            (Some(name), _) => UserName::try_from(name)
                .map_err(|error| invalid(Field::Name, &error.to_string()))?,
            (None, Some(email)) => name_from_email(email)?,
            (None, None) => {
                return Err(invalid(
                    Field::Name,
                    "a placeholder needs a name or a contact_email",
                ));
            }
        };
        let mut tx = self.directory_write().await?;
        let user = self.named_placeholder(&mut tx, name).await?;
        tx.set_user_origin(user.id, caller.token(), contact_email)
            .await?;
        tx.commit().await?;
        if let Err(error) = self
            .record_audit(caller, "user.placeholder", &user.id.to_string())
            .await
        {
            tracing::error!(%error, "cannot record an admin action");
        }
        self.api_user(caller, user.id).await
    }

    /// Every group, by name, with its direct members.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`].
    pub async fn api_groups(
        &self,
        caller: &Caller,
        cursor: Option<GroupId>,
    ) -> Result<Vec<(acequia_core::control::admin::GroupView, BTreeSet<UserId>)>, AdminError> {
        caller.require(Permission::Read)?;
        let AdminReply::Groups(groups) = self.group_views("", cursor).await? else {
            return Err(AdminError::Internal);
        };
        let mut tx = self.store.read().await?;
        let mut out = Vec::with_capacity(groups.len());
        for group in groups {
            let (users, _) = tx.group_members(group.id).await?;
            out.push((group, users.into_iter().collect()));
        }
        tx.commit().await?;
        Ok(out)
    }

    /// Makes `users` the people directly in `group`: one membership change
    /// per person joining or leaving, each applied or requested like a
    /// membership change from the app (people admins reach people without
    /// roles, and groups holding none).
    ///
    /// # Errors
    ///
    /// The first change refused ([`AdminError`]); the ones before it stay.
    pub async fn api_set_members(
        &self,
        caller: &Caller,
        group: GroupId,
        users: &BTreeSet<UserId>,
        notices: &mut Vec<Dispatch>,
    ) -> Result<Vec<MemberChange>, AdminError> {
        caller.require(Permission::People)?;
        if group.org() != self.org || users.iter().any(|user| user.org() != self.org) {
            return Err(AdminError::NotFound);
        }
        let mut tx = self.store.read().await?;
        self.load_group(&mut tx, group).await?;
        if self.group_is_managed(&mut tx, group).await? {
            return Err(AdminError::ManagedByDirectory);
        }
        for &user in users {
            self.load_user(&mut tx, user).await?;
        }
        let (current, _) = tx.group_members(group).await?;
        tx.commit().await?;
        let current: BTreeSet<UserId> = current.into_iter().collect();
        let joins = users.difference(&current).map(|&user| (user, true));
        let leaves = current.difference(users).map(|&user| (user, false));
        let mut changes = Vec::new();
        for (user, join) in joins.chain(leaves).collect::<Vec<_>>() {
            let mut tx = self.store.read().await?;
            let base = tx
                .policy(self.org)
                .await?
                .map_or(0, |policy| policy.version);
            tx.commit().await?;
            let change = Change::Membership {
                group,
                member: Member::User(user),
                join,
            };
            let AdminReply::Submitted(outcome) = self
                .submit(caller, change, base, "", &|_| false, notices)
                .await?
            else {
                return Err(AdminError::Internal);
            };
            changes.push(MemberChange {
                user,
                join,
                outcome,
            });
        }
        Ok(changes)
    }

    /// One device.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`], [`AdminError::NotFound`].
    pub async fn api_device(
        &self,
        caller: &Caller,
        id: DeviceId,
    ) -> Result<DeviceView, AdminError> {
        caller.require(Permission::Read)?;
        let mut tx = self.store.read().await?;
        let device = self.load_device(&mut tx, id).await?;
        tx.commit().await?;
        match self.device_view(device).await? {
            AdminReply::Device(view) => Ok(view),
            _ => Err(AdminError::Internal),
        }
    }
}

/// Filters of the API's people listing; every one given must match.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UserFilter {
    /// Name substring, case-insensitive.
    pub name: Option<String>,
    /// Contact address, case-insensitive.
    pub email: Option<String>,
    /// Direct member of this group.
    pub group: Option<GroupId>,
}
