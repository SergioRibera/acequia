//! Invite codes and their redemption.

use std::collections::BTreeSet;
use std::time::Duration;

use acequia_core::control::admin::{
    AccessEvent, AdminEvent, EventType, INVITE_GROUPS_MAX, Notice, Role,
};
use acequia_core::control::{InviteRejection, RedeemInvite, Registration};
use acequia_core::{
    CoordinatorEndpoint, CoordinatorKey, DeviceId, GroupId, HostName, InviteCode, InviteId,
    InviteLink, MAX_QR_LEN, OpenLink, OrgName, UserId,
};

use super::admin::{Audience, Caller, Dispatch};
use super::webhooks::EventData;
use super::{Coordinator, Reach};
use crate::error::Error;
use crate::model::{Clock, Device, Invite, InviteApproval, InviteStatus, InviteTarget, UserName};
use crate::store::{NewDevice, Tx};

/// Who devices registered with a new invite belong to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NewInviteTarget {
    /// An existing user.
    User(UserId),
    /// A placeholder with this name, created now if it does not exist.
    NamedPlaceholder(UserName),
    /// A new randomly named placeholder for each redemption.
    RandomPlaceholder,
}

/// Where a device stands with the organization's admins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Part of the network.
    Admitted,
    /// Waiting for an admin's approval.
    Pending,
    /// Its person has to prove it is theirs again.
    Expired,
    /// Its person is suspended.
    Suspended,
    /// Turned away while it waited.
    Rejected,
    /// Unknown, or revoked after it was admitted.
    Gone,
}

/// What a checked redemption leads to.
enum Redemption {
    /// The key already registered this device with the same name.
    Registered(Box<Registration>),
    /// The invite admits a new device.
    Admitted(Invite),
}

/// What invite links carry besides the code and the organization: where
/// devices reach this organization's coordinators and the transport key
/// they pin (every replica holds the same).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteLinks {
    /// The organization's display name, if one is configured.
    pub name: Option<OrgName>,
    /// Public control endpoints, 1 to [`acequia_core::MAX_COORDINATORS`].
    pub endpoints: Vec<CoordinatorEndpoint>,
    /// The coordinators' transport key.
    pub coordinator_key: CoordinatorKey,
    /// Host of the page that passes links on to the app, if any.
    pub web_host: Option<HostName>,
}

/// Where an invite comes from besides its creator: the reference the
/// system that asked for it gave it, and the contact address of the
/// placeholder it creates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct InviteOrigin {
    /// Up to 128 printable ASCII characters.
    pub(crate) external_ref: Option<String>,
    /// The named placeholder's contact address.
    pub(crate) contact_email: Option<String>,
}

/// Parameters of a new invite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewInvite {
    /// Owner of registered devices.
    pub target: NewInviteTarget,
    /// Uses allowed; `None` for unlimited.
    pub max_uses: Option<u32>,
    /// Time until expiry.
    pub ttl: Duration,
    /// Groups the owner of each admitted device joins, at most
    /// [`INVITE_GROUPS_MAX`].
    pub groups: Vec<GroupId>,
    /// Whether devices wait for approval. [`InviteApproval::OtherApprover`]
    /// is the coordinator's choice: an invite naming groups made by someone
    /// whose role needs a second person for membership changes gets it
    /// whatever is asked.
    pub approval: InviteApproval,
}

impl<C> Coordinator<C> {
    /// Writes invite links for new invites (see [`Self::invite_link`]).
    #[must_use]
    pub fn with_invite_links(mut self, links: InviteLinks) -> Self {
        self.links = Some(links);
        self
    }

    /// `code` as an invite link, pinning this organization's key and the
    /// configured coordinator key; `None` without public endpoints.
    #[must_use]
    pub fn invite_link(&self, code: &InviteCode) -> Option<InviteLink> {
        self.invite_link_with(self.links.as_ref()?, code)
    }

    /// `code` as an invite link carrying `links`; `None` when they list no
    /// endpoint or too many.
    #[must_use]
    pub fn invite_link_with(&self, links: &InviteLinks, code: &InviteCode) -> Option<InviteLink> {
        let link = InviteLink::new(
            code.clone(),
            links.name.clone(),
            self.domain.clone(),
            self.key.public_key(),
            links.endpoints.clone(),
            links.coordinator_key,
        )
        .ok()?
        .signed(&self.key)
        .ok()?;
        if let Some(host) = &links.web_host
            && !link.fits_qr(host)
        {
            tracing::warn!(
                limit = MAX_QR_LEN,
                "invite links are longer than a QR code holds: shorten org.name or invite.endpoints"
            );
        }
        Some(link)
    }

    /// The public link to join without an invite (no secret in it); `None`
    /// without public endpoints. Useful only when the enrollment mode lets
    /// devices join without an invite.
    #[must_use]
    pub fn open_link(&self) -> Option<OpenLink> {
        self.open_link_with(self.links.as_ref()?)
    }

    /// The open link carrying `links`; `None` when they list no endpoint
    /// or too many.
    #[must_use]
    pub fn open_link_with(&self, links: &InviteLinks) -> Option<OpenLink> {
        OpenLink::new(
            links.name.clone(),
            self.domain.clone(),
            self.key.public_key(),
            links.endpoints.clone(),
            links.coordinator_key,
        )
        .ok()?
        .signed(&self.key)
        .ok()
    }

    /// Host of the page that passes links on to the app, if configured.
    #[must_use]
    pub fn invite_web_host(&self) -> Option<&HostName> {
        self.links.as_ref()?.web_host.as_ref()
    }
}

impl<C: Clock> Coordinator<C> {
    /// Creates an invite. The returned code is the only copy of its secret:
    /// the database keeps a verifier, so a lost code cannot be shown again.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::UserNameTaken`] when a named
    /// placeholder's name belongs to a member, [`Error::Store`].
    pub async fn create_invite(&self, new: NewInvite) -> Result<(Invite, InviteCode), Error> {
        self.create_invite_as(new, None, &InviteOrigin::default())
            .await
    }

    /// Creates an invite for `creator` (`None`: the server operator), for
    /// a person within the creator's reach, recording where it came from.
    pub(crate) async fn create_invite_as(
        &self,
        new: NewInvite,
        creator: Option<&Caller>,
        origin: &InviteOrigin,
    ) -> Result<(Invite, InviteCode), Error> {
        let reach = creator.map_or(Reach::Anyone, Caller::reach);
        // A named placeholder changes the directory; plain invites do not,
        // but taking the revision lock keeps invite writes ordered too.
        let mut tx = self.directory_write().await?;
        let target = match new.target {
            NewInviteTarget::User(user) => {
                let user = self.load_user(&mut tx, user).await?.id;
                self.check_reach(&mut tx, user, reach).await?;
                InviteTarget::User(user)
            }
            NewInviteTarget::NamedPlaceholder(name) => {
                let user = self.named_placeholder(&mut tx, name).await?.id;
                let token = creator.and_then(Caller::token);
                if token.is_some() || origin.contact_email.is_some() {
                    tx.set_user_origin(user, token, origin.contact_email.as_deref())
                        .await?;
                }
                InviteTarget::User(user)
            }
            NewInviteTarget::RandomPlaceholder => InviteTarget::RandomPlaceholder,
        };
        let groups = self
            .invite_groups_within(&mut tx, &new.groups, reach)
            .await?;
        let approval = if !groups.is_empty() && self.needs_second_person(&mut tx, creator).await? {
            InviteApproval::OtherApprover
        } else {
            new.approval
        };
        let id = InviteId::random(self.org).map_err(Error::Randomness)?;
        let code = InviteCode::generate(id.local()).map_err(Error::Randomness)?;
        let now = self.now();
        let invite = Invite {
            id,
            target,
            groups,
            approval,
            max_uses: new.max_uses,
            uses: 0,
            expires_at: now.saturating_add(new.ttl),
            revoked_at: None,
            created_at: now,
        };
        tx.insert_invite(
            &invite,
            &code.secret().verifier(),
            creator.map(|caller| caller.user),
        )
        .await?;
        let token = creator.and_then(Caller::token);
        if token.is_some() || origin.external_ref.is_some() {
            tx.set_invite_origin(invite.id, token, origin.external_ref.as_deref())
                .await?;
        }
        let data = EventData {
            invite: Some(self.invite_data(&mut tx, &invite).await?),
            ..EventData::default()
        };
        self.emit(&mut tx, EventType::InviteCreated, data).await?;
        tx.commit().await?;
        tracing::info!(invite = %invite.id, expires_at = %invite.expires_at, "invite created");
        Ok((invite, code))
    }

    /// Checks, inside `tx`, the groups a new invite names: existing, in
    /// this organization, at most [`INVITE_GROUPS_MAX`], and within
    /// `reach` (a people admin names only groups holding no role holder).
    async fn invite_groups_within(
        &self,
        tx: &mut Tx,
        groups: &[GroupId],
        reach: Reach,
    ) -> Result<BTreeSet<GroupId>, Error> {
        let groups: BTreeSet<GroupId> = groups.iter().copied().collect();
        if groups.len() > INVITE_GROUPS_MAX {
            return Err(Error::TooManyInviteGroups {
                max: INVITE_GROUPS_MAX,
            });
        }
        for &group in &groups {
            self.load_group(tx, group).await?;
            self.check_group_reach(tx, group, reach).await?;
        }
        Ok(groups)
    }

    /// Whether membership changes by `creator` need a second person: the
    /// role they make them as (people admin when held, owner otherwise)
    /// has more than one member. Never for the server operator.
    async fn needs_second_person(
        &self,
        tx: &mut Tx,
        creator: Option<&Caller>,
    ) -> Result<bool, Error> {
        let Some(creator) = creator else {
            return Ok(false);
        };
        let roles = &creator.roles;
        let role = if roles.contains(&Role::PeopleAdmin) {
            Role::PeopleAdmin
        } else {
            Role::Owner
        };
        let members = tx.role_members(self.org).await?;
        Ok(members.iter().filter(|(held, _, _)| *held == role).count() > 1)
    }

    /// Adds `owner` to the groups `invite` names, inside `tx`, as far as the
    /// invite's author may still hand them out: every group for the server
    /// operator and owners, those holding no role holder for people admins
    /// (none when `owner` gained a role since), none when the author holds
    /// neither role any more. Groups deleted since left the invite; groups
    /// left out are logged and the registration goes on. Returns how many
    /// groups `owner` joined.
    async fn apply_invite_groups(
        &self,
        tx: &mut Tx,
        invite: InviteId,
        owner: UserId,
    ) -> Result<usize, Error> {
        let groups = tx.invite_groups(invite).await?;
        if groups.is_empty() {
            return Ok(0);
        }
        let creator = tx.invite_creator(invite).await?;
        let token = tx.invite_token(invite).await?;
        let reach = match (creator, token) {
            // An invite made with a token hands out what the token still
            // may: nothing once it was revoked or expired.
            (Some(creator), _) if self.is_suspended(tx, creator).await? => None,
            (_, Some(token)) => match tx.token(token).await? {
                Some(row)
                    if row.revoked_at.is_none()
                        && row.expires_at.is_some_and(|at| at > self.now())
                        && row.role == Role::PeopleAdmin =>
                {
                    Some(Reach::Unprivileged)
                }
                Some(_) | None => None,
            },
            (None, None) => Some(Reach::Anyone),
            (Some(creator), None) => {
                let roles = tx.roles_of(creator).await?;
                if roles.contains(&Role::Owner) {
                    Some(Reach::Anyone)
                } else if roles.contains(&Role::PeopleAdmin) {
                    Some(Reach::Unprivileged)
                } else {
                    None
                }
            }
        };
        let reach = match reach {
            Some(Reach::Unprivileged) if !tx.roles_of(owner).await?.is_empty() => None,
            reach => reach,
        };
        let mut joined = 0;
        if let Some(reach) = reach {
            for &group in &groups {
                if self.group_is_managed(tx, group).await? {
                    continue;
                }
                match self.check_group_reach(tx, group, reach).await {
                    Ok(()) => {
                        tx.add_user_group(owner, group).await?;
                        joined += 1;
                    }
                    Err(Error::GroupHoldsRoleHolder(_)) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        if joined < groups.len() {
            tracing::info!(
                %invite,
                joined,
                named = groups.len(),
                "some of an invite's groups are no longer its author's to hand out"
            );
        }
        if let Some(creator) = creator {
            let subject = format!("{invite} {owner} {joined}/{}", groups.len());
            tx.audit(creator, "invite.groups", &subject, self.now())
                .await?;
        }
        Ok(joined)
    }

    async fn is_suspended(&self, tx: &mut Tx, user: UserId) -> Result<bool, Error> {
        Ok(tx
            .user(user)
            .await?
            .is_some_and(|user| user.suspended.is_some()))
    }

    /// Where `device` stands with the organization's admins.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn admission(&self, device: DeviceId) -> Result<Admission, Error> {
        if device.org() != self.org {
            return Ok(Admission::Gone);
        }
        let mut tx = self.store.read().await?;
        let found = tx.device(device).await?;
        tx.commit().await?;
        Ok(match found {
            Some(found) if found.is_admitted() => Admission::Admitted,
            Some(found) if found.pending && found.is_live() => Admission::Pending,
            Some(found) if found.suspended && found.is_live() => Admission::Suspended,
            Some(found) if found.expired && found.is_live() => Admission::Expired,
            Some(found) if found.pending => Admission::Rejected,
            None | Some(_) => Admission::Gone,
        })
    }

    /// Devices waiting for approval, oldest first, with the invite each
    /// registered with.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn pending_devices(&self) -> Result<Vec<(Device, Option<Invite>)>, Error> {
        let mut tx = self.store.read().await?;
        let devices = tx.pending_devices(self.org).await?;
        let mut out = Vec::with_capacity(devices.len());
        for device in devices {
            let invite = match device.invite {
                Some(invite) => tx.invite(invite).await?.map(|(invite, _)| invite),
                None => None,
            };
            out.push((device, invite));
        }
        tx.commit().await?;
        Ok(out)
    }

    /// Approves (`approve`) or rejects the pending `device` for `approver`
    /// (`None`: the server operator) within `reach`. An approved device
    /// joins the network and its owner the invite's groups (as far as the
    /// invite's author may still hand them out); a rejected one is
    /// revoked. Returns the device and the notice for its node.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`],
    /// [`Error::NotPending`], [`Error::RoleHolder`] outside `reach`,
    /// [`Error::InviteAuthorApproval`], [`Error::Store`].
    pub(crate) async fn decide_device(
        &self,
        device: DeviceId,
        approve: bool,
        approver: Option<UserId>,
        reach: Reach,
    ) -> Result<(Device, Dispatch), Error> {
        let mut tx = self.directory_write().await?;
        let mut found = self.load_live_device(&mut tx, device).await?;
        if !found.pending {
            return Err(Error::NotPending(device));
        }
        self.check_reach(&mut tx, found.owner, reach).await?;
        if let (Some(invite), Some(approver)) = (found.invite, approver)
            && let Some((invite, _)) = tx.invite(invite).await?
            && invite.approval == InviteApproval::OtherApprover
            && tx.invite_creator(invite.id).await? == Some(approver)
        {
            return Err(Error::InviteAuthorApproval(device));
        }
        let now = self.now();
        let decided = if approve {
            tx.approve_device(device).await?
        } else {
            tx.reject_device(device, now).await?
        };
        if !decided {
            return Err(Error::NotPending(device));
        }
        if approve {
            found.pending = false;
            if let Some(invite) = found.invite {
                self.apply_invite_groups(&mut tx, invite, found.owner)
                    .await?;
            } else if tx.enrolled(device).await? == Some(true) {
                // The device that created its account by enrolling: the
                // account joins the default groups now, never before.
                self.join_default_groups(&mut tx, found.owner).await?;
            }
        } else {
            found.revoked_at = Some(now);
        }
        let data = self.device_event(&mut tx, &found).await?;
        let kind = if approve {
            EventType::DeviceApproved
        } else {
            EventType::DeviceRejected
        };
        self.emit(&mut tx, kind, data).await?;
        tx.commit().await?;
        tracing::info!(%device, approve, "pending device decided");
        let notice = if approve {
            AccessEvent::DeviceApproved
        } else {
            AccessEvent::DeviceRejected
        };
        Ok((
            found,
            Dispatch {
                audience: Audience::Device(device),
                notice: Notice::Access(notice),
            },
        ))
    }

    /// Approves the pending `device` as the server operator.
    ///
    /// # Errors
    ///
    /// As [`Self::decide_device`].
    pub async fn approve_device(&self, device: DeviceId) -> Result<Device, Error> {
        self.decide_device(device, true, None, Reach::Anyone)
            .await
            .map(|(device, _)| device)
    }

    /// Rejects the pending `device` as the server operator.
    ///
    /// # Errors
    ///
    /// As [`Self::decide_device`].
    pub async fn reject_device(&self, device: DeviceId) -> Result<Device, Error> {
        self.decide_device(device, false, None, Reach::Anyone)
            .await
            .map(|(device, _)| device)
    }

    /// Who hears that `device`, registered with `invite`, waits: people
    /// admins and owners, only owners when its owner holds a role, never
    /// the invite's author when the invite needs another approver.
    async fn awaiting_approval(
        &self,
        tx: &mut Tx,
        device: &Device,
        invite: &Invite,
    ) -> Result<Dispatch, Error> {
        let role = if tx.roles_of(device.owner).await?.is_empty() {
            Role::PeopleAdmin
        } else {
            Role::Owner
        };
        let except = if invite.approval == InviteApproval::OtherApprover {
            tx.invite_creator(invite.id).await?
        } else {
            None
        };
        Ok(Dispatch {
            audience: Audience::Approvers { role, except },
            notice: Notice::Admin(AdminEvent::DeviceAwaitingApproval {
                device: device.id,
                name: device.name.clone(),
                owner: device.owner,
            }),
        })
    }

    /// Every invite, newest first.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn invites(&self) -> Result<Vec<Invite>, Error> {
        let mut tx = self.store.read().await?;
        let invites = tx.invites(self.org).await?;
        tx.commit().await?;
        Ok(invites)
    }

    /// Revokes an invite; devices already registered with it stay.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownInvite`], [`Error::InviteAlreadyRevoked`],
    /// [`Error::Store`].
    pub async fn revoke_invite(&self, invite: InviteId) -> Result<Invite, Error> {
        let mut tx = self.store.write().await?;
        let (current, _) = if invite.org() == self.org {
            tx.invite(invite).await?
        } else {
            None
        }
        .ok_or(Error::UnknownInvite(invite))?;
        if current.revoked_at.is_some() {
            return Err(Error::InviteAlreadyRevoked(invite));
        }
        let current = self.revoke_invite_in(&mut tx, current).await?;
        tx.commit().await?;
        tracing::info!(%invite, "invite revoked");
        Ok(current)
    }

    /// Revokes the live `invite` inside `tx`.
    pub(super) async fn revoke_invite_in(
        &self,
        tx: &mut Tx,
        mut invite: Invite,
    ) -> Result<Invite, Error> {
        let now = self.now();
        tx.revoke_invite(invite.id, now).await?;
        invite.revoked_at = Some(now);
        let data = EventData {
            invite: Some(self.invite_data(tx, &invite).await?),
            ..EventData::default()
        };
        self.emit(tx, EventType::InviteRevoked, data).await?;
        Ok(invite)
    }

    /// Registers a device with an invite code and returns its signed record.
    ///
    /// The caller must have checked that the node proved possession of
    /// `request.public_key`. Redeeming a valid code again with the key and name
    /// of a live device returns that device's registration without taking a
    /// use, so a node that lost the answer can
    /// retry.
    ///
    /// The code is checked in a read transaction first: wrong codes, spent
    /// or expired invites and repeated redemptions never take the
    /// organization's write lock, which every directory change waits on.
    ///
    /// # Errors
    ///
    /// [`Error::InviteRejected`] (unknown ids and wrong secrets alike are
    /// [`InviteRejection::Invalid`]), [`Error::DeviceNameTaken`],
    /// [`Error::DeviceKeyTaken`], [`Error::Store`].
    pub async fn redeem(&self, request: &RedeemInvite) -> Result<Registration, Error> {
        self.redeem_noting(request)
            .await
            .map(|(registration, _)| registration)
    }

    /// [`Self::redeem`], with the notice telling approvers that the new
    /// device waits, when its invite requires approval.
    ///
    /// # Errors
    ///
    /// As [`Self::redeem`].
    pub async fn redeem_noting(
        &self,
        request: &RedeemInvite,
    ) -> Result<(Registration, Option<Dispatch>), Error> {
        let id = InviteId::new(self.org, request.code.id());
        let mut tx = self.store.read().await?;
        let checked = self.check_redemption(&mut tx, id, request).await?;
        tx.commit().await?;
        if let Redemption::Registered(registration) = checked {
            return Ok((*registration, None));
        }
        // Checked again under the lock: the invite may have been used up,
        // revoked or the name taken in between.
        let mut tx = self.directory_write().await?;
        let invite = match self.check_redemption(&mut tx, id, request).await? {
            Redemption::Registered(registration) => return Ok((*registration, None)),
            Redemption::Admitted(invite) => invite,
        };
        let now = self.now();
        if !tx.take_invite_use(id, now).await? {
            return Err(Error::InviteRejected(InviteRejection::Exhausted));
        }
        let owner = match invite.target {
            InviteTarget::User(user) => user,
            InviteTarget::RandomPlaceholder => self.random_placeholder(&mut tx).await?.id,
        };
        let device = Device {
            id: DeviceId::random(self.org).map_err(Error::Randomness)?,
            name: request.name.clone(),
            public_key: request.public_key,
            owner,
            groups: BTreeSet::new(),
            created_at: now,
            revoked_at: None,
            pending: invite.approval.required(),
            expired: false,
            suspended: false,
            invite: Some(id),
        };
        // The checks above saw no conflict, but a concurrent registration may
        // have committed one since; the insert tells which index it hit.
        match tx.insert_new_device(&device).await? {
            NewDevice::Inserted => {}
            NewDevice::NameTaken => return Err(Error::DeviceNameTaken(request.name.clone())),
            // The invite use taken above is rolled back with the transaction.
            NewDevice::KeyTaken(existing) => {
                return self
                    .registered_again(id, &existing, request)
                    .map(|registration| (registration, None));
            }
        }
        let notice = if device.pending {
            Some(self.awaiting_approval(&mut tx, &device, &invite).await?)
        } else {
            self.apply_invite_groups(&mut tx, id, owner).await?;
            None
        };
        let mut data = self.device_event(&mut tx, &device).await?;
        data.invite = Some(self.invite_data(&mut tx, &invite).await?);
        self.emit(&mut tx, EventType::InviteUsed, data.clone())
            .await?;
        if device.pending {
            self.emit(&mut tx, EventType::DevicePendingApproval, data)
                .await?;
        }
        tx.commit().await?;
        tracing::info!(
            invite = %id,
            device = %device.id,
            %owner,
            name = %device.name,
            pending = device.pending,
            "device registered"
        );
        Ok((self.registration(&device), notice))
    }

    /// Checks a redemption of invite `id` in `tx`: the secret, a repeated
    /// redemption, the invite's state, whom it registers for and the name.
    async fn check_redemption(
        &self,
        tx: &mut crate::store::Tx,
        id: InviteId,
        request: &RedeemInvite,
    ) -> Result<Redemption, Error> {
        let invalid = Error::InviteRejected(InviteRejection::Invalid);
        let Some((invite, verifier)) = tx.invite(id).await? else {
            tracing::info!(invite = %id, "redemption of an unknown invite");
            return Err(invalid);
        };
        // Constant-time comparison: the selector found the row, only the
        // secret's verifier proves possession of the code.
        if verifier != request.code.secret().verifier() {
            tracing::warn!(invite = %id, "redemption with a wrong invite secret");
            return Err(invalid);
        }
        // A node that lost the answer to its redemption retries with the same
        // code, key and name: hand it the registration it already has instead
        // of taking another use (a single-use invite is exhausted by then).
        // The caller has checked the transport proved possession of the key.
        if let Some(device) = tx.live_device_by_key(self.org, &request.public_key).await? {
            return self
                .registered_again(id, &device, request)
                .map(|registration| Redemption::Registered(Box::new(registration)));
        }
        let rejection = match invite.status(self.now()) {
            InviteStatus::Active => None,
            InviteStatus::Expired => Some(InviteRejection::Expired),
            InviteStatus::Exhausted => Some(InviteRejection::Exhausted),
            InviteStatus::Revoked => Some(InviteRejection::Revoked),
        };
        if let Some(reason) = rejection {
            tracing::info!(invite = %id, ?reason, "invite redemption rejected");
            return Err(Error::InviteRejected(reason));
        }
        let creator = tx.invite_creator(id).await?;
        let user = match invite.target {
            InviteTarget::User(user) => Some(user),
            InviteTarget::RandomPlaceholder => None,
        };
        for person in creator.into_iter().chain(user) {
            if self.is_suspended(tx, person).await? {
                tracing::info!(invite = %id, %person, "invite of a suspended person refused");
                return Err(Error::InviteRejected(InviteRejection::Revoked));
            }
        }
        if let InviteTarget::User(user) = invite.target
            && !self.may_register_for(tx, id, user).await?
        {
            tracing::warn!(invite = %id, "invite for a person holding roles not issued by an owner");
            return Err(invalid);
        }
        if tx
            .live_device_by_name(self.org, &request.name)
            .await?
            .is_some()
        {
            return Err(Error::DeviceNameTaken(request.name.clone()));
        }
        Ok(Redemption::Admitted(invite))
    }

    /// Whether invite `id` may register a device for `user`: always when
    /// `user` holds no role, otherwise only when the server operator or a
    /// current owner issued it (people admins reach only people without
    /// roles, and someone may gain a role after an invite was issued).
    async fn may_register_for(
        &self,
        tx: &mut crate::store::Tx,
        id: InviteId,
        user: UserId,
    ) -> Result<bool, Error> {
        if tx.roles_of(user).await?.is_empty() {
            return Ok(true);
        }
        Ok(match tx.invite_creator(id).await? {
            None => true,
            Some(creator) => tx.roles_of(creator).await?.contains(&Role::Owner),
        })
    }

    /// Answers a redemption whose key already belongs to the live `device`:
    /// with its registration when the name matches too (the node lost the
    /// first answer, or raced itself), [`Error::DeviceKeyTaken`] otherwise.
    fn registered_again(
        &self,
        invite: InviteId,
        device: &Device,
        request: &RedeemInvite,
    ) -> Result<Registration, Error> {
        if device.name != request.name {
            return Err(Error::DeviceKeyTaken);
        }
        tracing::info!(%invite, device = %device.id, "repeated redemption answered with the existing registration");
        Ok(self.registration(device))
    }

    pub(super) fn registration(&self, device: &Device) -> Registration {
        Registration {
            record: self.sign(device.record()),
            owner: device.owner,
            org_key: self.org_key(),
            domain: self.domain.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::{DeviceName, DevicePublicKey, OrgDomain};

    use super::*;
    use crate::keys::OrgKeyFile;
    use crate::model::{SystemClock, Timestamp};
    use crate::store::Store;

    async fn coordinator(url: &str, dir: &tempfile::TempDir) -> Coordinator<SystemClock> {
        let store = Store::connect(url, 2).await.unwrap();
        store.migrate().await.unwrap();
        let key_file = OrgKeyFile::from(dir.path().join("org.key"));
        let domain = OrgDomain::try_from("acme.example").unwrap();
        Coordinator::init(store, domain, &key_file, SystemClock)
            .await
            .unwrap()
    }

    fn device(owner: UserId, name: &str, key: u8) -> Device {
        Device {
            id: DeviceId::random(owner.org()).unwrap(),
            name: DeviceName::try_from(name).unwrap(),
            public_key: DevicePublicKey::from([key; 32]),
            owner,
            groups: BTreeSet::new(),
            created_at: Timestamp(0),
            revoked_at: None,
            pending: false,
            expired: false,
            suspended: false,
            invite: None,
        }
    }

    /// A registration racing another past the redemption's own checks hits
    /// a unique index on insert; the key and name indexes are told apart.
    async fn conflicting_inserts_name_the_taken_index(url: &str) {
        let dir = tempfile::tempdir().unwrap();
        let coordinator = coordinator(url, &dir).await;
        let (_, code) = coordinator
            .create_invite(NewInvite {
                target: NewInviteTarget::RandomPlaceholder,
                max_uses: None,
                ttl: Duration::from_hours(1),
                groups: Vec::new(),
                approval: crate::model::InviteApproval::None,
            })
            .await
            .unwrap();
        let request = RedeemInvite {
            code,
            name: DeviceName::try_from("laptop").unwrap(),
            public_key: DevicePublicKey::from([1; 32]),
            outbound_budget: u32::MAX,
        };
        let first = coordinator.redeem(&request).await.unwrap();
        let owner = first.owner;

        let mut tx = coordinator.directory_write().await.unwrap();
        let same_key = tx.insert_new_device(&device(owner, "desktop", 1)).await;
        assert!(
            matches!(&same_key, Ok(NewDevice::KeyTaken(existing)) if existing.id == first.record.id()),
            "{same_key:?}"
        );
        let same_name = tx.insert_new_device(&device(owner, "laptop", 2)).await;
        assert!(
            matches!(same_name, Ok(NewDevice::NameTaken)),
            "{same_name:?}"
        );
        // The transaction is still usable after both collisions.
        let fresh = tx.insert_new_device(&device(owner, "tablet", 3)).await;
        assert!(matches!(fresh, Ok(NewDevice::Inserted)), "{fresh:?}");
        drop(tx);

        // How redemption answers each: the same key under the same name is
        // the device's own registration again, under another name a refusal.
        let existing = coordinator
            .device(&first.record.id().to_string())
            .await
            .unwrap();
        let invite = InviteId::new(coordinator.org, request.code.id());
        assert_eq!(
            coordinator
                .registered_again(invite, &existing, &request)
                .unwrap(),
            first
        );
        let renamed = RedeemInvite {
            name: DeviceName::try_from("desktop").unwrap(),
            ..request
        };
        assert!(matches!(
            coordinator.registered_again(invite, &existing, &renamed),
            Err(Error::DeviceKeyTaken)
        ));
        assert!(matches!(
            coordinator.redeem(&renamed).await,
            Err(Error::DeviceKeyTaken)
        ));
    }

    /// A fresh database on the Postgres server at `server`.
    async fn fresh_postgres(server: &str) -> String {
        use sqlx::Connection as _;
        sqlx::any::install_default_drivers();
        let name = format!("acequia_unit_{}", acequia_core::LocalId::random().unwrap());
        let mut admin = sqlx::AnyConnection::connect(server).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&mut admin)
            .await
            .unwrap();
        admin.close().await.unwrap();
        let (location, query) = server.split_once('?').unwrap_or((server, ""));
        let (base, _) = location.rsplit_once('/').unwrap();
        if query.is_empty() {
            format!("{base}/{name}")
        } else {
            format!("{base}/{name}?{query}")
        }
    }

    mod sqlite {
        #[tokio::test]
        async fn conflicting_inserts_name_the_taken_index() {
            super::conflicting_inserts_name_the_taken_index("sqlite::memory:").await;
        }
    }

    mod postgres {
        /// Runs on the server `ACEQUIA_TEST_POSTGRES` names (`just
        /// test-postgres`); skipped without it.
        #[tokio::test]
        async fn conflicting_inserts_name_the_taken_index() {
            let Ok(server) = std::env::var("ACEQUIA_TEST_POSTGRES") else {
                return;
            };
            let url = super::fresh_postgres(&server).await;
            super::conflicting_inserts_name_the_taken_index(&url).await;
        }
    }
}
