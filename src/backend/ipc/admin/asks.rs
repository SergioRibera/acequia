//! What members ask administrators for, over the control session.

use acequia_core::AskId;
use acequia_core::control::admin::{self as core, AdminCall, AdminReply};

use super::super::convert::{ago, initials};
use super::{Admin, page, unexpected, unknown};
use crate::backend::types::{self as app, Ask, AskBox, AskSubject, Page, Submitted, Target};
use crate::backend::{BackendError, Pending};

impl Admin {
    fn remote_ask(&self, id: app::AskId) -> Result<AskId, BackendError> {
        self.ctx.ids().asks.remote(id.0).ok_or_else(unknown)
    }
}

pub(in super::super) fn request_access(
    admin: &Admin,
    peer: app::DeviceId,
    note: String,
) -> Pending<()> {
    admin.run(async move |a| {
        let subject = core::AskSubject::Device(a.remote_device(peer)?);
        a.done(AdminCall::Ask { subject, note }).await
    })
}

pub(in super::super) fn request_unblock(
    admin: &Admin,
    domain: String,
    note: String,
) -> Pending<()> {
    admin.run(async move |a| {
        let subject = core::AskSubject::Domain(domain);
        a.done(AdminCall::Ask { subject, note }).await
    })
}

/// A page of asks. Members cannot look names up: `peers` names the devices
/// they reach or see.
pub(in super::super) fn asks(
    admin: &Admin,
    mailbox: AskBox,
    skip: usize,
    peers: Pending<Vec<app::Peer>>,
) -> Pending<Page<Ask>> {
    admin.run(async move |a| {
        let skip = u32::try_from(skip).unwrap_or(u32::MAX);
        let AdminReply::Asks(found) = a.call(AdminCall::Asks { mailbox, skip }).await? else {
            return Err(unexpected());
        };
        let known = if mailbox == AskBox::Mine && !found.is_empty() {
            peers.await.unwrap_or_default()
        } else {
            Vec::new()
        };
        let asks = a
            .names(None, |n| {
                found
                    .iter()
                    .map(|view| {
                        let author = n.target(&core::Target::User(view.author));
                        Ask {
                            id: n.ids.ask(view.id),
                            author_initials: initials(&author.label()),
                            author,
                            from: n.dir.device_name(view.device),
                            subject: match &view.subject {
                                core::AskSubject::Domain(domain) => {
                                    AskSubject::Domain(domain.clone())
                                }
                                core::AskSubject::Device(device) => {
                                    let id = n.ids.device(*device);
                                    AskSubject::Device(
                                        known.iter().find(|peer| peer.id == id).map_or_else(
                                            || n.target(&core::Target::Device(*device)),
                                            |peer| Target::Device {
                                                id,
                                                name: peer.name.clone(),
                                                owner: peer.owner.clone(),
                                            },
                                        ),
                                    )
                                }
                            },
                            note: view.note.clone(),
                            when: ago(view.created_at),
                            state: view.state,
                            decided_by: view.decided_by.map(|user| n.dir.user_name(user)),
                            decided: view.decided_at.map(ago),
                            reason: view.reason.clone(),
                            filtered_by: view
                                .filtered_by
                                .iter()
                                .map(|group| (n.ids.group(*group), n.dir.group_name(*group)))
                                .collect(),
                        }
                    })
                    .collect()
            })
            .await;
        Ok(page(asks))
    })
}

pub(in super::super) fn answer_ask(
    admin: &Admin,
    id: app::AskId,
    granted: bool,
    reason: String,
) -> Pending<()> {
    admin.run(async move |a| {
        let id = a.remote_ask(id)?;
        a.done(AdminCall::AskAnswer {
            id,
            granted,
            reason,
        })
        .await
    })
}

/// Adds `domain` to the names the filter of `group` always lets through.
pub(in super::super) fn allow_domain(
    admin: &Admin,
    group: app::GroupId,
    domain: String,
    note: String,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        let group = a.remote_group(group)?;
        let AdminReply::DnsGroup(view) = a.call(AdminCall::DnsGroup { group }).await? else {
            return Err(unexpected());
        };
        let mut domains = view.allowed_domains;
        if domains.contains(&domain) {
            let version = a.me().await?.policy_version;
            return Ok(Submitted::Applied { version });
        }
        domains.extend([domain]);
        let change = core::Change::DnsAllowedDomains { group, domains };
        Ok(match a.submit_core(change, note).await? {
            core::Submitted::Applied { version } => Submitted::Applied { version },
            core::Submitted::Requested { id, .. } => Submitted::Requested {
                id: a.ctx.ids().request(id),
                approver: String::new(),
            },
        })
    })
}
