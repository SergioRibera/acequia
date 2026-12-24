//! Change requests: listing with state evaluated on read, approval
//! (rebased on the current version, refused when stale or self-approved),
//! rejection, withdrawal, updates and expiry.

use std::collections::BTreeSet;

use acequia_core::control::admin::{
    AdminError, AdminEvent, AdminReply, Change, ChangeRequestView, EventType, Field, NOTE_MAX,
    Notice, Rebase, RequestBox, RequestDetail, RequestStatus, Role,
};
use acequia_core::{ChangeRequestId, DeviceId, UserId};

use super::{Audience, Caller, Dispatch, Permission, bounded, invalid};
use crate::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Timestamp};
use crate::service::dns_rules::shown;
use crate::store::RequestRow;

/// Requests a listing returns at most.
const LISTED: usize = 200;

impl<C: Clock> Coordinator<C> {
    /// A request as stored, with expiry and staleness evaluated now.
    async fn current_status(&self, request: &RequestRow) -> Result<RequestStatus, Error> {
        if request.status != RequestStatus::Pending {
            return Ok(request.status);
        }
        if self.now() >= request.expires_at {
            return Ok(RequestStatus::Expired);
        }
        Ok(if self.stale_in(request).await?.is_some() {
            RequestStatus::Stale
        } else {
            RequestStatus::Pending
        })
    }

    async fn view(&self, request: RequestRow) -> Result<ChangeRequestView, Error> {
        let status = self.current_status(&request).await?;
        Ok(ChangeRequestView {
            id: request.id,
            author: request.author,
            role: request.role,
            base_version: request.base_version,
            change: shown(request.change),
            summary: request.summary,
            note: request.note,
            status,
            impact_at_submit: request.impact,
            created_at: request.created_at.0,
            expires_at: request.expires_at.0,
            decided_by: request.decided_by,
            decided_at: request.decided_at.map(|at| at.0),
            reason: request.reason,
            applied_version: request.applied_version,
            revision: request.revision,
        })
    }

    /// Whether `caller` may approve requests made as `role`.
    fn approves(caller: &Caller, role: Role) -> bool {
        caller.holds(Role::Owner) || caller.holds(role)
    }

    /// Whether `caller` may see a request by `author` made as `role`: its
    /// author, those who may approve it (owners included) and auditors.
    fn sees(caller: &Caller, author: UserId, role: Role) -> bool {
        author == caller.user || Self::approves(caller, role) || caller.holds(Role::Auditor)
    }

    async fn load_request(&self, id: ChangeRequestId) -> Result<RequestRow, AdminError> {
        if id.org() != self.org {
            return Err(AdminError::NotFound);
        }
        let mut tx = self.store.read().await?;
        let request = tx.request(id).await?;
        tx.commit().await?;
        request.ok_or(AdminError::NotFound)
    }

    pub(super) async fn request_views(
        &self,
        caller: &Caller,
        mailbox: RequestBox,
    ) -> Result<AdminReply, AdminError> {
        caller.require(Permission::Read)?;
        let mut tx = self.store.read().await?;
        let rows = tx
            .requests(self.org, mailbox != RequestBox::Closed, LISTED)
            .await?;
        tx.commit().await?;
        let mut views = Vec::new();
        for row in rows {
            let keep = match mailbox {
                RequestBox::ToApprove => {
                    row.author != caller.user && Self::approves(caller, row.role)
                }
                RequestBox::Mine => row.author == caller.user,
                RequestBox::Closed => Self::sees(caller, row.author, row.role),
            };
            if keep {
                let view = self.view(row).await?;
                if mailbox != RequestBox::ToApprove || view.status == RequestStatus::Pending {
                    views.push(view);
                }
            }
        }
        Ok(AdminReply::Requests(views))
    }

    pub(super) async fn request_detail(
        &self,
        caller: &Caller,
        id: ChangeRequestId,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
    ) -> Result<AdminReply, AdminError> {
        let request = self.load_request(id).await?;
        if !Self::sees(caller, request.author, request.role) {
            return Err(AdminError::Forbidden);
        }
        let stale = self.stale_in(&request).await?;
        let pending = request.status == RequestStatus::Pending;
        let (rebase, impact_now) = match stale {
            Some(changed_in) => (Rebase::Stale { changed_in }, None),
            None if !pending => (Rebase::Current, None),
            None => {
                let current = self.policy().await?.map_or(0, |policy| policy.version);
                let rebase = if current > request.base_version {
                    Rebase::Rebased
                } else {
                    Rebase::Current
                };
                let impact = self
                    .prepare_request(caller, request.change.clone(), online)
                    .await
                    .ok()
                    .map(|(_, impact)| impact);
                (rebase, impact)
            }
        };
        let pending_conflict = self
            .pending_on(&request.subject, Some(request.id))
            .await?
            .first()
            .map(|other| other.id);
        Ok(AdminReply::Request(Box::new(RequestDetail {
            request: self.view(request).await?,
            impact_now,
            rebase,
            pending_conflict,
        })))
    }

    /// Approves request `id` at revision `seen`, the one the approver
    /// looked at.
    pub(super) async fn approve(
        &self,
        caller: &Caller,
        id: ChangeRequestId,
        seen: u64,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        let request = self.load_request(id).await?;
        if request.author == caller.user {
            return Err(AdminError::SelfApproval);
        }
        if !Self::approves(caller, request.role)
            || Self::acting_role_for(caller, &request.change).is_none()
        {
            return Err(AdminError::Forbidden);
        }
        self.check_change_reach(caller, &request.change).await?;
        if request.revision != seen {
            return Err(AdminError::StaleBase {
                current: request.revision,
            });
        }
        let status = self.current_status(&request).await?;
        if status != RequestStatus::Pending {
            return match status {
                RequestStatus::Stale => Err(AdminError::Stale {
                    changed_in: self.stale_in(&request).await?.unwrap_or_default(),
                }),
                other => Err(AdminError::NotPending(other)),
            };
        }
        let (version, applied) = self.apply_request(&request, caller, online).await?;
        tracing::info!(request = %id, version, "change request approved");
        notices.push(Dispatch {
            audience: Audience::Users(BTreeSet::from([request.author])),
            notice: Notice::Admin(AdminEvent::RequestDecided {
                id,
                approved: true,
                by: caller.user,
                reason: String::new(),
                version: Some(version),
            }),
        });
        self.applied_notices(&applied, version, Some(id), notices)
            .await?;
        Ok(AdminReply::Approved { version })
    }

    /// Rejects request `id` at revision `seen`, the one the approver
    /// looked at.
    pub(super) async fn reject(
        &self,
        caller: &Caller,
        id: ChangeRequestId,
        reason: &str,
        seen: u64,
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        bounded(reason, NOTE_MAX, Field::Note, true)?;
        let request = self.load_request(id).await?;
        if request.author == caller.user {
            return Err(AdminError::SelfApproval);
        }
        if !Self::approves(caller, request.role) {
            return Err(AdminError::Forbidden);
        }
        let mut tx = self.store.write().await?;
        let decided = tx
            .reject_request(id, caller.user, self.now(), reason, seen)
            .await?;
        if decided {
            let data = Self::request_event(&request, Some("rejected"), None);
            self.emit(&mut tx, EventType::RequestDecided, data).await?;
        }
        tx.commit().await?;
        if !decided {
            let now = self.load_request(id).await?;
            return Err(if now.status == RequestStatus::Pending {
                AdminError::StaleBase {
                    current: now.revision,
                }
            } else {
                AdminError::NotPending(now.status)
            });
        }
        notices.push(Dispatch {
            audience: Audience::Users(BTreeSet::from([request.author])),
            notice: Notice::Admin(AdminEvent::RequestDecided {
                id,
                approved: false,
                by: caller.user,
                reason: reason.to_owned(),
                version: None,
            }),
        });
        Ok(AdminReply::Done)
    }

    pub(super) async fn withdraw(
        &self,
        caller: &Caller,
        id: ChangeRequestId,
    ) -> Result<AdminReply, AdminError> {
        let request = self.load_request(id).await?;
        if request.author != caller.user {
            return Err(AdminError::Forbidden);
        }
        let mut tx = self.store.write().await?;
        let decided = tx
            .decide_request(
                id,
                RequestStatus::Withdrawn,
                Some(caller.user),
                self.now(),
                "",
                None,
            )
            .await?;
        if decided {
            let data = Self::request_event(&request, Some("withdrawn"), None);
            self.emit(&mut tx, EventType::RequestDecided, data).await?;
        }
        tx.commit().await?;
        if decided {
            Ok(AdminReply::Done)
        } else {
            Err(AdminError::NotPending(request.status))
        }
    }

    pub(super) async fn update_request(
        &self,
        caller: &Caller,
        id: ChangeRequestId,
        change: Change,
        base_version: u64,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        let mut request = self.load_request(id).await?;
        if request.author != caller.user {
            return Err(AdminError::Forbidden);
        }
        // Only pending requests are edited (stale ones included, which is
        // how their authors bring them up to date); a rejected request is
        // sent again as a new one, so a decision is never undone.
        if request.status != RequestStatus::Pending {
            return Err(AdminError::NotPending(request.status));
        }
        if self.now() >= request.expires_at {
            return Err(AdminError::NotPending(RequestStatus::Expired));
        }
        let role = Self::acting_role_for(caller, &change).ok_or(AdminError::Forbidden)?;
        self.check_change_reach(caller, &change).await?;
        if role != request.role {
            return Err(invalid(
                Field::Request,
                "a request keeps the kind of change it was made for",
            ));
        }
        let (prepared, impact) = self.prepare_request(caller, change, online).await?;
        let mut tx = self.store.read().await?;
        let settings = tx.settings(self.org).await?;
        tx.commit().await?;
        let now = self.now();
        request.base_version = prepared.version.max(base_version);
        request.subject.clone_from(&prepared.subject);
        request.change = match prepared.change.clone() {
            created @ Change::RuleUpdate { .. } => created,
            other => other,
        };
        request.summary.clone_from(&prepared.summary);
        request.impact = impact;
        request.expires_at = Timestamp(now.0.saturating_add(settings.request_expiry_secs));
        let mut tx = self.store.write().await?;
        tx.lock_requests(self.org).await?;
        if !tx.replace_request(&request).await? {
            return Err(AdminError::NotPending(
                tx.request(id)
                    .await?
                    .map_or(RequestStatus::Withdrawn, |row| row.status),
            ));
        }
        tx.commit().await?;
        // Approvers hear of it again: what they may have looked at is gone.
        notices.push(Dispatch {
            audience: Audience::Approvers {
                role: request.role,
                except: Some(request.author),
            },
            notice: Notice::Admin(AdminEvent::RequestCreated {
                id,
                author: request.author,
                summary: request.summary,
            }),
        });
        Ok(AdminReply::Done)
    }

    /// Marks pending requests past their expiry as expired; their authors
    /// are told.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn expire_requests(&self) -> Result<Vec<Dispatch>, Error> {
        let now = self.now();
        let mut tx = self.store.write().await?;
        let pending = tx.requests(self.org, true, 10_000).await?;
        let mut notices = Vec::new();
        for request in pending {
            if now >= request.expires_at
                && tx
                    .decide_request(request.id, RequestStatus::Expired, None, now, "", None)
                    .await?
            {
                let data = Self::request_event(&request, Some("expired"), None);
                self.emit(&mut tx, EventType::RequestDecided, data).await?;
                notices.push(Dispatch {
                    audience: Audience::Users(BTreeSet::from([request.author])),
                    notice: Notice::Admin(AdminEvent::RequestExpired { id: request.id }),
                });
            }
        }
        tx.commit().await?;
        Ok(notices)
    }
}
