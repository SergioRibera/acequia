//! What members ask for: reaching a device or a blocked name.
//!
//! An ask and its answer change no access. Whoever administers the network
//! edits a rule or a group's allowed names through the usual path, with its
//! approvals, and answers.

use std::collections::BTreeSet;

use acequia_core::AskId;
use acequia_core::control::admin::{
    ASKS_PER_DAY, AdminError, AdminEvent, AdminReply, AskBox, AskState, AskSubject, AskView, Field,
    NOTE_MAX, Notice, PAGE_MAX, RequestStatus, Role,
};

use super::changes::domain_ok;
use super::{Audience, Caller, Dispatch, Permission, bounded, invalid};
use crate::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Device, Timestamp};
use crate::store::AskRow;

const DAY_SECS: i64 = 24 * 60 * 60;

impl Caller {
    /// Whether the caller reads what others ask for.
    fn reads_asks(&self) -> bool {
        self.may(Permission::Network) || self.holds(Role::Auditor)
    }
}

impl<C: Clock> Coordinator<C> {
    /// Records what the session's person asks for and tells whoever
    /// administers the network. Asking again for the same while nobody
    /// answered does nothing.
    pub(super) async fn ask(
        &self,
        caller: &Caller,
        subject: AskSubject,
        note: &str,
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        let device = caller.device()?;
        let note = note.trim();
        bounded(note, NOTE_MAX, Field::Note, true)?;
        let subject = match subject {
            AskSubject::Device(target) => {
                if target.org() != self.org {
                    return Err(AdminError::NotFound);
                }
                AskSubject::Device(target)
            }
            AskSubject::Domain(domain) => {
                let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if !domain_ok(&domain) {
                    return Err(invalid(Field::Request, "not a domain name"));
                }
                AskSubject::Domain(domain)
            }
        };
        let now = self.now();
        let row = AskRow {
            id: AskId::random(self.org)
                .map_err(|error| super::refused(Error::Randomness(error)))?,
            author: caller.user,
            device,
            subject,
            note: note.to_owned(),
            state: AskState::Pending,
            created_at: now,
            decided_by: None,
            decided_at: None,
            reason: String::new(),
        };
        // Counted and inserted under one lock, as change requests are.
        let mut tx = self.store.write().await?;
        tx.lock_requests(self.org).await?;
        if let AskSubject::Device(target) = row.subject {
            let found = tx.device(target).await?.filter(Device::is_admitted);
            let found = found.ok_or(AdminError::NotFound)?;
            if found.owner == caller.user {
                return Err(invalid(Field::Request, "the device is yours"));
            }
        }
        let since = Timestamp(now.0.saturating_sub(DAY_SECS));
        if tx.asks_since(caller.user, since).await? >= ASKS_PER_DAY {
            return Err(AdminError::Limited);
        }
        if !tx.insert_ask(&row).await? {
            return Ok(AdminReply::Done);
        }
        tx.commit().await?;
        tracing::info!(ask = %row.id, "a member asked for something");
        notices.push(Dispatch {
            audience: Audience::Approvers {
                role: Role::NetworkAdmin,
                except: Some(caller.user),
            },
            notice: Notice::Admin(AdminEvent::AskCreated {
                id: row.id,
                author: row.author,
                subject: row.subject,
            }),
        });
        Ok(AdminReply::Done)
    }

    pub(super) async fn ask_views(
        &self,
        caller: &Caller,
        mailbox: AskBox,
        skip: u32,
    ) -> Result<AdminReply, AdminError> {
        let mine = mailbox == AskBox::Mine;
        if mine {
            // Tokens ask for nothing.
            caller.device()?;
        } else if !caller.reads_asks() {
            return Err(AdminError::Forbidden);
        }
        let mut tx = self.store.read().await?;
        let rows = tx.asks(caller.user, mailbox, skip, PAGE_MAX).await?;
        tx.commit().await?;
        let views = self
            .on_snapshot(|snapshot| {
                rows.into_iter()
                    .map(|row| {
                        let filtered_by = match (&row.subject, row.state) {
                            (AskSubject::Domain(_), AskState::Pending) if !mine => {
                                snapshot.filtering_groups(row.device)
                            }
                            _ => Vec::new(),
                        };
                        AskView {
                            id: row.id,
                            author: row.author,
                            device: row.device,
                            subject: row.subject,
                            note: row.note,
                            created_at: row.created_at.0,
                            state: row.state,
                            decided_by: row.decided_by.filter(|_| !mine),
                            decided_at: row.decided_at.map(|at| at.0),
                            reason: row.reason,
                            filtered_by,
                        }
                    })
                    .collect()
            })
            .await?;
        Ok(AdminReply::Asks(views))
    }

    pub(super) async fn answer_ask(
        &self,
        caller: &Caller,
        id: AskId,
        granted: bool,
        reason: &str,
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        caller.require(Permission::Network)?;
        caller.require_session()?;
        let reason = reason.trim();
        bounded(reason, NOTE_MAX, Field::Note, true)?;
        if id.org() != self.org {
            return Err(AdminError::NotFound);
        }
        let state = if granted {
            AskState::Granted
        } else {
            AskState::Refused
        };
        let mut tx = self.store.write().await?;
        let row = tx.ask(id).await?.ok_or(AdminError::NotFound)?;
        if !tx
            .answer_ask(id, state, caller.user, self.now(), reason)
            .await?
        {
            let row = tx.ask(id).await?.ok_or(AdminError::NotFound)?;
            return Err(AdminError::NotPending(if row.state == AskState::Granted {
                RequestStatus::Approved
            } else {
                RequestStatus::Rejected
            }));
        }
        tx.commit().await?;
        notices.push(Dispatch {
            audience: Audience::Users(BTreeSet::from([row.author])),
            notice: Notice::Admin(AdminEvent::AskAnswered {
                id,
                subject: row.subject,
                granted,
                reason: reason.to_owned(),
            }),
        });
        Ok(AdminReply::Done)
    }
}
