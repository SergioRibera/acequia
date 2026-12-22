//! What a node relays between the coordinator and the device's owner:
//! admin calls made through the node's API and the coordinator's notices.
//! Each runs as a task owning an `Arc` of the session, aborted when the
//! session stops.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::OrgPublicKey;
use acequia_core::control::admin::{AdminCall, AdminError, AdminReply, Notice};
use acequia_core::control::{
    ControlError, InviteRejection, LoginCall, LoginProof, LoginRejection, LoginReply,
};
use acequia_ipc::{
    ADMIN_TIMEOUT, CoordinatorTarget, EnrollTarget, EnrollmentView, IpcError, JoinError,
    PinMismatch, Reply,
};
use acequia_session::enroll::{self, AskError};
use acequia_session::{
    AdminCallError, CoordinatorResolver, LoginCallError, RequestError, Session, SessionConfig, Stop,
};
use tokio::sync::{broadcast, oneshot};

/// A registration waiting for the coordinator: where it goes and the
/// organization key it pins, if any.
#[derive(Clone, Copy, Debug)]
pub struct PendingJoin {
    /// The coordinator's address and pinned transport key.
    pub coordinator: CoordinatorTarget,
    /// The organization key an invite link pins.
    pub org_key: Option<OrgPublicKey>,
}

impl PendingJoin {
    /// What the app shows for a registration `stop` ended
    /// (design/invites.md E01 to E04, E07); `None` for failures that are
    /// not about the invite or its pins (the reason is in `last_error`).
    #[must_use]
    pub fn failure(&self, stop: &Stop) -> Option<JoinError> {
        match stop {
            Stop::Refused(ControlError::InviteRejected(rejection)) => Some(match rejection {
                InviteRejection::Expired => JoinError::Expired,
                InviteRejection::Exhausted => JoinError::UsedUp,
                InviteRejection::Revoked => JoinError::Revoked,
                InviteRejection::Invalid => JoinError::Damaged,
            }),
            Stop::CoordinatorKeyMismatch => {
                Some(JoinError::KeyMismatch(Box::new(PinMismatch::Coordinator {
                    expected: self.coordinator.key,
                })))
            }
            Stop::OrgKeyMismatch { presented } => self.org_key.map(|expected| {
                JoinError::KeyMismatch(Box::new(PinMismatch::Organization {
                    expected: expected.org_id(),
                    received: presented.org_id(),
                }))
            }),
            _ => None,
        }
    }

    /// Why a registration without an invite `stop` ended was refused, if
    /// the coordinator said.
    #[must_use]
    pub const fn enroll_failure(stop: &Stop) -> Option<LoginRejection> {
        match stop {
            Stop::Refused(ControlError::EnrollRejected(reason)) => Some(*reason),
            _ => None,
        }
    }
}

/// A login call a node relays for the app: how devices join, a provider
/// login to start, or a finished one to link to the device's owner.
#[derive(Debug)]
pub enum LoginCommand {
    /// [`LoginCall::Enrollment`] at the target (ignored once registered).
    Enrollment(EnrollTarget),
    /// [`LoginCall::Start`] at the target (ignored once registered).
    Start(EnrollTarget, acequia_core::control::LoginStart),
    /// [`LoginCall::Finish`] over the registered device's session.
    Link(LoginProof),
}

impl LoginCommand {
    /// The call it makes.
    #[must_use]
    pub fn call(self) -> LoginCall {
        match self {
            Self::Enrollment(_) => LoginCall::Enrollment,
            Self::Start(_, start) => LoginCall::Start(start),
            Self::Link(proof) => LoginCall::Finish(proof),
        }
    }

    /// Where an unregistered node asks; `None` for a link.
    #[must_use]
    pub const fn target(&self) -> Option<&EnrollTarget> {
        match self {
            Self::Enrollment(target) | Self::Start(target, _) => Some(target),
            Self::Link(_) => None,
        }
    }
}

/// Resolves an open link in `target` to the coordinator it names.
///
/// # Errors
///
/// [`IpcError::Failed`] when none of the link's coordinators resolves.
pub async fn resolve_target(target: EnrollTarget) -> Result<EnrollTarget, IpcError> {
    let Some(link) = &target.link else {
        return Ok(target);
    };
    let address = CoordinatorResolver::default()
        .resolve(link.coordinators())
        .await
        .map_err(|error| IpcError::Failed(crate::error_chain(&error)))?;
    Ok(EnrollTarget::resolved(link, address))
}

/// Relays a login call over the registered device's session and answers
/// `reply`.
pub async fn login_call(
    session: Arc<Session>,
    domain: acequia_core::OrgDomain,
    org_key: acequia_core::OrgPublicKey,
    call: LoginCall,
    reply: oneshot::Sender<Result<Reply, IpcError>>,
) {
    let answer = match tokio::time::timeout(ADMIN_TIMEOUT, session.login(call)).await {
        Err(_) => Err(IpcError::Timeout),
        Ok(Ok(answer)) => Ok(login_reply(answer, domain, org_key)),
        Ok(Err(LoginCallError::Refused(reason))) => Err(IpcError::Login(reason)),
        Ok(Err(LoginCallError::Request(RequestError::Busy))) => Err(IpcError::Busy),
        Ok(Err(LoginCallError::Request(RequestError::Limited))) => {
            Err(IpcError::Login(LoginRejection::Limited))
        }
        Ok(Err(LoginCallError::Request(RequestError::Ended | RequestError::Disconnected))) => {
            Err(IpcError::Offline)
        }
        Ok(Err(LoginCallError::UnexpectedReply)) => Err(IpcError::Failed(
            "unexpected answer from the coordinator".to_owned(),
        )),
    };
    let _ = reply.send(answer);
}

/// Makes a login call of a node that is not registered, on a connection
/// of its own with the node's key, and answers `reply`.
pub async fn ask_unregistered(
    config: SessionConfig,
    org_key: Option<acequia_core::OrgPublicKey>,
    call: LoginCall,
    reply: oneshot::Sender<Result<Reply, IpcError>>,
) {
    let coordinator = CoordinatorTarget {
        address: config.coordinator,
        key: config.coordinator_key,
    };
    let answer =
        match tokio::time::timeout(ADMIN_TIMEOUT, enroll::ask(&config, org_key, call)).await {
            Err(_) => Err(IpcError::Timeout),
            Ok(Ok(answer)) => Ok(login_reply(answer.reply, answer.domain, answer.org_key)),
            Ok(Err(AskError::Refused(reason))) => Err(IpcError::Login(reason)),
            Ok(Err(AskError::CoordinatorKeyMismatch)) => Err(IpcError::Join(
                JoinError::KeyMismatch(Box::new(PinMismatch::Coordinator {
                    expected: coordinator.key,
                })),
            )),
            Ok(Err(AskError::OrgKeyMismatch { presented })) => Err(IpcError::Join(
                JoinError::KeyMismatch(Box::new(PinMismatch::Organization {
                    expected: org_key.map_or_else(|| presented.org_id(), |key| key.org_id()),
                    received: presented.org_id(),
                })),
            )),
            Ok(Err(error @ (AskError::Unreachable(_) | AskError::Control(_)))) => {
                Err(IpcError::Failed(crate::error_chain(&error)))
            }
        };
    let _ = reply.send(answer);
}

fn login_reply(
    reply: LoginReply,
    domain: acequia_core::OrgDomain,
    org_key: acequia_core::OrgPublicKey,
) -> Reply {
    match reply {
        LoginReply::Enrollment(info) => Reply::Enrollment(Box::new(EnrollmentView {
            info,
            domain,
            org_key,
        })),
        LoginReply::Started(started) => Reply::LoginStarted(Box::new(started)),
        LoginReply::Linked(linked) => Reply::Linked(linked),
    }
}

/// Relays one admin call and answers `reply`.
pub async fn admin(
    session: Arc<Session>,
    call: Box<AdminCall>,
    reply: oneshot::Sender<Result<AdminReply, IpcError>>,
) {
    let name = call_name(&call);
    let answer = relay(session.admin(*call), ADMIN_TIMEOUT).await;
    if let Err(error) = &answer {
        tracing::debug!(call = name, %error, "admin call not answered");
    }
    let _ = reply.send(answer);
}

/// Waits at most `timeout` for `answer` and words it for IPC.
async fn relay(
    answer: impl Future<Output = Result<AdminReply, AdminCallError>>,
    timeout: Duration,
) -> Result<AdminReply, IpcError> {
    match tokio::time::timeout(timeout, answer).await {
        Err(_) => Err(IpcError::Timeout),
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(AdminCallError::Refused(error))) => Err(IpcError::Admin(error)),
        Ok(Err(AdminCallError::Request(RequestError::Limited))) => {
            Err(IpcError::Admin(AdminError::Limited))
        }
        Ok(Err(AdminCallError::Request(RequestError::Busy))) => Err(IpcError::Busy),
        Ok(Err(AdminCallError::Request(RequestError::Ended | RequestError::Disconnected))) => {
            Err(IpcError::Offline)
        }
        Ok(Err(AdminCallError::UnexpectedReply)) => Err(IpcError::Failed(
            "unexpected answer from the coordinator".to_owned(),
        )),
    }
}

/// The call's variant name for logs, never its content (notes, names and
/// reasons stay out of the logs).
fn call_name(call: &AdminCall) -> String {
    let debug = format!("{call:?}");
    debug
        .split(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// Hands every coordinator notice to `deliver` until the session ends.
pub async fn forward_notices(session: Arc<Session>, deliver: impl Fn(Notice) + Send) {
    let mut notices = session.notices();
    drop(session);
    loop {
        match notices.recv().await {
            Ok(notice) => deliver(notice),
            Err(broadcast::error::RecvError::Lagged(lost)) => {
                tracing::warn!(lost, "coordinator notices lost: the relay fell behind");
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words of `SessionState::Stopped` are what tells the app why.
    #[test]
    fn every_stop_reads_back_as_its_cause() {
        use acequia_core::control::{AuthRejection, ProtocolVersion};
        use acequia_ipc::SessionEnd;

        let presented = acequia_core::OrgSigningKey::from_secret(&[1; 32]).public_key();
        for (stop, end) in [
            (Stop::Rejected(AuthRejection::Revoked), SessionEnd::Removed),
            (
                Stop::Rejected(AuthRejection::NotApproved),
                SessionEnd::NotApproved,
            ),
            (
                Stop::Rejected(AuthRejection::UnknownDevice),
                SessionEnd::UnknownDevice,
            ),
            (
                Stop::Rejected(AuthRejection::KeyMismatch),
                SessionEnd::DeviceKeyMismatch,
            ),
            (
                Stop::CoordinatorKeyMismatch,
                SessionEnd::CoordinatorKeyMismatch,
            ),
            (
                Stop::OrgKeyMismatch {
                    presented: Box::new(presented),
                },
                SessionEnd::CoordinatorKeyMismatch,
            ),
            (
                Stop::Refused(ControlError::UnsupportedVersion {
                    supported: ProtocolVersion::SUPPORTED,
                }),
                SessionEnd::UnsupportedVersion,
            ),
            (
                Stop::Refused(ControlError::DeviceKeyTaken),
                SessionEnd::Other,
            ),
        ] {
            assert_eq!(SessionEnd::of(&crate::error_chain(&stop)), end, "{stop}");
        }
    }

    #[test]
    fn failed_registrations_map_to_the_invite_error_screens() {
        let pin = acequia_core::OrgSigningKey::from_secret(&[1; 32]).public_key();
        let other = acequia_core::OrgSigningKey::from_secret(&[2; 32]).public_key();
        let key = acequia_core::CoordinatorKey::from([3; 32]);
        let pending = PendingJoin {
            coordinator: CoordinatorTarget {
                address: "192.0.2.1:7447".parse().unwrap(),
                key,
            },
            org_key: Some(pin),
        };
        let rejected = |r| Stop::Refused(ControlError::InviteRejected(r));
        for (stop, expected) in [
            (rejected(InviteRejection::Expired), Some(JoinError::Expired)),
            (
                rejected(InviteRejection::Exhausted),
                Some(JoinError::UsedUp),
            ),
            (rejected(InviteRejection::Revoked), Some(JoinError::Revoked)),
            (rejected(InviteRejection::Invalid), Some(JoinError::Damaged)),
            (
                Stop::CoordinatorKeyMismatch,
                Some(JoinError::KeyMismatch(Box::new(PinMismatch::Coordinator {
                    expected: key,
                }))),
            ),
            (
                Stop::OrgKeyMismatch {
                    presented: Box::new(other),
                },
                Some(JoinError::KeyMismatch(Box::new(
                    PinMismatch::Organization {
                        expected: pin.org_id(),
                        received: other.org_id(),
                    },
                ))),
            ),
            (Stop::Shutdown, None),
        ] {
            assert_eq!(pending.failure(&stop), expected, "{stop}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn relayed_calls_time_out_and_errors_are_worded_for_ipc() {
        let never = std::future::pending();
        assert_eq!(
            relay(never, Duration::from_secs(8)).await,
            Err(IpcError::Timeout)
        );
        let cases = [
            (
                AdminCallError::Refused(AdminError::Forbidden),
                IpcError::Admin(AdminError::Forbidden),
            ),
            (
                AdminCallError::Request(RequestError::Limited),
                IpcError::Admin(AdminError::Limited),
            ),
            (AdminCallError::Request(RequestError::Busy), IpcError::Busy),
            (
                AdminCallError::Request(RequestError::Disconnected),
                IpcError::Offline,
            ),
            (
                AdminCallError::Request(RequestError::Ended),
                IpcError::Offline,
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(
                relay(async { Err(error) }, Duration::from_secs(8)).await,
                Err(expected)
            );
        }
        assert_eq!(
            relay(async { Ok(AdminReply::Done) }, Duration::from_secs(8)).await,
            Ok(AdminReply::Done)
        );
    }

    #[test]
    fn call_names_carry_no_content() {
        assert_eq!(call_name(&AdminCall::WhoAmI), "WhoAmI");
        assert_eq!(
            call_name(&AdminCall::UserCreate {
                name: "secret name".to_owned()
            }),
            "UserCreate"
        );
    }
}
