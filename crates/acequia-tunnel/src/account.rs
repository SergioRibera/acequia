//! What a node relays between the coordinator and the device's owner:
//! admin calls made through the node's API and the coordinator's notices.
//! Each runs as a task owning an `Arc` of the session, aborted when the
//! session stops.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::admin::{AdminCall, AdminError, AdminReply, Notice};
use acequia_ipc::{ADMIN_TIMEOUT, IpcError};
use acequia_session::{AdminCallError, RequestError, Session};
use tokio::sync::{broadcast, oneshot};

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
