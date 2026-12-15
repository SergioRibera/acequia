//! What the daemon relays between the coordinator and the device's owner:
//! admin calls made over IPC, the coordinator's notices, and the posture
//! reports the coordinator asks for. Each runs as a task owning an `Arc` of
//! the session, aborted when the session stops.

use std::sync::Arc;
use std::time::{Duration, Instant};

use acequia_core::PostureReport;
use acequia_core::control::admin::{AdminCall, AdminError, AdminReply};
use acequia_ipc::{ADMIN_TIMEOUT, IpcError};
use acequia_session::{AdminCallError, RequestError, Session};
use tokio::sync::{Notify, broadcast, oneshot};

use super::Shared;
use crate::posture::{PostureProbe, collect};

/// Shortest interval between scheduled posture reports, whatever the
/// coordinator asks.
const MIN_REPORT_INTERVAL: Duration = Duration::from_secs(60);
/// How often the values are collected again to report a change before
/// the interval ends.
const RECHECK: Duration = Duration::from_secs(5 * 60);

/// Relays one admin call and answers `reply`.
pub(super) async fn admin(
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

/// Hands every coordinator notice to the IPC subscribers allowed to read
/// it, until the session ends.
pub(super) async fn forward_notices(session: Arc<Session>, shared: Arc<Shared>) {
    let mut notices = session.notices();
    drop(session);
    loop {
        match notices.recv().await {
            Ok(notice) => shared.publish_notice(notice),
            Err(broadcast::error::RecvError::Lagged(lost)) => {
                tracing::warn!(lost, "coordinator notices lost: the relay fell behind");
            }
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

/// Reports the posture the coordinator asks for: when it asks, every
/// interval, when a value changes (checked every few minutes) and at once
/// when `wake` fires (the session reconnected or the host's network
/// changed, as after a sleep).
pub(super) async fn report_posture(
    session: Arc<Session>,
    shared: Arc<Shared>,
    source: Arc<dyn PostureProbe>,
    wake: Arc<Notify>,
) {
    let mut required = session.posture_required();
    let mut last: Option<(PostureReport, Instant)> = None;
    let mut forced = false;
    loop {
        let wanted = required.borrow_and_update().clone();
        shared.update_posture(|state| state.required = wanted.clone());
        let interval =
            Duration::from_secs(u64::from(wanted.interval_secs)).max(MIN_REPORT_INTERVAL);
        if !wanted.checks.is_empty() {
            let checks = wanted.checks.clone();
            let probe = Arc::clone(&source);
            let report =
                match tokio::task::spawn_blocking(move || collect(probe.as_ref(), &checks)).await {
                    Ok(report) => report,
                    Err(error) => {
                        tracing::error!(%error, "posture collection failed");
                        return;
                    }
                };
            let due = forced
                || last.as_ref().is_none_or(|(sent, at)| {
                    sent.values != report.values || at.elapsed() >= interval
                });
            if due {
                if let Err(error) = session.report_posture(report.clone()).await {
                    tracing::warn!(%error, "posture report not sent");
                    if matches!(error, acequia_session::PostureReportError::Ended(_)) {
                        return;
                    }
                } else {
                    tracing::debug!(values = report.values.len(), "posture reported");
                    shared.update_posture(|state| state.reported = Some(report.clone()));
                    last = Some((report, Instant::now()));
                }
            }
        }
        forced = false;
        let wait = if wanted.checks.is_empty() {
            Duration::from_secs(24 * 60 * 60)
        } else {
            interval.min(RECHECK)
        };
        tokio::select! {
            changed = required.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = wake.notified() => forced = true,
            () = tokio::time::sleep(wait) => {}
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
