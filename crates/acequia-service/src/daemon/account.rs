//! The posture reports the coordinator asks for, collected on this host
//! and sent over the session while it runs. Admin calls and notices are
//! relayed by the tunnel core ([`acequia_tunnel::account`]).

use std::sync::Arc;
use std::time::{Duration, Instant};

use acequia_core::PostureReport;
use acequia_session::Session;
use tokio::sync::Notify;

use super::Shared;
use crate::posture::{PostureProbe, collect};

/// Shortest interval between scheduled posture reports, whatever the
/// coordinator asks.
const MIN_REPORT_INTERVAL: Duration = Duration::from_secs(60);
/// How often the values are collected again to report a change before
/// the interval ends.
const RECHECK: Duration = Duration::from_secs(5 * 60);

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
