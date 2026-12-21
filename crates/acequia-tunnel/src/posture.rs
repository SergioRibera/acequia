//! Device posture (design/policy-editor.md 2.7): the values the
//! coordinator's `PostureRequired` asks for, collected by the host the
//! node runs on ([`PostureProbe`]) and reported over the session
//! ([`report_posture`]).
//!
//! A check the host cannot determine is left out of the report, which the
//! coordinator counts as unmet, never guessed.

use std::borrow::Borrow;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use acequia_core::{CheckKind, ClientVersion, PostureReport, PostureValue};
use acequia_session::Session;
use tokio::sync::Notify;

use crate::status::Shared;

/// Updates count as current when installed within this long (desktop:
/// the package database).
pub const OS_CURRENT_WITHIN: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Shortest interval between scheduled posture reports, whatever the
/// coordinator asks.
const MIN_REPORT_INTERVAL: Duration = Duration::from_secs(60);
/// How often the values are collected again to report a change before
/// the interval ends.
const RECHECK: Duration = Duration::from_secs(5 * 60);

/// This build's version as a posture value.
#[must_use]
pub fn client_version() -> ClientVersion {
    env!("CARGO_PKG_VERSION")
        .parse()
        .unwrap_or_else(|_| ClientVersion::default())
}

/// What the host says about each check; `None` when it cannot tell.
pub trait PostureProbe: Send + Sync + 'static {
    /// The value of `check` now, or `None` when unknown here. Called on a
    /// blocking thread: it may read files, run a short command or wait
    /// for the OS.
    fn value(&self, check: CheckKind) -> Option<PostureValue>;
}

/// A host that can tell only the client's version.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientOnly;

impl PostureProbe for ClientOnly {
    fn value(&self, check: CheckKind) -> Option<PostureValue> {
        match check {
            CheckKind::ClientVersion => Some(PostureValue::ClientVersion(client_version())),
            CheckKind::OsCurrent
            | CheckKind::DiskEncrypted
            | CheckKind::ScreenLock
            | CheckKind::Firewall => None,
        }
    }
}

/// Collects `checks` from `source` into a report stamped now. Blocking:
/// some checks read files, run a short command or ask the OS.
#[must_use]
pub fn collect(source: &dyn PostureProbe, checks: &[CheckKind]) -> PostureReport {
    let mut kinds = checks.to_vec();
    kinds.sort_unstable();
    kinds.dedup();
    let values = kinds
        .into_iter()
        .filter_map(|check| source.value(check))
        .collect();
    let collected_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        });
    PostureReport {
        values,
        collected_at,
    }
}

/// Reports the posture the coordinator asks for: when it asks, every
/// interval, when a value changes (checked every few minutes) and at once
/// when `wake` fires (the session reconnected or the host's network
/// changed, as after a sleep). Ends with the session.
pub async fn report_posture<S>(
    session: Arc<Session>,
    shared: Arc<S>,
    source: Arc<dyn PostureProbe>,
    wake: Arc<Notify>,
) where
    S: Borrow<Shared> + Send + Sync + ?Sized + 'static,
{
    let shared: &Shared = (*shared).borrow();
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

    struct Fixed;

    impl PostureProbe for Fixed {
        fn value(&self, check: CheckKind) -> Option<PostureValue> {
            match check {
                CheckKind::Firewall => Some(PostureValue::Firewall(true)),
                CheckKind::ClientVersion => Some(PostureValue::ClientVersion(client_version())),
                CheckKind::OsCurrent | CheckKind::DiskEncrypted | CheckKind::ScreenLock => None,
            }
        }
    }

    #[test]
    fn unknown_checks_are_left_out_and_each_kind_appears_once() {
        let report = collect(
            &Fixed,
            &[
                CheckKind::ScreenLock,
                CheckKind::Firewall,
                CheckKind::ClientVersion,
                CheckKind::Firewall,
            ],
        );
        assert_eq!(
            report.values,
            vec![
                PostureValue::Firewall(true),
                PostureValue::ClientVersion(client_version())
            ]
        );
        assert!(report.collected_at > 0);
    }

    #[test]
    fn the_client_version_is_this_build() {
        assert_eq!(client_version().to_string(), env!("CARGO_PKG_VERSION"));
        assert_eq!(
            ClientOnly.value(CheckKind::ClientVersion),
            Some(PostureValue::ClientVersion(client_version()))
        );
        assert_eq!(ClientOnly.value(CheckKind::ScreenLock), None);
    }
}
