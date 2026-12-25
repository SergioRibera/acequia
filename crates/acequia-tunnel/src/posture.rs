//! Device posture (design/policy-editor.md 2.7): the values the
//! coordinator's `PostureRequired` asks for, collected by the host the
//! node runs on ([`PostureProbe`]) and reported over the session
//! ([`report_posture`]).
//!
//! A check the host cannot determine is left out of the report, which the
//! coordinator counts as unmet, never guessed.

use std::borrow::Borrow;
use std::fmt;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use acequia_core::{CheckKind, ClientVersion, PostureCheck, PostureReport, PostureValue};
use acequia_session::Session;
use tokio::sync::Notify;

use crate::status::Shared;

/// A computer counts as current when it was updated within this long.
/// Windows publishes its updates once a month, up to five weeks apart, and
/// installs them some days later.
pub const OS_CURRENT_WITHIN: Duration =
    Duration::from_hours(if cfg!(windows) { 45 } else { 30 } * 24);

/// Shortest interval between scheduled posture reports, whatever the
/// coordinator asks.
const MIN_REPORT_INTERVAL: Duration = Duration::from_secs(60);
/// How often the values are collected again to report a change before
/// the interval ends.
const RECHECK: Duration = Duration::from_mins(5);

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

/// How old a phone's security patch level may be and still count as
/// current: Android's security bulletins are monthly, and vendors that
/// support a phone ship them at least quarterly.
pub const PATCH_CURRENT_WITHIN: Duration = Duration::from_hours(90 * 24);

/// What a phone's OS tells an unprivileged app about its protection
/// (istmo-vpn's `DeviceSecurity`); `None` where it does not say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhoneSecurity {
    /// A PIN, pattern, password or passcode locks the screen.
    pub secure_lock: Option<bool>,
    /// Storage is encrypted with keys the lock protects (Android: file-
    /// or full-disk encryption reported active; iOS: Data Protection,
    /// so exactly when a passcode is set).
    pub storage_encrypted: Option<bool>,
    /// Android's security patch level, `YYYY-MM-DD`.
    pub security_patch: Option<String>,
}

impl PhoneSecurity {
    /// The value of `check` at `now`. The OS is current when the security
    /// patch level is at most [`PATCH_CURRENT_WITHIN`] old (iOS has no
    /// patch level, so it is unknown there); phones have no firewall
    /// check.
    #[must_use]
    pub fn value(&self, check: CheckKind, now: SystemTime) -> Option<PostureValue> {
        match check {
            CheckKind::ClientVersion => Some(PostureValue::ClientVersion(client_version())),
            CheckKind::ScreenLock => self.secure_lock.map(PostureValue::ScreenLock),
            CheckKind::DiskEncrypted => self.storage_encrypted.map(PostureValue::DiskEncrypted),
            CheckKind::OsCurrent => {
                let patch = unix_days(self.security_patch.as_deref()?)?;
                let today = now.duration_since(UNIX_EPOCH).ok()?.as_secs() / 86_400;
                let today = i64::try_from(today).ok()?;
                let within = i64::try_from(PATCH_CURRENT_WITHIN.as_secs() / 86_400).ok()?;
                Some(PostureValue::OsCurrent(today - patch <= within))
            }
            CheckKind::Firewall => None,
        }
    }
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date; `None` when it is not
/// one.
fn unix_days(date: &str) -> Option<i64> {
    let mut parts = date.trim().splitn(3, '-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
        return None;
    }
    // Howard Hinnant's days-from-civil.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Some(era * 146_097 + day_of_era - 719_468)
}

/// Collects `checks` from `source` into a report stamped now. Blocking:
/// some checks read files, run a short command or ask the OS.
#[must_use]
pub fn collect(source: &dyn PostureProbe, checks: &[CheckKind]) -> PostureReport {
    let mut kinds = checks.to_vec();
    kinds.sort_unstable();
    kinds.dedup();
    stamped(
        kinds
            .into_iter()
            .filter_map(|check| source.value(check))
            .collect(),
    )
}

/// The device's checks, for whoever asks for them on the device itself.
#[derive(Clone)]
pub struct DeviceChecks {
    probe: Arc<dyn PostureProbe>,
    wake: Arc<Notify>,
}

impl fmt::Debug for DeviceChecks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceChecks").finish_non_exhaustive()
    }
}

impl DeviceChecks {
    /// Reads `probe`; `wake` is the one [`report_posture`] waits on.
    #[must_use]
    pub fn new(probe: Arc<dyn PostureProbe>, wake: Arc<Notify>) -> Self {
        Self { probe, wake }
    }

    /// Every check now, each on a thread of its own; those that take
    /// longer than `wait` are left out. The coordinator is told again of
    /// the ones it asked for. Blocking.
    #[must_use]
    pub fn now(&self, wait: Duration) -> PostureReport {
        self.wake.notify_one();
        let deadline = Instant::now() + wait;
        let (sender, values) = mpsc::channel();
        for check in CheckKind::ALL {
            let probe = Arc::clone(&self.probe);
            let sender = sender.clone();
            let started = std::thread::Builder::new()
                .name("acequia-check".into())
                .spawn(move || {
                    if let Some(value) = probe.value(check) {
                        // Too late: nobody waits for it any more.
                        let _ = sender.send(value);
                    }
                });
            if let Err(error) = started {
                tracing::warn!(%error, ?check, "a posture check could not start");
            }
        }
        drop(sender);
        let mut found = Vec::new();
        while let Ok(value) =
            values.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            found.push(value);
        }
        found.sort_by_key(|value| value.kind());
        stamped(found)
    }
}

fn stamped(values: Vec<PostureValue>) -> PostureReport {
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

/// The newest client version the organization's rules require of this
/// device, when this build is older. `None` too when the coordinator does
/// not say (an older one, or no answer).
async fn required_version(session: &Session) -> Option<ClientVersion> {
    let checks = session
        .my_requirements()
        .await
        .inspect_err(|error| tracing::debug!(%error, "the required version is not known"))
        .ok()?;
    newest_required(&checks).filter(|required| *required > client_version())
}

/// The newest client version among `checks`.
fn newest_required(checks: &[PostureCheck]) -> Option<ClientVersion> {
    checks
        .iter()
        .filter_map(|check| match check {
            PostureCheck::ClientVersion(version) => Some(*version),
            PostureCheck::OsCurrent
            | PostureCheck::DiskEncrypted
            | PostureCheck::ScreenLock
            | PostureCheck::Firewall => None,
        })
        .max()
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
        if !wanted.checks.contains(&CheckKind::ClientVersion) {
            shared.update_updates(|updates| updates.required = None);
        }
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
                    if wanted.checks.contains(&CheckKind::ClientVersion) {
                        let required = required_version(&session).await;
                        shared.update_updates(|updates| updates.required = required);
                    }
                }
            }
        }
        forced = false;
        let wait = if wanted.checks.is_empty() {
            Duration::from_hours(24)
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
    fn a_slow_check_is_left_out_and_the_report_is_asked_for_again() {
        struct Slow;
        impl PostureProbe for Slow {
            fn value(&self, check: CheckKind) -> Option<PostureValue> {
                if check == CheckKind::DiskEncrypted {
                    std::thread::sleep(Duration::from_secs(5));
                }
                match check {
                    CheckKind::DiskEncrypted => Some(PostureValue::DiskEncrypted(true)),
                    CheckKind::ScreenLock => Some(PostureValue::ScreenLock(true)),
                    CheckKind::OsCurrent => Some(PostureValue::OsCurrent(true)),
                    CheckKind::Firewall | CheckKind::ClientVersion => None,
                }
            }
        }
        let wake = Arc::new(Notify::new());
        let started = Instant::now();
        let report =
            DeviceChecks::new(Arc::new(Slow), Arc::clone(&wake)).now(Duration::from_millis(500));
        assert!(started.elapsed() < Duration::from_secs(4));
        assert_eq!(
            report.values,
            vec![
                PostureValue::OsCurrent(true),
                PostureValue::ScreenLock(true)
            ]
        );
        assert!(
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(async {
                    tokio::time::timeout(Duration::from_millis(100), wake.notified()).await
                })
                .is_ok()
        );
    }

    #[test]
    fn the_newest_required_version_counts() {
        let version = |text: &str| text.parse::<ClientVersion>().unwrap();
        assert_eq!(newest_required(&[PostureCheck::Firewall]), None);
        assert_eq!(
            newest_required(&[
                PostureCheck::ClientVersion(version("0.9.0")),
                PostureCheck::Firewall,
                PostureCheck::ClientVersion(version("0.10.0")),
            ]),
            Some(version("0.10.0"))
        );
    }

    #[test]
    fn civil_dates_count_days_since_the_epoch() {
        assert_eq!(unix_days("1970-01-01"), Some(0));
        assert_eq!(unix_days("2000-03-01"), Some(11_017));
        assert_eq!(unix_days("2026-12-21"), Some(20_808));
        assert_eq!(unix_days("2026-13-01"), None);
        assert_eq!(unix_days("yesterday"), None);
    }

    #[test]
    fn a_phone_reports_what_its_os_tells_and_nothing_else() {
        let today = UNIX_EPOCH + Duration::from_hours(20_808 * 24);
        let phone = PhoneSecurity {
            secure_lock: Some(true),
            storage_encrypted: Some(true),
            security_patch: Some("2026-11-05".into()),
        };
        let report = |phone: &PhoneSecurity| -> Vec<PostureValue> {
            CheckKind::ALL
                .into_iter()
                .filter_map(|check| phone.value(check, today))
                .collect()
        };
        assert_eq!(
            report(&phone),
            vec![
                PostureValue::OsCurrent(true),
                PostureValue::DiskEncrypted(true),
                PostureValue::ScreenLock(true),
                PostureValue::ClientVersion(client_version()),
            ]
        );
        let stale = PhoneSecurity {
            secure_lock: Some(false),
            storage_encrypted: Some(false),
            security_patch: Some("2026-08-01".into()),
        };
        assert_eq!(
            report(&stale),
            vec![
                PostureValue::OsCurrent(false),
                PostureValue::DiskEncrypted(false),
                PostureValue::ScreenLock(false),
                PostureValue::ClientVersion(client_version()),
            ]
        );
        // An iPhone: no patch level, so whether its OS is current is
        // unknown; nothing the OS did not say is reported.
        let unknown = PhoneSecurity::default();
        assert_eq!(
            report(&unknown),
            vec![PostureValue::ClientVersion(client_version())]
        );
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
