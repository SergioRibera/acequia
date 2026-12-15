//! Device posture as this host reports it (design/policy-editor.md 2.7):
//! the values the coordinator's `PostureRequired` asks for, collected
//! without anything but what the privileged service can read.
//!
//! A check this host cannot determine is left out of the report, which the
//! coordinator counts as unmet, never guessed. On Linux the system volume,
//! the firewall and the package database are read ([`linux`]); screen lock
//! has no source a system service can rely on across desktops and is
//! unknown. macOS and Windows report only the client version until istmo
//! offers device posture for them (no plugin reads `FileVault`, `BitLocker`,
//! the firewall or update history yet).

#[cfg(target_os = "linux")]
mod linux;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use acequia_core::{CheckKind, ClientVersion, PostureReport, PostureValue};

/// Updates count as current when installed within this long.
pub const OS_CURRENT_WITHIN: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// This build's version as a posture value.
#[must_use]
pub fn client_version() -> ClientVersion {
    env!("CARGO_PKG_VERSION")
        .parse()
        .unwrap_or_else(|_| ClientVersion::default())
}

/// What this host says about each check; `None` when it cannot tell.
pub trait PostureProbe: Send + Sync + 'static {
    /// The value of `check` now, or `None` when unknown here.
    fn value(&self, check: CheckKind) -> Option<PostureValue>;
}

/// The running host.
#[derive(Debug, Clone, Default)]
pub struct HostPosture {
    #[cfg(target_os = "linux")]
    host: linux::Host,
}

impl PostureProbe for HostPosture {
    fn value(&self, check: CheckKind) -> Option<PostureValue> {
        match check {
            CheckKind::ClientVersion => Some(PostureValue::ClientVersion(client_version())),
            #[cfg(target_os = "linux")]
            CheckKind::OsCurrent => self
                .host
                .os_current(SystemTime::now(), OS_CURRENT_WITHIN)
                .map(PostureValue::OsCurrent),
            #[cfg(target_os = "linux")]
            CheckKind::DiskEncrypted => self.host.disk_encrypted().map(PostureValue::DiskEncrypted),
            #[cfg(target_os = "linux")]
            CheckKind::Firewall => self.host.firewall().map(PostureValue::Firewall),
            #[cfg(target_os = "linux")]
            CheckKind::ScreenLock => None,
            #[cfg(not(target_os = "linux"))]
            CheckKind::OsCurrent
            | CheckKind::DiskEncrypted
            | CheckKind::Firewall
            | CheckKind::ScreenLock => None,
        }
    }
}

/// Collects `checks` from `source` into a report stamped now. Blocking:
/// some checks read files or run a short command.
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
            HostPosture::default().value(CheckKind::ClientVersion),
            Some(PostureValue::ClientVersion(client_version()))
        );
    }
}
