//! Device posture as this computer reports it (design/policy-editor.md
//! 2.7): the values the coordinator's `PostureRequired` asks for, read by
//! istmo's [`HostSecurity`] with the service's rights.
//!
//! A check this computer cannot determine is left out of the report, which
//! the coordinator counts as unmet, never guessed.

use std::time::SystemTime;

use acequia_core::{CheckKind, PostureValue};
pub use acequia_tunnel::posture::{
    DeviceChecks, OS_CURRENT_WITHIN, PostureProbe, client_version, collect,
};
use istmo_vpn::desktop::HostSecurity;

/// The running computer.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostPosture;

impl PostureProbe for HostPosture {
    fn value(&self, check: CheckKind) -> Option<PostureValue> {
        match check {
            CheckKind::ClientVersion => Some(PostureValue::ClientVersion(client_version())),
            CheckKind::OsCurrent => HostSecurity
                .updated_at()
                .map(|updated| PostureValue::OsCurrent(current(updated, SystemTime::now()))),
            CheckKind::DiskEncrypted => HostSecurity
                .disk_encrypted()
                .map(PostureValue::DiskEncrypted),
            CheckKind::Firewall => HostSecurity.firewall().map(PostureValue::Firewall),
            CheckKind::ScreenLock => HostSecurity.screen_lock().map(PostureValue::ScreenLock),
        }
    }
}

/// Whether a system last updated at `updated` is current at `now`. A clock
/// that went back does not make it old.
fn current(updated: SystemTime, now: SystemTime) -> bool {
    !now.duration_since(updated)
        .is_ok_and(|age| age > OS_CURRENT_WITHIN)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_client_version_is_this_build() {
        assert_eq!(
            HostPosture.value(CheckKind::ClientVersion),
            Some(PostureValue::ClientVersion(client_version()))
        );
    }

    #[test]
    fn updates_count_for_a_while() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_hours(24 * 20_000);
        assert!(current(now - Duration::from_hours(24), now));
        assert!(current(now - OS_CURRENT_WITHIN, now));
        assert!(!current(
            now - OS_CURRENT_WITHIN - Duration::from_secs(1),
            now
        ));
        assert!(current(now + Duration::from_hours(24), now));
    }

    /// Every check of the computer running the tests ends, whatever it
    /// says; seen with `--nocapture`.
    #[test]
    fn this_computer_answers() {
        let report = collect(&HostPosture, &CheckKind::ALL);
        eprintln!("{:?}", report.values);
        assert!(
            report
                .values
                .contains(&PostureValue::ClientVersion(client_version()))
        );
    }
}
