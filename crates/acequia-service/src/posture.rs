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

use acequia_core::{CheckKind, PostureValue};
pub use acequia_tunnel::posture::{OS_CURRENT_WITHIN, PostureProbe, client_version, collect};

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
                .os_current(std::time::SystemTime::now(), OS_CURRENT_WITHIN)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_client_version_is_this_build() {
        assert_eq!(
            HostPosture::default().value(CheckKind::ClientVersion),
            Some(PostureValue::ClientVersion(client_version()))
        );
    }
}
