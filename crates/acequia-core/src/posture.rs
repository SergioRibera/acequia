//! Device posture as nodes report it and as rules require it: the wire
//! form shared by the client and the coordinator. Reports are
//! self-reported by the device (the privileged client service on desktop,
//! the app on mobile); the coordinator keeps the last one per device and
//! decides which checks it satisfies.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A version of the acequia client, `major.minor.patch`.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct ClientVersion {
    /// Major.
    pub major: u32,
    /// Minor.
    pub minor: u32,
    /// Patch.
    pub patch: u32,
}

impl ClientVersion {
    /// `major.minor.patch`.
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for ClientVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Text that is not a posture check or version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a posture check")]
pub struct ParsePostureError(pub String);

impl FromStr for ClientVersion {
    type Err = ParsePostureError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let malformed = || ParsePostureError(text.to_owned());
        let mut parts = text.split('.').map(|part| {
            if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(malformed());
            }
            part.parse::<u32>().map_err(|_| malformed())
        });
        let (Some(major), Some(minor), Some(patch), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(malformed());
        };
        Ok(Self::new(major?, minor?, patch?))
    }
}

/// What a check is about, without the value a rule requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CheckKind {
    /// Security updates installed within 30 days.
    OsCurrent,
    /// System volume encrypted.
    DiskEncrypted,
    /// Screen lock with password, PIN or biometrics.
    ScreenLock,
    /// Operating system firewall on (computers only).
    Firewall,
    /// The acequia client's version.
    ClientVersion,
}

impl CheckKind {
    /// Every kind, in canonical order.
    pub const ALL: [Self; 5] = [
        Self::OsCurrent,
        Self::DiskEncrypted,
        Self::ScreenLock,
        Self::Firewall,
        Self::ClientVersion,
    ];
}

/// One check a rule may require of the device opening a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PostureCheck {
    /// Security updates installed within 30 days.
    OsCurrent,
    /// System volume encrypted.
    DiskEncrypted,
    /// Screen lock with password, PIN or biometrics.
    ScreenLock,
    /// Operating system firewall on.
    Firewall,
    /// acequia client at or above this version.
    ClientVersion(ClientVersion),
}

impl PostureCheck {
    /// What the check is about.
    #[must_use]
    pub const fn kind(self) -> CheckKind {
        match self {
            Self::OsCurrent => CheckKind::OsCurrent,
            Self::DiskEncrypted => CheckKind::DiskEncrypted,
            Self::ScreenLock => CheckKind::ScreenLock,
            Self::Firewall => CheckKind::Firewall,
            Self::ClientVersion(_) => CheckKind::ClientVersion,
        }
    }
}

/// `os-current`, `client-version(1.4.0)`: the text `@requires` stores.
impl fmt::Display for PostureCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OsCurrent => f.write_str("os-current"),
            Self::DiskEncrypted => f.write_str("disk-encrypted"),
            Self::ScreenLock => f.write_str("screen-lock"),
            Self::Firewall => f.write_str("firewall"),
            Self::ClientVersion(min) => write!(f, "client-version({min})"),
        }
    }
}

impl FromStr for PostureCheck {
    type Err = ParsePostureError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim() {
            "os-current" => Ok(Self::OsCurrent),
            "disk-encrypted" => Ok(Self::DiskEncrypted),
            "screen-lock" => Ok(Self::ScreenLock),
            "firewall" => Ok(Self::Firewall),
            other => {
                let version = other
                    .strip_prefix("client-version(")
                    .and_then(|rest| rest.strip_suffix(')'))
                    .ok_or_else(|| ParsePostureError(text.to_owned()))?;
                Ok(Self::ClientVersion(version.parse()?))
            }
        }
    }
}

/// One value a node reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PostureValue {
    /// Security updates installed within 30 days.
    OsCurrent(bool),
    /// System volume encrypted.
    DiskEncrypted(bool),
    /// Screen lock on.
    ScreenLock(bool),
    /// Firewall on.
    Firewall(bool),
    /// The client's version.
    ClientVersion(ClientVersion),
}

impl PostureValue {
    /// What the value is about.
    #[must_use]
    pub const fn kind(self) -> CheckKind {
        match self {
            Self::OsCurrent(_) => CheckKind::OsCurrent,
            Self::DiskEncrypted(_) => CheckKind::DiskEncrypted,
            Self::ScreenLock(_) => CheckKind::ScreenLock,
            Self::Firewall(_) => CheckKind::Firewall,
            Self::ClientVersion(_) => CheckKind::ClientVersion,
        }
    }

    /// The check the value satisfies, if any: a yes/no check when true,
    /// the client version as the version reached.
    #[must_use]
    pub const fn satisfied(self) -> Option<PostureCheck> {
        match self {
            Self::OsCurrent(true) => Some(PostureCheck::OsCurrent),
            Self::DiskEncrypted(true) => Some(PostureCheck::DiskEncrypted),
            Self::ScreenLock(true) => Some(PostureCheck::ScreenLock),
            Self::Firewall(true) => Some(PostureCheck::Firewall),
            Self::ClientVersion(version) => Some(PostureCheck::ClientVersion(version)),
            Self::OsCurrent(false)
            | Self::DiskEncrypted(false)
            | Self::ScreenLock(false)
            | Self::Firewall(false) => None,
        }
    }
}

/// Values a report may carry at most: one per [`CheckKind`].
pub const MAX_POSTURE_VALUES: usize = CheckKind::ALL.len();

/// The posture a node collected (`ClientMessage::Posture`): sent when
/// connected, every [`PostureRequired::interval_secs`] and when a value
/// changes. Self-reported: a modified client can lie.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PostureReport {
    /// One value per check, each kind at most once.
    pub values: Vec<PostureValue>,
    /// When the node collected them (Unix seconds, node clock).
    pub collected_at: i64,
}

/// The checks the coordinator wants a node to report: only those some
/// enabled rule could require of it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PostureRequired {
    /// The checks; empty when nothing needs reporting.
    pub checks: Vec<CheckKind>,
    /// Seconds between reports.
    pub interval_secs: u32,
}

/// Where a device's posture comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PostureSource {
    /// Reported by the device itself.
    SelfReported,
    /// Backed by platform attestation (not implemented yet).
    Verified,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_round_trip_through_text() {
        for check in [
            PostureCheck::OsCurrent,
            PostureCheck::DiskEncrypted,
            PostureCheck::ScreenLock,
            PostureCheck::Firewall,
            PostureCheck::ClientVersion(ClientVersion::new(1, 4, 0)),
        ] {
            assert_eq!(check.to_string().parse::<PostureCheck>().unwrap(), check);
        }
        assert!("teleport".parse::<PostureCheck>().is_err());
        assert!("client-version(1.4)".parse::<PostureCheck>().is_err());
    }

    #[test]
    fn values_satisfy_their_check() {
        assert_eq!(
            PostureValue::Firewall(true).satisfied(),
            Some(PostureCheck::Firewall)
        );
        assert_eq!(PostureValue::Firewall(false).satisfied(), None);
    }
}
