//! Device posture: the checks a rule may require of the device that opens
//! a connection (`@requires`), and what each device was last found to
//! satisfy.
//!
//! Reports are self-reported by the device; staleness is decided by the
//! coordinator, which hands the compiler a [`Compliance`] per device (a
//! stale report is an empty one).

use std::fmt;
use std::str::FromStr;

/// A version of the acequia client, `major.minor.patch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientVersion {
    major: u32,
    minor: u32,
    patch: u32,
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

impl FromStr for ClientVersion {
    type Err = PostureError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let malformed = || PostureError::Malformed(text.to_owned());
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

/// One posture check a rule can require.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    /// Flag of a yes/no check; `None` for the client version.
    const fn flag(self) -> Option<u8> {
        match self {
            Self::OsCurrent => Some(1),
            Self::DiskEncrypted => Some(2),
            Self::ScreenLock => Some(4),
            Self::Firewall => Some(8),
            Self::ClientVersion(_) => None,
        }
    }

    const FLAGGED: [Self; 4] = [
        Self::OsCurrent,
        Self::DiskEncrypted,
        Self::ScreenLock,
        Self::Firewall,
    ];
}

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
    type Err = PostureError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "os-current" => Ok(Self::OsCurrent),
            "disk-encrypted" => Ok(Self::DiskEncrypted),
            "screen-lock" => Ok(Self::ScreenLock),
            "firewall" => Ok(Self::Firewall),
            _ => {
                let version = text
                    .strip_prefix("client-version(")
                    .and_then(|rest| rest.strip_suffix(')'))
                    .ok_or_else(|| PostureError::UnknownCheck(text.to_owned()))?;
                Ok(Self::ClientVersion(version.parse()?))
            }
        }
    }
}

/// Why a posture check or requirement list was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PostureError {
    /// Not one of the known checks.
    #[error("unknown posture check `{0}`")]
    UnknownCheck(String),
    /// A client version that is not `major.minor.patch`.
    #[error("`{0}` is not a version like 1.4.0")]
    Malformed(String),
    /// The same check twice, or two client versions.
    #[error("posture check `{0}` is required twice")]
    Duplicate(String),
}

/// The checks a rule requires: all of them must hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Requirements {
    flags: u8,
    min_client: Option<ClientVersion>,
}

impl Requirements {
    /// Whether nothing is required.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.flags == 0 && self.min_client.is_none()
    }

    /// The required checks, in canonical order.
    #[must_use]
    pub fn checks(&self) -> Vec<PostureCheck> {
        PostureCheck::FLAGGED
            .into_iter()
            .filter(|check| check.flag().is_some_and(|flag| self.flags & flag != 0))
            .chain(self.min_client.map(PostureCheck::ClientVersion))
            .collect()
    }

    /// Whether a device with `compliance` meets every requirement.
    #[must_use]
    pub fn satisfied_by(&self, compliance: &Compliance) -> bool {
        self.flags & compliance.flags == self.flags
            && self
                .min_client
                .is_none_or(|min| compliance.client.is_some_and(|version| version >= min))
    }

    /// Builds the requirements from `checks`.
    ///
    /// # Errors
    ///
    /// [`PostureError::Duplicate`] when a check appears twice (two client
    /// versions count as the same check).
    pub fn try_from_checks(
        checks: impl IntoIterator<Item = PostureCheck>,
    ) -> Result<Self, PostureError> {
        let mut requirements = Self::default();
        for check in checks {
            match check.flag() {
                Some(flag) if requirements.flags & flag == 0 => requirements.flags |= flag,
                None if requirements.min_client.is_none() => {
                    if let PostureCheck::ClientVersion(min) = check {
                        requirements.min_client = Some(min);
                    }
                }
                Some(_) | None => return Err(PostureError::Duplicate(check.to_string())),
            }
        }
        Ok(requirements)
    }
}

/// `os-current, disk-encrypted, client-version(1.4.0)`, as `@requires`
/// stores it.
impl fmt::Display for Requirements {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (n, check) in self.checks().into_iter().enumerate() {
            if n > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{check}")?;
        }
        Ok(())
    }
}

impl FromStr for Requirements {
    type Err = PostureError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::try_from_checks(
            text.split(',')
                .map(|item| item.trim().parse())
                .collect::<Result<Vec<PostureCheck>, _>>()?,
        )
    }
}

/// What a device was last found to satisfy. The default satisfies nothing:
/// devices without a fresh report fail every check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Compliance {
    flags: u8,
    client: Option<ClientVersion>,
}

impl Compliance {
    /// The compliance with `check` also satisfied. For
    /// [`PostureCheck::ClientVersion`] the version is the device's own.
    #[must_use]
    pub const fn with(mut self, check: PostureCheck) -> Self {
        match check {
            PostureCheck::ClientVersion(version) => self.client = Some(version),
            PostureCheck::OsCurrent
            | PostureCheck::DiskEncrypted
            | PostureCheck::ScreenLock
            | PostureCheck::Firewall => {
                if let Some(flag) = check.flag() {
                    self.flags |= flag;
                }
            }
        }
        self
    }

    /// Whether the device meets `check`.
    #[must_use]
    pub fn satisfies(&self, check: PostureCheck) -> bool {
        match check {
            PostureCheck::ClientVersion(min) => self.client.is_some_and(|version| version >= min),
            PostureCheck::OsCurrent
            | PostureCheck::DiskEncrypted
            | PostureCheck::ScreenLock
            | PostureCheck::Firewall => check.flag().is_some_and(|flag| self.flags & flag != 0),
        }
    }
}

impl FromIterator<PostureCheck> for Compliance {
    fn from_iter<I: IntoIterator<Item = PostureCheck>>(checks: I) -> Self {
        checks.into_iter().fold(Self::default(), Self::with)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requirements_round_trip_and_match() {
        let required: Requirements = "disk-encrypted, os-current, client-version(1.4.0)"
            .parse()
            .unwrap();
        assert_eq!(
            required.to_string(),
            "os-current, disk-encrypted, client-version(1.4.0)"
        );
        let device: Compliance = [
            PostureCheck::OsCurrent,
            PostureCheck::DiskEncrypted,
            PostureCheck::ClientVersion(ClientVersion::new(1, 10, 0)),
        ]
        .into_iter()
        .collect();
        assert!(required.satisfied_by(&device));
        let old = device.with(PostureCheck::ClientVersion(ClientVersion::new(1, 3, 9)));
        assert!(!required.satisfied_by(&old));
        assert!(!required.satisfied_by(&Compliance::default()));
        assert!(Requirements::default().satisfied_by(&Compliance::default()));
        for bad in [
            "os-current, os-current",
            "client-version(1.0.0), client-version(2.0.0)",
            "antivirus",
            "client-version(1.4)",
            "client-version(1.+4.0)",
        ] {
            assert!(bad.parse::<Requirements>().is_err(), "{bad}");
        }
    }
}
