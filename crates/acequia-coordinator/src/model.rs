//! What the coordinator stores, as the service layer hands it out.

use std::collections::BTreeSet;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use acequia_core::{
    BlocklistFormat, BlocklistRef, DeviceId, DeviceName, DevicePublicKey, DeviceRecord, GroupId,
    InviteId, OrgDomain, OrgId, OrgPublicKey, UserId,
};

/// Seconds since the Unix epoch, UTC.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Timestamp(pub i64);

impl Timestamp {
    /// `self` plus `duration`, saturating at the end of time.
    #[must_use]
    pub fn saturating_add(self, duration: Duration) -> Self {
        let secs = i64::try_from(duration.as_secs()).unwrap_or(i64::MAX);
        Self(self.0.saturating_add(secs))
    }
}

impl From<SystemTime> for Timestamp {
    fn from(time: SystemTime) -> Self {
        let secs = match time.duration_since(UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
            Err(before) => i64::try_from(before.duration().as_secs()).map_or(i64::MIN, |s| -s),
        };
        Self(secs)
    }
}

impl fmt::Display for Timestamp {
    /// RFC 3339 in UTC (`2026-12-14T09:30:00Z`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let days = self.0.div_euclid(86_400);
        let secs = self.0.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        write!(
            f,
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            secs / 3600,
            secs % 3600 / 60,
            secs % 60
        )
    }
}

/// Text is neither a date nor an RFC 3339 instant in UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("expected 2026-12-01 or 2026-12-01T09:30:00Z (UTC)")]
pub struct TimestampError;

impl std::str::FromStr for Timestamp {
    type Err = TimestampError;

    /// `2026-12-01T09:30:00Z`, or `2026-12-01` for its first second. Dates
    /// and times that do not exist are refused, not carried over.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let full = if text.contains('T') {
            text.to_owned()
        } else {
            format!("{text}T00:00:00Z")
        };
        // The length bounds the year before any arithmetic with it.
        (full.len() == "2026-12-01T09:30:00Z".len())
            .then(|| crate::api::analytics::parse_rfc3339(&full))
            .flatten()
            .map(Self)
            .filter(|at| at.to_string() == full)
            .ok_or(TimestampError)
    }
}

/// Gregorian date of a day count since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
const fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// Source of the current time.
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> Timestamp;
}

/// The operating system clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::from(SystemTime::now())
    }
}

/// Why a user or group name was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    /// Empty after trimming, or longer than 64 characters.
    #[error("names must be 1 to 64 characters long")]
    Length,
    /// Holds `/` (reserved for ids) or control characters.
    #[error("names may not contain `/` or control characters")]
    Characters,
}

macro_rules! names {
    ($($(#[$doc:meta])* $name:ident;)*) => {$(
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        pub struct $name(String);

        impl $name {
            /// The name as text.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<&str> for $name {
            type Error = NameError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                let name = value.trim();
                if name.is_empty() || name.chars().count() > 64 {
                    return Err(NameError::Length);
                }
                if name.chars().any(|c| c == '/' || c.is_control()) {
                    return Err(NameError::Characters);
                }
                Ok(Self(name.to_owned()))
            }
        }

        impl TryFrom<String> for $name {
            type Error = NameError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::try_from(value.as_str())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    )*};
}

names! {
    /// Display and login name of a user, unique within the organization.
    UserName;
    /// Name of a group, unique within the organization.
    GroupName;
}

/// The organization a coordinator serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Org {
    /// Self-certifying id.
    pub id: OrgId,
    /// DNS suffix of every device.
    pub domain: OrgDomain,
    /// Key nodes pin to verify device records.
    pub public_key: OrgPublicKey,
    /// Directory revision: bumped by every change that can alter a netmap.
    pub revision: u64,
    /// When `init` ran.
    pub created_at: Timestamp,
}

/// An account at an external identity provider (OIDC issuer and subject).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExternalIdentity {
    /// Provider name as configured by the admin (e.g. `google`).
    pub provider: String,
    /// The provider's stable subject id of the account.
    pub subject: String,
}

/// What kind of account a user is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UserKind {
    /// Created by an invite; replaced once its person logs in.
    Placeholder,
    /// A person known to the organization, bound to a provider account once
    /// they log in.
    Member {
        /// Provider account, once bound.
        identity: Option<ExternalIdentity>,
    },
}

/// A user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    /// Id.
    pub id: UserId,
    /// Unique name.
    pub name: UserName,
    /// Placeholder or member.
    pub kind: UserKind,
    /// Whether the user administers the organization.
    pub admin: bool,
    /// Groups the user belongs to directly.
    pub groups: BTreeSet<GroupId>,
    /// Creation time.
    pub created_at: Timestamp,
    /// Set while the person has no access: account, devices, groups and
    /// roles stay, and none of their devices is in a netmap.
    pub suspended: Option<Suspended>,
}

/// Since when a person is suspended, and by whom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suspended {
    /// Since when.
    pub since: Timestamp,
    /// The organization's directory (SCIM) did it, not an administrator.
    pub by_directory: bool,
}

/// A group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// Id.
    pub id: GroupId,
    /// Unique name.
    pub name: GroupName,
    /// Groups this one is nested in.
    pub parents: BTreeSet<GroupId>,
    /// Creation time.
    pub created_at: Timestamp,
}

/// A registered device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Id.
    pub id: DeviceId,
    /// Host name, unique among live devices.
    pub name: DeviceName,
    /// Data-plane public key, unique among live devices.
    pub public_key: DevicePublicKey,
    /// Owning user.
    pub owner: UserId,
    /// Groups the device belongs to directly (besides its owner's).
    pub groups: BTreeSet<GroupId>,
    /// Registration time.
    pub created_at: Timestamp,
    /// When an admin revoked it; revoked devices leave every netmap.
    pub revoked_at: Option<Timestamp>,
    /// Registered with an invite requiring approval and not approved: it
    /// holds its name and key but is outside every netmap. A rejected
    /// device is revoked and stays pending.
    pub pending: bool,
    /// Its person did not prove it is theirs in time: it keeps its
    /// registration but is outside every netmap until it is renewed.
    pub expired: bool,
    /// Its person is suspended: as an expired device, until the suspension
    /// is lifted.
    pub suspended: bool,
    /// The invite it registered with, if any.
    pub invite: Option<InviteId>,
}

impl Device {
    /// Whether the device was not revoked (it may still wait for
    /// approval): it holds its name and key.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        self.revoked_at.is_none()
    }

    /// Whether the device is part of the network: live, approved, not
    /// expired and its person not suspended.
    #[must_use]
    pub const fn is_admitted(&self) -> bool {
        self.revoked_at.is_none() && !self.pending && !self.expired && !self.suspended
    }

    /// The record the organization signs for it.
    #[must_use]
    pub fn record(&self) -> DeviceRecord {
        DeviceRecord {
            id: self.id,
            name: self.name.clone(),
            public_key: self.public_key,
        }
    }
}

/// Who devices registered with an invite belong to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteTarget {
    /// An existing user (usually a named placeholder created with the invite).
    User(UserId),
    /// A new placeholder user with a random name for each redemption.
    RandomPlaceholder,
}

/// Whether devices an invite registers wait for an admin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum InviteApproval {
    /// They join at once.
    #[default]
    None,
    /// A people admin (or an owner) approves each one.
    Required,
    /// Someone other than the invite's author approves each one: the
    /// author's role needs a second person for membership changes, and
    /// the invite names groups.
    OtherApprover,
}

impl InviteApproval {
    /// Stored form.
    #[must_use]
    pub const fn code(self) -> i64 {
        match self {
            Self::None => 0,
            Self::Required => 1,
            Self::OtherApprover => 2,
        }
    }

    /// From the stored form.
    #[must_use]
    pub const fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Required),
            2 => Some(Self::OtherApprover),
            _ => None,
        }
    }

    /// Whether devices wait for approval.
    #[must_use]
    pub const fn required(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// An invite, without its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    /// Id (the code's selector).
    pub id: InviteId,
    /// Owner of registered devices.
    pub target: InviteTarget,
    /// Groups the owner of each admitted device joins.
    pub groups: BTreeSet<GroupId>,
    /// Whether registered devices wait for approval.
    pub approval: InviteApproval,
    /// Uses allowed; `None` for unlimited.
    pub max_uses: Option<u32>,
    /// Uses so far.
    pub uses: u32,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Revocation time.
    pub revoked_at: Option<Timestamp>,
    /// Creation time.
    pub created_at: Timestamp,
}

/// Whether an invite can still be redeemed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteStatus {
    /// Redeemable.
    Active,
    /// Past its expiry.
    Expired,
    /// No uses left.
    Exhausted,
    /// Revoked by an admin.
    Revoked,
}

impl Invite {
    /// Status at `now`. Revocation wins over exhaustion, which wins over
    /// expiry.
    #[must_use]
    pub fn status(&self, now: Timestamp) -> InviteStatus {
        if self.revoked_at.is_some() {
            InviteStatus::Revoked
        } else if self.max_uses.is_some_and(|max| self.uses >= max) {
            InviteStatus::Exhausted
        } else if now >= self.expires_at {
            InviteStatus::Expired
        } else {
            InviteStatus::Active
        }
    }
}

impl fmt::Display for InviteStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Exhausted => "exhausted",
            Self::Revoked => "revoked",
        })
    }
}

/// A saved version of the organization's Cedar policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRevision {
    /// Version, starting at 1.
    pub version: u64,
    /// Cedar source.
    pub source: String,
    /// When it was saved.
    pub created_at: Timestamp,
}

/// Content of a blocklist source the coordinator approved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BlocklistPin {
    /// BLAKE3 of the approved content.
    pub blake3: [u8; 32],
    /// When this content was pinned.
    pub pinned_at: Timestamp,
}

/// A blocklist source assigned to a group.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GroupBlocklist {
    /// The group whose members (and their devices) apply it.
    pub group: GroupId,
    /// Where the list is downloaded from.
    pub url: String,
    /// Line format.
    pub format: BlocklistFormat,
    /// Approved content; `None` until the source was first fetched.
    pub pin: Option<BlocklistPin>,
    /// Last time the coordinator fetched the source.
    pub checked_at: Option<Timestamp>,
}

impl GroupBlocklist {
    /// What nodes receive: the pinned list, once there is one.
    #[must_use]
    pub fn pinned(&self) -> Option<BlocklistRef> {
        self.pin.map(|pin| BlocklistRef {
            url: self.url.clone(),
            blake3: pin.blake3,
            format: self.format,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_format_as_rfc3339() {
        assert_eq!(Timestamp(0).to_string(), "1970-01-01T00:00:00Z");
        assert_eq!(Timestamp(1_797_240_600).to_string(), "2026-12-14T09:30:00Z");
        assert_eq!(Timestamp(951_782_400).to_string(), "2000-02-29T00:00:00Z");
        assert_eq!(Timestamp(-1).to_string(), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn names_are_trimmed_and_checked() {
        assert_eq!(UserName::try_from("  alice ").unwrap().as_str(), "alice");
        assert_eq!(GroupName::try_from(""), Err(NameError::Length));
        assert_eq!(GroupName::try_from("a/b"), Err(NameError::Characters));
        assert_eq!(UserName::try_from("x".repeat(65)), Err(NameError::Length));
    }

    #[test]
    fn invite_status_precedence() {
        let invite = Invite {
            id: InviteId::new(OrgId::from([1; 32]), acequia_core::LocalId::from([2; 16])),
            target: InviteTarget::RandomPlaceholder,
            groups: BTreeSet::new(),
            approval: InviteApproval::None,
            max_uses: Some(1),
            uses: 0,
            expires_at: Timestamp(100),
            revoked_at: None,
            created_at: Timestamp(0),
        };
        assert_eq!(invite.status(Timestamp(99)), InviteStatus::Active);
        assert_eq!(invite.status(Timestamp(100)), InviteStatus::Expired);
        let used = Invite {
            uses: 1,
            ..invite.clone()
        };
        assert_eq!(used.status(Timestamp(100)), InviteStatus::Exhausted);
        let revoked = Invite {
            revoked_at: Some(Timestamp(5)),
            ..used
        };
        assert_eq!(revoked.status(Timestamp(0)), InviteStatus::Revoked);
    }
}
