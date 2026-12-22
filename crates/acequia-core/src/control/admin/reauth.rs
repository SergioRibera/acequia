//! The organization's re-authentication setting: how long a device may go
//! without its person proving it is theirs.

use serde::{Deserialize, Serialize};

use crate::{DeviceId, DeviceName, GroupId, UserId};

/// Longest re-authentication period, days.
pub const REAUTH_PERIOD_DAYS_MAX: u16 = 730;
/// Longest warning before a device expires, days.
pub const REAUTH_WARNING_DAYS_MAX: u16 = 30;
/// Warning before a device expires unless owners say otherwise, days.
pub const REAUTH_WARNING_DAYS_DEFAULT: u16 = 7;
/// Groups, and devices, exempt by name at most.
pub const REAUTH_EXEMPT_MAX: usize = 256;
/// Devices [`ReauthenticationView`] lists at most.
pub const REAUTH_DEVICES_MAX: usize = 100;

/// What happens to devices whose person has no sign-in provider (guests
/// and people invited by hand): nobody could ask them to sign in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum WithoutProvider {
    /// They never expire.
    #[default]
    Exempt,
    /// They expire like the others and a people admin renews them.
    AdminRenews,
}

/// What owners set ([`super::Change::Reauthentication`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReauthenticationSpec {
    /// Days a device may go without its person proving it is theirs; 0
    /// turns it off.
    pub period_days: u16,
    /// Days its person is told in advance: no device expires sooner than
    /// this after its first warning, whatever changes.
    pub warning_days: u16,
    /// Devices of people without a sign-in provider.
    pub without_provider: WithoutProvider,
    /// Devices in these groups (directly, through their person or a nested
    /// group) never expire: servers nobody sits in front of.
    pub exempt_groups: Vec<GroupId>,
    /// These devices never expire.
    pub exempt_devices: Vec<DeviceId>,
}

impl Default for ReauthenticationSpec {
    fn default() -> Self {
        Self {
            period_days: 0,
            warning_days: REAUTH_WARNING_DAYS_DEFAULT,
            without_provider: WithoutProvider::default(),
            exempt_groups: Vec::new(),
            exempt_devices: Vec::new(),
        }
    }
}

impl ReauthenticationSpec {
    /// Whether any device can expire.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.period_days > 0
    }
}

/// One device that expires ([`ReauthenticationView`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReauthenticationDevice {
    /// The device.
    pub device: DeviceId,
    /// Its name.
    pub name: DeviceName,
    /// Its person.
    pub owner: UserId,
    /// Their name.
    pub owner_name: String,
    /// When it loses access (Unix seconds); past when it did.
    pub due: i64,
    /// It lost access.
    pub expired: bool,
    /// Its person renews it by signing in; when false an admin does.
    pub sign_in: bool,
}

/// The setting in force and the devices inside their warning window or
/// expired ([`super::AdminCall::Reauthentication`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReauthenticationView {
    /// The setting.
    pub spec: ReauthenticationSpec,
    /// Sign-in providers the coordinator has; with none, nobody renews a
    /// device by signing in.
    pub providers: u32,
    /// Expired devices.
    pub expired: u32,
    /// Devices inside their warning window.
    pub warned: u32,
    /// The first [`REAUTH_DEVICES_MAX`] of both, soonest first.
    pub devices: Vec<ReauthenticationDevice>,
}
