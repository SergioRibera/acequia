//! Proving again who a device belongs to.
//!
//! An organization may require every device to prove its person again after
//! a period. A device past it stays registered but has no access until its
//! person signs in again (or an admin renews it).

use serde::{Deserialize, Serialize};

/// Where the device stands with its organization's re-authentication
/// period ([`super::ServerMessage::Reauthentication`]); sent after
/// identification when the device is inside the warning window or expired,
/// and whenever that changes. `due: None` ends an earlier warning.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Reauthentication {
    /// When the device loses access (Unix seconds); `None` when nothing is
    /// due soon.
    pub due: Option<i64>,
    /// It already lost access: no peers until it is renewed.
    pub expired: bool,
    /// Its person can renew it by signing in with their provider; when
    /// false only an admin can.
    pub sign_in: bool,
}
