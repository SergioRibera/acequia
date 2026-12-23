//! People whose access is suspended.
//!
//! A suspended person keeps their account, devices, groups and roles, and
//! has no access until someone lifts it.

use serde::{Deserialize, Serialize};

/// Whether the device's person is suspended
/// ([`super::ServerMessage::Suspension`]). Sent when that is the case at
/// identification and whenever it changes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Suspension {
    /// The device has no peers until the suspension is lifted.
    pub suspended: bool,
}
