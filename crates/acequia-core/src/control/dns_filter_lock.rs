//! Whether the organization keeps a device's DNS filter on.

use serde::{Deserialize, Serialize};

/// Whether the person using the device may turn its DNS filter off
/// ([`super::ServerMessage::DnsFilterLock`]).
///
/// Sent once after each identification and again when it changes. While
/// `locked`, the node turns the filter on and refuses to stop pointing the
/// system resolver at its stub to anyone but the machine's administrators.
/// Disconnecting stays allowed: [`crate::NodeAccess::locked`] is what
/// forbids it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct DnsFilterLock {
    /// The filter stays on.
    pub locked: bool,
}
