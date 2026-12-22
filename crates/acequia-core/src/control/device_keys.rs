//! Replacing a device's static key while it keeps its registration.
//!
//! The coordinator decides when: it sends [`RotateDeviceKey`]. The node
//! makes a key, stores it, and names it on the session its current key
//! authenticated ([`NextDeviceKey`]); that proves the current key vouches
//! for the new one. It then opens a connection with the new key and
//! authenticates as the same device, which proves it holds the new key.
//! Only then does the coordinator replace the registered key.

use serde::{Deserialize, Serialize};

use crate::DevicePublicKey;

/// The coordinator asks the node to replace its key
/// ([`super::ServerMessage::RotateDeviceKey`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RotateDeviceKey {
    /// Seconds the node's data plane keeps answering with the old key once
    /// the new one is registered, so peers move over without a gap.
    pub overlap_secs: u32,
}

/// The key the node moves to ([`super::ClientMessage::NextDeviceKey`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NextDeviceKey {
    /// Its public half.
    pub key: DevicePublicKey,
}

/// The coordinator's answer to [`NextDeviceKey`].
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NextDeviceKeyAnswer {
    /// The key it answers about.
    pub key: DevicePublicKey,
    /// Whether the device may authenticate with it now. When false another
    /// device holds or announced that key: the node makes another one the
    /// next time it is asked.
    pub accepted: bool,
}
