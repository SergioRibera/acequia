//! The service's state directory: the tunnel core's files (device key,
//! identity, netmap, on-demand pairs; [`acequia_tunnel::state`]) plus what
//! the operator chose ([`Prefs`]), kept in its `prefs` file.

use acequia_core::DeviceId;
use acequia_ipc::OperatorName;
pub use acequia_tunnel::state::{DeviceKeyFile, Identity, StateDir, StateError};
use serde::{Deserialize, Serialize};

/// What the operator chose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prefs {
    /// Connect at start.
    pub want_up: bool,
    /// Point the system resolver at the stub.
    pub accept_dns: bool,
    /// Selected exit node.
    pub exit_node: Option<DeviceId>,
    /// The non-administrator account allowed to change state.
    pub operator: Option<OperatorName>,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            want_up: false,
            accept_dns: true,
            exit_node: None,
            operator: None,
        }
    }
}
