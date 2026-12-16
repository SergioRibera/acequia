//! The service's state directory: the tunnel core's files (device key,
//! identity, netmap, on-demand pairs; [`acequia_tunnel::state`]) plus what
//! the operator chose ([`Prefs`]), kept in its `prefs` file.

use std::fmt;

use acequia_core::DeviceId;
use acequia_ipc::OperatorName;
pub use acequia_tunnel::state::{DeviceKeyFile, Identity, StateDir, StateError};
use istmo_plugins::UserId;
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
    pub operator: Option<Operator>,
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

/// Who besides administrators may change the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operator {
    /// Named by an administrator (`set operator`), looked up when set and
    /// at start. Reserves registration to administrators and that account.
    Designated(OperatorName),
    /// The local account that registered the device; forgotten with the
    /// registration (logout, a failed or cancelled join).
    Joined(AccountId),
}

impl Operator {
    /// Whether an administrator designated this operator.
    #[must_use]
    pub const fn is_designated(&self) -> bool {
        matches!(self, Self::Designated(_))
    }
}

impl fmt::Display for Operator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Designated(name) => name.fmt(f),
            Self::Joined(account) => account.fmt(f),
        }
    }
}

/// A local account as the OS identifies it: the uid on Unix, the SID on
/// Windows. Kept in that spelling because istmo's `UserId` has neither a
/// serialized form nor a way back to the account's name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AccountId(String);

impl From<&UserId> for AccountId {
    fn from(user: &UserId) -> Self {
        Self(user.to_string())
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if cfg!(unix) {
            write!(f, "uid {}", self.0)
        } else {
            f.write_str(&self.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefs_round_trip_with_the_joined_operator() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().to_path_buf());
        state.create().unwrap();
        assert_eq!(state.prefs::<Prefs>().unwrap(), Prefs::default());
        let joined = Prefs {
            want_up: true,
            operator: Some(Operator::Joined(AccountId::from(&user()))),
            ..Prefs::default()
        };
        state.save_prefs(&joined).unwrap();
        assert_eq!(state.prefs::<Prefs>().unwrap(), joined);
    }

    #[cfg(unix)]
    fn user() -> UserId {
        UserId::from_uid(1000)
    }

    #[cfg(windows)]
    fn user() -> UserId {
        UserId::current().unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn accounts_read_as_their_uid() {
        assert_eq!(AccountId::from(&user()).to_string(), "uid 1000");
        assert_eq!(
            Operator::Joined(AccountId::from(&user())).to_string(),
            "uid 1000"
        );
    }
}
