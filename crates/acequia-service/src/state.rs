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

impl Prefs {
    /// The preferences in `state`, defaults when none were saved. A file
    /// written before the operator could be the joining account (the
    /// operator was only ever a name an administrator chose) is read as
    /// that layout.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but is neither layout.
    pub fn load(state: &StateDir) -> Result<Self, StateError> {
        match state.prefs::<Self>() {
            Err(error @ StateError::Malformed { .. }) => state
                .prefs::<NamedOperatorPrefs>()
                .map(Self::from)
                .map_err(|_| error),
            loaded => loaded,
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

/// The `prefs` layout whose operator could only be a designated name.
#[derive(Debug, Default, Deserialize)]
struct NamedOperatorPrefs {
    want_up: bool,
    accept_dns: bool,
    exit_node: Option<DeviceId>,
    operator: Option<OperatorName>,
}

impl From<NamedOperatorPrefs> for Prefs {
    fn from(old: NamedOperatorPrefs) -> Self {
        Self {
            want_up: old.want_up,
            accept_dns: old.accept_dns,
            exit_node: old.exit_node,
            operator: old.operator.map(Operator::Designated),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize)]
    struct Old {
        want_up: bool,
        accept_dns: bool,
        exit_node: Option<DeviceId>,
        operator: Option<OperatorName>,
    }

    #[test]
    fn prefs_round_trip_and_the_named_operator_layout_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().to_path_buf());
        state.create().unwrap();
        assert_eq!(Prefs::load(&state).unwrap(), Prefs::default());

        let joined = Prefs {
            want_up: true,
            operator: Some(Operator::Joined(AccountId::from(&user()))),
            ..Prefs::default()
        };
        state.save_prefs(&joined).unwrap();
        assert_eq!(Prefs::load(&state).unwrap(), joined);

        for name in ["a", "alice", "svc.acequia-01"] {
            let old = Old {
                want_up: true,
                accept_dns: false,
                exit_node: None,
                operator: Some(OperatorName::try_from(name).unwrap()),
            };
            state.save_prefs(&old).unwrap();
            let loaded = Prefs::load(&state).unwrap();
            assert_eq!(
                loaded.operator,
                Some(Operator::Designated(OperatorName::try_from(name).unwrap()))
            );
            assert!(loaded.want_up && !loaded.accept_dns);
        }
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
