//! Saved networks (design/networks.md): the registrations a device keeps,
//! one per organization, exactly one of them active.

use std::fmt;
use std::net::SocketAddr;

use acequia_core::{DeviceName, OrgDomain, OrgId, OrgName};
use serde::{Deserialize, Serialize};

/// Most networks one device keeps.
pub const MAX_NETWORKS: usize = 10;

/// Seconds after which a switch whose session is not identified shows as
/// unreachable ([`SwitchStep::Unreachable`]).
pub const UNREACHABLE_AFTER_SECS: u64 = 15;

/// The local name of a saved network: 1 to 32 characters once trimmed,
/// no control characters. Never sent anywhere.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NetworkLabel(String);

/// The text is not a network label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a network name is 1 to 32 characters without control characters")]
pub struct NetworkLabelError;

impl NetworkLabel {
    /// Longest label, in characters.
    pub const MAX_CHARS: usize = 32;

    /// The label.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A label for a network known by `name` or, without one, by its
    /// `domain`: shortened to [`NetworkLabel::MAX_CHARS`] characters.
    #[must_use]
    pub fn derived(name: Option<&OrgName>, domain: &OrgDomain) -> Self {
        let source = name.map_or_else(|| domain.to_string(), |name| name.as_str().to_owned());
        let short: String = source
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(Self::MAX_CHARS)
            .collect();
        Self::try_from(short).unwrap_or_else(|_| Self(domain.to_string()))
    }
}

impl TryFrom<String> for NetworkLabel {
    type Error = NetworkLabelError;

    fn try_from(label: String) -> Result<Self, Self::Error> {
        let label = label.trim();
        let chars = label.chars().count();
        if (1..=Self::MAX_CHARS).contains(&chars) && !label.chars().any(char::is_control) {
            Ok(Self(label.to_owned()))
        } else {
            Err(NetworkLabelError)
        }
    }
}

impl TryFrom<&str> for NetworkLabel {
    type Error = NetworkLabelError;

    fn try_from(label: &str) -> Result<Self, Self::Error> {
        Self::try_from(label.to_owned())
    }
}

impl From<NetworkLabel> for String {
    fn from(label: NetworkLabel) -> Self {
        label.0
    }
}

impl fmt::Display for NetworkLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a saved network stands, as its row shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetworkState {
    /// The network in use.
    Active,
    /// Saved and ready to switch to.
    Dormant,
    /// Registered, waiting for an admin's approval.
    Pending,
    /// Approved since it was last used: ready, with a badge.
    Approved,
    /// The provider session of its account expired: sign in again first.
    NeedsLogin,
    /// The organization removed this device: it can only be removed here.
    Revoked,
}

impl NetworkState {
    /// Whether a switch to a network in this state may start.
    #[must_use]
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Active | Self::Dormant | Self::Approved)
    }
}

/// One saved network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    /// Its organization.
    pub id: OrgId,
    /// The local name.
    pub label: NetworkLabel,
    /// The organization's display name from the invite, if it had one.
    pub org_name: Option<OrgName>,
    /// The organization domain.
    pub domain: OrgDomain,
    /// The account this device belongs to there, once the service learned
    /// it.
    pub account: Option<String>,
    /// This device's name there.
    pub device_name: DeviceName,
    /// Its state.
    pub state: NetworkState,
    /// When it was last the active network (Unix seconds).
    pub last_active: Option<u64>,
    /// Something changed that the switcher shows with a badge (an approval
    /// arrived).
    pub attention: bool,
    /// The coordinator's address the device registered with.
    pub coordinator: SocketAddr,
    /// When the network was saved: for a pending one, when the request
    /// went out (Unix seconds).
    pub added: u64,
    /// When the device last asked whether a pending registration was
    /// approved (Unix seconds).
    pub checked: Option<u64>,
    /// When the device learned the organization removed it (Unix seconds).
    pub revoked_at: Option<u64>,
}

/// Every saved network, in the order they were added.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Networks {
    /// The networks.
    pub networks: Vec<NetworkInfo>,
    /// The active one, if any.
    pub active: Option<OrgId>,
}

impl Networks {
    /// The network of `id`.
    #[must_use]
    pub fn get(&self, id: OrgId) -> Option<&NetworkInfo> {
        self.networks.iter().find(|network| network.id == id)
    }

    /// The active network.
    #[must_use]
    pub fn active(&self) -> Option<&NetworkInfo> {
        self.active.and_then(|id| self.get(id))
    }

    /// Whether another network may be added.
    #[must_use]
    pub fn has_room(&self) -> bool {
        self.networks.len() < MAX_NETWORKS
    }
}

/// A switch under way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchProgress {
    /// The network left, if one was active.
    pub from: Option<OrgId>,
    /// The network joined.
    pub to: OrgId,
    /// How far it got.
    pub step: SwitchStep,
}

/// The steps of a switch, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwitchStep {
    /// Saving and closing the previous network.
    Leaving,
    /// Checking the target's held netmap.
    Verifying,
    /// Addresses, routes, filter and DNS moving to the target; its session
    /// starting.
    Applying,
    /// The target's session is identified.
    Up,
    /// The target's coordinator did not answer within
    /// [`UNREACHABLE_AFTER_SECS`]; the session keeps trying.
    Unreachable {
        /// Seconds until the next attempt.
        next_attempt: u32,
    },
}

/// Why a switch asks before it starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchConfirmation {
    /// The exit node in use, which stops being used.
    pub exit_node: Option<DeviceName>,
    /// The kill switch blocks internet until the target is up.
    pub kill_switch_blocks: bool,
}

/// Why a network request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum NetworkError {
    /// No saved network has this id.
    #[error("no saved network with this id")]
    Unknown,
    /// The network waits for an admin's approval.
    #[error("the network has not approved this device yet")]
    Pending,
    /// Its account must sign in again first.
    #[error("sign in to this network again first")]
    NeedsLogin,
    /// The organization removed this device.
    #[error("the network removed this device")]
    Revoked,
    /// The last check of this network ran less than a minute ago.
    #[error("this network was checked less than a minute ago")]
    TooSoon,
}

impl NetworkError {
    /// The refusal of a switch to a network in `state`, if any.
    #[must_use]
    pub const fn of_state(state: NetworkState) -> Option<Self> {
        match state {
            // One that asks for its person again is switched to in order to
            // sign in: its login travels over its own session.
            NetworkState::Active
            | NetworkState::Dormant
            | NetworkState::Approved
            | NetworkState::NeedsLogin => None,
            NetworkState::Pending => Some(Self::Pending),
            NetworkState::Revoked => Some(Self::Revoked),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_trimmed_and_bounded() {
        assert_eq!(
            NetworkLabel::try_from("  Trabajo ").unwrap().as_str(),
            "Trabajo"
        );
        assert!(NetworkLabel::try_from("").is_err());
        assert!(NetworkLabel::try_from("   ").is_err());
        assert!(NetworkLabel::try_from("a\nb").is_err());
        let longest = "ñ".repeat(NetworkLabel::MAX_CHARS);
        assert!(NetworkLabel::try_from(longest.as_str()).is_ok());
        assert!(NetworkLabel::try_from(format!("{longest}a")).is_err());
    }

    #[test]
    fn derived_labels_fit() {
        let domain = OrgDomain::try_from("acme.example").unwrap();
        assert_eq!(
            NetworkLabel::derived(None, &domain).as_str(),
            "acme.example"
        );
        let long = OrgName::try_from("Una organizacion con un nombre bastante largo").unwrap();
        let label = NetworkLabel::derived(Some(&long), &domain);
        assert_eq!(label.as_str().chars().count(), NetworkLabel::MAX_CHARS);
    }

    #[test]
    fn labels_are_validated_on_decode() {
        let encoded = postcard::to_allocvec(&"x".repeat(40)).unwrap();
        assert!(postcard::from_bytes::<NetworkLabel>(&encoded).is_err());
    }
}
