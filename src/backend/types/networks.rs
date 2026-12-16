//! Saved networks (design/networks.md): several registrations of this
//! device, one active at a time, switched from the header.

use super::Ago;

/// A saved network, by its organization (the service's `OrgId` text).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct NetworkId(pub String);

/// Colour of a network's initial tile, so two networks are told apart by
/// more than their name (the tile's letter and colour, never colour alone).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum NetworkHue {
    #[default]
    Green,
    Blue,
    Orange,
    Red,
    Teal,
}

impl NetworkHue {
    const ALL: [Self; 5] = [Self::Green, Self::Blue, Self::Orange, Self::Red, Self::Teal];

    /// A hue picked from `seed` (stable for one network).
    #[must_use]
    pub fn from_seed(seed: &str) -> Self {
        let sum = seed.bytes().fold(0_usize, |acc, b| {
            acc.wrapping_mul(31).wrapping_add(usize::from(b))
        });
        Self::ALL[sum % Self::ALL.len()]
    }
}

/// Where a saved network stands, as its row shows it (icon plus word).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetworkState {
    /// The network in use.
    Active,
    /// Saved, ready to switch to.
    Dormant,
    /// Waiting for an admin's approval (N12).
    Pending,
    /// Approved since it was last used (badge in the switcher).
    Approved,
    /// The provider session expired: sign in again first (N13).
    NeedsLogin,
    /// The organization removed this device (N14).
    Revoked,
}

impl NetworkState {
    /// Whether a switch to it may start now.
    #[must_use]
    pub const fn ready(self) -> bool {
        matches!(self, Self::Active | Self::Dormant | Self::Approved)
    }
}

/// One saved network.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SavedNetwork {
    pub id: NetworkId,
    /// The local name (never sent anywhere).
    pub label: String,
    /// The organization's display name from the invite.
    pub org_name: Option<String>,
    pub domain: String,
    /// The account there ("sergio"), when known.
    pub account: Option<String>,
    /// The account is a guest one ("sergio.r, invitado" on N08).
    pub guest: bool,
    /// The account's email, shown when signing in again (N13).
    pub email: Option<String>,
    /// This device's name there.
    pub device: String,
    pub state: NetworkState,
    pub hue: NetworkHue,
    /// Time since it was last the active network.
    pub last_used: Option<Ago>,
    /// An approval arrived: badge on the switcher and the row.
    pub attention: bool,
    /// Coordinator host.
    pub coordinator: String,
    /// N12: when the device asked to join, the last check and the invite's
    /// selector.
    pub requested: Option<Ago>,
    pub checked: Option<Ago>,
    pub invite: Option<String>,
    /// N13: the provider to sign in with and when the session expired.
    pub provider: Option<String>,
    pub expired: Option<Ago>,
    /// N14: when it was removed and last connected, as dates.
    pub revoked_on: Option<String>,
    pub last_connected: Option<String>,
}

impl SavedNetwork {
    /// Initial of the tile.
    #[must_use]
    pub fn initial(&self) -> String {
        self.label
            .chars()
            .find(|c| c.is_alphanumeric())
            .map(|c| c.to_uppercase().collect())
            .unwrap_or_default()
    }

    /// "acme.example, sergio": what the switcher shows under the name.
    #[must_use]
    pub fn detail(&self) -> String {
        match &self.account {
            Some(account) if !account.is_empty() => format!("{}, {account}", self.domain),
            _ => self.domain.clone(),
        }
    }
}

/// Every saved network and the active one.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Networks {
    pub list: Vec<SavedNetwork>,
    pub active: Option<NetworkId>,
    /// The most a device keeps (10).
    pub limit: u32,
}

impl Networks {
    #[must_use]
    pub fn get(&self, id: &NetworkId) -> Option<&SavedNetwork> {
        self.list.iter().find(|n| &n.id == id)
    }

    #[must_use]
    pub fn active(&self) -> Option<&SavedNetwork> {
        self.active.as_ref().and_then(|id| self.get(id))
    }

    /// Whether another network may be added.
    #[must_use]
    pub fn has_room(&self) -> bool {
        u32::try_from(self.list.len()).unwrap_or(u32::MAX) < self.limit
    }

    /// Whether any network wants attention (an approval).
    #[must_use]
    pub fn attention(&self) -> bool {
        self.list.iter().any(|n| n.attention)
    }
}

/// A switch under way.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SwitchProgress {
    pub from: Option<NetworkId>,
    pub to: NetworkId,
    pub step: SwitchStep,
}

/// The steps of a switch, in order (N03, N06).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SwitchStep {
    Leaving,
    Verifying,
    Applying,
    Up,
    /// The target's coordinator did not answer within 15 s.
    Unreachable {
        next_attempt: u32,
    },
}

/// What asking for a switch did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SwitchOutcome {
    /// The switch started (or the network was already active).
    Started,
    /// N05: something the person relies on changes; ask first.
    Confirm(SwitchConfirm),
}

/// Why a switch asks before it starts.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SwitchConfirm {
    /// The exit node in use, which stops being used.
    pub exit_node: Option<String>,
    /// The kill switch blocks internet until the target is up.
    pub kill_switch_blocks: bool,
}
