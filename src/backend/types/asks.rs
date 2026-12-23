//! What members ask administrators for (M12, M14): reaching a device, or a
//! name the DNS filter blocks. An ask changes nothing by itself.

pub use acequia_core::control::admin::{AskBox, AskState};

use super::{Ago, AskId, GroupId, Target};

/// What is asked for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AskSubject {
    /// Reaching this device.
    Device(Target),
    /// That the DNS filter lets this name through.
    Domain(String),
}

impl AskSubject {
    /// The device's name, or the domain.
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Device(device) => device.label(),
            Self::Domain(domain) => domain.clone(),
        }
    }
}

/// Something a member asked for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ask {
    pub id: AskId,
    /// Who asks, as rules name them.
    pub author: Target,
    pub author_initials: String,
    /// The device they asked from.
    pub from: String,
    pub subject: AskSubject,
    /// Why, in their words.
    pub note: String,
    pub when: Ago,
    pub state: AskState,
    /// Who answered; not told to the member.
    pub decided_by: Option<String>,
    pub decided: Option<Ago>,
    /// What they said.
    pub reason: String,
    /// For a pending name: the member's groups that filter DNS.
    pub filtered_by: Vec<(GroupId, String)>,
}
