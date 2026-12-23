//! What members ask administrators for: reaching a device, or a name the
//! DNS filter blocks.
//!
//! Asking changes nothing by itself and neither does the answer: whoever
//! administers the network edits a rule or a group's allowed names as
//! always, and tells the member.

use serde::{Deserialize, Serialize};

use crate::{AskId, DeviceId, GroupId, UserId};

/// Things one person may ask for in a day.
pub const ASKS_PER_DAY: u32 = 20;

/// What is asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AskSubject {
    /// Reaching this device.
    Device(DeviceId),
    /// That the DNS filter lets this name through.
    Domain(String),
}

/// Which asks [`super::AdminCall::Asks`] lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AskBox {
    /// The caller's own, answered or not.
    Mine,
    /// Everyone's without an answer.
    Pending,
    /// Everyone's answered.
    Answered,
}

/// Where an ask is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AskState {
    /// Nobody answered.
    Pending,
    /// An administrator says it is done.
    Granted,
    /// An administrator says no.
    Refused,
}

/// Something a member asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskView {
    /// The ask.
    pub id: AskId,
    /// Who asks.
    pub author: UserId,
    /// The device they asked from.
    pub device: DeviceId,
    /// What for.
    pub subject: AskSubject,
    /// Why, in their words; may be empty.
    pub note: String,
    /// When (Unix seconds).
    pub created_at: i64,
    /// Where it is.
    pub state: AskState,
    /// Who answered; nobody the member can look up.
    pub decided_by: Option<UserId>,
    /// When (Unix seconds).
    pub decided_at: Option<i64>,
    /// What they said; may be empty.
    pub reason: String,
    /// For a name nobody answered about: the member's groups that filter
    /// DNS, where allowing it takes effect. Empty for the member.
    pub filtered_by: Vec<GroupId>,
}
