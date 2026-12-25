//! Who may not turn the DNS filter of their devices off.

use serde::{Deserialize, Serialize};

use super::Selector;

/// "Nobody can turn the filter off", as owners edit it.
///
/// The devices it is for receive [`crate::control::DnsFilterLock`]. It is
/// not a DNS rule: rules decide which names resolve, this decides who may
/// go without them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFilterLockSpec {
    /// The lock applies.
    pub enabled: bool,
    /// The organization, groups, people and devices it is for, at most
    /// [`super::DNS_RULE_WHO_MAX`] with the exceptions. May be empty while
    /// it is off.
    pub who: Selector,
}

/// The lock and how many it is for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsFilterLockView {
    /// The lock, without whoever no longer exists.
    pub lock: DnsFilterLockSpec,
    /// People `who` covers now, whether it is on or off.
    pub people: u32,
    /// Devices `who` covers now, whether it is on or off.
    pub devices: u32,
}
