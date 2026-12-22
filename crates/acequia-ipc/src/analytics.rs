//! What this device sends its organization's analytics
//! ([`Request::AnalyticsPreview`](crate::Request::AnalyticsPreview)) and
//! when the organization starts collecting more
//! ([`Event::AnalyticsChanged`](crate::Event::AnalyticsChanged)).
//!
//! The preview is exactly what the node holds: the policy in force, the
//! hour being collected and the closed hours not yet acknowledged. It
//! names blocked domains when the organization collects them, so it is
//! answered to the device's administrators and operator only, like the DNS
//! history.

use acequia_core::control::analytics::{AnalyticsPolicy, HourReport};
use serde::{Deserialize, Serialize};

/// The analytics of the active network as this device holds them.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AnalyticsPreview {
    /// What the organization collects; `None` until its coordinator said
    /// (a coordinator without analytics never does: nothing is collected).
    pub policy: Option<AnalyticsPolicy>,
    /// The hour being collected, as it would be sent if it closed now.
    pub open: Option<HourReport>,
    /// Closed hours waiting for the coordinator's acknowledgement, oldest
    /// first.
    pub buffered: Vec<HourReport>,
    /// Hours lost to the buffer's bounds since the last report.
    pub dropped_hours: u16,
}

/// The organization changed what it collects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsChange {
    /// The new policy.
    pub policy: AnalyticsPolicy,
    /// Whether it collects more than before (a level or the per-device
    /// switch rose): the person is told, with the time it starts.
    pub rose: bool,
}
