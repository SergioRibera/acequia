//! Why the coordinator session ended for good, read from the words
//! [`SessionState::Stopped`](crate::SessionState::Stopped) carries.
//!
//! The state's layout is frozen with a text (docs/compatibility.md), and
//! those words are what every service writes in it, so they are the
//! contract: `acequia-tunnel` checks that every way a session stops reads
//! back as its cause here.

/// Why the session ended for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionEnd {
    /// The device was revoked by an administrator, or left the network.
    Removed,
    /// An administrator turned the device away while it waited.
    NotApproved,
    /// The coordinator has no record of the device.
    UnknownDevice,
    /// The device's key is not the one the coordinator registered.
    DeviceKeyMismatch,
    /// The server that answers does not hold the keys this device pinned
    /// when it joined: its own or the organization's.
    CoordinatorKeyMismatch,
    /// The device and the coordinator share no protocol version.
    UnsupportedVersion,
    /// Anything else, a newer service's causes included: only the words
    /// say it.
    Other,
}

impl SessionEnd {
    /// The words each cause is recognised by.
    const WORDS: [(&str, Self); 7] = [
        (
            "the coordinator rejected the device: Revoked",
            Self::Removed,
        ),
        (
            "the coordinator rejected the device: NotApproved",
            Self::NotApproved,
        ),
        (
            "the coordinator rejected the device: UnknownDevice",
            Self::UnknownDevice,
        ),
        (
            "the coordinator rejected the device: KeyMismatch",
            Self::DeviceKeyMismatch,
        ),
        (
            "the coordinator's key does not match",
            Self::CoordinatorKeyMismatch,
        ),
        (
            "the coordinator's organization key does not match",
            Self::CoordinatorKeyMismatch,
        ),
        (
            "the coordinator refused: no common protocol version",
            Self::UnsupportedVersion,
        ),
    ];

    /// The cause `reason` names.
    #[must_use]
    pub fn of(reason: &str) -> Self {
        Self::WORDS
            .iter()
            .find(|(words, _)| reason.starts_with(words))
            .map_or(Self::Other, |(_, end)| *end)
    }
}
