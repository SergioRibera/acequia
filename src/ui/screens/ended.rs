//! A session the coordinator ended for good: what happened, in the
//! person's words, and what to do next. The Red tab, the screens that
//! cannot load and the network's own screen (N14) tell it the same way.

use acequia_i18n::t;

use crate::backend::{Connection, SessionEnd, Status};
use crate::ui::nav::{Route, Tab};
use crate::ui::store::Store;

/// The end of the active network's session, when it ended.
#[must_use]
pub const fn of(status: &Status) -> Option<SessionEnd> {
    match status.connection {
        Connection::SessionEnded(end) => Some(end),
        _ => None,
    }
}

/// What happened, as a title. `network` is the name the person knows it
/// by.
#[must_use]
pub fn title(end: SessionEnd, network: &str) -> String {
    match end {
        SessionEnd::Removed => t!("ended-removed", network = network),
        SessionEnd::NotApproved => t!("ended-not-approved", network = network),
        SessionEnd::UnknownDevice => t!("ended-unknown-device", network = network),
        SessionEnd::DeviceKeyMismatch => t!("ended-device-key", network = network),
        SessionEnd::CoordinatorKeyMismatch => t!("ended-coordinator-key", network = network),
        SessionEnd::UnsupportedVersion => t!("ended-version", network = network),
        SessionEnd::Other => t!("ended-other", network = network),
    }
}

/// Why, and what to do about it.
#[must_use]
pub fn body(end: SessionEnd) -> &'static str {
    match end {
        SessionEnd::Removed => t!("ended-removed-body"),
        SessionEnd::NotApproved => t!("ended-not-approved-body"),
        SessionEnd::UnknownDevice => t!("ended-unknown-device-body"),
        SessionEnd::DeviceKeyMismatch => t!("ended-device-key-body"),
        SessionEnd::CoordinatorKeyMismatch => t!("ended-coordinator-key-body"),
        SessionEnd::UnsupportedVersion => t!("ended-version-body"),
        SessionEnd::Other => t!("ended-other-body"),
    }
}

/// The same in a few words, under the connection's state.
#[must_use]
pub fn short(end: SessionEnd) -> &'static str {
    match end {
        SessionEnd::Removed => t!("ended-removed-short"),
        SessionEnd::NotApproved => t!("ended-not-approved-short"),
        SessionEnd::UnknownDevice => t!("ended-unknown-device-short"),
        SessionEnd::DeviceKeyMismatch => t!("ended-device-key-short"),
        SessionEnd::CoordinatorKeyMismatch => t!("ended-coordinator-key-short"),
        SessionEnd::UnsupportedVersion => t!("ended-version-short"),
        SessionEnd::Other => t!("ended-other-short"),
    }
}

/// The name of the active network: its label, or its domain.
#[must_use]
pub fn network(store: Store, status: &Status) -> String {
    store
        .networks
        .read()
        .as_ref()
        .and_then(|networks| networks.active().map(|active| active.label.clone()))
        .unwrap_or_else(|| status.org.clone())
}

/// The way out of `end`: its label and where it leads. A device the
/// network no longer takes goes to the network's screen, which removes it
/// so that it can be joined again; the rest is for whoever reads the
/// diagnostics.
#[must_use]
pub fn action(store: Store, end: SessionEnd) -> (&'static str, impl Fn() + Clone + 'static) {
    let gone = match end {
        SessionEnd::Removed
        | SessionEnd::NotApproved
        | SessionEnd::UnknownDevice
        | SessionEnd::DeviceKeyMismatch => store
            .networks
            .read()
            .as_ref()
            .and_then(|networks| networks.active.clone()),
        SessionEnd::CoordinatorKeyMismatch | SessionEnd::UnsupportedVersion | SessionEnd::Other => {
            None
        }
    };
    let (label, route) = match gone {
        Some(id) => (t!("ended-see-network"), Route::NetworkRevoked(id)),
        None => (t!("state-see-diagnostics"), Route::Diagnostics),
    };
    (label, move || store.open(Tab::Settings, route.clone()))
}
