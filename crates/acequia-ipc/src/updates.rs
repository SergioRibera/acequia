//! Updates of acequia as the service knows them
//! ([`Request::Updates`](crate::Request::Updates)): the version running,
//! a newer one the release manifest names, the one the organization's
//! rules require, and what this installation can do about it.
//!
//! The service (the phone tunnel on phones) checks by itself about once a
//! day; [`Event::UpdatesChanged`](crate::Event::UpdatesChanged) carries
//! every change to state subscribers.

use std::fmt;

use acequia_core::ClientVersion;
use serde::{Deserialize, Serialize};

/// How long the command line waits for a check to end: the downloads of the
/// manifest and its signature, each within its own timeout.
pub const CHECK_WAIT: std::time::Duration = std::time::Duration::from_secs(90);

/// Updates as the service knows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// The version running.
    pub current: String,
    /// The client version a rule of the active network's organization
    /// requires, when this one does not meet it.
    pub required: Option<ClientVersion>,
    /// A version newer than the running one.
    pub available: Option<AvailableUpdate>,
    /// What this installation can do about it.
    pub support: UpdateSupport,
    /// What the service is doing about updates.
    pub phase: UpdatePhase,
    /// When the manifest was last read (Unix seconds).
    pub checked_at: Option<i64>,
}

impl Default for UpdateStatus {
    fn default() -> Self {
        Self {
            current: env!("CARGO_PKG_VERSION").to_owned(),
            required: None,
            available: None,
            support: UpdateSupport::Manual,
            phase: UpdatePhase::Off,
            checked_at: None,
        }
    }
}

impl UpdateStatus {
    /// Whether an administrator can have the service install the available
    /// version now.
    #[must_use]
    pub const fn installable(&self) -> bool {
        self.available.is_some()
            && matches!(self.support, UpdateSupport::Installs { .. })
            && !self.phase.is_busy()
    }
}

/// A version newer than the running one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailableUpdate {
    /// The version.
    pub version: String,
    /// The page to read about it and download it from: built into the
    /// service or taken from a manifest whose signature verified.
    pub page: String,
    /// The manifest's signature verified; otherwise this build pins no key
    /// and the version is only what the server said.
    pub verified: bool,
}

/// What an installation can do about an update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateSupport {
    /// The service installs it when an administrator asks, or by itself.
    Installs {
        /// It does so by itself (`[update] automatic`).
        automatic: bool,
    },
    /// This build pins no release key, so nothing can be verified: updates
    /// are installed by hand.
    Unverifiable,
    /// The named package manager or store updates this installation.
    Managed {
        /// Its name, such as `nix`.
        by: String,
    },
    /// Installed in a way the service cannot update, or on a phone:
    /// updates are installed by hand.
    Manual,
}

/// What the service is doing about updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdatePhase {
    /// It does not look for updates (`[update] check = false`, or a store
    /// does it).
    Off,
    /// Waiting for the next check.
    Idle,
    /// Reading the manifest.
    Checking,
    /// Downloading the package.
    Downloading,
    /// The package manager is installing it; the service restarts.
    Installing,
    /// The last check a person asked for, or the last install, failed.
    Failed(UpdateProblem),
}

impl UpdatePhase {
    /// Whether a check or an install is under way.
    #[must_use]
    pub const fn is_busy(&self) -> bool {
        matches!(self, Self::Checking | Self::Downloading | Self::Installing)
    }
}

/// Why a check or an install failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateProblem {
    /// The manifest could not be downloaded: no network, or no release is
    /// published there.
    Unreachable,
    /// The manifest has no signature by a key this build trusts.
    Signature,
    /// The manifest is not one this version reads.
    Malformed,
    /// The manifest is older than one seen before.
    Rollback,
    /// The release has no package for this installation.
    NoPackage,
    /// The package could not be downloaded.
    Download,
    /// The package is not the one the manifest names.
    Mismatch,
    /// A registration or a network switch, which a restart would undo, took
    /// too long; nothing was installed.
    Busy,
    /// The package manager failed; the service's log says how.
    Installer,
    /// The install ended but this is still the version running.
    NotInstalled,
}

impl fmt::Display for UpdateProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreachable => "the release manifest could not be downloaded",
            Self::Signature => "the release manifest is not signed by a key this build trusts",
            Self::Malformed => "the release manifest cannot be read by this version",
            Self::Rollback => "the release manifest is older than one seen before",
            Self::NoPackage => "the release has no package for this installation",
            Self::Download => "the package could not be downloaded",
            Self::Mismatch => "the package is not the one the signed manifest names",
            Self::Busy => "a registration or a network switch is under way; try again later",
            Self::Installer => "the package manager failed (see the service log)",
            Self::NotInstalled => "the install ended without changing the version running",
        })
    }
}
