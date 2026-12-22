//! What the desktop daemon and the mobile node share about saved networks
//! (design/networks.md): the API's view of the index, registering a
//! network aside while another one stays active, and checking a dormant
//! network that waits for approval.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use acequia_core::control::{Approval, AuthRejection, Registration};
use acequia_core::{CoordinatorEndpoint, Netmap, OrgPublicKey, TrustedOrgs};
use acequia_ipc::{NetworkInfo, NetworkState, Networks};
use acequia_session::{Credentials, Event, Session, SessionConfig, Stop};

use crate::state::Identity;
use crate::state::networks::{NetworkStore, SavedNetwork, Standing};

/// How often a dormant network waiting for approval is checked.
pub const PENDING_CHECK_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// Shortest time between two checks of one network.
pub const CHECK_MIN_INTERVAL: Duration = Duration::from_secs(60);

/// How long a registration aside, or a check, may take before it is
/// given up.
pub const ASIDE_WAIT: Duration = Duration::from_secs(30);

/// How long a registered session aside waits for the first netmap or the
/// approval state before it is closed without them.
const SETTLE_WAIT: Duration = Duration::from_secs(5);

/// Seconds since the Unix epoch now.
#[must_use]
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The API's view of the saved networks: each entry of `index` whose
/// identity is on disk, `active` among them.
#[must_use]
pub fn view(
    store: &NetworkStore,
    index: &[SavedNetwork],
    active: Option<acequia_core::OrgId>,
) -> Networks {
    let networks = index
        .iter()
        .filter_map(|saved| {
            let identity = store
                .network(saved.id)
                .identity()
                .inspect_err(|error| {
                    tracing::warn!(error = %crate::error_chain(error), "saved network without a readable identity");
                })
                .ok()
                .flatten()?;
            Some(info(saved, &identity, active == Some(saved.id)))
        })
        .collect();
    Networks { networks, active }
}

/// One saved network as the API shows it.
#[must_use]
pub fn info(saved: &SavedNetwork, identity: &Identity, active: bool) -> NetworkInfo {
    let state = match (active, saved.standing) {
        (_, Standing::Revoked) => NetworkState::Revoked,
        (true, _) => NetworkState::Active,
        (false, standing) => info_state(standing),
    };
    NetworkInfo {
        id: saved.id,
        label: saved.label.clone(),
        org_name: saved.org_name.clone(),
        domain: identity.domain.clone(),
        account: saved.account.clone(),
        device_name: identity.name.clone(),
        state,
        last_active: saved.last_active_at,
        attention: saved.standing == Standing::Approved,
        coordinator: identity.coordinator,
        added: saved.added_at,
        checked: saved.checked_at,
        revoked_at: saved.revoked_at,
    }
}

/// The API's state of a dormant network standing as `standing`.
#[must_use]
pub const fn info_state(standing: Standing) -> NetworkState {
    match standing {
        Standing::Ready => NetworkState::Dormant,
        Standing::Pending => NetworkState::Pending,
        Standing::Approved => NetworkState::Approved,
        Standing::NeedsLogin => NetworkState::NeedsLogin,
        Standing::Revoked => NetworkState::Revoked,
    }
}

/// The standing of a device the coordinator refused for `reason`.
#[must_use]
pub const fn refused(reason: AuthRejection) -> Standing {
    match reason {
        AuthRejection::Revoked
        | AuthRejection::NotApproved
        | AuthRejection::UnknownDevice
        | AuthRejection::KeyMismatch => Standing::Revoked,
    }
}

/// A network registered aside.
#[derive(Debug)]
pub struct Aside {
    /// What the coordinator registered.
    pub registration: Box<Registration>,
    /// It waits for an admin's approval.
    pub pending: bool,
    /// Its first netmap, when it arrived in time.
    pub netmap: Option<Arc<Netmap>>,
    /// The organization's coordinators as the session knew them when it
    /// ended (what the link named and what the coordinator listed), to keep
    /// with the network.
    pub coordinators: Vec<CoordinatorEndpoint>,
}

/// Why a registration aside or a check ended without an answer.
#[derive(Debug, thiserror::Error)]
pub enum AsideError {
    /// The session stopped for good (refused, pins, invite).
    #[error("the registration stopped")]
    Stopped(#[source] Stop),
    /// No answer in time (the coordinator is unreachable).
    #[error("the coordinator did not answer in time")]
    TimedOut,
}

/// Registers with `credentials` on a session of its own, waits for the
/// registration and then briefly for the first netmap or the approval
/// state, and closes it: the active network (if any) keeps its session.
///
/// # Errors
///
/// [`AsideError`].
pub async fn register_aside(
    config: SessionConfig,
    credentials: Credentials,
) -> Result<Aside, AsideError> {
    let (session, mut events) = Session::start(config, credentials, None);
    let outcome = tokio::time::timeout(ASIDE_WAIT, async {
        let mut registration = None;
        loop {
            let next = match &registration {
                Some(_) => tokio::time::timeout(SETTLE_WAIT, events.recv())
                    .await
                    .unwrap_or(None),
                None => events.recv().await,
            };
            let Some(event) = next else {
                return registration
                    .map(|registration| Aside {
                        registration,
                        pending: false,
                        netmap: None,
                        coordinators: Vec::new(),
                    })
                    .ok_or(AsideError::TimedOut);
            };
            match event {
                Event::Registered(found) => registration = Some(found),
                Event::Approval(Approval::Pending) => {
                    if let Some(registration) = registration.take() {
                        return Ok(Aside {
                            registration,
                            pending: true,
                            netmap: None,
                            coordinators: Vec::new(),
                        });
                    }
                }
                Event::Netmap { netmap, .. } => {
                    if let Some(registration) = registration.take() {
                        return Ok(Aside {
                            registration,
                            pending: false,
                            netmap: Some(netmap),
                            coordinators: Vec::new(),
                        });
                    }
                }
                Event::Stopped(stop) => return Err(AsideError::Stopped(stop)),
                _ => {}
            }
        }
    })
    .await
    .unwrap_or(Err(AsideError::TimedOut));
    let known = session.coordinators().borrow().clone();
    session.shutdown().await;
    outcome.map(|aside| Aside {
        coordinators: known,
        ..aside
    })
}

/// What a check of a dormant network found.
#[derive(Debug)]
pub enum Probe {
    /// Admitted, with its netmap when it arrived in time.
    Admitted(Option<Arc<Netmap>>),
    /// Still waiting for approval.
    Pending,
    /// Refused for good.
    Refused(AuthRejection),
}

/// Authenticates as the device of `identity` on a short session and
/// reports where it stands; an admitted device's first netmap comes back
/// so a switch to it starts from it. Never call it for the network whose
/// session runs: the coordinator keeps one session per key.
///
/// # Errors
///
/// [`AsideError`].
pub async fn probe(config: SessionConfig, identity: &Identity) -> Result<Probe, AsideError> {
    let credentials = Credentials::Device {
        device: identity.device,
        org_key: identity.org_key,
    };
    let (session, mut events) = Session::start(config, credentials, None);
    let outcome = tokio::time::timeout(ASIDE_WAIT, async {
        let mut connected = false;
        loop {
            let next = if connected {
                tokio::time::timeout(SETTLE_WAIT, events.recv())
                    .await
                    .unwrap_or(None)
            } else {
                events.recv().await
            };
            let Some(event) = next else {
                return if connected {
                    Ok(Probe::Admitted(None))
                } else {
                    Err(AsideError::TimedOut)
                };
            };
            match event {
                Event::Connected { .. } => connected = true,
                Event::Approval(Approval::Pending) => return Ok(Probe::Pending),
                Event::Netmap { netmap, .. } => return Ok(Probe::Admitted(Some(netmap))),
                Event::Stopped(Stop::Rejected(reason)) => return Ok(Probe::Refused(reason)),
                Event::Stopped(stop) => return Err(AsideError::Stopped(stop)),
                _ => {}
            }
        }
    })
    .await
    .unwrap_or(Err(AsideError::TimedOut));
    session.shutdown().await;
    outcome
}

/// Whether `netmap` (a held one, read back from disk) still verifies
/// against the organization key pinned at registration.
#[must_use]
pub fn verifies(netmap: &Netmap, org_key: OrgPublicKey) -> bool {
    let trusted: TrustedOrgs = [org_key].into_iter().collect();
    netmap.verify(&trusted).is_ok()
}
