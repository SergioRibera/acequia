//! Saved networks over IPC: the service's list, switch steps and the
//! requests that change them (design/networks.md section 5).

use std::time::{SystemTime, UNIX_EPOCH};

use acequia_core::OrgId;
use acequia_ipc::{NetworkLabel, Reply, Request};

use super::{IpcBackend, unexpected};
use crate::backend::types::{
    Ago, NetworkHue, NetworkId, NetworkState, Networks, SavedNetwork, SwitchConfirm, SwitchOutcome,
    SwitchProgress, SwitchStep,
};
use crate::backend::{BackendError, Pending};

pub(super) fn id(org: OrgId) -> NetworkId {
    NetworkId(org.to_string())
}

fn org(id: &NetworkId) -> Result<OrgId, BackendError> {
    id.0.parse()
        .map_err(|_| BackendError::Refused("Esa red ya no está guardada.".into()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

const fn state(state: acequia_ipc::NetworkState) -> NetworkState {
    match state {
        acequia_ipc::NetworkState::Active => NetworkState::Active,
        acequia_ipc::NetworkState::Dormant => NetworkState::Dormant,
        acequia_ipc::NetworkState::Pending => NetworkState::Pending,
        acequia_ipc::NetworkState::Approved => NetworkState::Approved,
        acequia_ipc::NetworkState::NeedsLogin => NetworkState::NeedsLogin,
        acequia_ipc::NetworkState::Revoked => NetworkState::Revoked,
    }
}

/// The service's list as the screens show it. `account` names the owner of
/// the active network when the service does not know it.
pub(super) fn networks(list: &acequia_ipc::Networks, account: Option<&str>) -> Networks {
    let now = now();
    Networks {
        list: list
            .networks
            .iter()
            .map(|n| {
                let active = list.active == Some(n.id);
                SavedNetwork {
                    id: id(n.id),
                    label: n.label.to_string(),
                    org_name: n.org_name.as_ref().map(ToString::to_string),
                    domain: n.domain.to_string(),
                    account: n
                        .account
                        .clone()
                        .or_else(|| active.then(|| account.map(str::to_owned)).flatten()),
                    guest: false,
                    email: None,
                    device: n.device_name.to_string(),
                    state: state(n.state),
                    hue: NetworkHue::from_seed(&n.id.to_string()),
                    last_used: n.last_active.map(|at| Ago(now.saturating_sub(at))),
                    attention: n.attention,
                    coordinator: String::new(),
                    requested: None,
                    checked: None,
                    invite: None,
                    provider: None,
                    expired: None,
                    revoked_on: None,
                    last_connected: None,
                }
            })
            .collect(),
        active: list.active.map(id),
        limit: u32::try_from(acequia_ipc::MAX_NETWORKS).unwrap_or(u32::MAX),
    }
}

pub(super) fn progress(progress: acequia_ipc::SwitchProgress) -> SwitchProgress {
    SwitchProgress {
        from: progress.from.map(id),
        to: id(progress.to),
        step: match progress.step {
            acequia_ipc::SwitchStep::Leaving => SwitchStep::Leaving,
            acequia_ipc::SwitchStep::Verifying => SwitchStep::Verifying,
            acequia_ipc::SwitchStep::Applying => SwitchStep::Applying,
            acequia_ipc::SwitchStep::Up => SwitchStep::Up,
            acequia_ipc::SwitchStep::Unreachable { next_attempt } => {
                SwitchStep::Unreachable { next_attempt }
            }
        },
    }
}

/// A refusal of a network request, worded for the screens.
pub(super) fn refusal(error: acequia_ipc::NetworkError) -> BackendError {
    BackendError::Refused(
        match error {
            acequia_ipc::NetworkError::Unknown => "Esa red ya no está guardada.",
            acequia_ipc::NetworkError::Pending => "Esa red todavía no aprobó este equipo.",
            acequia_ipc::NetworkError::NeedsLogin => "Iniciá sesión en esa red antes de cambiar.",
            acequia_ipc::NetworkError::Revoked => "Esa red dio de baja este equipo.",
            acequia_ipc::NetworkError::TooSoon => "Ya se consultó hace menos de un minuto.",
        }
        .into(),
    )
}

impl IpcBackend {
    pub(super) fn list_networks(&self) -> Pending<Networks> {
        let call = self.call(Request::Networks);
        let ctx = std::sync::Arc::clone(&self.ctx);
        Box::pin(async move {
            let Reply::Networks(list) = call.await? else {
                return Err(unexpected());
            };
            ctx.set_saved(list.networks.len());
            let owner = ctx.account().me.as_ref().map(|me| me.name.clone());
            Ok(networks(&list, owner.as_deref()))
        })
    }

    pub(super) fn switch_to(&self, target: &NetworkId, confirmed: bool) -> Pending<SwitchOutcome> {
        let org = match org(target) {
            Ok(org) => org,
            Err(error) => return Box::pin(async move { Err(error) }),
        };
        let call = self.call(Request::SwitchNetwork { id: org, confirmed });
        Box::pin(async move {
            match call.await? {
                Reply::Switching => Ok(SwitchOutcome::Started),
                Reply::NeedsConfirmation(why) => Ok(SwitchOutcome::Confirm(SwitchConfirm {
                    exit_node: why.exit_node.as_ref().map(ToString::to_string),
                    kill_switch_blocks: why.kill_switch_blocks,
                })),
                _ => Err(unexpected()),
            }
        })
    }

    pub(super) fn rename(&self, target: &NetworkId, label: &str) -> Pending<()> {
        let request = org(target).and_then(|id| {
            NetworkLabel::try_from(label)
                .map(|label| Request::RenameNetwork { id, label })
                .map_err(|_| {
                    BackendError::Refused("El nombre tiene que tener de 1 a 32 caracteres.".into())
                })
        });
        match request {
            Ok(request) => self.done(request),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }

    pub(super) fn network_request(
        &self,
        target: &NetworkId,
        request: impl FnOnce(OrgId) -> Request,
    ) -> Pending<()> {
        match org(target) {
            Ok(id) => self.done(request(id)),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }
}
