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
                    coordinator: n.coordinator.to_string(),
                    requested: (n.state == acequia_ipc::NetworkState::Pending)
                        .then(|| Ago(now.saturating_sub(n.added))),
                    checked: n.checked.map(|at| Ago(now.saturating_sub(at))),
                    invite: None,
                    provider: None,
                    expired: None,
                    revoked_on: n.revoked_at.map(date),
                    last_connected: n.revoked_at.and(n.last_active).map(date),
                }
            })
            .collect(),
        active: list.active.map(id),
        limit: u32::try_from(acequia_ipc::MAX_NETWORKS).unwrap_or(u32::MAX),
    }
}

/// A day as the boards write it ("2 de diciembre"), UTC.
fn date(unix_secs: u64) -> String {
    const MONTHS: [&str; 12] = [
        "enero",
        "febrero",
        "marzo",
        "abril",
        "mayo",
        "junio",
        "julio",
        "agosto",
        "septiembre",
        "octubre",
        "noviembre",
        "diciembre",
    ];
    let day = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let month = MONTHS
        .get(usize::try_from(m - 1).unwrap_or(0))
        .copied()
        .unwrap_or("");
    format!("{d} de {month}")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_read_as_the_boards_write_them() {
        // 2026-12-02 00:00 UTC.
        assert_eq!(date(1_796_169_600), "2 de diciembre");
        assert_eq!(date(0), "1 de enero");
    }
}
