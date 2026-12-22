//! Saved networks of the mock (page 09 of the Penpot file): the networks
//! of the boards, what each one looks like once active, and a switch that
//! tests can hold at a step.

use super::{MockBackend, World};
use crate::backend::types::{
    Ago, Connection, DeviceId, DeviceKind, Enrollment, NetworkHue, NetworkId, NetworkState,
    Networks, Peer, PeerPath, SavedNetwork, SwitchConfirm, SwitchOutcome, SwitchProgress,
    SwitchStep,
};
use crate::backend::{BackendError, BackendEvent, Reauthentication};

/// The most networks a device keeps (design/networks.md).
pub const LIMIT: u32 = 10;

/// Networks the boards show.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DemoNetwork {
    Trabajo,
    Cliente,
    Hogar,
    Estudio,
    Laboratorio,
    ViejoTrabajo,
    Hackathon,
    ViejoCliente,
    Taller,
    Club,
    Facultad,
    Consultora,
}

impl DemoNetwork {
    /// The ten of the limit boards (N20), least recently used first.
    pub const TEN: [Self; 10] = [
        Self::Trabajo,
        Self::Hackathon,
        Self::ViejoCliente,
        Self::Estudio,
        Self::Cliente,
        Self::Hogar,
        Self::Laboratorio,
        Self::Taller,
        Self::Club,
        Self::Facultad,
    ];

    /// The network as the switcher lists it.
    #[must_use]
    pub fn saved(self) -> SavedNetwork {
        let (label, org, domain, account, hue, state, used) = match self {
            Self::Trabajo => (
                "Trabajo",
                "Acme",
                "acme.example",
                "sergio",
                NetworkHue::Green,
                NetworkState::Dormant,
                3_600,
            ),
            Self::Cliente => (
                "Cliente",
                "Cliente SA",
                "cliente.example",
                "sergio.r",
                NetworkHue::Blue,
                NetworkState::Dormant,
                259_200,
            ),
            Self::Hogar => (
                "Hogar",
                "Hogar",
                "casa.sergio",
                "admin",
                NetworkHue::Orange,
                NetworkState::Dormant,
                86_400 * 5,
            ),
            Self::Estudio => (
                "Estudio",
                "Estudio",
                "estudio.example",
                "sergio",
                NetworkHue::Red,
                NetworkState::Pending,
                86_400 * 21,
            ),
            Self::Laboratorio => (
                "Laboratorio",
                "Laboratorio",
                "lab.example",
                "sergio",
                NetworkHue::Teal,
                NetworkState::NeedsLogin,
                86_400 * 9,
            ),
            Self::ViejoTrabajo => (
                "Viejo trabajo",
                "Viejo",
                "viejo.example",
                "sergio",
                NetworkHue::Green,
                NetworkState::Revoked,
                86_400 * 18,
            ),
            Self::Hackathon => (
                "Hackathon",
                "Hackathon",
                "hack.example",
                "sergio",
                NetworkHue::Teal,
                NetworkState::Dormant,
                86_400 * 150,
            ),
            Self::ViejoCliente => (
                "Viejo cliente",
                "Viejo cliente",
                "vcliente.example",
                "sergio.r",
                NetworkHue::Red,
                NetworkState::Dormant,
                86_400 * 60,
            ),
            Self::Taller => (
                "Taller",
                "Taller",
                "taller.example",
                "sergio",
                NetworkHue::Orange,
                NetworkState::Dormant,
                86_400 * 8,
            ),
            Self::Club => (
                "Club",
                "Club",
                "club.example",
                "sergio",
                NetworkHue::Blue,
                NetworkState::Dormant,
                86_400 * 6,
            ),
            Self::Facultad => (
                "Facultad",
                "Facultad",
                "facu.example",
                "sergio",
                NetworkHue::Green,
                NetworkState::Dormant,
                86_400 * 4,
            ),
            Self::Consultora => (
                "Consultora",
                "Consultora",
                "consultora.example",
                "sergio",
                NetworkHue::Blue,
                NetworkState::Dormant,
                86_400 * 2,
            ),
        };
        let pending = state == NetworkState::Pending;
        let relogin = state == NetworkState::NeedsLogin;
        let revoked = state == NetworkState::Revoked;
        SavedNetwork {
            id: NetworkId(domain.to_owned()),
            label: label.to_owned(),
            org_name: Some(org.to_owned()),
            domain: domain.to_owned(),
            account: Some(account.to_owned()),
            guest: matches!(self, Self::Cliente | Self::ViejoCliente),
            device: "laptop-sergio".to_owned(),
            state,
            hue: if revoked { NetworkHue::Green } else { hue },
            last_used: Some(Ago(used)),
            attention: false,
            coordinator: format!("coord.{domain}"),
            requested: pending.then_some(Ago(1_200)),
            checked: pending.then_some(Ago(120)),
            invite: pending.then(|| "aq-rs3bbeap".to_owned()),
            provider: relogin.then(|| "GitHub".to_owned()),
            expired: relogin.then_some(Ago(172_800)),
            revoked_on: revoked.then(|| "2 de diciembre".to_owned()),
            last_connected: revoked.then(|| "28 de noviembre".to_owned()),
            email: relogin.then(|| "sergio@lab.example".to_owned()),
        }
    }

    /// The board set: `list` saved, `active` in use.
    #[must_use]
    pub fn networks(list: &[Self], active: Option<Self>) -> Networks {
        let mut networks = Networks {
            list: list.iter().map(|n| n.saved()).collect(),
            active: active.map(|n| n.saved().id),
            limit: LIMIT,
        };
        mark_active(&mut networks);
        networks
    }
}

/// The active network reads as active, the others keep their state.
fn mark_active(networks: &mut Networks) {
    let active = networks.active.clone();
    for network in &mut networks.list {
        if Some(&network.id) == active.as_ref() {
            network.state = NetworkState::Active;
            network.last_used = Some(Ago(0));
        } else if network.state == NetworkState::Active {
            network.state = NetworkState::Dormant;
            network.last_used = Some(Ago(0));
        }
    }
}

/// What the Red tab of `domain` shows once it is active (N04, N17).
fn profile(world: &mut World, domain: &str) {
    let peer = |id: u32, name: &str, owner: &str, group: &str, path: PeerPath| Peer {
        id: DeviceId(id),
        name: name.into(),
        kind: if name.contains("laptop") {
            DeviceKind::Laptop
        } else {
            DeviceKind::Server
        },
        owner: owner.into(),
        groups: if group.is_empty() {
            Vec::new()
        } else {
            vec![group.into()]
        },
        this_device: id == 1,
        path,
    };
    let direct = |ms| PeerPath::Direct {
        latency_ms: Some(ms),
    };
    domain.clone_into(&mut world.status.org);
    world.status.connection = Connection::Connected;
    world.status.exit_node = None;
    match domain {
        "acme.example" => {
            if let Some((status, peers)) = world.home.clone() {
                world.status = status;
                world.peers = peers;
            }
        }
        "cliente.example" => {
            world.status.ipv6 = "fd3b:91aa::7c20".into();
            world.status.dns_blocked_day = Some(0);
            world.status.dns_active = false;
            world.status.admin = None;
            world.status.pending_approvals = 0;
            world.peers = vec![
                peer(1, "laptop-sergio", "Este dispositivo", "", direct(4)),
                peer(31, "ci-runner-2", "cliente", "plataforma", direct(18)),
                peer(
                    32,
                    "db-staging",
                    "cliente",
                    "datos",
                    PeerPath::Relay {
                        region: Some("sa-east".into()),
                        latency_ms: Some(63),
                    },
                ),
            ];
        }
        "casa.sergio" => {
            world.status.ipv6 = "fd61:0e2c::19a4".into();
            world.status.dns_blocked_day = Some(34);
            world.status.dns_active = true;
            world.status.admin = Some(crate::backend::types::AdminRoles {
                owner: true,
                network: true,
                people: true,
                auditor: false,
            });
            world.status.pending_approvals = 2;
            world.peers = vec![
                peer(1, "laptop-sergio", "Este dispositivo", "familia", direct(2)),
                peer(41, "nas-casa", "sergio", "familia", direct(1)),
                peer(
                    42,
                    "tablet-ana",
                    "ana",
                    "familia",
                    PeerPath::Offline {
                        since: Some(Ago(18_000)),
                    },
                ),
            ];
        }
        _ => {
            world.status.ipv6 = "fd12:3456::1".into();
            world.status.admin = None;
            world.status.pending_approvals = 0;
            world.peers = vec![peer(1, "laptop-sergio", "Este dispositivo", "", direct(3))];
        }
    }
}

impl World {
    /// Seeds the saved networks of the scenario: the switcher of N02.
    pub(super) fn seed_networks(&mut self) {
        self.home = Some((self.status.clone(), self.peers.clone()));
        self.networks = if self.status.enrollment == Enrollment::None {
            Networks {
                limit: LIMIT,
                ..Networks::default()
            }
        } else {
            DemoNetwork::networks(
                &[
                    DemoNetwork::Trabajo,
                    DemoNetwork::Cliente,
                    DemoNetwork::Hogar,
                ],
                Some(DemoNetwork::Trabajo),
            )
        };
    }

    /// The first network joined: saved and active.
    pub(super) fn first_network(&mut self, label: &str, domain: &str) {
        let mut network = DemoNetwork::Trabajo.saved();
        network.id = NetworkId(domain.to_owned());
        label.clone_into(&mut network.label);
        domain.clone_into(&mut network.domain);
        network.coordinator = format!("coord.{domain}");
        network.hue = NetworkHue::from_seed(domain);
        network.device.clone_from(&self.status.device);
        self.networks.list.retain(|n| n.domain != domain);
        self.networks.list.push(network);
        self.networks.active = Some(NetworkId(domain.to_owned()));
        mark_active(&mut self.networks);
    }

    /// Makes `to` active and shows its Red tab.
    fn activate(&mut self, to: &NetworkId) {
        if self.status.org == "acme.example" {
            self.home = Some((self.status.clone(), self.peers.clone()));
        }
        self.networks.active = Some(to.clone());
        mark_active(&mut self.networks);
        if let Some(network) = self.networks.get(to).cloned() {
            profile(self, &network.domain);
            self.status.device.clone_from(&network.device);
            if let Some(n) = self.networks.list.iter_mut().find(|n| &n.id == to) {
                n.attention = false;
            }
        }
    }
}

/// Why a switch to a network in `state` is refused.
fn refusal(state: NetworkState) -> BackendError {
    BackendError::Refused(
        match state {
            NetworkState::Pending => "Esa red todavía no aprobó este equipo.",
            NetworkState::Revoked => "Esa red dio de baja este equipo.",
            NetworkState::Active
            | NetworkState::Dormant
            | NetworkState::Approved
            | NetworkState::NeedsLogin => "No se pudo cambiar de red.",
        }
        .into(),
    )
}

impl MockBackend {
    fn emit_networks(&self) {
        let (networks, switch) = {
            let world = self.world.borrow();
            (world.networks.clone(), world.switch.clone())
        };
        self.emit(&BackendEvent::Networks(networks));
        self.emit(&BackendEvent::Switch(switch));
    }

    /// Runs a switch to `to`: held at "Verificando" with
    /// [`MockWorld::hold_switches`](super::MockWorld::hold_switches),
    /// unreachable for networks marked so, else done at once.
    pub(super) fn begin_switch(&self, to: &NetworkId) {
        let (finished, from) = {
            let mut world = self.world.borrow_mut();
            let from = world
                .switch
                .as_ref()
                .map_or_else(|| world.networks.active.clone(), |s| s.from.clone());
            world.switch = Some(SwitchProgress {
                from: from.clone(),
                to: to.clone(),
                step: SwitchStep::Leaving,
            });
            // A device that expired there comes up without access: its
            // person proves it over that network's session.
            let expired = world
                .networks
                .get(to)
                .is_some_and(|network| network.state == NetworkState::NeedsLogin);
            world.activate(to);
            world.status.reauthentication = Reauthentication {
                due: None,
                expired,
                sign_in: expired,
            };
            let step = if world.unreachable.contains(to) {
                world.status.connection = Connection::Disconnected;
                Some(SwitchStep::Unreachable { next_attempt: 24 })
            } else if world.hold_switch {
                world.status.connection = Connection::Connecting { peers: 0 };
                Some(SwitchStep::Verifying)
            } else {
                None
            };
            if let Some(step) = step {
                if let Some(switch) = world.switch.as_mut() {
                    switch.step = step;
                }
                (false, from)
            } else {
                world.switch = None;
                (true, from)
            }
        };
        self.after_change();
        self.emit_networks();
        if finished {
            self.emit(&BackendEvent::Switched {
                from,
                to: Some(to.clone()),
            });
        }
    }

    /// Ends a held switch: the target is up.
    pub fn finish_switch(&self) {
        let ended = {
            let mut world = self.world.borrow_mut();
            let ended = world.switch.take();
            if let Some(switch) = &ended {
                world.unreachable.retain(|id| id != &switch.to);
                let to = switch.to.clone();
                world.activate(&to);
            }
            ended
        };
        self.after_change();
        self.emit_networks();
        if let Some(switch) = ended {
            self.emit(&BackendEvent::Switched {
                from: switch.from,
                to: Some(switch.to),
            });
        }
    }

    /// A network waiting for approval is approved (badge in the switcher).
    pub fn approve_network(&self, id: &NetworkId) {
        {
            let mut world = self.world.borrow_mut();
            if let Some(n) = world.networks.list.iter_mut().find(|n| &n.id == id) {
                n.state = NetworkState::Approved;
                n.attention = true;
            }
        }
        self.emit_networks();
    }

    pub(super) fn switch_to(&self, id: &NetworkId, confirmed: bool) -> SwitchResult {
        let world = self.world.borrow();
        let Some(target) = world.networks.get(id) else {
            return Err(BackendError::Refused("Esa red ya no está guardada.".into()));
        };
        if !target.state.ready() && target.state != NetworkState::NeedsLogin {
            return Err(refusal(target.state));
        }
        if world.networks.active.as_ref() == Some(id) && world.switch.is_none() {
            return Ok(SwitchOutcome::Started);
        }
        let exit = world.status.exit_node.as_ref().map(|e| e.name.clone());
        if !confirmed && exit.is_some() {
            return Ok(SwitchOutcome::Confirm(SwitchConfirm {
                exit_node: exit,
                kill_switch_blocks: world.kill_switch,
            }));
        }
        drop(world);
        self.begin_switch(id);
        Ok(SwitchOutcome::Started)
    }

    pub(super) fn cancel(&self) -> Result<(), BackendError> {
        let from = self
            .world
            .borrow()
            .switch
            .as_ref()
            .and_then(|s| s.from.clone());
        let Some(from) = from else {
            return Err(BackendError::Refused(
                "No hay un cambio de red en curso.".into(),
            ));
        };
        // Back to a network that just worked: it is up at once.
        {
            let mut world = self.world.borrow_mut();
            if let Some(switch) = world.switch.as_mut() {
                switch.to = from;
            }
        }
        self.finish_switch();
        Ok(())
    }

    pub(super) fn rename(&self, id: &NetworkId, label: &str) -> Result<(), BackendError> {
        let label = label.trim();
        if label.is_empty() || label.chars().count() > 32 {
            return Err(BackendError::Refused(
                "El nombre tiene que tener de 1 a 32 caracteres.".into(),
            ));
        }
        {
            let mut world = self.world.borrow_mut();
            let network = world
                .networks
                .list
                .iter_mut()
                .find(|n| &n.id == id)
                .ok_or_else(|| BackendError::Refused("Esa red ya no está guardada.".into()))?;
            label.clone_into(&mut network.label);
        }
        self.emit_networks();
        Ok(())
    }

    pub(super) fn remove(&self, id: &NetworkId, leave: bool) -> Result<(), BackendError> {
        let was_active = {
            let mut world = self.world.borrow_mut();
            if world.networks.get(id).is_none() {
                return Err(BackendError::Refused("Esa red ya no está guardada.".into()));
            }
            world.left.push((id.clone(), leave));
            world.networks.list.retain(|n| &n.id != id);
            let was_active = world.networks.active.as_ref() == Some(id);
            if was_active {
                world.networks.active = None;
                world.switch = None;
                world.status.connection = Connection::Disconnected;
                world.status.org = String::new();
                world.peers.truncate(1);
                if world.networks.list.is_empty() {
                    world.status.enrollment = Enrollment::None;
                }
            }
            was_active
        };
        self.after_change();
        self.emit_networks();
        if was_active {
            self.emit(&BackendEvent::Switched {
                from: Some(id.clone()),
                to: None,
            });
        }
        Ok(())
    }

    pub(super) fn check(&self, id: &NetworkId) -> Result<(), BackendError> {
        let approve = {
            let mut world = self.world.borrow_mut();
            let approves = world.approves_on_check;
            let network = world
                .networks
                .list
                .iter_mut()
                .find(|n| &n.id == id)
                .ok_or_else(|| BackendError::Refused("Esa red ya no está guardada.".into()))?;
            network.checked = Some(Ago(0));
            approves && network.state == NetworkState::Pending
        };
        if approve {
            self.approve_network(id);
        } else {
            self.emit_networks();
        }
        Ok(())
    }

    /// Saves the network an invite joined while another one is active.
    pub(super) fn add_network(
        &self,
        label: &str,
        domain: &str,
        device: &str,
        activate: bool,
    ) -> Result<Enrollment, BackendError> {
        let (id, pending) = {
            let mut world = self.world.borrow_mut();
            let pending = world.join_pending;
            let id = NetworkId(domain.to_owned());
            let saved = u32::try_from(world.networks.list.len()).unwrap_or(u32::MAX);
            if saved >= world.networks.limit {
                return Err(BackendError::Join(
                    crate::backend::types::JoinProblem::TooManyNetworks {
                        saved,
                        limit: world.networks.limit,
                    },
                ));
            }
            let mut network = DemoNetwork::Cliente.saved();
            network.id = id.clone();
            label.clone_into(&mut network.label);
            network.org_name = Some(label.to_owned());
            domain.clone_into(&mut network.domain);
            network.coordinator = format!("coord.{domain}");
            network.hue = NetworkHue::from_seed(domain);
            if !device.trim().is_empty() {
                device.trim().clone_into(&mut network.device);
            }
            network.state = if pending {
                NetworkState::Pending
            } else {
                NetworkState::Dormant
            };
            network.last_used = None;
            network.requested = pending.then_some(Ago(0));
            world.networks.list.push(network);
            (id, pending)
        };
        self.emit_networks();
        if activate && !pending {
            self.begin_switch(&id);
        }
        Ok(Enrollment::Enrolled)
    }
}

/// What [`MockBackend::switch_to`] answers.
pub(super) type SwitchResult = Result<SwitchOutcome, BackendError>;
