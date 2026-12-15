//! The read side of the daemon: what IPC reads are answered from, without
//! going through the daemon task, and the events subscribers receive.
//!
//! The daemon task is the only writer; every update is a short critical
//! section. Packet and DNS counters are read live from the engine and the
//! resolver.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use acequia_core::control::admin::Notice;
use acequia_core::{AliasTable, DeviceId, Netmap, OrgDomain, OrgPrefix, OutboundMode};
use acequia_dns::Resolver;
use acequia_ipc::{
    Access, BlocklistStatus, DnsStats, DnsStatus, Event, ExitNodeInfo, ExitStatus, LoginState,
    NetmapInfo, PeerInfo, PeerPage, PostureState, Preferences, SelfDevice, SessionState, Status,
    SystemDns, Topics, Traffic, TunnelState, codec,
};
use istmo_plugins::{EventPublisher, UserId};
use tokio::sync::watch;

use crate::engine::Engine;
use crate::ipc::Caller;
use crate::logs::LogRing;

/// What changes rarely, replaced field by field by the daemon task.
#[derive(Debug, Clone)]
pub(crate) struct Core {
    pub(crate) login: LoginState,
    pub(crate) want_up: bool,
    pub(crate) session: SessionState,
    pub(crate) tunnel: TunnelState,
    pub(crate) preferences: Preferences,
    pub(crate) operator: Option<String>,
    pub(crate) last_error: Option<String>,
    pub(crate) dns: DnsCore,
    pub(crate) exit: ExitStatus,
}

/// DNS state the daemon task maintains.
#[derive(Debug, Clone)]
pub(crate) struct DnsCore {
    pub(crate) stub: Option<SocketAddr>,
    pub(crate) system: SystemDns,
    pub(crate) domain: Option<OrgDomain>,
    pub(crate) names: u32,
    pub(crate) upstreams: Vec<SocketAddr>,
    pub(crate) blocklists: Vec<BlocklistStatus>,
}

/// Peers of the effective view (netmap and on-demand pairs), sorted by
/// name.
#[derive(Debug, Default)]
struct PeerList {
    version: u64,
    rules: u32,
    on_demand: u32,
    outbound: OutboundMode,
    peers: Vec<PeerInfo>,
    /// The exit nodes the node may use.
    exits: Vec<DeviceId>,
}

/// State shared between the daemon task and the IPC handlers.
#[derive(Debug)]
pub(crate) struct Shared {
    core: RwLock<Core>,
    peers: RwLock<Arc<PeerList>>,
    online: RwLock<HashSet<DeviceId>>,
    engine: RwLock<Option<Arc<Engine>>>,
    operator: RwLock<Option<UserId>>,
    posture: RwLock<PostureState>,
    resolver: Arc<Resolver>,
    logs: Arc<LogRing>,
    publisher: OnceLock<EventPublisher>,
    status_line: watch::Sender<String>,
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    pub(crate) fn new(
        core: Core,
        operator: Option<UserId>,
        resolver: Arc<Resolver>,
        logs: Arc<LogRing>,
    ) -> Self {
        let line = status_line(&core, 0);
        Self {
            core: RwLock::new(core),
            peers: RwLock::default(),
            online: RwLock::default(),
            engine: RwLock::new(None),
            operator: RwLock::new(operator),
            posture: RwLock::default(),
            resolver,
            logs,
            publisher: OnceLock::new(),
            status_line: watch::channel(line).0,
        }
    }

    /// Changes the core state.
    pub(crate) fn update(&self, change: impl FnOnce(&mut Core)) {
        change(&mut write(&self.core));
    }

    pub(crate) fn set_publisher(&self, publisher: EventPublisher) {
        if self.publisher.set(publisher).is_err() {
            tracing::warn!("event publisher set twice; keeping the first");
        }
    }

    pub(crate) fn set_engine(&self, engine: Option<Arc<Engine>>) {
        *write(&self.engine) = engine;
    }

    pub(crate) fn set_operator(&self, operator: Option<UserId>) {
        *write(&self.operator) = operator;
    }

    /// The operator account, resolved.
    pub(crate) fn operator(&self) -> Option<UserId> {
        read(&self.operator).clone()
    }

    /// Posture reporting now.
    pub(crate) fn posture(&self) -> PostureState {
        read(&self.posture).clone()
    }

    /// Changes the posture state and tells posture subscribers when it
    /// changed.
    pub(crate) fn update_posture(&self, change: impl FnOnce(&mut PostureState)) {
        let state = {
            let mut posture = write(&self.posture);
            let before = posture.clone();
            change(&mut posture);
            if *posture == before {
                return;
            }
            posture.clone()
        };
        self.publish_account(&Event::Posture(Box::new(state)), |topics| topics.posture);
    }

    /// Hands a coordinator notice to the subscribers allowed to read it.
    pub(crate) fn publish_notice(&self, notice: Notice) {
        self.publish_account(&Event::Notice(Box::new(notice)), |topics| topics.notices);
    }

    pub(crate) fn logs(&self) -> &LogRing {
        &self.logs
    }

    pub(crate) fn status_line(&self) -> watch::Receiver<String> {
        self.status_line.subscribe()
    }

    /// Rebuilds the peer list from the effective view `netmap` (and the
    /// self device's alias); `on_demand` tells which peers come from an
    /// on-demand pair.
    pub(crate) fn set_netmap(
        &self,
        netmap: &Netmap,
        aliases: &AliasTable,
        domain: &OrgDomain,
        on_demand: impl Fn(DeviceId) -> bool,
    ) {
        let mut peers: Vec<PeerInfo> = netmap
            .peers
            .iter()
            .map(|(&id, peer)| {
                let name = peer.record.unverified().name.clone();
                let fqdn = (id.org() == netmap.node.org()).then(|| format!("{name}.{domain}"));
                PeerInfo {
                    id,
                    name,
                    fqdn,
                    ipv6: OrgPrefix::device_address(id),
                    ipv4: aliases.get(id),
                    online: false,
                    on_demand: on_demand(id),
                }
            })
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
        let online: HashSet<DeviceId> = netmap
            .peers
            .iter()
            .filter(|(_, peer)| !peer.endpoints.is_empty())
            .map(|(&id, _)| id)
            .collect();
        {
            // Keep peers already known online across netmap versions.
            let mut known = write(&self.online);
            known.retain(|id| netmap.peers.contains_key(id));
            known.extend(online);
        }
        let on_demand = peers.iter().filter(|peer| peer.on_demand).count();
        *write(&self.peers) = Arc::new(PeerList {
            version: netmap.version.0,
            rules: u32::try_from(netmap.rules.len()).unwrap_or(u32::MAX),
            on_demand: u32::try_from(on_demand).unwrap_or(u32::MAX),
            outbound: netmap.outbound,
            peers,
            exits: netmap.access.exits.iter().copied().collect(),
        });
        let own = aliases.get(netmap.node);
        self.update(|core| {
            if let LoginState::LoggedIn(device) = &mut core.login {
                device.ipv4 = own;
            }
        });
    }

    /// Forgets the netmap (logout).
    pub(crate) fn clear_netmap(&self) {
        *write(&self.peers) = Arc::default();
        write(&self.online).clear();
    }

    /// Records whether `peer` is online; `true` when that changed.
    pub(crate) fn set_online(&self, peer: DeviceId, online: bool) -> bool {
        let mut known = write(&self.online);
        if online {
            known.insert(peer)
        } else {
            known.remove(&peer)
        }
    }

    fn netmap_info(&self) -> Option<NetmapInfo> {
        let list = Arc::clone(&read(&self.peers));
        if list.version == 0 && list.peers.is_empty() {
            return None;
        }
        Some(NetmapInfo {
            version: list.version,
            peers: u32::try_from(list.peers.len()).unwrap_or(u32::MAX),
            on_demand: list.on_demand,
            online: u32::try_from(read(&self.online).len()).unwrap_or(u32::MAX),
            rules: list.rules,
            outbound: list.outbound,
        })
    }

    /// The node's state now.
    pub(crate) fn status(&self) -> Status {
        let core = read(&self.core).clone();
        let traffic = read(&self.engine)
            .as_ref()
            .map(|engine| {
                let stats = engine.stats();
                Traffic {
                    sent: stats.sent,
                    received: stats.received,
                    unroutable: stats.unroutable,
                    filtered: stats.filtered,
                    rejected: stats.rejected,
                    malformed: stats.malformed,
                    held_dropped: stats.held_dropped,
                    forwarded: stats.forwarded,
                    exit_refused: stats.exit_refused,
                }
            })
            .unwrap_or_default();
        Status {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            login: core.login,
            want_up: core.want_up,
            session: core.session,
            tunnel: core.tunnel,
            netmap: self.netmap_info(),
            traffic,
            preferences: core.preferences,
            operator: core.operator,
            last_error: core.last_error,
            exit: core.exit,
        }
    }

    /// The exit nodes the node may use, sorted by name.
    pub(crate) fn exit_nodes(&self) -> Vec<ExitNodeInfo> {
        let list = Arc::clone(&read(&self.peers));
        let online = read(&self.online);
        let selected = read(&self.core).preferences.exit_node;
        list.peers
            .iter()
            .filter(|peer| list.exits.contains(&peer.id))
            .map(|peer| ExitNodeInfo {
                id: peer.id,
                name: peer.name.clone(),
                online: online.contains(&peer.id),
                selected: selected == Some(peer.id),
            })
            .collect()
    }

    /// Whether the netmap lists `exit` among the exit nodes the node may
    /// use.
    pub(crate) fn may_use_exit(&self, exit: DeviceId) -> bool {
        read(&self.peers).exits.contains(&exit)
    }

    /// A page of peers.
    pub(crate) fn peers(&self, offset: u32, limit: u32) -> PeerPage {
        let list = Arc::clone(&read(&self.peers));
        let online = read(&self.online);
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let count = usize::try_from(limit).unwrap_or(usize::MAX);
        let peers = list
            .peers
            .iter()
            .skip(start)
            .take(count)
            .map(|peer| PeerInfo {
                online: online.contains(&peer.id),
                ..peer.clone()
            })
            .collect();
        PeerPage {
            netmap_version: list.version,
            total: u32::try_from(list.peers.len()).unwrap_or(u32::MAX),
            offset,
            peers,
        }
    }

    /// DNS state now.
    pub(crate) fn dns(&self) -> DnsStatus {
        let dns = read(&self.core).dns.clone();
        let stats = self.resolver.stats();
        DnsStatus {
            stub: dns.stub,
            system: dns.system,
            domain: dns.domain,
            names: dns.names,
            upstreams: dns.upstreams,
            blocklists: dns.blocklists,
            stats: DnsStats {
                queries: stats.queries,
                mesh: stats.mesh,
                blocked: stats.blocked,
                cache_hits: stats.cache_hits,
                forwarded: stats.forwarded,
                upstream_failures: stats.upstream_failures,
            },
        }
    }

    /// The events a new subscriber to `topics` starts from.
    pub(crate) fn snapshot(&self, topics: Topics) -> Vec<Event> {
        let mut events = Vec::new();
        if topics.state {
            events.push(Event::State(Box::new(self.status())));
        }
        if topics.peers {
            events.push(self.peers_event());
        }
        if topics.posture {
            events.push(Event::Posture(Box::new(self.posture())));
        }
        events
    }

    fn peers_event(&self) -> Event {
        let info = self.netmap_info();
        Event::Peers {
            netmap_version: info.map_or(0, |i| i.version),
            total: info.map_or(0, |i| i.peers),
            online: info.map_or(0, |i| i.online),
        }
    }

    /// Tells state subscribers (and the service manager's status line).
    pub(crate) fn publish_state(&self) {
        let status = self.status();
        let line = status_line(&read(&self.core), status.netmap.map_or(0, |n| n.peers));
        self.status_line.send_if_modified(|current| {
            let changed = *current != line;
            if changed {
                current.clone_from(&line);
            }
            changed
        });
        self.publish(&Event::State(Box::new(status)), |topics| topics.state);
    }

    /// Tells peer subscribers.
    pub(crate) fn publish_peers(&self) {
        self.publish(&self.peers_event(), |topics| topics.peers);
    }

    fn publish(&self, event: &Event, wants: fn(Topics) -> bool) {
        self.publish_filtered(event, wants, |_| true);
    }

    /// Publishes to the subscribers that asked for the topic and are, at
    /// this moment, allowed [`Access::Account`]: the operator may have
    /// changed since they subscribed.
    fn publish_account(&self, event: &Event, wants: fn(Topics) -> bool) {
        let operator = self.operator();
        self.publish_filtered(event, wants, |caller| {
            caller.may(Access::Account, operator.as_ref())
        });
    }

    fn publish_filtered(
        &self,
        event: &Event,
        wants: fn(Topics) -> bool,
        allowed: impl Fn(&Caller) -> bool,
    ) {
        let Some(publisher) = self.publisher.get() else {
            return;
        };
        if publisher.subscribers() == 0 {
            return;
        }
        let bytes = match codec::encode(event) {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::error!(%error, "cannot encode an IPC event");
                return;
            }
        };
        if let Err(error) = publisher.publish_to(&bytes, |subscriber| {
            crate::ipc::topics(subscriber.topics()).is_some_and(wants)
                && allowed(&Caller::from(subscriber.peer()))
        }) {
            tracing::debug!(%error, "IPC event not published");
        }
    }
}

/// One line for the service manager (`systemctl status`).
fn status_line(core: &Core, peers: u32) -> String {
    match (&core.login, &core.session, &core.tunnel) {
        (LoginState::LoggedOut, ..) => "logged out".to_owned(),
        (LoginState::Registering, ..) => "registering".to_owned(),
        (LoginState::LoggedIn(_), _, _) if !core.want_up => "down".to_owned(),
        (LoginState::LoggedIn(_), session, TunnelState::Up { interface }) => {
            let session = match session {
                SessionState::Connected => "connected",
                SessionState::Stopped { .. } => "stopped",
                SessionState::Idle
                | SessionState::Connecting
                | SessionState::Disconnected { .. } => "connecting",
            };
            format!("{session}, {peers} peers on {interface}")
        }
        (LoginState::LoggedIn(_), _, TunnelState::Failed { .. }) => "tunnel failed".to_owned(),
        (LoginState::LoggedIn(_), _, TunnelState::Down) => "connecting".to_owned(),
    }
}

/// The self device as the API shows it.
pub(crate) fn self_device(identity: &crate::state::Identity) -> SelfDevice {
    SelfDevice {
        id: identity.device,
        name: identity.name.clone(),
        domain: identity.domain.clone(),
        ipv6: OrgPrefix::device_address(identity.device),
        ipv4: None,
        coordinator: identity.coordinator,
    }
}
