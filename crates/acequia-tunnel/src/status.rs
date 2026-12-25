//! The read side of a node's driver: what the API of `acequia-ipc` is
//! answered from without going through the driver's task, and the events
//! its subscribers receive.
//!
//! The desktop daemon answers over the service's IPC endpoint and the
//! mobile tunnel node answers the app's messages; both drivers are the
//! only writer of their [`Shared`], every update is a short critical
//! section, and packet and DNS counters are read live from the engine and
//! the resolver. Who receives an event is the host's business
//! ([`EventSink`]).

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use acequia_core::control::admin::Notice;
use acequia_core::control::{DnsFilterLock, DnsLists, DnsRules, Reauthentication, Suspension};
use acequia_core::{AliasTable, DeviceId, Netmap, OrgDomain, OrgId, OrgPrefix, OutboundMode};
use acequia_dns::Resolver;
use acequia_ipc::updates::UpdateStatus;
use acequia_ipc::{
    BlocklistStatus, DnsStats, DnsStatus, Event, ExitNodeInfo, ExitStatus, IpcError, JoinError,
    LockedAction, LoginState, NetmapInfo, Networks, PeerInfo, PeerPage, Pong, PostureState,
    Preferences, SelfDevice, SessionState, Status, SwitchProgress, SystemDns, Topics, Traffic,
    TunnelState,
};
use acequia_ipc::{Dials, Drops, PathCounts, PeerPath, TunnelMetrics};
use tokio::sync::watch;

use crate::block_notices::BlockNotices;
use crate::dataplane::{PacketIo, PathInfo, PeerPaths};
use crate::engine::Engine;
use crate::logs::LogRing;

mod diagnostics;

pub use self::diagnostics::HostReport;

/// What the read model asks the running tunnel: how packets reach each
/// peer, and an echo to one of them.
pub trait TunnelProbe: Send + Sync + fmt::Debug {
    /// The path to `peer` now.
    fn path(&self, peer: DeviceId) -> PathInfo;

    /// Sends one echo to `peer` and waits up to
    /// [`acequia_ipc::PING_WAIT`] for its reply.
    fn ping(&self, peer: DeviceId) -> Pin<Box<dyn Future<Output = Pong> + Send + '_>>;

    /// The engine's and the data plane's counters, the paths left to
    /// [`Shared::metrics`].
    fn metrics(&self) -> TunnelMetrics;
}

/// The [`TunnelProbe`] of a running engine and its data plane.
pub struct Running<P> {
    engine: Arc<Engine>,
    io: Arc<P>,
}

impl<P> fmt::Debug for Running<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Running").finish_non_exhaustive()
    }
}

impl<P: PacketIo + PeerPaths + 'static> Running<P> {
    /// The probe of `engine` sending through `io`.
    #[must_use]
    pub fn probe(engine: &Arc<Engine>, io: &Arc<P>) -> Arc<dyn TunnelProbe> {
        Arc::new(Self {
            engine: Arc::clone(engine),
            io: Arc::clone(io),
        })
    }
}

impl<P: PacketIo + PeerPaths + 'static> TunnelProbe for Running<P> {
    fn path(&self, peer: DeviceId) -> PathInfo {
        self.io.path(peer)
    }

    fn ping(&self, peer: DeviceId) -> Pin<Box<dyn Future<Output = Pong> + Send + '_>> {
        Box::pin(async move {
            let rtt = match self
                .engine
                .ping(&*self.io, peer, acequia_ipc::PING_WAIT)
                .await
            {
                Ok(rtt) => rtt,
                Err(error) => {
                    tracing::debug!(%error, "echo not sent");
                    None
                }
            };
            Pong {
                rtt,
                path: self.io.path(peer).path,
            }
        })
    }

    fn metrics(&self) -> TunnelMetrics {
        let engine = self.engine.stats();
        let io = self.io.counters();
        TunnelMetrics {
            packets_sent: engine.sent,
            packets_received: engine.received,
            bytes_sent: engine.sent_bytes,
            bytes_received: engine.received_bytes,
            segmented: engine.segmented,
            forwarded: engine.forwarded,
            local_dns: engine.local_dns,
            drops: Drops {
                unroutable: engine.unroutable,
                malformed: engine.malformed,
                rejected: engine.rejected,
                filtered: engine.filtered,
                write_errors: engine.write_errors,
                held: engine.held_dropped,
                exit_refused: engine.exit_refused,
                local_dns: engine.local_dns_dropped,
                unknown_sender: io.dropped_unknown,
                not_allowed: io.dropped_not_allowed,
                pending: io.dropped_pending,
                send: io.dropped_send,
            },
            gate_held_bytes: self.engine.held_bytes() as u64,
            conntrack_flows: self.engine.flows() as u64,
            dials: Dials {
                direct: io.direct_dials,
                relayed: io.relayed_dials,
                failed: io.failed_dials,
            },
            paths: PathCounts::default(),
        }
    }
}

/// Who may read an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    /// Every subscriber of the topic.
    Everyone,
    /// Only subscribers allowed to act as the device's owner (on desktop:
    /// administrators and the operator account).
    Account,
}

/// Where a [`Shared`]'s events go: the service's IPC subscribers, or the
/// app of a mobile tunnel.
pub trait EventSink: Send + Sync + fmt::Debug {
    /// Hands `event` to the subscribers whose topics `wants` accepts,
    /// among `audience`.
    fn publish(&self, event: &Event, wants: fn(Topics) -> bool, audience: Audience);
}

/// What changes rarely, replaced field by field by the daemon task.
#[derive(Debug, Clone)]
pub struct Core {
    pub login: LoginState,
    pub want_up: bool,
    pub session: SessionState,
    pub tunnel: TunnelState,
    pub preferences: Preferences,
    pub operator: Option<String>,
    pub last_error: Option<String>,
    pub join_error: Option<JoinError>,
    /// Why the last registration without an invite was refused.
    pub enroll_error: Option<acequia_core::control::LoginRejection>,
    pub dns: DnsCore,
    pub exit: ExitStatus,
    /// The saved networks and the active one.
    pub networks: Networks,
    /// The switch under way, until its target is up.
    pub switch: Option<SwitchProgress>,
    /// The held netmap says the organization keeps the connection on.
    pub locked: bool,
}

/// DNS state the daemon task maintains.
#[derive(Debug, Clone)]
pub struct DnsCore {
    pub stub: Option<SocketAddr>,
    pub system: SystemDns,
    pub domain: Option<OrgDomain>,
    pub names: u32,
    pub upstreams: Vec<SocketAddr>,
    pub blocklists: Vec<BlocklistStatus>,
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

/// What the coordinator already said in this session about the device's
/// person. Nothing is awaited until a session is identified.
#[derive(Debug, Clone, Copy)]
pub struct StandingTold {
    /// Whether they have to prove the device is theirs again.
    pub reauthentication: bool,
    /// Whether they are suspended.
    pub suspension: bool,
}

impl StandingTold {
    /// A session just identified: anything may still come.
    pub const NOTHING: Self = Self {
        reauthentication: false,
        suspension: false,
    };
    /// Nothing more is awaited.
    pub const ALL: Self = Self {
        reauthentication: true,
        suspension: true,
    };
}

/// State shared between the daemon task and the IPC handlers.
#[derive(Debug)]
pub struct Shared {
    core: RwLock<Core>,
    peers: RwLock<Arc<PeerList>>,
    online: RwLock<HashSet<DeviceId>>,
    engine: RwLock<Option<Arc<Engine>>>,
    probe: RwLock<Option<Arc<dyn TunnelProbe>>>,
    coordinator: RwLock<Option<SocketAddr>>,
    posture: RwLock<PostureState>,
    updates: RwLock<UpdateStatus>,
    /// The driver is in the middle of something a restart would undo.
    unsettled: AtomicBool,
    reauthentication: RwLock<Reauthentication>,
    suspension: RwLock<Suspension>,
    dns_filter_lock: RwLock<DnsFilterLock>,
    local_network: AtomicBool,
    resolver: Arc<Resolver>,
    dns_history: crate::dns_history::DnsHistory,
    analytics: Arc<crate::analytics::Analytics>,
    logs: Arc<LogRing>,
    block_notices: Arc<BlockNotices>,
    sink: Arc<OnceLock<Arc<dyn EventSink>>>,
    status_line: watch::Sender<String>,
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// The read model starting at `core`, with DNS counters from
    /// `resolver` and log lines from `logs`. The names `resolver` blocks
    /// are recorded in [`Shared::dns_history`].
    #[must_use]
    pub fn new(core: Core, resolver: Arc<Resolver>, logs: Arc<LogRing>) -> Self {
        let line = status_line(&core, 0);
        let dns_history = crate::dns_history::DnsHistory::default();
        let analytics = Arc::new(crate::analytics::Analytics::default());
        let sink = Arc::new(OnceLock::new());
        let block_notices = Arc::new(BlockNotices::new(dns_history.sink(), Arc::clone(&sink)));
        resolver.set_block_sink(Some(Arc::new(acequia_dns::BlockSinks(vec![
            Arc::clone(&block_notices) as Arc<dyn acequia_dns::BlockSink>,
            analytics.sink(),
        ]))));
        Self {
            core: RwLock::new(core),
            peers: RwLock::default(),
            online: RwLock::default(),
            engine: RwLock::new(None),
            probe: RwLock::new(None),
            coordinator: RwLock::new(None),
            posture: RwLock::default(),
            updates: RwLock::default(),
            unsettled: AtomicBool::new(false),
            reauthentication: RwLock::default(),
            suspension: RwLock::default(),
            dns_filter_lock: RwLock::default(),
            local_network: AtomicBool::new(true),
            resolver,
            dns_history,
            analytics,
            logs,
            block_notices,
            sink,
            status_line: watch::channel(line).0,
        }
    }

    /// Takes what the coordinator says about the lists the filter applies.
    pub fn set_dns_lists(&self, lists: &DnsLists) {
        self.block_notices.set(lists);
    }

    /// The lists the filter applies, in words.
    #[must_use]
    pub fn dns_lists(&self) -> Vec<acequia_ipc::dns_history::DnsListInfo> {
        self.block_notices.lists()
    }

    /// Takes the DNS rules for this device, whose clock is `clock_ahead`
    /// seconds behind the coordinator's.
    pub fn set_dns_rules(&self, rules: &Arc<DnsRules>, clock_ahead: i64) {
        self.block_notices.set_rules(rules, clock_ahead);
    }

    /// The DNS rules in force now.
    #[must_use]
    pub fn dns_rules(&self) -> Vec<acequia_ipc::dns_history::DnsRuleInfo> {
        self.block_notices.rules(crate::block_notices::unix_seconds(
            std::time::SystemTime::now(),
        ))
    }

    /// The names the DNS filter blocked on this device.
    #[must_use]
    pub const fn dns_history(&self) -> &crate::dns_history::DnsHistory {
        &self.dns_history
    }

    /// What the node collects for its organization's analytics.
    #[must_use]
    pub fn analytics(&self) -> &crate::analytics::Analytics {
        &self.analytics
    }

    /// Moves the resolver's counters into the analytics' open hour; for
    /// the host's periodic timer.
    pub fn tick_analytics(&self, view: Option<&Netmap>) {
        let now = std::time::SystemTime::now();
        let mut sample = self.net_sample();
        if let (Some(drained), Some(view)) = (sample.drained.as_mut(), view) {
            drained.resolve(view);
        }
        let collecting = self.analytics.tick_net(&sample, now);
        if let Some(engine) = read(&self.engine).clone() {
            engine.set_collecting(collecting);
        }
        self.analytics.tick(&self.resolver.stats(), now);
    }

    /// What connectivity, traffic and policy analytics read on a tick:
    /// tunnel and session state, the data plane's dials and paths, and what
    /// the engine counted since the last tick.
    fn net_sample(&self) -> crate::analytics::NetSample {
        let (up, identified, locked, exit) = {
            let core = read(&self.core);
            (
                matches!(core.tunnel, TunnelState::Up { .. }),
                matches!(core.session, SessionState::Connected),
                core.locked,
                core.exit.clone(),
            )
        };
        let engine = read(&self.engine).clone();
        let exit = crate::analytics::ExitSample {
            serving: matches!(exit.serving, acequia_ipc::ExitServing::Forwarding { .. }),
            users: engine.as_ref().map_or(0, |engine| {
                u32::try_from(engine.exit_users_active()).unwrap_or(u32::MAX)
            }),
            using: match exit.using {
                acequia_ipc::ExitUse::Active { exit } => Some(exit),
                _ => None,
            },
            held: matches!(
                exit.using,
                acequia_ipc::ExitUse::Unavailable { blocked: true, .. }
            ),
            fallback: matches!(
                exit.using,
                acequia_ipc::ExitUse::Unavailable { blocked: false, .. }
            ),
        };
        let probe = read(&self.probe).clone();
        let metrics = probe.as_ref().map(|probe| probe.metrics());
        let paths = probe.as_ref().map_or_else(Vec::new, |probe| {
            let list = Arc::clone(&read(&self.peers));
            list.peers
                .iter()
                .map(|peer| {
                    let info = probe.path(peer.id);
                    (info.path, info.rtt)
                })
                .collect()
        });
        crate::analytics::NetSample {
            up,
            identified,
            locked,
            coordinator: *read(&self.coordinator),
            dials: metrics.map(|metrics| metrics.dials),
            drops: metrics.map(|metrics| metrics.drops),
            gate_bytes: engine
                .as_ref()
                .map_or(0, |engine| engine.held_bytes() as u64),
            paths,
            drained: engine.map(|engine| engine.drain_accounting()),
            exit,
        }
    }

    /// The coordinator the control session is connected to, for analytics
    /// (a change is a move to another replica).
    pub fn set_coordinator(&self, coordinator: Option<SocketAddr>) {
        *write(&self.coordinator) = coordinator;
    }

    /// Closes the analytics' open hour now ([`Analytics::close_hour_now`]).
    ///
    /// [`Analytics::close_hour_now`]: crate::analytics::Analytics::close_hour_now
    #[doc(hidden)]
    pub fn close_analytics_hour(&self) {
        self.analytics.close_hour_now(&self.resolver.stats());
    }

    /// Tells state subscribers the organization changed what it collects.
    pub fn publish_analytics(&self, change: acequia_ipc::analytics::AnalyticsChange) {
        self.publish(&Event::AnalyticsChanged(Box::new(change)), |topics| {
            topics.state
        });
    }

    /// Whether the active network asks for the person's proof again.
    pub fn reauthentication(&self) -> Reauthentication {
        *read(&self.reauthentication)
    }

    /// Records what the active network asks for and tells state
    /// subscribers when it changed.
    pub fn set_reauthentication(&self, state: Reauthentication) {
        if std::mem::replace(&mut *write(&self.reauthentication), state) != state {
            self.publish(&Event::Reauthentication(state), |topics| topics.state);
        }
    }

    /// Whether the local network stays reachable while an exit node is in
    /// use, as the device's operator chose.
    pub fn local_network(&self) -> bool {
        self.local_network.load(Ordering::Relaxed)
    }

    /// Records what the device's operator chose about the local network.
    pub fn set_local_network(&self, allowed: bool) {
        self.local_network.store(allowed, Ordering::Relaxed);
    }

    /// Whether the device's person is suspended in the active network.
    pub fn suspension(&self) -> Suspension {
        *read(&self.suspension)
    }

    /// Records whether the device's person is suspended and tells state
    /// subscribers when it changed.
    pub fn set_suspension(&self, state: Suspension) {
        if std::mem::replace(&mut *write(&self.suspension), state) != state {
            if state.suspended {
                tracing::warn!(
                    "this device's person is suspended; it is out of the network until an administrator reactivates them"
                );
            }
            self.publish(&Event::Suspension(state), |topics| topics.state);
        }
    }

    /// Whether the active network's organization keeps the DNS filter on.
    pub fn dns_filter_lock(&self) -> DnsFilterLock {
        *read(&self.dns_filter_lock)
    }

    /// Records whether the organization keeps the DNS filter on and tells
    /// state subscribers; `true` when that changed.
    pub fn set_dns_filter_lock(&self, state: DnsFilterLock) -> bool {
        let changed = std::mem::replace(&mut *write(&self.dns_filter_lock), state) != state;
        if changed {
            tracing::info!(
                locked = state.locked,
                "the organization's DNS filter lock changed"
            );
            self.publish(&Event::DnsFilterLock(state), |topics| topics.state);
        }
        changed
    }

    /// What of `request` the organization does not let the device's person
    /// do: turn off a connection, or a DNS filter, it keeps on.
    pub fn refuses(&self, request: &acequia_ipc::Request) -> Option<LockedAction> {
        let action = request.locked_action(self.networks().active)?;
        let kept =
            self.locked() || (action == LockedAction::SystemDns && self.dns_filter_lock().locked);
        kept.then_some(action)
    }

    /// Forgets what the network just left asked of the device's person.
    pub fn clear_standing(&self) {
        self.set_reauthentication(Reauthentication::default());
        self.set_suspension(Suspension::default());
        self.set_dns_filter_lock(DnsFilterLock::default());
        self.block_notices.set(&DnsLists::default());
        self.block_notices.set_rules(&Arc::default(), 0);
    }

    /// Changes the core state.
    pub fn update(&self, change: impl FnOnce(&mut Core)) {
        change(&mut write(&self.core));
    }

    /// Where events go from now on; set once.
    pub fn set_sink(&self, sink: Arc<dyn EventSink>) {
        if self.sink.set(sink).is_err() {
            tracing::warn!("event sink set twice; keeping the first");
        }
    }

    pub fn set_engine(&self, engine: Option<Arc<Engine>>) {
        *write(&self.engine) = engine;
    }

    /// What paths and echoes are asked of from now on (`None`: the tunnel
    /// is down).
    pub fn set_probe(&self, probe: Option<Arc<dyn TunnelProbe>>) {
        *write(&self.probe) = probe;
    }

    /// Sends one echo to `peer` through the tunnel and waits for it.
    ///
    /// # Errors
    ///
    /// [`IpcError::Invalid`] when `peer` is not a peer of the node,
    /// [`IpcError::Failed`] while the tunnel is down.
    pub async fn ping(&self, peer: DeviceId) -> Result<Pong, IpcError> {
        if !read(&self.peers).peers.iter().any(|known| known.id == peer) {
            return Err(IpcError::Invalid("not a peer of this device".to_owned()));
        }
        let Some(probe) = read(&self.probe).clone() else {
            return Err(IpcError::Failed("the tunnel is down".to_owned()));
        };
        Ok(probe.ping(peer).await)
    }

    /// The tunnel's counters and the peers' paths now; `None` while the
    /// tunnel is down. Counts only: nothing names a peer or an address.
    pub fn metrics(&self) -> Option<TunnelMetrics> {
        let probe = read(&self.probe).clone()?;
        let mut metrics = probe.metrics();
        let list = Arc::clone(&read(&self.peers));
        for peer in &list.peers {
            let count = match probe.path(peer.id).path {
                PeerPath::Direct => &mut metrics.paths.direct,
                PeerPath::Relayed => &mut metrics.paths.relayed,
                PeerPath::None => &mut metrics.paths.none,
            };
            *count = count.saturating_add(1);
        }
        Some(metrics)
    }

    /// Posture reporting now.
    pub fn posture(&self) -> PostureState {
        read(&self.posture).clone()
    }

    /// Changes the posture state and tells posture subscribers when it
    /// changed.
    pub fn update_posture(&self, change: impl FnOnce(&mut PostureState)) {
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

    /// What is known about updates.
    pub fn updates(&self) -> UpdateStatus {
        read(&self.updates).clone()
    }

    /// Changes what is known about updates and tells state subscribers
    /// when it changed.
    pub fn update_updates(&self, change: impl FnOnce(&mut UpdateStatus)) {
        let status = {
            let mut updates = write(&self.updates);
            let before = updates.clone();
            change(&mut updates);
            if *updates == before {
                return;
            }
            updates.clone()
        };
        self.publish(&Event::UpdatesChanged(Box::new(status)), |topics| {
            topics.state
        });
    }

    /// Records whether the driver is in the middle of something a restart
    /// of the service would undo (a registration, a network switch).
    pub fn set_unsettled(&self, unsettled: bool) {
        self.unsettled.store(unsettled, Ordering::Relaxed);
    }

    /// Whether a restart now would undo something under way.
    pub fn unsettled(&self) -> bool {
        self.unsettled.load(Ordering::Relaxed)
    }

    /// Hands a coordinator notice to the subscribers allowed to read it.
    pub fn publish_notice(&self, notice: Notice) {
        self.publish_account(&Event::Notice(Box::new(notice)), |topics| topics.notices);
    }

    pub fn logs(&self) -> &LogRing {
        &self.logs
    }

    pub fn status_line(&self) -> watch::Receiver<String> {
        self.status_line.subscribe()
    }

    /// Rebuilds the peer list from the effective view `netmap` (and the
    /// self device's alias); `on_demand` tells which peers come from an
    /// on-demand pair.
    pub fn set_netmap(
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
                let mut groups: Vec<String> = peer
                    .groups
                    .iter()
                    .filter_map(|&group| netmap.names.group(group))
                    .map(str::to_owned)
                    .collect();
                groups.sort();
                PeerInfo {
                    id,
                    name,
                    fqdn,
                    ipv6: OrgPrefix::device_address(id),
                    ipv4: aliases.get(id),
                    online: false,
                    on_demand: on_demand(id),
                    owner: peer
                        .owner
                        .and_then(|owner| netmap.names.user(owner))
                        .map(str::to_owned),
                    groups,
                    path: acequia_ipc::PeerPath::None,
                    rtt: None,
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
        let locked = netmap.access.locked;
        let mut lock_moved = false;
        self.update(|core| {
            if let LoginState::LoggedIn(device) = &mut core.login {
                device.ipv4 = own;
            }
            lock_moved = core.locked != locked;
            core.locked = locked;
        });
        if lock_moved {
            tracing::info!(locked, "the organization's connection lock changed");
            self.publish_state();
        }
    }

    /// Forgets the netmap (logout, or another network made active).
    pub fn clear_netmap(&self) {
        *write(&self.peers) = Arc::default();
        write(&self.online).clear();
        self.update(|core| core.locked = false);
        // The rules asking for a version were that network's.
        self.update_updates(|updates| updates.required = None);
    }

    /// Whether the organization keeps the active network's connection on.
    pub fn locked(&self) -> bool {
        read(&self.core).locked
    }

    /// Records whether `peer` is online; `true` when that changed.
    pub fn set_online(&self, peer: DeviceId, online: bool) -> bool {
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
    pub fn status(&self) -> Status {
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
            join_error: core.join_error,
            enroll_error: core.enroll_error,
            exit: core.exit,
            network: core.networks.active,
            switch: core.switch,
            locked: core.locked,
        }
    }

    /// The saved networks now.
    pub fn networks(&self) -> Networks {
        read(&self.core).networks.clone()
    }

    /// Replaces the saved networks and tells state subscribers when they
    /// changed.
    pub fn set_networks(&self, networks: Networks) {
        let changed = {
            let mut core = write(&self.core);
            let changed = core.networks != networks;
            core.networks = networks;
            changed
        };
        if changed {
            self.publish(
                &Event::NetworksChanged(Box::new(self.networks())),
                |topics| topics.state,
            );
        }
    }

    /// Records the switch under way (`None`: none) and tells state
    /// subscribers about a new step.
    pub fn set_switch(&self, switch: Option<SwitchProgress>) {
        let changed = {
            let mut core = write(&self.core);
            let changed = core.switch != switch;
            core.switch = switch;
            changed
        };
        if changed && let Some(progress) = switch {
            self.publish(&Event::SwitchProgress(progress), |topics| topics.state);
        }
    }

    /// Tells state subscribers that `to` is the active network now.
    pub fn publish_switched(&self, from: Option<OrgId>, to: Option<OrgId>) {
        self.publish(&Event::NetworkSwitched { from, to }, |topics| topics.state);
    }

    /// The exit nodes the node may use, sorted by name.
    pub fn exit_nodes(&self) -> Vec<ExitNodeInfo> {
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
    pub fn may_use_exit(&self, exit: DeviceId) -> bool {
        read(&self.peers).exits.contains(&exit)
    }

    /// A page of peers.
    pub fn peers(&self, offset: u32, limit: u32) -> PeerPage {
        let list = Arc::clone(&read(&self.peers));
        let probe = read(&self.probe).clone();
        let online = read(&self.online);
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let count = usize::try_from(limit).unwrap_or(usize::MAX);
        let peers = list
            .peers
            .iter()
            .skip(start)
            .take(count)
            .map(|peer| {
                let path = probe
                    .as_ref()
                    .map(|probe| probe.path(peer.id))
                    .unwrap_or_default();
                PeerInfo {
                    online: online.contains(&peer.id),
                    path: path.path,
                    rtt: path.rtt,
                    ..peer.clone()
                }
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
    pub fn dns(&self) -> DnsStatus {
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
                blocked_last_day: stats.blocked_last_day,
                cache_hits: stats.cache_hits,
                forwarded: stats.forwarded,
                upstream_failures: stats.upstream_failures,
            },
        }
    }

    /// The events a new subscriber to `topics` starts from.
    pub fn snapshot(&self, topics: Topics) -> Vec<Event> {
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
    pub fn publish_state(&self) {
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
    pub fn publish_peers(&self) {
        self.publish(&self.peers_event(), |topics| topics.peers);
    }

    fn publish(&self, event: &Event, wants: fn(Topics) -> bool) {
        if let Some(sink) = self.sink.get() {
            sink.publish(event, wants, Audience::Everyone);
        }
    }

    /// Publishes to the subscribers that asked for the topic and may act
    /// as the device's owner.
    fn publish_account(&self, event: &Event, wants: fn(Topics) -> bool) {
        if let Some(sink) = self.sink.get() {
            sink.publish(event, wants, Audience::Account);
        }
    }
}

/// One line for the service manager (`systemctl status`).
fn status_line(core: &Core, peers: u32) -> String {
    match (&core.login, &core.session, &core.tunnel) {
        (LoginState::LoggedOut, ..) => "logged out".to_owned(),
        (LoginState::Registering, ..) => "registering".to_owned(),
        (LoginState::LoggedIn(_), _, _) if !core.want_up => "down".to_owned(),
        (LoginState::LoggedIn(_), SessionState::PendingApproval, _) => {
            "waiting for approval".to_owned()
        }
        (LoginState::LoggedIn(_), session, TunnelState::Up { interface }) => {
            let session = match session {
                SessionState::Connected => "connected",
                SessionState::PendingApproval => "waiting for approval",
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
#[must_use]
pub fn self_device(identity: &crate::state::Identity) -> SelfDevice {
    SelfDevice {
        id: identity.device,
        name: identity.name.clone(),
        domain: identity.domain.clone(),
        ipv6: OrgPrefix::device_address(identity.device),
        ipv4: None,
        coordinator: identity.coordinator,
    }
}
