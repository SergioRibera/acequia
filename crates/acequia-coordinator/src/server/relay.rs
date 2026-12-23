//! The data-plane relay: a second zudp socket of the replica, next to the
//! control socket, through which nodes reach peers they cannot reach
//! directly (both behind NAT, or a firewall between them).
//!
//! The relay forwards end-to-end encrypted frames between two of its
//! clients by static key and cannot read them; it is a zudp relay node
//! (`Zudp::relay_node`). What acequia decides is who may use it:
//!
//! - **Clients.** The socket is IK-only with a key allowlist: it answers
//!   only devices that hold a control session on this replica (their key is
//!   allowed when the session is identified and revoked when the replica
//!   holds no session of the device any more, which also ends their
//!   relayed sessions at once: a revoked device loses the relay with its
//!   control session).
//! - **Pairs.** A frame from `a` to `b` is relayed only when one of them
//!   watches the other (a netmap peer or an on-demand pair of its
//!   session), so the relay never connects devices the policy keeps apart,
//!   and the replica's router stays the only source of that answer.
//! - **Replicas.** A node uses the relay of the replica holding its session.
//!   A frame for a client of another replica's relay goes there over the
//!   replica link, as an unreliable datagram ([`Uplink`]); that replica
//!   checks the pair again and delivers it ([`RelayClients::take`]), never
//!   to a third one. Introductions for hole punching cross the same way.
//!
//! It never sends to an address a client names, only to keys holding a
//! session with it, so it cannot reflect traffic; zudp's per-key, per-
//! network and node-wide budgets bound what each client costs.

mod budget;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use acequia_core::control::{RelayIntroduction, RelayedFrame, ReplicaMessage};
use acequia_core::{DeviceId, DevicePublicKey};
use bytes::Bytes;
use tokio::sync::mpsc;
use zudp::{
    HandshakeMode, KeyPolicy, Keypair, PeerAddr, RawBytes, RelayDelivery, RelayUplink, Zudp,
    ZudpSocket,
};

pub use self::budget::RelayBudget;
use super::Router;
use super::router::{HandOver, RELAY_QUEUE, RelayVerdict};
use crate::metrics::Metrics;

/// Default UDP port of the relay.
pub const DEFAULT_RELAY_PORT: u16 = 7448;

/// What other replicas handed over, taken in one go by the relay's task.
const TAKEN_AT_ONCE: usize = 64;

/// Who may use the relay, on this replica and through it on the others. The
/// keys and their devices are the router's.
pub(super) struct RelayClients {
    sender: zudp::ZudpSender,
    router: Arc<Router>,
    /// Relayed traffic of other replicas, for the relay's task.
    intake: mpsc::Sender<(PeerAddr, ReplicaMessage)>,
    port: u16,
    metrics: Arc<Metrics>,
}

impl std::fmt::Debug for RelayClients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayClients")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl RelayClients {
    /// The relay's UDP port, as nodes are told.
    pub(super) const fn port(&self) -> u16 {
        self.port
    }

    /// `device`'s session is identified here: its key may use the relay.
    /// The other keys it still uses it with, from before it replaced its
    /// key.
    pub(super) fn attach(&self, device: DeviceId, key: DevicePublicKey) -> Vec<DevicePublicKey> {
        let (older, clients) = self.router.relay_attach(device, key);
        self.metrics.relay_clients.set_count(clients);
        if let Err(error) = self.sender.allow_key(*key.as_bytes()) {
            tracing::error!(%error, "cannot allow a key on the relay");
        }
        older
    }

    /// The replica holds no session of the device any more: its relayed
    /// sessions end now, whatever key they use.
    pub(super) fn detach_all(&self, device: DeviceId) {
        for key in self.router.relay_keys_of(device) {
            self.detach(device, key);
        }
    }

    /// `key` stops using the relay, if it is still `device`'s.
    pub(super) fn detach(&self, device: DeviceId, key: DevicePublicKey) {
        let Some(clients) = self.router.relay_detach(device, key) else {
            return;
        };
        self.metrics.relay_clients.set_count(clients);
        if let Err(error) = self.sender.revoke_key(*key.as_bytes()) {
            tracing::error!(%error, "cannot revoke a key on the relay");
        }
    }

    /// Queues relayed traffic from the replica at `peer`; dropped when the
    /// relay does not keep up, as any datagram may be.
    pub(super) fn hand(&self, peer: PeerAddr, message: ReplicaMessage) {
        if self.intake.try_send((peer, message)).is_err() {
            self.metrics.relay_replica_dropped.inc(["in"]);
        }
    }

    /// Delivers what the replica at `peer` handed over, if the pair is
    /// related and the target uses this relay.
    async fn take(&self, peer: PeerAddr, message: ReplicaMessage) {
        match message {
            ReplicaMessage::Relayed(RelayedFrame {
                from,
                to,
                watched,
                inner,
            }) => {
                let refused = match self.router.relay_verdict(peer, from, to, watched) {
                    RelayVerdict::Deliver => {
                        self.sender
                            .relay_deliver(*from.as_bytes(), *to.as_bytes(), Bytes::from(inner))
                            .await
                            == RelayDelivery::Unreachable
                    }
                    RelayVerdict::Refuse => true,
                    RelayVerdict::Ignore => false,
                };
                if refused {
                    self.router.relay_refuse(peer, from, to);
                }
            }
            ReplicaMessage::RelayIntroduce(RelayIntroduction {
                from,
                to,
                watched,
                observed,
            }) => {
                if self.router.relay_verdict(peer, from, to, watched) == RelayVerdict::Deliver {
                    self.sender
                        .relay_introduce(*from.as_bytes(), *to.as_bytes(), observed)
                        .await;
                }
            }
            ReplicaMessage::RelayUnreachable { from, to } => {
                if self.router.relay_refused(peer, from, to) {
                    self.sender
                        .relay_unreachable(*from.as_bytes(), *to.as_bytes())
                        .await;
                }
            }
            // The router's: the dispatcher hands over nothing else.
            ReplicaMessage::Hello { .. }
            | ReplicaMessage::Sessions { .. }
            | ReplicaMessage::Endpoints(_)
            | ReplicaMessage::Deliver { .. }
            | ReplicaMessage::Watch { .. }
            | ReplicaMessage::Unwatch { .. }
            | ReplicaMessage::RelayClients { .. }
            | ReplicaMessage::Spent(_) => {}
        }
    }
}

/// The relay's way to the clients of the other replicas' relays.
struct Uplink {
    router: Arc<Router>,
    metrics: Arc<Metrics>,
}

impl Uplink {
    /// Whether a relay serving the target was found, counting what its
    /// queue had no room for.
    fn found(&self, handed: HandOver) -> bool {
        if handed == HandOver::Dropped {
            self.metrics.relay_replica_dropped.inc(["out"]);
        }
        handed != HandOver::Unknown
    }
}

impl RelayUplink for Uplink {
    fn forward(&self, from: &[u8; 32], to: &[u8; 32], inner: Bytes) -> bool {
        self.found(
            self.router
                .relay_forward((*from).into(), (*to).into(), &inner),
        )
    }

    fn introduce(&self, from: &[u8; 32], to: &[u8; 32], observed: SocketAddr) {
        self.found(
            self.router
                .relay_introduce((*from).into(), (*to).into(), observed),
        );
    }
}

/// Takes what the relay forwarded since the last sample, for analytics.
pub(super) type RelayRecorder = Arc<dyn Fn(&crate::service::analytics::RelayUsage) + Send + Sync>;

/// The relay socket of a replica.
pub(super) struct Relay {
    socket: ZudpSocket<RawBytes>,
    clients: Arc<RelayClients>,
    intake: mpsc::Receiver<(PeerAddr, ReplicaMessage)>,
    recorder: Option<RelayRecorder>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Relay")
            .field("port", &self.clients.port)
            .finish_non_exhaustive()
    }
}

/// Limits of a relay socket.
#[derive(Clone, Copy, Debug)]
pub(super) struct RelaySettings {
    pub(super) addr: SocketAddr,
    /// Relay clients at once (one per node with a control session).
    pub(super) max_clients: usize,
    pub(super) peer_timeout: std::time::Duration,
    pub(super) budget: RelayBudget,
}

impl Relay {
    /// Binds the relay at `settings.addr` with the coordinator key.
    pub(super) async fn bind(
        keypair: Keypair,
        settings: RelaySettings,
        router: Arc<Router>,
        metrics: Arc<Metrics>,
    ) -> Result<Self, zudp::Error> {
        // The policy needs the clients, which need the socket's sender: the
        // socket starts relaying nothing and gets its policy once bound.
        let socket = Zudp::default()
            .bind_ip(settings.addr.ip())
            .port(settings.addr.port())
            .security(keypair)
            .handshake_mode(HandshakeMode::IkOnly)
            .key_policy(KeyPolicy::AllowList)
            .relay_node(settings.budget.limits(), |_: &[u8; 32], _: &[u8; 32]| false)
            .max_peers(settings.max_clients)
            .peer_timeout(settings.peer_timeout)
            .keepalive_interval(settings.peer_timeout / 3)
            .listen::<RawBytes>()
            .await?;
        let port = socket.local_addr()?.port();
        let policy = Arc::clone(&router);
        socket.set_relay_policy(Some(Arc::new(move |from: &[u8; 32], to: &[u8; 32]| {
            policy.relay_allows((*from).into(), (*to).into())
        })));
        socket.set_relay_uplink(Some(Arc::new(Uplink {
            router: Arc::clone(&router),
            metrics: Arc::clone(&metrics),
        })));
        let (queue, intake) = mpsc::channel(RELAY_QUEUE);
        let clients = Arc::new(RelayClients {
            sender: socket.sender(),
            router,
            intake: queue,
            port,
            metrics,
        });
        Ok(Self {
            socket,
            clients,
            intake,
            recorder: None,
        })
    }

    /// Hands what the relay forwards to `recorder` on every sample.
    pub(super) fn set_recorder(&mut self, recorder: RelayRecorder) {
        self.recorder = Some(recorder);
    }

    /// Samples the relay's counters into metrics and, with a recorder,
    /// what it forwarded since `last` and per device.
    fn sample(&self, last: &mut zudp::EngineStats) {
        let stats = self.socket.engine_stats();
        self.clients.metrics.sample_relay_socket(stats.clone());
        let Some(recorder) = &self.recorder else {
            return;
        };
        let traffic = self.socket.take_relay_key_traffic();
        let (devices, clients) = self
            .clients
            .router
            .relay_devices(traffic.iter().map(|entry| entry.key.into()));
        let devices = traffic
            .iter()
            .zip(devices)
            .filter_map(|(entry, device)| {
                let usage = [
                    entry.sent_bytes,
                    entry.received_bytes,
                    entry.sent_packets,
                    entry.received_packets,
                ];
                device.map(|device| (device, usage))
            })
            .collect();
        let usage = crate::service::analytics::RelayUsage {
            frames: stats
                .relay_forwarded_packets
                .saturating_sub(last.relay_forwarded_packets),
            bytes: stats
                .relay_forwarded_bytes
                .saturating_sub(last.relay_forwarded_bytes),
            clients: clients as u64,
            introductions: stats
                .relay_introductions
                .saturating_sub(last.relay_introductions),
            refused: (stats.relay_dropped_rate_limited + stats.relay_dropped_oversize)
                .saturating_sub(last.relay_dropped_rate_limited + last.relay_dropped_oversize),
            devices,
        };
        *last = stats;
        recorder(&usage);
    }

    /// Who may use the relay.
    pub(super) fn clients(&self) -> Arc<RelayClients> {
        Arc::clone(&self.clients)
    }

    /// The bound address.
    pub(super) fn local_addr(&self) -> Result<SocketAddr, zudp::Error> {
        self.socket.local_addr()
    }

    /// Relays until `stop` completes, then ends every client session
    /// (authenticated `Close`). Clients send nothing to the relay itself;
    /// whatever they do send is read and dropped so it cannot pile up. What
    /// other replicas hand over is delivered here.
    pub(super) async fn run(mut self, stop: impl Future<Output = ()>) {
        let mut stop = std::pin::pin!(stop);
        let mut sample = super::sample_ticks();
        let mut last = zudp::EngineStats::default();
        let mut taken = Vec::with_capacity(TAKEN_AT_ONCE);
        loop {
            tokio::select! {
                () = &mut stop => break,
                _ = sample.tick() => self.sample(&mut last),
                // Never 0: `clients` holds a sender.
                _ = self.intake.recv_many(&mut taken, TAKEN_AT_ONCE) => {
                    for (peer, message) in taken.drain(..) {
                        self.clients.take(peer, message).await;
                    }
                }
                received = self.socket.recv() => if let Err(error) = received {
                    tracing::error!(%error, "the relay stopped");
                    return;
                },
            }
        }
        let _late = tokio::time::timeout(super::CLOSE_WAIT, self.socket.close()).await;
    }
}
