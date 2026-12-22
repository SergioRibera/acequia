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
//!
//! It never sends to an address a client names, only to keys holding a
//! session with it, so it cannot reflect traffic; zudp's per-key, per-
//! network and node-wide budgets bound what each client costs.

mod budget;

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError, RwLock};

use acequia_core::{DeviceId, DevicePublicKey};
use zudp::{HandshakeMode, KeyPolicy, Keypair, RawBytes, Zudp, ZudpSocket};

pub use self::budget::RelayBudget;
use super::Router;
use crate::metrics::Metrics;

/// Default UDP port of the relay.
pub const DEFAULT_RELAY_PORT: u16 = 7448;

/// Which keys may use the relay, and the device each one is.
pub(super) struct RelayClients {
    sender: zudp::ZudpSender,
    keys: RwLock<HashMap<[u8; 32], DeviceId>>,
    router: Arc<Router>,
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
        let key = *key.as_bytes();
        let older = {
            let mut keys = self.keys.write().unwrap_or_else(PoisonError::into_inner);
            keys.insert(key, device);
            self.metrics.relay_clients.set_count(keys.len());
            keys.iter()
                .filter(|&(held, &of)| of == device && *held != key)
                .map(|(held, _)| DevicePublicKey::from(*held))
                .collect()
        };
        if let Err(error) = self.sender.allow_key(key) {
            tracing::error!(%error, "cannot allow a key on the relay");
        }
        older
    }

    /// The replica holds no session of the device any more: its relayed
    /// sessions end now, whatever key they use.
    pub(super) fn detach_all(&self, device: DeviceId) {
        let held: Vec<DevicePublicKey> = self
            .keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|&(_, &of)| of == device)
            .map(|(held, _)| DevicePublicKey::from(*held))
            .collect();
        for key in held {
            self.detach(device, key);
        }
    }

    /// `key` stops using the relay, if it is still `device`'s.
    pub(super) fn detach(&self, device: DeviceId, key: DevicePublicKey) {
        let key = *key.as_bytes();
        {
            let mut keys = self.keys.write().unwrap_or_else(PoisonError::into_inner);
            if keys.get(&key) != Some(&device) {
                return;
            }
            keys.remove(&key);
            self.metrics.relay_clients.set_count(keys.len());
        }
        if let Err(error) = self.sender.revoke_key(key) {
            tracing::error!(%error, "cannot revoke a key on the relay");
        }
    }

    /// Whether frames between the clients with keys `from` and `to` are
    /// relayed: both have a session here and one watches the other.
    fn allows(&self, from: &[u8; 32], to: &[u8; 32]) -> bool {
        let (a, b) = {
            let keys = self.keys.read().unwrap_or_else(PoisonError::into_inner);
            match (keys.get(from), keys.get(to)) {
                (Some(&a), Some(&b)) => (a, b),
                _ => return false,
            }
        };
        a != b && self.router.related(a, b)
    }
}

/// Takes what the relay forwarded since the last sample, for analytics.
pub(super) type RelayRecorder = Arc<dyn Fn(&crate::service::analytics::RelayUsage) + Send + Sync>;

/// The relay socket of a replica.
pub(super) struct Relay {
    socket: ZudpSocket<RawBytes>,
    clients: Arc<RelayClients>,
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
        let clients = Arc::new(RelayClients {
            sender: socket.sender(),
            keys: RwLock::default(),
            router,
            port,
            metrics,
        });
        let policy = Arc::clone(&clients);
        socket.set_relay_policy(Some(Arc::new(move |from: &[u8; 32], to: &[u8; 32]| {
            policy.allows(from, to)
        })));
        Ok(Self {
            socket,
            clients,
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
        let keys = self
            .clients
            .keys
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let devices = traffic
            .iter()
            .filter_map(|entry| {
                keys.get(&entry.key).map(|device| {
                    (
                        *device,
                        [
                            entry.sent_bytes,
                            entry.received_bytes,
                            entry.sent_packets,
                            entry.received_packets,
                        ],
                    )
                })
            })
            .collect();
        let clients = keys.len() as u64;
        drop(keys);
        let usage = crate::service::analytics::RelayUsage {
            frames: stats
                .relay_forwarded_packets
                .saturating_sub(last.relay_forwarded_packets),
            bytes: stats
                .relay_forwarded_bytes
                .saturating_sub(last.relay_forwarded_bytes),
            clients,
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
    /// whatever they do send is read and dropped so it cannot pile up.
    pub(super) async fn run(mut self, stop: impl Future<Output = ()>) {
        let mut stop = std::pin::pin!(stop);
        let mut sample = super::sample_ticks();
        let mut last = zudp::EngineStats::default();
        loop {
            tokio::select! {
                () = &mut stop => break,
                _ = sample.tick() => self.sample(&mut last),
                received = self.socket.recv() => if let Err(error) = received {
                    tracing::error!(%error, "the relay stopped");
                    return;
                },
            }
        }
        let _late = tokio::time::timeout(super::CLOSE_WAIT, self.socket.close()).await;
    }
}
