//! Peers on demand in the daemon task: connects on the first packet of a
//! pair, lookups of unknown addresses and names on lazy nodes, devices that
//! connect in, and keeping the pairs in use alive.
//!
//! Requests to the coordinator run as tasks of their own (the daemon task
//! never waits for the coordinator); their answers come back as
//! [`Answer`]s and are applied by the daemon task, which then releases the
//! packets the engine held for them.

use std::collections::HashSet;
use std::future::Future;
use std::net::Ipv6Addr;
use std::pin::Pin;
use std::time::Duration;

use acequia_core::control::{ConnectOutcome, Incoming, LookupKey, OnDemandPeer, PeerEndpoints};
use acequia_core::{DeviceId, DeviceName, OrgId, Peer};
use acequia_dns::MeshLookup;
use acequia_session::{ConnectReply, RequestError};
use tokio::sync::{mpsc, oneshot};

use super::Node;
use super::blocklists::error_chain;
use crate::dataplane::DataPlane;
use crate::engine::PeerRequest;

/// How long the DNS stub waits for a name lookup before answering
/// NXDOMAIN: well within the usual 5 s client timeout.
const NAME_LOOKUP_WAIT: Duration = Duration::from_secs(3);

/// A name the DNS stub asks the daemon to look up.
#[derive(Debug)]
pub(super) struct NameQuery {
    org: OrgId,
    name: DeviceName,
    reply: oneshot::Sender<bool>,
}

/// The stub's [`MeshLookup`]: forwards unknown names to the daemon task.
#[derive(Debug)]
pub(super) struct LazyNames {
    queries: mpsc::Sender<NameQuery>,
}

impl From<mpsc::Sender<NameQuery>> for LazyNames {
    fn from(queries: mpsc::Sender<NameQuery>) -> Self {
        Self { queries }
    }
}

impl MeshLookup for LazyNames {
    fn lookup(
        &self,
        org: OrgId,
        name: DeviceName,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            if self
                .queries
                .try_send(NameQuery { org, name, reply })
                .is_err()
            {
                return false;
            }
            tokio::time::timeout(NAME_LOOKUP_WAIT, answer)
                .await
                .is_ok_and(|found| found.unwrap_or(false))
        })
    }
}

/// What a request to the coordinator came back with.
#[derive(Debug)]
pub(super) enum Answer {
    Connect {
        peer: DeviceId,
        result: Result<ConnectReply, RequestError>,
    },
    Lookup {
        key: LookupKey,
        result: Result<Option<Box<Peer>>, RequestError>,
        /// The DNS stub waiting for a name.
        reply: Option<oneshot::Sender<bool>>,
    },
}

impl<D: DataPlane> Node<D> {
    /// The engine asks for a pair.
    pub(super) async fn on_peer_request(&mut self, request: PeerRequest) {
        match request {
            PeerRequest::Connect(peer) => {
                let Some(session) = self.live_session() else {
                    self.connect_answered(peer, false).await;
                    return;
                };
                self.requests.spawn(async move {
                    let result = session.connect(peer).await;
                    Answer::Connect { peer, result }
                });
            }
            PeerRequest::Lookup(addr) => {
                if !self.lookup(LookupKey::Address(addr), None) {
                    self.address_answered(addr, false).await;
                }
            }
        }
    }

    /// The DNS stub asks for a name.
    pub(super) fn on_name(&mut self, query: NameQuery) {
        let home = self.identity.as_ref().map(|identity| identity.device.org());
        if home != Some(query.org) || !self.may_look_up() {
            let _ = query.reply.send(false);
            return;
        }
        self.lookup(LookupKey::Name(query.name), Some(query.reply));
    }

    /// The session, when the coordinator answers requests now.
    fn live_session(&self) -> Option<std::sync::Arc<acequia_session::Session>> {
        self.session.clone().filter(|_| self.identified)
    }

    /// Whether lookups can start: the node looks peers up and its session
    /// is identified. A node that holds every peer it may reach ahead of
    /// time knows there is nothing more to find.
    fn may_look_up(&self) -> bool {
        self.identified && self.session.is_some() && self.peers.is_lazy()
    }

    /// Starts a lookup if [`Node::may_look_up`]; whether it started.
    fn lookup(&mut self, key: LookupKey, reply: Option<oneshot::Sender<bool>>) -> bool {
        let Some(session) = self.live_session().filter(|_| self.peers.is_lazy()) else {
            return false;
        };
        self.requests.spawn(async move {
            let result = session
                .lookup(key.clone())
                .await
                .map(|found| found.map(Box::new));
            Answer::Lookup { key, result, reply }
        });
        true
    }

    /// A request to the coordinator came back.
    pub(super) async fn on_answer(&mut self, answer: Answer) {
        match answer {
            Answer::Connect { peer, result } => {
                let introduced = match result {
                    Ok(reply) => {
                        tracing::debug!(%peer, outcome = ?reply.outcome, "connect answered");
                        if !reply.endpoints.is_empty() {
                            self.peer_endpoints(&PeerEndpoints {
                                peer,
                                endpoints: reply.endpoints,
                            });
                        }
                        reply.outcome == ConnectOutcome::Delivered
                    }
                    Err(error) => {
                        tracing::debug!(%peer, %error, "connect not answered");
                        false
                    }
                };
                self.connect_answered(peer, introduced).await;
            }
            Answer::Lookup { key, result, reply } => {
                let found = match result {
                    Ok(Some(peer)) => self.found(*peer).await,
                    Ok(None) => false,
                    Err(error) => {
                        tracing::debug!(%error, "lookup not answered");
                        false
                    }
                };
                if let LookupKey::Address(addr) = key {
                    self.address_answered(addr, found).await;
                }
                if let Some(reply) = reply {
                    let _ = reply.send(found);
                }
            }
        }
    }

    /// A lookup found `peer`: it is an outbound pair now (the session
    /// reports it too; applying it here first lets the answer wait for
    /// it). Whether the view holds it.
    async fn found(&mut self, peer: Peer) -> bool {
        let id = peer.record.id();
        if self
            .peers
            .view()
            .is_some_and(|view| view.peers.contains_key(&id))
        {
            return true;
        }
        let inbound = self
            .peers
            .pairs()
            .find(|pair| pair.peer.record.id() == id)
            .and_then(|pair| pair.inbound.clone());
        let changes = self.peers.upsert_pairs([OnDemandPeer {
            peer,
            outbound: true,
            inbound,
        }]);
        self.apply_view(changes).await;
        self.peers
            .view()
            .is_some_and(|view| view.peers.contains_key(&id))
    }

    async fn connect_answered(&self, peer: DeviceId, introduced: bool) {
        if let Some(tunnel) = &self.tunnel
            && let Err(error) = tunnel
                .engine()
                .connected(&**tunnel.io(), peer, introduced)
                .await
        {
            tracing::debug!(error = %error_chain(&error), "held packets not sent");
        }
    }

    async fn address_answered(&self, addr: Ipv6Addr, found: bool) {
        if let Some(tunnel) = &self.tunnel
            && let Err(error) = tunnel.engine().looked_up(&**tunnel.io(), addr, found).await
        {
            tracing::debug!(error = %error_chain(&error), "held packets not sent");
        }
    }

    /// A device connected to the node: admit it with its rules and punch
    /// towards it.
    pub(super) async fn on_incoming(&mut self, incoming: Incoming) {
        let peer = incoming.peer.record.id();
        tracing::debug!(%peer, rules = incoming.rules.len(), "device connected in");
        let changes = self.peers.incoming(&incoming);
        self.apply_view(changes).await;
        if !incoming.peer.endpoints.is_empty() {
            self.peer_endpoints(&PeerEndpoints {
                peer,
                endpoints: incoming.peer.endpoints,
            });
        }
        self.admit_connected_in(vec![peer]).await;
    }

    /// Reports the pairs that carried traffic, so they are not forgotten
    /// as idle.
    pub(super) async fn touch(&self) {
        let (Some(session), Some(tunnel)) = (&self.session, &self.tunnel) else {
            return;
        };
        let pairs: HashSet<DeviceId> = self
            .peers
            .pairs()
            .map(|pair| pair.peer.record.id())
            .collect();
        let touched: Vec<DeviceId> = tunnel
            .engine()
            .take_touched()
            .into_iter()
            .filter(|peer| pairs.contains(peer))
            .collect();
        if !touched.is_empty() && session.touch(touched).await.is_err() {
            tracing::debug!("traffic not reported: the session ended");
        }
    }

    /// Releases packets that waited too long.
    pub(super) async fn sweep(&self) {
        if let Some(tunnel) = &self.tunnel
            && let Err(error) = tunnel.engine().sweep(&**tunnel.io()).await
        {
            tracing::debug!(error = %error_chain(&error), "held packets not sent");
        }
    }
}
