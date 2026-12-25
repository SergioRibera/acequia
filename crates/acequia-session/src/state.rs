//! What the session knows and how it answers each coordinator message,
//! without any I/O: the driver sends the messages, emits the events and
//! answers the requests this module asks for.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use acequia_core::control::admin::{AdminCall, AdminError, AdminReply, AdminRequest, Notice};
use acequia_core::control::{
    AuthRejection, AuthResult, Authenticate, ChunkAck, ClientMessage, Connect, ConnectResult,
    ControlError, Enroll, Forget, Incoming, LoginCall, LoginRejection, LoginReply, LoginRequest,
    LoginResponse, Lookup, LookupAnswer, LookupKey, LookupResult, NetmapAck, NetmapChunk,
    NetmapPayload, OnDemand, OnDemandPeer, ProtocolVersion, RedeemInvite, Registration, RequestId,
    ResyncReason, ResyncRequest, ServerHello, ServerMessage,
};
use acequia_core::{
    DeviceId, DevicePublicKey, Netmap, NetmapDelta, OrgId, OrgPublicKey, Peer, TrustedOrgs,
};

use crate::on_demand::{NegativeCache, Pairs, matches};
use crate::reassembly::{ChunkError, Reassembly, Step};
use crate::{
    ConnectReply, Credentials, Disconnect, Event, Held, NodeDnsRules, RequestError, SessionConfig,
    Stop,
};

/// Requests awaiting an answer, at most.
const MAX_PENDING: usize = 256;

/// How one connection ended.
#[derive(Debug)]
pub(crate) enum End {
    /// Reconnect after a backoff.
    Retry(Disconnect),
    /// Stop the session.
    Stop(Stop),
}

impl From<Disconnect> for End {
    fn from(reason: Disconnect) -> Self {
        Self::Retry(reason)
    }
}

impl From<Stop> for End {
    fn from(reason: Stop) -> Self {
        Self::Stop(reason)
    }
}

/// What the driver does for the state.
#[derive(Debug)]
pub(crate) enum Action {
    /// The coordinator answered about the key the device moves to.
    NextDeviceKey(DevicePublicKey, bool),
    /// Send this to the coordinator.
    Send(ClientMessage),
    /// Report this to the consumer.
    Emit(Event),
    /// Answer the caller waiting on this request.
    Reply(RequestId, Reply),
    /// Hand this to the notice subscribers.
    Notice(Notice),
    /// The coordinator changed which posture checks it wants.
    PostureRequired(acequia_core::PostureRequired),
    /// The coordinator's relay serves on this port of its host.
    Relay(u16),
    /// The organization's coordinators, as the connected one lists them.
    Coordinators(acequia_core::control::CoordinatorList),
    /// The key the coordinators are rotating to.
    NextCoordinatorKey(acequia_core::CoordinatorKey),
    /// What the organization collects.
    AnalyticsPolicy(acequia_core::control::analytics::AnalyticsPolicy),
    /// Analytics hours stored up to this one.
    AnalyticsAck(acequia_core::control::analytics::HourStamp),
    /// The rule behind each inbound rule the node holds.
    RuleTags(acequia_core::control::analytics::RuleTags),
    /// The lists the node's DNS filter applies, in words.
    DnsLists(acequia_core::control::DnsLists),
    /// The DNS rules for the node.
    DnsRules(NodeDnsRules),
}

/// The answer to a request.
#[derive(Debug)]
pub(crate) enum Reply {
    Connect(ConnectReply),
    Lookup(Result<Option<Box<Peer>>, RequestError>),
    Admin(Result<AdminReply, AdminError>),
    Login(Result<LoginReply, LoginRejection>),
}

/// How a lookup starts.
#[derive(Debug)]
pub(crate) enum LookupStart {
    /// Answered locally (held peer or cached negative answer).
    Answered(Option<Box<Peer>>),
    /// Send this and wait for the answer to the request.
    Ask(RequestId, ClientMessage),
}

/// A request in flight.
#[derive(Debug)]
enum Pending {
    Connect,
    Lookup(LookupKey),
    Admin,
    Login,
}

/// Credentials, the netmap and on-demand pairs held, the transfer in
/// progress and the requests in flight.
#[derive(Debug)]
pub(crate) struct State {
    credentials: Credentials,
    /// The organization whose ids travel relative; known once the device
    /// is registered or the coordinator said hello.
    home: Option<OrgId>,
    /// The organization key of the last hello: a registration must be in
    /// that organization.
    hello_org: Option<OrgPublicKey>,
    netmap: Option<Arc<Netmap>>,
    device_key: DevicePublicKey,
    outbound_budget: u32,
    reassembly: Reassembly,
    pairs: Pairs,
    negative: NegativeCache,
    pending: HashMap<RequestId, Pending>,
    next_request: u32,
    /// Which of the DNS rules about to arrive tell.
    dns_telling: Vec<u16>,
}

impl State {
    /// The state of a device holding `device_key`, resuming from what it
    /// held when it last stopped.
    pub(crate) fn new(
        credentials: Credentials,
        held: Held,
        device_key: DevicePublicKey,
        config: &SessionConfig,
    ) -> Self {
        let device = match &credentials {
            Credentials::Device { device, .. } => Some(*device),
            Credentials::Invite { .. } | Credentials::Enroll { .. } => None,
        };
        let home = match &credentials {
            Credentials::Device { org_key, .. } => Some(org_key.org_id()),
            Credentials::Invite { .. } | Credentials::Enroll { .. } => None,
        };
        // A netmap of another device is no base for deltas.
        let netmap = held.netmap.filter(|netmap| Some(netmap.node) == device);
        let mut pairs = Pairs::new(config.max_on_demand, config.on_demand_idle);
        if device.is_some() {
            let now = Instant::now();
            for entry in held.on_demand {
                if Some(entry.peer.record.id()) != device {
                    pairs.upsert(entry, now);
                }
            }
        }
        Self {
            credentials,
            home,
            hello_org: None,
            netmap,
            device_key,
            outbound_budget: config.outbound_budget,
            reassembly: Reassembly::new(config.max_netmap_bytes),
            pairs,
            negative: NegativeCache::new(config.negative_lookup_ttl),
            pending: HashMap::new(),
            next_request: 0,
            dns_telling: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    #[cfg(test)]
    pub(crate) fn netmap(&self) -> Option<&Arc<Netmap>> {
        self.netmap.as_ref()
    }

    #[cfg(test)]
    pub(crate) const fn pairs(&self) -> &Pairs {
        &self.pairs
    }

    /// The organization whose ids travel relative, once known.
    pub(crate) const fn home(&self) -> Option<OrgId> {
        self.home
    }

    /// Forgets the netmap held, so the next connection starts from a
    /// snapshot.
    pub(crate) fn forget_netmap(&mut self) {
        self.netmap = None;
    }

    /// A connection ended: a transfer in progress cannot complete and no
    /// request in flight will be answered (the driver fails their callers).
    pub(crate) fn connection_lost(&mut self) {
        self.reassembly.discard();
        self.pending.clear();
        self.dns_telling.clear();
    }

    /// Answers the coordinator's hello: the version to speak and the
    /// request that identifies the device, re-declaring its on-demand
    /// pairs.
    pub(crate) fn hello(
        &mut self,
        message: ServerMessage,
    ) -> Result<(ProtocolVersion, ClientMessage), End> {
        let hello: Box<ServerHello> = match message {
            ServerMessage::Hello(hello) => hello,
            ServerMessage::Error(error) => return Err(refusal(error)),
            _ => return Err(Disconnect::Protocol("expected the hello").into()),
        };
        if !ProtocolVersion::SUPPORTED.contains(hello.version) {
            return Err(Disconnect::Protocol("the coordinator chose an unknown version").into());
        }
        let request = match &self.credentials {
            Credentials::Device { device, org_key } => {
                if hello.org_key != *org_key {
                    return Err(Stop::OrgKeyMismatch {
                        presented: Box::new(hello.org_key),
                    }
                    .into());
                }
                ClientMessage::Authenticate(Authenticate {
                    device: *device,
                    netmap: self.netmap.as_ref().map(|netmap| netmap.version),
                    outbound_budget: self.outbound_budget,
                    on_demand: self.pairs.held(),
                })
            }
            Credentials::Invite {
                code,
                name,
                org_key,
            } => {
                if org_key.is_some_and(|pin| pin != hello.org_key) {
                    return Err(Stop::OrgKeyMismatch {
                        presented: Box::new(hello.org_key),
                    }
                    .into());
                }
                ClientMessage::Redeem(RedeemInvite {
                    code: code.clone(),
                    name: name.clone(),
                    public_key: self.device_key,
                    outbound_budget: self.outbound_budget,
                })
            }
            Credentials::Enroll { via, name, org_key } => {
                if org_key.is_some_and(|pin| pin != hello.org_key) {
                    return Err(Stop::OrgKeyMismatch {
                        presented: Box::new(hello.org_key),
                    }
                    .into());
                }
                ClientMessage::Enroll(Box::new(Enroll {
                    via: via.clone(),
                    name: name.clone(),
                    public_key: self.device_key,
                    outbound_budget: self.outbound_budget,
                }))
            }
        };
        self.home = Some(hello.org_key.org_id());
        self.hello_org = Some(hello.org_key);
        Ok((hello.version, request))
    }

    /// Takes the answer to the identifying request. A registration switches
    /// the credentials to the new device.
    pub(crate) fn identified(&mut self, message: ServerMessage) -> Result<Vec<Event>, End> {
        match (&self.credentials, message) {
            (
                Credentials::Device { .. },
                ServerMessage::Auth(AuthResult::Accepted { record, owner }),
            ) => Ok(vec![Event::Connected { record, owner }]),
            (
                Credentials::Invite { .. } | Credentials::Enroll { .. },
                ServerMessage::Registered(registration),
            ) => {
                self.registered(&registration)?;
                let connected = Event::Connected {
                    record: Box::new(registration.record.clone()),
                    owner: registration.owner,
                };
                Ok(vec![Event::Registered(registration), connected])
            }
            (_, ServerMessage::Auth(AuthResult::Rejected(reason))) => {
                Err(Stop::Rejected(reason).into())
            }
            (_, ServerMessage::Error(error)) => Err(refusal(error)),
            (Credentials::Device { .. }, _) => {
                Err(Disconnect::Protocol("expected the authentication result").into())
            }
            (Credentials::Invite { .. } | Credentials::Enroll { .. }, _) => {
                Err(Disconnect::Protocol("expected the registration").into())
            }
        }
    }

    fn registered(&mut self, registration: &Registration) -> Result<(), End> {
        let ours = self.hello_org == Some(registration.org_key)
            && registration
                .record
                .verify(&trust(registration.org_key))
                .is_ok_and(|record| record.public_key == self.device_key);
        if !ours {
            return Err(Disconnect::Protocol("invalid registration").into());
        }
        self.credentials = Credentials::Device {
            device: registration.record.id(),
            org_key: registration.org_key,
        };
        self.home = Some(registration.org_key.org_id());
        self.netmap = None;
        Ok(())
    }

    /// Answers one message of an identified session.
    pub(crate) fn handle(&mut self, message: ServerMessage) -> Result<Vec<Action>, End> {
        match message {
            ServerMessage::Snapshot(netmap) => {
                // The coordinator moved on from any transfer in progress.
                self.reassembly.discard();
                self.snapshot(*netmap)
            }
            ServerMessage::Delta(delta) => {
                self.reassembly.discard();
                self.delta(*delta)
            }
            ServerMessage::Chunk(chunk) => self.chunk(&chunk),
            ServerMessage::PeerEndpoints(endpoints) => {
                let known = self.pairs.get(endpoints.peer).is_some()
                    || self
                        .netmap
                        .as_ref()
                        .is_some_and(|netmap| netmap.peers.contains_key(&endpoints.peer));
                Ok(if known {
                    vec![Action::Emit(Event::PeerEndpoints(endpoints))]
                } else {
                    Vec::new()
                })
            }
            ServerMessage::ConnectResult(result) => Ok(self.connect_result(result)),
            ServerMessage::LookupResult(result) => self.lookup_result(result, Instant::now()),
            ServerMessage::Incoming(incoming) => self.incoming(*incoming, Instant::now()),
            ServerMessage::OnDemand(changes) => self.on_demand(changes, Instant::now()),
            ServerMessage::Admin(response) => Ok(self.admin_result(*response)),
            ServerMessage::Login(response) => Ok(self.login_result(*response)),
            ServerMessage::Notice(notice) => Ok(vec![Action::Notice(*notice)]),
            ServerMessage::PostureRequired(required) => Ok(vec![Action::PostureRequired(required)]),
            ServerMessage::Relay(offer) => Ok(vec![Action::Relay(offer.port)]),
            ServerMessage::Coordinators(list) => Ok(vec![Action::Coordinators(list)]),
            ServerMessage::NextCoordinatorKey(next) => {
                Ok(vec![Action::NextCoordinatorKey(next.key)])
            }
            ServerMessage::Approval(approval) => Ok(vec![Action::Emit(Event::Approval(approval))]),
            ServerMessage::AnalyticsPolicy(policy) => Ok(vec![Action::AnalyticsPolicy(policy)]),
            ServerMessage::AnalyticsAck(ack) => Ok(vec![Action::AnalyticsAck(ack.through)]),
            ServerMessage::RuleTags(tags) => Ok(vec![Action::RuleTags(tags)]),
            ServerMessage::DnsLists(lists) => Ok(vec![Action::DnsLists(lists)]),
            ServerMessage::DnsTelling(telling) => {
                self.dns_telling = telling.rules;
                Ok(Vec::new())
            }
            ServerMessage::DnsRules(rules) => {
                let telling = std::mem::take(&mut self.dns_telling);
                Ok(vec![Action::DnsRules(NodeDnsRules {
                    rules: Arc::new(rules),
                    telling: telling.into_iter().map(usize::from).collect(),
                })])
            }
            ServerMessage::RotateDeviceKey(due) => Ok(vec![Action::Emit(Event::KeyRotationDue {
                overlap: std::time::Duration::from_secs(due.overlap_secs.into()),
            })]),
            ServerMessage::NextDeviceKeyAnswer(answer) => {
                Ok(vec![Action::NextDeviceKey(answer.key, answer.accepted)])
            }
            ServerMessage::Reauthentication(state) => {
                Ok(vec![Action::Emit(Event::Reauthentication(state))])
            }
            ServerMessage::Suspension(state) => Ok(vec![Action::Emit(Event::Suspension(state))]),
            ServerMessage::DnsFilterLock(state) => {
                Ok(vec![Action::Emit(Event::DnsFilterLock(state))])
            }
            // Echo of a probe; hearing it is all that matters.
            ServerMessage::Keepalive(_) => Ok(Vec::new()),
            ServerMessage::Auth(AuthResult::Rejected(reason)) => Err(Stop::Rejected(reason).into()),
            // Only a leave asks for it; the device is revoked either way.
            ServerMessage::Left => Err(Stop::Rejected(AuthRejection::Revoked).into()),
            ServerMessage::Error(error) => Err(refusal(error)),
            ServerMessage::Hello(_) | ServerMessage::Registered(_) | ServerMessage::Auth(_) => {
                Err(Disconnect::Protocol("unexpected message while streaming").into())
            }
        }
    }

    /// Asks for a snapshot, giving up any transfer in progress.
    pub(crate) fn resync(&mut self, reason: ResyncReason) -> ClientMessage {
        self.reassembly.discard();
        ClientMessage::Resync(ResyncRequest {
            have: self.netmap.as_ref().map(|netmap| netmap.version),
            reason,
        })
    }

    /// Whether an update is half received.
    pub(crate) fn receiving(&self) -> bool {
        self.reassembly.in_progress()
    }

    /// Starts a [`Connect`] to `peer`, announcing `endpoints`.
    pub(crate) fn connect(
        &mut self,
        peer: DeviceId,
        endpoints: Vec<SocketAddr>,
        now: Instant,
    ) -> Result<(RequestId, ClientMessage), RequestError> {
        let id = self.request(Pending::Connect)?;
        self.pairs.touch(&[peer], now);
        Ok((
            id,
            ClientMessage::Connect(Connect {
                id,
                peer,
                endpoints,
            }),
        ))
    }

    /// Starts a lookup: answered from the netmap, the pairs or the cache of
    /// negative answers when they know, asked of the coordinator otherwise.
    pub(crate) fn lookup(
        &mut self,
        key: LookupKey,
        now: Instant,
    ) -> Result<LookupStart, RequestError> {
        if let Some(home) = self.home {
            let held = self
                .netmap
                .as_ref()
                .and_then(|netmap| netmap.peers.values().find(|peer| matches(peer, &key, home)))
                .or_else(|| self.pairs.find(&key, home));
            if let Some(peer) = held {
                let mut peer = peer.clone();
                peer.endpoints.clear();
                return Ok(LookupStart::Answered(Some(Box::new(peer))));
            }
        }
        if self.negative.contains(&key, now) {
            return Ok(LookupStart::Answered(None));
        }
        let id = self.request(Pending::Lookup(key.clone()))?;
        Ok(LookupStart::Ask(
            id,
            ClientMessage::Lookup(Lookup { id, by: key }),
        ))
    }

    /// Starts an admin call.
    pub(crate) fn admin(
        &mut self,
        call: AdminCall,
    ) -> Result<(RequestId, ClientMessage), RequestError> {
        let id = self.request(Pending::Admin)?;
        Ok((
            id,
            ClientMessage::Admin(Box::new(AdminRequest { id, call })),
        ))
    }

    /// Starts a login call.
    pub(crate) fn login(
        &mut self,
        call: LoginCall,
    ) -> Result<(RequestId, ClientMessage), RequestError> {
        let id = self.request(Pending::Login)?;
        Ok((
            id,
            ClientMessage::Login(Box::new(LoginRequest { id, call })),
        ))
    }

    fn login_result(&mut self, response: LoginResponse) -> Vec<Action> {
        match self.pending.remove(&response.id) {
            Some(Pending::Login) => vec![Action::Reply(response.id, Reply::Login(response.result))],
            Some(pending) => {
                self.pending.insert(response.id, pending);
                Vec::new()
            }
            None => Vec::new(),
        }
    }

    fn admin_result(
        &mut self,
        response: acequia_core::control::admin::AdminResponse,
    ) -> Vec<Action> {
        match self.pending.remove(&response.id) {
            Some(Pending::Admin) => vec![Action::Reply(response.id, Reply::Admin(response.result))],
            Some(pending) => {
                self.pending.insert(response.id, pending);
                Vec::new()
            }
            None => Vec::new(),
        }
    }

    /// Gives up a request that will never be sent.
    pub(crate) fn cancel(&mut self, id: RequestId) {
        self.pending.remove(&id);
    }

    /// Ends the on-demand pairs with `peers`; the message to send, if any
    /// existed.
    pub(crate) fn forget(&mut self, peers: &[DeviceId]) -> Option<ClientMessage> {
        let gone: Vec<DeviceId> = peers
            .iter()
            .copied()
            .filter(|&peer| self.pairs.remove(peer))
            .collect();
        (!gone.is_empty()).then_some(ClientMessage::Forget(Forget { peers: gone }))
    }

    /// Records traffic with `peers`, keeping their pairs alive.
    pub(crate) fn touch(&mut self, peers: &[DeviceId], now: Instant) {
        self.pairs.touch(peers, now);
    }

    /// Drops the pairs idle too long: tells the coordinator and the
    /// consumer.
    pub(crate) fn sweep(&mut self, now: Instant) -> Vec<Action> {
        let idle = self.pairs.sweep(now);
        if idle.is_empty() {
            return Vec::new();
        }
        vec![
            Action::Send(ClientMessage::Forget(Forget {
                peers: idle.clone(),
            })),
            Action::Emit(Event::OnDemand(OnDemand {
                upserts: Vec::new(),
                removed: idle,
            })),
        ]
    }

    fn request(&mut self, pending: Pending) -> Result<RequestId, RequestError> {
        if self.pending.len() >= MAX_PENDING {
            return Err(RequestError::Busy);
        }
        loop {
            self.next_request = self.next_request.wrapping_add(1);
            let id = RequestId(self.next_request);
            if let std::collections::hash_map::Entry::Vacant(slot) = self.pending.entry(id) {
                slot.insert(pending);
                return Ok(id);
            }
        }
    }

    fn connect_result(&mut self, result: ConnectResult) -> Vec<Action> {
        match self.pending.remove(&result.id) {
            Some(Pending::Connect) => vec![Action::Reply(
                result.id,
                Reply::Connect(ConnectReply {
                    outcome: result.outcome,
                    endpoints: result.endpoints,
                }),
            )],
            Some(pending @ (Pending::Lookup(_) | Pending::Admin | Pending::Login)) => {
                // Not ours to answer: keep waiting for the right kind.
                self.pending.insert(result.id, pending);
                Vec::new()
            }
            None => Vec::new(),
        }
    }

    fn lookup_result(&mut self, result: LookupResult, now: Instant) -> Result<Vec<Action>, End> {
        let key = match self.pending.remove(&result.id) {
            Some(Pending::Lookup(key)) => key,
            Some(pending @ (Pending::Connect | Pending::Admin | Pending::Login)) => {
                self.pending.insert(result.id, pending);
                return Ok(Vec::new());
            }
            None => return Ok(Vec::new()),
        };
        let answer = match result.answer {
            LookupAnswer::Found(peer) => {
                let home = self.home_or_violation()?;
                self.check_peer(&peer)?;
                if !matches(&peer, &key, home) {
                    return Err(Disconnect::Protocol("lookup answered with another device").into());
                }
                let inbound = self
                    .pairs
                    .get(peer.record.id())
                    .and_then(|pair| pair.inbound.clone());
                let mut entry_peer = (*peer).clone();
                entry_peer.endpoints.clear();
                let entry = OnDemandPeer {
                    peer: entry_peer,
                    outbound: true,
                    inbound,
                };
                let mut actions = self.upsert(entry, now);
                actions.push(Action::Reply(result.id, Reply::Lookup(Ok(Some(peer)))));
                return Ok(actions);
            }
            LookupAnswer::NotFound => {
                self.negative.insert(key, now);
                Ok(None)
            }
            LookupAnswer::Limited => Err(RequestError::Limited),
        };
        Ok(vec![Action::Reply(result.id, Reply::Lookup(answer))])
    }

    fn incoming(&mut self, incoming: Incoming, now: Instant) -> Result<Vec<Action>, End> {
        self.check_peer(&incoming.peer)?;
        let id = incoming.peer.record.id();
        let outbound = self.pairs.get(id).is_some_and(|pair| pair.outbound);
        let mut stored = incoming.peer.clone();
        stored.endpoints.clear();
        let entry = OnDemandPeer {
            peer: stored,
            outbound,
            inbound: Some(incoming.rules.clone()),
        };
        // Report the connection (it is the pair's announcement), then any
        // pair evicted for it.
        let mut actions = vec![Action::Emit(Event::Incoming(Box::new(incoming)))];
        if let Some(evicted) = self.pairs.upsert(entry, now) {
            actions.push(Action::Send(ClientMessage::Forget(Forget {
                peers: vec![evicted],
            })));
            actions.push(Action::Emit(Event::OnDemand(OnDemand {
                upserts: Vec::new(),
                removed: vec![evicted],
            })));
        }
        Ok(actions)
    }

    fn on_demand(&mut self, changes: OnDemand, now: Instant) -> Result<Vec<Action>, End> {
        for entry in &changes.upserts {
            self.check_peer(&entry.peer)?;
        }
        let mut out = OnDemand::default();
        for id in changes.removed {
            if self.pairs.remove(id) {
                out.removed.push(id);
            }
        }
        let mut actions = Vec::new();
        for entry in changes.upserts {
            if !entry.outbound && entry.inbound.is_none() {
                let id = entry.peer.record.id();
                if self.pairs.remove(id) {
                    out.removed.push(id);
                }
                continue;
            }
            if let Some(evicted) = self.pairs.upsert(entry.clone(), now) {
                actions.push(Action::Send(ClientMessage::Forget(Forget {
                    peers: vec![evicted],
                })));
                out.removed.push(evicted);
            }
            out.upserts.push(entry);
        }
        if !out.is_empty() {
            actions.push(Action::Emit(Event::OnDemand(out)));
        }
        Ok(actions)
    }

    /// Stores a pair and reports it, with any pair evicted for it.
    fn upsert(&mut self, entry: OnDemandPeer, now: Instant) -> Vec<Action> {
        let mut changes = OnDemand {
            upserts: vec![entry.clone()],
            removed: Vec::new(),
        };
        let mut actions = Vec::new();
        if let Some(evicted) = self.pairs.upsert(entry, now) {
            actions.push(Action::Send(ClientMessage::Forget(Forget {
                peers: vec![evicted],
            })));
            changes.removed.push(evicted);
        }
        actions.push(Action::Emit(Event::OnDemand(changes)));
        actions
    }

    fn home_or_violation(&self) -> Result<OrgId, End> {
        self.home
            .ok_or_else(|| Disconnect::Protocol("on-demand peer before identification").into())
    }

    /// Checks an on-demand peer: signed by the pinned organization and not
    /// the node itself. A record identical to one already held needs no new
    /// signature check.
    fn check_peer(&self, peer: &Peer) -> Result<(), End> {
        let Credentials::Device { device, org_key } = &self.credentials else {
            return Err(Disconnect::Protocol("on-demand peer before identification").into());
        };
        let id = peer.record.id();
        if id == *device {
            return Err(Disconnect::Protocol("on-demand peer is the node itself").into());
        }
        let known = self
            .pairs
            .get(id)
            .map(|pair| &pair.peer.record)
            .into_iter()
            .chain(
                self.netmap
                    .as_ref()
                    .and_then(|netmap| netmap.peers.get(&id))
                    .map(|peer| &peer.record),
            )
            .any(|record| *record == peer.record);
        if !known && peer.record.verify(&trust(*org_key)).is_err() {
            return Err(Disconnect::Protocol("on-demand peer with an invalid record").into());
        }
        Ok(())
    }

    fn chunk(&mut self, chunk: &NetmapChunk) -> Result<Vec<Action>, End> {
        let ack = ChunkAck {
            transfer: chunk.transfer,
            index: chunk.index,
        };
        match self.reassembly.push(chunk, self.home) {
            Ok(Step::Pending) => Ok(vec![Action::Send(ClientMessage::ChunkAck(ack))]),
            Ok(Step::Ignored) => Ok(Vec::new()),
            Ok(Step::Complete(payload)) => {
                let mut actions = vec![Action::Send(ClientMessage::ChunkAck(ack))];
                actions.extend(match *payload {
                    NetmapPayload::Snapshot(netmap) => self.snapshot(netmap)?,
                    NetmapPayload::Delta(delta) => self.delta(delta)?,
                });
                Ok(actions)
            }
            Err(ChunkError::TooLarge { size, limit }) => {
                // A snapshot would be refused the same way: no point asking.
                Err(Disconnect::NetmapTooLarge { size, limit }.into())
            }
            Err(error) => {
                tracing::warn!(%error, "netmap transfer failed; asking for a snapshot");
                Ok(vec![Action::Send(self.resync(ResyncReason::ApplyFailed))])
            }
        }
    }

    fn snapshot(&mut self, netmap: Netmap) -> Result<Vec<Action>, End> {
        let Credentials::Device { device, org_key } = &self.credentials else {
            return Err(Disconnect::Protocol("netmap before identification").into());
        };
        if netmap.node != *device {
            return Err(Disconnect::Protocol("netmap of another device").into());
        }
        // Records unchanged since the netmap held were verified already.
        netmap
            .verify_reusing(&trust(*org_key), self.netmap.as_deref())
            .map_err(Disconnect::InvalidNetmap)?;
        let version = netmap.version;
        let netmap = Arc::new(netmap);
        self.netmap = Some(Arc::clone(&netmap));
        self.negative.clear();
        Ok(vec![
            Action::Send(ClientMessage::Ack(NetmapAck { version })),
            Action::Emit(Event::Netmap {
                netmap,
                changes: None,
            }),
        ])
    }

    fn delta(&mut self, delta: NetmapDelta) -> Result<Vec<Action>, End> {
        let Credentials::Device { org_key, .. } = &self.credentials else {
            return Err(Disconnect::Protocol("delta before identification").into());
        };
        let trusted = trust(*org_key);
        let Some(netmap) = self.netmap.as_mut() else {
            return Ok(vec![Action::Send(self.resync(ResyncReason::StateLost))]);
        };
        let changes = delta.peer_changes();
        // Clones only while the consumer still holds the previous version.
        if let Err(error) = Arc::make_mut(netmap).apply(delta, &trusted) {
            tracing::warn!(%error, "netmap delta does not apply; asking for a snapshot");
            return Ok(vec![Action::Send(self.resync(ResyncReason::ApplyFailed))]);
        }
        let netmap = Arc::clone(netmap);
        self.negative.clear();
        Ok(vec![
            Action::Send(ClientMessage::Ack(NetmapAck {
                version: netmap.version,
            })),
            Action::Emit(Event::Netmap {
                netmap,
                changes: Some(changes),
            }),
        ])
    }
}

/// Organizations whose records this node accepts.
fn trust(org_key: OrgPublicKey) -> TrustedOrgs {
    [org_key].into_iter().collect()
}

/// How the session reacts to a coordinator error: refusals about this
/// device or protocol are final, the rest is retried.
pub(crate) fn refusal(error: ControlError) -> End {
    match error {
        ControlError::EnrollRejected(LoginRejection::Limited | LoginRejection::Internal) => {
            End::Retry(Disconnect::Refused(error))
        }
        ControlError::UnsupportedVersion { .. }
        | ControlError::InviteRejected(_)
        | ControlError::DeviceNameTaken { .. }
        | ControlError::DeviceKeyTaken
        | ControlError::KeyMismatch
        | ControlError::EnrollRejected(_) => End::Stop(Stop::Refused(error)),
        ControlError::NotAuthenticated
        | ControlError::AlreadyAuthenticated
        | ControlError::UnexpectedMessage
        | ControlError::Internal => End::Retry(Disconnect::Refused(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use acequia_core::control::{
        AuthRejection, CHUNK_SIZE, InviteRejection, PeerEndpoints, TransferId, VersionRange, split,
    };
    use acequia_core::{
        DeviceId, DeviceName, DeviceRecord, InviteCode, LocalId, NetmapVersion, NodeDns, OrgDomain,
        OrgSigningKey, Peer, SignedDeviceRecord, UserId,
    };

    use std::time::Duration;

    use super::*;

    const ME: u8 = 1;

    /// An organization, this device and its peers.
    struct World {
        org: OrgSigningKey,
    }

    impl World {
        fn new() -> Self {
            Self {
                org: OrgSigningKey::from_secret(&[7; 32]),
            }
        }

        /// Another organization: its records do not verify here.
        fn new_other() -> Self {
            Self {
                org: OrgSigningKey::from_secret(&[8; 32]),
            }
        }

        fn device(&self, n: u8) -> DeviceId {
            DeviceId::new(self.org.public_key().org_id(), LocalId::from([n; 16]))
        }

        fn key(n: u8) -> DevicePublicKey {
            DevicePublicKey::from([n; 32])
        }

        fn record(&self, n: u8) -> SignedDeviceRecord {
            DeviceRecord {
                id: self.device(n),
                name: DeviceName::try_from(format!("dev{n}")).unwrap(),
                public_key: Self::key(n),
            }
            .sign(&self.org)
            .unwrap()
        }

        fn owner(&self) -> UserId {
            UserId::new(self.org.public_key().org_id(), LocalId::from([99; 16]))
        }

        fn registered(&self) -> Credentials {
            Credentials::Device {
                device: self.device(ME),
                org_key: self.org.public_key(),
            }
        }

        fn invite() -> Credentials {
            Credentials::Invite {
                code: InviteCode::generate(LocalId::from([5; 16])).unwrap(),
                name: DeviceName::try_from("dev1").unwrap(),
                org_key: None,
            }
        }

        fn config(max_netmap_bytes: usize) -> SessionConfig {
            let keys = acequia_core::StaticKeypair::from_secret(&[3; 32]);
            let mut config = SessionConfig::new(
                "127.0.0.1:7447".parse().unwrap(),
                keys.coordinator_key(),
                keys,
            );
            config.max_netmap_bytes = max_netmap_bytes;
            config.outbound_budget = 100;
            config.max_on_demand = 3;
            config
        }

        fn state(credentials: Credentials, netmap: Option<Netmap>) -> State {
            let held = Held {
                netmap: netmap.map(Arc::new),
                on_demand: Vec::new(),
            };
            State::new(credentials, held, Self::key(ME), &Self::config(1 << 20))
        }

        fn peer(&self, n: u8) -> Peer {
            Peer {
                record: self.record(n),
                owner: Some(self.owner()),
                groups: BTreeSet::new(),
                endpoints: Vec::new(),
            }
        }

        fn netmap(&self, version: u64, peers: &[u8]) -> Netmap {
            Netmap {
                node: self.device(ME),
                version: NetmapVersion(version),
                peers: peers
                    .iter()
                    .map(|&n| {
                        let peer = Peer {
                            record: self.record(n),
                            owner: Some(self.owner()),
                            groups: BTreeSet::new(),
                            endpoints: Vec::new(),
                        };
                        (self.device(n), peer)
                    })
                    .collect::<BTreeMap<_, _>>(),
                rules: BTreeSet::new(),
                dns: NodeDns {
                    blocklists: BTreeSet::new(),
                    upstream: Vec::new(),
                    allowed: std::collections::BTreeSet::new(),
                },
                outbound: acequia_core::OutboundMode::Ahead,
                access: acequia_core::NodeAccess::default(),
                names: acequia_core::DirectoryNames::default(),
            }
        }

        fn hello(&self) -> ServerMessage {
            ServerMessage::Hello(Box::new(ServerHello {
                version: ProtocolVersion::V1,
                org_key: self.org.public_key(),
                domain: OrgDomain::try_from("acme.example").unwrap(),
            }))
        }

        fn registration(&self, key: u8) -> Box<Registration> {
            let record = DeviceRecord {
                id: self.device(ME),
                name: DeviceName::try_from("dev1").unwrap(),
                public_key: Self::key(key),
            }
            .sign(&self.org)
            .unwrap();
            Box::new(Registration {
                record,
                owner: self.owner(),
                org_key: self.org.public_key(),
                domain: OrgDomain::try_from("acme.example").unwrap(),
            })
        }
    }

    fn sent(actions: &[Action]) -> Vec<&ClientMessage> {
        actions
            .iter()
            .filter_map(|action| match action {
                Action::Send(message) => Some(message),
                Action::Emit(_)
                | Action::Reply(..)
                | Action::Notice(_)
                | Action::PostureRequired(_)
                | Action::Relay(_)
                | Action::Coordinators(_)
                | Action::NextCoordinatorKey(_)
                | Action::AnalyticsPolicy(_)
                | Action::AnalyticsAck(_)
                | Action::RuleTags(_)
                | Action::DnsLists(_)
                | Action::DnsRules(_)
                | Action::NextDeviceKey(..) => None,
            })
            .collect()
    }

    fn on_demand_events(actions: &[Action]) -> Vec<&OnDemand> {
        actions
            .iter()
            .filter_map(|action| match action {
                Action::Emit(Event::OnDemand(changes)) => Some(changes),
                Action::Emit(_)
                | Action::Send(_)
                | Action::Reply(..)
                | Action::Notice(_)
                | Action::PostureRequired(_)
                | Action::Relay(_)
                | Action::Coordinators(_)
                | Action::NextCoordinatorKey(_)
                | Action::AnalyticsPolicy(_)
                | Action::AnalyticsAck(_)
                | Action::RuleTags(_)
                | Action::DnsLists(_)
                | Action::DnsRules(_)
                | Action::NextDeviceKey(..) => None,
            })
            .collect()
    }

    #[test]
    fn lookups_answer_locally_then_ask_and_cache_misses() {
        let world = World::new();
        let mut state = World::state(world.registered(), Some(world.netmap(1, &[2])));
        let now = Instant::now();
        let name = |n: &str| LookupKey::Name(DeviceName::try_from(n).unwrap());
        // A netmap peer answers without the coordinator.
        assert!(matches!(
            state.lookup(name("dev2"), now).unwrap(),
            LookupStart::Answered(Some(peer)) if peer.record.id() == world.device(2)
        ));
        // An unknown one is asked; not found is remembered for a while.
        let LookupStart::Ask(id, _) = state.lookup(name("ghost"), now).unwrap() else {
            panic!("expected a request");
        };
        let actions = state
            .handle(ServerMessage::LookupResult(LookupResult {
                id,
                answer: LookupAnswer::NotFound,
            }))
            .unwrap();
        assert!(matches!(
            actions.as_slice(),
            [Action::Reply(answered, Reply::Lookup(Ok(None)))] if *answered == id
        ));
        assert!(matches!(
            state
                .lookup(name("ghost"), now + Duration::from_secs(29))
                .unwrap(),
            LookupStart::Answered(None)
        ));
        assert!(matches!(
            state
                .lookup(name("ghost"), now + Duration::from_secs(31))
                .unwrap(),
            LookupStart::Ask(..)
        ));

        // A found peer becomes an outbound on-demand pair.
        let LookupStart::Ask(id, _) = state.lookup(name("dev5"), now).unwrap() else {
            panic!("expected a request");
        };
        let actions = state
            .handle(ServerMessage::LookupResult(LookupResult {
                id,
                answer: LookupAnswer::Found(Box::new(world.peer(5))),
            }))
            .unwrap();
        assert_eq!(on_demand_events(&actions).len(), 1);
        assert!(state.pairs().get(world.device(5)).unwrap().outbound);
        assert!(matches!(
            state.lookup(name("dev5"), now).unwrap(),
            LookupStart::Answered(Some(_))
        ));

        // An answer naming another device is a protocol violation.
        let LookupStart::Ask(id, _) = state.lookup(name("dev6"), now).unwrap() else {
            panic!("expected a request");
        };
        assert!(matches!(
            state.handle(ServerMessage::LookupResult(LookupResult {
                id,
                answer: LookupAnswer::Found(Box::new(world.peer(7))),
            })),
            Err(End::Retry(Disconnect::Protocol(_)))
        ));
    }

    #[test]
    fn incoming_and_on_demand_changes_update_the_pairs() {
        let world = World::new();
        let mut state = World::state(world.registered(), Some(world.netmap(1, &[])));
        let rules = BTreeSet::from([acequia_core::InboundRule {
            from: acequia_core::Subject::Device(world.device(4)),
            protocol: acequia_core::Protocol::Tcp,
            ports: acequia_core::PortRange::single(22),
        }]);
        let actions = state
            .handle(ServerMessage::Incoming(Box::new(Incoming {
                peer: world.peer(4),
                rules: rules.clone(),
            })))
            .unwrap();
        assert!(matches!(
            actions.first(),
            Some(Action::Emit(Event::Incoming(_)))
        ));
        let pair = state.pairs().get(world.device(4)).unwrap();
        assert_eq!(pair.inbound.as_ref(), Some(&rules));
        assert!(!pair.outbound);
        // Endpoints of an on-demand peer are passed on.
        let push = ServerMessage::PeerEndpoints(PeerEndpoints {
            peer: world.device(4),
            endpoints: Vec::new(),
        });
        assert_eq!(state.handle(push).unwrap().len(), 1);

        // The coordinator ends the pair: reported as removed.
        let actions = state
            .handle(ServerMessage::OnDemand(OnDemand {
                upserts: Vec::new(),
                removed: vec![world.device(4), world.device(9)],
            }))
            .unwrap();
        assert_eq!(
            on_demand_events(&actions),
            [&OnDemand {
                upserts: Vec::new(),
                removed: vec![world.device(4)],
            }]
        );
        assert!(state.pairs().get(world.device(4)).is_none());

        // An incoming record that fails verification disconnects.
        let mut forged = world.peer(5);
        forged.record = World::new_other().record(5);
        assert!(matches!(
            state.handle(ServerMessage::Incoming(Box::new(Incoming {
                peer: forged,
                rules: BTreeSet::new(),
            }))),
            Err(End::Retry(Disconnect::Protocol(_)))
        ));
        // So does an incoming "peer" that is the node itself.
        assert!(matches!(
            state.handle(ServerMessage::Incoming(Box::new(Incoming {
                peer: world.peer(ME),
                rules: BTreeSet::new(),
            }))),
            Err(End::Retry(Disconnect::Protocol(_)))
        ));
    }

    #[test]
    fn pairs_are_bounded_redeclared_and_swept() {
        let world = World::new();
        let mut state = World::state(world.registered(), None);
        let start = Instant::now();
        for n in 2..=4 {
            state
                .handle(ServerMessage::Incoming(Box::new(Incoming {
                    peer: world.peer(n),
                    rules: BTreeSet::new(),
                })))
                .unwrap();
        }
        // A fourth pair evicts the least recently used one and tells the
        // coordinator.
        state.touch(
            &[world.device(2), world.device(3)],
            start + Duration::from_secs(5),
        );
        let actions = state
            .handle(ServerMessage::Incoming(Box::new(Incoming {
                peer: world.peer(5),
                rules: BTreeSet::new(),
            })))
            .unwrap();
        assert!(sent(&actions).contains(&&ClientMessage::Forget(Forget {
            peers: vec![world.device(4)],
        })));

        // Reconnecting re-declares what is held.
        let (_, request) = state.hello(world.hello()).unwrap();
        let ClientMessage::Authenticate(auth) = request else {
            panic!("expected an authentication");
        };
        assert_eq!(auth.outbound_budget, 100);
        let held: Vec<DeviceId> = auth.on_demand.iter().map(|pair| pair.peer).collect();
        assert_eq!(held, [world.device(2), world.device(3), world.device(5)]);
        assert!(
            auth.on_demand
                .iter()
                .all(|pair| pair.inbound && !pair.outbound)
        );

        // Idle pairs are forgotten on both ends.
        let actions = state.sweep(start + Duration::from_mins(31));
        assert_eq!(sent(&actions).len(), 1);
        assert_eq!(on_demand_events(&actions)[0].removed.len(), 3);
    }

    fn emitted_netmap(actions: &[Action]) -> Option<&Arc<Netmap>> {
        actions.iter().find_map(|action| match action {
            Action::Emit(Event::Netmap { netmap, .. }) => Some(netmap),
            Action::Emit(_)
            | Action::Send(_)
            | Action::Reply(..)
            | Action::Notice(_)
            | Action::PostureRequired(_)
            | Action::Relay(_)
            | Action::Coordinators(_)
            | Action::NextCoordinatorKey(_)
            | Action::AnalyticsPolicy(_)
            | Action::AnalyticsAck(_)
            | Action::RuleTags(_)
            | Action::DnsLists(_)
            | Action::DnsRules(_)
            | Action::NextDeviceKey(..) => None,
        })
    }

    #[test]
    fn refusals_about_the_device_stop_and_the_rest_retry() {
        let stops = [
            ControlError::UnsupportedVersion {
                supported: VersionRange {
                    min: ProtocolVersion(2),
                    max: ProtocolVersion(2),
                },
            },
            ControlError::InviteRejected(InviteRejection::Expired),
            ControlError::DeviceNameTaken {
                name: DeviceName::try_from("dev1").unwrap(),
            },
            ControlError::DeviceKeyTaken,
            ControlError::KeyMismatch,
        ];
        for error in stops {
            assert!(
                matches!(refusal(error.clone()), End::Stop(Stop::Refused(ref e)) if *e == error),
                "{error:?} should stop"
            );
        }
        let retries = [
            ControlError::NotAuthenticated,
            ControlError::AlreadyAuthenticated,
            ControlError::UnexpectedMessage,
            ControlError::Internal,
        ];
        for error in retries {
            assert!(
                matches!(refusal(error.clone()), End::Retry(Disconnect::Refused(ref e)) if *e == error),
                "{error:?} should retry"
            );
        }
    }

    #[test]
    fn rejections_while_streaming_stop_for_good() {
        let world = World::new();
        let mut state = World::state(world.registered(), None);
        for reason in [
            AuthRejection::Revoked,
            AuthRejection::UnknownDevice,
            AuthRejection::KeyMismatch,
        ] {
            let rejected = ServerMessage::Auth(AuthResult::Rejected(reason));
            assert!(matches!(
                state.handle(rejected),
                Err(End::Stop(Stop::Rejected(r))) if r == reason
            ));
        }
        assert!(matches!(
            state.handle(ServerMessage::Error(ControlError::Internal)),
            Err(End::Retry(Disconnect::Refused(ControlError::Internal)))
        ));
    }

    #[test]
    fn the_hello_picks_the_request_and_checks_the_organization() {
        let world = World::new();
        let held = world.netmap(4, &[2]);
        let mut state = World::state(world.registered(), Some(held));
        let (version, request) = state.hello(world.hello()).unwrap();
        assert_eq!(version, ProtocolVersion::V1);
        assert_eq!(
            request,
            ClientMessage::Authenticate(Authenticate {
                device: world.device(ME),
                netmap: Some(NetmapVersion(4)),
                outbound_budget: 100,
                on_demand: Vec::new(),
            })
        );

        let other = OrgSigningKey::from_secret(&[8; 32]);
        let mut foreign = World::state(
            Credentials::Device {
                device: world.device(ME),
                org_key: other.public_key(),
            },
            None,
        );
        assert!(matches!(
            foreign.hello(world.hello()),
            Err(End::Stop(Stop::OrgKeyMismatch { .. }))
        ));

        let mut invited = World::state(World::invite(), None);
        let (_, request) = invited.hello(world.hello()).unwrap();
        assert!(
            matches!(request, ClientMessage::Redeem(ref redeem) if redeem.public_key == World::key(ME))
        );

        let refused = ServerMessage::Error(ControlError::UnsupportedVersion {
            supported: ProtocolVersion::SUPPORTED,
        });
        assert!(matches!(
            invited.hello(refused),
            Err(End::Stop(Stop::Refused(_)))
        ));
    }

    #[test]
    fn a_netmap_of_another_device_is_not_a_base() {
        let world = World::new();
        let mut held = world.netmap(4, &[2]);
        held.node = world.device(3);
        let state = World::state(world.registered(), Some(held));
        assert!(state.netmap().is_none());
    }

    #[test]
    fn registering_switches_the_credentials_to_the_device() {
        let world = World::new();
        let mut state = World::state(World::invite(), None);
        state.hello(world.hello()).unwrap();
        let events = state
            .identified(ServerMessage::Registered(world.registration(ME)))
            .unwrap();
        assert!(matches!(
            events.as_slice(),
            [Event::Registered(_), Event::Connected { .. }]
        ));
        assert_eq!(*state.credentials(), world.registered());
        // The next connection authenticates as the device.
        let (_, request) = state.hello(world.hello()).unwrap();
        assert!(matches!(request, ClientMessage::Authenticate(_)));
        // And netmaps for it are now accepted.
        let actions = state
            .handle(ServerMessage::Snapshot(Box::new(world.netmap(1, &[2]))))
            .unwrap();
        assert_eq!(
            sent(&actions),
            [&ClientMessage::Ack(NetmapAck {
                version: NetmapVersion(1)
            })]
        );
    }

    #[test]
    fn a_registration_in_another_organization_than_the_hello_is_refused() {
        let world = World::new();
        let other = World::new_other();
        let mut state = World::state(World::invite(), None);
        state.hello(world.hello()).unwrap();
        // Signed by its own organization, but not the one that said hello.
        assert!(matches!(
            state.identified(ServerMessage::Registered(other.registration(ME))),
            Err(End::Retry(Disconnect::Protocol(_)))
        ));
        assert!(matches!(state.credentials(), Credentials::Invite { .. }));
        // Without a hello no registration is taken either.
        let mut state = World::state(World::invite(), None);
        assert!(matches!(
            state.identified(ServerMessage::Registered(world.registration(ME))),
            Err(End::Retry(Disconnect::Protocol(_)))
        ));
    }

    #[test]
    fn an_invite_pinning_another_organization_never_sends_its_code() {
        let world = World::new();
        let other = World::new_other();
        let pinned = |org_key| {
            let Credentials::Invite { code, name, .. } = World::invite() else {
                unreachable!()
            };
            Credentials::Invite {
                code,
                name,
                org_key: Some(org_key),
            }
        };
        let mut state = World::state(pinned(other.org.public_key()), None);
        assert!(matches!(
            state.hello(world.hello()),
            Err(End::Stop(Stop::OrgKeyMismatch { .. }))
        ));
        let mut state = World::state(pinned(world.org.public_key()), None);
        let (_, request) = state.hello(world.hello()).unwrap();
        assert!(matches!(request, ClientMessage::Redeem(_)));
    }

    #[test]
    fn a_registration_for_another_key_is_refused() {
        let world = World::new();
        let mut state = World::state(World::invite(), None);
        assert!(matches!(
            state.identified(ServerMessage::Registered(world.registration(9))),
            Err(End::Retry(Disconnect::Protocol(_)))
        ));
        assert!(matches!(state.credentials(), Credentials::Invite { .. }));
        // A netmap before identification is a protocol violation.
        assert!(matches!(
            state.handle(ServerMessage::Snapshot(Box::new(world.netmap(1, &[])))),
            Err(End::Retry(Disconnect::Protocol(_)))
        ));
    }

    #[test]
    fn a_delta_that_does_not_apply_asks_for_a_snapshot() {
        let world = World::new();
        let mut state = World::state(world.registered(), Some(world.netmap(4, &[2])));
        // Based on a version the node does not hold.
        let unrelated = world.netmap(2, &[2]).diff(&world.netmap(5, &[2, 3]));
        let actions = state
            .handle(ServerMessage::Delta(Box::new(unrelated)))
            .unwrap();
        assert_eq!(
            sent(&actions),
            [&ClientMessage::Resync(ResyncRequest {
                have: Some(NetmapVersion(4)),
                reason: ResyncReason::ApplyFailed,
            })]
        );
        assert!(emitted_netmap(&actions).is_none());
        assert_eq!(state.netmap().unwrap().version, NetmapVersion(4));

        // One that follows applies, is acknowledged and reported.
        let next = world.netmap(4, &[2]).diff(&world.netmap(5, &[2, 3]));
        let actions = state.handle(ServerMessage::Delta(Box::new(next))).unwrap();
        assert_eq!(
            sent(&actions),
            [&ClientMessage::Ack(NetmapAck {
                version: NetmapVersion(5)
            })]
        );
        assert_eq!(
            **emitted_netmap(&actions).unwrap(),
            world.netmap(5, &[2, 3])
        );

        // Without any netmap, a delta asks for a snapshot as lost state.
        let mut empty = World::state(world.registered(), None);
        let delta = world.netmap(5, &[2]).diff(&world.netmap(6, &[]));
        let actions = empty.handle(ServerMessage::Delta(Box::new(delta))).unwrap();
        assert!(matches!(
            sent(&actions).as_slice(),
            [ClientMessage::Resync(ResyncRequest {
                have: None,
                reason: ResyncReason::StateLost
            })]
        ));
    }

    #[test]
    fn an_unverifiable_snapshot_disconnects() {
        let world = World::new();
        let mut state = World::state(world.registered(), None);
        let mut netmap = world.netmap(1, &[2]);
        let stray = netmap.peers.remove(&world.device(2)).unwrap();
        netmap.peers.insert(world.device(3), stray);
        assert!(matches!(
            state.handle(ServerMessage::Snapshot(Box::new(netmap))),
            Err(End::Retry(Disconnect::InvalidNetmap(_)))
        ));
        assert!(state.netmap().is_none());
    }

    #[test]
    fn endpoints_of_unknown_peers_are_dropped() {
        let world = World::new();
        let mut state = World::state(world.registered(), Some(world.netmap(1, &[2])));
        let push = |n| {
            ServerMessage::PeerEndpoints(PeerEndpoints {
                peer: world.device(n),
                endpoints: Vec::new(),
            })
        };
        assert_eq!(state.handle(push(2)).unwrap().len(), 1);
        assert!(state.handle(push(3)).unwrap().is_empty());
    }

    /// A snapshot as the coordinator would chunk it.
    fn chunked(netmap: Netmap, transfer: u64, size: usize) -> Vec<NetmapChunk> {
        let bytes = NetmapPayload::Snapshot(netmap).encode(None).unwrap();
        split(TransferId(transfer), &bytes, size)
    }

    #[test]
    fn chunked_snapshots_apply_only_once_complete() {
        let world = World::new();
        let mut state = World::state(world.registered(), None);
        let netmap = world.netmap(3, &[2, 3, 4, 5]);
        let chunks = chunked(netmap.clone(), 1, 100);
        assert!(chunks.len() > 3);
        let last = chunks.len() - 1;
        for (at, chunk) in chunks.into_iter().enumerate() {
            let index = chunk.index;
            let actions = state.handle(ServerMessage::Chunk(chunk)).unwrap();
            let ack = ClientMessage::ChunkAck(ChunkAck {
                transfer: TransferId(1),
                index,
            });
            if at < last {
                assert_eq!(sent(&actions), [&ack]);
                assert!(state.netmap().is_none(), "applied before the last chunk");
            } else {
                let version = NetmapVersion(3);
                assert_eq!(
                    sent(&actions),
                    [&ack, &ClientMessage::Ack(NetmapAck { version })]
                );
                assert_eq!(**emitted_netmap(&actions).unwrap(), netmap);
            }
        }
        assert_eq!(**state.netmap().unwrap(), netmap);
    }

    #[test]
    fn a_broken_transfer_keeps_the_old_netmap_and_resyncs() {
        let world = World::new();
        let held = world.netmap(2, &[2]);
        let mut state = World::state(world.registered(), Some(held.clone()));
        let mut chunks = chunked(world.netmap(3, &[2, 3, 4]), 1, 100).into_iter();
        state
            .handle(ServerMessage::Chunk(chunks.next().unwrap()))
            .unwrap();
        let _lost = chunks.next();
        let actions = state
            .handle(ServerMessage::Chunk(chunks.next().unwrap()))
            .unwrap();
        assert_eq!(
            sent(&actions),
            [&ClientMessage::Resync(ResyncRequest {
                have: Some(NetmapVersion(2)),
                reason: ResyncReason::ApplyFailed,
            })]
        );
        assert_eq!(**state.netmap().unwrap(), held);
        // The rest of the abandoned transfer is ignored.
        for chunk in chunks {
            assert!(
                state
                    .handle(ServerMessage::Chunk(chunk))
                    .unwrap()
                    .is_empty()
            );
        }

        // A single-frame snapshot in the middle of a transfer replaces it.
        let mut chunks = chunked(world.netmap(4, &[2, 3]), 2, 100).into_iter();
        state
            .handle(ServerMessage::Chunk(chunks.next().unwrap()))
            .unwrap();
        let fresh = world.netmap(5, &[3]);
        state
            .handle(ServerMessage::Snapshot(Box::new(fresh.clone())))
            .unwrap();
        assert!(
            state
                .handle(ServerMessage::Chunk(chunks.next().unwrap()))
                .unwrap()
                .is_empty()
        );
        assert_eq!(**state.netmap().unwrap(), fresh);

        // A lost connection drops a transfer in progress too.
        let mut chunks = chunked(world.netmap(6, &[2]), 3, 100).into_iter();
        state
            .handle(ServerMessage::Chunk(chunks.next().unwrap()))
            .unwrap();
        state.connection_lost();
        assert!(
            state
                .handle(ServerMessage::Chunk(chunks.next().unwrap()))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn transfers_over_the_limit_disconnect_before_buffering() {
        let world = World::new();
        let mut state = State::new(
            world.registered(),
            Held::default(),
            World::key(ME),
            &World::config(1_000),
        );

        let chunk = NetmapChunk {
            transfer: TransferId(1),
            index: 0,
            count: 64,
            size: 64 * u64::try_from(CHUNK_SIZE).unwrap(),
            data: vec![0; 16],
        };
        assert!(matches!(
            state.handle(ServerMessage::Chunk(chunk)),
            Err(End::Retry(Disconnect::NetmapTooLarge { limit: 1_000, .. }))
        ));
    }
}
