//! One node's control session: hello, then registration or
//! authentication, then streaming netmap updates until the session ends.
//!
//! The session task is the only writer of its node's stream, so everything
//! it sends (netmaps, endpoint pushes, answers, delivered messages) reaches
//! the node in the order the task produced it.
//!
//! On-demand pairs (devices the node looked up or connected to, devices
//! that connected to it) are kept here, in memory only: never written to
//! the database, never logged (logs name sessions, not peers). They are
//! revalidated against the policy whenever the directory revision may have
//! affected the node, and the node is told at once of every pair that
//! changed or ended.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use acequia_core::control::admin::{AdminError, AdminRequest, AdminResponse, Field, Problem};
use acequia_core::control::{
    Approval, AuthRejection, AuthResult, Authenticate, CHUNK_SIZE, ChunkAck, ClientMessage,
    Connect, ConnectOutcome, ConnectResult, ControlError, CoordinatorList, DecodeError,
    DnsFilterLock, EndpointReport, Enroll, Envelope, Forget, HeldPair, Incoming, InviteRejection,
    LoginCall, LoginRejection, LoginReply, LoginRequest, LoginResponse, Lookup, LookupAnswer,
    LookupResult, NetmapAck, NetmapChunk, NetmapPayload, NextCoordinatorKey, NextDeviceKey,
    NextDeviceKeyAnswer, OnDemand, OnDemandPeer, PeerEndpoints, ProtocolVersion, Reauthentication,
    RedeemInvite, RelayOffer, RotateDeviceKey, ServerHello, ServerMessage, Suspension, TransferId,
    encode_value, split,
};
use acequia_core::{
    CoordinatorKey, DeviceId, DevicePublicKey, Netmap, NetmapVersion, OrgId, PostureReport,
    PostureRequired,
};
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zudp::{PeerAddr, RawBytes};

use super::router::{DeliverError, Mailbox};
use super::sources::Source;
use super::{Shared, decode, deliver_notices, encode, tell_exit_presence};
use crate::analytics::AnalyticsAckOutcome;
use crate::error::Error;
use crate::metrics::{SessionGauge, SessionState};
use crate::model::Clock;
use crate::service::{Admission, NetmapUpdate};
use acequia_core::control::analytics::{AnalyticsAck, AnalyticsReport};

/// Posture reports a session may send per second, sustained (one every
/// ten seconds), and in a burst (reconnecting, checks flapping).
const POSTURE_PER_SEC: f64 = 0.1;
const POSTURE_BURST: u32 = 10;
/// Analytics reports a session may send per second, sustained (one every
/// 30 seconds; a week of backlog is seven messages).
const ANALYTICS_PER_SEC: f64 = 1.0 / 30.0;
/// Analytics reports a session may send in a burst.
const ANALYTICS_BURST: u32 = 10;
/// Longest a report waits for the flush that stores it; past it the node
/// is not answered and sends again.
const ANALYTICS_ACK_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// Underlay endpoints a node may report at once.
const MAX_ENDPOINTS: usize = 16;

/// How often the upkeep of a device (its key's age, its person's proof) is
/// looked at when no change says to.
const UPKEEP_INTERVAL: std::time::Duration = std::time::Duration::from_mins(10);
/// How long until a node that was asked to replace its key and did not is
/// asked again.
const ROTATION_RETRY: std::time::Duration = std::time::Duration::from_hours(1);

/// How long a send that failed waits for the dispatcher to say the node
/// moved before the session gives up on it.
const MIGRATION_GRACE: std::time::Duration = std::time::Duration::from_millis(500);

/// Chunks of a transfer sent and not yet acknowledged. About 400 fragments
/// in flight: far below zudp's per-stream buffer of 1 024 sent frames, so
/// every lost fragment can still be retransmitted.
const CHUNK_WINDOW: usize = 4;

/// Identifies a session in logs (never the node's address).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub(super) struct SessionId(pub(super) u64);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "s{}", self.0)
    }
}

/// What reaches a session task.
#[derive(Debug)]
pub(super) enum Input {
    /// A control frame from the node.
    Frame(Bytes),
    /// The node's transport moved to another address.
    Migrated(PeerAddr),
    /// A message for the node from elsewhere in the coordinator.
    Push(Box<ServerMessage>),
    /// A resync the node asked for over its rate, due now.
    Resync,
    /// Endpoints the node reported over its rate, due now.
    Endpoints,
}

/// Snapshots a node may ask for (`Resync`) per second, sustained: each one
/// is a whole netmap computed and sent. Requests past it are coalesced into
/// one, sent when the bucket allows.
const RESYNC_PER_SEC: f64 = 0.2;
/// Snapshots a node may ask for in a burst.
const RESYNC_BURST: u32 = 3;
/// Acknowledgements a node may send per second, sustained; more are
/// dropped (a later one supersedes them).
const ACK_PER_SEC: u32 = 10;
/// Acknowledgements a node may send in a burst.
const ACK_BURST: u32 = 50;
/// Endpoint reports a node may send per second, sustained: each one is
/// pushed to every session watching it, here and on other replicas.
/// Reports past it are coalesced: the latest is applied when the bucket
/// allows.
const ENDPOINTS_PER_SEC: u32 = 1;
/// Endpoint reports a node may send in a burst (a network change can take
/// a few to settle).
const ENDPOINTS_BURST: u32 = 5;

/// Whether the session goes on after a step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use]
enum Flow {
    Continue,
    /// End after letting the last message reach the node.
    Linger,
    /// End now.
    Close,
}

/// Where the session is in the protocol.
#[derive(Debug)]
enum Phase {
    /// Waiting for the hello.
    Hello,
    /// Waiting for a registration or authentication.
    Identify,
    /// A device is registered or authenticated and waits for an admin's
    /// approval, for its person to prove it is theirs again or for their
    /// suspension to be lifted: no netmap, relay, endpoints or requests
    /// until then.
    Waiting(Box<Waiting>),
    /// A device is registered or authenticated.
    Streaming(Box<Streaming>),
}

/// What a waiting device waits for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WaitsFor {
    /// An admin's approval.
    Approval,
    /// Its person proving it is theirs (or an admin renewing it).
    Proof,
    /// Its person's suspension being lifted.
    Reactivation,
}

impl WaitsFor {
    /// What a node is told when this is over.
    fn over(self) -> ServerMessage {
        match self {
            Self::Approval => ServerMessage::Approval(Approval::Approved),
            Self::Proof => ServerMessage::Reauthentication(Reauthentication::default()),
            Self::Reactivation => ServerMessage::Suspension(Suspension::default()),
        }
    }
}

/// State of a session whose device waits to be let in. Memory only.
#[derive(Debug)]
struct Waiting {
    device: DeviceId,
    waits_for: WaitsFor,
    /// Woken when the device's netmap may have changed (approval changes
    /// it) or a message for it arrives.
    mailbox: Arc<Mailbox>,
    /// What [`Session::stream`] gets once the device is approved.
    budget: u32,
    held: Vec<HeldPair>,
}

/// State of an authenticated session. Memory only.
#[derive(Debug)]
struct Streaming {
    device: DeviceId,
    /// Version of the last netmap or delta sent; the node holds it once
    /// that message arrives (the stream is reliable and ordered).
    sent: Option<NetmapVersion>,
    /// Peers of the netmap last sent, sorted; shared with the netmap cache
    /// and the router.
    peers: Arc<[DeviceId]>,
    mailbox: Arc<Mailbox>,
    /// The chunked update being sent, if any.
    outgoing: Option<Outgoing>,
    /// The netmap may have changed while a transfer was in flight; sync
    /// once it completes.
    behind: bool,
    /// Outbound peers the node accepts ahead of time, capped by this
    /// coordinator's limit.
    budget: u32,
    pairs: Pairs,
    limiter: Limiter,
    /// The posture checks last asked of the node.
    required: Option<PostureRequired>,
    /// Posture reports: periodic, so a tight bucket of their own.
    posture_limiter: Limiter,
    /// Snapshots asked for with `Resync`.
    resync_limiter: Limiter,
    /// A resync over the rate is waiting for its turn.
    resync_deferred: bool,
    /// Acknowledgements.
    ack_limiter: Limiter,
    /// Endpoint reports.
    endpoints_limiter: Limiter,
    /// The latest report over the rate, waiting for its turn.
    endpoints_deferred: Option<Vec<SocketAddr>>,
    /// The version the node last acknowledged and the coordinator stored.
    acked: Option<NetmapVersion>,
    /// Analytics reports.
    analytics_limiter: Limiter,
    /// The analytics policy version last pushed.
    analytics_sent: Option<u32>,
    /// Digest of the rule tags last pushed.
    rule_tags_sent: Option<[u8; 32]>,
    /// Digest of the block lists last explained.
    dns_lists_sent: Option<[u8; 32]>,
    /// Digest of the DNS rules last given.
    dns_rules_sent: Option<[u8; 32]>,
    /// Whether the node was told its filter stays on.
    dns_filter_lock_sent: Option<DnsFilterLock>,
    /// When the node was last asked to replace its key.
    rotation_asked: Option<Instant>,
    /// When the device's upkeep was last looked at.
    upkeep_at: Instant,
}

/// One on-demand pair as the node holds it.
#[derive(Clone, Copy, Debug)]
struct Pair {
    outbound: bool,
    inbound: bool,
    /// Digest of the entry the node holds, to tell when it changed; zero
    /// when unknown, which forces the next revalidation to send it.
    digest: [u8; 32],
    /// Order of arrival: the oldest pair makes room for a new one.
    seq: u64,
}

/// A session's on-demand pairs.
#[derive(Debug, Default)]
struct Pairs {
    pairs: BTreeMap<DeviceId, Pair>,
    next_seq: u64,
}

impl Pairs {
    fn held(&self) -> Vec<HeldPair> {
        self.pairs
            .iter()
            .map(|(&peer, pair)| HeldPair {
                peer,
                outbound: pair.outbound,
                inbound: pair.inbound,
            })
            .collect()
    }

    fn ids(&self) -> BTreeSet<DeviceId> {
        self.pairs.keys().copied().collect()
    }

    /// Stores a pair; returns the oldest pair evicted to keep `limit`.
    fn insert(&mut self, peer: DeviceId, mut pair: Pair, limit: usize) -> Option<DeviceId> {
        let evicted = if self.pairs.contains_key(&peer) || self.pairs.len() < limit.max(1) {
            None
        } else {
            let oldest = self
                .pairs
                .iter()
                .min_by_key(|(_, pair)| pair.seq)
                .map(|(&id, _)| id);
            oldest.inspect(|id| {
                self.pairs.remove(id);
            })
        };
        self.next_seq += 1;
        pair.seq = self.next_seq;
        self.pairs.insert(peer, pair);
        evicted
    }
}

/// Token bucket for lookups and connects.
#[derive(Debug)]
struct Limiter {
    tokens: f64,
    burst: f64,
    rate: f64,
    at: Instant,
}

impl Limiter {
    fn new(rate: impl Into<f64>, burst: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            burst: f64::from(burst),
            rate: rate.into(),
            at: Instant::now(),
        }
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let refill = now.duration_since(self.at).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + refill).min(self.burst);
        self.at = now;
    }

    /// How long until a token is available.
    fn wait(&mut self) -> std::time::Duration {
        self.refill();
        std::time::Duration::from_secs_f64((1.0 - self.tokens).max(0.0) / self.rate)
    }

    /// Takes one token; false when none is left.
    fn take(&mut self) -> bool {
        self.refill();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Digest of an on-demand entry as the node holds it.
fn entry_digest(entry: &OnDemandPeer, home: OrgId) -> [u8; 32] {
    encode_value(entry, Some(home)).map_or([0; 32], |bytes| *blake3::hash(&bytes).as_bytes())
}

/// A netmap update on its way in chunks, at most [`CHUNK_WINDOW`] of them
/// unacknowledged.
#[derive(Debug)]
struct Outgoing {
    transfer: TransferId,
    queued: VecDeque<NetmapChunk>,
    in_flight: usize,
    /// Peers of the netmap being sent, handed to the router once it arrived.
    peers: Arc<[DeviceId]>,
}

pub(super) struct Session<C> {
    id: SessionId,
    peer: PeerAddr,
    /// The static key the transport handshake proved.
    key: DevicePublicKey,
    shared: Arc<Shared<C>>,
    input: mpsc::Receiver<Input>,
    /// Inputs taken off `input` while waiting for a migration, handled
    /// before anything newer.
    stash: VecDeque<Input>,
    /// This session's own queue, for its mailbox; weak, so the queue
    /// closes when the dispatcher drops the session.
    inbox: mpsc::WeakSender<Input>,
    /// Tells the dispatcher a device identified, so this session is no
    /// longer evicted for newer unidentified ones.
    identified: Arc<std::sync::atomic::AtomicBool>,
    /// Counts this session in the sessions gauge, by phase.
    gauge: SessionGauge,
    version: ProtocolVersion,
    phase: Phase,
    /// The last transfer id used.
    transfers: u64,
    /// The coordinator list last sent to the node.
    coordinators: Option<Arc<CoordinatorList>>,
    /// The next coordinator key last announced to the node.
    next_key: Option<CoordinatorKey>,
    /// The identified session, as analytics counts it.
    presence: Option<crate::service::analytics::Presence>,
    /// Where the node was told its person's proof stands.
    reauthentication: Reauthentication,
    /// The device this session took over before entering a phase that
    /// holds it.
    claimed: Option<(DeviceId, Arc<Mailbox>)>,
    /// Why the session ends, once known.
    end: crate::service::analytics::SessionEnd,
}

impl<C: Clock + 'static> Session<C> {
    pub(super) fn new(
        id: SessionId,
        peer: PeerAddr,
        key: DevicePublicKey,
        shared: Arc<Shared<C>>,
        inbox: mpsc::WeakSender<Input>,
        identified: Arc<std::sync::atomic::AtomicBool>,
        input: mpsc::Receiver<Input>,
    ) -> Self {
        let gauge = SessionGauge::new(Arc::clone(shared.coordinator.metrics()));
        Self {
            id,
            peer,
            key,
            shared,
            gauge,
            input,
            stash: VecDeque::new(),
            inbox,
            identified,
            version: ProtocolVersion::HELLO,
            phase: Phase::Hello,
            transfers: 0,
            coordinators: None,
            next_key: None,
            presence: None,
            reauthentication: Reauthentication::default(),
            claimed: None,
            end: crate::service::analytics::SessionEnd::Closed,
        }
    }

    /// Runs the session to its end; returns the node's address then.
    pub(super) async fn run(mut self) -> PeerAddr {
        let config = &self.shared.config;
        let auth_deadline = Instant::now() + config.auth_timeout;
        let mut last_heard = Instant::now();
        let mut idle = tokio::time::interval(config.session_timeout / 4);
        let session_timeout = config.session_timeout;
        let flow = loop {
            let streaming = matches!(self.phase, Phase::Streaming(_) | Phase::Waiting(_));
            let mailbox = match &self.phase {
                Phase::Streaming(streaming) => Some(Arc::clone(&streaming.mailbox)),
                Phase::Waiting(waiting) => Some(Arc::clone(&waiting.mailbox)),
                Phase::Hello | Phase::Identify => None,
            };
            let flow = tokio::select! {
                input = self.next_input() => match input {
                    None => Flow::Close,
                    Some(Input::Frame(frame)) => {
                        last_heard = Instant::now();
                        self.frame(&frame).await
                    }
                    Some(Input::Migrated(peer)) => {
                        self.peer = peer;
                        Flow::Continue
                    }
                    Some(Input::Push(message)) => self.push(*message).await,
                    Some(Input::Resync) => self.deferred_resync().await,
                    Some(Input::Endpoints) => self.deferred_endpoints(),
                },
                () = tokio::time::sleep_until(auth_deadline), if !streaming => {
                    tracing::debug!(session = %self.id, "no device identified in time");
                    self.refuse(ControlError::NotAuthenticated).await
                }
                () = wait_mailbox(mailbox.as_deref()), if streaming => self.drain_mailbox().await,
                _ = idle.tick() => {
                    // Frames still queued were heard, however long this
                    // task spent on a request.
                    if !self.input.is_empty() || !self.stash.is_empty() {
                        last_heard = Instant::now();
                    }
                    if last_heard.elapsed() > session_timeout {
                        tracing::debug!(session = %self.id, "session silent; closing");
                        self.end = crate::service::analytics::SessionEnd::Silent;
                        Flow::Close
                    } else if matches!(self.phase, Phase::Waiting(_)) {
                        // A decision on another replica reaches this one
                        // through the revision; this catches a missed wake.
                        self.recheck_approval().await
                    } else {
                        // Analytics settings are not part of netmaps: a
                        // change reaches sessions here.
                        let mut flow = self.offer_analytics().await;
                        if flow == Flow::Continue {
                            flow = self.offer_rule_tags().await;
                        }
                        if flow == Flow::Continue {
                            flow = self.offer_dns().await;
                        }
                        if flow == Flow::Continue && self.upkeep_due() {
                            flow = self.upkeep().await;
                        }
                        flow
                    }
                }
            };
            if flow != Flow::Continue {
                break flow;
            }
        };
        if flow == Flow::Linger {
            self.linger().await;
        }
        if let Some(presence) = self.presence.take() {
            self.shared.coordinator.presence_end(&presence, self.end);
        }
        if let Some((device, _)) = self.claimed.take() {
            self.shared.router.detach(device, self.id);
            // The session it took over from left the relay to this one.
            if !self.shared.router.is_online(device)
                && let Some(relay) = &self.shared.relay
            {
                relay.detach_all(device);
            }
        }
        if let Phase::Waiting(waiting) = &self.phase {
            self.shared.router.detach(waiting.device, self.id);
        }
        if let Phase::Streaming(streaming) = &self.phase {
            let device = streaming.device;
            self.shared.router.detach(device, self.id);
            if !self.shared.router.is_online(device) {
                if let Some(relay) = &self.shared.relay {
                    relay.detach_all(device);
                }
                self.exit_presence(device, false).await;
            }
        }
        self.peer
    }

    /// Tells network admins an approved exit node is down once it has been
    /// without a session for `exit_down_after` (a restart or a short
    /// network loss says nothing), and that it is back only after that.
    async fn exit_presence(&self, device: DeviceId, up: bool) {
        self.shared
            .coordinator
            .record_exit_presence(device, up)
            .await;
        let shared = Arc::clone(&self.shared);
        if up {
            let was_down = shared
                .exits_down
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&device);
            if was_down {
                tell_exit_presence(&shared, device, true).await;
            }
            return;
        }
        // The wait holds the server only weakly: a server that stops (and
        // its control socket) is not kept alive by the devices that left it.
        let wait = shared.config.exit_down_after;
        let server = Arc::downgrade(&shared);
        drop(shared);
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            let Some(shared) = server.upgrade() else {
                return;
            };
            if shared.router.is_online(device) || shared.router.is_online_elsewhere(device) {
                return;
            }
            if tell_exit_presence(&shared, device, false).await {
                shared
                    .exits_down
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(device);
            }
        });
    }

    /// Sends the posture checks the node must report when they changed.
    async fn ask_posture(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let required = match self.shared.coordinator.posture_required(device).await {
            Ok(required) => required,
            Err(error) => return self.failed(&error).await,
        };
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if streaming.required.as_ref() == Some(&required) {
            return Flow::Continue;
        }
        streaming.required = Some(required.clone());
        self.send(ServerMessage::PostureRequired(required)).await
    }

    /// Pushes the organization's analytics policy when the node has not
    /// been told this version yet (only by replicas keeping analytics).
    async fn offer_analytics(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let Some(policies) = self.shared.coordinator.analytics_policies() else {
            return Flow::Continue;
        };
        let Some(policy) = policies.borrow().clone() else {
            return Flow::Continue;
        };
        if streaming.analytics_sent == Some(policy.version) {
            return Flow::Continue;
        }
        if let Phase::Streaming(streaming) = &mut self.phase {
            streaming.analytics_sent = Some(policy.version);
        }
        self.send(ServerMessage::AnalyticsPolicy((*policy).clone()))
            .await
    }

    /// Queues the node's analytics hours for the next flush and answers
    /// once they are stored, from a task of its own (the flush may take a
    /// minute; the session goes on meanwhile).
    fn analytics_report(&mut self, report: AnalyticsReport) {
        let Phase::Streaming(streaming) = &mut self.phase else {
            return;
        };
        if !streaming.analytics_limiter.take() {
            // The node gets no answer and sends again later.
            tracing::debug!(session = %self.id, "analytics report over the rate dropped");
            return;
        }
        let device = streaming.device;
        let shared = Arc::clone(&self.shared);
        let inbox = self.inbox.clone();
        let session = self.id;
        tokio::spawn(async move {
            let answer = match shared.coordinator.submit_analytics(device, report).await {
                Ok(answer) => answer,
                Err(error) => {
                    tracing::debug!(%session, %error, "analytics report refused");
                    return;
                }
            };
            let Ok(Ok(AnalyticsAckOutcome::Through(through))) =
                tokio::time::timeout(ANALYTICS_ACK_WAIT, answer).await
            else {
                return;
            };
            if let Some(inbox) = inbox.upgrade() {
                let ack = ServerMessage::AnalyticsAck(AnalyticsAck { through });
                let _gone = inbox.send(Input::Push(Box::new(ack))).await;
            }
        });
    }

    /// Runs an admin call for the session's device and pushes the notices
    /// it caused, wherever their sessions are.
    async fn admin(&mut self, request: AdminRequest) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let AdminRequest { id, call } = request;
        if !self.allowed() {
            let answer = AdminResponse {
                id,
                result: Err(AdminError::Limited),
            };
            return self.send(ServerMessage::Admin(Box::new(answer))).await;
        }
        let router = Arc::clone(&self.shared.router);
        let online = move |device| router.is_online(device) || router.is_online_elsewhere(device);
        let outcome = self.shared.coordinator.admin(device, call, &online).await;
        let mut answer = ServerMessage::Admin(Box::new(AdminResponse {
            id,
            result: outcome.result,
        }));
        if encode(
            self.version,
            answer.clone(),
            self.shared.coordinator.org_id(),
        )
        .is_none()
        {
            // Too large for a frame: refuse the call, keep the session.
            answer = ServerMessage::Admin(Box::new(AdminResponse {
                id,
                result: Err(AdminError::Internal),
            }));
        }
        let flow = self.send(answer).await;
        deliver_notices(&self.shared, outcome.notices).await;
        flow
    }

    /// Stores the node's posture; a changed class moves netmaps and may
    /// tell the user.
    async fn posture(&mut self, report: &PostureReport) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if !streaming.posture_limiter.take() {
            // Reports are periodic; a dropped one is sent again.
            tracing::debug!(session = %self.id, "posture report over the rate dropped");
            return Flow::Continue;
        }
        match self.shared.coordinator.report_posture(device, report).await {
            Ok(notices) => {
                deliver_notices(&self.shared, notices).await;
                Flow::Continue
            }
            // Dropped: the node keeps the session and its last valid class.
            Err(Error::InvalidPosture(reason)) => {
                tracing::debug!(session = %self.id, reason, "invalid posture report dropped");
                Flow::Continue
            }
            Err(error) => self.failed(&error).await,
        }
    }

    /// Decodes a client frame; `Err` with what to do when it does not hold
    /// a message this build knows.
    async fn decode_frame(&mut self, frame: &[u8]) -> Result<Envelope<ClientMessage>, Flow> {
        match decode(frame, self.shared.coordinator.org_id()) {
            Ok(envelope) => Ok(envelope),
            Err(DecodeError::UnsupportedVersion { .. }) => Err(self.unsupported_version().await),
            // A newer node: refuse that message, keep the session.
            Err(DecodeError::Unsupported { index, .. }) => {
                tracing::debug!(session = %self.id, index, "control message newer than this build");
                Err(self.error(ControlError::UnexpectedMessage).await)
            }
            // An admin call a newer node knows: refuse that call alone.
            Err(DecodeError::Body { .. })
                if let Some(id) = Envelope::<ClientMessage>::newer_admin_call(frame) =>
            {
                tracing::debug!(session = %self.id, "admin call newer than this build");
                let refused = AdminError::Invalid(vec![Problem {
                    field: Field::Request,
                    message: "this coordinator does not know this call; upgrade it".to_owned(),
                }]);
                Err(self
                    .send(ServerMessage::Admin(Box::new(AdminResponse {
                        id,
                        result: Err(refused),
                    })))
                    .await)
            }
            Err(error) => {
                tracing::debug!(session = %self.id, %error, "malformed control frame");
                Err(Flow::Close)
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per message and phase keeps the protocol in one place"
    )]
    async fn frame(&mut self, frame: &[u8]) -> Flow {
        let envelope = match self.decode_frame(frame).await {
            Ok(envelope) => envelope,
            Err(flow) => return flow,
        };
        self.shared
            .coordinator
            .metrics()
            .client_message(&envelope.message);
        if !matches!(self.phase, Phase::Hello) && envelope.version != self.version {
            return self.refuse(ControlError::UnexpectedMessage).await;
        }
        match (&self.phase, envelope.message) {
            (Phase::Hello, ClientMessage::Hello(hello)) => {
                match ProtocolVersion::SUPPORTED.negotiate(&hello.versions) {
                    Some(version) => {
                        self.version = version;
                        self.phase = Phase::Identify;
                        let coordinator = &self.shared.coordinator;
                        let hello = ServerHello {
                            version,
                            org_key: coordinator.org_key(),
                            domain: coordinator.domain().clone(),
                        };
                        self.send(ServerMessage::Hello(Box::new(hello))).await
                    }
                    None => self.unsupported_version().await,
                }
            }
            (Phase::Hello, _) => self.refuse(ControlError::UnexpectedMessage).await,
            (_, ClientMessage::Keepalive(probe)) => {
                match self.send(ServerMessage::Keepalive(probe)).await {
                    // The replica set may have changed since it was told.
                    Flow::Continue => match self.offer_coordinators().await {
                        Flow::Continue => self.offer_next_key().await,
                        flow => flow,
                    },
                    flow => flow,
                }
            }
            (Phase::Identify, ClientMessage::Redeem(request)) => self.redeem(request).await,
            (Phase::Identify, ClientMessage::Enroll(request)) => self.enroll(*request).await,
            (_, ClientMessage::Login(request)) => self.login(*request).await,
            (Phase::Identify, ClientMessage::Authenticate(request)) => {
                self.authenticate(request).await
            }
            (
                Phase::Identify,
                ClientMessage::Ack(_)
                | ClientMessage::Resync(_)
                | ClientMessage::Endpoints(_)
                | ClientMessage::ChunkAck(_)
                | ClientMessage::Connect(_)
                | ClientMessage::Lookup(_)
                | ClientMessage::Forget(_)
                | ClientMessage::Admin(_)
                | ClientMessage::Posture(_)
                | ClientMessage::AnalyticsReport(_)
                | ClientMessage::NextDeviceKey(_)
                | ClientMessage::Leave,
            ) => self.error(ControlError::NotAuthenticated).await,
            (Phase::Streaming(_) | Phase::Waiting(_), ClientMessage::Leave) => self.leave().await,
            (
                Phase::Streaming(_) | Phase::Waiting(_),
                ClientMessage::Redeem(_)
                | ClientMessage::Authenticate(_)
                | ClientMessage::Enroll(_),
            ) => self.error(ControlError::AlreadyAuthenticated).await,
            (Phase::Waiting(_), ClientMessage::Admin(request)) => {
                let answer = AdminResponse {
                    id: request.id,
                    result: Err(AdminError::Forbidden),
                };
                self.send(ServerMessage::Admin(Box::new(answer))).await
            }
            // Nothing to acknowledge, resync, publish or connect to before
            // approval: dropped.
            (
                Phase::Waiting(_),
                ClientMessage::Ack(_)
                | ClientMessage::Resync(_)
                | ClientMessage::Endpoints(_)
                | ClientMessage::ChunkAck(_)
                | ClientMessage::Connect(_)
                | ClientMessage::Lookup(_)
                | ClientMessage::Forget(_)
                | ClientMessage::Posture(_)
                | ClientMessage::AnalyticsReport(_)
                | ClientMessage::NextDeviceKey(_),
            ) => Flow::Continue,
            (_, ClientMessage::Hello(_)) => self.error(ControlError::UnexpectedMessage).await,
            (Phase::Streaming(_), ClientMessage::Ack(ack)) => self.ack(ack).await,
            (Phase::Streaming(_), ClientMessage::Resync(_)) => self.resync(),
            (Phase::Streaming(_), ClientMessage::Endpoints(report)) => self.endpoints(report).await,
            (Phase::Streaming(_), ClientMessage::ChunkAck(ack)) => self.chunk_ack(ack).await,
            (Phase::Streaming(_), ClientMessage::Connect(request)) => self.connect(request).await,
            (Phase::Streaming(_), ClientMessage::Lookup(request)) => self.lookup(request).await,
            (Phase::Streaming(_), ClientMessage::Forget(forget)) => self.forget(&forget),
            (Phase::Streaming(_), ClientMessage::Admin(request)) => self.admin(*request).await,
            (Phase::Streaming(_), ClientMessage::Posture(report)) => self.posture(&report).await,
            (Phase::Streaming(_), ClientMessage::AnalyticsReport(report)) => {
                self.analytics_report(report);
                Flow::Continue
            }
            (Phase::Streaming(_), ClientMessage::NextDeviceKey(next)) => {
                self.next_device_key(next).await
            }
        }
    }

    async fn redeem(&mut self, request: RedeemInvite) -> Flow {
        if request.public_key != self.key {
            tracing::info!(session = %self.id, "registration with a key other than the session's");
            return self.refuse(ControlError::KeyMismatch).await;
        }
        let source = Source::from(self.peer);
        if self.shared.redemptions.exhausted(source) {
            tracing::info!(session = %self.id, "too many failed redemptions from this source");
            // "Retry later": the node backs off, the database is not read.
            return self.refuse(ControlError::Internal).await;
        }
        let redeemed = self.shared.coordinator.redeem_noting(&request).await;
        if let Err(Error::InviteRejected(InviteRejection::Invalid)) = &redeemed {
            self.shared.redemptions.failed(source);
        }
        match redeemed {
            Ok((registration, notice)) => {
                let device = registration.record.id();
                if self
                    .send(ServerMessage::Registered(Box::new(registration)))
                    .await
                    != Flow::Continue
                {
                    return Flow::Close;
                }
                deliver_notices(&self.shared, notice.into_iter().collect()).await;
                self.admit(device, request.outbound_budget, Vec::new())
                    .await
            }
            Err(error) => self.failed(&error).await,
        }
    }

    /// Registers the device without an invite (open enrollment or a
    /// finished provider login).
    async fn enroll(&mut self, request: Enroll) -> Flow {
        if request.public_key != self.key {
            tracing::info!(session = %self.id, "enrollment with a key other than the session's");
            return self.refuse(ControlError::KeyMismatch).await;
        }
        let source = Source::from(self.peer);
        if !self.shared.enrollments.take(source) {
            tracing::info!(session = %self.id, "too many enrollments from this source");
            return self
                .refuse(ControlError::EnrollRejected(LoginRejection::Limited))
                .await;
        }
        let enrolled = self.shared.coordinator.enroll(&self.key, &request).await;
        match enrolled {
            Ok((registration, notice)) => {
                let device = registration.record.id();
                if self
                    .send(ServerMessage::Registered(Box::new(registration)))
                    .await
                    != Flow::Continue
                {
                    return Flow::Close;
                }
                deliver_notices(&self.shared, notice.into_iter().collect()).await;
                self.admit(device, request.outbound_budget, Vec::new())
                    .await
            }
            Err(error) => self.failed(&error).await,
        }
    }

    /// Answers a login call: before identification (a node about to
    /// register), or for the identified device (linking an identity to its
    /// owner).
    async fn login(&mut self, request: LoginRequest) -> Flow {
        let LoginRequest { id, call } = request;
        let device = match &self.phase {
            Phase::Streaming(streaming) => Some(streaming.device),
            Phase::Waiting(waiting) if waiting.waits_for == WaitsFor::Proof => Some(waiting.device),
            Phase::Hello | Phase::Identify | Phase::Waiting(_) => None,
        };
        let mut proven = false;
        let identified = matches!(self.phase, Phase::Streaming(_));
        let result = match call {
            LoginCall::Enrollment => Ok(LoginReply::Enrollment(
                self.shared.coordinator.enrollment_info(),
            )),
            LoginCall::Start(start) => {
                let source = Source::from(self.peer);
                let allowed = if identified {
                    self.allowed()
                } else {
                    self.shared.logins.take(source)
                };
                if allowed {
                    self.shared
                        .coordinator
                        .start_login(&self.key, &start)
                        .await
                        .map(LoginReply::Started)
                        .map_err(|error| self.login_rejection(&error))
                } else {
                    Err(LoginRejection::Limited)
                }
            }
            LoginCall::Finish(proof) => match device {
                Some(device)
                    if self.allowed()
                        || !identified && self.shared.logins.take(Source::from(self.peer)) =>
                {
                    let linked = self
                        .shared
                        .coordinator
                        .link_login(device, &self.key, &proof)
                        .await;
                    proven = linked.is_ok();
                    linked
                        .map(LoginReply::Linked)
                        .map_err(|error| self.login_rejection(&error))
                }
                Some(_) => Err(LoginRejection::Limited),
                // Registering devices present their code in `Enroll`; a
                // waiting device links nothing before it is admitted.
                None => Err(LoginRejection::Closed),
            },
        };
        let answer = LoginResponse { id, result };
        let flow = self.send(ServerMessage::Login(Box::new(answer))).await;
        if !proven || flow != Flow::Continue {
            return flow;
        }
        // The device's proof just moved.
        if identified {
            self.upkeep().await
        } else {
            self.recheck_approval().await
        }
    }

    /// What a node is told when a login call failed.
    fn login_rejection(&self, error: &Error) -> LoginRejection {
        match error {
            Error::Login(reason) => {
                tracing::info!(session = %self.id, %reason, "login refused");
                *reason
            }
            Error::DeviceRevoked(_) | Error::UnknownDevice(_) => LoginRejection::Invalid,
            error => {
                tracing::error!(session = %self.id, %error, "login failed");
                LoginRejection::Internal
            }
        }
    }

    async fn authenticate(&mut self, request: Authenticate) -> Flow {
        match self
            .shared
            .coordinator
            .authenticate(request.device, &self.key)
            .await
        {
            Ok(result) => {
                let accepted = matches!(result, AuthResult::Accepted { .. });
                if accepted {
                    // Before the answer: a node moving to a new key ends
                    // its older session as soon as it hears this one was
                    // accepted, and the device must not look gone (nor
                    // lose the relay) in between.
                    let mailbox = self.claim(request.device);
                    self.claimed = Some((request.device, mailbox));
                }
                if self.send(ServerMessage::Auth(result)).await != Flow::Continue {
                    return Flow::Close;
                }
                if accepted {
                    let Authenticate {
                        device,
                        netmap,
                        outbound_budget,
                        on_demand,
                    } = request;
                    match self.shared.coordinator.admission(device).await {
                        Ok(Admission::Admitted) => {
                            self.stream(device, netmap, outbound_budget, on_demand)
                                .await
                        }
                        Ok(_) => self.admit(device, outbound_budget, on_demand).await,
                        Err(error) => self.failed(&error).await,
                    }
                } else {
                    Flow::Linger
                }
            }
            Err(error) => self.failed(&error).await,
        }
    }

    /// Makes this the device's session, if it is not yet: messages for it
    /// come here and an older session ends.
    fn claim(&mut self, device: DeviceId) -> Arc<Mailbox> {
        if let Some((claimed, mailbox)) = self.claimed.take()
            && claimed == device
        {
            return mailbox;
        }
        let mailbox = Arc::new(Mailbox::new(self.inbox.clone()));
        self.shared
            .router
            .attach(device, self.id, Arc::clone(&mailbox));
        mailbox
    }

    /// Enters streaming as `device` when it is part of the network, or
    /// waits for an admin's approval (telling the node) when it is not yet.
    async fn admit(&mut self, device: DeviceId, budget: u32, held: Vec<HeldPair>) -> Flow {
        match self.shared.coordinator.admission(device).await {
            Ok(Admission::Admitted) => self.stream(device, None, budget, held).await,
            Ok(Admission::Pending) => {
                self.wait(device, WaitsFor::Approval, budget, held);
                tracing::info!(session = %self.id, %device, "device waits for approval");
                self.send(ServerMessage::Approval(Approval::Pending)).await
            }
            Ok(Admission::Expired) => {
                self.wait(device, WaitsFor::Proof, budget, held);
                self.tell_expired(device).await
            }
            Ok(Admission::Suspended) => {
                self.wait(device, WaitsFor::Reactivation, budget, held);
                self.tell_suspended(device).await
            }
            Ok(Admission::Rejected) => self.turned_away(AuthRejection::NotApproved).await,
            Ok(Admission::Gone) => self.turned_away(AuthRejection::Revoked).await,
            Err(error) => self.failed(&error).await,
        }
    }

    /// Keeps the session identified but outside the network.
    fn wait(&mut self, device: DeviceId, waits_for: WaitsFor, budget: u32, held: Vec<HeldPair>) {
        self.identified.store(true, Ordering::Relaxed);
        self.gauge.set(SessionState::Waiting);
        // Messages for the device reach this session, on whatever replica
        // they start.
        let mailbox = self.claim(device);
        self.phase = Phase::Waiting(Box::new(Waiting {
            device,
            waits_for,
            mailbox,
            budget,
            held,
        }));
    }

    /// The streaming device expired or its person was suspended: it loses
    /// the relay, its endpoints and its netmap now, and keeps the session to
    /// be let back in over it.
    async fn put_out(&mut self, waits_for: WaitsFor) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let budget = streaming.budget;
        let held = streaming.pairs.held();
        self.shared.router.detach(device, self.id);
        if let Some(relay) = &self.shared.relay {
            relay.detach_all(device);
        }
        if let Some(presence) = self.presence.take() {
            self.shared
                .coordinator
                .presence_end(&presence, crate::service::analytics::SessionEnd::Closed);
        }
        self.wait(device, waits_for, budget, held);
        match waits_for {
            WaitsFor::Reactivation => self.tell_suspended(device).await,
            WaitsFor::Proof | WaitsFor::Approval => self.tell_expired(device).await,
        }
    }

    /// Takes the netmap from a suspended person's device and tells it why.
    async fn tell_suspended(&mut self, device: DeviceId) -> Flow {
        tracing::info!(session = %self.id, %device, "device's person is suspended");
        let state = ServerMessage::Suspension(Suspension { suspended: true });
        self.take_netmap(device, state).await
    }

    /// Takes the netmap from an expired device and tells it why.
    async fn tell_expired(&mut self, device: DeviceId) -> Flow {
        tracing::info!(session = %self.id, %device, "device expired; waiting for its person");
        let state = match self.shared.coordinator.upkeep(device).await {
            Ok(upkeep) => Reauthentication {
                expired: true,
                ..upkeep.reauthentication
            },
            Err(error) => return self.failed(&error).await,
        };
        self.reauthentication = state;
        self.take_netmap(device, ServerMessage::Reauthentication(state))
            .await
    }

    /// Sends `why` and an empty netmap, so nodes of any version drop their
    /// peers, and ends the pairs the device held.
    async fn take_netmap(&mut self, device: DeviceId, why: ServerMessage) -> Flow {
        let ended = match &self.phase {
            Phase::Waiting(waiting) => waiting.held.iter().map(|pair| pair.peer).collect(),
            Phase::Hello | Phase::Identify | Phase::Streaming(_) => Vec::new(),
        };
        let mut messages = vec![
            why,
            ServerMessage::Snapshot(Box::new(Netmap::empty(device))),
        ];
        if !ended.is_empty() {
            messages.push(ServerMessage::OnDemand(OnDemand {
                upserts: Vec::new(),
                removed: ended,
            }));
        }
        for message in messages {
            if self.send(message).await != Flow::Continue {
                return Flow::Close;
            }
        }
        Flow::Continue
    }

    /// Whether the device's upkeep is due a look without anything having
    /// told the session to.
    fn upkeep_due(&self) -> bool {
        matches!(&self.phase, Phase::Streaming(streaming)
            if streaming.upkeep_at.elapsed() >= UPKEEP_INTERVAL)
    }

    /// Asks the node to replace its key when that is due and tells it where
    /// its person's proof stands when that changed.
    async fn upkeep(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        streaming.upkeep_at = Instant::now();
        let device = streaming.device;
        let upkeep = match self.shared.coordinator.upkeep(device).await {
            Ok(upkeep) => upkeep,
            Err(error) => return self.failed(&error).await,
        };
        if upkeep.reauthentication != self.reauthentication && !upkeep.reauthentication.expired {
            self.reauthentication = upkeep.reauthentication;
            let state = ServerMessage::Reauthentication(upkeep.reauthentication);
            if self.send(state).await != Flow::Continue {
                return Flow::Close;
            }
        }
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        let asked = streaming
            .rotation_asked
            .is_some_and(|at| at.elapsed() < ROTATION_RETRY);
        if !upkeep.rotate || asked || !(upkeep.rotate_now || self.shared.rotation_turn()) {
            return Flow::Continue;
        }
        streaming.rotation_asked = Some(Instant::now());
        tracing::debug!(session = %self.id, "device key due to be replaced");
        let overlap = self.shared.coordinator.key_rotation().overlap.as_secs();
        self.send(ServerMessage::RotateDeviceKey(RotateDeviceKey {
            overlap_secs: u32::try_from(overlap).unwrap_or(u32::MAX),
        }))
        .await
    }

    /// The node made the key it moves to: remember it, so the node can
    /// authenticate with it.
    async fn next_device_key(&mut self, next: NextDeviceKey) -> Flow {
        if !self.allowed() {
            // The node asks again when it is next told to.
            return Flow::Continue;
        }
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let accepted = match self
            .shared
            .coordinator
            .announce_next_key(device, &self.key, &next.key)
            .await
        {
            Ok(accepted) => accepted,
            Err(error) => return self.failed(&error).await,
        };
        self.send(ServerMessage::NextDeviceKeyAnswer(NextDeviceKeyAnswer {
            key: next.key,
            accepted,
        }))
        .await
    }

    /// Looks again whether the waiting device was decided: streams once it
    /// is let in, tells it when it waits for something else now and ends the
    /// session once it is turned away.
    async fn recheck_approval(&mut self) -> Flow {
        let Phase::Waiting(waiting) = &self.phase else {
            return Flow::Continue;
        };
        let device = waiting.device;
        let waits_for = waiting.waits_for;
        match self.shared.coordinator.admission(device).await {
            Ok(Admission::Pending) => Flow::Continue,
            Ok(Admission::Expired) => self.wait_instead(WaitsFor::Proof).await,
            Ok(Admission::Suspended) => self.wait_instead(WaitsFor::Reactivation).await,
            Ok(Admission::Admitted) => {
                let Phase::Waiting(waiting) = std::mem::replace(&mut self.phase, Phase::Identify)
                else {
                    return Flow::Continue;
                };
                tracing::info!(session = %self.id, %device, ?waits_for, "device let in");
                self.reauthentication = Reauthentication::default();
                if self.send(waits_for.over()).await != Flow::Continue {
                    self.shared.router.detach(device, self.id);
                    return Flow::Close;
                }
                let Waiting { budget, held, .. } = *waiting;
                self.stream(device, None, budget, held).await
            }
            Ok(Admission::Rejected) => self.turned_away(AuthRejection::NotApproved).await,
            Ok(Admission::Gone) => self.turned_away(AuthRejection::Revoked).await,
            Err(error) => self.failed(&error).await,
        }
    }

    /// What the waiting device waited for is over and it waits for
    /// `waits_for`, unless it already did.
    async fn wait_instead(&mut self, waits_for: WaitsFor) -> Flow {
        let Phase::Waiting(waiting) = &mut self.phase else {
            return Flow::Continue;
        };
        if waiting.waits_for == waits_for {
            return Flow::Continue;
        }
        let device = waiting.device;
        let before = std::mem::replace(&mut waiting.waits_for, waits_for);
        self.reauthentication = Reauthentication::default();
        if self.send(before.over()).await != Flow::Continue {
            return Flow::Close;
        }
        match waits_for {
            WaitsFor::Reactivation => self.tell_suspended(device).await,
            WaitsFor::Proof | WaitsFor::Approval => self.tell_expired(device).await,
        }
    }

    /// Tells the node it may not join and ends the session.
    async fn turned_away(&mut self, reason: AuthRejection) -> Flow {
        tracing::info!(session = %self.id, ?reason, "device not admitted");
        match self
            .send(ServerMessage::Auth(AuthResult::Rejected(reason)))
            .await
        {
            Flow::Continue => Flow::Linger,
            flow => flow,
        }
    }

    /// Enters streaming as `device`, sends its first netmap and revalidates
    /// the on-demand pairs it re-declared.
    async fn stream(
        &mut self,
        device: DeviceId,
        have: Option<NetmapVersion>,
        budget: u32,
        mut held: Vec<HeldPair>,
    ) -> Flow {
        self.identified.store(true, Ordering::Relaxed);
        self.gauge.set(SessionState::Streaming);
        let mailbox = self.claim(device);
        let config = &self.shared.config;
        self.phase = Phase::Streaming(Box::new(Streaming {
            device,
            sent: None,
            peers: Arc::from(Vec::new()),
            mailbox,
            outgoing: None,
            behind: false,
            budget: budget.min(config.max_outbound),
            pairs: Pairs::default(),
            limiter: Limiter::new(config.requests_per_sec, config.request_burst),
            required: None,
            posture_limiter: Limiter::new(POSTURE_PER_SEC, POSTURE_BURST),
            resync_limiter: Limiter::new(RESYNC_PER_SEC, RESYNC_BURST),
            resync_deferred: false,
            ack_limiter: Limiter::new(ACK_PER_SEC, ACK_BURST),
            endpoints_limiter: Limiter::new(ENDPOINTS_PER_SEC, ENDPOINTS_BURST),
            endpoints_deferred: None,
            acked: None,
            analytics_limiter: Limiter::new(ANALYTICS_PER_SEC, ANALYTICS_BURST),
            analytics_sent: None,
            rule_tags_sent: None,
            dns_lists_sent: None,
            dns_rules_sent: None,
            dns_filter_lock_sent: None,
            rotation_asked: None,
            upkeep_at: Instant::now(),
        }));
        tracing::info!(session = %self.id, %device, "device online");
        self.presence = self.shared.coordinator.presence_start(device).await;
        if let Some(relay) = &self.shared.relay {
            self.retire_relay_keys(relay.attach(device, self.key), device);
            let offer = RelayOffer { port: relay.port() };
            if self.send(ServerMessage::Relay(offer)).await != Flow::Continue {
                return Flow::Close;
            }
        }
        if self.offer_coordinators().await != Flow::Continue
            || self.offer_next_key().await != Flow::Continue
        {
            return Flow::Close;
        }
        let flow = self.sync_from(have, "session").await;
        if flow != Flow::Continue {
            return flow;
        }
        let flow = self.ask_posture().await;
        if flow != Flow::Continue {
            return flow;
        }
        let flow = self.offer_analytics().await;
        if flow != Flow::Continue {
            return flow;
        }
        let flow = self.offer_rule_tags().await;
        if flow != Flow::Continue {
            return flow;
        }
        let flow = self.offer_dns().await;
        if flow != Flow::Continue {
            return flow;
        }
        let flow = self.upkeep().await;
        if flow != Flow::Continue {
            return flow;
        }
        self.exit_presence(device, true).await;
        held.retain(|pair| pair.peer != device && (pair.outbound || pair.inbound));
        held.sort_unstable_by_key(|pair| pair.peer);
        held.dedup_by_key(|pair| pair.peer);
        held.truncate(self.shared.config.max_on_demand);
        if held.is_empty() {
            // Ends what the session it took over from left behind.
            self.shared
                .router
                .set_pairs(device, self.id, BTreeSet::new());
            return Flow::Continue;
        }
        self.revalidate(held).await
    }

    /// The device moved from the keys `old`: the relay goes on carrying
    /// their sessions for the overlap, so peers that did not hear yet are
    /// not cut off.
    fn retire_relay_keys(&self, old: Vec<DevicePublicKey>, device: DeviceId) {
        if old.is_empty() {
            return;
        }
        let overlap = self.shared.coordinator.key_rotation().overlap;
        // Weak: a server that stops is not kept alive by this wait.
        let server = Arc::downgrade(&self.shared);
        tokio::spawn(async move {
            tokio::time::sleep(overlap).await;
            if let Some(relay) = server.upgrade().and_then(|shared| shared.relay.clone()) {
                for key in old {
                    relay.detach(device, key);
                }
            }
        });
    }

    /// Tells a streaming node where the organization's coordinators are,
    /// when the list is not empty and differs from what it was last told.
    async fn offer_coordinators(&mut self) -> Flow {
        if !matches!(self.phase, Phase::Streaming(_)) {
            return Flow::Continue;
        }
        let current = self.shared.coordinator_list();
        if current.endpoints.is_empty()
            || self
                .coordinators
                .as_ref()
                .is_some_and(|sent| Arc::ptr_eq(sent, &current))
        {
            return Flow::Continue;
        }
        let message = ServerMessage::Coordinators((*current).clone());
        self.coordinators = Some(current);
        self.send(message).await
    }

    /// Tells a streaming node the key the coordinators are rotating to,
    /// once per key.
    async fn offer_next_key(&mut self) -> Flow {
        if !matches!(self.phase, Phase::Streaming(_)) {
            return Flow::Continue;
        }
        let Some(key) = self.shared.next_key() else {
            return Flow::Continue;
        };
        if self.next_key == Some(key) {
            return Flow::Continue;
        }
        self.next_key = Some(key);
        self.send(ServerMessage::NextCoordinatorKey(NextCoordinatorKey {
            key,
        }))
        .await
    }

    /// Rechecks `pairs` against the current policy: pairs whose entry or
    /// rules changed are sent again, pairs no longer allowed are ended. The
    /// node is told in one [`OnDemand`].
    async fn revalidate(&mut self, pairs: Vec<HeldPair>) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let current = match self.shared.coordinator.on_demand(device, &pairs).await {
            Ok(current) => current,
            Err(error) => return self.failed(&error).await,
        };
        let home = self.shared.coordinator.org_id();
        let limit = self.shared.config.max_on_demand;
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        let mut changes = OnDemand::default();
        for (peer, entry) in current {
            match entry {
                None => {
                    // Declared but never held here counts as ended too.
                    streaming.pairs.pairs.remove(&peer);
                    changes.removed.push(peer);
                }
                Some(entry) => {
                    let digest = entry_digest(&entry, home);
                    let known = streaming.pairs.pairs.get(&peer).map(|pair| pair.digest);
                    if known != Some(digest) {
                        let pair = Pair {
                            outbound: entry.outbound,
                            inbound: entry.inbound.is_some(),
                            digest,
                            seq: 0,
                        };
                        if let Some(old) = streaming.pairs.pairs.get_mut(&peer) {
                            old.outbound = pair.outbound;
                            old.inbound = pair.inbound;
                            old.digest = digest;
                        } else if let Some(evicted) = streaming.pairs.insert(peer, pair, limit) {
                            changes.removed.push(evicted);
                        }
                        changes.upserts.push(entry);
                    }
                }
            }
        }
        let ids = streaming.pairs.ids();
        self.shared.router.set_pairs(device, self.id, ids);
        if changes.is_empty() {
            return Flow::Continue;
        }
        self.send(ServerMessage::OnDemand(changes)).await
    }

    /// A message for the node from elsewhere. An [`Incoming`] makes its
    /// sender an inbound pair first.
    async fn push(&mut self, message: ServerMessage) -> Flow {
        if matches!(self.phase, Phase::Waiting(_)) {
            // Only a decision matters before approval; look it up rather
            // than trusting which message arrived.
            return self.recheck_approval().await;
        }
        let ServerMessage::Incoming(incoming) = message else {
            return self.send(message).await;
        };
        let home = self.shared.coordinator.org_id();
        let limit = self.shared.config.max_on_demand;
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let sender = incoming.peer.record.id();
        if sender == device {
            return Flow::Continue;
        }
        let outbound = streaming
            .pairs
            .pairs
            .get(&sender)
            .is_some_and(|pair| pair.outbound);
        let mut held = incoming.peer.clone();
        held.endpoints.clear();
        let digest = entry_digest(
            &OnDemandPeer {
                peer: held,
                outbound,
                inbound: Some(incoming.rules.clone()),
            },
            home,
        );
        let pair = Pair {
            outbound,
            inbound: true,
            digest,
            seq: 0,
        };
        let evicted = streaming.pairs.insert(sender, pair, limit);
        let ids = streaming.pairs.ids();
        self.shared.router.set_pairs(device, self.id, ids);
        if self.send(ServerMessage::Incoming(incoming)).await != Flow::Continue {
            return Flow::Close;
        }
        let flow = match evicted {
            Some(evicted) => {
                self.send(ServerMessage::OnDemand(OnDemand {
                    upserts: Vec::new(),
                    removed: vec![evicted],
                }))
                .await
            }
            None => Flow::Continue,
        };
        if flow != Flow::Continue {
            return flow;
        }
        self.offer_rule_tags().await
    }

    /// Counts the answer to one of the node's connects or lookups.
    fn count_outcome(&self, outcome: &'static str) {
        if let Some(presence) = &self.presence {
            self.shared.coordinator.count_outcome(presence, outcome);
        }
    }

    /// Pushes the access rule behind each inbound rule the node holds
    /// (its netmap's and those of its inbound pairs) while the organization
    /// collects policy analytics, when they changed since last pushed.
    async fn offer_rule_tags(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let Some(policy) = self
            .shared
            .coordinator
            .analytics_policies()
            .and_then(|policies| policies.borrow().clone())
        else {
            return Flow::Continue;
        };
        let now = self.shared.coordinator.now().0;
        if policy.level_at(acequia_core::control::analytics::DOMAIN_POLICY, now) == 0 {
            return Flow::Continue;
        }
        let device = streaming.device;
        let inbound: Vec<DeviceId> = streaming
            .pairs
            .pairs
            .iter()
            .filter(|(_, pair)| pair.inbound)
            .map(|(&peer, _)| peer)
            .collect();
        let tags = match self.shared.coordinator.rule_tags(device, &inbound).await {
            Ok(tags) => tags,
            Err(error) => {
                tracing::debug!(session = %self.id, %error, "rule tags not computed");
                return Flow::Continue;
            }
        };
        let digest =
            postcard::to_allocvec(&tags).map_or([0; 32], |bytes| *blake3::hash(&bytes).as_bytes());
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if streaming.rule_tags_sent == Some(digest) {
            return Flow::Continue;
        }
        streaming.rule_tags_sent = Some(digest);
        self.send(ServerMessage::RuleTags(tags)).await
    }

    /// Gives the node what its DNS filter needs: its rules, its lists in
    /// words and whether it stays on.
    async fn offer_dns(&mut self) -> Flow {
        let flow = self.offer_dns_lists().await;
        if flow != Flow::Continue {
            return flow;
        }
        let flow = self.offer_dns_rules().await;
        if flow != Flow::Continue {
            return flow;
        }
        self.offer_dns_filter_lock().await
    }

    /// Tells the node whether its person may turn the filter off, when
    /// that changed since last told.
    async fn offer_dns_filter_lock(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let lock = match self
            .shared
            .coordinator
            .dns_filter_lock_of(streaming.device)
            .await
        {
            Ok(lock) => lock,
            Err(error) => {
                tracing::debug!(session = %self.id, %error, "DNS filter lock not read");
                return Flow::Continue;
            }
        };
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if streaming.dns_filter_lock_sent == Some(lock) {
            return Flow::Continue;
        }
        streaming.dns_filter_lock_sent = Some(lock);
        self.send(ServerMessage::DnsFilterLock(lock)).await
    }

    /// Tells the node how to explain what its block lists block, when that
    /// changed since last told.
    async fn offer_dns_lists(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let lists = match self
            .shared
            .coordinator
            .dns_list_notes(streaming.device)
            .await
        {
            Ok(lists) => lists,
            Err(error) => {
                tracing::debug!(session = %self.id, %error, "block lists not read");
                return Flow::Continue;
            }
        };
        let digest =
            postcard::to_allocvec(&lists).map_or([0; 32], |bytes| *blake3::hash(&bytes).as_bytes());
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if streaming.dns_lists_sent == Some(digest) {
            return Flow::Continue;
        }
        streaming.dns_lists_sent = Some(digest);
        self.send(ServerMessage::DnsLists(lists)).await
    }

    /// Gives the node its DNS rules, when they changed since last given.
    async fn offer_dns_rules(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let (telling, rules) = match self
            .shared
            .coordinator
            .told_dns_rules_of(streaming.device)
            .await
        {
            Ok(rules) => rules,
            Err(error) => {
                tracing::debug!(session = %self.id, %error, "DNS rules not read");
                return Flow::Continue;
            }
        };
        // Without its time, which is news every time.
        let digest = postcard::to_allocvec(&(&rules.lists, &rules.rules, &telling))
            .map_or([0; 32], |bytes| *blake3::hash(&bytes).as_bytes());
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if streaming.dns_rules_sent == Some(digest) {
            return Flow::Continue;
        }
        streaming.dns_rules_sent = Some(digest);
        if !telling.rules.is_empty() {
            let flow = self.send(ServerMessage::DnsTelling(telling)).await;
            if !matches!(flow, Flow::Continue) {
                return flow;
            }
        }
        self.send(ServerMessage::DnsRules(rules)).await
    }

    /// Takes a request token; false when the session is over its rate.
    fn allowed(&mut self) -> bool {
        match &mut self.phase {
            Phase::Streaming(streaming) => streaming.limiter.take(),
            Phase::Hello | Phase::Identify | Phase::Waiting(_) => false,
        }
    }

    /// Introduces the node to a peer: checks the pair, hands the peer an
    /// [`Incoming`] wherever its session is, and answers with the peer's
    /// endpoints. A peer the node holds neither in its netmap nor as an
    /// outbound pair becomes one, and the node gets its entry first.
    async fn connect(&mut self, request: Connect) -> Flow {
        let Connect {
            id,
            peer,
            endpoints,
        } = request;
        if endpoints.len() > MAX_ENDPOINTS {
            return self.error(ControlError::UnexpectedMessage).await;
        }
        let answer = |outcome, endpoints| {
            ServerMessage::ConnectResult(ConnectResult {
                id,
                outcome,
                endpoints,
            })
        };
        if !self.allowed() {
            self.count_outcome("connect_limited");
            return self.send(answer(ConnectOutcome::Limited, Vec::new())).await;
        }
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let held = streaming.peers.binary_search(&peer).is_ok()
            || streaming
                .pairs
                .pairs
                .get(&peer)
                .is_some_and(|pair| pair.outbound);
        let inbound = streaming
            .pairs
            .pairs
            .get(&peer)
            .is_some_and(|pair| pair.inbound);
        let decided = match self.shared.coordinator.connect(device, peer).await {
            Ok(decided) => decided,
            Err(error) => return self.failed(&error).await,
        };
        let Some((mut entry, rules)) = decided else {
            self.count_outcome("connect_denied");
            return self.send(answer(ConnectOutcome::Denied, Vec::new())).await;
        };
        entry.endpoints = endpoints;
        let incoming = ServerMessage::Incoming(Box::new(Incoming { peer: entry, rules }));
        let outcome = match self.shared.router.deliver(peer, incoming) {
            Ok(()) => ConnectOutcome::Delivered,
            Err(DeliverError::Offline) => ConnectOutcome::Offline,
            Err(DeliverError::Overloaded) => ConnectOutcome::Limited,
        };
        if outcome != ConnectOutcome::Delivered {
            self.count_outcome(if outcome == ConnectOutcome::Offline {
                "connect_offline"
            } else {
                "connect_limited"
            });
            return self.send(answer(outcome, Vec::new())).await;
        }
        self.count_outcome("connect_delivered");
        if !held {
            let pair = HeldPair {
                peer,
                outbound: true,
                inbound,
            };
            let flow = self.revalidate(vec![pair]).await;
            if flow != Flow::Continue {
                return flow;
            }
        }
        let endpoints = self.shared.router.endpoints_of(peer);
        self.send(answer(ConnectOutcome::Delivered, endpoints))
            .await
    }

    /// Resolves a device the node may connect to; it becomes an outbound
    /// pair. Missing and denied devices answer alike.
    async fn lookup(&mut self, request: Lookup) -> Flow {
        let Lookup { id, by } = request;
        let answer = |answer| ServerMessage::LookupResult(LookupResult { id, answer });
        if !self.allowed() {
            self.count_outcome("lookup_limited");
            return self.send(answer(LookupAnswer::Limited)).await;
        }
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let found = match self.shared.coordinator.lookup(device, &by).await {
            Ok(found) => found,
            Err(error) => return self.failed(&error).await,
        };
        let Some(peer) = found else {
            self.count_outcome("lookup_not_found");
            return self.send(answer(LookupAnswer::NotFound)).await;
        };
        self.count_outcome("lookup_found");
        let home = self.shared.coordinator.org_id();
        let limit = self.shared.config.max_on_demand;
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        let target = peer.record.id();
        let mut evicted = None;
        match streaming.pairs.pairs.get_mut(&target) {
            // The node merges the rules it holds: its entry is unknown here
            // until the next revalidation sends it.
            Some(pair) if pair.inbound => {
                pair.outbound = true;
                pair.digest = [0; 32];
            }
            Some(pair) => {
                pair.outbound = true;
            }
            None => {
                let digest = entry_digest(
                    &OnDemandPeer {
                        peer: peer.clone(),
                        outbound: true,
                        inbound: None,
                    },
                    home,
                );
                let pair = Pair {
                    outbound: true,
                    inbound: false,
                    digest,
                    seq: 0,
                };
                evicted = streaming.pairs.insert(target, pair, limit);
            }
        }
        let ids = streaming.pairs.ids();
        self.shared.router.set_pairs(device, self.id, ids);
        if self.send(answer(LookupAnswer::Found(Box::new(peer)))).await != Flow::Continue {
            return Flow::Close;
        }
        match evicted {
            Some(evicted) => {
                self.send(ServerMessage::OnDemand(OnDemand {
                    upserts: Vec::new(),
                    removed: vec![evicted],
                }))
                .await
            }
            None => Flow::Continue,
        }
    }

    /// The node ended some pairs.
    fn forget(&mut self, forget: &Forget) -> Flow {
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        let before = streaming.pairs.pairs.len();
        for peer in &forget.peers {
            streaming.pairs.pairs.remove(peer);
        }
        if streaming.pairs.pairs.len() != before {
            let ids = streaming.pairs.ids();
            self.shared.router.set_pairs(streaming.device, self.id, ids);
        }
        Flow::Continue
    }

    /// Sends what the node needs after a revision change, or once the
    /// transfer in flight completed.
    async fn follow_revision(&mut self) -> Flow {
        let have = match &mut self.phase {
            Phase::Streaming(streaming) if streaming.outgoing.is_some() => {
                streaming.behind = true;
                return Flow::Continue;
            }
            Phase::Streaming(streaming) => streaming.sent,
            Phase::Hello | Phase::Identify | Phase::Waiting(_) => return Flow::Continue,
        };
        self.shared
            .stats
            .revision_syncs
            .fetch_add(1, Ordering::Relaxed);
        let flow = self.sync_from(have, "revision").await;
        if flow != Flow::Continue {
            return flow;
        }
        let flow = self.ask_posture().await;
        if flow != Flow::Continue {
            return flow;
        }
        let flow = self.offer_analytics().await;
        if flow != Flow::Continue {
            return flow;
        }
        let flow = self.upkeep().await;
        if flow != Flow::Continue {
            return flow;
        }
        let held = match &self.phase {
            Phase::Streaming(streaming) => streaming.pairs.held(),
            Phase::Hello | Phase::Identify | Phase::Waiting(_) => Vec::new(),
        };
        if held.is_empty() {
            return Flow::Continue;
        }
        self.revalidate(held).await
    }

    /// Sends what takes the node from `have` (a snapshot when `None`) to
    /// its current netmap, giving up any transfer in flight.
    async fn sync_from(&mut self, have: Option<NetmapVersion>, trigger: &'static str) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let budget = streaming.budget;
        let started = Instant::now();
        let synced = self
            .shared
            .coordinator
            .sync_peers(device, have, budget)
            .await;
        let metrics = self.shared.coordinator.metrics();
        metrics
            .sync_seconds
            .observe_duration([trigger], started.elapsed());
        let (update, peers) = match synced {
            Ok(synced) => synced,
            Err(Error::ReauthenticationRequired(_)) => {
                return self.put_out(WaitsFor::Proof).await;
            }
            Err(Error::UserSuspended(_)) => {
                return self.put_out(WaitsFor::Reactivation).await;
            }
            Err(error) => return self.failed(&error).await,
        };
        metrics.netmap_updates.inc([match &update {
            NetmapUpdate::Snapshot(_) => "snapshot",
            NetmapUpdate::Delta(_) => "delta",
            NetmapUpdate::Current(_) => "current",
        }]);
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        streaming.outgoing = None;
        streaming.behind = false;
        // Peers of the netmap the node holds once this arrives, whatever
        // kind of update it is: a resumed node holds one this session never
        // sent.
        streaming.sent = Some(match &update {
            NetmapUpdate::Snapshot(netmap) => netmap.version,
            NetmapUpdate::Delta(delta) => delta.version,
            NetmapUpdate::Current(version) => *version,
        });
        streaming.peers.clone_from(&peers);
        if let Some(payload) = update.into_payload() {
            return self.send_update(device, payload, peers).await;
        }
        self.shared.router.set_peers(device, self.id, peers);
        Flow::Continue
    }

    /// Sends `payload` in one frame when it fits one chunk, as a transfer
    /// of chunks otherwise. The router learns `peers` once the node holds
    /// the netmap, so the endpoints it pushes follow the netmap adding
    /// their peer.
    async fn send_update(
        &mut self,
        device: DeviceId,
        payload: NetmapPayload,
        peers: Arc<[DeviceId]>,
    ) -> Flow {
        let bytes = match payload.encode(Some(self.shared.coordinator.org_id())) {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::error!(session = %self.id, %error, "cannot encode a netmap");
                return Flow::Close;
            }
        };
        #[expect(
            clippy::cast_precision_loss,
            reason = "a netmap's size in a histogram; precision past 2^52 bytes is moot"
        )]
        let size = bytes.len() as f64;
        self.shared.coordinator.metrics().netmap_bytes.observe(
            [match payload {
                NetmapPayload::Snapshot(_) => "snapshot",
                NetmapPayload::Delta(_) => "delta",
            }],
            size,
        );
        if bytes.len() <= CHUNK_SIZE {
            if self.send(payload.into_message()).await != Flow::Continue {
                return Flow::Close;
            }
            self.shared.router.set_peers(device, self.id, peers);
            return Flow::Continue;
        }
        self.transfers += 1;
        let transfer = TransferId(self.transfers);
        let chunks = split(transfer, &bytes, CHUNK_SIZE);
        tracing::debug!(
            session = %self.id,
            %transfer,
            bytes = bytes.len(),
            chunks = chunks.len(),
            "netmap sent in chunks"
        );
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        streaming.outgoing = Some(Outgoing {
            transfer,
            queued: chunks.into(),
            in_flight: 0,
            peers,
        });
        self.pump().await
    }

    /// Sends queued chunks while the window has room.
    async fn pump(&mut self) -> Flow {
        loop {
            let Phase::Streaming(streaming) = &mut self.phase else {
                return Flow::Continue;
            };
            let Some(outgoing) = streaming.outgoing.as_mut() else {
                return Flow::Continue;
            };
            if outgoing.in_flight >= CHUNK_WINDOW {
                return Flow::Continue;
            }
            let Some(chunk) = outgoing.queued.pop_front() else {
                return Flow::Continue;
            };
            outgoing.in_flight += 1;
            if self.send(ServerMessage::Chunk(chunk)).await != Flow::Continue {
                return Flow::Close;
            }
        }
    }

    /// One chunk arrived: send more, or finish the transfer.
    async fn chunk_ack(&mut self, ack: ChunkAck) -> Flow {
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        // Acks of a transfer given up (resync, newer update) are stale.
        let Some(outgoing) = streaming
            .outgoing
            .as_mut()
            .filter(|outgoing| outgoing.transfer == ack.transfer && outgoing.in_flight > 0)
        else {
            return Flow::Continue;
        };
        outgoing.in_flight -= 1;
        if !outgoing.queued.is_empty() {
            return self.pump().await;
        }
        if outgoing.in_flight > 0 {
            return Flow::Continue;
        }
        let Some(done) = streaming.outgoing.take() else {
            return Flow::Continue;
        };
        self.shared.router.set_peers(device, self.id, done.peers);
        if std::mem::take(&mut streaming.behind) {
            return self.follow_revision().await;
        }
        Flow::Continue
    }

    /// A snapshot the node asked for: now while its bucket allows, else
    /// once, when it does (further requests meanwhile are the same one).
    fn resync(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if streaming.resync_deferred {
            return Flow::Continue;
        }
        streaming.resync_deferred = true;
        let wait = streaming.resync_limiter.wait();
        let inbox = self.inbox.clone();
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            if let Some(inbox) = inbox.upgrade() {
                // A full queue means the session is overloaded and closing.
                let _ = inbox.try_send(Input::Resync);
            }
        });
        Flow::Continue
    }

    async fn deferred_resync(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        streaming.resync_deferred = false;
        if !streaming.resync_limiter.take() {
            // Woken early (a wait rounds down): wait again.
            return self.resync();
        }
        self.sync_from(None, "resync").await
    }

    async fn ack(&mut self, ack: NetmapAck) -> Flow {
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if streaming.acked == Some(ack.version) {
            return Flow::Continue;
        }
        if !streaming.ack_limiter.take() {
            tracing::debug!(session = %self.id, "acknowledgement over the rate dropped");
            return Flow::Continue;
        }
        let device = streaming.device;
        let started = Instant::now();
        let acked = self.shared.coordinator.ack(device, ack.version).await;
        self.shared
            .coordinator
            .metrics()
            .ack_seconds
            .observe_duration([], started.elapsed());
        match acked {
            Ok(()) => {
                if let Phase::Streaming(streaming) = &mut self.phase {
                    streaming.acked = Some(ack.version);
                }
                Flow::Continue
            }
            Err(Error::UnknownNetmapVersion { .. }) => {
                self.error(ControlError::UnexpectedMessage).await
            }
            Err(error) => self.failed(&error).await,
        }
    }

    /// Applies an endpoint report now while the bucket allows; otherwise
    /// keeps it as the one applied when it does, replacing any report
    /// already waiting.
    async fn endpoints(&mut self, report: EndpointReport) -> Flow {
        if report.endpoints.len() > MAX_ENDPOINTS {
            return self.error(ControlError::UnexpectedMessage).await;
        }
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if streaming.endpoints_limiter.take() {
            streaming.endpoints_deferred = None;
            let device = streaming.device;
            self.apply_endpoints(device, &report.endpoints);
        } else if streaming
            .endpoints_deferred
            .replace(report.endpoints)
            .is_none()
        {
            let wait = streaming.endpoints_limiter.wait();
            self.wake_after(wait, Input::Endpoints);
        }
        Flow::Continue
    }

    /// The report waiting for its turn, if the bucket allows it now.
    fn deferred_endpoints(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        if streaming.endpoints_deferred.is_none() {
            return Flow::Continue;
        }
        if !streaming.endpoints_limiter.take() {
            // Woken early (a wait rounds down): wait again.
            let wait = streaming.endpoints_limiter.wait();
            self.wake_after(wait, Input::Endpoints);
            return Flow::Continue;
        }
        let device = streaming.device;
        if let Some(endpoints) = streaming.endpoints_deferred.take() {
            self.apply_endpoints(device, &endpoints);
        }
        Flow::Continue
    }

    fn apply_endpoints(&self, device: DeviceId, endpoints: &[SocketAddr]) {
        self.shared
            .stats
            .endpoint_reports
            .fetch_add(1, Ordering::Relaxed);
        self.shared.router.report(device, self.id, endpoints);
    }

    /// Hands `input` to this session after `wait`.
    fn wake_after(&self, wait: std::time::Duration, input: Input) {
        let inbox = self.inbox.clone();
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            if let Some(inbox) = inbox.upgrade() {
                // A full queue means the session is overloaded and closing.
                let _ = inbox.try_send(input);
            }
        });
    }

    async fn drain_mailbox(&mut self) -> Flow {
        if let Phase::Waiting(waiting) = &self.phase {
            if waiting.mailbox.replaced() {
                tracing::debug!(session = %self.id, "a newer session of the device took over");
                return Flow::Close;
            }
            // Nothing is published before approval.
            drop(waiting.mailbox.take_endpoints());
            if waiting.mailbox.take_stale() {
                return self.recheck_approval().await;
            }
            return Flow::Continue;
        }
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        if streaming.mailbox.replaced() {
            tracing::debug!(session = %self.id, "a newer session of the device took over");
            self.end = crate::service::analytics::SessionEnd::Superseded;
            return Flow::Close;
        }
        if streaming.mailbox.take_stale() {
            let flow = self.follow_revision().await;
            if flow != Flow::Continue {
                return flow;
            }
            let flow = self.offer_rule_tags().await;
            if flow != Flow::Continue {
                return flow;
            }
            let flow = self.offer_dns().await;
            if flow != Flow::Continue {
                return flow;
            }
        }
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        for (peer, endpoints) in streaming.mailbox.take_endpoints() {
            let message = ServerMessage::PeerEndpoints(PeerEndpoints { peer, endpoints });
            if self.send(message).await != Flow::Continue {
                return Flow::Close;
            }
        }
        Flow::Continue
    }

    /// The identified device leaves the organization: it is revoked (the
    /// transport proved the session holds its key), told so, and the
    /// session ends.
    async fn leave(&mut self) -> Flow {
        let device = match &self.phase {
            Phase::Streaming(streaming) => streaming.device,
            Phase::Waiting(waiting) => waiting.device,
            Phase::Hello | Phase::Identify => {
                return self.error(ControlError::NotAuthenticated).await;
            }
        };
        match self.shared.coordinator.leave(device).await {
            Ok(()) => {
                tracing::info!(session = %self.id, "device left the organization");
                match self.send(ServerMessage::Left).await {
                    Flow::Continue => Flow::Linger,
                    flow => flow,
                }
            }
            Err(error) => self.failed(&error).await,
        }
    }

    /// Answers a failed coordinator operation. Revoked and unknown devices
    /// are told so and leave; internal failures end the session so the node
    /// reconnects (maybe to another replica).
    async fn failed(&mut self, error: &Error) -> Flow {
        let rejection = match error {
            Error::DeviceRevoked(_) => Some(AuthRejection::Revoked),
            Error::UnknownDevice(_) => Some(AuthRejection::UnknownDevice),
            _ => None,
        };
        if let Some(reason) = rejection {
            tracing::info!(session = %self.id, ?reason, "device no longer admitted");
            self.end = crate::service::analytics::SessionEnd::Revoked;
            let rejected = ServerMessage::Auth(AuthResult::Rejected(reason));
            return match self.send(rejected).await {
                Flow::Continue => Flow::Linger,
                flow => flow,
            };
        }
        let answer = error.control_error();
        if answer == ControlError::Internal {
            tracing::error!(session = %self.id, %error, "control request failed");
        } else {
            tracing::info!(session = %self.id, %error, "control request refused");
        }
        self.refuse(answer).await
    }

    async fn unsupported_version(&mut self) -> Flow {
        // Peers of any version read the hello encoding.
        self.version = ProtocolVersion::HELLO;
        self.refuse(ControlError::UnsupportedVersion {
            supported: ProtocolVersion::SUPPORTED,
        })
        .await
    }

    /// Answers with `error`; the session goes on.
    async fn error(&mut self, error: ControlError) -> Flow {
        self.send(ServerMessage::Error(error)).await
    }

    /// Answers with `error` and ends the session once it had time to
    /// arrive.
    async fn refuse(&mut self, error: ControlError) -> Flow {
        match self.error(error).await {
            Flow::Continue => Flow::Linger,
            flow => flow,
        }
    }

    /// The next input: those stashed while waiting for a migration first.
    /// Cancellation-safe.
    async fn next_input(&mut self) -> Option<Input> {
        match self.stash.pop_front() {
            Some(input) => Some(input),
            None => self.input.recv().await,
        }
    }

    /// Waits up to [`MIGRATION_GRACE`] for the dispatcher to say the node
    /// moved, stashing whatever else arrives meanwhile. zudp moves a peer
    /// (and stops knowing its old address) before the dispatcher hears of
    /// it, so a send in between fails though the node is there.
    async fn await_migration(&mut self) -> bool {
        let deadline = tokio::time::sleep(MIGRATION_GRACE);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => return false,
                input = self.input.recv() => match input {
                    None => return false,
                    Some(Input::Migrated(peer)) => {
                        self.peer = peer;
                        return true;
                    }
                    Some(other) => self.stash.push_back(other),
                },
            }
        }
    }

    async fn send(&mut self, message: ServerMessage) -> Flow {
        self.shared.coordinator.metrics().server_message(&message);
        let home = self.shared.coordinator.org_id();
        let Some(frame) = encode(self.version, message, home) else {
            return Flow::Close;
        };
        let mut sent = self.send_frame(frame.clone()).await;
        if matches!(sent, Ok(Err(_))) && self.await_migration().await {
            sent = self.send_frame(frame).await;
        }
        match sent {
            Ok(Ok(())) => Flow::Continue,
            // zudp errors may name the node's address: not logged.
            Ok(Err(_)) => {
                tracing::debug!(session = %self.id, "cannot send to the node");
                Flow::Close
            }
            Err(_) => {
                tracing::info!(session = %self.id, "node stalled its stream; closing the session");
                Flow::Close
            }
        }
    }

    /// Sends `frame` on the reliable stream. Reliable sends wait for room
    /// in the node's window (zudp flow control); a node that makes none is
    /// stalled and loses its session instead of holding this task.
    async fn send_frame(
        &self,
        frame: Bytes,
    ) -> Result<Result<(), zudp::Error>, tokio::time::error::Elapsed> {
        tokio::time::timeout(
            self.shared.config.send_timeout,
            self.shared
                .sender
                .send_stream(RawBytes(frame), self.peer, zudp::DEFAULT_STREAM),
        )
        .await
    }

    /// Keeps the transport up for a while so the last message arrives,
    /// unless the node leaves first.
    async fn linger(&mut self) {
        let deadline = tokio::time::sleep(self.shared.config.linger);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => return,
                input = self.input.recv() => match input {
                    None => return,
                    Some(Input::Migrated(peer)) => self.peer = peer,
                    Some(
                        Input::Frame(_) | Input::Push(_) | Input::Resync | Input::Endpoints,
                    ) => {}
                },
            }
        }
    }
}

async fn wait_mailbox(mailbox: Option<&Mailbox>) {
    match mailbox {
        Some(mailbox) => mailbox.ready().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_never_show_addresses() {
        assert_eq!(SessionId(7).to_string(), "s7");
    }
}
