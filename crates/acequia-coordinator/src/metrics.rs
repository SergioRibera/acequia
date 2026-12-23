//! Operations metrics of one replica, exposed as OpenMetrics (or the
//! Prometheus text format) on a listener of its own ([`serve`]).
//!
//! Every label value is a `&'static str` from a closed set (protocol
//! variant names, results, kinds), so no series carries an address, a
//! name, an id or anything a node sent: what can be scraped is counts and
//! durations only. Metric names follow
//! `acequia_coordinator_<what>[_<unit>][_total]` with base units.
//!
//! sismo (the project's instrumentation library) has no aggregating
//! registry or exposition encoder yet; this module is the small registry
//! and encoder the coordinator needs until it does (docs/observability.md
//! §6.1, G1 and G4), with names that will carry over.

mod process;
mod registry;
mod serve;
mod text;
mod variant;

use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use acequia_core::control::{AuthResult, ClientMessage, ServerMessage};

pub use process::ProcessStats;
pub use registry::{BYTES, Counter, CounterVec, Gauge, HistogramData, HistogramVec, SECONDS};
pub use serve::{DEFAULT_METRICS_LISTEN, MetricsError, MetricsServer, MetricsSettings};
pub use text::{Exposition, Format};
pub use variant::variant_name;

use crate::server::RelayBudget;
use crate::store::Store;

/// What a session is doing, for the sessions gauge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// Handshake done, no device identified yet.
    Unidentified,
    /// A registered device waiting for an admin's approval.
    Waiting,
    /// A device in the network, receiving netmaps.
    Streaming,
}

impl SessionState {
    const ALL: [Self; 3] = [Self::Unidentified, Self::Waiting, Self::Streaming];

    const fn label(self) -> &'static str {
        match self {
            Self::Unidentified => "unidentified",
            Self::Waiting => "waiting",
            Self::Streaming => "streaming",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Unidentified => 0,
            Self::Waiting => 1,
            Self::Streaming => 2,
        }
    }
}

/// Keeps the sessions gauge right for one session: counted in its state
/// while it lives, uncounted when dropped however the session ends.
#[derive(Debug)]
pub struct SessionGauge {
    metrics: Arc<Metrics>,
    state: SessionState,
}

impl SessionGauge {
    /// Counts a new session as unidentified.
    #[must_use]
    pub fn new(metrics: Arc<Metrics>) -> Self {
        metrics.sessions[SessionState::Unidentified.index()].add(1);
        Self {
            metrics,
            state: SessionState::Unidentified,
        }
    }

    /// Moves the session to `state`.
    pub fn set(&mut self, state: SessionState) {
        if state != self.state {
            self.metrics.sessions[self.state.index()].add(-1);
            self.metrics.sessions[state.index()].add(1);
            self.state = state;
        }
    }
}

impl Drop for SessionGauge {
    fn drop(&mut self) {
        self.metrics.sessions[self.state.index()].add(-1);
    }
}

/// The latest counters of the control and relay sockets (their owners
/// sample them every few seconds).
#[derive(Default)]
struct Sockets {
    control: Option<zudp::EngineStats>,
    relay: Option<zudp::EngineStats>,
}

/// The metrics of one replica.
#[derive(Debug)]
pub struct Metrics {
    started: SystemTime,
    started_at: Instant,
    /// Sessions by [`SessionState`].
    sessions: [Gauge; 3],
    /// Handshakes that opened a session.
    pub handshakes: Counter,
    /// Sessions closed or refused by the server: `full`, `evicted`,
    /// `queue_full`.
    pub sessions_refused: CounterVec<1>,
    /// Authentication answers: `accepted` or the rejection.
    pub auth: CounterVec<1>,
    /// Devices registered (invite or enrollment).
    pub registrations: Counter,
    /// Control requests refused, by error.
    pub control_errors: CounterVec<1>,
    /// Control messages by direction and kind.
    pub messages: CounterVec<2>,
    /// Netmap updates sent: `snapshot`, `delta` or `current`.
    pub netmap_updates: CounterVec<1>,
    /// Netmap updates encoded, by kind and size.
    pub netmap_bytes: HistogramVec<1>,
    /// Chunks of large netmap updates sent.
    pub netmap_chunks: Counter,
    /// Time to compute a node's update: `session` (first sync),
    /// `revision`, `resync`.
    pub sync_seconds: HistogramVec<1>,
    /// Time to record a node's acknowledgement.
    pub ack_seconds: HistogramVec<0>,
    /// The organization's revision in the database, as last polled.
    pub revision_database: Gauge,
    /// The revision this replica's sessions were last told about.
    pub revision_applied: Gauge,
    /// Revision moves that woke sessions, and how many sessions.
    pub revision_wakes: Counter,
    /// Live replicas registered in the database, this one included.
    pub replicas: Gauge,
    /// Replica links up.
    pub replica_links: Gauge,
    /// Devices whose key may use this replica's relay.
    pub relay_clients: Gauge,
    /// Relayed frames between replicas dropped for lack of room, by
    /// direction (`out`, `in`).
    pub relay_replica_dropped: CounterVec<1>,
    /// The relay's budget, when this replica runs one.
    relay_budget: OnceLock<RelayBudget>,
    /// Admin calls by call and result.
    pub admin_calls: CounterVec<2>,
    /// Admin call durations.
    pub admin_seconds: HistogramVec<0>,
    /// HTTP API requests by route template and status class.
    pub api_requests: CounterVec<2>,
    /// HTTP API problems by code.
    pub api_problems: CounterVec<1>,
    /// Webhook delivery attempts by outcome.
    pub webhook_deliveries: CounterVec<1>,
    /// Blocklist refresh runs by result.
    pub blocklist_refreshes: CounterVec<1>,
    /// Notices pushed to sessions and those missed (offline, overloaded).
    pub notices: CounterVec<1>,
    /// Analytics hours by what became of them.
    pub analytics_hours: CounterVec<1>,
    /// DNS queries nodes reported, organization total.
    pub analytics_dns_queries: Counter,
    /// Blocked lookups nodes reported, by list label (at most
    /// [`MAX_LIST_LABELS`], the rest `other`).
    analytics_dns_blocked: Mutex<ListCounters>,
    /// Analytics flush durations.
    pub analytics_flush_seconds: HistogramVec<0>,
    /// Rows analytics flushes upserted.
    pub analytics_flush_rows: Counter,
    sockets: Mutex<Sockets>,
}

/// Lists named by the per-list counters at most; more count as `other`.
pub const MAX_LIST_LABELS: usize = 64;

/// Blocked lookups per list label. Labels are the administrator's list
/// sources (origin and format, never a path), interned once each: at most
/// [`MAX_LIST_LABELS`] live for the process.
#[derive(Debug, Default)]
struct ListCounters {
    labels: std::collections::HashMap<String, &'static str>,
    values: std::collections::BTreeMap<[&'static str; 1], u64>,
}

impl ListCounters {
    fn add(&mut self, label: &str, n: u64) {
        let interned = if let Some(&known) = self.labels.get(label) {
            known
        } else if self.labels.len() < MAX_LIST_LABELS {
            let leaked: &'static str = Box::leak(label.to_owned().into_boxed_str());
            self.labels.insert(label.to_owned(), leaked);
            leaked
        } else {
            "other"
        };
        let value = self.values.entry([interned]).or_default();
        *value = value.saturating_add(n);
    }
}

impl std::fmt::Debug for Sockets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sockets")
            .field("control", &self.control.is_some())
            .field("relay", &self.relay.is_some())
            .finish()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started: SystemTime::now(),
            started_at: Instant::now(),
            sessions: Default::default(),
            handshakes: Counter::default(),
            sessions_refused: CounterVec::default(),
            auth: CounterVec::default(),
            registrations: Counter::default(),
            control_errors: CounterVec::default(),
            messages: CounterVec::default(),
            netmap_updates: CounterVec::default(),
            netmap_bytes: HistogramVec::new(BYTES),
            netmap_chunks: Counter::default(),
            sync_seconds: HistogramVec::new(SECONDS),
            ack_seconds: HistogramVec::new(SECONDS),
            revision_database: Gauge::default(),
            revision_applied: Gauge::default(),
            revision_wakes: Counter::default(),
            replicas: Gauge::default(),
            replica_links: Gauge::default(),
            relay_clients: Gauge::default(),
            relay_replica_dropped: CounterVec::default(),
            relay_budget: OnceLock::new(),
            admin_calls: CounterVec::default(),
            admin_seconds: HistogramVec::new(SECONDS),
            api_requests: CounterVec::default(),
            api_problems: CounterVec::default(),
            webhook_deliveries: CounterVec::default(),
            blocklist_refreshes: CounterVec::default(),
            notices: CounterVec::default(),
            analytics_hours: CounterVec::default(),
            analytics_dns_queries: Counter::default(),
            analytics_dns_blocked: Mutex::default(),
            analytics_flush_seconds: HistogramVec::new(SECONDS),
            analytics_flush_rows: Counter::default(),
            sockets: Mutex::default(),
        }
    }
}

impl Metrics {
    /// Counts what an analytics flush did; `labels` names list sources.
    pub fn analytics_flushed(
        &self,
        flushed: &crate::analytics::Flushed,
        labels: &std::collections::HashMap<String, String>,
        elapsed: std::time::Duration,
    ) {
        let report = &flushed.report;
        for (result, n) in [
            ("accepted", report.accepted),
            ("duplicate", report.duplicates),
            ("out_of_range", report.out_of_range),
            ("refused", report.refused),
            ("implausible", report.implausible),
        ] {
            if n > 0 {
                self.analytics_hours.add([result], u64::from(n));
            }
        }
        self.analytics_dns_queries.add(flushed.queries);
        let mut lists = self
            .analytics_dns_blocked
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (source, n) in &flushed.blocked {
            let label = labels.get(source).map_or("other", String::as_str);
            lists.add(label, *n);
        }
        drop(lists);
        self.analytics_flush_seconds.observe_duration([], elapsed);
        self.analytics_flush_rows.add(u64::from(report.rows));
    }

    /// Blocked lookups counted for `label` (tests).
    #[must_use]
    pub fn analytics_blocked(&self, label: &str) -> u64 {
        self.analytics_dns_blocked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values
            .iter()
            .filter(|([name], _)| *name == label)
            .map(|(_, value)| *value)
            .sum()
    }

    /// Sessions in `state` now.
    #[must_use]
    pub fn sessions(&self, state: SessionState) -> i64 {
        self.sessions[state.index()].get()
    }

    /// The control socket's counters now.
    pub fn sample_control_socket(&self, stats: zudp::EngineStats) {
        self.sockets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .control = Some(stats);
    }

    /// This replica runs a relay with `budget`; the first call stands.
    pub(crate) fn relay_runs_with(&self, budget: RelayBudget) {
        let _first = self.relay_budget.set(budget);
    }

    /// The relay socket's counters now.
    pub fn sample_relay_socket(&self, stats: zudp::EngineStats) {
        self.sockets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .relay = Some(stats);
    }

    /// Counts a message a node sent.
    pub fn client_message(&self, message: &ClientMessage) {
        self.messages.inc(["in", variant_name(message)]);
    }

    /// Counts a message sent to a node, and what it says about the
    /// session: authentication results, refusals, registrations, netmaps.
    pub fn server_message(&self, message: &ServerMessage) {
        self.messages.inc(["out", variant_name(message)]);
        match message {
            ServerMessage::Auth(AuthResult::Accepted { .. }) => self.auth.inc(["accepted"]),
            ServerMessage::Auth(AuthResult::Rejected(reason)) => {
                self.auth.inc([variant_name(reason)]);
            }
            ServerMessage::Error(error) => self.control_errors.inc([variant_name(error)]),
            ServerMessage::Registered(_) => self.registrations.inc(),
            ServerMessage::Chunk(_) => self.netmap_chunks.inc(),
            _ => {}
        }
    }

    /// Renders every metric, with the database pool and transactions of
    /// `store`.
    #[must_use]
    pub fn render(&self, store: &Store, format: Format) -> String {
        let mut out = Exposition::new(format);
        self.render_process(&mut out);
        self.render_sessions(&mut out);
        self.render_netmaps(&mut out);
        self.render_replicas(&mut out);
        self.render_sockets(&mut out);
        self.render_admin(&mut out);
        store.stats().render(&mut out, store);
        out.finish()
    }

    fn render_process(&self, out: &mut Exposition) {
        const VERSION: &str = env!("CARGO_PKG_VERSION");
        out.gauge(
            "acequia_coordinator_build_info",
            "Build of the running coordinator (always 1).",
            ["version"],
            [([VERSION], 1)],
        );
        out.gauge_f64(
            "acequia_coordinator_start_time_seconds",
            "When the process started, in seconds since the Unix epoch.",
            self.started
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |since| since.as_secs_f64()),
        );
        out.gauge_f64(
            "acequia_coordinator_uptime_seconds",
            "Time since the process started.",
            self.started_at.elapsed().as_secs_f64(),
        );
        let process = ProcessStats::read();
        let optional =
            |value: Option<u64>| value.map(|value| ([], i64::try_from(value).unwrap_or(i64::MAX)));
        out.gauge(
            "acequia_coordinator_resident_memory_bytes",
            "Resident memory of the process.",
            [],
            optional(process.resident_bytes),
        );
        out.gauge(
            "acequia_coordinator_open_fds",
            "Open file descriptors of the process.",
            [],
            optional(process.open_fds),
        );
        out.gauge(
            "acequia_coordinator_threads",
            "Threads of the process.",
            [],
            optional(process.threads),
        );
    }

    fn render_sessions(&self, out: &mut Exposition) {
        out.gauge(
            "acequia_coordinator_sessions",
            "Control sessions on this replica, by state.",
            ["state"],
            SessionState::ALL.map(|state| ([state.label()], self.sessions(state))),
        );
        out.counter(
            "acequia_coordinator_handshakes",
            "Transport handshakes that opened a control session.",
            [],
            [([], self.handshakes.get())],
        );
        out.counter(
            "acequia_coordinator_sessions_refused",
            "Sessions refused or closed by the server (full, evicted, queue_full).",
            ["reason"],
            self.sessions_refused.snapshot(),
        );
        out.counter(
            "acequia_coordinator_auth",
            "Authentication answers: accepted, or the rejection reason.",
            ["result"],
            self.auth.snapshot(),
        );
        out.counter(
            "acequia_coordinator_registrations",
            "Devices registered with an invite or by enrollment.",
            [],
            [([], self.registrations.get())],
        );
        out.counter(
            "acequia_coordinator_control_errors",
            "Control requests refused, by error.",
            ["error"],
            self.control_errors.snapshot(),
        );
        out.counter(
            "acequia_coordinator_control_messages",
            "Control messages by direction (in, out) and kind.",
            ["direction", "kind"],
            self.messages.snapshot(),
        );
    }

    fn render_netmaps(&self, out: &mut Exposition) {
        out.counter(
            "acequia_coordinator_netmap_updates",
            "Netmap updates for nodes: snapshot, delta, or current (nothing to send).",
            ["kind"],
            self.netmap_updates.snapshot(),
        );
        out.histogram(
            "acequia_coordinator_netmap_update_bytes",
            "Encoded size of netmap updates sent.",
            ["kind"],
            self.netmap_bytes.bounds(),
            self.netmap_bytes.snapshot(),
        );
        out.counter(
            "acequia_coordinator_netmap_chunks",
            "Chunks of netmap updates larger than one frame.",
            [],
            [([], self.netmap_chunks.get())],
        );
        out.histogram(
            "acequia_coordinator_netmap_sync_seconds",
            "Time to compute a node's netmap update, by trigger.",
            ["trigger"],
            self.sync_seconds.bounds(),
            self.sync_seconds.snapshot(),
        );
        out.histogram(
            "acequia_coordinator_netmap_ack_seconds",
            "Time to record a node's acknowledgement.",
            [],
            self.ack_seconds.bounds(),
            self.ack_seconds.snapshot(),
        );
    }

    fn render_replicas(&self, out: &mut Exposition) {
        let database = self.revision_database.get();
        let applied = self.revision_applied.get();
        out.gauge(
            "acequia_coordinator_revision",
            "Directory revision: in the database (last poll), and the one this replica's sessions were told about.",
            ["source"],
            [(["database"], database), (["applied"], applied)],
        );
        out.gauge(
            "acequia_coordinator_revision_lag",
            "Revisions between the database and what this replica applied.",
            [],
            [([], database.saturating_sub(applied).max(0))],
        );
        out.counter(
            "acequia_coordinator_revision_wakes",
            "Revision moves that woke sessions to sync.",
            [],
            [([], self.revision_wakes.get())],
        );
        out.gauge(
            "acequia_coordinator_replicas",
            "Live replicas registered in the database (0 when this one does not register).",
            [],
            [([], self.replicas.get())],
        );
        out.gauge(
            "acequia_coordinator_replica_links",
            "Links up to other replicas.",
            [],
            [([], self.replica_links.get())],
        );
        out.gauge(
            "acequia_coordinator_relay_clients",
            "Devices whose key may use this replica's relay.",
            [],
            [([], self.relay_clients.get())],
        );
        if let Some(budget) = self.relay_budget.get() {
            out.gauge(
                "acequia_coordinator_relay_budget_bytes_per_second",
                "Most the relay forwards, sustained, for a device, an address and the replica.",
                ["scope"],
                budget
                    .bytes_per_sec()
                    .map(|(scope, bytes)| ([scope], bytes)),
            );
        }
    }

    fn render_sockets(&self, out: &mut Exposition) {
        let (control, relay) = {
            let sockets = self.sockets.lock().unwrap_or_else(PoisonError::into_inner);
            (sockets.control.clone(), sockets.relay.clone())
        };
        let mut dropped = Vec::new();
        for (socket, stats) in [("control", &control), ("relay", &relay)] {
            if let Some(stats) = stats {
                dropped.extend([
                    ([socket, "rate_limited"], stats.dropped_rate_limited),
                    ([socket, "peer_cap"], stats.dropped_peer_cap),
                    ([socket, "unauthenticated"], stats.dropped_unauthenticated),
                    ([socket, "xx_initiation"], stats.dropped_xx_initiations),
                ]);
            }
        }
        out.counter(
            "acequia_coordinator_transport_dropped",
            "Packets the zudp sockets dropped, by socket and reason.",
            ["socket", "reason"],
            dropped,
        );
        let Some(relay) = relay else {
            return;
        };
        out.counter(
            "acequia_coordinator_relay_forwarded_packets",
            "Frames the relay forwarded between clients.",
            [],
            [([], relay.relay_forwarded_packets)],
        );
        out.counter(
            "acequia_coordinator_relay_forwarded_bytes",
            "Bytes the relay forwarded between clients.",
            [],
            [([], relay.relay_forwarded_bytes)],
        );
        out.counter(
            "acequia_coordinator_relay_dropped",
            "Frames the relay dropped: rate_limited, oversize, unreachable (target offline or denied), denied.",
            ["reason"],
            [
                (["rate_limited"], relay.relay_dropped_rate_limited),
                (["oversize"], relay.relay_dropped_oversize),
                (["unreachable"], relay.relay_unreachable),
                (["denied"], relay.relay_denied),
            ],
        );
        out.counter(
            "acequia_coordinator_relay_replica_packets",
            "Frames the relay exchanged with the relays of other replicas; `in` is part of the forwarded ones.",
            ["direction"],
            [
                (["out"], relay.relay_handed_over_packets),
                (["in"], relay.relay_taken_over_packets),
            ],
        );
        out.counter(
            "acequia_coordinator_relay_replica_bytes",
            "Bytes the relay exchanged with the relays of other replicas.",
            ["direction"],
            [
                (["out"], relay.relay_handed_over_bytes),
                (["in"], relay.relay_taken_over_bytes),
            ],
        );
        out.counter(
            "acequia_coordinator_relay_replica_dropped",
            "Relayed frames between replicas dropped because a queue was full.",
            ["direction"],
            self.relay_replica_dropped.snapshot(),
        );
        out.counter(
            "acequia_coordinator_relay_sessions_evicted",
            "Relay sessions evicted to keep networks within their caps.",
            [],
            [([], relay.relay_sessions_evicted)],
        );
        out.counter(
            "acequia_coordinator_relay_introductions",
            "Client pairs the relay introduced for hole punching.",
            [],
            [([], relay.relay_introductions)],
        );
    }

    fn render_admin(&self, out: &mut Exposition) {
        out.counter(
            "acequia_coordinator_admin_calls",
            "Admin calls (sessions and API tokens) by call and result.",
            ["call", "result"],
            self.admin_calls.snapshot(),
        );
        out.histogram(
            "acequia_coordinator_admin_call_seconds",
            "Admin call durations.",
            [],
            self.admin_seconds.bounds(),
            self.admin_seconds.snapshot(),
        );
        out.counter(
            "acequia_coordinator_api_requests",
            "HTTP API requests by route template and status class.",
            ["route", "status"],
            self.api_requests.snapshot(),
        );
        out.counter(
            "acequia_coordinator_api_problems",
            "HTTP API problem answers by code.",
            ["code"],
            self.api_problems.snapshot(),
        );
        out.counter(
            "acequia_coordinator_webhook_deliveries",
            "Webhook delivery attempts by outcome.",
            ["outcome"],
            self.webhook_deliveries.snapshot(),
        );
        out.counter(
            "acequia_coordinator_blocklist_refreshes",
            "Blocklist source refreshes by result.",
            ["result"],
            self.blocklist_refreshes.snapshot(),
        );
        out.counter(
            "acequia_coordinator_notices",
            "Notices for sessions: delivered or missed.",
            ["result"],
            self.notices.snapshot(),
        );
        out.counter(
            "acequia_coordinator_analytics_reports",
            "Analytics hours nodes reported, by what became of them.",
            ["result"],
            self.analytics_hours.snapshot(),
        );
        out.counter(
            "acequia_coordinator_analytics_dns_queries",
            "DNS queries nodes reported (organization total).",
            [],
            [([], self.analytics_dns_queries.get())],
        );
        let blocked: Vec<([&'static str; 1], u64)> = self
            .analytics_dns_blocked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values
            .iter()
            .map(|(labels, value)| (*labels, *value))
            .collect();
        out.counter(
            "acequia_coordinator_analytics_dns_blocked",
            "Blocked lookups nodes reported, by list (origin and format).",
            ["list"],
            blocked,
        );
        out.histogram(
            "acequia_coordinator_analytics_flush_seconds",
            "Analytics flush durations.",
            [],
            self.analytics_flush_seconds.bounds(),
            self.analytics_flush_seconds.snapshot(),
        );
        out.counter(
            "acequia_coordinator_analytics_flush_rows",
            "Rows analytics flushes upserted.",
            [],
            [([], self.analytics_flush_rows.get())],
        );
    }
}

/// The status class of an HTTP status code (`2xx` … `5xx`).
#[must_use]
pub const fn status_class(status: u16) -> &'static str {
    match status {
        100..=199 => "1xx",
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        _ => "5xx",
    }
}
