//! Load and soak test: two coordinator replicas over one database (Postgres
//! when `ACEQUIA_TEST_POSTGRES` names a server, a SQLite file otherwise)
//! and thousands of real node sessions (`acequia-session` over loopback
//! zudp, compact buffers).
//!
//! Phases: a registration storm (every node redeems an invite at once),
//! then steady state for the configured duration: keepalives, endpoint
//! reports, on-demand connects and a policy change every few seconds, with
//! replica `a` killed halfway and started again at its address once every
//! node reached `b`. Every sample reads both replicas' `/metrics` exposition
//! (the same encoder the endpoint serves) and this process's CPU time.
//!
//! Ignored by default; `just soak` runs it (`ACEQUIA_SOAK_NODES`,
//! `ACEQUIA_SOAK_SECS`, `ACEQUIA_SOAK_GROUP`, `ACEQUIA_SOAK_POLICY_SECS`,
//! `ACEQUIA_SOAK_SAMPLE_SECS`, `ACEQUIA_SOAK_POOL`, `ACEQUIA_SOAK_TRAFFIC`
//! (0: no endpoint reports nor connects), `ACEQUIA_SOAK_PER_ADDRESS`,
//! `ACEQUIA_SOAK_LOG`).
//!
//! Nodes bind loopback addresses of their own (`127.1.x.y`, a few nodes
//! each, `ACEQUIA_SOAK_PER_ADDRESS`, 4 by default) as clients reach a
//! coordinator from many addresses: zudp holds at most 16 unfinished XX
//! handshakes per source address and makes the rest prove their address
//! first, evicting the oldest, so a storm from one address mostly measures
//! that budget (`ACEQUIA_SOAK_PER_ADDRESS=0` puts every node on
//! `127.0.0.1` to see it).
//!
//! Each replica is a process of its own (this binary, re-run as
//! `replica_process`), so its memory and CPU are its own and killing it is
//! a real crash; the nodes share the test process.

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use acequia_coordinator::metrics::{MetricsServer, MetricsSettings};
use acequia_coordinator::model::{GroupName, InviteApproval, SystemClock};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::control::ConnectOutcome;
use acequia_core::{CoordinatorEndpoint, DeviceId, DeviceName, GroupId, InviteCode, StaticKeypair};
use acequia_session::{Credentials, Event, Session, SessionConfig};
use support::{Db, Harness};
use tokio::sync::watch;

/// What the run is asked to do.
#[derive(Clone, Copy, Debug)]
struct Plan {
    nodes: usize,
    duration: Duration,
    group: usize,
    policy_every: Duration,
    sample_every: Duration,
    pool: u32,
    /// Endpoint reports and connects; off to tell their cost apart.
    traffic: bool,
    /// Nodes per loopback source address; 0 puts them all on `127.0.0.1`.
    per_address: usize,
}

fn env_or<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

impl Plan {
    fn from_env() -> Self {
        Self {
            nodes: env_or("ACEQUIA_SOAK_NODES", 500),
            duration: Duration::from_secs(env_or("ACEQUIA_SOAK_SECS", 60)),
            group: env_or("ACEQUIA_SOAK_GROUP", 20).max(2),
            policy_every: Duration::from_secs(env_or("ACEQUIA_SOAK_POLICY_SECS", 5)),
            sample_every: Duration::from_secs(env_or("ACEQUIA_SOAK_SAMPLE_SECS", 10)),
            pool: env_or("ACEQUIA_SOAK_POOL", 16),
            traffic: env_or("ACEQUIA_SOAK_TRAFFIC", 1) != 0,
            per_address: env_or("ACEQUIA_SOAK_PER_ADDRESS", 4),
        }
    }

    /// The loopback address node `index` sends from: `127.1.x.y`, the
    /// same for `per_address` nodes in a row.
    fn source(&self, index: usize) -> Option<IpAddr> {
        let slot = index.checked_div(self.per_address)?;
        // `y` stays in 1..=250; `x` counts the blocks of 250 addresses.
        let x = u8::try_from(slot / 250).expect("fewer than 64 000 source addresses");
        let y = u8::try_from(slot % 250 + 1).expect("below 251");
        Some(IpAddr::from([127, 1, x, y]))
    }

    fn groups(&self) -> usize {
        self.nodes.div_ceil(self.group)
    }
}

/// Every replica holds the organization's coordinator key.
fn coordinator_key() -> StaticKeypair {
    StaticKeypair::from_secret(&[0x5a; 32])
}

/// A loopback address with a UDP port free right now.
fn free_address() -> SocketAddr {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn public(address: SocketAddr) -> CoordinatorEndpoint {
    CoordinatorEndpoint::try_from(address).unwrap()
}

/// Environment of a replica process: what it serves and where.
const REPLICA_ENV: &str = "ACEQUIA_SOAK_REPLICA";

/// How a replica process is started.
#[derive(Clone, Debug)]
struct ReplicaSpec {
    url: String,
    addr: SocketAddr,
    metrics: SocketAddr,
    key_file: std::path::PathBuf,
    nodes: usize,
    pool: u32,
}

impl ReplicaSpec {
    fn encode(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            self.url,
            self.addr,
            self.metrics,
            self.key_file.display(),
            self.nodes,
            self.pool
        )
    }

    fn decode(text: &str) -> Self {
        let parts: Vec<&str> = text.split('\t').collect();
        Self {
            url: parts[0].to_owned(),
            addr: parts[1].parse().unwrap(),
            metrics: parts[2].parse().unwrap(),
            key_file: parts[3].into(),
            nodes: parts[4].parse().unwrap(),
            pool: parts[5].parse().unwrap(),
        }
    }
}

/// A replica: a process of its own (this test binary, running
/// [`replica_process`]), so that its memory and CPU are its own and
/// killing it is a real crash.
struct Replica {
    addr: SocketAddr,
    metrics: SocketAddr,
    child: std::process::Child,
}

impl Replica {
    async fn start(h: &Harness, url: &str, addr: SocketAddr, plan: &Plan) -> Self {
        let metrics = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let spec = ReplicaSpec {
            url: url.to_owned(),
            addr,
            metrics,
            key_file: h.dir.path().join("state").join("org.key"),
            nodes: plan.nodes,
            pool: plan.pool,
        };
        let log = std::fs::File::create(
            std::env::temp_dir().join(format!("acequia-soak-replica-{}.log", addr.port())),
        )
        .unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["replica_process", "--exact", "--ignored", "--nocapture"])
            .env(REPLICA_ENV, spec.encode())
            .stdout(std::process::Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let replica = Self {
            addr,
            metrics,
            child,
        };
        let up = tokio::time::timeout(Duration::from_secs(120), async {
            while replica.scrape().await.is_none() {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
        .await;
        assert!(up.is_ok(), "replica at {addr} did not start");
        replica
    }

    /// Its `/metrics`, as a scraper reads them; `None` when it does not
    /// answer.
    async fn scrape(&self) -> Option<String> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::TcpStream::connect(self.metrics).await.ok()?;
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: soak\r\nConnection: close\r\n\r\n")
            .await
            .ok()?;
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
            .await
            .ok()?
            .ok()?;
        let response = String::from_utf8(response).ok()?;
        let (head, body) = response.split_once("\r\n\r\n")?;
        if !head.starts_with("HTTP/1.1 200") {
            return None;
        }
        if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            return Some(dechunk(body));
        }
        Some(body.to_owned())
    }

    /// Ends the replica as a crash would: `SIGKILL`.
    fn kill(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for Replica {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// A chunked HTTP body, joined.
fn dechunk(mut body: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = body.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size.trim(), 16) else {
            break;
        };
        if size == 0 || rest.len() < size {
            break;
        }
        out.push_str(&rest[..size]);
        body = rest[size..].trim_start_matches("\r\n");
    }
    out
}

/// The replica process [`Replica::start`] runs: a control server with a
/// relay and a metrics listener, until it is killed. Does nothing unless
/// started that way.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a replica process of the soak test"]
async fn replica_process() {
    let Ok(spec) = std::env::var(REPLICA_ENV) else {
        return;
    };
    let spec = ReplicaSpec::decode(&spec);
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(
            std::env::var("ACEQUIA_SOAK_LOG").unwrap_or_else(|_| "warn".to_owned()),
        ))
        .with_writer(std::io::stderr)
        .try_init();
    let store = Store::connect(&spec.url, spec.pool).await.unwrap();
    let key_file = acequia_coordinator::keys::OrgKeyFile::from(spec.key_file.clone());
    let coordinator = Arc::new(
        Coordinator::open(store, &key_file, SystemClock)
            .await
            .unwrap(),
    );
    let room = spec.nodes.saturating_mul(2).saturating_add(64);
    let config = ServerConfig {
        listen: spec.addr,
        advertise_public: Some(public(spec.addr)),
        relay: Some(0),
        max_sessions: room,
        max_unidentified: room,
        unidentified_per_source: room,
        auth_timeout: Duration::from_secs(60),
        session_timeout: Duration::from_secs(30),
        replica_heartbeat: Duration::from_secs(2),
        replica_expiry: Duration::from_secs(10),
        peer_timeout: Duration::from_secs(10),
        ..ServerConfig::default()
    };
    // A killed replica's address is free once the kernel closed its socket.
    let mut attempts = 0;
    let server = loop {
        match Server::bind(Arc::clone(&coordinator), &coordinator_key(), config.clone()).await {
            Ok(server) => break server,
            Err(error) if attempts < 120 => {
                attempts += 1;
                tracing::debug!(%error, "replica address still taken");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(error) => panic!("cannot start a replica: {error}"),
        }
    };
    let metrics = MetricsServer::bind(MetricsSettings {
        listen: spec.metrics,
        ..MetricsSettings::default()
    })
    .await
    .unwrap();
    tokio::spawn(metrics.run(Arc::clone(&coordinator), std::future::pending()));
    server.run(std::future::pending()).await.unwrap();
}

/// What nodes report, summed.
#[derive(Debug, Default)]
struct Tally {
    registered: AtomicUsize,
    netmaps: AtomicU64,
    disconnects: AtomicU64,
    stopped: AtomicUsize,
    connects: AtomicU64,
    connects_delivered: AtomicU64,
    connects_failed: AtomicU64,
    incoming: AtomicU64,
    endpoints: AtomicU64,
    /// Why connections ended, by reason.
    reasons: Mutex<BTreeMap<String, u64>>,
    /// Policy-change propagation: when the last change was written, and
    /// the latency of each node's first netmap after it.
    change: Mutex<Option<(u64, Instant)>>,
    propagation: Mutex<Vec<Duration>>,
}

impl Tally {
    fn netmap_arrived(&self, seen: &mut u64) {
        self.netmaps.fetch_add(1, Ordering::Relaxed);
        let change = *self.change.lock().unwrap();
        if let Some((epoch, at)) = change
            && epoch != *seen
            && at.elapsed() < Duration::from_secs(10)
        {
            *seen = epoch;
            self.propagation.lock().unwrap().push(at.elapsed());
        }
    }
}

/// A simulated node: one real control session.
struct SimNode {
    session: Arc<Session>,
    connected: watch::Receiver<Option<SocketAddr>>,
    peers: Arc<Mutex<Vec<DeviceId>>>,
}

/// Starts node `index` redeeming `code`, `primary` first and `other` as
/// the fallback its list starts with, sending from `local_address`.
fn spawn_node(
    index: usize,
    code: InviteCode,
    (primary, other): (SocketAddr, SocketAddr),
    local_address: Option<IpAddr>,
    tally: &Arc<Tally>,
) -> SimNode {
    let keypair = StaticKeypair::generate().unwrap();
    let key = coordinator_key().coordinator_key();
    let config = SessionConfig {
        coordinators: vec![public(other)],
        keepalive: Duration::from_secs(5),
        timeout: Duration::from_secs(15),
        handshake_timeout: Duration::from_secs(5),
        backoff_initial: Duration::from_secs(1),
        backoff_max: Duration::from_secs(8),
        compact: true,
        local_address,
        ..SessionConfig::new(primary, key, keypair)
    };
    let credentials = Credentials::Invite {
        code,
        name: DeviceName::try_from(format!("n{index}")).unwrap(),
        org_key: None,
    };
    let (session, mut events) = Session::start(config, credentials, None);
    let session = Arc::new(session);
    let connected = session.connected_coordinator();
    let peers = Arc::new(Mutex::new(Vec::new()));
    let tally = Arc::clone(tally);
    let held = Arc::clone(&peers);
    tokio::spawn(async move {
        let mut seen = 0;
        while let Some(event) = events.recv().await {
            match event {
                Event::Registered(_) => {
                    tally.registered.fetch_add(1, Ordering::Relaxed);
                }
                Event::Netmap { netmap, .. } => {
                    *held.lock().unwrap() = netmap.peers.keys().copied().collect();
                    tally.netmap_arrived(&mut seen);
                }
                Event::Incoming(_) => {
                    tally.incoming.fetch_add(1, Ordering::Relaxed);
                }
                Event::PeerEndpoints(_) => {
                    tally.endpoints.fetch_add(1, Ordering::Relaxed);
                }
                Event::Disconnected(reason) => {
                    tally.disconnects.fetch_add(1, Ordering::Relaxed);
                    *tally
                        .reasons
                        .lock()
                        .unwrap()
                        .entry(format!("{reason:?}"))
                        .or_default() += 1;
                }
                Event::Stopped(reason) => {
                    tracing::warn!(%reason, "a node stopped");
                    tally.stopped.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    });
    SimNode {
        session,
        connected,
        peers,
    }
}

/// A deterministic pseudo-random sequence (xorshift).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }
}

/// A node's session and the peers its netmap holds.
type Handle = (Arc<Session>, Arc<Mutex<Vec<DeviceId>>>);

/// Endpoint reports and on-demand connects, spread over every node.
fn spawn_traffic(nodes: &[SimNode], tally: &Arc<Tally>) -> tokio::task::JoinHandle<()> {
    let handles: Vec<Handle> = nodes
        .iter()
        .map(|node| (Arc::clone(&node.session), Arc::clone(&node.peers)))
        .collect();
    let tally = Arc::clone(tally);
    tokio::spawn(async move {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        // Every node reports endpoints about every 30 s and connects to a
        // peer about every 60 s.
        let per_tick = (handles.len() / 300).max(1);
        let mut ticks = tokio::time::interval(Duration::from_millis(100));
        loop {
            ticks.tick().await;
            for _ in 0..per_tick {
                let (session, peers) = &handles[rng.below(handles.len())];
                let port = u16::try_from(1024 + rng.below(60_000)).unwrap();
                let endpoint = SocketAddr::from(([198, 51, 100, 7], port));
                let reporter = Arc::clone(session);
                tokio::spawn(async move {
                    let _ = reporter.report_endpoints(vec![endpoint]).await;
                });
                if rng.below(2) == 0 {
                    let peer = {
                        let peers = peers.lock().unwrap();
                        (!peers.is_empty()).then(|| peers[rng.below(peers.len())])
                    };
                    let Some(peer) = peer else { continue };
                    let (session, tally) = (Arc::clone(session), Arc::clone(&tally));
                    tokio::spawn(async move {
                        tally.connects.fetch_add(1, Ordering::Relaxed);
                        match session.connect(peer).await {
                            Ok(reply) if reply.outcome == ConnectOutcome::Delivered => {
                                tally.connects_delivered.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {
                                tally.connects_failed.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    });
                }
            }
        }
    })
}

/// Each group reaches itself.
fn base_policy(groups: &[GroupId]) -> String {
    use std::fmt::Write as _;
    let mut policy = String::new();
    for group in groups {
        let _ = writeln!(
            policy,
            "permit (principal in Acequia::Group::\"{group}\", \
             action == Acequia::Action::\"connect\", \
             resource in Acequia::Group::\"{group}\");"
        );
    }
    policy
}

/// Rewrites the policy every `every`: the base policy plus one rule
/// letting a pseudo-random group reach another, so each change touches
/// two groups' nodes.
fn spawn_policy_changes(
    h: &Arc<Harness>,
    groups: Vec<GroupId>,
    every: Duration,
    tally: &Arc<Tally>,
) -> tokio::task::JoinHandle<u64> {
    let (h, tally) = (Arc::clone(h), Arc::clone(tally));
    tokio::spawn(async move {
        let base = base_policy(&groups);
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut ticks = tokio::time::interval(every);
        ticks.tick().await;
        let mut epoch = 0;
        let mut failures = 0;
        loop {
            ticks.tick().await;
            let (from, to) = (
                groups[rng.below(groups.len())],
                groups[rng.below(groups.len())],
            );
            let policy = format!(
                "{base}permit (principal in Acequia::Group::\"{from}\", \
                 action == Acequia::Action::\"connect\", \
                 resource in Acequia::Group::\"{to}\");\n"
            );
            epoch += 1;
            *tally.change.lock().unwrap() = Some((epoch, Instant::now()));
            if h.admin.set_policy(&policy).await.is_err() {
                failures += 1;
                tracing::warn!(failures, "policy change failed");
            }
        }
    })
}

/// One metric family's samples: labels to value.
type Samples = HashMap<String, Vec<(Vec<(String, String)>, f64)>>;

/// Parses the Prometheus text format.
fn parse_metrics(text: &str) -> Samples {
    let mut samples: Samples = HashMap::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let Some((series, value)) = line.rsplit_once(' ') else {
            continue;
        };
        let Ok(value) = value.parse::<f64>() else {
            continue;
        };
        let (name, labels) = match series.split_once('{') {
            Some((name, rest)) => {
                let labels = rest
                    .trim_end_matches('}')
                    .split("\",")
                    .filter_map(|pair| pair.split_once('='))
                    .map(|(key, value)| (key.to_owned(), value.trim_matches('"').to_owned()))
                    .collect();
                (name, labels)
            }
            None => (series, Vec::new()),
        };
        samples
            .entry(name.to_owned())
            .or_default()
            .push((labels, value));
    }
    samples
}

/// The sum of `name`'s samples whose labels include `filter`.
fn sum(samples: &Samples, name: &str, filter: &[(&str, &str)]) -> f64 {
    samples.get(name).map_or(0.0, |series| {
        series
            .iter()
            .filter(|(labels, _)| {
                filter
                    .iter()
                    .all(|(k, v)| labels.iter().any(|(lk, lv)| lk == k && lv == v))
            })
            .map(|(_, value)| value)
            .sum()
    })
}

/// Cumulative bucket counts of a histogram (`le` to count), summed over
/// expositions, for the samples labelled `filter`.
fn buckets(expositions: &[&Samples], name: &str, filter: &[(&str, &str)]) -> Vec<(f64, f64)> {
    let mut by_le: BTreeMap<u64, (f64, f64)> = BTreeMap::new();
    for samples in expositions {
        let Some(series) = samples.get(&format!("{name}_bucket")) else {
            continue;
        };
        for (labels, value) in series {
            if !filter
                .iter()
                .all(|(k, v)| labels.iter().any(|(lk, lv)| lk == k && lv == v))
            {
                continue;
            }
            let Some((_, le)) = labels.iter().find(|(key, _)| key == "le") else {
                continue;
            };
            let le = if le == "+Inf" {
                f64::INFINITY
            } else {
                le.parse().unwrap_or(f64::INFINITY)
            };
            let entry = by_le.entry(le.to_bits()).or_insert((le, 0.0));
            entry.1 += value;
        }
    }
    let mut out: Vec<(f64, f64)> = by_le.into_values().collect();
    out.sort_by(|a, b| a.0.total_cmp(&b.0));
    out
}

/// The upper bound of the bucket holding quantile `q`.
fn bucket_quantile(buckets: &[(f64, f64)], q: f64) -> Option<f64> {
    let total = buckets.last()?.1;
    if total <= 0.0 {
        return None;
    }
    buckets
        .iter()
        .find(|(_, count)| *count >= q * total)
        .map(|(le, _)| *le)
}

fn quantile(values: &mut [Duration], q: f64) -> Option<Duration> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "an index into a short list"
    )]
    let index = ((values.len() - 1) as f64 * q).round() as usize;
    values.get(index).copied()
}

/// CPU seconds process `pid` (`self` for this one) used so far, user and
/// system.
fn cpu_seconds(pid: &str) -> f64 {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return 0.0;
    };
    // Fields after the command, which may contain spaces, closed by `)`.
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return 0.0;
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let ticks = |index: usize| fields.get(index).and_then(|f| f.parse::<f64>().ok());
    // utime and stime are fields 14 and 15, 12 and 13 after the state.
    let total = ticks(11).unwrap_or(0.0) + ticks(12).unwrap_or(0.0);
    // The kernel's USER_HZ is 100 on every Linux this runs on.
    total / 100.0
}

/// Resident memory of this process (the nodes), in MB.
fn own_rss_mb() -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("VmRSS:"))
                .and_then(|kb| kb.trim().trim_end_matches("kB").trim().parse::<f64>().ok())
        })
        .map_or(0.0, |kb| kb / 1e3)
}

/// One sample of the run.
#[derive(Clone, Debug)]
struct Sample {
    at: Duration,
    connected: usize,
    on_a: usize,
    /// Resident memory of replica a, replica b and the node process.
    rss_mb: [f64; 3],
    /// CPU of replica a, replica b and the node process, in % of a core.
    cpu_percent: [f64; 3],
    db_used: f64,
    db_idle: f64,
    sessions: f64,
    errors: f64,
    refused: f64,
    /// Packets the control sockets dropped by their rate limits (handshake
    /// budgets included), and for any reason (peer cap, unauthenticated
    /// too), counted since each replica started.
    dropped: [f64; 2],
    disconnects: u64,
}

/// Samples nodes and both replicas.
struct Sampler {
    started: Instant,
    /// CPU seconds last read per process.
    cpu: HashMap<String, (Instant, f64)>,
    /// The last exposition of a replica that was killed: its counters count.
    retired: Vec<Samples>,
    samples: Vec<Sample>,
}

impl Sampler {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            cpu: HashMap::new(),
            retired: Vec::new(),
            samples: Vec::new(),
        }
    }

    /// CPU of `pid` since it was last read, in % of a core.
    fn cpu_percent(&mut self, pid: &str) -> f64 {
        let now = cpu_seconds(pid);
        let previous = self
            .cpu
            .insert(pid.to_owned(), (Instant::now(), now))
            .unwrap_or((self.started, 0.0));
        let wall = previous.0.elapsed().as_secs_f64().max(0.001);
        (now - previous.1).max(0.0) / wall * 100.0
    }

    async fn take(&mut self, nodes: &[SimNode], (a, b): (&Replica, &Replica), tally: &Tally) {
        let expositions = [
            parse_metrics(&a.scrape().await.unwrap_or_default()),
            parse_metrics(&b.scrape().await.unwrap_or_default()),
        ];
        let connected = nodes
            .iter()
            .filter(|node| node.connected.borrow().is_some())
            .count();
        let on_a = nodes
            .iter()
            .filter(|node| *node.connected.borrow() == Some(a.addr))
            .count();
        let cpu_percent = [
            self.cpu_percent(&a.pid().to_string()),
            self.cpu_percent(&b.pid().to_string()),
            self.cpu_percent("self"),
        ];
        let rss = |samples: &Samples| {
            sum(samples, "acequia_coordinator_resident_memory_bytes", &[]) / 1e6
        };
        let all: Vec<&Samples> = expositions.iter().chain(&self.retired).collect();
        let total = |name: &str| -> f64 { all.iter().map(|samples| sum(samples, name, &[])).sum() };
        let live = |name: &str, filter: &[(&str, &str)]| -> f64 {
            expositions
                .iter()
                .map(|samples| sum(samples, name, filter))
                .sum()
        };
        let sample = Sample {
            at: self.started.elapsed(),
            connected,
            on_a,
            rss_mb: [rss(&expositions[0]), rss(&expositions[1]), own_rss_mb()],
            cpu_percent,
            db_used: live("acequia_coordinator_db_connections", &[("state", "used")]),
            db_idle: live("acequia_coordinator_db_connections", &[("state", "idle")]),
            sessions: live("acequia_coordinator_sessions", &[]),
            errors: total("acequia_coordinator_control_errors_total")
                + total("acequia_coordinator_db_begin_failures_total"),
            refused: total("acequia_coordinator_sessions_refused_total"),
            dropped: [
                &[("socket", "control"), ("reason", "rate_limited")][..],
                &[("socket", "control")],
            ]
            .map(|filter| {
                all.iter()
                    .map(|samples| {
                        sum(
                            samples,
                            "acequia_coordinator_transport_dropped_total",
                            filter,
                        )
                    })
                    .sum()
            }),
            disconnects: tally.disconnects.load(Ordering::Relaxed),
        };
        eprintln!(
            "soak {:>5.0}s connected {:>5} (a {:>5}) sessions {:>5.0} \
             rss a/b/nodes {:>6.1}/{:>6.1}/{:>6.1} MB cpu a/b/nodes {:>4.0}/{:>4.0}/{:>4.0}% \
             db used/idle {:>2.0}/{:>2.0} errors {:>3.0} refused {:>3.0} dropped {:>5.0}/{:>5.0} \
             disconnects {:>5}",
            sample.at.as_secs_f64(),
            sample.connected,
            sample.on_a,
            sample.sessions,
            sample.rss_mb[0],
            sample.rss_mb[1],
            sample.rss_mb[2],
            sample.cpu_percent[0],
            sample.cpu_percent[1],
            sample.cpu_percent[2],
            sample.db_used,
            sample.db_idle,
            sample.errors,
            sample.refused,
            sample.dropped[0],
            sample.dropped[1],
            sample.disconnects,
        );
        self.samples.push(sample);
    }

    /// Sync latency quantiles over the whole run, by trigger.
    async fn sync_quantiles(
        &self,
        (a, b): (&Replica, &Replica),
    ) -> Vec<(&'static str, f64, f64, f64)> {
        let expositions = [
            parse_metrics(&a.scrape().await.unwrap_or_default()),
            parse_metrics(&b.scrape().await.unwrap_or_default()),
        ];
        let all: Vec<&Samples> = expositions.iter().chain(&self.retired).collect();
        ["session", "revision", "resync"]
            .into_iter()
            .map(|trigger| {
                let histogram = buckets(
                    &all,
                    "acequia_coordinator_netmap_sync_seconds",
                    &[("trigger", trigger)],
                );
                let count = histogram.last().map_or(0.0, |(_, count)| *count);
                (
                    trigger,
                    count,
                    bucket_quantile(&histogram, 0.5).unwrap_or(f64::NAN),
                    bucket_quantile(&histogram, 0.99).unwrap_or(f64::NAN),
                )
            })
            .collect()
    }
}

/// Waits until `done` holds; false at `deadline`.
async fn wait_until(deadline: Duration, mut done: impl FnMut() -> bool) -> bool {
    let started = Instant::now();
    while !done() {
        if started.elapsed() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    true
}

/// Groups and one unlimited invite per group.
async fn directory(h: &Harness, plan: &Plan) -> (Vec<GroupId>, Vec<InviteCode>) {
    // The replicas run on the system clock: the harness's moves to it, so
    // the invites it writes are not born expired.
    use acequia_coordinator::model::Clock as _;
    h.clock.advance(SystemClock.now().0 - h.clock.now().0);
    let mut groups = Vec::new();
    let mut codes = Vec::new();
    for index in 0..plan.groups() {
        let group = h
            .admin
            .create_group(
                GroupName::try_from(format!("soak-{index}")).unwrap(),
                std::collections::BTreeSet::new(),
            )
            .await
            .unwrap();
        let (_, code) = h
            .admin
            .create_invite(NewInvite {
                target: NewInviteTarget::RandomPlaceholder,
                max_uses: None,
                ttl: Duration::from_hours(24),
                groups: vec![group.id],
                approval: InviteApproval::None,
            })
            .await
            .unwrap();
        groups.push(group.id);
        codes.push(code);
    }
    h.admin.set_policy(&base_policy(&groups)).await.unwrap();
    (groups, codes)
}

async fn harness() -> (Harness, String) {
    if let Some(h) = Harness::new(Db::Postgres).await {
        let url = h.postgres.clone().unwrap();
        eprintln!("soak on Postgres");
        return (h, url);
    }
    let h = Harness::sqlite_file().await;
    let url = format!(
        "sqlite://{}?mode=rwc",
        h.dir.path().join("coordinator.db").display()
    );
    eprintln!("soak on SQLite (set ACEQUIA_TEST_POSTGRES for Postgres)");
    (h, url)
}

/// The registration storm: every node at once, half through each replica.
async fn storm(
    codes: &[InviteCode],
    (a, b): (SocketAddr, SocketAddr),
    plan: &Plan,
    tally: &Arc<Tally>,
) -> Vec<SimNode> {
    let started = Instant::now();
    let nodes: Vec<SimNode> = (0..plan.nodes)
        .map(|index| {
            let code = codes[index / plan.group].clone();
            let (primary, other) = if index % 2 == 0 { (a, b) } else { (b, a) };
            spawn_node(index, code, (primary, other), plan.source(index), tally)
        })
        .collect();
    let mut progress = Instant::now();
    let all = wait_until(Duration::from_secs(600), || {
        let connected = nodes
            .iter()
            .filter(|node| node.connected.borrow().is_some())
            .count();
        let registered = tally.registered.load(Ordering::Relaxed);
        if progress.elapsed() > Duration::from_secs(5) {
            progress = Instant::now();
            eprintln!(
                "soak storm: {registered} registered, {connected} connected, {} netmaps, \
                 disconnects {:?}",
                tally.netmaps.load(Ordering::Relaxed),
                tally.reasons.lock().unwrap()
            );
        }
        assert_eq!(tally.stopped.load(Ordering::Relaxed), 0, "nodes stopped");
        registered == plan.nodes && connected == plan.nodes
    })
    .await;
    eprintln!(
        "soak storm: {} of {} registered and connected in {:.1}s, disconnects {:?}",
        tally.registered.load(Ordering::Relaxed),
        plan.nodes,
        started.elapsed().as_secs_f64(),
        tally.reasons.lock().unwrap()
    );
    assert!(all, "the registration storm did not complete");
    nodes
}

/// Kills replica `a` and waits until every node reached `b`; whether they
/// all did, and how long it took.
async fn crash(
    a: Replica,
    b_addr: SocketAddr,
    nodes: &[SimNode],
    tally: &Tally,
) -> (bool, Duration) {
    eprintln!("soak: killing replica a");
    let killed = Instant::now();
    a.kill();
    let mut progress = Instant::now();
    let back = wait_until(Duration::from_secs(120), || {
        let on_b = nodes
            .iter()
            .filter(|node| *node.connected.borrow() == Some(b_addr))
            .count();
        if progress.elapsed() > Duration::from_secs(5) {
            progress = Instant::now();
            eprintln!(
                "soak failover: {on_b} on b after {:.0}s, disconnects {:?}",
                killed.elapsed().as_secs_f64(),
                tally.reasons.lock().unwrap()
            );
        }
        on_b == nodes.len()
    })
    .await;
    let took = killed.elapsed();
    eprintln!(
        "soak failover: every node on b: {back} after {:.1}s",
        took.as_secs_f64()
    );
    (back, took)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "long-running load and soak test; `just soak`"]
async fn soak() {
    if let Ok(filter) = std::env::var("ACEQUIA_SOAK_LOG") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_writer(std::io::stderr)
            .try_init();
    }
    let plan = Plan::from_env();
    eprintln!("soak plan: {plan:?}");
    let (h, url) = harness().await;
    let h = Arc::new(h);
    let (groups, codes) = directory(&h, &plan).await;
    let (a_addr, b_addr) = (free_address(), free_address());
    let mut a = Replica::start(&h, &url, a_addr, &plan).await;
    let b = Replica::start(&h, &url, b_addr, &plan).await;
    let tally = Arc::new(Tally::default());
    let mut sampler = Sampler::new();

    let nodes = storm(&codes, (a_addr, b_addr), &plan, &tally).await;
    sampler.take(&nodes, (&a, &b), &tally).await;
    let traffic = plan.traffic.then(|| spawn_traffic(&nodes, &tally));
    let changes = spawn_policy_changes(&h, groups, plan.policy_every, &tally);

    let steady = Instant::now();
    let mut failover = None;
    while steady.elapsed() < plan.duration {
        tokio::time::sleep(plan.sample_every).await;
        if failover.is_none() && steady.elapsed() >= plan.duration / 2 {
            sampler
                .retired
                .push(parse_metrics(&a.scrape().await.unwrap_or_default()));
            failover = Some(crash(a, b_addr, &nodes, &tally).await);
            a = Replica::start(&h, &url, a_addr, &plan).await;
        }
        sampler.take(&nodes, (&a, &b), &tally).await;
    }
    if let Some(traffic) = traffic {
        traffic.abort();
    }
    changes.abort();
    // Nobody moves back to the replica that returned.
    let last = sampler.samples.last().cloned().unwrap();
    report(&sampler, (&a, &b), &tally, failover).await;

    let stopped = tally.stopped.load(Ordering::Relaxed);
    for node in nodes {
        if let Ok(session) = Arc::try_unwrap(node.session) {
            session.shutdown().await;
        }
    }
    a.kill();
    b.kill();
    assert_eq!(stopped, 0, "nodes stopped");
    assert_eq!(last.connected, plan.nodes, "nodes not connected at the end");
    if let Some((back, _)) = failover {
        assert!(back, "nodes did not fail over to the live replica");
    }
}

async fn report(
    sampler: &Sampler,
    replicas: (&Replica, &Replica),
    tally: &Tally,
    failover: Option<(bool, Duration)>,
) {
    for (trigger, count, p50, p99) in sampler.sync_quantiles(replicas).await {
        eprintln!("soak sync {trigger:>8}: {count:>8.0} syncs, p50 <= {p50:.4}s, p99 <= {p99:.4}s");
    }
    let mut propagation = tally.propagation.lock().unwrap().clone();
    eprintln!(
        "soak policy propagation (change written to a node's netmap): {} samples, \
         p50 {:?}, p99 {:?}",
        propagation.len(),
        quantile(&mut propagation, 0.5),
        quantile(&mut propagation, 0.99),
    );
    eprintln!(
        "soak nodes: netmaps {}, connects {} (delivered {}, other {}), incoming {}, \
         endpoint pushes {}, disconnects {}, stopped {}",
        tally.netmaps.load(Ordering::Relaxed),
        tally.connects.load(Ordering::Relaxed),
        tally.connects_delivered.load(Ordering::Relaxed),
        tally.connects_failed.load(Ordering::Relaxed),
        tally.incoming.load(Ordering::Relaxed),
        tally.endpoints.load(Ordering::Relaxed),
        tally.disconnects.load(Ordering::Relaxed),
        tally.stopped.load(Ordering::Relaxed),
    );
    eprintln!(
        "soak disconnect reasons: {:?}",
        tally.reasons.lock().unwrap()
    );
    if let Some((back, took)) = failover {
        eprintln!("soak failover: complete {back}, {:.1}s", took.as_secs_f64());
    }
    // Memory of replica b (up the whole run) and of the nodes, from the
    // first sample after the storm to the last.
    let (Some(first), Some(last)) = (sampler.samples.first(), sampler.samples.last()) else {
        return;
    };
    let minutes = last.at.saturating_sub(first.at).as_secs_f64() / 60.0;
    for (index, who) in [(1, "replica b"), (2, "nodes")] {
        eprintln!(
            "soak rss {who}: {:.1} MB -> {:.1} MB over {:.1} min ({:+.2} MB/min)",
            first.rss_mb[index],
            last.rss_mb[index],
            minutes,
            (last.rss_mb[index] - first.rss_mb[index]) / minutes.max(0.01)
        );
    }
}
