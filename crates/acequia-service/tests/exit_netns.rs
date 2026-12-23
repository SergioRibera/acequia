//! Exit nodes end to end: three client service daemons (the real binary,
//! each in its own network namespace) and the coordinator in this
//! namespace, which routes between them; behind the exit node an
//! "internet" namespace no other namespace has a route to:
//!
//! ```text
//!   client ns 10.4.0.2 ─┐
//!   exit ns   10.5.0.2 ─┼─ this ns (router, coordinator 10.255.0.1,
//!   other ns  10.6.0.2 ─┘   a public echo server on 192.0.2.1)
//!   exit ns 198.51.100.1 ── internet ns 198.51.100.2 (echo, TCP sink, DNS)
//!                           2001:db8:1::1 ── 2001:db8:1::2
//! ```
//!
//! Checked: the exit node advertises itself and is approved; a `use_exit`
//! rule lets the client use it; the client reaches the internet namespace
//! through it over IPv4 and IPv6 with the exit node's address as source
//! (source NAT), and the public server sees the exit node instead of the
//! client; DNS goes through the exit node; mesh traffic stays direct; the
//! control session and the data plane bypass the tunnel by socket (a mark
//! and policy rules, no host routes); a malicious peer that reports the
//! public server's and the internet server's addresses as its endpoints
//! gets no route for them outside the tunnel, and the client's traffic to
//! them still leaves through the exit node; the bypass follows a change of
//! the default gateway; the rules a crashed daemon left are removed on its
//! next start; a device without the rule cannot select the exit node; when
//! the exit node withdraws, the client with the kill switch is cut off from
//! the internet while still connected and the one without it goes direct;
//! leaving the exit node restores the routes and removes the rules. The
//! client runs with strict reverse path filtering and
//! `loosen_rp_filter = true`: the bypass switches it to loose while the exit
//! node is in use and puts strict back when it is left.
//! Measured: bulk TCP and UDP round trips through the exit node.
//!
//! Needs what `mesh_netns` needs (`just test-netns`) plus `nft` or
//! `iptables` on the exit node's side.
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

mod mesh;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use acequia_core::control::admin::Change;
use acequia_core::{DeviceId, DeviceName, StaticKeypair};
use acequia_ipc::{
    ClientError, ExitNode, ExitServing, ExitUse, IpcError, PreferencesUpdate, Reply, Request,
    SessionState,
};
use hickory_proto::op::Message;
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};

use self::mesh::{
    COORDINATOR, Control, Node, PATIENCE, TCP_PORT, bulk, gbps, in_ns, in_ns_thread, median,
    on_ns_thread, permit, run,
};

/// The firewall mark and routing table of istmo's socket bypass (its
/// defaults).
const BYPASS_MARK: &str = "fwmark 0x69737670";
const BYPASS_TABLE: &str = "26995";

/// The echo servers' port: they answer with the source they saw.
const ECHO_PORT: u16 = 7777;
/// A public address in this namespace, reachable directly and through the
/// exit node.
const PUBLIC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const EXIT_UPLINK4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const INTERNET4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const EXIT_UPLINK6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
const INTERNET6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2);
/// What the internet's DNS server answers for every A query.
const ANSWER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 77);
/// Bulk runs through the exit node.
const RUNS: usize = 5;
const BULK: usize = 64 << 20;

fn use_exit(from: DeviceId, exit: DeviceId) -> String {
    format!(
        "permit (principal == Acequia::Device::\"{from}\", \
         action == Acequia::Action::\"use_exit\", \
         resource == Acequia::Device::\"{exit}\");\n"
    )
}

/// A UDP server in `pid`'s namespace (or this one) answering every
/// datagram with `<source ip>|<payload>`.
fn echo_source(
    pid: Option<u32>,
    bind: IpAddr,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    let body = move || {
        let socket = UdpSocket::bind((bind, ECHO_PORT)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = [0u8; 2048];
        while !stop.load(Ordering::Relaxed) {
            if let Ok((len, from)) = socket.recv_from(&mut buf) {
                let seen = match from.ip() {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                    v4 @ IpAddr::V4(_) => v4,
                };
                let mut reply = format!("{seen}|").into_bytes();
                reply.extend_from_slice(&buf[..len]);
                let _ = socket.send_to(&reply, from);
            }
        }
    };
    match pid {
        Some(pid) => on_ns_thread(pid, body),
        None => std::thread::Builder::new()
            .name("echo-source".to_owned())
            .spawn(body)
            .unwrap(),
    }
}

/// A DNS server in `pid`'s namespace answering every A query with
/// [`ANSWER`] and recording who asked.
fn dns_server(
    pid: u32,
    stop: Arc<AtomicBool>,
    askers: Arc<Mutex<Vec<IpAddr>>>,
) -> std::thread::JoinHandle<()> {
    on_ns_thread(pid, move || {
        let socket = UdpSocket::bind((INTERNET4, 53)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = [0u8; 4096];
        while !stop.load(Ordering::Relaxed) {
            let Ok((len, from)) = socket.recv_from(&mut buf) else {
                continue;
            };
            let Ok(request) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            askers.lock().unwrap().push(from.ip());
            let mut response = Message::response(request.metadata.id, request.metadata.op_code);
            response.metadata.recursion_desired = request.metadata.recursion_desired;
            response.metadata.recursion_available = true;
            response.queries.clone_from(&request.queries);
            if let Some(query) = request.queries.first()
                && query.query_type() == RecordType::A
            {
                response.answers.push(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(A(ANSWER)),
                ));
            }
            let _ = socket.send_to(&response.to_vec().unwrap(), from);
        }
    })
}

/// What the echo server at `to` saw as the source of one datagram from
/// `node`, within `wait`.
async fn seen_from(node: &Node, to: SocketAddr, wait: Duration) -> Option<IpAddr> {
    in_ns_thread(node.pid, move || {
        let any: SocketAddr = if to.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let socket = UdpSocket::bind(any).unwrap();
        socket.set_read_timeout(Some(wait)).unwrap();
        socket.send_to(b"who", to).ok()?;
        let mut buf = [0u8; 128];
        let (len, _) = socket.recv_from(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf[..len]).into_owned();
        text.strip_suffix("|who")?.parse().ok()
    })
    .await
}

/// Waits until the echo server at `to` sees `node` as `expected`.
async fn seen_until(node: &Node, to: SocketAddr, expected: IpAddr, what: &str) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let seen = seen_from(node, to, Duration::from_millis(500)).await;
        if seen == Some(expected) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{}: {what}: seen as {seen:?}, expected {expected}\n{}",
            node.name,
            node.logs()
        );
    }
}

/// Waits until nothing from `node` reaches `to`.
async fn unreachable_until(node: &Node, to: SocketAddr, what: &str) {
    let deadline = Instant::now() + PATIENCE;
    while seen_from(node, to, Duration::from_millis(500))
        .await
        .is_some()
    {
        assert!(Instant::now() < deadline, "{}: {what}", node.name);
    }
}

async fn exit_use_until(node: &Node, what: &str, done: impl Fn(&ExitUse) -> bool) {
    node.status_until(what, |status| done(&status.exit.using))
        .await;
}

async fn select_exit(node: &Node, exit: ExitNode) -> Result<Reply, ClientError> {
    let client = node.client.clone();
    tokio::task::spawn_blocking(move || {
        client.request(&Request::SetPreferences(PreferencesUpdate {
            accept_dns: None,
            exit_node: Some(exit),
        }))
    })
    .await
    .unwrap()
}

/// The routes of `pid`'s namespace for `prefix` (`ip route show`).
fn routes(pid: u32, prefix: &str) -> String {
    let pid = pid.to_string();
    let output = Command::new("nsenter")
        .args(["-t", &pid, "-n", "--", "ip", "route", "show", prefix])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// `ip <args>` in `pid`'s namespace; its output.
fn ip(pid: u32, args: &[&str]) -> String {
    let pid = pid.to_string();
    let output = Command::new("nsenter")
        .args(["-t", &pid, "-n", "--", "ip"])
        .args(args)
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// `net.ipv4.conf.<scope>.rp_filter` in `pid`'s namespace.
fn rp_filter(pid: u32, scope: &str) -> String {
    let pid = pid.to_string();
    let output = Command::new("nsenter")
        .args(["-t", &pid, "-n", "--", "cat"])
        .arg(format!("/proc/sys/net/ipv4/conf/{scope}/rp_filter"))
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// Sets strict reverse path filtering on `all` and `interface` in `pid`'s
/// namespace.
fn strict_rp_filter(pid: u32, interface: &str) {
    for scope in ["all", interface] {
        in_ns(
            pid,
            &[
                "sh",
                "-c",
                &format!("echo 1 > /proc/sys/net/ipv4/conf/{scope}/rp_filter"),
            ],
        );
    }
}

/// The socket bypass's IPv4 policy rules in `pid`'s namespace.
fn bypass_rules(pid: u32) -> usize {
    ip(pid, &["rule", "show"])
        .lines()
        .filter(|line| line.contains(BYPASS_MARK))
        .count()
}

/// The route guard's IPv4 policy rules in `pid`'s namespace (istmo's
/// default priorities).
fn guard_rules(pid: u32) -> usize {
    ip(pid, &["rule", "show"])
        .lines()
        .filter(|line| {
            ["5110:", "5111:", "5112:"]
                .iter()
                .any(|p| line.starts_with(p))
        })
        .count()
}

/// With the local network reachable: the mesh aliases, the four private
/// ranges and everything else.
const GUARD_RULES: usize = 6;

/// The client's network turns out to be hostile: it gives the client an
/// address in the internet server's range and pushes routes to the public
/// server and into the mesh's aliases. Everything still goes through the
/// exit node, and the printer stays reachable until the person says no.
async fn a_hostile_local_network_gets_nothing(client: &Node) {
    let printer = "192.168.77.9";
    let claimed = ["198.51.100.2", "192.0.2.1", "100.127.255.7"];
    for args in [
        "addr add 198.51.100.77/24 dev v4n",
        "addr add 192.168.77.2/24 dev v4n",
        "route add 192.0.2.1/32 via 10.4.0.1 dev v4n",
        "route add 100.127.255.0/24 via 10.4.0.1 dev v4n",
    ] {
        ip(client.pid, &args.split(' ').collect::<Vec<_>>());
    }
    let main = ip(client.pid, &["route", "show", "table", "main"]);
    for prefix in ["198.51.100.0/24", "192.0.2.1", "100.127.255.0/24"] {
        assert!(
            main.lines()
                .any(|route| route.starts_with(prefix) && route.contains("dev v4n")),
            "the network claims {prefix}: {main}"
        );
    }
    let device = |target: &str| ip(client.pid, &["route", "get", target]);
    for target in claimed {
        assert!(device(target).contains("dev aq"), "{}", device(target));
    }
    assert!(device(printer).contains("dev v4n"), "{}", device(printer));
    assert_eq!(
        seen_from(
            client,
            SocketAddr::new(INTERNET4.into(), ECHO_PORT),
            Duration::from_secs(2)
        )
        .await,
        Some(IpAddr::V4(EXIT_UPLINK4)),
        "the server the network claims must see the exit node\n{}",
        client.logs()
    );

    assert_eq!(
        client.cli(&["exit", "local-network", "false"]).await,
        "the local network is not reachable through an exit node\n"
    );
    assert!(device(printer).contains("dev aq"), "{}", device(printer));
    assert_eq!(
        client.cli(&["exit", "local-network", "true"]).await,
        "the local network stays reachable through an exit node\n"
    );
    assert!(device(printer).contains("dev v4n"), "{}", device(printer));

    for args in [
        "route del 100.127.255.0/24 dev v4n",
        "route del 192.0.2.1/32 dev v4n",
        "addr del 192.168.77.2/24 dev v4n",
        "addr del 198.51.100.77/24 dev v4n",
    ] {
        ip(client.pid, &args.split(' ').collect::<Vec<_>>());
    }
}

/// Waits until the socket bypass's table in `pid`'s namespace holds the
/// default route through `gateway`.
async fn bypass_table_until(node: &Node, gateway: &str) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let table = ip(node.pid, &["route", "show", "table", BYPASS_TABLE]);
        if table.contains(&format!("default via {gateway}")) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{}: bypass table never went through {gateway}: {table}\n{}",
            node.name,
            node.logs()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Pings `to` from `node` until it answers.
async fn ping_until(node: &Node, to: IpAddr, what: &str) {
    let deadline = Instant::now() + PATIENCE;
    while !node.ping(to).await {
        assert!(
            Instant::now() < deadline,
            "{}: {what}\n{}",
            node.name,
            node.logs()
        );
    }
}

/// A device that reports other hosts' addresses as its endpoints, driven
/// through `acequia-session` from this namespace.
struct Malicious {
    device: DeviceId,
    session: acequia_session::Session,
    drain: tokio::task::JoinHandle<()>,
}

impl Malicious {
    async fn register(control: &Control) -> Self {
        let code = control.invite().await.parse().unwrap();
        let config = acequia_session::SessionConfig::new(
            SocketAddr::new(COORDINATOR.into(), control.port),
            control.key.coordinator_key(),
            StaticKeypair::generate().unwrap(),
        );
        let (session, mut events) = acequia_session::Session::start(
            config,
            acequia_session::Credentials::Invite {
                code,
                name: DeviceName::try_from("evil").unwrap(),
                org_key: None,
            },
            None,
        );
        let device = tokio::time::timeout(PATIENCE, async {
            loop {
                if let Some(acequia_session::Event::Registered(registration)) = events.recv().await
                {
                    return registration.record.id();
                }
            }
        })
        .await
        .expect("the malicious device registered");
        // The session waits for its events to be taken.
        let drain = tokio::spawn(async move { while events.recv().await.is_some() {} });
        Self {
            device,
            session,
            drain,
        }
    }

    async fn stop(self) {
        self.session.shutdown().await;
        self.drain.abort();
    }
}

/// The internet namespace, wired to the exit node's namespace.
struct Internet {
    holder: Child,
}

impl Internet {
    fn start(exit: &Node) -> Self {
        let holder = Command::new("unshare")
            .args(["-n", "sleep", "3600"])
            .spawn()
            .unwrap();
        let pid = holder.id();
        let ours = std::fs::read_link("/proc/self/ns/net").unwrap();
        let deadline = Instant::now() + PATIENCE;
        while std::fs::read_link(format!("/proc/{pid}/ns/net")).is_ok_and(|ns| ns == ours) {
            assert!(Instant::now() < deadline, "the namespace never appeared");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (pid_text, exit_pid) = (pid.to_string(), exit.pid.to_string());
        run(
            "ip",
            &[
                "link", "add", "vi0", "type", "veth", "peer", "name", "vi1", "netns", &pid_text,
            ],
        );
        run("ip", &["link", "set", "vi0", "netns", &exit_pid]);
        in_ns(
            exit.pid,
            &["ip", "addr", "add", "198.51.100.1/24", "dev", "vi0"],
        );
        in_ns(
            exit.pid,
            &[
                "ip",
                "addr",
                "add",
                "2001:db8:1::1/64",
                "dev",
                "vi0",
                "nodad",
            ],
        );
        in_ns(exit.pid, &["ip", "link", "set", "vi0", "up"]);
        // The exit node's IPv6 internet.
        in_ns(
            exit.pid,
            &[
                "ip",
                "-6",
                "route",
                "add",
                "default",
                "via",
                "2001:db8:1::2",
            ],
        );
        in_ns(pid, &["ip", "link", "set", "lo", "up"]);
        in_ns(pid, &["ip", "addr", "add", "198.51.100.2/24", "dev", "vi1"]);
        in_ns(
            pid,
            &[
                "ip",
                "addr",
                "add",
                "2001:db8:1::2/64",
                "dev",
                "vi1",
                "nodad",
            ],
        );
        in_ns(pid, &["ip", "link", "set", "vi1", "up"]);
        Self { holder }
    }

    fn pid(&self) -> u32 {
        self.holder.id()
    }
}

impl Drop for Internet {
    fn drop(&mut self) {
        let _ = self.holder.kill();
        let _ = self.holder.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario: each step starts from the previous one's state"
)]
async fn internet_traffic_goes_through_an_exit_node() {
    let dir = tempfile::tempdir().unwrap();
    run("ip", &["link", "set", "lo", "up"]);
    run(
        "ip",
        &["addr", "replace", &format!("{COORDINATOR}/32"), "dev", "lo"],
    );
    run(
        "ip",
        &["addr", "replace", &format!("{PUBLIC}/32"), "dev", "lo"],
    );
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    let control = Control::start(dir.path()).await;
    let mut client = Node::start_with(
        "client",
        4,
        &control,
        "[exit]\nkill_switch = true\nloosen_rp_filter = true\n",
    );
    strict_rp_filter(client.pid, "v4n");
    let exit = Node::start_with(
        "exit",
        5,
        &control,
        // The public server and the internet namespace sit in documentation
        // ranges, which are not public: allowed as an operator would a LAN.
        &format!(
            "[exit]\nenabled = true\ndns_upstreams = [\"{INTERNET4}:53\"]\n\
             allowed_private = [\"192.0.2.0/24\", \"198.51.100.0/24\", \"2001:db8:1::/48\"]\n"
        ),
    );
    let other = Node::start("other", 6, &control);
    let internet = Internet::start(&exit);
    let me_client = client.login(&control).await;
    let me_exit = exit.login(&control).await;
    let me_other = other.login(&control).await;
    let evil = Malicious::register(&control).await;
    let stop = Arc::new(AtomicBool::new(false));
    let askers = Arc::new(Mutex::new(Vec::new()));
    let mut servers = vec![
        echo_source(
            Some(internet.pid()),
            Ipv6Addr::UNSPECIFIED.into(),
            Arc::clone(&stop),
        ),
        // Bound to the public address, so replies leave from it.
        echo_source(None, PUBLIC.into(), Arc::clone(&stop)),
        dns_server(internet.pid(), Arc::clone(&stop), Arc::clone(&askers)),
    ];
    servers.extend(mesh::serve(internet.pid(), Arc::clone(&stop)));
    let internet4 = SocketAddr::new(INTERNET4.into(), ECHO_PORT);
    let internet6 = SocketAddr::new(INTERNET6.into(), ECHO_PORT);
    let public = SocketAddr::new(PUBLIC.into(), ECHO_PORT);

    // The exit node offers itself; a network admin approves it; a rule
    // lets the client use it, and the client and the other device reach
    // each other (mesh traffic).
    exit.status_until("forwarding", |status| {
        matches!(
            status.exit.serving,
            ExitServing::Forwarding { users: 0, .. }
        )
    })
    .await;
    assert_eq!(
        exit.cli(&["exit", "advertise", "--region", "fra"]).await,
        "advertised; a network admin has to approve it\n"
    );
    control
        .admin
        .apply_as_operator(Change::ExitNodeApprove {
            device: me_exit.id,
            approve: true,
        })
        .await
        .unwrap();
    let policy = format!(
        "{}{}{}{}",
        use_exit(me_client.id, me_exit.id),
        permit(me_client.id, me_other.id, ""),
        permit(me_other.id, me_exit.id, ""),
        permit(me_client.id, evil.device, ""),
    );
    control.admin.set_policy(&policy).await.unwrap();
    let deadline = Instant::now() + PATIENCE;
    loop {
        let listed = client.cli(&["exit", "list"]).await;
        if listed.contains("exit  online") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the exit node never listed: {listed}\n{}",
            client.logs()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    exit.status_until("serving the client", |status| {
        matches!(
            status.exit.serving,
            ExitServing::Forwarding { users: 1, .. }
        )
    })
    .await;

    // Before: the internet namespace is unreachable, the public server
    // sees the client's own address.
    assert_eq!(
        seen_from(&client, internet4, Duration::from_millis(500)).await,
        None
    );
    seen_until(
        &client,
        public,
        IpAddr::V4(Ipv4Addr::new(10, 4, 0, 2)),
        "direct",
    )
    .await;

    // The device without the rule cannot select it.
    match select_exit(&other, ExitNode::Device(me_exit.id)).await {
        Err(ClientError::Service(IpcError::Invalid(_))) => {}
        other => panic!("a device without the rule selected the exit node: {other:?}"),
    }

    // Through the exit node: NATed to its uplink, IPv4 and IPv6.
    let selected = Instant::now();
    assert_eq!(
        client.cli(&["exit", "use", "exit"]).await,
        "internet traffic goes through exit\n"
    );
    exit_use_until(&client, "exit active", |using| {
        *using == ExitUse::Active { exit: me_exit.id }
    })
    .await;
    seen_until(
        &client,
        internet4,
        IpAddr::V4(EXIT_UPLINK4),
        "IPv4 through the exit",
    )
    .await;
    eprintln!(
        "internet through the exit node {:?} after selecting it",
        selected.elapsed()
    );
    seen_until(
        &client,
        internet6,
        IpAddr::V6(EXIT_UPLINK6),
        "IPv6 through the exit",
    )
    .await;
    seen_until(
        &client,
        public,
        IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2)),
        "public via exit",
    )
    .await;
    let route = routes(client.pid, "0.0.0.0/1");
    assert!(
        route.contains("aq"),
        "default halves through the tunnel: {route}"
    );
    // The client's own sockets bypass the tunnel by socket: no host route
    // for the coordinator, rules for the mark and the physical default
    // route in the bypass's table.
    assert_eq!(
        routes(client.pid, &COORDINATOR.to_string()),
        "",
        "no coordinator host route"
    );
    assert_eq!(
        bypass_rules(client.pid),
        3,
        "{}",
        ip(client.pid, &["rule", "show"])
    );
    bypass_table_until(&client, "10.4.0.1").await;
    // Strict reverse path filtering would drop the replies to the bypassing
    // sockets: loosened while the exit node is in use.
    assert_eq!(rp_filter(client.pid, "all"), "2");
    assert_eq!(rp_filter(client.pid, "v4n"), "2");

    // DNS goes through the exit node to the internet's resolver.
    let answer = client.ask("example.test.", RecordType::A).await;
    assert!(
        answer
            .answers
            .iter()
            .any(|record| record.data == RData::A(A(ANSWER))),
        "{answer:?}\n{}",
        client.logs()
    );
    assert!(
        askers
            .lock()
            .unwrap()
            .iter()
            .all(|asker| *asker == IpAddr::V4(EXIT_UPLINK4)),
        "only the exit node asks the internet's resolver"
    );

    // A malicious peer reports the public server's and the internet
    // server's addresses as its endpoints: the client routes neither
    // outside the tunnel, and its traffic to both still leaves through the
    // exit node (kill switch on).
    let lures = [
        SocketAddr::new(PUBLIC.into(), ECHO_PORT),
        SocketAddr::new(INTERNET4.into(), ECHO_PORT),
    ];
    evil.session.report_endpoints(lures.to_vec()).await.unwrap();
    client
        .peers_until("the malicious peer online", |peers| {
            peers
                .iter()
                .any(|peer| peer.id == evil.device && peer.online)
        })
        .await;
    // Time for whatever the report could trigger.
    tokio::time::sleep(Duration::from_secs(1)).await;
    for lure in lures {
        let target = lure.ip().to_string();
        assert_eq!(
            routes(client.pid, &target),
            "",
            "a route for a peer-reported endpoint"
        );
        let route = ip(client.pid, &["route", "get", &target]);
        assert!(route.contains("dev aq"), "{target}: {route}");
    }
    for _ in 0..3 {
        assert_eq!(
            seen_from(&client, public, Duration::from_secs(2)).await,
            Some(IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2))),
            "the public server must see the exit node\n{}",
            client.logs()
        );
        assert_eq!(
            seen_from(&client, internet4, Duration::from_secs(2)).await,
            Some(IpAddr::V4(EXIT_UPLINK4)),
            "the internet server must see the exit node\n{}",
            client.logs()
        );
    }

    a_hostile_local_network_gets_nothing(&client).await;

    // The physical default route moves to another gateway: the bypass
    // follows it and the control session, the data plane and the exit
    // node keep working.
    in_ns(
        client.pid,
        &["ip", "addr", "add", "10.4.1.2/24", "dev", "v4n"],
    );
    in_ns(
        client.pid,
        &["ip", "route", "replace", "default", "via", "10.4.1.1"],
    );
    bypass_table_until(&client, "10.4.1.1").await;
    let other_v6 = acequia_core::OrgPrefix::device_address(me_other.id);
    ping_until(
        &client,
        IpAddr::V6(other_v6),
        "mesh after the gateway moved",
    )
    .await;
    seen_until(
        &client,
        public,
        IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2)),
        "exit after the gateway moved",
    )
    .await;
    client
        .status_until("session after the gateway moved", |status| {
            status.session == SessionState::Connected
        })
        .await;
    assert_eq!(routes(client.pid, &COORDINATOR.to_string()), "");
    in_ns(
        client.pid,
        &["ip", "route", "replace", "default", "via", "10.4.0.1"],
    );
    in_ns(
        client.pid,
        &["ip", "addr", "del", "10.4.1.2/24", "dev", "v4n"],
    );
    bypass_table_until(&client, "10.4.0.1").await;
    ping_until(
        &client,
        IpAddr::V6(other_v6),
        "mesh after the gateway came back",
    )
    .await;

    assert_eq!(guard_rules(client.pid), GUARD_RULES);
    // A crash leaves the rules behind; the next start removes them before
    // the exit node, still selected, installs them once again.
    client.crash();
    assert_eq!(bypass_rules(client.pid), 3, "the crash left the rules");
    client.restart();
    exit_use_until(&client, "exit active after the restart", |using| {
        *using == ExitUse::Active { exit: me_exit.id }
    })
    .await;
    assert!(
        client
            .logs()
            .contains("removed the socket bypass a previous run left"),
        "{}",
        client.logs()
    );
    assert_eq!(guard_rules(client.pid), GUARD_RULES);
    assert_eq!(
        bypass_rules(client.pid),
        3,
        "{}",
        ip(client.pid, &["rule", "show"])
    );
    seen_until(
        &client,
        public,
        IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2)),
        "exit after the restart",
    )
    .await;

    // Mesh traffic stays direct, the control session stays up.
    let forwarded = exit.status().await.traffic.forwarded;
    assert!(forwarded > 0);
    ping_until(&client, IpAddr::V6(other_v6), "mesh through the bypass").await;
    let forwarded = exit.status().await.traffic.forwarded;
    assert!(client.ping(IpAddr::V6(other_v6)).await, "{}", client.logs());
    assert_eq!(
        exit.status().await.traffic.forwarded,
        forwarded,
        "mesh not forwarded"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(client.status().await.session, SessionState::Connected);

    // Measurements: client → internet through the exit node.
    let sink = SocketAddr::new(INTERNET4.into(), TCP_PORT);
    let mut runs = Vec::new();
    for _ in 0..RUNS {
        let time = bulk(client.pid, sink, BULK).await.expect("bulk run");
        runs.push(gbps(BULK, time));
    }
    let rtts: Vec<f64> = in_ns_thread(client.pid, move || {
        (0..500)
            .filter_map(|_| {
                let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let started = Instant::now();
                socket.send_to(b"rtt", internet4).ok()?;
                let mut buf = [0u8; 64];
                socket.recv_from(&mut buf).ok()?;
                Some(started.elapsed().as_secs_f64() * 1e6)
            })
            .collect()
    })
    .await;
    eprintln!(
        "through the exit node: bulk TCP {} MiB x {RUNS}: median {:.2} Gb/s (runs {runs:.2?}); \
         UDP round trip median {:.0} µs over {} samples",
        BULK >> 20,
        median(runs.clone()),
        median(rtts.clone()),
        rtts.len()
    );

    // The other device gets the rule too and uses the exit node, without
    // the kill switch.
    control
        .admin
        .set_policy(&format!("{policy}{}", use_exit(me_other.id, me_exit.id)))
        .await
        .unwrap();
    let deadline = Instant::now() + PATIENCE;
    while select_exit(&other, ExitNode::Device(me_exit.id))
        .await
        .is_err()
    {
        assert!(
            Instant::now() < deadline,
            "the other device never got the exit node"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    seen_until(
        &other,
        public,
        IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2)),
        "other via exit",
    )
    .await;

    // The exit node withdraws: the client (kill switch) keeps its session
    // and routes but reaches nothing outside the mesh; the other device
    // goes direct.
    let withdrawn = Instant::now();
    assert_eq!(exit.cli(&["exit", "withdraw"]).await, "withdrawn\n");
    exit_use_until(&client, "exit unavailable, blocked", |using| {
        *using
            == ExitUse::Unavailable {
                exit: me_exit.id,
                blocked: true,
            }
    })
    .await;
    unreachable_until(&client, public, "kill switch").await;
    eprintln!(
        "kill switch closed {:?} after the withdrawal",
        withdrawn.elapsed()
    );
    assert_eq!(client.status().await.session, SessionState::Connected);
    assert!(routes(client.pid, "0.0.0.0/1").contains("aq"));
    seen_until(
        &other,
        public,
        IpAddr::V4(Ipv4Addr::new(10, 6, 0, 2)),
        "fallback direct",
    )
    .await;
    assert_eq!(
        routes(other.pid, "0.0.0.0/1"),
        "",
        "fallback removes the routes"
    );

    // Leaving the exit node restores the client's routes and direct path.
    assert_eq!(
        client.cli(&["exit", "off"]).await,
        "internet traffic goes directly\n"
    );
    exit_use_until(&client, "direct", |using| *using == ExitUse::Direct).await;
    assert_eq!(routes(client.pid, "0.0.0.0/1"), "");
    assert_eq!(
        routes(client.pid, &COORDINATOR.to_string()),
        "",
        "no coordinator host route"
    );
    assert_eq!(bypass_rules(client.pid), 0, "bypass rules removed");
    assert_eq!(guard_rules(client.pid), 0, "guard rules removed");
    assert_eq!(rp_filter(client.pid, "all"), "1", "strict filtering back");
    assert_eq!(rp_filter(client.pid, "v4n"), "1", "strict filtering back");
    assert_eq!(
        ip(client.pid, &["route", "show", "table", BYPASS_TABLE]),
        "",
        "bypass table emptied"
    );
    seen_until(
        &client,
        public,
        IpAddr::V4(Ipv4Addr::new(10, 4, 0, 2)),
        "direct again",
    )
    .await;
    assert_eq!(
        seen_from(&client, internet4, Duration::from_millis(500)).await,
        None
    );

    // No daemon logs the others' underlay networks.
    assert!(
        !client.logs().contains("10.5.0"),
        "client logged an underlay address"
    );
    assert!(
        !exit.logs().contains("10.4.0"),
        "exit logged an underlay address"
    );

    evil.stop().await;
    stop.store(true, Ordering::Relaxed);
    for server in servers {
        server.join().unwrap();
    }
    client.kill();
    other.kill();
    drop(internet);
    exit.kill();
    control.stop().await;
}
