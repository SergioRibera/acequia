//! What a mobile tunnel node retains on the heap with a netmap at the
//! mobile outbound budget: the iOS packet tunnel extension gives
//! netmap-derived state 10 MB (decision log, 2026-12-15).
//!
//! The node starts as a registered device from a held netmap of 2 900
//! company-shaped peers (as after a restart), on the memory-conscious
//! settings (`NodeConfig::mobile`, compact zudp buffers, one decryption
//! thread), brings its tunnel up over an in-memory packet flow and runs
//! for a while with its coordinator unreachable. Everything it allocated
//! and still holds then counts: the held netmap and the effective view,
//! aliases, DNS records, the engine's addressing and filter, the read
//! model, the data plane's socket and allowlist, the session and the
//! runtime's tasks.
//!
//! `cargo test -p acequia-tunnel --release --test memory -- --nocapture`
//! prints the numbers; the test fails above the budget. Allocation
//! counters are process-wide: the other test of this file is ignored by
//! default so this one runs alone.

use std::alloc::System;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::{DeviceName, OrgDomain, StaticKeypair};
use acequia_ipc::TunnelState;
use acequia_ipc::tunnel::StartOptions;
use acequia_tunnel::dataplane::{ZudpDataPlane, ZudpSettings};
use acequia_tunnel::logs::LogRing;
use acequia_tunnel::node::{NodeConfig, TunnelNode};
use acequia_tunnel::state::networks::{NetworkStore, SavedNetwork, Standing};
use acequia_tunnel::state::{Identity, StateDir};
use acequia_tunnel::testing::company::Company;
use acequia_tunnel::testing::flow::{MemoryHost, PacketFlow};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The mobile outbound budget.
const PEERS: u32 = 2_900;
/// The share of the iOS extension's memory for netmap-derived state.
const BUDGET: usize = 10_000_000;

/// Bytes allocated and not freed since `region` started (`stats_alloc`
/// already counts what reallocations grew or shrank in these totals).
fn retained(region: &Region<'_, System>) -> usize {
    let change = region.change();
    change
        .bytes_allocated
        .saturating_sub(change.bytes_deallocated)
}

#[test]
fn a_mobile_node_at_its_outbound_budget_fits_the_ios_share() {
    let dir = tempfile::tempdir().unwrap();
    let company = Company::default();
    let netmap = company.netmap(PEERS);
    // The phone's only saved network, active.
    let store = NetworkStore::of(&StateDir::from(dir.path().join("state")));
    let org = company.org_key().org_id();
    store
        .save_index(&[SavedNetwork {
            id: org,
            label: acequia_ipc::NetworkLabel::try_from("Acme").unwrap(),
            org_name: None,
            added_at: 0,
            last_active_at: None,
            standing: Standing::Ready,
            checked_at: None,
            account: None,
            revoked_at: None,
        }])
        .unwrap();
    store.set_active(Some(org)).unwrap();
    let state = store.network(org);
    state.create().unwrap();
    state
        .device_key()
        .create(&StaticKeypair::generate().unwrap())
        .unwrap();
    state
        .save_identity(&Identity {
            // Nobody listens: the session keeps reconnecting meanwhile.
            coordinator: "127.0.0.1:9".parse().unwrap(),
            coordinator_key: StaticKeypair::generate().unwrap().coordinator_key(),
            device: company.device(0),
            org_key: company.org_key(),
            domain: OrgDomain::try_from("acme.example").unwrap(),
            name: DeviceName::try_from("phone").unwrap(),
        })
        .unwrap();
    state.save_netmap(&netmap).unwrap();
    let file = std::fs::metadata(state.path().join("netmap"))
        .unwrap()
        .len();
    drop(netmap);

    // The runtime the extension would run: one worker.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let region = Region::new(GLOBAL);
    let flow = Arc::new(PacketFlow::default());
    let node = runtime.block_on(async {
        let data_plane = ZudpDataPlane::new(ZudpSettings {
            compact: true,
            decrypt_threads: NonZeroUsize::new(1),
            ..ZudpSettings::default()
        });
        let node = TunnelNode::start(
            NodeConfig::mobile(dir.path().join("state")),
            data_plane,
            MemoryHost(Arc::clone(&flow)),
            StartOptions::default(),
            Arc::new(LogRing::with_capacity(200)),
        )
        .unwrap();
        assert!(matches!(
            node.settled(Duration::from_secs(30)).await,
            TunnelState::Up { .. }
        ));
        // Steady: reconnect attempts, sweeps and a save come and go.
        tokio::time::sleep(Duration::from_secs(3)).await;
        node
    });
    let held = retained(&region);
    let status = node.status();
    let peers = status.netmap.map_or(0, |netmap| netmap.peers);
    assert_eq!(peers, PEERS);
    println!(
        "{PEERS} peers (netmap file {file} B): the node retains {held} B, {} B per peer",
        held / PEERS as usize
    );
    runtime.block_on(node.stop());
    assert!(
        held < BUDGET,
        "a node with {PEERS} peers retains {held} B, over the {BUDGET} B share"
    );
}

/// What each part holds for the same netmap, built one by one:
/// `cargo test -p acequia-tunnel --release --test memory -- --ignored
/// --nocapture --test-threads=1` (the counters are process-wide, so the
/// two tests must not run at once).
#[test]
#[ignore = "prints a breakdown; run alone"]
#[expect(clippy::too_many_lines, reason = "one part after the other")]
fn per_part() {
    use acequia_dns::{MeshDomains, Resolver, ResolverConfig, Upstreams};
    use acequia_tunnel::engine::{Engine, FrameFormat};
    use acequia_tunnel::mesh::Mesh;
    let company = Company::default();
    let netmap = company.netmap(PEERS);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let r = Region::new(GLOBAL);
    let held = Arc::new(netmap.clone());
    println!("held netmap: {} B", retained(&r));
    let r = Region::new(GLOBAL);
    let resolver = Arc::new(Resolver::new(
        ResolverConfig::default(),
        Upstreams::from(Vec::new()),
    ));
    let mut mesh = Mesh::new(Arc::clone(&resolver));
    let changes = mesh.peers_mut().set_netmap(Arc::clone(&held), None);
    println!("effective view without pairs: {} B", retained(&r));
    let r = Region::new(GLOBAL);
    let domains = MeshDomains::new(
        company.device(0).org(),
        OrgDomain::try_from("acme.example").unwrap(),
    );
    mesh.follow(
        &changes,
        &DeviceName::try_from("phone").unwrap(),
        &domains,
        std::time::Instant::now(),
    );
    println!("aliases and DNS records: {} B", retained(&r));
    let r = Region::new(GLOBAL);
    let engine = Engine::new(
        mesh.peers().view().unwrap(),
        mesh.aliases(),
        FrameFormat::Ip,
        NodeConfig::mobile("x".into()).conntrack,
    );
    println!("engine (addressing, filter, conntrack): {} B", retained(&r));
    let r = Region::new(GLOBAL);
    let (plane, io) = runtime.block_on(async {
        use acequia_tunnel::dataplane::{Attach, DataPlane};
        let plane = ZudpDataPlane::new(ZudpSettings {
            compact: true,
            decrypt_threads: NonZeroUsize::new(1),
            ..ZudpSettings::default()
        });
        let kp = StaticKeypair::generate().unwrap();
        let io = plane
            .attach(Attach {
                node: company.device(0),
                keypair: &kp,
                coordinator: "127.0.0.1:9".parse().unwrap(),
                socket_hook: None,
                endpoints_changed: None,
            })
            .await
            .unwrap();
        (plane, io)
    });
    println!("zudp data-plane socket (compact): {} B", retained(&r));
    let r = Region::new(GLOBAL);
    mesh.sync_allowed(&plane, &io);
    println!("data-plane allowlist: {} B", retained(&r));
    let r = Region::new(GLOBAL);
    let shared = acequia_tunnel::status::Shared::new(
        acequia_tunnel::status::Core {
            login: acequia_ipc::LoginState::LoggedOut,
            want_up: true,
            session: acequia_ipc::SessionState::Idle,
            tunnel: TunnelState::Down,
            preferences: acequia_ipc::Preferences {
                accept_dns: true,
                exit_node: None,
            },
            operator: None,
            last_error: None,
            join_error: None,
            enroll_error: None,
            dns: acequia_tunnel::status::DnsCore {
                stub: None,
                system: acequia_ipc::SystemDns::Off,
                domain: None,
                names: 0,
                upstreams: Vec::new(),
                blocklists: Vec::new(),
            },
            exit: acequia_ipc::ExitStatus::default(),
            networks: acequia_ipc::Networks::default(),
            switch: None,
            locked: false,
        },
        Arc::clone(&resolver),
        Arc::new(LogRing::with_capacity(10)),
    );
    shared.set_netmap(
        mesh.peers().view().unwrap(),
        mesh.aliases(),
        &OrgDomain::try_from("acme.example").unwrap(),
        |_| false,
    );
    println!("read model (peer list): {} B", retained(&r));
    let r = Region::new(GLOBAL);
    let session = runtime.block_on(async {
        let config = acequia_session::SessionConfig {
            compact: true,
            ..acequia_session::SessionConfig::new(
                "127.0.0.1:9".parse().unwrap(),
                StaticKeypair::generate().unwrap().coordinator_key(),
                StaticKeypair::generate().unwrap(),
            )
        };
        let session = acequia_session::Session::resume(
            config,
            acequia_session::Credentials::Device {
                device: company.device(0),
                org_key: company.org_key(),
            },
            acequia_session::Held {
                netmap: Some(Arc::clone(&held)),
                on_demand: Vec::new(),
            },
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
        session
    });
    println!(
        "control session (compact, held netmap shared): {} B",
        retained(&r)
    );
    drop((engine, io, held, shared, session));
}
