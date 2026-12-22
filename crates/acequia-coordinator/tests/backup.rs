//! Backups and restores: a backup verifies and restores into the
//! configured paths, tampering and foreign keys fail verification, and a
//! database restored to an older revision brings nodes holding newer
//! netmaps back with a snapshot, without errors. Every test runs on SQLite
//! and on Postgres when `ACEQUIA_TEST_POSTGRES` names a server (`just
//! test-postgres`).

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

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::backup::{self, Outcome, Secrets, VerifyOptions};
use acequia_coordinator::config::{Config, Paths};
use acequia_coordinator::keys::{IntegrationsKeyFile, OrgKeyFile, TransportKeyFile};
use acequia_coordinator::model::{Clock as _, InviteApproval};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget, WebhookDestinations};
use acequia_core::control::RedeemInvite;
use acequia_core::{DeviceId, DeviceName, DevicePublicKey, StaticKeypair};
use acequia_session::{Credentials, Event, Session, SessionConfig};
use support::{Db, Harness, ManualClock};
use tokio::sync::{mpsc, oneshot};

macro_rules! on_every_backend {
    ($($name:ident),* $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    // A file: an in-memory database cannot be copied.
                    let harness = super::Harness::sqlite_file().await;
                    super::$name(harness, super::Db::Sqlite).await;
                }
            )*
        }
        mod postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    if let Some(harness) = super::Harness::new(super::Db::Postgres).await {
                        super::$name(harness, super::Db::Postgres).await;
                    }
                }
            )*
        }
    };
}

on_every_backend!(
    a_backup_verifies_and_restores,
    nodes_holding_newer_netmaps_resync_after_a_restore,
);

const PATIENCE: Duration = Duration::from_secs(15);

const ALLOW_ALL: &str = "permit (principal, action == Acequia::Action::\"connect\", resource);\n";

/// The live secrets beside the harness's organization key: a transport
/// key and an integrations key the database knows.
async fn secrets(h: &Harness) -> (Secrets, StaticKeypair) {
    let state = h.key_file.path().parent().unwrap().to_owned();
    let transport = TransportKeyFile::from(state.join("coordinator.key"));
    let keypair = StaticKeypair::from_secret(&[0x42; 32]);
    transport.create(&keypair).unwrap();
    let integrations = IntegrationsKeyFile::from(state.join("integrations.key"));
    let (key, _) = integrations.load_or_create().unwrap();
    // Seals nothing yet, but stores the key's check value.
    h.replica()
        .await
        .with_webhooks(key, WebhookDestinations::Public)
        .await
        .unwrap();
    (
        Secrets {
            org: h.key_file.clone(),
            transport,
            integrations,
        },
        keypair,
    )
}

/// Registers `name` directly on `coordinator`.
async fn device(coordinator: &Coordinator<ManualClock>, name: &str, key: u8) -> DeviceId {
    let (_, code) = coordinator
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: InviteApproval::None,
        })
        .await
        .unwrap();
    coordinator
        .redeem(&RedeemInvite {
            code,
            name: DeviceName::try_from(name).unwrap(),
            public_key: DevicePublicKey::from([key; 32]),
            outbound_budget: u32::MAX,
        })
        .await
        .unwrap()
        .record
        .id()
}

fn failed(report: &backup::Report, name: &str) -> bool {
    report
        .checks
        .iter()
        .any(|check| check.name == name && matches!(check.outcome, Outcome::Fail(_)))
}

async fn a_backup_verifies_and_restores(h: Harness, db: Db) {
    let (secrets, keypair) = secrets(&h).await;
    let before = device(&h.admin, "before", 1).await;
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("backup");
    let manifest = backup::backup(&h.store, &secrets, &dir, true, h.clock.now())
        .await
        .unwrap();
    assert_eq!(manifest.org, h.admin.org_id().to_string());
    assert_eq!(
        manifest.coordinator_key,
        Some(keypair.coordinator_key().to_string())
    );
    for name in ["org.key", "coordinator.key", "integrations.key"] {
        assert!(manifest.files.contains_key(name), "{name} backed up");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0, "{name} is private");
        }
    }
    // Not into a directory holding files.
    assert!(
        backup::backup(&h.store, &secrets, &dir, true, h.clock.now())
            .await
            .is_err()
    );

    let options = VerifyOptions {
        database_url: h.postgres.clone(),
        pinned: Some(keypair.coordinator_key()),
    };
    let report = backup::verify(&dir, &options).await.unwrap();
    assert!(report.passed(), "{report}");

    // Nodes pinning another key: the backup cannot bring them back.
    let foreign = VerifyOptions {
        pinned: Some(StaticKeypair::from_secret(&[7; 32]).coordinator_key()),
        ..options.clone()
    };
    let report = backup::verify(&dir, &foreign).await.unwrap();
    assert!(failed(&report, "coordinator.key"), "{report}");

    // Another organization's key, consistently hashed: caught by the key
    // check, not only by the hashes.
    let tampered = root.path().join("tampered");
    copy_dir(&dir, &tampered);
    std::fs::remove_file(tampered.join("org.key")).unwrap();
    OrgKeyFile::from(tampered.join("org.key"))
        .create(&acequia_core::OrgSigningKey::from_secret(&[3; 32]))
        .unwrap();
    let report = backup::verify(&tampered, &options).await.unwrap();
    assert!(failed(&report, "files"), "{report}");
    assert!(failed(&report, "org.key"), "{report}");

    if matches!(db, Db::Postgres) {
        // Postgres is restored with pg_restore; the command refuses.
        return;
    }
    // Restore into a fresh state directory, as the configuration names it.
    let state = root.path().join("state");
    let paths = Paths {
        config_dir: root.path().join("config"),
        state_dir: state.clone(),
    };
    let settings = Config::default().resolve(&paths).unwrap();
    backup::restore(&dir, &settings, false).await.unwrap();
    // Again: the files are there now.
    assert!(backup::restore(&dir, &settings, false).await.is_err());
    backup::restore(&dir, &settings, true).await.unwrap();
    assert!(state.join("coordinator.db.before-restore").exists());

    let store = Store::connect(&settings.database_url, 1).await.unwrap();
    store.migrate().await.unwrap();
    let restored = Coordinator::open(store.clone(), &settings.key_file, h.clock.clone())
        .await
        .unwrap();
    assert_eq!(restored.org_id(), h.admin.org_id());
    assert!(restored.device(&before.to_string()).await.is_ok());
    assert_eq!(
        settings
            .transport_key_file
            .load()
            .unwrap()
            .coordinator_key(),
        keypair.coordinator_key()
    );
    store.close().await;
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

/// Serves `coordinator` at `listen` until the sender is dropped or sent.
async fn serve(
    coordinator: Arc<Coordinator<ManualClock>>,
    keypair: &StaticKeypair,
    listen: SocketAddr,
) -> (SocketAddr, oneshot::Sender<()>, tokio::task::JoinHandle<()>) {
    let config = ServerConfig {
        listen,
        session_timeout: Duration::from_secs(5),
        revision_poll: Duration::from_millis(50),
        ..ServerConfig::default()
    };
    // The previous server's socket may hold the port a moment longer.
    let mut attempts = 0;
    let server = loop {
        match Server::bind(Arc::clone(&coordinator), keypair, config.clone()).await {
            Ok(server) => break server,
            Err(error) if attempts < 50 => {
                attempts += 1;
                eprintln!("bind failed ({error}); retrying");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => panic!("cannot bind: {error}"),
        }
    };
    let addr = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .run(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    (addr, stop, task)
}

/// The next netmap the node applies; panics if the session stops.
async fn next_netmap(
    events: &mut mpsc::Receiver<Event>,
    accept: impl Fn(&acequia_core::Netmap) -> bool,
) -> (Arc<acequia_core::Netmap>, bool) {
    tokio::time::timeout(PATIENCE, async {
        loop {
            match events.recv().await.expect("the session ended") {
                Event::Netmap { netmap, changes } if accept(&netmap) => {
                    return (netmap, changes.is_none());
                }
                Event::Stopped(reason) => panic!("the session stopped: {reason:?}"),
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for a netmap")
}

/// A Postgres snapshot of `url`'s database (no connection may be open to
/// it); its URL.
async fn snapshot_postgres(url: &str) -> String {
    use sqlx::Connection as _;
    let (location, query) = url.split_once('?').unwrap_or((url, ""));
    let (base, live) = location.rsplit_once('/').unwrap();
    let snap = format!("{live}_snapshot");
    let server = std::env::var(support::POSTGRES_ENV).unwrap();
    let mut admin = sqlx::AnyConnection::connect(&server).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE DATABASE {snap} TEMPLATE {live}"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    admin.close().await.unwrap();
    if query.is_empty() {
        format!("{base}/{snap}")
    } else {
        format!("{base}/{snap}?{query}")
    }
}

async fn nodes_holding_newer_netmaps_resync_after_a_restore(h: Harness, db: Db) {
    let keypair = StaticKeypair::from_secret(&[0x42; 32]);
    let root = tempfile::tempdir().unwrap();

    // 1. A node streams from the first replica.
    let first = Arc::new(h.replica().await);
    first.set_policy(ALLOW_ALL).await.unwrap();
    let (addr, stop, task) = serve(first, &keypair, "127.0.0.1:0".parse().unwrap()).await;
    let (_, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: InviteApproval::None,
        })
        .await
        .unwrap();
    let config = SessionConfig {
        keepalive: Duration::from_millis(500),
        timeout: Duration::from_secs(5),
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        ..SessionConfig::new(
            addr,
            keypair.coordinator_key(),
            StaticKeypair::generate().unwrap(),
        )
    };
    let (session, mut events) = Session::start(
        config,
        Credentials::Invite {
            code,
            name: DeviceName::try_from("node").unwrap(),
            org_key: Some(h.admin.org_key()),
        },
        None,
    );
    let (backed_up, _) = next_netmap(&mut events, |_| true).await;
    let node = backed_up.node;

    // 2. Everything stops; the database is backed up.
    drop(stop);
    task.await.unwrap();
    let (live, restored_url) = match db {
        Db::Sqlite => {
            let dir = root.path().join("backup");
            let secrets = Secrets {
                org: h.key_file.clone(),
                transport: TransportKeyFile::from(root.path().join("none.key")),
                integrations: IntegrationsKeyFile::from(root.path().join("none.key")),
            };
            backup::backup(&h.store, &secrets, &dir, false, h.clock.now())
                .await
                .unwrap();
            let url = format!("sqlite://{}", dir.join(backup::DATABASE).display());
            (h.store.clone(), url)
        }
        Db::Postgres => {
            h.store.close().await;
            let live_url = h.postgres.clone().unwrap();
            let snapshot = snapshot_postgres(&live_url).await;
            (Store::connect(&live_url, 4).await.unwrap(), snapshot)
        }
    };

    // 3. The organization moves on: new devices, new netmap versions.
    let second = Arc::new(
        Coordinator::open(live.clone(), &h.key_file, h.clock.clone())
            .await
            .unwrap(),
    );
    let (_, stop, task) = serve(Arc::clone(&second), &keypair, addr).await;
    let lost = device(&second, "lost", 9).await;
    let (newer, _) = next_netmap(&mut events, |netmap| netmap.peers.contains_key(&lost)).await;
    assert!(newer.version > backed_up.version);
    drop(stop);
    task.await.unwrap();
    live.close().await;

    // 4. The backup is restored; the node holds a version the database
    // never saw and gets a snapshot of the restored state.
    let restored = Store::connect(&restored_url, 4).await.unwrap();
    restored.migrate().await.unwrap();
    let third = Arc::new(
        Coordinator::open(restored.clone(), &h.key_file, h.clock.clone())
            .await
            .unwrap(),
    );
    let (_, stop, task) = serve(Arc::clone(&third), &keypair, addr).await;
    let (rewound, snapshot) =
        next_netmap(&mut events, |netmap| !netmap.peers.contains_key(&lost)).await;
    assert!(snapshot, "a snapshot replaces the newer netmap");
    assert_same(&rewound, &third.netmap(node).await.unwrap());

    // 5. Revisions past the old numbers arrive as ordinary updates.
    let mut later = rewound;
    for (n, name) in ["again-1", "again-2", "again-3"].into_iter().enumerate() {
        let peer = device(&third, name, 20 + u8::try_from(n).unwrap()).await;
        (later, _) = next_netmap(&mut events, |netmap| netmap.peers.contains_key(&peer)).await;
    }
    assert!(later.version > backed_up.version);
    assert_same(&later, &third.netmap(node).await.unwrap());

    session.shutdown().await;
    drop(stop);
    task.await.unwrap();
    restored.close().await;
}

/// The node holds what the coordinator computes for it now (endpoints are
/// session state and not compared).
fn assert_same(held: &acequia_core::Netmap, current: &acequia_core::Netmap) {
    assert_eq!(held.version, current.version);
    assert!(held.peers.keys().eq(current.peers.keys()));
    assert_eq!(held.rules, current.rules);
}
