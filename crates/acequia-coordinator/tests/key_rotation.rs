//! Rotating the coordinator key (docs/ops/key-rotation.md): replicas
//! announce the next key over the authenticated session, nodes accept it
//! next to the pinned one, and once the replicas serve with it a node that
//! learned it adopts it; a node offline for the whole rotation is refused.
//! Every test runs on SQLite and on Postgres when `ACEQUIA_TEST_POSTGRES`
//! names a server (`just test-postgres`).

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
use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::keys::TransportKeyFile;
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::{NewInvite, NewInviteTarget};
use acequia_core::{CoordinatorKey, DeviceName, StaticKeypair};
use acequia_session::{Credentials, Event, Session, SessionConfig, Stop};
use support::{Db, Harness};
use tokio::sync::{mpsc, oneshot};

macro_rules! on_every_backend {
    ($($name:ident),* $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    let harness = super::Harness::new(super::Db::Sqlite).await.unwrap();
                    super::$name(harness).await;
                }
            )*
        }
        mod postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    if let Some(harness) = super::Harness::new(super::Db::Postgres).await {
                        super::$name(harness).await;
                    }
                }
            )*
        }
    };
}

on_every_backend!(nodes_follow_a_coordinator_key_rotation);

/// How long a test waits for something that should happen.
const PATIENCE: Duration = Duration::from_secs(60);

/// A running control server.
struct Control {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    /// Serves at `listen` with the key in `file`, announcing the key in
    /// `file.next()` while it exists.
    async fn start(h: &Harness, file: &TransportKeyFile, listen: SocketAddr) -> Self {
        let coordinator = Arc::new(h.replica().await);
        let key = file.load().unwrap();
        let config = ServerConfig {
            listen,
            session_timeout: Duration::from_secs(2),
            revision_poll: Duration::from_millis(50),
            linger: Duration::from_millis(300),
            replica_heartbeat: Duration::from_millis(100),
            peer_timeout: Duration::from_millis(1_500),
            ..ServerConfig::default()
        };
        // A replica restarted at its address may wait a moment for the
        // stopped one's socket to go.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let server = loop {
            match Server::bind(Arc::clone(&coordinator), &key, config.clone()).await {
                Ok(server) => break server,
                Err(error) if tokio::time::Instant::now() < deadline => {
                    eprintln!("bind failed, retrying: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => panic!("cannot bind: {error}"),
            }
        }
        .with_next_key_file(file.next());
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
        Self { addr, stop, task }
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(PATIENCE, self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

fn session_config(addr: SocketAddr, key: CoordinatorKey, keypair: StaticKeypair) -> SessionConfig {
    SessionConfig {
        keepalive: Duration::from_millis(200),
        timeout: Duration::from_secs(2),
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        ..SessionConfig::new(addr, key, keypair)
    }
}

/// The first event `pick` accepts, skipping the others.
async fn until<T>(
    events: &mut mpsc::Receiver<Event>,
    mut pick: impl FnMut(&Event) -> Option<T>,
) -> T {
    tokio::time::timeout(PATIENCE, async {
        loop {
            let event = events.recv().await.expect("the session ended");
            if let Some(found) = pick(&event) {
                return found;
            }
            if let Event::Stopped(reason) = event {
                panic!("session stopped: {reason}");
            }
        }
    })
    .await
    .expect("timed out waiting for a session event")
}

/// Registers a device and waits for its first netmap.
async fn register(
    h: &Harness,
    addr: SocketAddr,
    key: CoordinatorKey,
    name: &str,
) -> (Session, mpsc::Receiver<Event>, Credentials, StaticKeypair) {
    let (_, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    let keypair = StaticKeypair::generate().unwrap();
    let credentials = Credentials::Invite {
        code,
        name: DeviceName::try_from(name).unwrap(),
        org_key: None,
    };
    let (session, mut events) = Session::start(
        session_config(addr, key, keypair.clone()),
        credentials,
        None,
    );
    let device = until(&mut events, |event| match event {
        Event::Registered(registration) => Some((registration.record.id(), registration.org_key)),
        _ => None,
    })
    .await;
    until(&mut events, |event| {
        matches!(event, Event::Netmap { .. }).then_some(())
    })
    .await;
    let credentials = Credentials::Device {
        device: device.0,
        org_key: device.1,
    };
    (session, events, credentials, keypair)
}

async fn nodes_follow_a_coordinator_key_rotation(h: Harness) {
    let dir = tempfile::tempdir().unwrap();
    let file = TransportKeyFile::from(dir.path().join("coordinator.key"));
    file.create(&StaticKeypair::from_secret(&[0x42; 32]))
        .unwrap();
    let old = file.load().unwrap().coordinator_key();
    let control = Control::start(&h, &file, "127.0.0.1:0".parse().unwrap()).await;
    let addr = control.addr;

    // One node stays online through the rotation, the other is offline the
    // whole time.
    let (online, mut events, online_credentials, online_keypair) =
        register(&h, addr, old, "online").await;
    let (offline, _offline_events, offline_credentials, offline_keypair) =
        register(&h, addr, old, "offline").await;
    offline.shutdown().await;

    // A rotation starts: the replica picks the next key up within a
    // heartbeat and tells the connected node, which accepts it from now on.
    let next = StaticKeypair::generate().unwrap();
    file.next().create(&next).unwrap();
    let new = next.coordinator_key();
    let announced = until(&mut events, |event| match event {
        Event::NextCoordinatorKey(key) => Some(*key),
        _ => None,
    })
    .await;
    assert_eq!(announced, new);

    // It ends: the next key replaces the old one and the replica restarts
    // with it at the same address.
    assert_eq!(file.promote_next().unwrap().coordinator_key(), new);
    assert!(file.next().load_if_present().unwrap().is_none());
    control.stop().await;
    let control = Control::start(&h, &file, addr).await;

    // The online node reconnects, sees the new key and adopts it before it
    // is identified again.
    let changed = until(&mut events, |event| match event {
        Event::CoordinatorKeyChanged(key) => Some(*key),
        _ => None,
    })
    .await;
    assert_eq!(changed, new);
    until(&mut events, |event| {
        matches!(event, Event::Connected { .. }).then_some(())
    })
    .await;
    online.shutdown().await;

    // Restarted with what it persisted (the new key pinned), it connects.
    let (resumed, mut resumed_events) = Session::start(
        session_config(addr, new, online_keypair),
        online_credentials,
        None,
    );
    until(&mut resumed_events, |event| {
        matches!(event, Event::Connected { .. }).then_some(())
    })
    .await;
    resumed.shutdown().await;

    // The node that never heard of the new key is refused: it must join
    // again (docs/ops/key-rotation.md).
    let (stale, mut stale_events) = Session::start(
        session_config(addr, old, offline_keypair),
        offline_credentials,
        None,
    );
    let stop = tokio::time::timeout(PATIENCE, async {
        loop {
            if let Event::Stopped(reason) = stale_events.recv().await.expect("the session ended") {
                return reason;
            }
        }
    })
    .await
    .unwrap();
    assert!(matches!(stop, Stop::CoordinatorKeyMismatch), "{stop}");
    drop(stale);
    control.stop().await;
}
