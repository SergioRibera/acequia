//! Saved networks a device does not use right now, over zudp: the short
//! check of a device waiting for approval and a device leaving its
//! organization by itself (`ClientMessage::Leave`). Every test runs on
//! SQLite and on Postgres when `ACEQUIA_TEST_POSTGRES` names a server
//! (`just test-postgres`).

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

use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::model::InviteApproval;
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::control::AuthRejection;
use acequia_core::{DeviceName, OrgSigningKey, StaticKeypair};
use acequia_session::dormant::{self, Standing};
use acequia_session::enroll::AskError;
use acequia_session::{Credentials, Event, Session, SessionConfig, Stop};
use support::{Db, Harness, ManualClock};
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

on_every_backend!(
    a_waiting_device_is_checked_without_a_session,
    a_device_leaves_by_itself,
);

const PATIENCE: Duration = Duration::from_secs(10);

async fn control(
    coordinator: Arc<Coordinator<ManualClock>>,
) -> (
    std::net::SocketAddr,
    acequia_core::CoordinatorKey,
    oneshot::Sender<()>,
) {
    let key = StaticKeypair::from_secret(&[0x42; 32]);
    let server = Server::bind(
        coordinator,
        &key,
        ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            session_timeout: Duration::from_secs(2),
            revision_poll: Duration::from_millis(50),
            linger: Duration::from_millis(300),
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(async move {
        server
            .run(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    (addr, key.coordinator_key(), stop)
}

fn session_config(
    addr: std::net::SocketAddr,
    key: acequia_core::CoordinatorKey,
    keypair: StaticKeypair,
) -> SessionConfig {
    SessionConfig {
        keepalive: Duration::from_millis(500),
        timeout: Duration::from_secs(5),
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        ..SessionConfig::new(addr, key, keypair)
    }
}

async fn until<T>(
    events: &mut mpsc::Receiver<Event>,
    mut pick: impl FnMut(Event) -> Option<T>,
) -> T {
    tokio::time::timeout(PATIENCE, async {
        loop {
            let event = events.recv().await.expect("the session ended");
            if let Some(found) = pick(event) {
                return found;
            }
        }
    })
    .await
    .expect("timed out waiting for a session event")
}

/// Registers a device over zudp with an invite of `approval`, closes its
/// session and returns its id and key.
async fn register(
    h: &Harness,
    addr: std::net::SocketAddr,
    coordinator_key: acequia_core::CoordinatorKey,
    name: &str,
    approval: InviteApproval,
) -> (acequia_core::DeviceId, StaticKeypair) {
    let (_, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval,
        })
        .await
        .unwrap();
    let keypair = StaticKeypair::generate().unwrap();
    let (session, mut events) = Session::start(
        session_config(addr, coordinator_key, keypair.clone()),
        Credentials::Invite {
            code,
            name: DeviceName::try_from(name).unwrap(),
            org_key: Some(h.admin.org_key()),
        },
        None,
    );
    let registration = until(&mut events, |event| match event {
        Event::Registered(registration) => Some(registration),
        _ => None,
    })
    .await;
    session.shutdown().await;
    (registration.record.id(), keypair)
}

async fn a_waiting_device_is_checked_without_a_session(h: Harness) {
    let coordinator = Arc::new(h.replica().await);
    let (addr, coordinator_key, _stop) = control(Arc::clone(&coordinator)).await;
    let (device, keypair) = register(
        &h,
        addr,
        coordinator_key,
        "waiting",
        InviteApproval::Required,
    )
    .await;
    let config = session_config(addr, coordinator_key, keypair);
    let org_key = h.admin.org_key();
    assert_eq!(
        dormant::check(&config, device, org_key)
            .await
            .unwrap()
            .standing,
        Standing::Pending
    );
    coordinator.approve_device(device).await.unwrap();
    assert_eq!(
        dormant::check(&config, device, org_key)
            .await
            .unwrap()
            .standing,
        Standing::Admitted
    );
    // Another organization's key is refused before anything is sent.
    let foreign = OrgSigningKey::from_secret(&[9; 32]).public_key();
    assert!(matches!(
        dormant::check(&config, device, foreign).await,
        Err(AskError::OrgKeyMismatch { .. })
    ));
    // A rejected device reads as refused.
    let (rejected, keypair) = register(
        &h,
        addr,
        coordinator_key,
        "rejected",
        InviteApproval::Required,
    )
    .await;
    coordinator.reject_device(rejected).await.unwrap();
    let config = session_config(addr, coordinator_key, keypair);
    assert_eq!(
        dormant::check(&config, rejected, org_key)
            .await
            .unwrap()
            .standing,
        Standing::Refused(AuthRejection::NotApproved)
    );
}

async fn a_device_leaves_by_itself(h: Harness) {
    let coordinator = Arc::new(h.replica().await);
    let (addr, coordinator_key, _stop) = control(Arc::clone(&coordinator)).await;
    let (device, keypair) =
        register(&h, addr, coordinator_key, "leaving", InviteApproval::None).await;
    let config = session_config(addr, coordinator_key, keypair.clone());
    let org_key = h.admin.org_key();
    dormant::leave(&config, device, org_key).await.unwrap();
    let left = h.admin.device(&device.to_string()).await.unwrap();
    assert!(left.revoked_at.is_some(), "the device is revoked");
    let audit = h.admin.audit_log(10).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|(_, actor, action, subject)| *actor == left.owner
                && action == "device.leave"
                && *subject == device.to_string()),
        "leaving is audited with the owner as actor: {audit:?}"
    );
    // It can no longer come back; leaving again is a no-op.
    assert_eq!(
        dormant::check(&config, device, org_key)
            .await
            .unwrap()
            .standing,
        Standing::Refused(AuthRejection::Revoked)
    );
    dormant::leave(&config, device, org_key).await.unwrap();
    let (_session, mut events) =
        Session::start(config, Credentials::Device { device, org_key }, None);
    let stop = until(&mut events, |event| match event {
        Event::Stopped(stop) => Some(stop),
        _ => None,
    })
    .await;
    assert!(matches!(stop, Stop::Rejected(AuthRejection::Revoked)));

    // A waiting device may leave too.
    let (waiting, keypair) = register(
        &h,
        addr,
        coordinator_key,
        "never-approved",
        InviteApproval::Required,
    )
    .await;
    let config = session_config(addr, coordinator_key, keypair);
    dormant::leave(&config, waiting, org_key).await.unwrap();
    assert!(
        h.admin
            .device(&waiting.to_string())
            .await
            .unwrap()
            .revoked_at
            .is_some()
    );
}
