//! Suspending people: their devices leave the network on every replica and
//! come back as they were, and nothing they hold gives access meanwhile.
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

use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::model::{InviteApproval, UserName};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::{Admission, Coordinator, Error, NewInvite, NewInviteTarget};
use acequia_core::control::admin::{AdminCall, AdminError, AdminReply, Change, Role};
use acequia_core::control::{InviteRejection, RedeemInvite};
use acequia_core::{CoordinatorKey, DeviceId, DeviceName, Netmap, StaticKeypair, UserId};
use acequia_session::dormant::{self, Standing};
use acequia_session::{AdminCallError, Credentials, Event, Session, SessionConfig};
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
    a_suspended_person_leaves_every_replica_and_returns_as_they_were,
    nothing_they_hold_gives_access,
    the_last_active_owner_is_never_suspended,
    administrators_suspend_within_their_reach,
);

const PATIENCE: Duration = Duration::from_secs(20);

struct Control {
    addr: std::net::SocketAddr,
    key: CoordinatorKey,
    _stop: oneshot::Sender<()>,
}

async fn serve(coordinator: Arc<Coordinator<ManualClock>>) -> Control {
    let key = StaticKeypair::from_secret(&[0x42; 32]);
    let server = Server::bind(
        coordinator,
        &key,
        ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            session_timeout: Duration::from_secs(2),
            revision_poll: Duration::from_millis(50),
            sweep_interval: Duration::from_millis(100),
            linger: Duration::from_millis(300),
            replica_heartbeat: Duration::from_millis(100),
            relay: Some(0),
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
    Control {
        addr,
        key: key.coordinator_key(),
        _stop: stop,
    }
}

impl Control {
    fn config(&self, keypair: StaticKeypair) -> SessionConfig {
        SessionConfig {
            keepalive: Duration::from_millis(300),
            timeout: Duration::from_secs(5),
            backoff_initial: Duration::from_millis(50),
            backoff_max: Duration::from_millis(200),
            ..SessionConfig::new(self.addr, self.key, keypair)
        }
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

/// The next netmap `done` accepts.
async fn netmap(events: &mut mpsc::Receiver<Event>, done: impl Fn(&Netmap) -> bool) -> Arc<Netmap> {
    until(events, |event| match event {
        Event::Netmap { netmap, .. } if done(&netmap) => Some(netmap),
        _ => None,
    })
    .await
}

/// Waits to hear whether the device's person is suspended.
async fn suspension(events: &mut mpsc::Receiver<Event>, suspended: bool) {
    until(events, |event| match event {
        Event::Suspension(state) => (state.suspended == suspended).then_some(()),
        Event::Disconnected(reason) => panic!("the session dropped: {reason}"),
        _ => None,
    })
    .await;
}

/// A connected device.
struct Node {
    device: DeviceId,
    keypair: StaticKeypair,
    session: Session,
    events: mpsc::Receiver<Event>,
    credentials: Credentials,
}

impl Node {
    async fn join(h: &Harness, control: &Control, name: &str, user: UserId) -> Self {
        let (_, code) = h
            .admin
            .create_invite(invite(NewInviteTarget::User(user)))
            .await
            .unwrap();
        let keypair = StaticKeypair::generate().unwrap();
        let (session, mut events) = Session::start(
            control.config(keypair.clone()),
            Credentials::Invite {
                code,
                name: DeviceName::try_from(name).unwrap(),
                org_key: None,
            },
            None,
        );
        let device = until(&mut events, |event| match event {
            Event::Registered(registration) => Some(registration.record.id()),
            _ => None,
        })
        .await;
        netmap(&mut events, |_| true).await;
        Self {
            device,
            keypair,
            session,
            events,
            credentials: Credentials::Device {
                device,
                org_key: h.admin.org_key(),
            },
        }
    }

    async fn call(&self, call: AdminCall) -> Result<AdminReply, AdminError> {
        match self.session.admin(call).await {
            Ok(reply) => Ok(reply),
            Err(AdminCallError::Refused(error)) => Err(error),
            Err(other) => panic!("admin call failed: {other}"),
        }
    }
}

fn invite(target: NewInviteTarget) -> NewInvite {
    NewInvite {
        target,
        max_uses: Some(1),
        ttl: Duration::from_hours(1),
        groups: Vec::new(),
        approval: InviteApproval::None,
    }
}

async fn person(h: &Harness, name: &str, role: Option<Role>) -> UserId {
    let user = h
        .admin
        .create_user(UserName::try_from(name).unwrap(), false, None)
        .await
        .unwrap()
        .id;
    if let Some(role) = role {
        set_role(h, user, role, true).await.unwrap();
    }
    user
}

async fn set_role(h: &Harness, user: UserId, role: Role, member: bool) -> Result<(), AdminError> {
    h.admin
        .apply_as_operator(Change::RoleSet { user, role, member })
        .await
        .map(drop)
}

async fn a_suspended_person_leaves_every_replica_and_returns_as_they_were(h: Harness) {
    // The laptop and the server hold their sessions on different replicas.
    let first = serve(Arc::new(h.replica().await)).await;
    let second = serve(Arc::new(h.replica().await)).await;
    h.admin
        .set_policy("permit(principal, action, resource);")
        .await
        .unwrap();
    let ana = person(&h, "ana", None).await;
    let bruno = person(&h, "bruno", None).await;
    let group = h
        .admin
        .create_group("eng".try_into().unwrap(), std::collections::BTreeSet::new())
        .await
        .unwrap();
    h.admin.add_user_to_group(ana, group.id).await.unwrap();
    let mut server = Node::join(&h, &second, "server", bruno).await;
    let mut laptop = Node::join(&h, &first, "laptop", ana).await;
    let before = netmap(&mut server.events, |map| {
        map.peers.contains_key(&laptop.device)
    })
    .await;

    assert!(h.admin.suspend_user(ana).await.unwrap());
    assert!(!h.admin.suspend_user(ana).await.unwrap(), "already");
    suspension(&mut laptop.events, true).await;
    netmap(&mut laptop.events, |map| map.peers.is_empty()).await;
    netmap(&mut server.events, |map| {
        !map.peers.contains_key(&laptop.device)
    })
    .await;
    assert!(matches!(
        h.admin.netmap(laptop.device).await,
        Err(Error::UserSuspended(user)) if user == ana
    ));
    assert_eq!(
        laptop.call(AdminCall::WhoAmI).await.unwrap_err(),
        AdminError::Forbidden
    );

    // A restart, on the other replica, finds the same.
    laptop.session.shutdown().await;
    let config = second.config(laptop.keypair.clone());
    let checked = dormant::check(&config, laptop.device, h.admin.org_key())
        .await
        .unwrap();
    assert_eq!(checked.standing, Standing::Suspended);
    let (_session, mut events) = Session::start(config, laptop.credentials.clone(), None);
    suspension(&mut events, true).await;

    assert!(h.admin.reactivate_user(ana).await.unwrap());
    assert!(!h.admin.reactivate_user(ana).await.unwrap(), "already");
    suspension(&mut events, false).await;
    netmap(&mut events, |map| map.peers.contains_key(&server.device)).await;
    let after = netmap(&mut server.events, |map| {
        map.peers.contains_key(&laptop.device)
    })
    .await;
    let (was, is) = (&before.peers[&laptop.device], &after.peers[&laptop.device]);
    assert_eq!(was.record, is.record);
    assert_eq!((was.owner, &was.groups), (is.owner, &is.groups));
    let actions: Vec<String> = h
        .admin
        .audit_log(10)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, _, action, _)| action)
        .filter(|action| action.starts_with("user."))
        .collect();
    assert_eq!(
        actions
            .iter()
            .filter(|action| *action == "user.suspend" || *action == "user.reactivate")
            .count(),
        2,
        "{actions:?}"
    );
}

async fn nothing_they_hold_gives_access(h: Harness) {
    let ana = person(&h, "ana", None).await;
    let device = h.device("laptop", "ana").await;
    let (_, code) = h
        .admin
        .create_invite(invite(NewInviteTarget::User(ana)))
        .await
        .unwrap();
    h.admin.suspend_user(ana).await.unwrap();
    assert_eq!(
        h.admin.admission(device.id).await.unwrap(),
        Admission::Suspended
    );
    let redeem = |key| RedeemInvite {
        code: code.clone(),
        name: DeviceName::try_from("second").unwrap(),
        public_key: key,
        outbound_budget: 0,
    };
    assert!(matches!(
        h.admin.redeem(&redeem(h.fresh_key())).await,
        Err(Error::InviteRejected(InviteRejection::Revoked))
    ));
    // The same invitation works once they are back.
    h.admin.reactivate_user(ana).await.unwrap();
    h.admin.redeem(&redeem(h.fresh_key())).await.unwrap();
    assert_eq!(
        h.admin.admission(device.id).await.unwrap(),
        Admission::Admitted
    );
}

async fn the_last_active_owner_is_never_suspended(h: Harness) {
    let olga = person(&h, "olga", Some(Role::Owner)).await;
    let otto = person(&h, "otto", Some(Role::Owner)).await;
    h.admin.suspend_user(olga).await.unwrap();
    assert!(matches!(
        h.admin.suspend_user(otto).await,
        Err(Error::LastOwner)
    ));
    // Nor do they lose the role while the other owner has no access.
    assert!(set_role(&h, otto, Role::Owner, false).await.is_err());
    h.admin.reactivate_user(olga).await.unwrap();
    h.admin.suspend_user(otto).await.unwrap();
    assert!(set_role(&h, olga, Role::Owner, false).await.is_err());
}

async fn administrators_suspend_within_their_reach(h: Harness) {
    let olga = person(&h, "olga", Some(Role::Owner)).await;
    let pepa = person(&h, "pepa", Some(Role::PeopleAdmin)).await;
    let ana = person(&h, "ana", None).await;
    let owner = h.device("olga-laptop", "olga").await.id;
    let people = h.device("pepa-laptop", "pepa").await.id;
    let call = async |device, call| h.admin.admin(device, call, &|_| false).await.result;

    call(people, AdminCall::UserSuspend { user: ana })
        .await
        .unwrap();
    let AdminReply::SuspendedUsers(list) = call(people, AdminCall::SuspendedUsers { cursor: None })
        .await
        .unwrap()
    else {
        panic!("unexpected reply")
    };
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].user, list[0].by_directory), (ana, false));
    // Neither a role holder, nor themselves.
    for (device, user) in [(people, olga), (people, pepa), (owner, olga)] {
        assert_eq!(
            call(device, AdminCall::UserSuspend { user }).await,
            Err(AdminError::Forbidden)
        );
    }
    // A suspended administrator administers nothing, and an owner undoes it.
    call(owner, AdminCall::UserSuspend { user: pepa })
        .await
        .unwrap();
    assert_eq!(
        call(people, AdminCall::UserReactivate { user: ana }).await,
        Err(AdminError::Forbidden)
    );
    for user in [ana, pepa] {
        call(owner, AdminCall::UserReactivate { user })
            .await
            .unwrap();
    }
    call(people, AdminCall::SuspendedUsers { cursor: None })
        .await
        .unwrap();
}
