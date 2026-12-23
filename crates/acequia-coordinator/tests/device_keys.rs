//! Devices replace their keys without losing their session, whatever step
//! is lost, and prove their person again when the organization asks for it.
//! Every test runs on SQLite and on Postgres when `ACEQUIA_TEST_POSTGRES`
//! names a server (`just test-postgres`).

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]
#![expect(clippy::too_many_lines, reason = "each scenario reads top to bottom")]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::model::{Clock as _, ExternalIdentity, InviteApproval, UserName};
use acequia_coordinator::oidc::Oidc;
use acequia_coordinator::oidc::testing::{FakeIssuer, browse};
use acequia_coordinator::server::{Server, ServerConfig, ServerStats};
use acequia_coordinator::web::WebServer;
use acequia_coordinator::{
    Coordinator, Enrollment, Error, KeyRotation, NewInvite, NewInviteTarget,
};
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, Change, Member, ReauthenticationSpec, ReauthenticationView,
    Role, WithoutProvider,
};
use acequia_core::control::{
    AppState, AuthRejection, AuthResult, LoginCall, LoginCode, LoginProof, LoginRedirect,
    LoginRejection, LoginReply, LoginStart, PkceChallenge, PkceVerifier, ProviderId,
};
use acequia_core::{CoordinatorKey, DeviceId, DeviceName, Netmap, StaticKeypair, UserId};
use acequia_session::dormant::{self, Standing};
use acequia_session::{
    AdminCallError, Credentials, Event, Held, LoginCallError, Session, SessionConfig, Stop,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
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
    a_key_is_replaced_only_once_the_new_one_authenticates,
    a_session_moves_to_its_new_key,
    a_lost_step_never_leaves_a_device_without_a_key,
    old_keys_are_asked_to_be_replaced,
    a_restored_database_finds_the_key_it_knows,
    an_expired_device_returns_when_its_person_signs_in,
    guests_and_servers_expire_only_when_asked_to,
    owners_are_never_all_locked_out,
    only_owners_change_the_setting,
);

const PATIENCE: Duration = Duration::from_secs(20);
const DAY: i64 = 86_400;
/// Where the fake app's callback listens; never fetched.
const APP: &str = "http://127.0.0.1:5555/callback";

struct Control {
    addr: std::net::SocketAddr,
    key: CoordinatorKey,
    stats: Arc<ServerStats>,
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
    let stats = server.stats();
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
        stats,
        _stop: stop,
    }
}

impl Control {
    /// Waits until the server has ended every session.
    async fn idle(&self) {
        tokio::time::timeout(PATIENCE, async {
            while self.stats.sessions() != 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the server keeps a session");
    }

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

/// A connected device.
struct Node {
    device: DeviceId,
    keypair: StaticKeypair,
    session: Session,
    events: mpsc::Receiver<Event>,
    credentials: Credentials,
}

impl Node {
    /// Registers a device named `name` for `target`.
    async fn join(h: &Harness, control: &Control, name: &str, target: NewInviteTarget) -> Self {
        let (_, code) = h
            .admin
            .create_invite(NewInvite {
                target,
                max_uses: Some(1),
                ttl: Duration::from_hours(1),
                groups: Vec::new(),
                approval: InviteApproval::None,
            })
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

    async fn submit(&self, change: Change) -> Result<AdminReply, AdminError> {
        let base_version = self.session.who_am_i().await.unwrap().policy_version;
        self.call(AdminCall::Submit {
            change,
            base_version,
            note: String::new(),
        })
        .await
    }

    async fn view(&self) -> ReauthenticationView {
        match self.call(AdminCall::Reauthentication).await.unwrap() {
            AdminReply::Reauthentication(view) => *view,
            other => panic!("unexpected reply {other:?}"),
        }
    }
}

fn accepted(result: &AuthResult) -> bool {
    matches!(result, AuthResult::Accepted { .. })
}

fn refused(result: &AuthResult) -> bool {
    matches!(result, AuthResult::Rejected(AuthRejection::KeyMismatch))
}

async fn a_key_is_replaced_only_once_the_new_one_authenticates(h: Harness) {
    let device = h.device("laptop", "ana").await;
    let other = h.device("phone", "ana").await;
    let (old, new) = (device.public_key, h.fresh_key());
    let replica = h.replica().await;

    // Another device's key, or one announced over a session of a key that
    // is not the device's, is not taken.
    assert!(
        !h.admin
            .announce_next_key(device.id, &old, &other.public_key)
            .await
            .unwrap()
    );
    assert!(
        !h.admin
            .announce_next_key(device.id, &new, &h.fresh_key())
            .await
            .unwrap()
    );
    assert!(refused(
        &h.admin.authenticate(device.id, &new).await.unwrap()
    ));

    // Announced: nothing changed for anyone yet, and nobody else may take it.
    let revision = h.admin.org().await.unwrap().revision;
    assert!(
        h.admin
            .announce_next_key(device.id, &old, &new)
            .await
            .unwrap()
    );
    assert!(
        h.admin
            .announce_next_key(device.id, &old, &new)
            .await
            .unwrap()
    );
    assert!(
        !h.admin
            .announce_next_key(other.id, &other.public_key, &new)
            .await
            .unwrap()
    );
    assert_eq!(h.admin.org().await.unwrap().revision, revision);
    assert!(accepted(
        &h.admin.authenticate(device.id, &old).await.unwrap()
    ));

    // The other replica sees it, and the first session with it settles it.
    let result = replica.authenticate(device.id, &new).await.unwrap();
    let AuthResult::Accepted { record, .. } = &result else {
        panic!("the announced key was refused: {result:?}");
    };
    assert_eq!(record.verify(&h.trusted()).unwrap().public_key, new);
    assert!(refused(
        &h.admin.authenticate(device.id, &old).await.unwrap()
    ));
    assert!(accepted(
        &h.admin.authenticate(device.id, &new).await.unwrap()
    ));
    assert!(h.admin.org().await.unwrap().revision > revision);
    // Peers hear of it in their netmap.
    let after = h.admin.device("laptop").await.unwrap();
    assert_eq!((after.id, after.public_key), (device.id, new));
    let log = h.admin.audit_log(5).await.unwrap();
    assert!(
        log.iter()
            .any(|(_, _, action, _)| action == "device.rotate-key")
    );
    // The old key is free, for whoever wants it.
    assert!(
        h.admin
            .announce_next_key(other.id, &other.public_key, &old)
            .await
            .unwrap()
    );
}

async fn a_session_moves_to_its_new_key(h: Harness) {
    let coordinator = Arc::new(h.replica().await);
    let control = serve(Arc::clone(&coordinator)).await;
    h.admin
        .set_policy("permit(principal, action, resource);")
        .await
        .unwrap();
    let mut laptop = Node::join(&h, &control, "laptop", NewInviteTarget::RandomPlaceholder).await;
    let mut server = Node::join(&h, &control, "server", NewInviteTarget::RandomPlaceholder).await;
    let endpoint: std::net::SocketAddr = "192.0.2.7:41641".parse().unwrap();
    laptop
        .session
        .report_endpoints(vec![endpoint])
        .await
        .unwrap();
    until(&mut server.events, |event| match event {
        Event::PeerEndpoints(told) if told.peer == laptop.device => Some(()),
        _ => None,
    })
    .await;

    h.admin.rotate_device_key(laptop.device).await.unwrap();
    until(&mut laptop.events, |event| match event {
        Event::KeyRotationDue { overlap } => Some(overlap),
        _ => None,
    })
    .await;
    let next = StaticKeypair::generate().unwrap();
    laptop.session.rotate_key(next.clone()).await.unwrap();
    // The session moves without ending: the new key, then connected again.
    let mut moved = None;
    until(&mut laptop.events, |event| match event {
        Event::DeviceKeyChanged(key) => {
            moved = Some(key);
            None
        }
        Event::Connected { record, .. } => {
            assert_eq!(moved, Some(next.device_key()));
            Some(record)
        }
        Event::Disconnected(reason) => panic!("the session dropped: {reason}"),
        _ => None,
    })
    .await;
    // The server gets the new key and never saw the laptop leave.
    let mut left = false;
    until(&mut server.events, |event| match event {
        Event::PeerEndpoints(told) if told.peer == laptop.device => {
            left |= told.endpoints.is_empty();
            None
        }
        Event::Netmap { netmap, .. } => netmap
            .peers
            .get(&laptop.device)
            .is_some_and(|peer| {
                peer.record.verify(&h.trusted()).unwrap().public_key == next.device_key()
            })
            .then_some(()),
        _ => None,
    })
    .await;
    assert!(!left, "the laptop looked offline while it moved");
    assert!(laptop.session.who_am_i().await.is_ok());

    // The old key is nobody's now.
    let (_old, mut events) = Session::start(
        control.config(laptop.keypair.clone()),
        laptop.credentials.clone(),
        None,
    );
    let reason = until(&mut events, |event| match event {
        Event::Stopped(reason) => Some(reason),
        _ => None,
    })
    .await;
    assert!(matches!(reason, Stop::Rejected(AuthRejection::KeyMismatch)));
}

/// The key change a session reports before it is connected.
async fn settle(events: &mut mpsc::Receiver<Event>) -> Option<acequia_core::DevicePublicKey> {
    let mut changed = None;
    until(events, |event| match event {
        Event::DeviceKeyChanged(key) => {
            changed = Some(key);
            None
        }
        Event::Connected { .. } => Some(()),
        Event::Stopped(reason) => panic!("the device was stopped: {reason}"),
        _ => None,
    })
    .await;
    changed
}

async fn a_lost_step_never_leaves_a_device_without_a_key(h: Harness) {
    let coordinator = Arc::new(h.replica().await);
    let control = serve(Arc::clone(&coordinator)).await;
    let node = Node::join(&h, &control, "laptop", NewInviteTarget::RandomPlaceholder).await;
    let (device, old, credentials) = (node.device, node.keypair.clone(), node.credentials.clone());
    node.session.shutdown().await;
    let next = StaticKeypair::generate().unwrap();
    let start = |keypair: &StaticKeypair,
                 next: Option<&StaticKeypair>,
                 previous: Option<&StaticKeypair>| {
        Session::resume(
            SessionConfig {
                next_keypair: next.cloned(),
                previous_keypair: previous.cloned(),
                ..control.config(keypair.clone())
            },
            credentials.clone(),
            Held::default(),
        )
    };

    // Stopped after storing the next key, before announcing it: the
    // current key goes on.
    let (session, mut events) = start(&old, Some(&next), None);
    assert_eq!(settle(&mut events).await, None);
    session.shutdown().await;

    // Stopped after announcing it, whether or not the answer came: the
    // next session settles it.
    assert!(
        h.admin
            .announce_next_key(device, &old.device_key(), &next.device_key())
            .await
            .unwrap()
    );
    let (session, mut events) = start(&old, Some(&next), None);
    assert_eq!(settle(&mut events).await, Some(next.device_key()));
    session.shutdown().await;

    // Stopped before storing that the coordinator took it: found again.
    let (session, mut events) = start(&old, Some(&next), None);
    assert_eq!(settle(&mut events).await, Some(next.device_key()));
    session.shutdown().await;

    // Stopped between keeping the old key and dropping the next one.
    let (session, mut events) = start(&next, None, Some(&old));
    assert_eq!(settle(&mut events).await, None);
    session.shutdown().await;

    // A short session without a running one finds out the same way.
    let config = SessionConfig {
        next_keypair: Some(next.clone()),
        ..control.config(old.clone())
    };
    let checked = dormant::check(&config, device, h.admin.org_key())
        .await
        .unwrap();
    assert_eq!(checked.standing, Standing::Admitted);
    assert_eq!(checked.key, next.device_key());
}

async fn old_keys_are_asked_to_be_replaced(h: Harness) {
    let coordinator = Arc::new(h.replica().await.with_key_rotation(KeyRotation {
        every: Some(Duration::from_hours(30 * 24)),
        ..KeyRotation::default()
    }));
    let control = serve(Arc::clone(&coordinator)).await;
    let node = Node::join(&h, &control, "laptop", NewInviteTarget::RandomPlaceholder).await;
    assert!(!coordinator.upkeep(node.device).await.unwrap().rotate);
    node.session.shutdown().await;
    // Still setting up, that session would find the key old once the clock
    // moves and take the server's one request a second.
    control.idle().await;
    // Weeks without a session: the device comes back with its old key and
    // only then replaces it.
    h.clock.advance(90 * DAY);
    assert!(coordinator.upkeep(node.device).await.unwrap().rotate);
    let (session, mut events) = Session::start(
        control.config(node.keypair.clone()),
        node.credentials.clone(),
        None,
    );
    until(&mut events, |event| {
        matches!(event, Event::KeyRotationDue { .. }).then_some(())
    })
    .await;
    // A key another device has is refused, and the device told so.
    let other = h.device("phone", "ana").await;
    let taken = StaticKeypair::generate().unwrap();
    assert!(
        h.admin
            .announce_next_key(other.id, &other.public_key, &taken.device_key())
            .await
            .unwrap()
    );
    session.rotate_key(taken.clone()).await.unwrap();
    until(&mut events, |event| match event {
        Event::NextKeyRefused(key) => {
            assert_eq!(key, taken.device_key());
            Some(())
        }
        _ => None,
    })
    .await;
    let next = StaticKeypair::generate().unwrap();
    session.rotate_key(next.clone()).await.unwrap();
    until(&mut events, |event| match event {
        Event::DeviceKeyChanged(key) => {
            assert_eq!(key, next.device_key());
            Some(())
        }
        _ => None,
    })
    .await;
    assert!(!coordinator.upkeep(node.device).await.unwrap().rotate);
    // Turned off, only the operator's request counts.
    let manual = h.replica().await.with_key_rotation(KeyRotation {
        every: None,
        ..KeyRotation::default()
    });
    h.clock.advance(900 * DAY);
    assert!(!manual.upkeep(node.device).await.unwrap().rotate);
    manual.rotate_device_key(node.device).await.unwrap();
    assert!(manual.upkeep(node.device).await.unwrap().rotate_now);
}

async fn a_restored_database_finds_the_key_it_knows(h: Harness) {
    // What a backup from before the replacement looks like: the coordinator
    // has the old key and never heard of the new one.
    let coordinator = Arc::new(h.replica().await);
    let control = serve(Arc::clone(&coordinator)).await;
    let node = Node::join(&h, &control, "laptop", NewInviteTarget::RandomPlaceholder).await;
    node.session.shutdown().await;
    let newer = StaticKeypair::generate().unwrap();
    let (session, mut events) = Session::resume(
        SessionConfig {
            previous_keypair: Some(node.keypair.clone()),
            ..control.config(newer)
        },
        node.credentials.clone(),
        Held::default(),
    );
    until(&mut events, |event| match event {
        Event::DeviceKeyChanged(key) => {
            assert_eq!(key, node.keypair.device_key());
            Some(())
        }
        Event::Stopped(reason) => panic!("the device was stopped: {reason}"),
        _ => None,
    })
    .await;
    session.shutdown().await;
}

/// A replica people sign in to through a fake provider.
struct Sso {
    issuer: FakeIssuer,
    coordinator: Arc<Coordinator<ManualClock>>,
    _web: oneshot::Sender<()>,
}

impl Sso {
    async fn start(h: &Harness) -> Self {
        let clock = h.clock.clone();
        let issuer = FakeIssuer::start(move || clock.now().0).await;
        let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let origin = format!("http://{}", web.local_addr().unwrap());
        let oidc = Oidc::new(
            vec![issuer.provider("corp")],
            format!("{origin}/auth/callback"),
        )
        .unwrap();
        let coordinator = Arc::new(h.replica().await.with_enrollment(Enrollment {
            oidc: Some(Arc::new(oidc)),
            origin: Some(origin),
            ..Enrollment::default()
        }));
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(web.run(Arc::clone(&coordinator), async {
            let _ = stopped.await;
        }));
        Self {
            issuer,
            coordinator,
            _web: stop,
        }
    }

    /// A member bound to the provider's account `subject`.
    async fn member(&self, h: &Harness, name: &str, subject: &str) -> UserId {
        h.admin
            .create_user(
                UserName::try_from(name).unwrap(),
                false,
                Some(ExternalIdentity {
                    provider: self.issuer.issuer.clone(),
                    subject: subject.to_owned(),
                }),
            )
            .await
            .unwrap()
            .id
    }

    /// Signs in as `subject` over `session`.
    async fn sign_in(&self, session: &Session, subject: &str) -> Result<(), LoginRejection> {
        self.issuer.sign_in_as(subject, &json!({}));
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).unwrap();
        let verifier = URL_SAFE_NO_PAD.encode(bytes);
        let challenge = URL_SAFE_NO_PAD.encode(ring::digest::digest(
            &ring::digest::SHA256,
            verifier.as_bytes(),
        ));
        getrandom::fill(&mut bytes).unwrap();
        let start = LoginStart {
            provider: ProviderId::try_from("corp").unwrap(),
            redirect: LoginRedirect::try_from(APP).unwrap(),
            state: AppState::try_from(URL_SAFE_NO_PAD.encode(bytes)).unwrap(),
            challenge: PkceChallenge::try_from(challenge).unwrap(),
        };
        let LoginReply::Started(started) = session.login(LoginCall::Start(start)).await.unwrap()
        else {
            panic!("the login did not start");
        };
        let back = browse(&started.url, APP).await.unwrap();
        let code = url::Url::parse(&back)
            .unwrap()
            .query_pairs()
            .find(|(key, _)| key == "code")
            .map(|(_, value)| value.into_owned())
            .unwrap();
        match session
            .link_login(LoginProof {
                code: LoginCode::try_from(code).unwrap(),
                verifier: PkceVerifier::try_from(verifier).unwrap(),
            })
            .await
        {
            Ok(_) => Ok(()),
            Err(LoginCallError::Refused(reason)) => Err(reason),
            Err(other) => panic!("the login failed: {other}"),
        }
    }
}

fn every(days: u16) -> ReauthenticationSpec {
    ReauthenticationSpec {
        period_days: days,
        ..ReauthenticationSpec::default()
    }
}

/// An owner who signs in, so tests are about the other devices.
async fn owner(h: &Harness, sso: &Sso, control: &Control) -> Node {
    let user = sso.member(h, "olga", "olga-sub").await;
    h.admin
        .apply_as_operator(Change::RoleSet {
            user,
            role: Role::Owner,
            member: true,
        })
        .await
        .unwrap();
    Node::join(h, control, "olga", NewInviteTarget::User(user)).await
}

async fn an_expired_device_returns_when_its_person_signs_in(h: Harness) {
    let sso = Sso::start(&h).await;
    let control = serve(Arc::clone(&sso.coordinator)).await;
    h.admin
        .set_policy("permit(principal, action, resource);")
        .await
        .unwrap();
    let olga = owner(&h, &sso, &control).await;
    let ana = sso.member(&h, "ana", "ana-sub").await;
    let mut laptop = Node::join(&h, &control, "laptop", NewInviteTarget::User(ana)).await;
    let mut server = Node::join(&h, &control, "server", NewInviteTarget::RandomPlaceholder).await;
    let group = h
        .admin
        .create_group("eng".try_into().unwrap(), std::collections::BTreeSet::new())
        .await
        .unwrap();
    h.admin.add_user_to_group(ana, group.id).await.unwrap();
    netmap(&mut server.events, |map| {
        map.peers.contains_key(&laptop.device)
    })
    .await;

    // Turned on long after everyone registered: nobody expires before
    // having been told for the whole warning period.
    h.clock.advance(200 * DAY);
    olga.submit(Change::Reauthentication(every(30)))
        .await
        .unwrap();
    let told = until(&mut laptop.events, |event| match event {
        Event::Reauthentication(state) => Some(state),
        _ => None,
    })
    .await;
    assert!(!told.expired && told.sign_in);
    assert_eq!(told.due, Some(h.clock.now().0 + 7 * DAY));
    // The owner signs in at once, and is not asked again for a month.
    sso.sign_in(&olga.session, "olga-sub").await.unwrap();
    h.clock.advance(6 * DAY);
    assert_eq!(sso.coordinator.sweep_reauthentication().await.unwrap(), 0);

    h.clock.advance(DAY + 1);
    let state = until(&mut laptop.events, |event| match event {
        Event::Reauthentication(state) => Some(state),
        Event::Disconnected(reason) => panic!("the session dropped: {reason}"),
        _ => None,
    })
    .await;
    assert!(state.expired && state.sign_in);
    // Out of every netmap, its own emptied; still registered, still
    // connected.
    netmap(&mut laptop.events, |map| map.peers.is_empty()).await;
    netmap(&mut server.events, |map| {
        !map.peers.contains_key(&laptop.device)
    })
    .await;
    assert!(matches!(
        sso.coordinator.netmap(laptop.device).await,
        Err(Error::ReauthenticationRequired(_))
    ));
    assert_eq!(
        laptop.call(AdminCall::WhoAmI).await.unwrap_err(),
        AdminError::Forbidden
    );
    let view = olga.view().await;
    assert_eq!((view.expired, view.providers), (1, 1));
    assert_eq!(view.devices[0].name.as_str(), "laptop");

    // A restart finds it still expired, and so does a short session.
    laptop.session.shutdown().await;
    let config = control.config(laptop.keypair.clone());
    let checked = dormant::check(&config, laptop.device, h.admin.org_key())
        .await
        .unwrap();
    assert_eq!(checked.standing, Standing::Expired);
    let (session, mut events) = Session::start(config, laptop.credentials.clone(), None);
    until(&mut events, |event| {
        matches!(event, Event::Reauthentication(state) if state.expired).then_some(())
    })
    .await;

    // Somebody else's account does not bring it back; its person's does,
    // as it was.
    assert_eq!(
        sso.sign_in(&session, "mallory-sub").await,
        Err(LoginRejection::NoAccount)
    );
    sso.sign_in(&session, "ana-sub").await.unwrap();
    until(&mut events, |event| {
        matches!(event, Event::Reauthentication(state) if !state.expired).then_some(())
    })
    .await;
    netmap(&mut events, |map| map.peers.contains_key(&server.device)).await;
    let back = netmap(&mut server.events, |map| {
        map.peers.contains_key(&laptop.device)
    })
    .await;
    let peer = &back.peers[&laptop.device];
    assert_eq!(peer.owner, Some(ana));
    assert!(peer.groups.contains(&group.id));
    assert_eq!(h.admin.device("laptop").await.unwrap().id, laptop.device);
    let log = h.admin.audit_log(10).await.unwrap();
    assert!(
        log.iter()
            .any(|(_, actor, action, _)| *actor == ana && action == "device.prove")
    );
}

async fn guests_and_servers_expire_only_when_asked_to(h: Harness) {
    let sso = Sso::start(&h).await;
    let control = serve(Arc::clone(&sso.coordinator)).await;
    let olga = owner(&h, &sso, &control).await;
    let ana = sso.member(&h, "ana", "ana-sub").await;
    let guest = h.device("tablet", "visitor").await;
    let mut ids = Vec::new();
    for name in ["grouped", "nested", "named", "laptop"] {
        let device = Node::join(&h, &control, name, NewInviteTarget::User(ana)).await;
        ids.push(device.device);
        device.session.shutdown().await;
    }
    let servers = h
        .admin
        .create_group(
            "servers".try_into().unwrap(),
            std::collections::BTreeSet::new(),
        )
        .await
        .unwrap();
    let racks = h
        .admin
        .create_group(
            "racks".try_into().unwrap(),
            std::collections::BTreeSet::new(),
        )
        .await
        .unwrap();
    h.admin.nest_group(racks.id, servers.id).await.unwrap();
    for (group, device) in [(servers.id, ids[0]), (racks.id, ids[1])] {
        h.admin
            .apply_as_operator(Change::Membership {
                group,
                member: Member::Device(device),
                join: true,
            })
            .await
            .unwrap();
    }
    let spec = ReauthenticationSpec {
        exempt_groups: vec![servers.id],
        exempt_devices: vec![ids[2]],
        ..every(30)
    };
    olga.submit(Change::Reauthentication(spec.clone()))
        .await
        .unwrap();
    let expire = async || {
        h.clock.advance(31 * DAY);
        sso.coordinator.sweep_reauthentication().await.unwrap();
        h.clock.advance(8 * DAY);
        sso.coordinator.sweep_reauthentication().await.unwrap();
        let mut expired: Vec<String> = h
            .admin
            .devices()
            .await
            .unwrap()
            .into_iter()
            .filter(|device| device.expired)
            .map(|device| device.name.to_string())
            .collect();
        expired.sort();
        expired
    };
    // Without a provider nobody could be asked: exempt, like the servers.
    assert_eq!(expire().await, ["laptop"]);

    // Unless an admin takes care of them.
    let spec = ReauthenticationSpec {
        without_provider: WithoutProvider::AdminRenews,
        ..spec
    };
    sso.sign_in(&olga.session, "olga-sub").await.unwrap();
    olga.submit(Change::Reauthentication(spec)).await.unwrap();
    assert_eq!(expire().await, ["laptop", "tablet"]);
    sso.sign_in(&olga.session, "olga-sub").await.unwrap();
    let view = olga.view().await;
    let tablet = view
        .devices
        .iter()
        .find(|entry| entry.device == guest.id)
        .unwrap();
    assert!(!tablet.sign_in && tablet.expired);
    olga.call(AdminCall::DeviceRenew { device: guest.id })
        .await
        .unwrap();
    assert!(!h.admin.device("tablet").await.unwrap().expired);
    // Nobody vouches for their own device.
    assert_eq!(
        olga.call(AdminCall::DeviceRenew {
            device: olga.device
        })
        .await
        .unwrap_err(),
        AdminError::Forbidden
    );
    let log = h.admin.audit_log(5).await.unwrap();
    assert!(log.iter().any(|(_, _, action, _)| action == "device.renew"));

    // Turned off, everyone returns.
    olga.submit(Change::Reauthentication(ReauthenticationSpec::default()))
        .await
        .unwrap();
    sso.coordinator.sweep_reauthentication().await.unwrap();
    assert!(
        h.admin
            .devices()
            .await
            .unwrap()
            .iter()
            .all(|device| !device.expired)
    );
    assert_eq!(olga.view().await.devices.len(), 0);
}

async fn owners_are_never_all_locked_out(h: Harness) {
    let sso = Sso::start(&h).await;
    let mut devices = Vec::new();
    for (name, subject) in [("ana", "ana-sub"), ("bea", "bea-sub")] {
        let user = sso.member(&h, name, subject).await;
        h.admin
            .apply_as_operator(Change::RoleSet {
                user,
                role: Role::Owner,
                member: true,
            })
            .await
            .unwrap();
        devices.push(h.device(&format!("{name}-pc"), name).await.id);
        h.clock.advance(60);
    }
    h.admin.set_reauthentication(&every(30)).await.unwrap();
    let expired = async |device: usize| {
        h.admin
            .device(&devices[device].to_string())
            .await
            .unwrap()
            .expired
    };
    h.clock.advance(300 * DAY);
    for _ in 0..3 {
        sso.coordinator.sweep_reauthentication().await.unwrap();
        h.clock.advance(20 * DAY);
    }
    // The one registered last stays: somebody can still change the setting.
    assert!(expired(0).await && !expired(1).await);
    // It goes away: the other returns.
    h.admin.revoke_device(devices[1]).await.unwrap();
    sso.coordinator.sweep_reauthentication().await.unwrap();
    assert!(!expired(0).await);
    assert_eq!(sso.coordinator.sweep_reauthentication().await.unwrap(), 0);
    // And expires once another owner's device is there.
    h.device("cleo-pc", "bea").await;
    sso.coordinator.sweep_reauthentication().await.unwrap();
    assert!(expired(0).await);
    // The operator can always bring a device back.
    h.admin.renew_device(devices[0]).await.unwrap();
    assert!(!expired(0).await);
}

async fn only_owners_change_the_setting(h: Harness) {
    let sso = Sso::start(&h).await;
    let control = serve(Arc::clone(&sso.coordinator)).await;
    let olga = owner(&h, &sso, &control).await;
    let ana = sso.member(&h, "ana", "ana-sub").await;
    let people = Node::join(&h, &control, "laptop", NewInviteTarget::User(ana)).await;
    assert_eq!(
        people.call(AdminCall::Reauthentication).await.unwrap_err(),
        AdminError::Forbidden
    );
    h.admin
        .apply_as_operator(Change::RoleSet {
            user: ana,
            role: Role::PeopleAdmin,
            member: true,
        })
        .await
        .unwrap();
    assert_eq!(people.view().await.spec, ReauthenticationSpec::default());
    assert_eq!(
        people
            .submit(Change::Reauthentication(every(30)))
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    // Nor renew an owner's device.
    assert_eq!(
        people
            .call(AdminCall::DeviceRenew {
                device: olga.device
            })
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    for spec in [
        every(7),
        every(10_000),
        ReauthenticationSpec {
            warning_days: 0,
            ..every(30)
        },
        ReauthenticationSpec {
            exempt_devices: vec![olga.device; 2],
            ..every(30)
        },
    ] {
        assert!(matches!(
            olga.submit(Change::Reauthentication(spec)).await,
            Err(AdminError::Invalid(_))
        ));
    }
    // With a second owner it takes both of them.
    h.admin
        .apply_as_operator(Change::RoleSet {
            user: ana,
            role: Role::Owner,
            member: true,
        })
        .await
        .unwrap();
    let AdminReply::Submitted(acequia_core::control::admin::Submitted::Requested { id, .. }) = olga
        .submit(Change::Reauthentication(every(30)))
        .await
        .unwrap()
    else {
        panic!("the change was not a request");
    };
    assert!(!olga.view().await.spec.enabled());
    people
        .call(AdminCall::ApproveRevision { id, revision: 0 })
        .await
        .unwrap();
    assert_eq!(people.view().await.spec, every(30));
}
