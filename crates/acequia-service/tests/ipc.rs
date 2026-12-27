//! The daemon's IPC endpoint as an unprivileged local user sees it: a real
//! istmo `SystemEndpoint` in a private directory, the daemon not logged in
//! (no tunnel, no privileges needed).
#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::admin::AdminCall;
use acequia_core::control::{EnrollVia, LoginCode, LoginProof, PkceVerifier};
use acequia_core::{
    CoordinatorKey, DeviceName, InviteCode, InviteLink, OpenLink, OrgDomain, OrgSigningKey,
};
use acequia_ipc::NetworkLabel;
use acequia_ipc::{
    Client, ClientError, CoordinatorTarget, EnrollRequest, EnrollTarget, Event, IpcError, Join,
    JoinError, LockedAction, Login, LoginState, Membership, NetworkError, NetworkState,
    OperatorName, PreferencesUpdate, Reply, Request, Response, Topics, codec,
};
use acequia_service::Daemon;
use acequia_service::config::{Config, Paths};
use acequia_service::dataplane::LoopbackHub;
use acequia_service::ipc::Caller;
use acequia_service::logs::LogRing;
use acequia_service::state::{
    Identity, NetworkStore, Operator, Prefs, SavedNetwork, Standing, StateDir,
};
use istmo_plugins::UserId;

fn settings(root: &Path) -> acequia_service::config::Settings {
    let paths = Paths {
        config_dir: root.join("etc"),
        state_dir: root.join("state"),
        cache_dir: root.join("cache"),
    };
    let mut settings = Config::default().resolve(&paths).unwrap();
    let ipc = root.join("run");
    std::fs::create_dir_all(&ipc).unwrap();
    settings.ipc_directory = Some(ipc);
    settings
}

/// Saves one registered network, active, as a daemon that registered it
/// earlier left it; `operator` joined it.
fn seed_network(root: &Path, operator: Option<&Caller>) {
    let state = StateDir::from(settings(root).state_dir);
    state.create().unwrap();
    let store = NetworkStore::of(&state);
    let org_key = OrgSigningKey::from_secret(&[6; 32]).public_key();
    let org = org_key.org_id();
    store
        .network(org)
        .save_identity(&Identity {
            coordinator: "127.0.0.1:9".parse().unwrap(),
            coordinator_key: CoordinatorKey::from([5; 32]),
            device: acequia_core::DeviceId::random(org).unwrap(),
            org_key,
            domain: OrgDomain::try_from("acme.example").unwrap(),
            name: DeviceName::try_from("laptop").unwrap(),
        })
        .unwrap();
    store
        .save_index(&[SavedNetwork {
            id: org,
            label: NetworkLabel::try_from("Acme").unwrap(),
            org_name: None,
            added_at: 1,
            last_active_at: Some(1),
            standing: Standing::Ready,
            checked_at: None,
            account: None,
            revoked_at: None,
        }])
        .unwrap();
    store.set_active(Some(org)).unwrap();
    state
        .save_prefs(&Prefs {
            operator: operator.map(|caller| Operator::Joined(caller.account().clone())),
            ..Prefs::default()
        })
        .unwrap();
}

/// Adds a dormant saved network of the organization of `seed`.
fn add_saved(root: &Path, seed: u8, standing: Standing) -> acequia_core::OrgId {
    let state = StateDir::from(settings(root).state_dir);
    let store = NetworkStore::of(&state);
    let org_key = OrgSigningKey::from_secret(&[seed; 32]).public_key();
    let org = org_key.org_id();
    store
        .network(org)
        .save_identity(&Identity {
            coordinator: "127.0.0.1:9".parse().unwrap(),
            coordinator_key: CoordinatorKey::from([5; 32]),
            device: acequia_core::DeviceId::random(org).unwrap(),
            org_key,
            domain: OrgDomain::try_from(format!("org{seed}.example").as_str()).unwrap(),
            name: DeviceName::try_from("laptop").unwrap(),
        })
        .unwrap();
    store.network(org).device_key().load_or_create().unwrap();
    let mut index = store.index().unwrap();
    index.push(SavedNetwork {
        id: org,
        label: NetworkLabel::try_from(format!("Red {seed}")).unwrap(),
        org_name: None,
        added_at: u64::from(seed),
        last_active_at: None,
        standing,
        checked_at: None,
        account: None,
        revoked_at: None,
    });
    store.save_index(&index).unwrap();
    org
}

fn client(root: &Path) -> Client {
    Client::from(acequia_ipc::endpoint().with_directory(root.join("run")))
}

/// Runs a blocking IPC call off the runtime's threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

fn login_request() -> Request {
    let code = InviteCode::generate(acequia_core::LocalId::random().unwrap()).unwrap();
    Request::Login(Box::new(Login {
        activate: true,
        code,
        name: None,
        coordinator: None,
        org_key: None,
    }))
}

fn invite_link(endpoint: &str) -> InviteLink {
    InviteLink::new(
        InviteCode::generate(acequia_core::LocalId::random().unwrap()).unwrap(),
        None,
        OrgDomain::try_from("acme.example").unwrap(),
        OrgSigningKey::from_secret(&[6; 32]).public_key(),
        vec![endpoint.parse().unwrap()],
        CoordinatorKey::from([5; 32]),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn links_are_inspected_and_joined_by_anyone_while_nobody_holds_the_device() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let handler = daemon.handler();
    let call = |caller: Caller, request: Request| {
        let handler = handler.clone();
        blocking(move || {
            let bytes = codec::encode(&request).unwrap();
            codec::decode::<Response>(&handler.handle(&caller, &bytes), 1 << 20).unwrap()
        })
    };
    let anyone = Caller::new(&UserId::from_uid(4242), false);
    let admin = Caller::new(&UserId::from_uid(0), true);
    let link = invite_link("unresolvable.invalid:7447");

    // Inspecting reads only what the link carries and the registration.
    let reply = call(
        anyone.clone(),
        Request::InspectInvite(Box::new(link.clone())),
    )
    .await
    .unwrap();
    let Reply::Invite(preview) = reply else {
        panic!("{reply:?}")
    };
    assert_eq!(preview.domain, *link.domain());
    assert_eq!(preview.org, link.org_key().org_id());
    assert_eq!(preview.coordinator_key, link.coordinator_key());
    assert_eq!(preview.membership, Membership::None);

    // Nobody holds the device: an ordinary user gets as far as resolving
    // the link's coordinator, like an administrator.
    let join = Request::Join(Box::new(Join {
        activate: true,
        link: link.clone(),
        name: None,
    }));
    for caller in [anyone, admin] {
        let error = call(caller, join.clone()).await.unwrap_err();
        assert!(
            matches!(&error, IpcError::Failed(reason) if reason.contains("coordinator")),
            "{error:?}"
        );
    }
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_are_open_and_changes_need_the_operator() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let c = client(dir.path());

    // Everyone reads.
    let reply = blocking({
        let c = c.clone();
        move || c.request(&Request::Status)
    })
    .await
    .unwrap();
    let Reply::Status(status) = reply else {
        panic!("{reply:?}")
    };
    assert_eq!(status.login, LoginState::LoggedOut);
    assert!(!status.want_up);
    let reply = blocking({
        let c = c.clone();
        move || {
            c.request(&Request::Peers {
                offset: 0,
                limit: 10,
            })
        }
    })
    .await
    .unwrap();
    assert!(matches!(reply, Reply::Peers(page) if page.total == 0));

    // This test runs as an ordinary user with no operator set: changes are
    // refused before anything happens.
    if !UserId::current().unwrap().is_system() {
        for request in [
            Request::Up,
            Request::Logout,
            Request::SetOperator { user: None },
            Request::SetPreferences(PreferencesUpdate {
                accept_dns: Some(false),
                exit_node: None,
            }),
        ] {
            let error = blocking({
                let c = c.clone();
                move || c.request(&request)
            })
            .await
            .unwrap_err();
            assert!(
                matches!(error, ClientError::Service(IpcError::Denied)),
                "{error:?}"
            );
        }

        // Registering is open while nobody holds the device: a login
        // without a coordinator in the request or the configuration gets
        // past the gate and is refused with a reason.
        let error = blocking({
            let c = c.clone();
            move || c.request(&login_request())
        })
        .await
        .unwrap_err();
        assert!(
            matches!(&error, ClientError::Service(IpcError::Invalid(reason)) if reason.contains("coordinator")),
            "{error:?}"
        );

        // An administrator names this user the operator; then its changes
        // are accepted (and fail for their own reasons).
        let me = std::env::var("USER").unwrap();
        let handler = daemon.handler();
        let admin = Caller::new(&UserId::from_uid(0), true);
        let request = codec::encode(&Request::SetOperator {
            user: Some(OperatorName::try_from(me.as_str()).unwrap()),
        })
        .unwrap();
        let response = blocking(move || handler.handle(&admin, &request)).await;
        assert_eq!(
            codec::decode::<Response>(&response, 1 << 20).unwrap(),
            Ok(Reply::Done)
        );
        let error = blocking({
            let c = c.clone();
            move || c.request(&Request::Up)
        })
        .await
        .unwrap_err();
        assert!(
            matches!(error, ClientError::Service(IpcError::NotLoggedIn)),
            "{error:?}"
        );
        // A login without a coordinator in the request or the
        // configuration is refused with a reason.
        let error = blocking({
            let c = c.clone();
            move || c.request(&login_request())
        })
        .await
        .unwrap_err();
        assert!(
            matches!(&error, ClientError::Service(IpcError::Invalid(reason)) if reason.contains("coordinator")),
            "{error:?}"
        );
    }

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_metrics_are_a_local_read_for_anyone() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    // Any local user reads them; there are none while the tunnel is down.
    let anyone = Caller::new(&UserId::from_uid(65_001), false);
    assert_eq!(
        ask(&daemon, &anyone, Request::Metrics).await,
        Ok(Reply::Metrics(None))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diagnostics_are_redacted_unless_names_are_asked_for() {
    use acequia_ipc::diagnostics::DiagnosticsRequest;
    use acequia_ipc::diagnostics::crash::CrashDir;

    let dir = tempfile::tempdir().unwrap();
    seed_network(dir.path(), None);
    let settings = settings(dir.path());
    let crashes = CrashDir::new(
        settings.state_dir.join(acequia_service::CRASH_DIR),
        acequia_service::SERVICE_COMPONENT,
        "1.0.0",
    );
    crashes
        .write(&acequia_ipc::diagnostics::CrashReport {
            component: "acequia-service".to_owned(),
            version: "1.0.0".to_owned(),
            time: 1,
            thread: Some("main".to_owned()),
            location: Some("src/daemon.rs:1:1".to_owned()),
            message: "laptop lost 198.51.100.4:7447".to_owned(),
            backtrace: "   0: acequia_service::daemon".to_owned(),
        })
        .unwrap();
    let logs = Arc::new(LogRing::default());
    logs.push(
        "1 INFO acequia_tunnel::node: laptop.acme.example reached 203.0.113.9:7447".to_owned(),
    );
    logs.push(
        "2 WARN acequia_tunnel::node: redeeming aq-ABCDEFGH-12345678 via acequia://join?v=1"
            .to_owned(),
    );
    let daemon = Daemon::start(settings, LoopbackHub::default(), Arc::clone(&logs))
        .await
        .unwrap();
    let anyone = Caller::new(&UserId::from_uid(65_002), false);
    let request = |include_names| {
        Request::Diagnostics(DiagnosticsRequest {
            include_names,
            log_lines: 500,
        })
    };

    let Ok(Reply::Diagnostics(report)) = ask(&daemon, &anyone, request(false)).await else {
        panic!("no report");
    };
    assert!(!report.names_included);
    assert!(report.state.registered);
    assert_eq!(report.state.device, None);
    assert_eq!(report.state.domain, None);
    assert_eq!(report.build.component, "acequia-service");
    assert_eq!(report.crashes.len(), 1);
    assert_eq!(report.errors.len(), 1);
    let text = report.to_text();
    for leak in [
        "laptop",
        "acme.example",
        "Acme",
        "203.0.113.9",
        "198.51.100.4",
        "127.0.0.1",
        "aq-ABCD",
        "acequia://",
    ] {
        assert!(!text.contains(leak), "{leak} leaked:\n{text}");
    }
    assert!(text.contains("[name] reached [address]"), "{text}");
    assert!(text.contains("[name] lost [address]"), "{text}");

    let Ok(Reply::Diagnostics(report)) = ask(&daemon, &anyone, request(true)).await else {
        panic!("no report");
    };
    assert!(report.names_included);
    assert_eq!(report.state.device.as_deref(), Some("laptop"));
    let text = report.to_text();
    assert!(
        text.contains("laptop.acme.example reached [address]"),
        "{text}"
    );
    assert!(!text.contains("aq-ABCD") && !text.contains("198.51.100.4"));
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_and_oversized_requests_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let handler = daemon.handler();
    let anyone = Caller::new(&UserId::from_uid(4242), false);
    let decode = |bytes: Vec<u8>| codec::decode::<Response>(&bytes, 1 << 20).unwrap();
    let newer = u8::try_from(
        acequia_core::shape::enum_variants::<Request>()
            .unwrap()
            .len(),
    )
    .unwrap();
    let cases: Vec<(Vec<u8>, IpcError)> = vec![
        (Vec::new(), IpcError::Malformed),
        (vec![1, 0xff, 0xff], IpcError::Malformed),
        (vec![2, 0], IpcError::UnsupportedVersion { supported: 1 }),
        // A request a newer app appended to protocol 1.
        (vec![1, newer, 0], IpcError::Unsupported),
        (
            vec![1; acequia_ipc::MAX_REQUEST_BYTES + 1],
            IpcError::TooLarge,
        ),
        (
            vec![1; acequia_ipc::MAX_ADMIN_REQUEST_BYTES + 1],
            IpcError::TooLarge,
        ),
    ];
    for (bytes, expected) in cases {
        let handler = handler.clone();
        let anyone = anyone.clone();
        let response = blocking(move || handler.handle(&anyone, &bytes)).await;
        assert_eq!(decode(response), Err(expected));
    }
    let c = client(dir.path());
    // Out-of-range reads are refused.
    for request in [
        Request::Peers {
            offset: 0,
            limit: 0,
        },
        Request::Peers {
            offset: 0,
            limit: acequia_ipc::MAX_PEERS_PAGE + 1,
        },
        Request::Logs { lines: 0 },
        Request::Logs {
            lines: acequia_ipc::MAX_LOG_LINES + 1,
        },
        // An echo to a device that is no peer is refused before anything
        // is sent.
        Request::Ping {
            peer: acequia_core::DeviceId::random(
                OrgSigningKey::from_secret(&[9; 32]).public_key().org_id(),
            )
            .unwrap(),
        },
    ] {
        let error = blocking({
            let c = c.clone();
            move || c.request(&request)
        })
        .await
        .unwrap_err();
        assert!(
            matches!(error, ClientError::Service(IpcError::Invalid(_))),
            "{error:?}"
        );
    }

    // A status request padded past the bound of everything but admin
    // calls, and an admin call within its own bound.
    let mut padded = codec::encode(&Request::Status).unwrap();
    padded.resize(acequia_ipc::MAX_REQUEST_BYTES + 1, 0);
    let root = Caller::new(&UserId::from_uid(0), true);
    {
        let handler = handler.clone();
        let root = root.clone();
        let response = blocking(move || handler.handle(&root, &padded)).await;
        assert_eq!(decode(response), Err(IpcError::TooLarge));
    }
    let big_admin = codec::encode(&Request::Admin(Box::new(AdminCall::Users {
        query: "x".repeat(acequia_ipc::MAX_REQUEST_BYTES),
        cursor: None,
    })))
    .unwrap();
    assert!(big_admin.len() > acequia_ipc::MAX_REQUEST_BYTES);
    {
        let handler = handler.clone();
        let response = blocking(move || handler.handle(&root, &big_admin)).await;
        // Decoded and relayed: refused only because there is no session.
        assert_eq!(decode(response), Err(IpcError::Offline));
    }

    // A second daemon cannot take the same endpoint.
    let mut second = settings(&dir.path().join("second"));
    second.ipc_directory = Some(dir.path().join("run"));
    let error = Daemon::start(second, LoopbackHub::default(), Arc::new(LogRing::default()))
        .await
        .unwrap_err();
    assert!(
        matches!(error, acequia_service::DaemonError::Endpoint(_)),
        "{error:?}"
    );
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribers_get_a_snapshot_then_changes() {
    let dir = tempfile::tempdir().unwrap();
    seed_network(dir.path(), None);
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let c = client(dir.path());
    // Subscribers get a snapshot, then every state change.
    let events = blocking({
        let c = c.clone();
        move || {
            c.subscribe(Topics {
                state: true,
                peers: true,
                ..Topics::default()
            })
        }
    })
    .await
    .unwrap();
    assert_eq!(events.snapshot().len(), 2);
    assert!(matches!(events.snapshot()[0], Event::State(_)));
    assert!(matches!(
        events.snapshot()[1],
        Event::Peers { total: 0, .. }
    ));
    let handler = daemon.handler();
    let request = codec::encode(&Request::SetPreferences(PreferencesUpdate {
        accept_dns: Some(false),
        exit_node: None,
    }))
    .unwrap();
    let admin = Caller::new(&UserId::from_uid(0), true);
    let _ = blocking(move || handler.handle(&admin, &request)).await;
    // The service may tell about its own connection attempts before.
    blocking(move || {
        loop {
            let event = events
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .expect("a state event with the change");
            if matches!(&event, Event::State(status) if !status.preferences.accept_dns) {
                break;
            }
        }
    })
    .await;

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_calls_notices_and_posture_need_the_operator() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let handler = daemon.handler();
    let decode = |bytes: Vec<u8>| codec::decode::<Response>(&bytes, 1 << 20).unwrap();
    let ask = |caller: Caller, request: Request| {
        let handler = handler.clone();
        let bytes = codec::encode(&request).unwrap();
        async move { decode(blocking(move || handler.handle(&caller, &bytes)).await) }
    };
    let other = Caller::new(&UserId::from_uid(4242), false);
    let operator = Caller::new(&UserId::from_uid(4343), false);
    let root = Caller::new(&UserId::from_uid(0), true);

    // Nobody is the operator: another user is refused before anything is
    // relayed, an administrator gets through (and finds no session).
    for request in [
        Request::Admin(Box::new(AdminCall::WhoAmI)),
        Request::Posture,
        Request::DeviceChecks,
    ] {
        assert_eq!(
            ask(other.clone(), request.clone()).await,
            Err(IpcError::Denied)
        );
        assert_eq!(ask(operator.clone(), request).await, Err(IpcError::Denied));
    }
    assert_eq!(
        ask(root.clone(), Request::Admin(Box::new(AdminCall::WhoAmI))).await,
        Err(IpcError::Offline)
    );
    assert!(matches!(
        ask(root, Request::Posture).await,
        Ok(Reply::Posture(state)) if state.reported.is_none() && state.required.checks.is_empty()
    ));

    // Subscriptions to notices and posture follow the same rule; state and
    // peers stay open to everyone.
    let c = client(dir.path());
    if !UserId::current().unwrap().is_system() {
        for topics in [
            Topics {
                notices: true,
                ..Topics::default()
            },
            Topics {
                state: true,
                posture: true,
                ..Topics::default()
            },
        ] {
            let refused = blocking({
                let c = c.clone();
                move || c.subscribe(topics)
            })
            .await;
            assert!(refused.is_err(), "{topics:?}");
        }
        let error = blocking({
            let c = c.clone();
            move || c.admin(AdminCall::Roles)
        })
        .await
        .unwrap_err();
        assert!(
            matches!(error, ClientError::Service(IpcError::Denied)),
            "{error:?}"
        );
    }
    daemon.shutdown().await;
}

/// A login naming an unreachable coordinator: accepted, then registering
/// for as long as the test runs.
fn unreachable_login() -> Request {
    let code = InviteCode::generate(acequia_core::LocalId::random().unwrap()).unwrap();
    Request::Login(Box::new(Login {
        activate: true,
        code,
        name: Some(DeviceName::try_from("laptop").unwrap()),
        coordinator: Some(CoordinatorTarget {
            address: "127.0.0.1:9".parse().unwrap(),
            key: CoordinatorKey::from([5; 32]),
        }),
        org_key: None,
    }))
}

/// Sends `request` as `caller` through the daemon's handler.
async fn ask(daemon: &Daemon, caller: &Caller, request: Request) -> Response {
    let handler = daemon.handler();
    let caller = caller.clone();
    let bytes = codec::encode(&request).unwrap();
    let response = blocking(move || handler.handle(&caller, &bytes)).await;
    codec::decode::<Response>(&response, 1 << 20).unwrap()
}

async fn status_of(daemon: &Daemon) -> acequia_ipc::Status {
    let anyone = Caller::new(&UserId::from_uid(65_000), false);
    match ask(daemon, &anyone, Request::Status).await {
        Ok(Reply::Status(status)) => *status,
        other => panic!("{other:?}"),
    }
}

fn accept_dns(accept: bool) -> Request {
    Request::SetPreferences(PreferencesUpdate {
        accept_dns: Some(accept),
        exit_node: None,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_user_registers_a_device_nobody_holds_and_becomes_its_operator() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let alice = Caller::new(&UserId::from_uid(4242), false);
    let bob = Caller::new(&UserId::from_uid(4343), false);
    let root = Caller::new(&UserId::from_uid(0), true);

    // Nobody holds the device: an ordinary user registers it and becomes
    // the operator, recorded by account.
    assert_eq!(
        ask(&daemon, &alice, unreachable_login()).await,
        Ok(Reply::Done)
    );
    let status = status_of(&daemon).await;
    assert_eq!(status.login, LoginState::Registering);
    assert_eq!(status.operator.as_deref(), Some("uid 4242"));

    // While that registration runs, another user can neither replace it
    // nor change anything, but still reads.
    for request in [
        unreachable_login(),
        Request::Down,
        Request::Logout,
        accept_dns(false),
    ] {
        assert_eq!(ask(&daemon, &bob, request).await, Err(IpcError::Denied));
    }
    assert!(
        ask(
            &daemon,
            &bob,
            Request::Peers {
                offset: 0,
                limit: 1
            }
        )
        .await
        .is_ok()
    );
    // The operator still cannot choose who else operates.
    assert_eq!(
        ask(&daemon, &alice, Request::SetOperator { user: None }).await,
        Err(IpcError::Denied)
    );

    // Cancelling the registration gives the device back to nobody.
    assert_eq!(ask(&daemon, &alice, Request::Down).await, Ok(Reply::Done));
    let status = status_of(&daemon).await;
    assert_eq!(status.login, LoginState::LoggedOut);
    assert_eq!(status.operator, None);
    assert_eq!(
        ask(&daemon, &alice, Request::Up).await,
        Err(IpcError::Denied)
    );

    // Then anyone registers it again; an administrator can always reset it.
    assert_eq!(
        ask(&daemon, &bob, unreachable_login()).await,
        Ok(Reply::Done)
    );
    assert_eq!(
        status_of(&daemon).await.operator.as_deref(),
        Some("uid 4343")
    );
    assert_eq!(ask(&daemon, &root, Request::Logout).await, Ok(Reply::Done));
    let status = status_of(&daemon).await;
    assert_eq!(status.login, LoginState::LoggedOut);
    assert_eq!(status.operator, None);

    // An administrator's registration makes no operator and holds the
    // device all the same.
    assert_eq!(
        ask(&daemon, &root, unreachable_login()).await,
        Ok(Reply::Done)
    );
    let status = status_of(&daemon).await;
    assert_eq!(status.login, LoginState::Registering);
    assert_eq!(status.operator, None);
    assert_eq!(
        ask(&daemon, &alice, unreachable_login()).await,
        Err(IpcError::Denied)
    );
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_device_belongs_to_its_operator_and_administrators() {
    let dir = tempfile::tempdir().unwrap();
    let alice = Caller::new(&UserId::from_uid(4242), false);
    let bob = Caller::new(&UserId::from_uid(4343), false);
    let root = Caller::new(&UserId::from_uid(0), true);
    // Registered earlier by alice.
    seed_network(dir.path(), Some(&alice));
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let status = status_of(&daemon).await;
    assert!(matches!(status.login, LoginState::LoggedIn(_)));
    assert_eq!(status.operator.as_deref(), Some("uid 4242"));

    // Another user reads but changes nothing, joining included.
    for request in [
        Request::Up,
        Request::Down,
        Request::Logout,
        unreachable_login(),
        accept_dns(false),
        Request::Posture,
    ] {
        assert_eq!(ask(&daemon, &bob, request).await, Err(IpcError::Denied));
    }
    assert!(ask(&daemon, &bob, Request::Dns).await.is_ok());

    // The operator changes it; everyone reads the saved networks.
    assert_eq!(
        ask(&daemon, &alice, accept_dns(false)).await,
        Ok(Reply::Done)
    );
    let Ok(Reply::Networks(networks)) = ask(&daemon, &bob, Request::Networks).await else {
        panic!("networks are readable by everyone");
    };
    assert_eq!(networks.networks.len(), 1);
    assert_eq!(networks.active, Some(networks.networks[0].id));

    // An administrator takes over: logging the device out frees it.
    assert_eq!(ask(&daemon, &root, Request::Logout).await, Ok(Reply::Done));
    let status = status_of(&daemon).await;
    assert_eq!(status.login, LoginState::LoggedOut);
    assert_eq!(status.operator, None);
    assert_eq!(
        ask(&daemon, &bob, unreachable_login()).await,
        Ok(Reply::Done)
    );
    assert_eq!(
        status_of(&daemon).await.operator.as_deref(),
        Some("uid 4343")
    );
    daemon.shutdown().await;

    // A registration under way does not survive a restart, nor does the
    // operator it made.
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let status = status_of(&daemon).await;
    assert_eq!(status.login, LoginState::LoggedOut);
    assert_eq!(status.operator, None);
    assert_eq!(
        ask(&daemon, &alice, unreachable_login()).await,
        Ok(Reply::Done)
    );
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_designated_operator_reserves_registration() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let bob = Caller::new(&UserId::from_uid(4343), false);
    let root = Caller::new(&UserId::from_uid(0), true);
    // `root` resolves on every Unix system; it stands for the account an
    // administrator reserves the device for.
    let designate = |name: Option<&str>| Request::SetOperator {
        user: name.map(|name| OperatorName::try_from(name).unwrap()),
    };
    assert_eq!(
        ask(&daemon, &root, designate(Some("root"))).await,
        Ok(Reply::Done)
    );
    assert_eq!(status_of(&daemon).await.operator.as_deref(), Some("root"));
    assert_eq!(
        ask(&daemon, &bob, unreachable_login()).await,
        Err(IpcError::Denied)
    );
    // The designated account registers without losing the designation.
    assert_eq!(
        ask(&daemon, &root, unreachable_login()).await,
        Ok(Reply::Done)
    );
    assert_eq!(ask(&daemon, &root, Request::Logout).await, Ok(Reply::Done));
    assert_eq!(status_of(&daemon).await.operator.as_deref(), Some("root"));
    // Clearing it opens registration again.
    assert_eq!(ask(&daemon, &root, designate(None)).await, Ok(Reply::Done));
    assert_eq!(
        ask(&daemon, &bob, unreachable_login()).await,
        Ok(Reply::Done)
    );
    daemon.shutdown().await;
}

/// Enrolling as a guest from an open link naming an unreachable
/// coordinator: accepted, then registering for as long as the test runs.
fn open_enroll() -> Request {
    let link = OpenLink::new(
        None,
        OrgDomain::try_from("acme.example").unwrap(),
        OrgSigningKey::from_secret(&[6; 32]).public_key(),
        vec!["127.0.0.1:9".parse().unwrap()],
        CoordinatorKey::from([5; 32]),
    )
    .unwrap();
    Request::Enroll(Box::new(EnrollRequest {
        activate: true,
        target: EnrollTarget {
            link: Some(link),
            ..EnrollTarget::default()
        },
        via: EnrollVia::Open,
        name: Some(DeviceName::try_from("laptop").unwrap()),
    }))
}

/// A finished provider login's proof (never redeemed here).
fn login_proof() -> Request {
    Request::LinkLogin(Box::new(LoginProof {
        code: LoginCode::try_from("c".repeat(43)).unwrap(),
        verifier: PkceVerifier::try_from("v".repeat(43)).unwrap(),
    }))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_user_enrolls_from_an_open_link_and_becomes_its_operator() {
    let dir = tempfile::tempdir().unwrap();
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let alice = Caller::new(&UserId::from_uid(4242), false);
    let bob = Caller::new(&UserId::from_uid(4343), false);

    assert_eq!(ask(&daemon, &alice, open_enroll()).await, Ok(Reply::Done));
    let status = status_of(&daemon).await;
    assert_eq!(status.login, LoginState::Registering);
    assert_eq!(status.operator.as_deref(), Some("uid 4242"));

    // The device is held now: another user neither enrolls it again nor
    // starts a sign-in for it.
    assert_eq!(
        ask(&daemon, &bob, open_enroll()).await,
        Err(IpcError::Denied)
    );
    assert_eq!(
        ask(&daemon, &bob, Request::Enrollment(Box::default())).await,
        Err(IpcError::Denied)
    );

    // Cancelling forgets the operator the enrollment made.
    assert_eq!(ask(&daemon, &alice, Request::Down).await, Ok(Reply::Done));
    assert_eq!(status_of(&daemon).await.operator, None);
    assert_eq!(ask(&daemon, &bob, open_enroll()).await, Ok(Reply::Done));
    assert_eq!(
        status_of(&daemon).await.operator.as_deref(),
        Some("uid 4343")
    );
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_operator_links_a_sign_in_to_a_registered_device() {
    let dir = tempfile::tempdir().unwrap();
    let alice = Caller::new(&UserId::from_uid(4242), false);
    let bob = Caller::new(&UserId::from_uid(4343), false);
    let root = Caller::new(&UserId::from_uid(0), true);
    seed_network(dir.path(), Some(&alice));
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();

    assert_eq!(
        ask(&daemon, &bob, login_proof()).await,
        Err(IpcError::Denied)
    );
    assert_eq!(
        ask(&daemon, &bob, open_enroll()).await,
        Err(IpcError::Denied)
    );
    // The operator and administrators get past authorization; the call
    // then needs the session, which never comes up here.
    for caller in [&alice, &root] {
        assert_eq!(
            ask(&daemon, caller, login_proof()).await,
            Err(IpcError::Offline)
        );
    }
    daemon.shutdown().await;
}

fn switch(id: acequia_core::OrgId, confirmed: bool) -> Request {
    Request::SwitchNetwork { id, confirmed }
}

fn remove(id: acequia_core::OrgId) -> Request {
    Request::RemoveNetwork { id, leave: false }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saved_networks_are_switched_renamed_and_removed_by_the_operator() {
    let dir = tempfile::tempdir().unwrap();
    let alice = Caller::new(&UserId::from_uid(4242), false);
    let bob = Caller::new(&UserId::from_uid(4343), false);
    seed_network(dir.path(), Some(&alice));
    let home = add_saved(dir.path(), 7, Standing::Ready);
    let waiting = add_saved(dir.path(), 8, Standing::Pending);
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let Ok(Reply::Networks(networks)) = ask(&daemon, &bob, Request::Networks).await else {
        panic!("networks are readable by everyone");
    };
    let shown: Vec<_> = networks.networks.iter().map(|n| n.state).collect();
    assert_eq!(
        shown,
        [
            NetworkState::Active,
            NetworkState::Dormant,
            NetworkState::Pending
        ]
    );
    let work = networks.active.unwrap();

    // Others read but neither switch, rename nor remove.
    let rename = |id| Request::RenameNetwork {
        id,
        label: NetworkLabel::try_from("Oficina").unwrap(),
    };
    for request in [
        switch(home, true),
        rename(home),
        remove(home),
        Request::CancelSwitch,
    ] {
        assert_eq!(ask(&daemon, &bob, request).await, Err(IpcError::Denied));
    }
    // Checking a waiting network is a read, rate limited.
    let check = Request::CheckNetwork { id: waiting };
    assert_eq!(ask(&daemon, &bob, check.clone()).await, Ok(Reply::Done));
    assert_eq!(
        ask(&daemon, &bob, check).await,
        Err(IpcError::Network(NetworkError::TooSoon))
    );

    // Targets that are not ready are refused.
    assert_eq!(
        ask(&daemon, &alice, switch(waiting, true)).await,
        Err(IpcError::Network(NetworkError::Pending))
    );
    let unknown = OrgSigningKey::from_secret(&[99; 32]).public_key().org_id();
    assert_eq!(
        ask(&daemon, &alice, switch(unknown, true)).await,
        Err(IpcError::Network(NetworkError::Unknown))
    );

    // Down, a switch makes the target active and stays down.
    assert_eq!(
        ask(&daemon, &alice, switch(home, false)).await,
        Ok(Reply::Switching)
    );
    let status = status_of(&daemon).await;
    assert_eq!(status.network, Some(home));
    assert_eq!(status.switch, None);
    assert!(!status.want_up);
    let LoginState::LoggedIn(device) = status.login else {
        panic!("logged in to the target");
    };
    assert_eq!(device.domain.to_string(), "org7.example");

    assert_eq!(ask(&daemon, &alice, rename(work)).await, Ok(Reply::Done));
    // Removing a dormant network deletes its directory only.
    assert_eq!(ask(&daemon, &alice, remove(work)).await, Ok(Reply::Done));
    let state = StateDir::from(settings(dir.path()).state_dir);
    assert!(!NetworkStore::of(&state).network(work).path().exists());
    let Ok(Reply::Networks(networks)) = ask(&daemon, &bob, Request::Networks).await else {
        panic!("networks are readable by everyone");
    };
    assert_eq!(networks.networks.len(), 2);
    assert_eq!(networks.active, Some(home));

    // Removing the active one leaves no network; the operator stays while
    // a network is saved.
    assert_eq!(ask(&daemon, &alice, remove(home)).await, Ok(Reply::Done));
    let status = status_of(&daemon).await;
    assert_eq!(status.login, LoginState::LoggedOut);
    assert_eq!(status.network, None);
    assert_eq!(status.operator.as_deref(), Some("uid 4242"));
    // The last one goes, and with it the operator it made.
    assert_eq!(ask(&daemon, &alice, remove(waiting)).await, Ok(Reply::Done));
    assert_eq!(status_of(&daemon).await.operator, None);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_eleventh_network_is_refused_before_anything_is_sent() {
    let dir = tempfile::tempdir().unwrap();
    let alice = Caller::new(&UserId::from_uid(4242), false);
    seed_network(dir.path(), Some(&alice));
    for seed in 10..19 {
        add_saved(dir.path(), seed, Standing::Ready);
    }
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let link = InviteLink::new(
        InviteCode::generate(acequia_core::LocalId::random().unwrap()).unwrap(),
        None,
        OrgDomain::try_from("new.example").unwrap(),
        OrgSigningKey::from_secret(&[30; 32]).public_key(),
        vec!["127.0.0.1:9".parse().unwrap()],
        CoordinatorKey::from([5; 32]),
    )
    .unwrap();
    let inspect = Request::InspectInvite(Box::new(link.clone()));
    let Ok(Reply::Invite(preview)) = ask(&daemon, &alice, inspect).await else {
        panic!("anyone inspects a link");
    };
    assert_eq!(
        preview.membership,
        Membership::TooManyNetworks {
            saved: 10,
            limit: 10
        }
    );
    let limit = Err(IpcError::Join(JoinError::TooManyNetworks {
        saved: 10,
        limit: 10,
    }));
    let join = Request::Join(Box::new(Join {
        link,
        name: None,
        activate: true,
    }));
    assert_eq!(ask(&daemon, &alice, join).await, limit);
    assert_eq!(ask(&daemon, &alice, unreachable_login()).await, limit);
    daemon.shutdown().await;
}

/// Holds a netmap of the active network whose organization keeps the
/// connection on, as a daemon that received it left it.
fn hold_locked_netmap(root: &Path) {
    let state = StateDir::from(settings(root).state_dir);
    let store = NetworkStore::of(&state);
    let network = store.network(store.active().unwrap().unwrap());
    let device = network.identity().unwrap().unwrap().device;
    let mut netmap = acequia_core::Netmap::empty(device);
    netmap.version = acequia_core::NetmapVersion(3);
    netmap.access.locked = true;
    network.save_netmap(&netmap).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_connection_is_turned_off_by_administrators_only() {
    let dir = tempfile::tempdir().unwrap();
    let alice = Caller::new(&UserId::from_uid(4242), false);
    let root = Caller::new(&UserId::from_uid(0), true);
    seed_network(dir.path(), Some(&alice));
    let other = add_saved(dir.path(), 7, Standing::Ready);
    hold_locked_netmap(dir.path());
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    // Left down, it comes up with the service.
    let status = status_of(&daemon).await;
    assert!(status.locked);
    assert!(status.want_up);
    let active = status.network.unwrap();

    // The operator cannot turn it off in any way.
    let join_and_switch = login_request();
    for (request, action) in [
        (Request::Down, LockedAction::Disconnect),
        (Request::StopService, LockedAction::Disconnect),
        (Request::Logout, LockedAction::Logout),
        (remove(active), LockedAction::RemoveNetwork),
        (switch(other, true), LockedAction::SwitchNetwork),
        (join_and_switch, LockedAction::SwitchNetwork),
        (accept_dns(false), LockedAction::SystemDns),
    ] {
        assert_eq!(
            ask(&daemon, &alice, request).await,
            Err(IpcError::Locked(action))
        );
    }
    // What leaves the connection on is still the operator's.
    assert_eq!(
        ask(&daemon, &alice, accept_dns(true)).await,
        Ok(Reply::Done)
    );
    assert_eq!(ask(&daemon, &alice, remove(other)).await, Ok(Reply::Done));
    assert_eq!(ask(&daemon, &alice, Request::Up).await, Ok(Reply::Done));

    // An administrator can.
    assert_eq!(ask(&daemon, &root, Request::Down).await, Ok(Reply::Done));
    assert!(!status_of(&daemon).await.want_up);
    assert_eq!(ask(&daemon, &root, Request::Logout).await, Ok(Reply::Done));
    let status = status_of(&daemon).await;
    assert_eq!(status.login, LoginState::LoggedOut);
    assert!(!status.locked);
    daemon.shutdown().await;
}

/// Held by an organization that keeps the DNS filter on, the filter comes
/// up on and only administrators turn it off; the connection is the
/// operator's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_dns_filter_is_turned_off_by_administrators_only() {
    use acequia_core::control::DnsFilterLock;
    use acequia_tunnel::state::DnsFilterLockFile;

    let dir = tempfile::tempdir().unwrap();
    let alice = Caller::new(&UserId::from_uid(4242), false);
    let root = Caller::new(&UserId::from_uid(0), true);
    seed_network(dir.path(), Some(&alice));
    let start = || async {
        Daemon::start(
            settings(dir.path()),
            LoopbackHub::default(),
            Arc::new(LogRing::default()),
        )
        .await
        .unwrap()
    };

    // Free, its person turns it off.
    let daemon = start().await;
    assert_eq!(
        ask(&daemon, &alice, Request::DnsFilterLock).await,
        Ok(Reply::DnsFilterLock(DnsFilterLock { locked: false }))
    );
    assert_eq!(
        ask(&daemon, &alice, accept_dns(false)).await,
        Ok(Reply::Done)
    );
    daemon.shutdown().await;

    let state = StateDir::from(settings(dir.path()).state_dir);
    let store = NetworkStore::of(&state);
    let network = store.network(store.active().unwrap().unwrap());
    network
        .save_dns_filter_lock(DnsFilterLockFile { locked: true })
        .unwrap();
    let daemon = start().await;
    assert_eq!(
        ask(&daemon, &alice, Request::DnsFilterLock).await,
        Ok(Reply::DnsFilterLock(DnsFilterLock { locked: true }))
    );
    assert!(status_of(&daemon).await.preferences.accept_dns);
    assert_eq!(
        ask(&daemon, &alice, accept_dns(false)).await,
        Err(IpcError::Locked(LockedAction::SystemDns))
    );
    assert_eq!(
        ask(&daemon, &alice, accept_dns(true)).await,
        Ok(Reply::Done)
    );
    // The connection has its own lock.
    assert_eq!(ask(&daemon, &alice, Request::Down).await, Ok(Reply::Done));

    assert_eq!(
        ask(&daemon, &root, accept_dns(false)).await,
        Ok(Reply::Done)
    );
    assert!(!status_of(&daemon).await.preferences.accept_dns);

    // Leaving the network leaves its lock.
    assert_eq!(ask(&daemon, &root, Request::Logout).await, Ok(Reply::Done));
    assert_eq!(
        ask(&daemon, &alice, Request::DnsFilterLock).await,
        Ok(Reply::DnsFilterLock(DnsFilterLock { locked: false }))
    );
    daemon.shutdown().await;
}

/// The names the DNS filter blocked reveal what the person browses: only
/// administrators and the operator read, clear or stop them, and they
/// survive restarts in the active network's directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_dns_history_is_the_operators_and_survives_restarts() {
    use acequia_ipc::dns_history::{DnsBlock, DnsBlockSource, DnsHistoryQuery};
    use acequia_tunnel::state::DnsHistoryFile;

    let dir = tempfile::tempdir().unwrap();
    let operator = Caller::new(&UserId::from_uid(4343), false);
    seed_network(dir.path(), Some(&operator));
    let state = StateDir::from(settings(dir.path()).state_dir);
    let store = NetworkStore::of(&state);
    let network = store.network(store.active().unwrap().unwrap());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    network
        .save_dns_history(&DnsHistoryFile {
            recording: true,
            names: vec![DnsBlock {
                name: "ads.example".to_owned(),
                first_at: now - 120,
                last_at: now - 60,
                count: 3,
                blocked_by: DnsBlockSource::List {
                    origin: "https://lists.example".to_owned(),
                },
            }],
        })
        .unwrap();
    let daemon = Daemon::start(
        settings(dir.path()),
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let page = || {
        Request::DnsHistory(DnsHistoryQuery {
            offset: 0,
            limit: 50,
            search: None,
        })
    };
    let other = Caller::new(&UserId::from_uid(4242), false);
    for request in [
        page(),
        Request::ClearDnsHistory,
        Request::RecordDnsHistory { record: false },
    ] {
        assert_eq!(ask(&daemon, &other, request).await, Err(IpcError::Denied));
    }

    let Ok(Reply::DnsHistory(history)) = ask(&daemon, &operator, page()).await else {
        panic!("the operator reads the history");
    };
    assert!(history.recording);
    assert_eq!(history.total, 1);
    assert_eq!(history.names[0].name, "ads.example");
    assert_eq!(history.names[0].count, 3);

    let root = Caller::new(&UserId::from_uid(0), true);
    assert_eq!(
        ask(&daemon, &root, Request::RecordDnsHistory { record: false }).await,
        Ok(Reply::Done)
    );
    // Off: forgotten on disk at once, and nothing is recorded.
    let file = network.dns_history().unwrap().unwrap();
    assert!(!file.recording);
    assert_eq!(file.names.len(), 0);
    assert_eq!(
        ask(
            &daemon,
            &operator,
            Request::RecordDnsHistory { record: true }
        )
        .await,
        Ok(Reply::Done)
    );
    assert_eq!(
        ask(&daemon, &operator, Request::ClearDnsHistory).await,
        Ok(Reply::Done)
    );
    assert!(network.dns_history().unwrap().unwrap().recording);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn updates_are_read_by_anyone_and_installed_by_administrators() {
    use acequia_ipc::updates::UpdatePhase;

    let dir = tempfile::tempdir().unwrap();
    let operator = Caller::new(&UserId::from_uid(1000), false);
    seed_network(dir.path(), Some(&operator));
    let mut settings = settings(dir.path());
    settings.update.check = false;
    let daemon = Daemon::start(
        settings,
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let other = Caller::new(&UserId::from_uid(4242), false);
    let install = || Request::InstallUpdate {
        version: "99.0.0".to_owned(),
    };

    let Ok(Reply::Updates(status)) = ask(&daemon, &other, Request::Updates).await else {
        panic!("anyone reads the updates");
    };
    assert_eq!(status.current, env!("CARGO_PKG_VERSION"));
    assert_eq!(status.phase, UpdatePhase::Off);
    assert_eq!(
        ask(&daemon, &other, Request::CheckUpdates).await,
        Err(IpcError::Denied)
    );
    assert!(matches!(
        ask(&daemon, &operator, Request::CheckUpdates).await,
        Ok(Reply::Updates(_))
    ));
    // The operator is not an administrator of the computer.
    for caller in [&other, &operator] {
        assert_eq!(ask(&daemon, caller, install()).await, Err(IpcError::Denied));
    }
    // An administrator installs the version offered and no other.
    let root = Caller::new(&UserId::from_uid(0), true);
    assert!(matches!(
        ask(&daemon, &root, install()).await,
        Err(IpcError::Invalid(_))
    ));
    daemon.shutdown().await;
}
