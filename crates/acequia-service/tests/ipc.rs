//! The daemon's IPC endpoint as an unprivileged local user sees it: a real
//! istmo `SystemEndpoint` in a private directory, the daemon not logged in
//! (no tunnel, no privileges needed).
#![cfg(unix)]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::admin::AdminCall;
use acequia_core::{CoordinatorKey, InviteCode, InviteLink, OrgDomain, OrgSigningKey};
use acequia_ipc::{
    Client, ClientError, Event, IpcError, Join, Login, LoginState, Membership, OperatorName,
    PreferencesUpdate, Reply, Request, Response, Topics, codec,
};
use acequia_service::Daemon;
use acequia_service::config::{Config, Paths};
use acequia_service::dataplane::LoopbackHub;
use acequia_service::ipc::Caller;
use acequia_service::logs::LogRing;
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
async fn links_are_inspected_by_anyone_and_joined_by_administrators_and_the_operator() {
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
    let anyone = Caller::new(UserId::from_uid(4242), false);
    let admin = Caller::new(UserId::from_uid(0), true);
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

    // Joining is a change: refused to an ordinary user before anything
    // is resolved.
    let join = Request::Join(Box::new(Join {
        link: link.clone(),
        name: None,
    }));
    assert_eq!(call(anyone, join.clone()).await, Err(IpcError::Denied));
    // An administrator gets as far as resolving the link's coordinator.
    let error = call(admin, join).await.unwrap_err();
    assert!(
        matches!(&error, IpcError::Failed(reason) if reason.contains("coordinator")),
        "{error:?}"
    );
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
            login_request(),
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

        // An administrator names this user the operator; then its changes
        // are accepted (and fail for their own reasons).
        let me = std::env::var("USER").unwrap();
        let handler = daemon.handler();
        let admin = Caller::new(UserId::from_uid(0), true);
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
    let anyone = Caller::new(UserId::from_uid(4242), false);
    let decode = |bytes: Vec<u8>| codec::decode::<Response>(&bytes, 1 << 20).unwrap();
    let cases: Vec<(Vec<u8>, IpcError)> = vec![
        (Vec::new(), IpcError::Malformed),
        (vec![1, 0xff, 0xff], IpcError::Malformed),
        (vec![2, 0], IpcError::UnsupportedVersion { supported: 1 }),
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
    let root = Caller::new(UserId::from_uid(0), true);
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
    let admin = Caller::new(UserId::from_uid(0), true);
    let _ = blocking(move || handler.handle(&admin, &request)).await;
    let event = blocking(move || events.recv_timeout(Duration::from_secs(5)))
        .await
        .unwrap()
        .expect("a state event");
    let Event::State(status) = event else {
        panic!("{event:?}")
    };
    assert!(!status.preferences.accept_dns);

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
    let other = Caller::new(UserId::from_uid(4242), false);
    let operator = Caller::new(UserId::from_uid(4343), false);
    let root = Caller::new(UserId::from_uid(0), true);

    // Nobody is the operator: another user is refused before anything is
    // relayed, an administrator gets through (and finds no session).
    for request in [
        Request::Admin(Box::new(AdminCall::WhoAmI)),
        Request::Posture,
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
