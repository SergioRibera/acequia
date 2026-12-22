//! Joining without an invite, end to end in a user + network namespace: a
//! coordinator in process with open enrollment, its web callback and a
//! fake identity provider; the real daemon driven by the CLI. An open join
//! link registers the device as a guest; signing in with the provider
//! through istmo's web-auth (a scripted browser following the redirects to
//! the CLI's loopback listener) makes the guest account the person's; after
//! a logout, signing in registers a new device under that account. A
//! plain OAuth 2.0 provider (GitHub's shape, no ID token) registers a
//! device the same way, keyed by the provider's numeric id.
//!
//! Needs `CAP_NET_ADMIN`: `just test-netns` (`unshare -rn`).
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use acequia::cli::Cli;
use acequia::cli::sign_in::{Browser, SignIn};
use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::{Clock, SystemClock, Timestamp, UserKind};
use acequia_coordinator::oidc::Oidc;
use acequia_coordinator::oidc::testing::oauth2::{FakeOAuth2, Shape};
use acequia_coordinator::oidc::testing::{FakeIssuer, browse};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::web::WebServer;
use acequia_coordinator::{Coordinator, Enrollment, InviteLinks};
use acequia_core::control::admin::ReauthenticationSpec;
use acequia_core::control::{EnrollmentMode, ProviderId, Reauthentication};
use acequia_core::{CoordinatorEndpoint, DeviceName, OrgDomain, StaticKeypair};
use acequia_ipc::{Client, EnrollTarget, LoginState, Reply, Request, Status};
use acequia_service::Daemon;
use acequia_service::config::{Config, Paths, SessionTuning, Settings};
use acequia_service::dataplane::LoopbackHub;
use acequia_service::logs::LogRing;
use clap::Parser as _;
use futures_util::TryStreamExt as _;
use tokio::sync::oneshot;

const PATIENCE: Duration = Duration::from_secs(30);
const POLICY: &str = "permit (principal, action == Acequia::Action::\"connect\", resource);\n";

/// The host's clock, moved forward by as many seconds as a test asks.
#[derive(Clone, Default)]
struct TestClock(Arc<AtomicI64>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(SystemClock.now().0 + self.0.load(Ordering::Relaxed))
    }
}

/// The coordinator, its web callback and the fake providers: `corp`
/// (`OpenID`) and `hub` (plain OAuth 2.0, GitHub's shape).
struct Control {
    admin: Arc<Coordinator<TestClock>>,
    clock: TestClock,
    issuer: FakeIssuer,
    hub: FakeOAuth2,
    open_link: acequia_core::OpenLink,
    stop: oneshot::Sender<()>,
    web_stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    async fn start(dir: &Path) -> Self {
        let clock = TestClock::default();
        let store = Store::connect("sqlite::memory:", 1).await.unwrap();
        store.migrate().await.unwrap();
        let key_file = OrgKeyFile::from(dir.join("coordinator").join("org.key"));
        let coordinator = Coordinator::init(
            store,
            OrgDomain::try_from("acme.example").unwrap(),
            &key_file,
            clock.clone(),
        )
        .await
        .unwrap();
        coordinator.set_policy(POLICY).await.unwrap();
        let issuer_clock = clock.clone();
        let issuer = FakeIssuer::start(move || issuer_clock.now().0).await;
        let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let origin = format!("http://{}", web.local_addr().unwrap());
        let hub = FakeOAuth2::start(Shape::GitHub).await;
        let oidc = Oidc::new(
            vec![issuer.provider("corp"), hub.provider("hub")],
            format!("{origin}/auth/callback"),
        )
        .unwrap();
        let key = StaticKeypair::generate().unwrap();
        let server_config = ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            session_timeout: Duration::from_secs(5),
            revision_poll: Duration::from_millis(50),
            sweep_interval: Duration::from_millis(500),
            linger: Duration::from_millis(300),
            ..ServerConfig::default()
        };
        // The listening address goes into the join link: bind first.
        let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listen = probe.local_addr().unwrap();
        drop(probe);
        let admin = Arc::new(
            coordinator
                .with_invite_links(InviteLinks {
                    name: None,
                    endpoints: vec![CoordinatorEndpoint::try_from(listen).unwrap()],
                    coordinator_key: key.coordinator_key(),
                    web_host: None,
                })
                .with_enrollment(Enrollment {
                    mode: EnrollmentMode::Open,
                    oidc: Some(Arc::new(oidc)),
                    origin: Some(origin),
                    ..Enrollment::default()
                }),
        );
        let open_link = admin.open_link().unwrap();
        let server = Server::bind(
            Arc::clone(&admin),
            &key,
            ServerConfig {
                listen,
                ..server_config
            },
        )
        .await
        .unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            server
                .run(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        let (web_stop, web_stopped) = oneshot::channel::<()>();
        tokio::spawn(web.run(Arc::clone(&admin), async {
            let _ = web_stopped.await;
        }));
        Self {
            admin,
            clock,
            issuer,
            hub,
            open_link,
            stop,
            web_stop,
            task,
        }
    }

    async fn stop(self) {
        let _ = self.web_stop.send(());
        let _ = self.stop.send(());
        tokio::time::timeout(PATIENCE, self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

/// Settings without a coordinator: everything comes from the link.
fn settings(root: &Path) -> Settings {
    let paths = Paths {
        config_dir: root.join("etc"),
        state_dir: root.join("state"),
        cache_dir: root.join("cache"),
    };
    let file = root.join("config.toml");
    std::fs::write(
        &file,
        "device_name = \"laptop\"\n[tunnel]\nname = \"aqe%d\"\n[dns]\nsystem = false\n",
    )
    .unwrap();
    let mut settings = Config::load(&file, true, acequia_service::config::Overrides::default())
        .unwrap()
        .resolve(&paths)
        .unwrap();
    let ipc = root.join("run");
    std::fs::create_dir_all(&ipc).unwrap();
    settings.ipc_directory = Some(ipc);
    settings.session = SessionTuning {
        keepalive: Duration::from_millis(500),
        timeout: Duration::from_secs(5),
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(500),
    };
    settings
}

/// The namespace's loopback starts down; the coordinator listens on it.
async fn loopback_up() {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let task = tokio::spawn(connection);
    let link = handle
        .link()
        .get()
        .match_name("lo".to_owned())
        .execute()
        .try_next()
        .await
        .unwrap()
        .unwrap();
    handle
        .link()
        .set(
            rtnetlink::LinkUnspec::new_with_index(link.header.index)
                .up()
                .build(),
        )
        .execute()
        .await
        .unwrap();
    task.abort();
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

async fn cli(run_dir: &Path, args: &[&str]) -> Result<String, acequia::cli::CliError> {
    let mut command_line = vec![
        "acequia".to_owned(),
        "--socket-dir".to_owned(),
        run_dir.display().to_string(),
    ];
    command_line.extend(args.iter().map(|arg| (*arg).to_owned()));
    blocking(move || {
        let mut out = Vec::new();
        acequia::cli::run(Cli::parse_from(command_line), &mut out)
            .map(|()| String::from_utf8(out).unwrap())
    })
    .await
}

/// `sign-in` with a scripted browser that follows every redirect: the
/// provider's page, the coordinator's callback and the CLI's loopback.
async fn sign_in(run_dir: &Path, request: SignIn) -> Result<String, acequia::cli::CliError> {
    let browser: Browser = Arc::new(|url: &str| {
        let url = url.to_owned();
        std::thread::Builder::new()
            .name("scripted-browser".to_owned())
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(browse(&url, "nowhere:"));
            })
            .unwrap();
        Ok(())
    });
    let client = Client::from(acequia_ipc::endpoint().with_directory(run_dir));
    blocking(move || {
        let mut out = Vec::new();
        acequia::cli::sign_in::sign_in(&client, request, browser, &mut out)
            .map(|()| String::from_utf8(out).unwrap())
    })
    .await
}

async fn fetch_status(client: &Client) -> Status {
    let client = client.clone();
    match blocking(move || client.request(&Request::Status))
        .await
        .unwrap()
    {
        Reply::Status(status) => *status,
        other => panic!("{other:?}"),
    }
}

async fn within<T>(what: &str, future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(PATIENCE, future)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn open_join_then_provider_sign_in_through_the_cli() {
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let settings = settings(dir.path());
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start(
        settings,
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));

    // The open link alone registers the device as a guest.
    let link = control.open_link.to_string();
    let out = within("open join", cli(&run_dir, &["login", &link]))
        .await
        .unwrap();
    assert!(out.ends_with("logged in as laptop.acme.example\n"), "{out}");
    let LoginState::LoggedIn(me) = fetch_status(&client).await.login else {
        panic!("not registered");
    };
    let guest = control
        .admin
        .device(&me.id.to_string())
        .await
        .unwrap()
        .owner;
    let account = control.admin.user(&guest.to_string()).await.unwrap();
    assert_eq!(account.kind, UserKind::Placeholder);

    // Signing in on the registered device makes the guest account the
    // person's: same account, now bound to the provider's identity.
    control.issuer.sign_in_as(
        "dana-sub",
        &serde_json::json!({"preferred_username": "dana"}),
    );
    let request = SignIn {
        provider: Some(ProviderId::try_from("corp").unwrap()),
        target: EnrollTarget::default(),
        name: None,
        wait: Some(PATIENCE),
    };
    let out = within("sign-in", sign_in(&run_dir, request)).await.unwrap();
    assert!(out.contains("guest account is now yours"), "{out}");
    let account = control.admin.user(&guest.to_string()).await.unwrap();
    assert_eq!(account.name.as_str(), "dana");
    assert!(matches!(
        account.kind,
        UserKind::Member { identity: Some(_) }
    ));
    assert_eq!(control.issuer.tokens(), 1);

    // After a logout, signing in registers a new device under the account.
    cli(&run_dir, &["logout"]).await.unwrap();
    let request = SignIn {
        provider: Some(ProviderId::try_from("corp").unwrap()),
        target: EnrollTarget {
            link: Some(control.open_link.clone()),
            ..EnrollTarget::default()
        },
        name: Some(DeviceName::try_from("laptop2").unwrap()),
        wait: Some(PATIENCE),
    };
    let out = within("sign-in after logout", sign_in(&run_dir, request))
        .await
        .unwrap();
    assert!(
        out.ends_with("logged in as laptop2.acme.example\n"),
        "{out}"
    );
    let LoginState::LoggedIn(me) = fetch_status(&client).await.login else {
        panic!("not registered");
    };
    let device = control.admin.device(&me.id.to_string()).await.unwrap();
    assert_eq!(device.owner, guest);

    daemon.shutdown().await;
    control.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn oauth2_sign_in_registers_through_the_cli() {
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let settings = settings(dir.path());
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start(
        settings,
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));

    // An unregistered device signs in with the OAuth 2.0 provider: the
    // account comes from the user endpoint, keyed by the numeric id.
    control.hub.sign_in_as(&serde_json::json!({
        "id": 583_231, "login": "octocat", "email": "octo@acme.example",
    }));
    let request = SignIn {
        provider: Some(ProviderId::try_from("hub").unwrap()),
        target: EnrollTarget {
            link: Some(control.open_link.clone()),
            ..EnrollTarget::default()
        },
        name: Some(DeviceName::try_from("octo-laptop").unwrap()),
        wait: Some(PATIENCE),
    };
    let out = within("oauth2 sign-in", sign_in(&run_dir, request))
        .await
        .unwrap();
    assert!(
        out.ends_with("logged in as octo-laptop.acme.example\n"),
        "{out}"
    );
    let LoginState::LoggedIn(me) = fetch_status(&client).await.login else {
        panic!("not registered");
    };
    let owner = control
        .admin
        .device(&me.id.to_string())
        .await
        .unwrap()
        .owner;
    let account = control.admin.user(&owner.to_string()).await.unwrap();
    assert_eq!(account.name.as_str(), "octocat");
    let UserKind::Member {
        identity: Some(identity),
    } = &account.kind
    else {
        panic!("the account is not bound: {:?}", account.kind);
    };
    assert_eq!(identity.provider, format!("oauth2:{}", control.hub.origin));
    assert_eq!(identity.subject, "583231");
    assert_eq!(control.hub.tokens(), 1);
    assert_eq!(control.issuer.tokens(), 0);

    daemon.shutdown().await;
    control.stop().await;
}

async fn asked_until(client: &Client, what: &str, done: impl Fn(Reauthentication) -> bool) {
    within(what, async {
        loop {
            let asking = client.clone();
            let reply = blocking(move || asking.request(&Request::Reauthentication)).await;
            if let Ok(Reply::Reauthentication(state)) = reply
                && done(state)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
}

/// A device whose person has a provider expires; someone else signing in
/// does not bring it back, its person does, on the same registration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn an_expired_device_returns_by_signing_in_through_the_cli() {
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let settings = settings(dir.path());
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start(
        settings,
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));
    control.issuer.sign_in_as(
        "dana-sub",
        &serde_json::json!({"preferred_username": "dana"}),
    );
    let request = |link| SignIn {
        provider: Some(ProviderId::try_from("corp").unwrap()),
        target: EnrollTarget {
            link,
            ..EnrollTarget::default()
        },
        name: None,
        wait: Some(PATIENCE),
    };
    within(
        "sign-in",
        sign_in(&run_dir, request(Some(control.open_link.clone()))),
    )
    .await
    .unwrap();
    // The IPv4 alias comes with the tunnel, after the first netmap.
    let before = within("the tunnel", async {
        loop {
            let login = fetch_status(&client).await.login;
            if matches!(&login, LoginState::LoggedIn(device) if device.ipv4.is_some()) {
                return login;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;

    control
        .admin
        .set_reauthentication(&ReauthenticationSpec {
            period_days: 30,
            warning_days: 1,
            ..ReauthenticationSpec::default()
        })
        .await
        .unwrap();
    let day = 86_400;
    control.clock.0.fetch_add(29 * day + 60, Ordering::Relaxed);
    asked_until(&client, "warned", |state| state.due.is_some()).await;
    control.clock.0.fetch_add(2 * day, Ordering::Relaxed);
    asked_until(&client, "expired", |state| state.expired && state.sign_in).await;

    // Someone else at the keyboard proves nothing about dana.
    control
        .issuer
        .sign_in_as("eve-sub", &serde_json::json!({"preferred_username": "eve"}));
    within("eve", sign_in(&run_dir, request(None)))
        .await
        .unwrap_err();
    asked_until(&client, "still expired", |state| state.expired).await;

    control.issuer.sign_in_as(
        "dana-sub",
        &serde_json::json!({"preferred_username": "dana"}),
    );
    let out = within("dana", sign_in(&run_dir, request(None)))
        .await
        .unwrap();
    assert!(out.contains("account linked"), "{out}");
    asked_until(&client, "back", |state| {
        state == Reauthentication::default()
    })
    .await;
    assert_eq!(
        fetch_status(&client).await.login,
        before,
        "same name, id and addresses"
    );

    daemon.shutdown().await;
    control.stop().await;
}
