//! Joining without an invite, end to end in a user + network namespace: a
//! coordinator in process with open enrollment, its web callback and a
//! fake identity provider; the real daemon driven by the CLI. An open join
//! link registers the device as a guest; signing in with the provider
//! through istmo's web-auth (a scripted browser following the redirects to
//! the CLI's loopback listener) makes the guest account the person's; after
//! a logout, signing in registers a new device under that account.
//!
//! Needs `CAP_NET_ADMIN`: `just test-netns` (`unshare -rn`).
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use acequia_cli::Cli;
use acequia_cli::sign_in::{Browser, SignIn};
use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::{SystemClock, UserKind};
use acequia_coordinator::oidc::testing::{FakeIssuer, browse};
use acequia_coordinator::oidc::{ClientSecret, Oidc, ProviderSettings};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::web::WebServer;
use acequia_coordinator::{Coordinator, Enrollment, InviteLinks};
use acequia_core::control::{EnrollmentMode, ProviderId, ProviderName};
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

/// The coordinator, its web callback and the fake provider.
struct Control {
    admin: Arc<Coordinator<SystemClock>>,
    issuer: FakeIssuer,
    open_link: acequia_core::OpenLink,
    stop: oneshot::Sender<()>,
    web_stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    async fn start(dir: &Path) -> Self {
        let store = Store::connect("sqlite::memory:", 1).await.unwrap();
        store.migrate().await.unwrap();
        let key_file = OrgKeyFile::from(dir.join("coordinator").join("org.key"));
        let coordinator = Coordinator::init(
            store,
            OrgDomain::try_from("acme.example").unwrap(),
            &key_file,
            SystemClock,
        )
        .await
        .unwrap();
        coordinator.set_policy(POLICY).await.unwrap();
        let issuer =
            FakeIssuer::start(|| acequia_coordinator::model::Clock::now(&SystemClock).0).await;
        let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let origin = format!("http://{}", web.local_addr().unwrap());
        let oidc = Oidc::new(
            vec![ProviderSettings {
                id: ProviderId::try_from("corp").unwrap(),
                name: ProviderName::try_from("Corp".to_owned()).unwrap(),
                issuer: issuer.issuer.clone(),
                client_id: issuer.client_id.clone(),
                client_secret: ClientSecret::from(issuer.client_secret.clone()),
                scopes: Vec::new(),
                allowed_domains: Vec::new(),
                required_claims: std::collections::BTreeMap::new(),
            }],
            format!("{origin}/auth/callback"),
        )
        .unwrap();
        let key = StaticKeypair::generate().unwrap();
        let server_config = ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            session_timeout: Duration::from_secs(5),
            revision_poll: Duration::from_millis(50),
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
            issuer,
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

async fn cli(run_dir: &Path, args: &[&str]) -> Result<String, acequia_cli::CliError> {
    let mut command_line = vec![
        "acequia-cli".to_owned(),
        "--socket-dir".to_owned(),
        run_dir.display().to_string(),
    ];
    command_line.extend(args.iter().map(|arg| (*arg).to_owned()));
    blocking(move || {
        let mut out = Vec::new();
        acequia_cli::run(Cli::parse_from(command_line), &mut out)
            .map(|()| String::from_utf8(out).unwrap())
    })
    .await
}

/// `sign-in` with a scripted browser that follows every redirect: the
/// provider's page, the coordinator's callback and the CLI's loopback.
async fn sign_in(run_dir: &Path, request: SignIn) -> Result<String, acequia_cli::CliError> {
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
        acequia_cli::sign_in::sign_in(&client, request, browser, &mut out)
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
        provider: None,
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
