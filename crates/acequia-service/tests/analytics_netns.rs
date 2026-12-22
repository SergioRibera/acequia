//! Organization analytics end to end in a user + network namespace: a
//! coordinator with an analytics store (in process) and the client
//! service with the in-memory data plane. The service loads the list its
//! group pins, its DNS stub blocks a lookup on the tunnel, the hour closes
//! (by hand: the test does not wait for the clock) and is reported over
//! the control session, flushed, acknowledged and answered by
//! `/api/v1/analytics/query` by list and by group. The blocked name shows
//! only once three people blocked it, and no stored row holds a name that
//! was not blocked or an address.
//!
//! Needs `CAP_NET_ADMIN`: `just test-netns` (`unshare -rn`).
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]
#![expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario read top to bottom"
)]

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use acequia::cli::Cli;
use acequia_coordinator::analytics::AnalyticsStore;
use acequia_coordinator::api::{Api, ApiSettings};
use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::{GroupName, SystemClock, UserName};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::web::WebServer;
use acequia_coordinator::{Caller, Coordinator, NewInvite, NewInviteTarget, Via};
use acequia_core::control::admin::{
    AdminCall, AdminReply, AnalyticsSettingsSpec, Change, Role, Scope, TokenCreated, TokenLifetime,
    TokenSpec,
};
use acequia_core::control::analytics::{
    AnalyticsReport, DnsDomainsHour, DnsHour, DnsLevel, DomainCount, HourReport, HourStamp,
    ListCount, Section,
};
use acequia_core::{BlocklistFormat, DeviceId, OrgDomain, StaticKeypair};
use acequia_ipc::{Client, LoginState, Reply, Request, Status, TunnelState};
use acequia_service::Daemon;
use acequia_service::config::{Config, Paths, SessionTuning, Settings};
use acequia_service::dataplane::LoopbackHub;
use acequia_service::logs::LogRing;
use clap::Parser as _;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType, rdata::A};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

const PATIENCE: Duration = Duration::from_secs(30);
const POLICY: &str = "permit (principal, action == Acequia::Action::\"connect\", resource);\n";
const LIST: &[u8] = b"ads.example\n";

async fn loopback_up() {
    use futures_util::TryStreamExt as _;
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

/// Serves `LIST` over HTTP on loopback; its URL.
async fn serve_list() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = [0u8; 2048];
                let _ = stream.read(&mut buffer).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    LIST.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(LIST).await;
            });
        }
    });
    format!("http://{addr}/secret-token/ads.txt")
}

/// `GET path` with a bearer token over plain HTTP/1.1; status and body.
async fn get(addr: SocketAddr, path: &str, token: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "GET {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {token}\r\nconnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    (status, body)
}

fn settings(root: &Path, coordinator: SocketAddr, key: &StaticKeypair) -> Settings {
    let paths = Paths {
        config_dir: root.join("etc"),
        state_dir: root.join("state"),
        cache_dir: root.join("cache"),
    };
    let config = format!(
        "device_name = \"laptop\"\n[coordinator]\naddress = \"{coordinator}\"\nkey = \"{}\"\n\
         [tunnel]\nname = \"aqa%d\"\n[dns]\nsystem = false\nblocklists_from_private = true\n",
        key.coordinator_key()
    );
    let file = root.join("config.toml");
    std::fs::write(&file, config).unwrap();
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

async fn ask(name: &str) -> Message {
    let mut request = Message::new(0x4242, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    socket
        .send_to(
            &request.to_vec().unwrap(),
            SocketAddr::from(([100, 100, 100, 100], 53)),
        )
        .await
        .unwrap();
    let mut buffer = vec![0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("the stub answers")
        .unwrap();
    Message::from_vec(&buffer[..len]).unwrap()
}

async fn request(client: &Client, request: Request) -> Reply {
    let client = client.clone();
    tokio::task::spawn_blocking(move || client.request(&request))
        .await
        .unwrap()
        .unwrap()
}

async fn until<T>(what: &str, mut check: impl AsyncFnMut() -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if let Some(value) = check().await {
            return value;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never reached: {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// One hour of another device that blocked `ads.example` through `pin`.
fn other_device_hour(hour: HourStamp, pin: [u8; 32]) -> AnalyticsReport {
    AnalyticsReport {
        hours: vec![HourReport {
            hour,
            policy_version: 1,
            dropped_hours: 0,
            sections: vec![
                Section::Dns(DnsHour {
                    queries: 3,
                    blocked: 1,
                    lists: vec![ListCount { pin, blocked: 1 }],
                    ..DnsHour::default()
                }),
                Section::DnsDomains(DnsDomainsHour {
                    domains: vec![DomainCount {
                        name: "ads.example".to_owned(),
                        pin,
                        hits: 1,
                    }],
                }),
            ],
        }],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn blocked_lookups_reach_the_analytics_api_by_list_and_group() {
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();

    // The coordinator, with an analytics store flushed every 100 ms.
    let store = Store::connect("sqlite::memory:", 1).await.unwrap();
    store.migrate().await.unwrap();
    let key_file = OrgKeyFile::from(dir.path().join("coordinator").join("org.key"));
    let analytics = AnalyticsStore::connect(
        &format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("analytics.db").display()
        ),
        2,
    )
    .await
    .unwrap();
    analytics.migrate().await.unwrap();
    let admin = Coordinator::init(
        store,
        OrgDomain::try_from("acme.example").unwrap(),
        &key_file,
        SystemClock,
    )
    .await
    .unwrap()
    .with_analytics(analytics);
    admin.set_policy(POLICY).await.unwrap();
    let olga = admin
        .create_user(UserName::try_from("olga").unwrap(), false, None)
        .await
        .unwrap();
    admin
        .apply_as_operator(Change::RoleSet {
            user: olga.id,
            role: Role::Owner,
            member: true,
        })
        .await
        .unwrap();
    admin
        .apply_as_operator(Change::AnalyticsSettings(AnalyticsSettingsSpec {
            dns: DnsLevel::CountsAndDomains,
            per_device: false,
            retention_days: 90,
            k: 3,
            purpose: "Ver qué bloquea el filtro".to_owned(),
        }))
        .await
        .unwrap();
    admin
        .apply_as_operator(Change::AnalyticsDomains(
            acequia_core::control::admin::AnalyticsDomainsSpec {
                connectivity: true,
                traffic: acequia_core::control::analytics::TrafficLevel::Counts,
                policy: true,
            },
        ))
        .await
        .unwrap();
    // In force at once: the test does not wait for the next hour.
    admin.analytics_settings_from(0).await.unwrap();
    let admin = Arc::new(admin);
    let key = StaticKeypair::generate().unwrap();
    let server = Server::bind(
        Arc::clone(&admin),
        &key,
        ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            session_timeout: Duration::from_secs(5),
            revision_poll: Duration::from_millis(50),
            linger: Duration::from_millis(300),
            analytics_flush: Duration::from_millis(100),
            ..ServerConfig::default()
        },
    )
    .await
    .unwrap();
    let coordinator = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        server
            .run(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
        .with_api(Api::from(ApiSettings {
            enabled: true,
            ..ApiSettings::default()
        }));
    let web_addr = web.local_addr().unwrap();
    let (web_stop, web_stopped) = oneshot::channel::<()>();
    let web_task = tokio::spawn(web.run(Arc::clone(&admin), async {
        let _ = web_stopped.await;
    }));

    // A group whose members block with one list.
    let url = serve_list().await;
    let pin = *blake3::hash(LIST).as_bytes();
    let group = admin
        .create_group(GroupName::try_from("ventas").unwrap(), BTreeSet::new())
        .await
        .unwrap();
    admin
        .assign_blocklist(group.id, &url, BlocklistFormat::Domains, Some(pin))
        .await
        .unwrap();

    // The client service logs in and joins the group.
    let settings = settings(dir.path(), coordinator, &key);
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start(
        settings,
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));
    let code = admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: Duration::from_secs(3600),
            groups: vec![group.id],
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap()
        .1
        .to_string();
    let command_line = vec![
        "acequia".to_owned(),
        "--socket-dir".to_owned(),
        run_dir.display().to_string(),
        "login".to_owned(),
        code,
    ];
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        acequia::cli::run(Cli::parse_from(command_line), &mut out).unwrap();
    })
    .await
    .unwrap();
    let status: Status = until("the tunnel up", async || {
        match request(&client, Request::Status).await {
            Reply::Status(status) if matches!(status.tunnel, TunnelState::Up { .. }) => {
                Some(*status)
            }
            _ => None,
        }
    })
    .await;
    let LoginState::LoggedIn(me) = &status.login else {
        panic!("{status:#?}")
    };
    let laptop: DeviceId = me.id;
    until("the list loaded", async || {
        match request(&client, Request::Dns).await {
            Reply::Dns(dns) if dns.blocklists.first().is_some_and(|list| list.loaded) => Some(()),
            _ => None,
        }
    })
    .await;
    until("the analytics policy", async || {
        match request(&client, Request::AnalyticsPreview).await {
            Reply::AnalyticsPreview(preview) if preview.policy.is_some() => Some(()),
            _ => None,
        }
    })
    .await;

    // The stub on the tunnel blocks the listed name and answers the rest.
    let answer = ask("ads.example.").await;
    assert_eq!(answer.answers[0].data, RData::A(A(Ipv4Addr::UNSPECIFIED)));
    let _mesh = ask("laptop.acme.example.").await;
    let hour = HourStamp::now();
    daemon.close_analytics_hour();
    let analytics = admin.analytics_store().unwrap();
    until("the hour stored", async || {
        (analytics
            .org_total("analytics_dns_hourly", "blocked")
            .await
            .unwrap()
            >= 1)
            .then_some(())
    })
    .await;
    until("the acknowledgement", async || {
        match request(&client, Request::AnalyticsPreview).await {
            Reply::AnalyticsPreview(preview) if preview.buffered.is_empty() => Some(()),
            _ => None,
        }
    })
    .await;
    // The daemon's hour carried connectivity, traffic and policy too, and
    // the coordinator counted the session it holds.
    until("connectivity stored", async || {
        let datasets = analytics
            .texts("analytics_metric_hourly", "dataset")
            .await
            .unwrap();
        (datasets.iter().any(|d| d == "connectivity.sessions")
            && datasets.iter().any(|d| d == "connectivity.presence"))
        .then_some(())
    })
    .await;

    // An auditor's token with the content scope.
    let caller = Caller {
        via: Via::Session(laptop),
        user: olga.id,
        roles: [Role::Owner].into_iter().collect(),
    };
    let token = match admin
        .admin_as(
            &caller,
            AdminCall::TokenCreate {
                spec: TokenSpec {
                    name: "datos".to_owned(),
                    role: Role::Auditor,
                    scopes: [Scope::AnalyticsRead, Scope::AnalyticsContent]
                        .into_iter()
                        .collect(),
                    ip_allow: Vec::new(),
                    lifetime: TokenLifetime::Days30,
                    acknowledge_no_expiry: false,
                },
                note: String::new(),
            },
            &|_| false,
        )
        .await
        .result
        .unwrap()
    {
        AdminReply::TokenCreated(TokenCreated::Active { secret, .. }) => secret.to_string(),
        other => panic!("{other:?}"),
    };
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let range = format!("from={}&to={}&granularity=hour", now - 7_200, now + 3_600);
    let names = format!(
        "/api/v1/analytics/query?dataset=dns.blocked_domains&group_by=domain&from={}&to={}",
        now - 86_400,
        now + 86_400
    );

    // One person blocked the name: it does not show.
    let (status, body) = get(web_addr, &names, &token).await;
    assert_eq!(status, 200, "{body}");
    assert!(!body.contains("ads.example"), "{body}");

    // Six more people of the group block it. People are counted by hash
    // bucket, a lower bound: with only three, two may share one and the
    // cell stays hidden.
    for (n, name) in (1u8..).zip(["tablet", "phone", "tv", "nas", "watch", "printer"]) {
        let device = admin
            .redeem(&acequia_core::control::RedeemInvite {
                code: admin
                    .create_invite(NewInvite {
                        target: NewInviteTarget::RandomPlaceholder,
                        max_uses: Some(1),
                        ttl: Duration::from_secs(3600),
                        groups: vec![group.id],
                        approval: acequia_coordinator::model::InviteApproval::None,
                    })
                    .await
                    .unwrap()
                    .1,
                name: acequia_core::DeviceName::try_from(name).unwrap(),
                public_key: acequia_core::DevicePublicKey::from([n; 32]),
                outbound_budget: u32::MAX,
            })
            .await
            .unwrap()
            .record
            .id();
        let answer = admin
            .submit_analytics(device, other_device_hour(hour, pin))
            .await
            .unwrap();
        tokio::time::timeout(PATIENCE, answer)
            .await
            .unwrap()
            .unwrap();
    }

    // By list and by group, within the hour.
    let (status, body) = get(
        web_addr,
        &format!("/api/v1/analytics/query?dataset=dns.blocks_by_list&group_by=time&group_by=group&group_by=list&{range}"),
        &token,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let result: serde_json::Value = serde_json::from_str(&body).unwrap();
    let rows = result["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{body}");
    assert_eq!(rows[0][3], 7, "seven lookups blocked by the list: {body}");
    assert_eq!(rows[0][4], 7, "by seven devices: {body}");
    let labels = result["labels"].as_object().unwrap();
    assert!(labels.values().any(|label| label == "ventas"));
    assert!(
        labels
            .values()
            .any(|label| label.as_str().unwrap().contains("(domains)"))
    );
    assert!(!body.contains("secret-token"));

    let (status, body) = get(web_addr, &names, &token).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("ads.example"), "seven people: {body}");

    // Nothing but the blocked name is stored, and no address.
    for (table, column) in [
        ("analytics_dns_domain_daily", "domain"),
        ("analytics_owners_daily", "key"),
        ("analytics_dns_list_hourly", "source"),
        ("analytics_dns_override_hourly", "entry"),
    ] {
        for text in analytics.texts(table, column).await.unwrap() {
            assert!(!text.contains("acme.example"), "{table}.{column}: {text}");
            assert!(
                text.parse::<std::net::IpAddr>().is_err(),
                "{table}.{column}: {text}"
            );
            assert!(!text.contains("127.0.0.1") && !text.contains("secret"));
        }
    }
    let audit = admin.audit_log(50).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|(_, _, action, _)| action == "analytics.read")
    );

    daemon.shutdown().await;
    let _ = web_stop.send(());
    web_task.await.unwrap();
    let _ = stop.send(());
    server_task.await.unwrap();
}
