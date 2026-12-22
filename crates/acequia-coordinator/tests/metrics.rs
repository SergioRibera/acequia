//! The metrics listener over a running replica: a node registers over
//! zudp, a scraper reads `/metrics`, and the exposition is well formed,
//! counts what happened and names nothing a node or the directory holds.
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

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::metrics::{MetricsServer, MetricsSettings};
use acequia_coordinator::model::InviteApproval;
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::{DeviceName, IpNetwork, StaticKeypair};
use acequia_session::{Credentials, Event, Session, SessionConfig};
use support::{Db, Harness, ManualClock};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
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
    a_scrape_counts_a_session_and_names_nothing,
    clients_outside_the_allowlist_are_refused,
);

const PATIENCE: Duration = Duration::from_secs(10);

async fn control(coordinator: Arc<Coordinator<ManualClock>>) -> (SocketAddr, oneshot::Sender<()>) {
    let key = StaticKeypair::from_secret(&[0x42; 32]);
    let server = Server::bind(
        coordinator,
        &key,
        ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            session_timeout: Duration::from_secs(5),
            revision_poll: Duration::from_millis(50),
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
    (addr, stop)
}

async fn metrics(
    coordinator: Arc<Coordinator<ManualClock>>,
    allow: Vec<IpNetwork>,
) -> (SocketAddr, oneshot::Sender<()>) {
    let server = MetricsServer::bind(MetricsSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        allow,
    })
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(server.run(coordinator, async {
        let _ = stopped.await;
    }));
    (addr, stop)
}

/// `GET /metrics` with `accept`; the status line and the body.
async fn scrape(addr: SocketAddr, accept: &str) -> (String, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "GET /metrics HTTP/1.1\r\nHost: metrics\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    (head.lines().next().unwrap().to_owned(), body.to_owned())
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

/// Every line is a comment the formats define or `name{labels} value`.
fn assert_well_formed(body: &str) {
    for line in body.lines() {
        if let Some(comment) = line.strip_prefix("# ") {
            assert!(
                comment.starts_with("HELP ") || comment.starts_with("TYPE ") || comment == "EOF",
                "unexpected comment: {line}"
            );
            continue;
        }
        let (series, value) = line.rsplit_once(' ').unwrap();
        assert!(
            value.parse::<f64>().is_ok() || value == "+Inf",
            "not a value: {line}"
        );
        let name = series.split('{').next().unwrap();
        assert!(
            name.starts_with("acequia_coordinator_")
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "bad name: {line}"
        );
        if let Some(labels) = series.strip_prefix(name) {
            assert!(
                labels.is_empty() || (labels.starts_with('{') && labels.ends_with('}')),
                "bad labels: {line}"
            );
        }
    }
}

fn value(body: &str, series: &str) -> f64 {
    body.lines()
        .find_map(|line| {
            let (name, value) = line.rsplit_once(' ')?;
            (name == series).then(|| value.parse().unwrap())
        })
        .unwrap_or_else(|| panic!("no series {series} in\n{body}"))
}

/// A node registered over zudp and streaming: its session, its device id
/// and its key in hex.
async fn streaming_node(
    h: &Harness,
    control_addr: SocketAddr,
) -> (
    Session,
    mpsc::Receiver<Event>,
    acequia_core::DeviceId,
    String,
) {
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
    let keypair = StaticKeypair::generate().unwrap();
    let key_hex = keypair
        .public()
        .iter()
        .fold(String::new(), |mut hex, byte| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
            hex
        });
    let config = SessionConfig {
        keepalive: Duration::from_millis(500),
        timeout: Duration::from_secs(5),
        ..SessionConfig::new(
            control_addr,
            StaticKeypair::from_secret(&[0x42; 32]).coordinator_key(),
            keypair,
        )
    };
    let (session, mut events) = Session::start(
        config,
        Credentials::Invite {
            code,
            name: DeviceName::try_from("metrics-node").unwrap(),
            org_key: Some(h.admin.org_key()),
        },
        None,
    );
    let device = until(&mut events, |event| match event {
        Event::Registered(registration) => Some(registration.record.id()),
        _ => None,
    })
    .await;
    until(&mut events, |event| {
        matches!(event, Event::Netmap { .. }).then_some(())
    })
    .await;
    (session, events, device, key_hex)
}

async fn a_scrape_counts_a_session_and_names_nothing(h: Harness) {
    let coordinator = Arc::new(h.replica().await);
    let (control_addr, _stop) = control(Arc::clone(&coordinator)).await;
    let (metrics_addr, _stop_metrics) =
        metrics(Arc::clone(&coordinator), MetricsSettings::default().allow).await;
    let (session, _events, device, key_hex) = streaming_node(&h, control_addr).await;

    let (status, body) = scrape(metrics_addr, "application/openmetrics-text").await;
    assert!(status.contains("200"), "{status}");
    assert!(body.ends_with("# EOF\n"));
    assert_well_formed(&body);
    assert!((value(&body, "acequia_coordinator_sessions{state=\"streaming\"}") - 1.0).abs() < 0.5);
    assert!(value(&body, "acequia_coordinator_handshakes_total") >= 1.0);
    assert!(value(&body, "acequia_coordinator_registrations_total") >= 1.0);
    assert!(
        value(
            &body,
            "acequia_coordinator_netmap_updates_total{kind=\"snapshot\"}"
        ) >= 1.0
    );
    assert!(
        value(
            &body,
            "acequia_coordinator_control_messages_total{direction=\"in\",kind=\"Redeem\"}"
        ) >= 1.0
    );
    assert!(
        value(
            &body,
            "acequia_coordinator_netmap_sync_seconds_count{trigger=\"session\"}"
        ) >= 1.0
    );
    assert!(
        value(
            &body,
            "acequia_coordinator_db_transactions_total{kind=\"read\",outcome=\"commit\"}"
        ) >= 1.0
    );
    assert!(value(&body, "acequia_coordinator_relay_clients") >= 1.0);
    assert!(body.contains(&format!(
        "acequia_coordinator_build_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(body.contains("acequia_coordinator_db_connections{state=\"max\"}"));

    // Nothing identifying: no id, key, name, domain or address.
    for secret in [
        device.to_string(),
        device.local().to_string(),
        h.admin.org_id().to_string(),
        h.admin.domain().to_string(),
        key_hex,
        "metrics-node".to_owned(),
        "127.0.0.1".to_owned(),
    ] {
        assert!(!body.contains(&secret), "the exposition names `{secret}`");
    }

    // The Prometheus text format names counters with their suffix.
    let (_, text) = scrape(metrics_addr, "text/plain").await;
    assert!(!text.contains("# EOF"));
    assert!(text.contains("# TYPE acequia_coordinator_handshakes_total counter"));
    assert_well_formed(&text);

    session.shutdown().await;
    tokio::time::timeout(PATIENCE, async {
        loop {
            let (_, body) = scrape(metrics_addr, "text/plain").await;
            if value(&body, "acequia_coordinator_sessions{state=\"streaming\"}") == 0.0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the session gauge returns to zero");
}

async fn clients_outside_the_allowlist_are_refused(h: Harness) {
    let coordinator = Arc::new(h.replica().await);
    let elsewhere = IpNetwork::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).unwrap();
    let (addr, _stop) = metrics(coordinator, vec![elsewhere]).await;
    let (status, body) = scrape(addr, "text/plain").await;
    assert!(status.contains("403"), "{status}");
    assert!(!body.contains("acequia_coordinator"));
}
