//! Connectivity, traffic and policy analytics on the coordinator: report
//! sections land in their datasets only at the levels in force and are
//! judged on the people behind every dimension they reveal, dropped
//! senders are attributed as `Compiler::explain` decides and never
//! stored, rule tags follow the policy and on-demand pairs, presence adds
//! up across replicas, coordinator-held datasets (coverage, control
//! health, explain usage) are recorded, and alerts fire once per cooldown
//! with a signed webhook. The clock is moved by hand. Every test runs on
//! SQLite and on Postgres when `ACEQUIA_TEST_POSTGRES` names a server.

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]
#![expect(
    clippy::too_many_lines,
    reason = "each scenario reads top to bottom as the contract describes it"
)]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use acequia_coordinator::Coordinator;
use acequia_coordinator::analytics::{AnalyticsAckOutcome, AnalyticsStore, SessionEnd};
use acequia_coordinator::keys::IntegrationsKey;
use acequia_coordinator::model::{GroupName, UserName};
use acequia_coordinator::{WebhookDestinations, webhook_secret};
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, AlertSpec, AnalyticsDomainsSpec, AnalyticsQuery,
    AnalyticsResult, AnalyticsSettingsSpec, Change, Comparison, Dataset, Dimension, EventSelection,
    EventType, Granularity, Role, Submitted, Verdict, WebhookContent, WebhookCreated, WebhookSpec,
};
use acequia_core::control::analytics::{
    AnalyticsReport, ConnectivityHour, DnsHour, DnsLevel, DroppedSender, GroupPairsHour,
    GroupTraffic, HourReport, HourStamp, PROTOCOL_TCP, PolicyHour, RuleHit, Section, ServedPort,
    ServedPortsHour, TrafficHour, TrafficLevel, Volume,
};
use acequia_core::{DeviceId, GroupId, LocalId, RuleId};
use support::{Db, Harness, ManualClock};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

type Admin = Arc<Coordinator<ManualClock>>;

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
    sections_follow_levels_and_people,
    denials_are_attributed_like_explain_and_forgotten,
    rule_tags_follow_the_policy_and_pairs,
    presence_adds_up_across_a_failover,
    coordinator_datasets_are_recorded,
    alerts_fire_once_per_cooldown_with_a_signed_webhook,
);

async fn analytics_store(h: &Harness) -> AnalyticsStore {
    let url = h.postgres.clone().unwrap_or_else(|| {
        format!(
            "sqlite://{}?mode=rwc",
            h.dir.path().join("analytics.db").display()
        )
    });
    let store = AnalyticsStore::connect(&url, 4).await.unwrap();
    store.migrate().await.unwrap();
    store
}

async fn replica(h: &Harness) -> Admin {
    let admin = h.replica().await.with_analytics(analytics_store(h).await);
    admin.refresh_analytics_policy().await.unwrap();
    Arc::new(admin)
}

struct Person {
    device: DeviceId,
}

impl Person {
    async fn new(h: &Harness, name: &str, roles: &[Role]) -> Self {
        let user = h
            .admin
            .create_user(UserName::try_from(name).unwrap(), false, None)
            .await
            .unwrap();
        for &role in roles {
            h.admin
                .apply_as_operator(Change::RoleSet {
                    user: user.id,
                    role,
                    member: true,
                })
                .await
                .unwrap();
        }
        let device = h.device(&format!("{name}-laptop"), name).await;
        Self { device: device.id }
    }

    async fn call(&self, admin: &Admin, call: AdminCall) -> Result<AdminReply, AdminError> {
        admin.admin(self.device, call, &|_| false).await.result
    }

    async fn submit(&self, admin: &Admin, change: Change) -> Result<Submitted, AdminError> {
        let base_version = match self.call(admin, AdminCall::WhoAmI).await.unwrap() {
            AdminReply::WhoAmI(who) => who.policy_version,
            other => panic!("{other:?}"),
        };
        match self
            .call(
                admin,
                AdminCall::Submit {
                    change,
                    base_version,
                    note: String::new(),
                },
            )
            .await?
        {
            AdminReply::Submitted(submitted) => Ok(submitted),
            other => panic!("{other:?}"),
        }
    }

    async fn query(&self, admin: &Admin, query: AnalyticsQuery) -> AnalyticsResult {
        match self
            .call(admin, AdminCall::AnalyticsQuery(query))
            .await
            .unwrap()
        {
            AdminReply::AnalyticsResult(result) => *result,
            other => panic!("{other:?}"),
        }
    }
}

/// Settings with DNS counts, `k`, and the three domains, traffic at
/// `traffic`.
async fn collect_everything(admin: &Admin, owner: &Person, k: u8, traffic: TrafficLevel) {
    owner
        .submit(
            admin,
            Change::AnalyticsSettings(AnalyticsSettingsSpec {
                dns: DnsLevel::Counts,
                per_device: true,
                retention_days: 90,
                k,
                purpose: "Ver cómo se usa la red".to_owned(),
            }),
        )
        .await
        .unwrap();
    owner
        .submit(
            admin,
            Change::AnalyticsDomains(AnalyticsDomainsSpec {
                connectivity: true,
                traffic,
                policy: true,
            }),
        )
        .await
        .unwrap();
}

fn now(h: &Harness) -> i64 {
    acequia_coordinator::model::Clock::now(&h.clock).0
}

fn last_hour(h: &Harness) -> HourStamp {
    HourStamp(HourStamp::of_secs(now(h)).0 - 1)
}

fn day_query(h: &Harness, dataset: Dataset, group_by: &[Dimension]) -> AnalyticsQuery {
    AnalyticsQuery {
        dataset,
        from: now(h) - 2 * 86_400,
        to: now(h) + 3_600,
        granularity: Granularity::Day,
        group_by: group_by.to_vec(),
        group: None,
    }
}

/// Where `metric` sits among a result's values.
fn metric_at(result: &AnalyticsResult, metric: &str) -> Option<usize> {
    let dims = result.columns.len() - result.rows.first().map_or(0, |row| row.values.len());
    result
        .columns
        .iter()
        .position(|column| column.name == metric)
        .and_then(|at| at.checked_sub(dims))
}

/// The value of `metric` summed over every row of `result`.
fn total(result: &AnalyticsResult, metric: &str) -> i64 {
    metric_at(result, metric).map_or(0, |at| result.rows.iter().map(|row| row.values[at]).sum())
}

/// The value of `metric` in the row whose keys include `key`.
fn at_key(result: &AnalyticsResult, key: &str, metric: &str) -> Option<i64> {
    let at = metric_at(result, metric)?;
    result
        .rows
        .iter()
        .find(|row| row.keys.iter().any(|k| k == key))
        .map(|row| row.values[at])
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Submits one report of `device` and flushes; what it was answered.
async fn report(admin: &Admin, device: DeviceId, hours: Vec<HourReport>) -> Option<HourStamp> {
    let answer = admin
        .submit_analytics(device, AnalyticsReport { hours })
        .await
        .unwrap();
    admin.flush_analytics().await.unwrap();
    match answer.await {
        Ok(AnalyticsAckOutcome::Through(through)) => Some(through),
        Err(_) => None,
    }
}

async fn group(h: &Harness, name: &str) -> GroupId {
    h.admin
        .create_group(GroupName::try_from(name).unwrap(), BTreeSet::new())
        .await
        .unwrap()
        .id
}

/// An hour with every connectivity, traffic and policy section.
fn net_hour(hour: HourStamp, peers: GroupId, rule: RuleId) -> HourReport {
    HourReport {
        hour,
        policy_version: 2,
        dropped_hours: 0,
        sections: vec![
            Section::Dns(DnsHour {
                queries: 10,
                ..DnsHour::default()
            }),
            Section::Connectivity(ConnectivityHour {
                up_secs: 3_000,
                session_secs: 2_900,
                reconnects: 1,
                peer_minutes_direct: 40,
                peer_minutes_relayed: 10,
                rtt: vec![0, 0, 0, 0, 5],
                ..ConnectivityHour::default()
            }),
            Section::Traffic(TrafficHour {
                volumes: vec![Volume {
                    scope: 0,
                    protocol: PROTOCOL_TCP,
                    inbound: true,
                    bytes: 1_000,
                    packets: 10,
                }],
                admitted_rule: 7,
                dropped_no_rule: 2,
                ..TrafficHour::default()
            }),
            Section::ServedPorts(ServedPortsHour {
                ports: vec![ServedPort {
                    protocol: PROTOCOL_TCP,
                    port: 443,
                    flows: 2,
                }],
            }),
            Section::GroupPairs(GroupPairsHour {
                groups: vec![GroupTraffic {
                    group: peers,
                    bytes: 500,
                    flows: 3,
                }],
            }),
            Section::Policy(PolicyHour {
                hits: vec![RuleHit { rule, flows: 4 }],
                untagged: 1,
                dropped: Vec::new(),
            }),
        ],
    }
}

async fn sections_follow_levels_and_people(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    collect_everything(&admin, &olga, 3, TrafficLevel::CountsAndGroupPairs).await;
    let ventas = group(&h, "ventas").await;
    let devs = group(&h, "devs").await;
    let rule = RuleId::new(h.admin.org_id(), LocalId::from([4; 16]));
    let mut senders = Vec::new();
    // People are counted by bucket, and two may share one: whatever is
    // shown has well over `k` behind it.
    for name in [
        "ana", "bea", "carla", "dora", "elsa", "fabi", "gina", "hilda",
    ] {
        let device = h.device(&format!("{name}-pc"), name).await.id;
        h.admin.add_device_to_group(device, ventas).await.unwrap();
        senders.push(device);
    }
    let sending = i64::try_from(senders.len()).unwrap();
    // devs holds two people: under k = 3.
    for name in ["eva", "flor"] {
        let device = h.device(&format!("{name}-pc"), name).await.id;
        h.admin.add_device_to_group(device, devs).await.unwrap();
    }
    let mut joining = Vec::new();
    for name in ["gala", "ines", "juana", "karen", "lola", "mora"] {
        joining.push(h.device(&format!("{name}-pc"), name).await.id);
    }
    h.clock.advance(30 * 3_600);
    let hour = last_hour(&h);
    for &device in &senders {
        assert_eq!(
            report(&admin, device, vec![net_hour(hour, devs, rule)]).await,
            Some(hour)
        );
    }
    let sessions = olga
        .query(&admin, day_query(&h, Dataset::ConnectivitySessions, &[]))
        .await;
    assert_eq!(total(&sessions, "up_seconds"), sending * 3_000);
    assert_eq!(total(&sessions, "devices"), sending);
    let latency = olga
        .query(
            &admin,
            day_query(&h, Dataset::ConnectivityLatency, &[Dimension::Kind]),
        )
        .await;
    assert_eq!(at_key(&latency, "rtt/04", "samples"), Some(sending * 5));
    let ports = olga
        .query(
            &admin,
            day_query(&h, Dataset::TrafficServedPorts, &[Dimension::Port]),
        )
        .await;
    assert_eq!(at_key(&ports, "tcp/443", "flows"), Some(sending * 2));
    // People are a lower bound from owner buckets: fewer when two hash
    // alike.
    let people = at_key(&ports, "tcp/443", "people").unwrap();
    assert!((3..=sending).contains(&people), "{people}");
    let verdicts = olga
        .query(
            &admin,
            day_query(&h, Dataset::FilterVerdicts, &[Dimension::Kind]),
        )
        .await;
    assert_eq!(
        at_key(&verdicts, "dropped_no_rule", "packets"),
        Some(sending * 2)
    );
    let hits = olga
        .query(&admin, day_query(&h, Dataset::RuleHits, &[Dimension::Rule]))
        .await;
    assert_eq!(
        at_key(&hits, &hex(rule.local().as_bytes()), "flows"),
        Some(sending * 4)
    );
    // ventas to devs: many people send, two receive: folded.
    let pairs_query = day_query(
        &h,
        Dataset::TrafficGroupPairs,
        &[Dimension::Group, Dimension::PeerGroup],
    );
    let pairs = olga.query(&admin, pairs_query.clone()).await;
    assert!(
        at_key(&pairs, &hex(devs.local().as_bytes()), "bytes").is_none(),
        "{pairs:?}"
    );
    assert!(pairs.suppressed > 0);
    // Enough people in devs, then another hour: the pair shows.
    for device in joining {
        h.admin.add_device_to_group(device, devs).await.unwrap();
    }
    h.clock.advance(3_600);
    let next = last_hour(&h);
    for &device in &senders {
        report(&admin, device, vec![net_hour(next, devs, rule)]).await;
    }
    let pairs = olga.query(&admin, pairs_query).await;
    assert_eq!(
        at_key(&pairs, &hex(devs.local().as_bytes()), "bytes"),
        Some(sending * 2 * 500),
        "{pairs:?}"
    );
    // Lowered to counts: the group pairs of a later hour are refused, the
    // rest stored.
    olga.submit(
        &admin,
        Change::AnalyticsDomains(AnalyticsDomainsSpec {
            connectivity: true,
            traffic: TrafficLevel::Counts,
            policy: true,
        }),
    )
    .await
    .unwrap();
    h.clock.advance(3_600);
    let later = HourStamp::of_secs(now(&h));
    admin
        .submit_analytics(
            senders[0],
            AnalyticsReport {
                hours: vec![net_hour(later, devs, rule)],
            },
        )
        .await
        .unwrap();
    let flushed = admin.flush_analytics().await.unwrap();
    assert_eq!(flushed.accepted, 1);
    assert_eq!(flushed.refused, 1);
    // No stored key is a device.
    let store = admin.analytics_store().unwrap();
    let keys: Vec<String> = [
        store.texts("analytics_metric_hourly", "k1").await.unwrap(),
        store.texts("analytics_metric_hourly", "k2").await.unwrap(),
        store
            .texts("analytics_metric_sensitive_daily", "k1")
            .await
            .unwrap(),
    ]
    .concat();
    for device in &senders {
        let device = hex(device.local().as_bytes());
        assert!(keys.iter().all(|key| *key != device));
    }
}

async fn denials_are_attributed_like_explain_and_forgotten(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    collect_everything(&admin, &olga, 3, TrafficLevel::Counts).await;
    let servers = group(&h, "servers").await;
    let blocked = group(&h, "blocked").await;
    let mut receivers = Vec::new();
    // The organization's threshold counts the owners of the reporting
    // devices by bucket: well over `k`, so that some sharing one is fine.
    for n in 0..8 {
        let name = format!("srv{n}");
        let server = h.device(&format!("{name}-db"), &name).await.id;
        h.admin.add_device_to_group(server, servers).await.unwrap();
        receivers.push(server);
    }
    let mut senders = Vec::new();
    // Sixteen senders (all one hour holds), five per reason so the owner
    // buckets reach `k` with near certainty.
    for n in 0..16 {
        senders.push(h.device(&format!("pc{n}"), &format!("person{n}")).await.id);
    }
    for &sender in &senders[..5] {
        h.admin.add_device_to_group(sender, blocked).await.unwrap();
    }
    h.clock.advance(30 * 3_600);
    let org = h.admin.org_id();
    let allow = RuleId::new(org, LocalId::from([1; 16]));
    let deny = RuleId::new(org, LocalId::from([2; 16]));
    // The allowed port is drawn from a seed, and so are the ports the last
    // senders try; three of the senders are in the blocked group.
    let mut seed: u64 = 0x5eed_1234;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let ports = [22u16, 443, 5432];
    let allowed_port = ports[usize::try_from(next() % 3).unwrap()];
    let other_port = ports.iter().copied().find(|p| *p != allowed_port).unwrap();
    h.admin
        .set_policy(&format!(
            "@rule(\"{allow}\")\n@protocol(\"tcp\")\n@ports(\"{allowed_port}\")\n\
             permit (principal, action == Acequia::Action::\"connect\", \
             resource in Acequia::Group::\"{servers}\");\n\
             @rule(\"{deny}\")\nforbid (principal in Acequia::Group::\"{blocked}\", \
             action == Acequia::Action::\"connect\", resource);\n"
        ))
        .await
        .unwrap();
    let tries: Vec<(DeviceId, u16)> = senders
        .iter()
        .enumerate()
        .map(|(n, &sender)| {
            let port = match n {
                5..=9 => allowed_port,
                10..=14 => other_port,
                _ => ports[usize::try_from(next() % 3).unwrap()],
            };
            (sender, port)
        })
        .collect();
    // What explain says of every try, at every receiver.
    let mut expected: BTreeMap<(&str, String), (i64, BTreeSet<DeviceId>)> = BTreeMap::new();
    for &receiver in &receivers {
        for &(sender, port) in &tries {
            let explained = match olga
                .call(
                    &admin,
                    AdminCall::Explain {
                        from: sender,
                        to: receiver,
                        port: Some((acequia_core::Protocol::Tcp, port)),
                        at: None,
                    },
                )
                .await
                .unwrap()
            {
                AdminReply::Explanation(explanation) => *explanation,
                other => panic!("{other:?}"),
            };
            let (reason, rule) = match explained.verdict {
                Verdict::BlockedByRule => ("blocked", hex(deny.local().as_bytes())),
                Verdict::NotNow => ("not_now", String::new()),
                Verdict::Allowed => ("allowed", hex(allow.local().as_bytes())),
                Verdict::NoRule if !explained.other_ports.is_empty() => {
                    ("other_port", hex(allow.local().as_bytes()))
                }
                Verdict::NoRule => ("no_rule", String::new()),
            };
            let entry = expected.entry((reason, rule)).or_default();
            entry.0 += 1;
            entry.1.insert(sender);
        }
    }
    let hour = last_hour(&h);
    for &receiver in &receivers {
        let dropped = tries
            .iter()
            .map(|&(device, port)| DroppedSender {
                device,
                protocol: PROTOCOL_TCP,
                port,
                packets: 1,
            })
            .collect::<Vec<_>>();
        let report_hour = HourReport {
            hour,
            policy_version: 2,
            dropped_hours: 0,
            sections: vec![Section::Policy(PolicyHour {
                hits: Vec::new(),
                untagged: 0,
                dropped,
            })],
        };
        assert_eq!(
            report(&admin, receiver, vec![report_hour]).await,
            Some(hour)
        );
    }
    let denials = olga
        .query(
            &admin,
            AnalyticsQuery {
                dataset: Dataset::RuleDenials,
                from: hour.start_secs(),
                to: hour.start_secs() + 3_600,
                granularity: Granularity::Hour,
                group_by: vec![Dimension::Kind, Dimension::Rule],
                group: None,
            },
        )
        .await;
    let shown: BTreeMap<(String, String), i64> = denials
        .rows
        .iter()
        .map(|row| ((row.keys[0].clone(), row.keys[1].clone()), row.values[0]))
        .collect();
    // Every reason and rule explain gave is shown with exactly its count
    // when three or more people sent them; fewer fold away.
    for ((reason, rule), (count, who)) in &expected {
        let row = shown.get(&((*reason).to_owned(), rule.clone()));
        if who.len() >= 3 {
            assert_eq!(row, Some(count), "{reason} {rule}: {denials:?}");
        } else {
            assert!(
                row.is_none(),
                "{reason} {rule} shown for {} senders",
                who.len()
            );
        }
    }
    assert!(
        shown
            .keys()
            .all(|(reason, _)| reason == "other"
                || expected.keys().any(|(known, _)| known == reason))
    );
    assert!(expected.keys().any(|(reason, _)| *reason == "blocked"));
    assert!(expected.keys().any(|(reason, _)| *reason == "allowed"));
    assert!(expected.keys().any(|(reason, _)| *reason == "other_port"));
    // Senders never reach the store.
    let store = admin.analytics_store().unwrap();
    let keys: Vec<String> = [
        store.texts("analytics_metric_hourly", "k1").await.unwrap(),
        store.texts("analytics_metric_hourly", "k2").await.unwrap(),
        store.texts("analytics_owners_daily", "key").await.unwrap(),
    ]
    .concat();
    for sender in &senders {
        let sender = hex(sender.local().as_bytes());
        assert!(keys.iter().all(|key| !key.contains(&sender)));
    }
}

async fn rule_tags_follow_the_policy_and_pairs(h: Harness) {
    let admin = replica(&h).await;
    let ventas = group(&h, "ventas").await;
    let server = h.device("db", "srv").await.id;
    let laptop = h.device("ana-pc", "ana").await.id;
    let stranger = h.device("eva-pc", "eva").await.id;
    h.admin.add_device_to_group(laptop, ventas).await.unwrap();
    let org = h.admin.org_id();
    let grouped = RuleId::new(org, LocalId::from([1; 16]));
    let single = RuleId::new(org, LocalId::from([2; 16]));
    let group_permit = format!(
        "@rule(\"{grouped}\")\n@protocol(\"tcp\")\n@ports(\"22\")\n\
         permit (principal in Acequia::Group::\"{ventas}\", \
         action == Acequia::Action::\"connect\", resource == Acequia::Device::\"{server}\");\n"
    );
    let device_permit = format!(
        "@rule(\"{single}\")\n@protocol(\"udp\")\n@ports(\"53\")\n\
         permit (principal == Acequia::Device::\"{stranger}\", \
         action == Acequia::Action::\"connect\", resource == Acequia::Device::\"{server}\");\n"
    );
    h.admin.set_policy(&group_permit).await.unwrap();
    let tags = admin.rule_tags(server, &[]).await.unwrap();
    assert_eq!(tags.tags.len(), 1);
    assert_eq!(tags.tags[0].rule, grouped);
    assert_eq!(
        tags.tags[0].inbound.from,
        acequia_core::Subject::Group(ventas)
    );
    // A device-level permit reaches the server as an on-demand pair: its
    // tag comes with the pair, not with the netmap.
    h.admin
        .set_policy(&format!("{group_permit}{device_permit}"))
        .await
        .unwrap();
    let without = admin.rule_tags(server, &[]).await.unwrap();
    assert!(without.tags.iter().all(|tag| tag.rule == grouped));
    let with_pair = admin.rule_tags(server, &[stranger]).await.unwrap();
    assert!(with_pair.tags.iter().any(
        |tag| tag.rule == single && tag.inbound.from == acequia_core::Subject::Device(stranger)
    ));
    // The group grant ends: its tag goes with it.
    h.admin.set_policy(&device_permit).await.unwrap();
    let after = admin.rule_tags(server, &[stranger]).await.unwrap();
    assert_ne!(after.tags.len(), 0);
    assert!(after.tags.iter().all(|tag| tag.rule == single));
}

async fn presence_adds_up_across_a_failover(h: Harness) {
    let a = replica(&h).await;
    let b = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    collect_everything(&a, &olga, 3, TrafficLevel::Counts).await;
    h.clock.advance(30 * 3_600);
    b.refresh_analytics_policy().await.unwrap();
    // Five people: their owner buckets (64 of a keyed hash) give at least
    // three distinct ones, which `k` needs, with near certainty.
    let mut devices = Vec::new();
    for name in ["ana", "bea", "carla", "dora", "eva"] {
        devices.push(h.device(&format!("{name}-pc"), name).await.id);
    }
    let start = now(&h);
    // Each device is on replica a for 1 000 s; a goes away (its sessions
    // end) and they come back on b for 2 500 s.
    let mut on_a = Vec::new();
    for &device in &devices {
        on_a.push(a.presence_start(device).await.unwrap());
    }
    h.clock.advance(1_000);
    for presence in on_a {
        a.presence_end(&presence, SessionEnd::Closed);
    }
    a.flush_analytics().await.unwrap();
    h.clock.advance(5);
    let mut on_b = Vec::new();
    for &device in &devices {
        on_b.push(b.presence_start(device).await.unwrap());
    }
    h.clock.advance(1_200);
    // A flush while the sessions live counts them so far.
    b.flush_analytics().await.unwrap();
    h.clock.advance(1_300);
    for presence in on_b {
        b.presence_end(&presence, SessionEnd::Silent);
    }
    b.flush_analytics().await.unwrap();
    let presence = olga
        .query(
            &b,
            AnalyticsQuery {
                dataset: Dataset::ConnectivityPresence,
                from: start - 3_600,
                to: now(&h) + 3_600,
                granularity: Granularity::Hour,
                group_by: Vec::new(),
                group: None,
            },
        )
        .await;
    assert_eq!(total(&presence, "online_seconds"), 5 * (1_000 + 2_500));
    assert_eq!(total(&presence, "sessions_started"), 10);
    assert_eq!(total(&presence, "sessions_ended"), 10);
    let activity = olga
        .query(&b, day_query(&h, Dataset::ConnectivityActivity, &[]))
        .await;
    // Active once a day, whichever replica saw them.
    assert_eq!(total(&activity, "active_devices"), 5);
}

async fn coordinator_datasets_are_recorded(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    collect_everything(&admin, &olga, 3, TrafficLevel::Counts).await;
    h.clock.advance(30 * 3_600);
    let server = h.device("db", "srv").await.id;
    let laptop = h.device("ana-pc", "ana").await.id;
    let rule = RuleId::new(h.admin.org_id(), LocalId::from([3; 16]));
    h.admin
        .set_policy(&format!(
            "@rule(\"{rule}\")\n@name(\"Ana a la base\")\n\
             permit (principal == Acequia::Device::\"{laptop}\", \
             action == Acequia::Action::\"connect\", resource == Acequia::Device::\"{server}\");\n"
        ))
        .await
        .unwrap();
    for _ in 0..2 {
        olga.call(
            &admin,
            AdminCall::Explain {
                from: laptop,
                to: server,
                port: None,
                at: None,
            },
        )
        .await
        .unwrap();
    }
    admin.flush_analytics().await.unwrap();
    admin.maintain_analytics().await.unwrap();
    admin.record_control_health([9; 16]).await.unwrap();
    let explain = olga
        .query(
            &admin,
            day_query(&h, Dataset::ExplainUsage, &[Dimension::Kind]),
        )
        .await;
    assert_eq!(at_key(&explain, "allowed", "count"), Some(2));
    let coverage = olga
        .query(
            &admin,
            day_query(&h, Dataset::RuleCoverage, &[Dimension::Rule]),
        )
        .await;
    let key = hex(rule.local().as_bytes());
    assert_eq!(at_key(&coverage, &key, "senders"), Some(1));
    assert_eq!(at_key(&coverage, &key, "receivers"), Some(1));
    assert!(
        coverage
            .labels
            .iter()
            .any(|(_, name)| name == "Ana a la base"),
        "{coverage:?}"
    );
    let health = olga
        .query(
            &admin,
            day_query(&h, Dataset::ControlHealth, &[Dimension::Replica]),
        )
        .await;
    assert_eq!(health.rows.len(), 1);
}

/// An HTTP receiver on loopback recording the headers and bodies it gets.
/// One delivery the receiver took: its headers and body.
type Delivery = (Vec<(String, String)>, Vec<u8>);

struct Receiver {
    url: String,
    got: Arc<Mutex<Vec<Delivery>>>,
}

impl Receiver {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hooks", listener.local_addr().unwrap());
        let got = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&got);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let record = Arc::clone(&record);
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let head_end = loop {
                        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
                    let headers: Vec<(String, String)> = head
                        .split("\r\n")
                        .skip(1)
                        .filter_map(|line| line.split_once(':'))
                        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
                        .collect();
                    let length: usize = headers
                        .iter()
                        .find(|(n, _)| n == "content-length")
                        .and_then(|(_, v)| v.parse().ok())
                        .unwrap_or(0);
                    while buffer.len() < head_end + length {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = buffer[head_end..head_end + length].to_vec();
                    record.lock().unwrap().push((headers, body));
                    let reply = "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self { url, got }
    }

    /// The `analytics.alert` deliveries: headers, raw body.
    fn alerts(&self) -> Vec<Delivery> {
        self.got
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, body)| {
                serde_json::from_slice::<serde_json::Value>(body).unwrap()["type"]
                    == "analytics.alert"
            })
            .cloned()
            .collect()
    }
}

/// One hour of some devices, each reconnecting once.
async fn reconnecting(h: &Harness, admin: &Admin, devices: &[DeviceId]) {
    let hour = last_hour(h);
    for &device in devices {
        let report_hour = HourReport {
            hour,
            policy_version: 2,
            dropped_hours: 0,
            sections: vec![Section::Connectivity(ConnectivityHour {
                reconnects: 1,
                ..ConnectivityHour::default()
            })],
        };
        report(admin, device, vec![report_hour]).await;
    }
}

async fn alerts_fire_once_per_cooldown_with_a_signed_webhook(h: Harness) {
    let key = IntegrationsKey::generate().unwrap();
    let admin: Admin = Arc::new(
        h.replica()
            .await
            .with_analytics(analytics_store(&h).await)
            .with_webhooks(key, WebhookDestinations::Any)
            .await
            .unwrap(),
    );
    admin.refresh_analytics_policy().await.unwrap();
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let nico = Person::new(&h, "nico", &[Role::NetworkAdmin]).await;
    collect_everything(&admin, &olga, 3, TrafficLevel::Counts).await;
    let mut devices = Vec::new();
    for n in 0..10 {
        devices.push(h.device(&format!("pc{n}"), &format!("person{n}")).await.id);
    }
    h.clock.advance(30 * 3_600);
    let receiver = Receiver::start().await;
    let secret = match olga
        .call(
            &admin,
            AdminCall::WebhookCreate {
                spec: WebhookSpec {
                    name: "alertas".to_owned(),
                    url: receiver.url.clone(),
                    events: EventSelection::Only([EventType::AnalyticsAlert].into()),
                    content: WebhookContent::Identifiers,
                    enabled: true,
                },
                note: String::new(),
            },
        )
        .await
        .unwrap()
    {
        AdminReply::WebhookCreated(WebhookCreated::Active { secret, .. }) => {
            secret.expose().to_owned()
        }
        other => panic!("{other:?}"),
    };
    let spec = AlertSpec {
        name: "Muchas reconexiones".to_owned(),
        dataset: Dataset::ConnectivitySessions,
        metric: "reconnects".to_owned(),
        group: None,
        comparison: Comparison::Above,
        threshold: 2,
        window_hours: 6,
        cooldown_hours: 4,
        enabled: true,
    };
    // Network admins read alerts but do not set them.
    assert_eq!(
        nico.call(&admin, AdminCall::AnalyticsAlertCreate(spec.clone()))
            .await,
        Err(AdminError::Forbidden)
    );
    let alert = match olga
        .call(&admin, AdminCall::AnalyticsAlertCreate(spec))
        .await
        .unwrap()
    {
        AdminReply::AnalyticsAlert(alert) => *alert,
        other => panic!("{other:?}"),
    };
    // Five people reconnect once each: 5 > 2.
    reconnecting(&h, &admin, &devices[..5]).await;
    assert_eq!(admin.evaluate_analytics_alerts(true).await.unwrap(), 1);
    // Within the cooldown: nothing more.
    h.clock.advance(3_600);
    assert_eq!(admin.evaluate_analytics_alerts(true).await.unwrap(), 0);
    for _ in 0..10 {
        let round = admin.deliver_webhooks().await.unwrap();
        if round.attempted == 0 {
            break;
        }
    }
    let alerts = receiver.alerts();
    assert_eq!(alerts.len(), 1);
    let (headers, body) = &alerts[0];
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map_or("", |(_, v)| v.as_str())
    };
    assert!(webhook_secret::verify(
        &secret,
        header("webhook-id"),
        header("webhook-timestamp").parse().unwrap(),
        body,
        header("webhook-signature"),
    ));
    let json: serde_json::Value = serde_json::from_slice(body).unwrap();
    let data = &json["data"]["alert"];
    assert_eq!(data["metric"], "reconnects");
    assert_eq!(data["value"], 5);
    assert_eq!(data["id"], alert.id.local().to_string());
    // Identifiers only: the alert's name is not sent.
    assert!(data.get("name").is_none(), "{json}");
    let listed = async || match olga.call(&admin, AdminCall::AnalyticsAlerts).await.unwrap() {
        AdminReply::AnalyticsAlerts(alerts) => alerts,
        other => panic!("{other:?}"),
    };
    let first = listed().await[0].fired_at.unwrap();
    // After the cooldown, still above: it fires again, here on the flush
    // that stored the new hour (flushes evaluate when due).
    h.clock.advance(4 * 3_600);
    reconnecting(&h, &admin, &devices[5..]).await;
    admin.evaluate_analytics_alerts(true).await.unwrap();
    let again = listed().await;
    assert!(again[0].fired_at.unwrap() > first);
    assert!(again[0].last_value.unwrap() >= 5);
    for _ in 0..10 {
        let round = admin.deliver_webhooks().await.unwrap();
        if round.attempted == 0 {
            break;
        }
    }
    assert_eq!(receiver.alerts().len(), 2);
}

/// Costs of one hour with every connectivity, traffic and policy section
/// from `devices` devices: report size, submit, flush (attribution of the
/// dropped senders included) and the queries the app makes.
async fn costs(h: Harness, devices: usize) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    collect_everything(&admin, &olga, 5, TrafficLevel::CountsAndGroupPairs).await;
    let todos = group(&h, "todos").await;
    let peers = group(&h, "servidores").await;
    let rule = RuleId::new(h.admin.org_id(), LocalId::from([4; 16]));
    let mut ids = Vec::with_capacity(devices);
    for n in 0..devices {
        let device = h.device(&format!("pc-{n}"), &format!("p{n}")).await.id;
        h.admin.add_device_to_group(device, todos).await.unwrap();
        ids.push(device);
    }
    h.clock.advance(30 * 3_600);
    let hour = last_hour(&h);
    let one = net_hour(hour, peers, rule);
    let size = |hours: Vec<HourReport>| {
        acequia_core::control::encode_value(&AnalyticsReport { hours }, None)
            .unwrap()
            .len()
    };
    println!(
        "report bytes: one hour {}, 24 hours {}",
        size(vec![one.clone()]),
        size(vec![one.clone(); 24]),
    );
    let start = std::time::Instant::now();
    for &device in &ids {
        drop(
            admin
                .submit_analytics(
                    device,
                    AnalyticsReport {
                        hours: vec![one.clone()],
                    },
                )
                .await
                .unwrap(),
        );
    }
    let submitted = start.elapsed();
    let start = std::time::Instant::now();
    admin.flush_analytics().await.unwrap();
    println!(
        "{devices} devices, one hour each: submit {submitted:?}, flush {:?}",
        start.elapsed()
    );
    let start = std::time::Instant::now();
    for dataset in [
        Dataset::ConnectivitySessions,
        Dataset::ConnectivityLatency,
        Dataset::TrafficVolume,
        Dataset::TrafficServedPorts,
        Dataset::RuleHits,
        Dataset::RuleDenials,
    ] {
        olga.query(&admin, day_query(&h, dataset, &[])).await;
    }
    println!("six day queries {:?}", start.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement"]
async fn costs_sqlite() {
    costs(Harness::new(Db::Sqlite).await.unwrap(), 1_000).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement"]
async fn costs_postgres() {
    if let Some(harness) = Harness::new(Db::Postgres).await {
        costs(harness, 1_000).await;
    }
}
