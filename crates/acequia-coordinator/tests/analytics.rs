//! Organization analytics on the coordinator (docs/analytics.md, phase 1):
//! the settings owners change, node reports counted exactly once per
//! device and hour across replicas, the levels and ranges a report is
//! judged against, the `k` threshold, audited reads and exports, and the
//! store's upkeep. The clock is moved by hand. Every test runs on SQLite
//! and on Postgres when `ACEQUIA_TEST_POSTGRES` names a server
//! (`just test-postgres`).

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

use std::collections::BTreeSet;
use std::sync::Arc;

use acequia_coordinator::Coordinator;
use acequia_coordinator::analytics::{AnalyticsAckOutcome, AnalyticsStore, source_id};
use acequia_coordinator::model::{GroupName, UserName};
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, AnalyticsQuery, AnalyticsResult, AnalyticsSettingsSpec,
    Change, Dataset, Dimension, Granularity, Role, Scope, Submitted, TokenCreated, TokenLifetime,
    TokenSpec,
};
use acequia_core::control::analytics::{
    AnalyticsReport, DnsDomainsHour, DnsHour, DnsLevel, DomainCount, HourReport, HourStamp,
    ListCount, Section,
};
use acequia_core::{BlocklistFormat, DeviceId, GroupId, UserId};
use sqlx::Connection as _;
use support::{Db, Harness, ManualClock};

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
    owners_set_analytics_and_rises_need_a_second_owner,
    one_person_sees_totals_and_lowers_the_minimum,
    reports_count_once_across_replicas_and_resends,
    levels_and_ranges_decide_what_is_stored,
    queries_keep_k_and_are_audited,
    a_list_one_person_hit_is_not_shown,
    groups_one_person_apart_are_not_both_shown,
    tables_of_an_earlier_version_move_to_their_schema,
    exports_and_upkeep,
    the_api_answers_within_scopes,
);

const LIST_URL: &str = "https://lists.example/secret-token/ads.txt";
const PIN: [u8; 32] = [7; 32];

/// The analytics store of `h`: a file beside the SQLite test database
/// (shared by replicas), the same database on Postgres.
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
    user: UserId,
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
        Self {
            user: user.id,
            device: device.id,
        }
    }

    async fn call(&self, admin: &Admin, call: AdminCall) -> Result<AdminReply, AdminError> {
        admin.admin(self.device, call, &|_| false).await.result
    }

    async fn submit(
        &self,
        admin: &Admin,
        spec: AnalyticsSettingsSpec,
    ) -> Result<Submitted, AdminError> {
        let base_version = match self.call(admin, AdminCall::WhoAmI).await.unwrap() {
            AdminReply::WhoAmI(who) => who.policy_version,
            other => panic!("{other:?}"),
        };
        match self
            .call(
                admin,
                AdminCall::Submit {
                    change: Change::AnalyticsSettings(spec),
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

    async fn query(
        &self,
        admin: &Admin,
        query: AnalyticsQuery,
    ) -> Result<AnalyticsResult, AdminError> {
        match self.call(admin, AdminCall::AnalyticsQuery(query)).await? {
            AdminReply::AnalyticsResult(result) => Ok(*result),
            other => panic!("{other:?}"),
        }
    }
}

fn spec(dns: DnsLevel, k: u8) -> AnalyticsSettingsSpec {
    AnalyticsSettingsSpec {
        dns,
        per_device: false,
        retention_days: 90,
        k,
        purpose: "Saber qué bloquea el filtro".to_owned(),
    }
}

fn hour_report(hour: HourStamp, queries: u32, blocked: u32, domains: &[&str]) -> HourReport {
    let mut sections = vec![Section::Dns(DnsHour {
        queries,
        blocked,
        lists: vec![ListCount { pin: PIN, blocked }],
        ..DnsHour::default()
    })];
    if !domains.is_empty() {
        sections.push(Section::DnsDomains(DnsDomainsHour {
            domains: domains
                .iter()
                .map(|name| DomainCount {
                    name: (*name).to_owned(),
                    pin: PIN,
                    hits: 2,
                })
                .collect(),
        }));
    }
    HourReport {
        hour,
        policy_version: 1,
        dropped_hours: 0,
        sections,
    }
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

fn now_hour(h: &Harness) -> HourStamp {
    HourStamp::of_secs(acequia_coordinator::model::Clock::now(&h.clock).0)
}

fn day_query(h: &Harness, dataset: Dataset, group_by: &[Dimension]) -> AnalyticsQuery {
    let now = acequia_coordinator::model::Clock::now(&h.clock).0;
    AnalyticsQuery {
        dataset,
        from: now - 2 * 86_400,
        to: now + 3_600,
        granularity: Granularity::Day,
        group_by: group_by.to_vec(),
        group: None,
    }
}

/// The value of `metric` summed over every row of `result`.
fn total(result: &AnalyticsResult, metric: &str) -> i64 {
    let dims = result.columns.len() - result.rows.first().map_or(0, |row| row.values.len());
    let at = result
        .columns
        .iter()
        .position(|column| column.name == metric)
        .unwrap()
        - dims;
    result.rows.iter().map(|row| row.values[at]).sum()
}

/// A group with a pinned list.
async fn listed_group(h: &Harness, name: &str) -> GroupId {
    let group = h
        .admin
        .create_group(GroupName::try_from(name).unwrap(), BTreeSet::new())
        .await
        .unwrap();
    h.admin
        .assign_blocklist(group.id, LIST_URL, BlocklistFormat::Hosts, Some(PIN))
        .await
        .unwrap();
    group.id
}

async fn owners_set_analytics_and_rises_need_a_second_owner(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let nico = Person::new(&h, "nico", &[Role::NetworkAdmin]).await;
    let mona = Person::new(&h, "mona", &[]).await;
    // Nothing collected yet: the policy says so.
    let policy = admin
        .analytics_policies()
        .unwrap()
        .borrow()
        .clone()
        .unwrap();
    assert_eq!(policy.version, 0);
    assert_eq!(policy.dns_at(i64::MAX), DnsLevel::Off);

    for other in [&nico, &mona] {
        assert_eq!(
            other.submit(&admin, spec(DnsLevel::Counts, 5)).await,
            Err(AdminError::Forbidden)
        );
    }
    let mut no_purpose = spec(DnsLevel::Counts, 5);
    no_purpose.purpose.clear();
    assert!(matches!(
        olga.submit(&admin, no_purpose).await,
        Err(AdminError::Invalid(_))
    ));
    let bad_k = spec(DnsLevel::Counts, 0);
    assert!(matches!(
        olga.submit(&admin, bad_k).await,
        Err(AdminError::Invalid(_))
    ));

    // A sole owner applies at once; counts start at the next full hour.
    let applied_at = acequia_coordinator::model::Clock::now(&h.clock).0;
    assert!(matches!(
        olga.submit(&admin, spec(DnsLevel::Counts, 5))
            .await
            .unwrap(),
        Submitted::Applied { .. }
    ));
    let policy = admin
        .analytics_policies()
        .unwrap()
        .borrow()
        .clone()
        .unwrap();
    assert_eq!(policy.version, 1);
    assert_eq!(policy.dns().unwrap().level, DnsLevel::Counts.code());
    assert_eq!(
        policy.dns().unwrap().from,
        HourStamp::of_secs(applied_at).next().start_secs()
    );
    assert_eq!(policy.purpose, "Saber qué bloquea el filtro");
    match nico
        .call(&admin, AdminCall::AnalyticsSettings)
        .await
        .unwrap()
    {
        AdminReply::AnalyticsSettings(view) => {
            assert_eq!(view.version, 1);
            assert_eq!(view.spec.dns, DnsLevel::Counts);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        mona.call(&admin, AdminCall::AnalyticsSettings).await,
        Err(AdminError::Forbidden)
    );

    // With two owners a rise is a request the other approves; it collects
    // names a day after it applied.
    let oscar = Person::new(&h, "oscar", &[Role::Owner]).await;
    let Submitted::Requested { id, .. } = olga
        .submit(&admin, spec(DnsLevel::CountsAndDomains, 5))
        .await
        .unwrap()
    else {
        panic!("a rise with two owners is a request");
    };
    assert_eq!(
        olga.call(&admin, AdminCall::Approve { id }).await,
        Err(AdminError::SelfApproval)
    );
    h.clock.advance(600);
    let approved_at = acequia_coordinator::model::Clock::now(&h.clock).0;
    oscar.call(&admin, AdminCall::Approve { id }).await.unwrap();
    let policy = admin
        .analytics_policies()
        .unwrap()
        .borrow()
        .clone()
        .unwrap();
    assert_eq!(policy.version, 2);
    let from = policy.dns().unwrap().from;
    assert!(from >= approved_at + 24 * 3_600 && from % 3_600 == 0);

    // Lowering applies at once, even with two owners.
    assert!(matches!(
        oscar
            .submit(&admin, spec(DnsLevel::Counts, 5))
            .await
            .unwrap(),
        Submitted::Applied { .. }
    ));
    let policy = admin
        .analytics_policies()
        .unwrap()
        .borrow()
        .clone()
        .unwrap();
    assert_eq!(policy.version, 3);
    assert_eq!(
        policy.dns().unwrap().from,
        acequia_coordinator::model::Clock::now(&h.clock).0
    );
    // The history names each change.
    match olga
        .call(
            &admin,
            AdminCall::History {
                before: None,
                rule: None,
                author: None,
            },
        )
        .await
        .unwrap()
    {
        AdminReply::History(versions) => {
            let summaries: Vec<&str> = versions.iter().map(|v| v.summary.as_str()).collect();
            assert!(
                summaries.iter().any(|s| s.contains("Off → Counts")),
                "{summaries:?}"
            );
            assert!(
                summaries
                    .iter()
                    .any(|s| s.contains("Counts → Counts and domains")),
                "{summaries:?}"
            );
        }
        other => panic!("{other:?}"),
    }
    let _ = olga.user;
}

/// A network of one person: the organization's totals are always shown,
/// lists and names only once an owner lowers the minimum to one, which
/// members are told.
async fn one_person_sees_totals_and_lowers_the_minimum(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    olga.submit(&admin, spec(DnsLevel::CountsAndDomains, 5))
        .await
        .unwrap();
    let device = h.device("laptop", "olga").await.id;
    h.clock.advance(26 * 3_600);
    let hour = HourStamp(now_hour(&h).0 - 1);
    report(
        &admin,
        device,
        vec![hour_report(hour, 50, 4, &["ads.example"])],
    )
    .await;

    let totals = day_query(&h, Dataset::DnsQueries, &[Dimension::Time]);
    let lists = day_query(&h, Dataset::DnsBlocksByList, &[Dimension::List]);
    let names = day_query(&h, Dataset::DnsBlockedDomains, &[Dimension::Domain]);
    let shown = olga.query(&admin, totals.clone()).await.unwrap();
    assert_eq!(total(&shown, "queries"), 50);
    assert_eq!(shown.suppressed, 0);
    for query in [&lists, &names] {
        let hidden = olga.query(&admin, query.clone()).await.unwrap();
        assert_eq!(hidden.rows, [], "{query:?}");
        assert_eq!(hidden.suppressed, 1);
    }
    let policies = admin.analytics_policies().unwrap();
    let policy = || policies.borrow().clone().unwrap();
    assert!(!policy().shows_few());

    olga.submit(&admin, spec(DnsLevel::CountsAndDomains, 1))
        .await
        .unwrap();
    assert!(policy().shows_few());
    for query in [totals, lists, names] {
        let shown = olga.query(&admin, query.clone()).await.unwrap();
        assert_eq!(shown.rows.len(), 1, "{query:?}");
    }

    // With nothing collected there is nothing to tell of.
    olga.submit(&admin, spec(DnsLevel::Off, 1)).await.unwrap();
    assert!(!policy().shows_few());
    assert!(!policy().collects());

    // Under three it needs the other owner; three does not.
    olga.submit(&admin, spec(DnsLevel::Off, 5)).await.unwrap();
    Person::new(&h, "oscar", &[Role::Owner]).await;
    assert!(matches!(
        olga.submit(&admin, spec(DnsLevel::Off, 3)).await.unwrap(),
        Submitted::Applied { .. }
    ));
    assert!(matches!(
        olga.submit(&admin, spec(DnsLevel::Off, 2)).await.unwrap(),
        Submitted::Requested { .. }
    ));
}

async fn reports_count_once_across_replicas_and_resends(h: Harness) {
    let a = replica(&h).await;
    let b = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    olga.submit(&a, spec(DnsLevel::Counts, 3)).await.unwrap();
    let devices: Vec<DeviceId> = [
        h.device("d1", "ana").await.id,
        h.device("d2", "bea").await.id,
        h.device("d3", "carla").await.id,
    ]
    .to_vec();
    h.clock.advance(8 * 3_600);
    let hour = HourStamp(now_hour(&h).0 - 1);

    // The same hour to both replicas, and again after its ack: once.
    assert_eq!(
        report(&a, devices[0], vec![hour_report(hour, 10, 1, &[])]).await,
        Some(hour)
    );
    assert_eq!(
        report(&b, devices[0], vec![hour_report(hour, 10, 1, &[])]).await,
        Some(hour)
    );
    assert_eq!(
        report(&a, devices[0], vec![hour_report(hour, 10, 1, &[])]).await,
        Some(hour)
    );

    // Two replicas holding the same hour in their queues at once.
    let first = a
        .submit_analytics(
            devices[1],
            AnalyticsReport {
                hours: vec![hour_report(hour, 20, 0, &[])],
            },
        )
        .await
        .unwrap();
    let second = b
        .submit_analytics(
            devices[1],
            AnalyticsReport {
                hours: vec![hour_report(hour, 20, 0, &[])],
            },
        )
        .await
        .unwrap();
    let (flushed_a, flushed_b) = tokio::join!(a.flush_analytics(), b.flush_analytics());
    let (flushed_a, flushed_b) = (flushed_a.unwrap(), flushed_b.unwrap());
    assert_eq!(flushed_a.accepted + flushed_b.accepted, 1);
    assert_eq!(flushed_a.duplicates + flushed_b.duplicates, 1);
    assert!(first.await.is_ok() && second.await.is_ok());

    // A replica that dies before its flush acknowledged nothing: the node
    // sends again elsewhere and it counts once.
    let lost = a
        .submit_analytics(
            devices[2],
            AnalyticsReport {
                hours: vec![hour_report(hour, 30, 0, &[])],
            },
        )
        .await
        .unwrap();
    drop(a);
    assert!(lost.await.is_err(), "nothing answered before a flush");
    assert_eq!(
        report(&b, devices[2], vec![hour_report(hour, 30, 0, &[])]).await,
        Some(hour)
    );

    // Random interleavings of resends over both replicas never count an
    // hour twice.
    let c = replica(&h).await;
    let mut seed = 0x9e37_79b9_u64;
    let mut sent = BTreeSet::new();
    for _ in 0..40 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let back = u32::try_from(seed % 5).unwrap() + 2;
        let target = if seed & 1 == 0 { &b } else { &c };
        let at = HourStamp(now_hour(&h).0 - back);
        let device = devices[usize::try_from(seed >> 8).unwrap() % 3];
        target
            .submit_analytics(
                device,
                AnalyticsReport {
                    hours: vec![hour_report(at, 1, 0, &[])],
                },
            )
            .await
            .unwrap();
        if seed & 4 == 0 {
            target.flush_analytics().await.unwrap();
        }
        sent.insert((device, at));
    }
    b.flush_analytics().await.unwrap();
    c.flush_analytics().await.unwrap();

    // Each device's cursor only moves forward, so an older hour sent after
    // a newer one is refused: at most one count per (device, hour).
    let queries = b
        .analytics_store()
        .unwrap()
        .org_total("analytics_dns_hourly", "queries")
        .await
        .unwrap();
    assert!(queries <= 10 + 20 + 30 + i64::try_from(sent.len()).unwrap());
    assert!(
        queries >= 60,
        "the first hour of each device counted: {queries}"
    );
    let rows = b.analytics_store().unwrap().table_rows().await.unwrap();
    assert_eq!(rows["analytics_cursor"], 3);
}

async fn levels_and_ranges_decide_what_is_stored(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let group = listed_group(&h, "ventas").await;
    let device = h.device("d1", "ana").await.id;
    h.admin.add_device_to_group(device, group).await.unwrap();
    let before = now_hour(&h);

    // Off: nothing is taken, but the node is answered and drops the hour.
    assert_eq!(
        report(&admin, device, vec![hour_report(before, 5, 1, &[])]).await,
        Some(before)
    );
    olga.submit(&admin, spec(DnsLevel::Counts, 3))
        .await
        .unwrap();
    h.clock.advance(3 * 3_600);
    let hour = HourStamp(now_hour(&h).0 - 1);
    let store = admin.analytics_store().unwrap();
    // Names at the counts level are refused; counts are stored.
    report(
        &admin,
        device,
        vec![hour_report(hour, 9, 2, &["ads.example"])],
    )
    .await;
    assert_eq!(
        store
            .texts("analytics_dns_domain_daily", "domain")
            .await
            .unwrap(),
        Vec::<String>::new()
    );
    // Too old, ahead of the clock, implausible: answered, not stored.
    let ancient = HourStamp(hour.0 - 8 * 24);
    assert_eq!(
        report(&admin, device, vec![hour_report(ancient, 1, 0, &[])]).await,
        Some(ancient)
    );
    let ahead = HourStamp(hour.0 + 5);
    assert_eq!(
        report(&admin, device, vec![hour_report(ahead, 1, 0, &[])]).await,
        Some(ahead)
    );
    let mut huge = hour_report(HourStamp(hour.0 + 1), 0, 0, &[]);
    huge.sections = vec![Section::Dns(DnsHour {
        queries: 5_000_000,
        ..DnsHour::default()
    })];
    report(&admin, device, vec![huge]).await;
    // Before the device existed.
    let late = h.device("d2", "bea").await.id;
    assert_eq!(
        report(
            &admin,
            late,
            vec![hour_report(HourStamp(before.0 - 3), 1, 0, &[])]
        )
        .await,
        Some(HourStamp(before.0 - 3))
    );
    let rows = store.table_rows().await.unwrap();
    // Organization total and the group: one hour.
    assert_eq!(rows["analytics_dns_hourly"], 2);
    // The list is stored by its source id, never its URL.
    let sources = store
        .texts("analytics_dns_list_hourly", "source")
        .await
        .unwrap();
    assert!(
        sources
            .iter()
            .all(|source| *source == source_id(LIST_URL, BlocklistFormat::Hosts))
    );
    let labels = store
        .texts("analytics_blocklist_pins", "label")
        .await
        .unwrap();
    assert_eq!(labels, vec!["https://lists.example (hosts)".to_owned()]);
    assert_eq!(
        admin
            .metrics()
            .analytics_blocked("https://lists.example (hosts)"),
        2
    );
}

/// Devices of `people` report an hour of 50 lookups each.
async fn people_report(h: &Harness, admin: &Admin, people: &[&str], groups: &[GroupId]) {
    let hour = HourStamp(now_hour(h).0 - 1);
    for person in people {
        let device = h.device(&format!("{person}-pc"), person).await.id;
        for &group in groups {
            h.admin.add_device_to_group(device, group).await.unwrap();
        }
        // Registered now; the hour before counts for nobody.
        report(admin, device, vec![hour_report(hour.next(), 50, 4, &[])]).await;
    }
}

const OUTSIDERS: [&str; 12] = [
    "uma", "vera", "walt", "xena", "yago", "zoe", "saul", "tina", "rosa", "quim", "paco", "nora",
];

/// Devices of people in no group: enough that a group is far from the
/// whole organization.
async fn outsiders(h: &Harness) -> Vec<DeviceId> {
    let mut devices = Vec::new();
    for person in OUTSIDERS {
        devices.push(h.device(&format!("{person}-pc"), person).await.id);
    }
    devices
}

/// Each of `devices` reports ten lookups in `hour`, none blocked.
async fn quiet_reports(admin: &Admin, devices: &[DeviceId], hour: HourStamp) {
    for &device in devices {
        let mut quiet = hour_report(hour, 10, 0, &[]);
        quiet.sections = vec![Section::Dns(DnsHour {
            queries: 10,
            ..DnsHour::default()
        })];
        report(admin, device, vec![quiet]).await;
    }
}

async fn groups_one_person_apart_are_not_both_shown(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    olga.submit(&admin, spec(DnsLevel::Counts, 3))
        .await
        .unwrap();
    let team = listed_group(&h, "team").await;
    let team_and_boss = listed_group(&h, "team and boss").await;
    h.clock.advance(2 * 3_600);
    let team_people = ["ana", "bea", "carla", "dora", "eva", "fede", "gala"];
    people_report(&h, &admin, &team_people, &[team, team_and_boss]).await;
    people_report(&h, &admin, &["boss"], &[team_and_boss]).await;
    people_report(&h, &admin, &OUTSIDERS, &[]).await;

    let by_group = day_query(&h, Dataset::DnsQueries, &[Dimension::Group]);
    let shown = olga.query(&admin, by_group.clone()).await.unwrap();
    assert_eq!(shown.rows.len(), 1, "{:?}", shown.rows);
    assert_eq!(shown.rows[0].values[0], 8 * 50);
    assert_eq!(shown.suppressed, 1);
    // Asking for one of them alone tells no more.
    for (group, queries) in [(team, None), (team_and_boss, Some(8 * 50))] {
        let mut one = day_query(&h, Dataset::DnsQueries, &[]);
        one.group = Some(group);
        let result = olga.query(&admin, one).await.unwrap();
        assert_eq!(result.rows.first().map(|row| row.values[0]), queries);
        assert_eq!(result.suppressed, u32::from(queries.is_none()));
    }
    // Suspending the one between them brings neither figure out.
    let boss = h.admin.user("boss").await.unwrap().id;
    assert!(h.admin.suspend_user(boss).await.unwrap());
    let shown = olga.query(&admin, by_group).await.unwrap();
    assert_eq!(shown.rows.len(), 1, "{:?}", shown.rows);
    assert_eq!(shown.rows[0].values[0], 8 * 50);
    assert_eq!(shown.suppressed, 1);
}

async fn tables_of_an_earlier_version_move_to_their_schema(h: Harness) {
    let Some(url) = h.postgres.clone() else {
        return;
    };
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    olga.submit(&admin, spec(DnsLevel::Counts, 3))
        .await
        .unwrap();
    h.clock.advance(2 * 3_600);
    people_report(&h, &admin, &OUTSIDERS, &[]).await;
    let schema = acequia_coordinator::analytics::SCHEMA;
    let mut db = sqlx::AnyConnection::connect(&url).await.unwrap();
    let tables = async |db: &mut sqlx::AnyConnection, schema: &str| -> Vec<String> {
        sqlx::query_scalar(
            "SELECT CAST(tablename AS TEXT) FROM pg_tables WHERE schemaname = $1 ORDER BY 1",
        )
        .bind(schema.to_owned())
        .fetch_all(db)
        .await
        .unwrap()
    };
    let before = tables(&mut db, schema).await;
    let directory = tables(&mut db, "public").await;
    assert!(before.iter().any(|name| name.contains("_p")), "{before:?}");
    // As the version before kept them.
    for table in &before {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER TABLE {schema}.{table} SET SCHEMA public"
        )))
        .execute(&mut db)
        .await
        .unwrap();
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP SCHEMA {schema}")))
        .execute(&mut db)
        .await
        .unwrap();

    let (one, two) = tokio::join!(replica(&h), replica(&h));
    assert_eq!(tables(&mut db, schema).await, before);
    assert_eq!(tables(&mut db, "public").await, directory);
    for admin in [one, two] {
        let total_now = olga
            .query(&admin, day_query(&h, Dataset::DnsQueries, &[]))
            .await
            .unwrap();
        assert_eq!(total(&total_now, "queries"), 12 * 50);
    }
    db.close().await.unwrap();
}

async fn queries_keep_k_and_are_audited(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let aida = Person::new(&h, "aida", &[Role::Auditor]).await;
    let pablo = Person::new(&h, "pablo", &[Role::PeopleAdmin]).await;
    let mona = Person::new(&h, "mona", &[]).await;
    olga.submit(&admin, spec(DnsLevel::CountsAndDomains, 3))
        .await
        .unwrap();
    let ventas = listed_group(&h, "ventas").await;
    let solo = listed_group(&h, "solo").await;
    // Three people in ventas, one person with four devices in solo.
    // Five people: their owner buckets (a lower bound of the people) reach
    // three whatever the hash does with them.
    let mut ventas_devices = Vec::new();
    for person in ["ana", "bea", "carla", "dora", "eva"] {
        let device = h.device(&format!("{person}-pc"), person).await.id;
        h.admin.add_device_to_group(device, ventas).await.unwrap();
        ventas_devices.push(device);
    }
    let mut solo_devices = Vec::new();
    for n in 0..4 {
        let device = h.device(&format!("dani-{n}"), "dani").await.id;
        h.admin.add_device_to_group(device, solo).await.unwrap();
        solo_devices.push(device);
    }
    let others = outsiders(&h).await;
    // Past the day's delay for names.
    h.clock.advance(26 * 3_600);
    let hour = HourStamp(now_hour(&h).0 - 1);
    quiet_reports(&admin, &others, hour).await;
    for (n, &device) in ventas_devices.iter().enumerate() {
        let names: &[&str] = if n == 0 || n == 1 {
            &["ads.example", "only-two.example"]
        } else {
            &["ads.example"]
        };
        report(&admin, device, vec![hour_report(hour, 50, 4, names)]).await;
    }
    for &device in &solo_devices {
        report(
            &admin,
            device,
            vec![hour_report(hour, 50, 4, &["dani.example"])],
        )
        .await;
    }

    let by_group = day_query(
        &h,
        Dataset::DnsBlocksByList,
        &[Dimension::Group, Dimension::List],
    );
    let result = aida.query(&admin, by_group.clone()).await.unwrap();
    // Ventas passes; solo (one person behind four devices) is folded and
    // its `other` cell, one person too, is not shown.
    assert_eq!(result.rows.len(), 1, "{:?}", result.rows);
    assert_eq!(result.rows[0].values[0], 20);
    assert_eq!(result.suppressed, 1);
    assert!(result.labels.iter().any(|(_, name)| name == "ventas"));
    assert!(
        result
            .labels
            .iter()
            .any(|(_, name)| name == "https://lists.example (hosts)")
    );
    // The organization total counts every device.
    let total_result = aida
        .query(
            &admin,
            day_query(&h, Dataset::DnsQueries, &[Dimension::Time]),
        )
        .await
        .unwrap();
    assert_eq!(total(&total_result, "queries"), 450 + 12 * 10);
    assert_eq!(total_result.coverage.devices_reporting, 9 + 12);

    // Names: only one blocked by at least three people.
    let names = aida
        .query(
            &admin,
            day_query(&h, Dataset::DnsBlockedDomains, &[Dimension::Domain]),
        )
        .await
        .unwrap();
    let shown: Vec<&str> = names.rows.iter().map(|row| row.keys[0].as_str()).collect();
    // Names blocked by fewer people only ever show folded into `other`
    // (here the two people of one name and the one of another, together
    // three).
    assert!(shown.contains(&"ads.example"), "{shown:?}");
    assert!(
        shown
            .iter()
            .all(|name| *name == "ads.example" || *name == "other"),
        "{shown:?}"
    );
    // Nothing but blocked names is stored, and no address.
    let store = admin.analytics_store().unwrap();
    let stored: BTreeSet<String> = store
        .texts("analytics_dns_domain_daily", "domain")
        .await
        .unwrap()
        .into_iter()
        .collect();
    let reported: BTreeSet<String> = ["ads.example", "only-two.example", "dani.example"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(stored.is_subset(&reported));
    for (table, column) in [
        ("analytics_owners_daily", "key"),
        ("analytics_dns_list_hourly", "source"),
        ("analytics_dns_override_hourly", "entry"),
    ] {
        for text in store.texts(table, column).await.unwrap() {
            assert!(
                text.parse::<std::net::IpAddr>().is_err(),
                "{table}.{column}: {text}"
            );
            assert!(!text.contains("secret-token"));
        }
    }

    // Who reads: owners, network admins, auditors; not people admins or
    // members. Per device needs the organization to keep it.
    for refused in [&pablo, &mona] {
        assert_eq!(
            refused.query(&admin, by_group.clone()).await,
            Err(AdminError::Forbidden)
        );
    }
    let per_device = day_query(&h, Dataset::DnsDevice, &[Dimension::Device]);
    assert!(matches!(
        olga.query(&admin, per_device).await,
        Err(AdminError::Invalid(problems)) if problems[0].message.starts_with("tier_not_allowed")
    ));
    let mut old = by_group.clone();
    old.from -= 200 * 86_400;
    assert!(matches!(
        olga.query(&admin, old).await,
        Err(AdminError::Invalid(problems)) if problems[0].message.starts_with("range_out_of_retention")
    ));

    // Every read is audited; identical reads within ten minutes are one
    // entry.
    let reads = |log: &[(
        acequia_coordinator::model::Timestamp,
        UserId,
        String,
        String,
    )]| {
        log.iter()
            .filter(|(_, _, action, _)| action == "analytics.read")
            .count()
    };
    let before = reads(&h.admin.audit_log(100).await.unwrap());
    aida.query(&admin, by_group.clone()).await.unwrap();
    aida.query(&admin, by_group.clone()).await.unwrap();
    assert_eq!(reads(&h.admin.audit_log(100).await.unwrap()), before);
    h.clock.advance(601);
    aida.query(&admin, by_group).await.unwrap();
    assert_eq!(reads(&h.admin.audit_log(100).await.unwrap()), before + 1);
}

/// Rows split by list are judged by that list's own people: a list only
/// one person hit stays hidden however many people blocked the domain.
async fn a_list_one_person_hit_is_not_shown(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let aida = Person::new(&h, "aida", &[Role::Auditor]).await;
    olga.submit(&admin, spec(DnsLevel::CountsAndDomains, 3))
        .await
        .unwrap();
    let ventas = listed_group(&h, "ventas").await;
    let solo = h
        .admin
        .create_group(GroupName::try_from("solo").unwrap(), BTreeSet::new())
        .await
        .unwrap()
        .id;
    h.admin
        .assign_blocklist(solo, LONELY_URL, BlocklistFormat::Hosts, Some(LONELY_PIN))
        .await
        .unwrap();
    let mut crowd = Vec::new();
    for person in ["ana", "bea", "carla", "dora", "eva", "fede"] {
        let device = h.device(&format!("{person}-pc"), person).await.id;
        h.admin.add_device_to_group(device, ventas).await.unwrap();
        crowd.push(device);
    }
    let zoe = h.device("zoe-pc", "zoe").await.id;
    h.admin.add_device_to_group(zoe, ventas).await.unwrap();
    h.admin.add_device_to_group(zoe, solo).await.unwrap();
    h.clock.advance(26 * 3_600);
    let hour = HourStamp(now_hour(&h).0 - 1);
    for &device in &crowd {
        report(
            &admin,
            device,
            vec![hour_report(hour, 50, 4, &["ads.example"])],
        )
        .await;
    }
    // Zoe blocks the same name, but through the list only she has.
    let mut lonely = hour_report(hour, 50, 8, &[]);
    lonely.sections = vec![
        Section::Dns(DnsHour {
            queries: 50,
            blocked: 8,
            lists: vec![
                ListCount {
                    pin: PIN,
                    blocked: 4,
                },
                ListCount {
                    pin: LONELY_PIN,
                    blocked: 4,
                },
            ],
            ..DnsHour::default()
        }),
        Section::DnsDomains(DnsDomainsHour {
            domains: vec![DomainCount {
                name: "ads.example".to_owned(),
                pin: LONELY_PIN,
                hits: 4,
            }],
        }),
    ];
    report(&admin, zoe, vec![lonely]).await;

    let shared = source_id(LIST_URL, BlocklistFormat::Hosts);
    let alone = source_id(LONELY_URL, BlocklistFormat::Hosts);
    for split in [
        vec![Dimension::List],
        vec![Dimension::Domain, Dimension::List],
    ] {
        let result = aida
            .query(&admin, day_query(&h, Dataset::DnsBlockedDomains, &split))
            .await
            .unwrap();
        let lists: Vec<&str> = result
            .rows
            .iter()
            .map(|row| row.keys[split.len() - 1].as_str())
            .collect();
        assert!(lists.contains(&shared.as_str()), "{split:?}: {lists:?}");
        assert!(!lists.contains(&alone.as_str()), "{split:?}: {lists:?}");
        assert!(result.suppressed >= 1, "{split:?}");
    }
    // Blocks by list hide it the same way.
    let by_list = aida
        .query(
            &admin,
            day_query(&h, Dataset::DnsBlocksByList, &[Dimension::List]),
        )
        .await
        .unwrap();
    assert!(
        by_list.rows.iter().all(|row| row.keys[0] != alone),
        "{:?}",
        by_list.rows
    );
}

const LONELY_URL: &str = "https://lists.example/lonely.txt";
const LONELY_PIN: [u8; 32] = [9; 32];

async fn exports_and_upkeep(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    olga.submit(&admin, spec(DnsLevel::Counts, 3))
        .await
        .unwrap();
    let group = listed_group(&h, "ventas").await;
    let mut devices = Vec::new();
    for person in ["ana", "bea", "carla", "dora", "eva"] {
        let device = h.device(&format!("{person}-pc"), person).await.id;
        h.admin.add_device_to_group(device, group).await.unwrap();
        devices.push(device);
    }
    let others = outsiders(&h).await;
    h.clock.advance(2 * 3_600);
    quiet_reports(&admin, &others, HourStamp(now_hour(&h).0 - 1)).await;
    for device in devices {
        let hour = HourStamp(now_hour(&h).0 - 1);
        report(&admin, device, vec![hour_report(hour, 7, 3, &[])]).await;
    }
    let day = now_hour(&h).day();
    // Today is not exported yet.
    assert!(matches!(
        olga.call(
            &admin,
            AdminCall::AnalyticsExport {
                dataset: Dataset::DnsBlocksByList,
                day
            }
        )
        .await,
        Err(AdminError::Invalid(_))
    ));
    h.clock.advance(86_400);
    match olga
        .call(
            &admin,
            AdminCall::AnalyticsExports {
                dataset: Dataset::DnsBlocksByList,
                from_day: day - 3,
                to_day: day + 3,
            },
        )
        .await
        .unwrap()
    {
        AdminReply::AnalyticsExports(days) => {
            assert_eq!(days.iter().map(|d| d.day).collect::<Vec<_>>(), vec![day]);
        }
        other => panic!("{other:?}"),
    }
    let csv = match olga
        .call(
            &admin,
            AdminCall::AnalyticsExport {
                dataset: Dataset::DnsBlocksByList,
                day,
            },
        )
        .await
        .unwrap()
    {
        AdminReply::AnalyticsCsv(csv) => csv,
        other => panic!("{other:?}"),
    };
    let mut lines = csv.lines();
    assert_eq!(
        lines.next().unwrap(),
        "time,group,group_label,list,list_label,blocked,devices"
    );
    let row = lines.next().unwrap();
    assert!(
        row.contains(",ventas,") && row.contains("https://lists.example (hosts)"),
        "{row}"
    );
    assert!(row.ends_with(",15,5"), "{row}");
    let log = h.admin.audit_log(100).await.unwrap();
    assert!(
        log.iter()
            .any(|(_, _, action, _)| action == "analytics.export")
    );

    // A day later the day is rolled up; past the hourly window its hourly
    // rows go and the daily ones answer.
    let report = admin.maintain_analytics().await.unwrap();
    assert_eq!(report.rolled_up, 1);
    h.clock.advance(20 * 86_400);
    admin.maintain_analytics().await.unwrap();
    let rows = admin.analytics_store().unwrap().table_rows().await.unwrap();
    if admin.analytics_store().unwrap().backend() == acequia_coordinator::store::Backend::Sqlite {
        assert_eq!(rows["analytics_dns_hourly"], 0);
    }
    assert!(rows["analytics_dns_daily"] >= 2);
    let mut query = day_query(&h, Dataset::DnsBlocksByList, &[Dimension::Time]);
    query.from -= 25 * 86_400;
    let result = olga.query(&admin, query).await.unwrap();
    assert_eq!(total(&result, "blocked"), 15);
    // Beyond retention, everything goes (whole partitions on Postgres).
    h.clock.advance(130 * 86_400);
    admin.maintain_analytics().await.unwrap();
    let rows = admin.analytics_store().unwrap().table_rows().await.unwrap();
    assert_eq!(rows["analytics_dns_daily"], 0);
}

/// A token of `role` with `scopes`, created by a sole owner; its secret.
async fn token(admin: &Admin, owner: &Person, name: &str, scopes: &[Scope]) -> String {
    let spec = TokenSpec {
        name: name.to_owned(),
        role: Role::Auditor,
        scopes: scopes.iter().copied().collect(),
        ip_allow: Vec::new(),
        lifetime: TokenLifetime::Days90,
        acknowledge_no_expiry: false,
    };
    match owner
        .call(
            admin,
            AdminCall::TokenCreate {
                spec,
                note: String::new(),
            },
        )
        .await
        .unwrap()
    {
        AdminReply::TokenCreated(TokenCreated::Active { secret, .. }) => secret.to_string(),
        other => panic!("{other:?}"),
    }
}

async fn the_api_answers_within_scopes(h: Harness) {
    use acequia_coordinator::api::{Api, ApiSettings};
    use acequia_coordinator::web::WebServer;

    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    olga.submit(&admin, spec(DnsLevel::CountsAndDomains, 3))
        .await
        .unwrap();
    let group = listed_group(&h, "ventas").await;
    let mut devices = Vec::new();
    for person in ["ana", "bea", "carla", "dora", "eva"] {
        let device = h.device(&format!("{person}-pc"), person).await.id;
        h.admin.add_device_to_group(device, group).await.unwrap();
        devices.push(device);
    }
    let others = outsiders(&h).await;
    h.clock.advance(26 * 3_600);
    let hour = HourStamp(now_hour(&h).0 - 1);
    quiet_reports(&admin, &others, hour).await;
    for device in devices {
        report(
            &admin,
            device,
            vec![hour_report(hour, 10, 2, &["ads.example"])],
        )
        .await;
    }
    let read = token(&admin, &olga, "read", &[Scope::AnalyticsRead]).await;
    let full = token(
        &admin,
        &olga,
        "full",
        &[
            Scope::AnalyticsRead,
            Scope::AnalyticsContent,
            Scope::AnalyticsExport,
        ],
    )
    .await;

    let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
        .with_api(Api::from(ApiSettings {
            enabled: true,
            ..ApiSettings::default()
        }));
    let base = format!("http://{}", web.local_addr().unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(web.run(Arc::clone(&admin), async {
        let _ = stopped.await;
    }));
    let client = reqwest::Client::new();
    let get = async |path: &str, token: &str| {
        let response = client
            .get(format!("{base}{path}"))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let kind = response
            .headers()
            .get("content-type")
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let text = response.text().await.unwrap();
        (status, kind, text)
    };
    let now = acequia_coordinator::model::Clock::now(&h.clock).0;
    let range = format!("from={}&to={}", now - 86_400, now + 3_600);

    let (status, _, text) = get("/api/v1/analytics/datasets", &read).await;
    assert_eq!(status, 200, "{text}");
    let datasets: serde_json::Value = serde_json::from_str(&text).unwrap();
    let names: Vec<&str> = datasets
        .as_array()
        .unwrap()
        .iter()
        .map(|dataset| dataset["id"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"dns.blocks_by_list") && names.contains(&"dns.blocked_domains"));

    let path = format!(
        "/api/v1/analytics/query?dataset=dns.blocks_by_list&group_by=group&group_by=list&{range}"
    );
    let (status, _, text) = get(&path, &read).await;
    assert_eq!(status, 200, "{text}");
    let body: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["rows"][0][2], 10);
    assert_eq!(body["suppressed"]["k"], 3);
    assert!(
        body["labels"]
            .as_object()
            .unwrap()
            .values()
            .any(|name| name == "ventas")
    );

    // Names need analytics:content; files analytics:export.
    let names_path =
        format!("/api/v1/analytics/query?dataset=dns.blocked_domains&group_by=domain&{range}");
    let (status, _, text) = get(&names_path, &read).await;
    assert_eq!(status, 403, "{text}");
    assert!(text.contains("analytics:content"));
    let (status, _, text) = get(&names_path, &full).await;
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("ads.example"));
    let (status, _, text) = get(
        &format!("/api/v1/analytics/exports?dataset=dns.queries&{range}"),
        &read,
    )
    .await;
    assert_eq!(status, 403, "{text}");
    assert!(text.contains("analytics:export"));

    // Out of retention is its own problem.
    let old = format!(
        "/api/v1/analytics/query?dataset=dns.queries&from={}&to={}",
        now - 300 * 86_400,
        now
    );
    let (status, _, text) = get(&old, &read).await;
    assert_eq!(status, 422);
    assert!(text.contains("range_out_of_retention"), "{text}");

    // A day later yesterday's file is listed and served as CSV.
    h.clock.advance(86_400);
    let day = hour.day();
    let (status, _, text) = get(
        &format!(
            "/api/v1/analytics/exports?dataset=dns.blocks_by_list&from={}&to={}",
            i64::from(day) * 86_400,
            i64::from(day) * 86_400
        ),
        &full,
    )
    .await;
    assert_eq!(status, 200, "{text}");
    let listing: serde_json::Value = serde_json::from_str(&text).unwrap();
    let href = listing[0]["href"].as_str().unwrap().to_owned();
    let (status, kind, csv) = get(&href, &full).await;
    assert_eq!(status, 200, "{csv}");
    assert!(kind.starts_with("text/csv"));
    assert!(csv.starts_with("time,group,group_label,list,list_label,blocked,devices\n"));
    assert!(csv.contains(",ventas,"));

    // The token's reads are in the audit log.
    let log = h.admin.audit_log(100).await.unwrap();
    assert!(
        log.iter()
            .any(|(_, _, action, _)| action == "analytics.read")
    );
    assert!(
        log.iter()
            .any(|(_, _, action, _)| action == "analytics.export")
    );
    let _ = stop.send(());
    task.await.unwrap();
}

/// Wire size of a report and what ingestion and a dashboard read cost, for
/// the decision log: `cargo test -p acequia-coordinator --test analytics
/// -- --ignored --nocapture costs`.
async fn costs(h: Harness, devices: usize) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    olga.submit(&admin, spec(DnsLevel::CountsAndDomains, 5))
        .await
        .unwrap();
    let group = listed_group(&h, "todos").await;
    let mut ids = Vec::with_capacity(devices);
    for n in 0..devices {
        let device = h.device(&format!("pc-{n}"), &format!("p{n}")).await.id;
        h.admin.add_device_to_group(device, group).await.unwrap();
        ids.push(device);
    }
    h.clock.advance(26 * 3_600);
    let hour = HourStamp(now_hour(&h).0 - 1);

    let counts = hour_report(hour, 400, 40, &[]);
    let names: Vec<String> = (0..64).map(|n| format!("tracker-{n}.example")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let full = hour_report(hour, 400, 40, &refs);
    let size = |hours: Vec<HourReport>| {
        acequia_core::control::encode_value(&AnalyticsReport { hours }, None)
            .unwrap()
            .len()
    };
    println!(
        "report bytes: counts {}, with 64 domains {}, 24 hours of counts {}",
        size(vec![counts.clone()]),
        size(vec![full.clone()]),
        size(vec![counts.clone(); 24]),
    );

    let start = std::time::Instant::now();
    for &device in &ids {
        drop(
            admin
                .submit_analytics(
                    device,
                    AnalyticsReport {
                        hours: vec![full.clone()],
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
        "{devices} devices, one hour each with 64 domains: submit {submitted:?}, flush {:?}",
        start.elapsed()
    );

    let start = std::time::Instant::now();
    let by_list = olga
        .query(
            &admin,
            day_query(
                &h,
                Dataset::DnsBlocksByList,
                &[Dimension::Group, Dimension::List],
            ),
        )
        .await
        .unwrap();
    let domains = olga
        .query(
            &admin,
            day_query(&h, Dataset::DnsBlockedDomains, &[Dimension::Domain]),
        )
        .await
        .unwrap();
    println!(
        "queries: blocks by group and list ({} rows) and top domains ({} rows) {:?}",
        by_list.rows.len(),
        domains.rows.len(),
        start.elapsed()
    );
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
