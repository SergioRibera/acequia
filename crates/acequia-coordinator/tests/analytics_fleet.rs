//! Exit nodes, posture, enrollment, administration, integrations, the
//! connection lock and the relay in analytics: node-reported exit and
//! inventory sections land only while their domains are on and are judged
//! on the people behind them, an exit node's volumes only past `k` users;
//! the coordinator's own facts are rolled up into daily rows (posture per
//! check, devices and people per group, lock coverage, audit rows, policy
//! versions, admin calls, exit-node availability, relay usage); people
//! admins read only the enrollment and inventory datasets; the API's
//! catalog lists every dataset and a closed day exports as Parquet. The
//! clock is moved by hand. Every test runs on SQLite and on Postgres when
//! `ACEQUIA_TEST_POSTGRES` names a server.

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
use acequia_coordinator::analytics::{AnalyticsAckOutcome, AnalyticsStore, RelayUsage};
use acequia_coordinator::model::{GroupName, UserName};
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, AnalyticsMoreDomainsSpec, AnalyticsQuery, AnalyticsResult,
    AnalyticsSettingsSpec, Change, ConnectionLock, Dataset, Dimension, Effect, Granularity,
    InviteTargetSpec, OrgSettings, Role, RuleSpec, Scope, Selector, Submitted, Target,
    TokenCreated, TokenLifetime, TokenSpec,
};
use acequia_core::control::analytics::{
    AnalyticsReport, COMPONENT_SERVICE, ComponentCrashes, DnsLevel, ExitServingHour, ExitUseHour,
    ExitUsed, FORM_DESKTOP, HourReport, HourStamp, InventoryFacts, OS_LINUX, OS_WINDOWS,
    PRODUCT_CLIENT, Section, StabilityHour,
};
use acequia_core::{DeviceId, GroupId, PostureCheck, PostureReport, PostureValue};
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
    exit_and_inventory_follow_their_domains_and_people,
    coordinator_facts_are_rolled_up,
    the_catalog_lists_every_dataset_and_days_export_as_parquet,
    per_device_datasets_need_the_setting,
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

/// Settings collecting per-device data at `k`, and the exit and inventory
/// domains as given.
async fn collect(admin: &Admin, owner: &Person, k: u8, exit: bool, inventory: bool) {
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
    if exit || inventory {
        owner
            .submit(
                admin,
                Change::AnalyticsMoreDomains(AnalyticsMoreDomainsSpec { exit, inventory }),
            )
            .await
            .unwrap();
    }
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

fn metric_at(result: &AnalyticsResult, metric: &str) -> Option<usize> {
    let dims = result.columns.len() - result.rows.first().map_or(0, |row| row.values.len());
    result
        .columns
        .iter()
        .position(|column| column.name == metric)
        .and_then(|at| at.checked_sub(dims))
}

fn total(result: &AnalyticsResult, metric: &str) -> i64 {
    metric_at(result, metric).map_or(0, |at| result.rows.iter().map(|row| row.values[at]).sum())
}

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

fn facts(os: u8) -> InventoryFacts {
    InventoryFacts {
        os,
        os_major: 6,
        form: FORM_DESKTOP,
        arch: "x86_64".to_owned(),
        client_version: "0.1.0".to_owned(),
        product: PRODUCT_CLIENT,
    }
}

/// An hour of a device using `exit`, on `os`, that started once and
/// crashed once.
fn user_hour(hour: HourStamp, exit: DeviceId, os: u8) -> HourReport {
    HourReport {
        hour,
        policy_version: 2,
        dropped_hours: 0,
        sections: vec![
            Section::ExitUse(ExitUseHour {
                exits: vec![ExitUsed {
                    exit,
                    secs: 600,
                    bytes_out: 1_000,
                    bytes_in: 2_000,
                }],
                held_secs: 0,
                fallbacks: 1,
            }),
            Section::Inventory(facts(os)),
            Section::Stability(StabilityHour {
                client_version: "0.1.0".to_owned(),
                starts: 1,
                crashes: vec![ComponentCrashes {
                    component: COMPONENT_SERVICE,
                    crashes: 1,
                }],
            }),
        ],
    }
}

fn serving_hour(hour: HourStamp, users_peak: u32) -> HourReport {
    HourReport {
        hour,
        policy_version: 2,
        dropped_hours: 0,
        sections: vec![Section::ExitServing(ExitServingHour {
            serving_secs: 3_600,
            users_peak,
            bytes_out: 5_000,
            bytes_in: 9_000,
            packets: 70,
            refused: 3,
        })],
    }
}

async fn exit_and_inventory_follow_their_domains_and_people(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let pilar = Person::new(&h, "pilar", &[Role::PeopleAdmin]).await;
    // Nothing collected yet: an inventory report is not stored.
    let early = h.device("early-pc", "early").await.id;
    h.clock.advance(2 * 3_600);
    report(
        &admin,
        early,
        vec![user_hour(last_hour(&h), early, OS_LINUX)],
    )
    .await;
    collect(&admin, &olga, 3, true, true).await;
    let gateway = h.device("gw", "ops").await.id;
    let small = h.device("gw-small", "ops2").await.id;
    let mut linux = Vec::new();
    for name in ["ana", "bea", "carla", "dora"] {
        linux.push(h.device(&format!("{name}-pc"), name).await.id);
    }
    // Windows: two people, under k = 3.
    let mut windows = Vec::new();
    for name in ["eva", "flor"] {
        windows.push(h.device(&format!("{name}-pc"), name).await.id);
    }
    h.clock.advance(30 * 3_600);
    let hour = last_hour(&h);
    for &device in &linux {
        assert_eq!(
            report(&admin, device, vec![user_hour(hour, gateway, OS_LINUX)]).await,
            Some(hour)
        );
    }
    for &device in &windows {
        report(&admin, device, vec![user_hour(hour, gateway, OS_WINDOWS)]).await;
    }
    report(&admin, gateway, vec![serving_hour(hour, 5)]).await;
    report(&admin, small, vec![serving_hour(hour, 1)]).await;

    let used = olga
        .query(
            &admin,
            day_query(&h, Dataset::ExitUse, &[Dimension::ExitNode]),
        )
        .await
        .unwrap();
    let key = hex(gateway.local().as_bytes());
    assert_eq!(at_key(&used, &key, "seconds"), Some(6 * 600));
    assert_eq!(at_key(&used, &key, "bytes_in"), Some(6 * 2_000));
    assert_eq!(total(&used, "fallbacks"), 6);
    assert!(used.labels.iter().any(|(_, name)| name == "gw"), "{used:?}");
    let served = olga
        .query(
            &admin,
            day_query(&h, Dataset::ExitServing, &[Dimension::ExitNode]),
        )
        .await
        .unwrap();
    // The small exit node served one user at most: not shown.
    assert_eq!(served.rows.len(), 1, "{served:?}");
    assert_eq!(at_key(&served, &key, "users_peak"), Some(5));
    assert_eq!(at_key(&served, &key, "bytes_in"), Some(9_000));
    assert_eq!(served.suppressed, 1);
    let inventory = olga
        .query(
            &admin,
            day_query(&h, Dataset::Inventory, &[Dimension::Kind]),
        )
        .await
        .unwrap();
    assert_eq!(at_key(&inventory, "os/linux", "devices"), Some(4));
    assert_eq!(at_key(&inventory, "version/0.1.0", "devices"), Some(6));
    assert!(
        at_key(&inventory, "os/windows", "devices").is_none(),
        "{inventory:?}"
    );
    assert!(inventory.suppressed >= 1);
    // The device that reported before anything was collected is not there.
    assert_eq!(at_key(&inventory, "form/desktop", "devices"), Some(6));
    let stability = olga
        .query(
            &admin,
            day_query(
                &h,
                Dataset::Stability,
                &[Dimension::Kind, Dimension::Version],
            ),
        )
        .await
        .unwrap();
    assert_eq!(at_key(&stability, "service", "starts"), Some(6));
    assert_eq!(at_key(&stability, "service", "crashes"), Some(6));
    // Per device, while the organization keeps it.
    let per_device = olga
        .query(
            &admin,
            day_query(&h, Dataset::ExitUseDevice, &[Dimension::Device]),
        )
        .await
        .unwrap();
    assert_eq!(per_device.rows.len(), 6);
    // People admins read inventory, not exit nodes.
    assert!(
        pilar
            .query(
                &admin,
                day_query(&h, Dataset::Inventory, &[Dimension::Kind])
            )
            .await
            .is_ok()
    );
    assert_eq!(
        pilar
            .query(
                &admin,
                day_query(&h, Dataset::ExitUse, &[Dimension::ExitNode])
            )
            .await
            .unwrap_err(),
        AdminError::Forbidden
    );
    // Turning exit nodes off applies at once: a later hour's exit
    // sections are not stored.
    olga.submit(
        &admin,
        Change::AnalyticsMoreDomains(AnalyticsMoreDomainsSpec {
            exit: false,
            inventory: true,
        }),
    )
    .await
    .unwrap();
    h.clock.advance(3_600);
    let later = last_hour(&h);
    for &device in &linux {
        report(&admin, device, vec![user_hour(later, gateway, OS_LINUX)]).await;
    }
    let used = olga
        .query(
            &admin,
            day_query(&h, Dataset::ExitUse, &[Dimension::ExitNode]),
        )
        .await
        .unwrap();
    assert_eq!(at_key(&used, &key, "seconds"), Some(6 * 600));
    let stability = olga
        .query(
            &admin,
            day_query(&h, Dataset::Stability, &[Dimension::Kind]),
        )
        .await
        .unwrap();
    assert_eq!(at_key(&stability, "service", "starts"), Some(10));
}

/// "`who` can access `to`", requiring `requires`.
fn allow(name: &str, who: Target, to: Target, requires: Vec<PostureCheck>) -> RuleSpec {
    RuleSpec {
        name: name.to_owned(),
        description: String::new(),
        effect: Effect::Allow,
        enabled: true,
        who: Selector {
            any_of: vec![who],
            except: Vec::new(),
        },
        reaches: Selector {
            any_of: vec![to],
            except: Vec::new(),
        },
        ports: Vec::new(),
        schedule: None,
        requires,
    }
}

/// Devices of people in no group: enough that a group is far from the
/// whole organization.
async fn outsiders(h: &Harness) -> Vec<DeviceId> {
    let mut devices = Vec::new();
    for name in [
        "uma", "vera", "walt", "xena", "yago", "zoe", "saul", "tina", "rosa", "quim",
    ] {
        devices.push(h.device(&format!("{name}-pc"), name).await.id);
    }
    devices
}

async fn coordinator_facts_are_rolled_up(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let pilar = Person::new(&h, "pilar", &[Role::PeopleAdmin]).await;
    collect(&admin, &olga, 3, false, false).await;
    let ventas = group(&h, "ventas").await;
    let mut people = Vec::new();
    for name in ["ana", "bea", "carla", "dora"] {
        let device = h.device(&format!("{name}-pc"), name).await.id;
        h.admin.add_device_to_group(device, ventas).await.unwrap();
        people.push(device);
    }
    outsiders(&h).await;
    let server = h.device("db", "srv").await.id;
    olga.submit(
        &admin,
        Change::RuleCreate(allow(
            "Ventas cifrado a la base",
            Target::Group(ventas),
            Target::Device(server),
            vec![PostureCheck::DiskEncrypted],
        )),
    )
    .await
    .unwrap();
    for (index, &device) in people.iter().enumerate() {
        admin
            .report_posture(
                device,
                &PostureReport {
                    values: vec![PostureValue::DiskEncrypted(index != 0)],
                    collected_at: now(&h),
                },
            )
            .await
            .unwrap();
    }
    // An exit node, approved, up for an hour.
    let gateway = Person::new(&h, "gw", &[]).await;
    gateway
        .call(
            &admin,
            AdminCall::ExitAdvertise {
                region: "fra".to_owned(),
            },
        )
        .await
        .unwrap();
    olga.submit(
        &admin,
        Change::ExitNodeApprove {
            device: gateway.device,
            approve: true,
        },
    )
    .await
    .unwrap();
    admin.record_exit_presence(gateway.device, true).await;
    h.clock.advance(3_600);
    admin.record_exit_presence(gateway.device, false).await;
    // The connection lock, owners exempt.
    olga.call(
        &admin,
        AdminCall::SettingsSet {
            settings: OrgSettings {
                posture_stale_secs: 86_400,
                request_expiry_secs: 604_800,
                people_admins_create_tokens: false,
                connection_lock: ConnectionLock {
                    enabled: true,
                    exempt_roles: vec![Role::Owner],
                    exempt_users: Vec::new(),
                },
            },
        },
    )
    .await
    .unwrap();
    olga.call(
        &admin,
        AdminCall::InviteCreate {
            target: InviteTargetSpec::Guest,
            max_uses: Some(1),
            ttl_secs: 3_600,
            groups: Vec::new(),
            approval: false,
        },
    )
    .await
    .unwrap();
    olga.call(
        &admin,
        AdminCall::TokenCreate {
            spec: TokenSpec {
                name: "panel".to_owned(),
                role: Role::Auditor,
                scopes: [Scope::AnalyticsRead].into_iter().collect(),
                ip_allow: Vec::new(),
                lifetime: TokenLifetime::Days90,
                acknowledge_no_expiry: false,
            },
            note: String::new(),
        },
    )
    .await
    .map(|reply| {
        assert!(matches!(
            reply,
            AdminReply::TokenCreated(TokenCreated::Active { .. })
        ));
    })
    .unwrap();
    olga.call(&admin, AdminCall::DeviceRevoke { device: server })
        .await
        .unwrap();
    // A relay sample of this replica.
    admin.record_relay(
        [7; 16],
        &RelayUsage {
            frames: 40,
            bytes: 9_000,
            clients: 3,
            introductions: 1,
            refused: 2,
            devices: vec![(people[0], [8_000, 1_000, 30, 10])],
        },
    );
    admin.flush_analytics().await.unwrap();
    admin.maintain_analytics().await.unwrap();

    let check = PostureCheck::DiskEncrypted.to_string();
    let posture = olga
        .query(
            &admin,
            day_query(&h, Dataset::PostureCompliance, &[Dimension::Check]),
        )
        .await
        .unwrap();
    assert_eq!(at_key(&posture, &check, "required"), Some(4), "{posture:?}");
    assert_eq!(at_key(&posture, &check, "meeting"), Some(3));
    assert_eq!(at_key(&posture, &check, "failing"), Some(1));
    let devices = olga
        .query(
            &admin,
            day_query(
                &h,
                Dataset::PostureDevice,
                &[Dimension::Device, Dimension::Check],
            ),
        )
        .await
        .unwrap();
    assert_eq!(devices.rows.len(), 4);
    let directory = olga
        .query(
            &admin,
            day_query(&h, Dataset::DirectoryCounts, &[Dimension::Group]),
        )
        .await
        .unwrap();
    let ventas_key = hex(ventas.local().as_bytes());
    assert_eq!(at_key(&directory, &ventas_key, "devices"), Some(4));
    assert_eq!(at_key(&directory, &ventas_key, "people"), Some(4));
    let organization = olga
        .query(&admin, day_query(&h, Dataset::DirectoryCounts, &[]))
        .await
        .unwrap();
    assert_eq!(total(&organization, "revoked"), 1);
    let lock = olga
        .query(
            &admin,
            day_query(&h, Dataset::LockCoverage, &[Dimension::Kind]),
        )
        .await
        .unwrap();
    assert!(at_key(&lock, "locked", "devices").unwrap() >= 4, "{lock:?}");
    // The owner alone is exempt: one person, under k.
    assert!(at_key(&lock, "exempt_role", "devices").is_none());
    let exits = olga
        .query(
            &admin,
            day_query(&h, Dataset::ExitAvailability, &[Dimension::ExitNode]),
        )
        .await
        .unwrap();
    let gateway_key = hex(gateway.device.local().as_bytes());
    assert_eq!(at_key(&exits, &gateway_key, "up_seconds"), Some(3_600));
    assert_eq!(at_key(&exits, &gateway_key, "ups"), Some(1));
    let invites = olga
        .query(
            &admin,
            day_query(&h, Dataset::EnrollmentInvites, &[Dimension::Kind]),
        )
        .await
        .unwrap();
    assert_eq!(at_key(&invites, "guest", "created"), Some(1));
    let tokens = olga
        .query(
            &admin,
            day_query(&h, Dataset::ApiTokens, &[Dimension::Kind]),
        )
        .await
        .unwrap();
    assert_eq!(at_key(&tokens, "created", "count"), Some(1));
    assert_eq!(at_key(&tokens, "claimed", "count"), Some(1));
    let audit = olga
        .query(
            &admin,
            day_query(&h, Dataset::AdminAudit, &[Dimension::Kind]),
        )
        .await
        .unwrap();
    assert!(
        at_key(&audit, "settings.set", "count").is_some(),
        "{audit:?}"
    );
    let versions = olga
        .query(
            &admin,
            day_query(&h, Dataset::PolicyVersions, &[Dimension::Kind]),
        )
        .await
        .unwrap();
    assert!(
        at_key(&versions, "analytics", "versions").unwrap() >= 1,
        "{versions:?}"
    );
    assert_eq!(at_key(&versions, "rule", "versions"), Some(1));
    let calls = olga
        .query(
            &admin,
            day_query(&h, Dataset::AdminCalls, &[Dimension::Kind]),
        )
        .await
        .unwrap();
    assert!(
        calls
            .rows
            .iter()
            .any(|row| row.keys.iter().any(|key| key.starts_with("WhoAmI/"))),
        "{calls:?}"
    );
    let relay = olga
        .query(
            &admin,
            day_query(&h, Dataset::RelayUsage, &[Dimension::Replica]),
        )
        .await
        .unwrap();
    assert_eq!(at_key(&relay, &hex(&[7; 16]), "frames"), Some(40));
    assert_eq!(at_key(&relay, &hex(&[7; 16]), "clients_peak"), Some(3));
    let relayed = olga
        .query(
            &admin,
            day_query(&h, Dataset::RelayDevice, &[Dimension::Device]),
        )
        .await
        .unwrap();
    assert_eq!(total(&relayed, "sent_bytes"), 8_000);
    // People admins read enrollment, not the audit, posture or the relay.
    assert!(
        pilar
            .query(
                &admin,
                day_query(&h, Dataset::EnrollmentInvites, &[Dimension::Kind])
            )
            .await
            .is_ok()
    );
    for dataset in [
        Dataset::AdminAudit,
        Dataset::PostureCompliance,
        Dataset::RelayUsage,
    ] {
        assert_eq!(
            pilar
                .query(&admin, day_query(&h, dataset, &[]))
                .await
                .unwrap_err(),
            AdminError::Forbidden,
            "{dataset:?}"
        );
    }
    // Writing a day again gives the same rows.
    admin.maintain_analytics().await.unwrap();
    let again = olga
        .query(
            &admin,
            day_query(&h, Dataset::PostureCompliance, &[Dimension::Check]),
        )
        .await
        .unwrap();
    assert_eq!(again.rows, posture.rows);
}

async fn the_catalog_lists_every_dataset_and_days_export_as_parquet(h: Harness) {
    use acequia_coordinator::api::{Api, ApiSettings};
    use acequia_coordinator::web::WebServer;
    use parquet::file::reader::{FileReader as _, SerializedFileReader};

    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    collect(&admin, &olga, 3, true, true).await;
    // Daily files break every dimension out, groups included.
    let ventas = group(&h, "ventas").await;
    let mut devices = Vec::new();
    for name in ["ana", "bea", "carla", "dora"] {
        let device = h.device(&format!("{name}-pc"), name).await.id;
        h.admin.add_device_to_group(device, ventas).await.unwrap();
        devices.push(device);
    }
    devices.extend(outsiders(&h).await);
    h.clock.advance(30 * 3_600);
    let hour = last_hour(&h);
    for &device in &devices {
        report(&admin, device, vec![user_hour(hour, device, OS_LINUX)]).await;
    }
    // The day closes.
    h.clock.advance(86_400);
    admin.maintain_analytics().await.unwrap();
    let secret = match olga
        .call(
            &admin,
            AdminCall::TokenCreate {
                spec: TokenSpec {
                    name: "datos".to_owned(),
                    role: Role::Auditor,
                    scopes: [Scope::AnalyticsRead, Scope::AnalyticsExport]
                        .into_iter()
                        .collect(),
                    ip_allow: Vec::new(),
                    lifetime: TokenLifetime::Days90,
                    acknowledge_no_expiry: false,
                },
                note: String::new(),
            },
        )
        .await
        .unwrap()
    {
        AdminReply::TokenCreated(TokenCreated::Active { secret, .. }) => secret.to_string(),
        other => panic!("{other:?}"),
    };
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
    let get = async |path: &str| {
        let response = client
            .get(format!("{base}{path}"))
            .header("authorization", format!("Bearer {secret}"))
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        let kind = response
            .headers()
            .get("content-type")
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (status, kind, response.bytes().await.unwrap())
    };
    let (status, _, body) = get("/api/v1/analytics/datasets").await;
    assert_eq!(status, 200);
    let catalog: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let listed: Vec<&serde_json::Value> = catalog.as_array().unwrap().iter().collect();
    assert_eq!(listed.len(), Dataset::ALL.len());
    for dataset in Dataset::ALL {
        let entry = listed
            .iter()
            .find(|entry| entry["id"] == dataset.as_str())
            .unwrap_or_else(|| panic!("{} is not listed", dataset.as_str()));
        assert_eq!(entry["tier"], format!("{:?}", dataset.tier()));
    }
    let inventory = listed
        .iter()
        .find(|entry| entry["id"] == "inventory")
        .unwrap();
    assert_eq!(inventory["domain"], "inventory");
    assert_eq!(inventory["enabled"], true);
    // A closed day as Parquet, with the CSV file's columns.
    let day = HourStamp::of_secs(now(&h)).day() - 1;
    let date = acequia_coordinator::model::Timestamp(i64::from(day) * 86_400).to_string();
    let date = date.split('T').next().unwrap().to_owned();
    let (status, _, listing) = get(&format!(
        "/api/v1/analytics/exports?dataset=inventory&from={date}&to={date}"
    ))
    .await;
    assert_eq!(status, 200);
    let listing: serde_json::Value = serde_json::from_slice(&listing).unwrap();
    let href = listing[0]["parquet"].as_str().unwrap().to_owned();
    let (status, kind, file) = get(&href).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&file));
    assert_eq!(kind, "application/vnd.apache.parquet");
    let reader = SerializedFileReader::new(file).unwrap();
    let columns: Vec<String> = reader
        .metadata()
        .file_metadata()
        .schema_descr()
        .columns()
        .iter()
        .map(|column| column.name().to_owned())
        .collect();
    assert_eq!(
        columns,
        ["time", "group", "group_label", "kind", "devices", "people"]
    );
    assert!(reader.metadata().file_metadata().num_rows() > 0);
    let (status, _, csv) = get(&format!("/api/v1/analytics/exports/inventory/{date}.csv")).await;
    assert_eq!(status, 200);
    let lines = String::from_utf8(csv.to_vec()).unwrap().lines().count() - 1;
    assert_eq!(
        i64::try_from(lines).unwrap(),
        reader.metadata().file_metadata().num_rows()
    );
    let _ = stop.send(());
    task.await.unwrap();
}

async fn per_device_datasets_need_the_setting(h: Harness) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    olga.submit(
        &admin,
        Change::AnalyticsSettings(AnalyticsSettingsSpec {
            dns: DnsLevel::Counts,
            per_device: false,
            retention_days: 90,
            k: 3,
            purpose: "Ver cómo se usa la red".to_owned(),
        }),
    )
    .await
    .unwrap();
    let ana = h.device("ana-pc", "ana").await.id;
    admin.record_relay(
        [7; 16],
        &RelayUsage {
            frames: 1,
            bytes: 10,
            clients: 1,
            introductions: 0,
            refused: 0,
            devices: vec![(ana, [10, 0, 1, 0])],
        },
    );
    admin.flush_analytics().await.unwrap();
    admin.maintain_analytics().await.unwrap();
    for dataset in Dataset::ALL
        .into_iter()
        .filter(|dataset| dataset.tier() == acequia_core::control::admin::Tier::B)
    {
        let refused = olga
            .query(&admin, day_query(&h, dataset, &[Dimension::Device]))
            .await
            .unwrap_err();
        assert!(
            matches!(&refused, AdminError::Invalid(problems)
                if problems[0].message.starts_with("tier_not_allowed")),
            "{dataset:?}: {refused:?}"
        );
    }
    // Nothing per device was stored either.
    let rows = admin.analytics_store().unwrap().table_rows().await.unwrap();
    assert_eq!(rows["analytics_metric_sensitive_daily"], 0, "{rows:?}");
}

/// What the exit, inventory and coordinator-held datasets cost: the wire
/// size of an hour, ingesting one hour of `devices` devices, writing the
/// day's coordinator-held rows and a day's Parquet file.
async fn costs(h: Harness, devices: usize) {
    let admin = replica(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    collect(&admin, &olga, 5, true, true).await;
    let todos = group(&h, "todos").await;
    let gateway = h.device("gw", "ops").await.id;
    let mut ids = Vec::with_capacity(devices);
    for n in 0..devices {
        let device = h.device(&format!("pc-{n}"), &format!("p{n}")).await.id;
        h.admin.add_device_to_group(device, todos).await.unwrap();
        ids.push(device);
    }
    h.clock.advance(30 * 3_600);
    let hour = last_hour(&h);
    let one = user_hour(hour, gateway, OS_LINUX);
    let size = |hours: Vec<HourReport>| {
        acequia_core::control::encode_value(&AnalyticsReport { hours }, None)
            .unwrap()
            .len()
    };
    println!(
        "report bytes: one hour (exit use, inventory, stability) {}, exit serving {}, 24 hours {}",
        size(vec![one.clone()]),
        size(vec![serving_hour(hour, 5)]),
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
    admin.maintain_analytics().await.unwrap();
    println!(
        "maintenance with the day's coordinator-held rows {:?}",
        start.elapsed()
    );
    let start = std::time::Instant::now();
    for dataset in [
        Dataset::ExitUse,
        Dataset::Inventory,
        Dataset::Stability,
        Dataset::DirectoryCounts,
        Dataset::LockCoverage,
        Dataset::AdminAudit,
    ] {
        olga.query(&admin, day_query(&h, dataset, &[]))
            .await
            .unwrap();
    }
    println!("six day queries {:?}", start.elapsed());
    h.clock.advance(86_400);
    admin.maintain_analytics().await.unwrap();
    let day = HourStamp::of_secs(now(&h)).day() - 1;
    let start = std::time::Instant::now();
    let file = match olga
        .call(
            &admin,
            AdminCall::AnalyticsExportParquet {
                dataset: Dataset::Inventory,
                day,
            },
        )
        .await
        .unwrap()
    {
        AdminReply::AnalyticsParquet(file) => file,
        other => panic!("{other:?}"),
    };
    println!(
        "inventory day as Parquet: {} bytes in {:?}",
        file.len(),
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
