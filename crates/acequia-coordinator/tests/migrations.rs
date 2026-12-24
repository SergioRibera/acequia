//! Upgrades of the database schema. For every migration N, a database is
//! created at the first schema, filled with an organization, people, a
//! group, devices and a policy written as that schema stores them, taken
//! to migration N, and then upgraded by the coordinator to the current
//! schema: the coordinator must open it and serve the same directory and
//! the same access. Runs on SQLite and on Postgres when
//! `ACEQUIA_TEST_POSTGRES` names a server (`just test-postgres`).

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

use std::path::{Path, PathBuf};

use acequia_coordinator::Coordinator;
use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::store::{Backend, Store};
use acequia_core::{DeviceId, GroupId, LocalId, OrgId, OrgSigningKey, UserId};
use sqlx::AnyPool;
use sqlx::migrate::Migrator;
use support::{Db, ManualClock};

/// When the rows were written (Unix seconds).
const CREATED: i64 = 1_797_000_000;

/// The organization of the fixture.
fn org_key() -> OrgSigningKey {
    OrgSigningKey::from_secret(&[9; 32])
}

fn org() -> OrgId {
    org_key().public_key().org_id()
}

fn local(n: u8) -> LocalId {
    LocalId::from([n; 16])
}

const ANA: u8 = 1;
const BEA: u8 = 2;
const DEVS: u8 = 3;
const LAPTOP: u8 = 4;
const SERVER: u8 = 5;

/// The migrations of `backend`, in order.
fn migrations(backend: Backend) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("migrations")
        .join(match backend {
            Backend::Sqlite => "sqlite",
            Backend::Postgres => "postgres",
        });
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "sql"))
        .collect();
    files.sort();
    files
}

/// Applies the first `count` migrations of `backend` to `pool`, as a
/// coordinator built when they were the latest would have.
async fn migrate_to(pool: &AnyPool, backend: Backend, count: usize) {
    let dir = tempfile::tempdir().unwrap();
    for file in migrations(backend).iter().take(count) {
        std::fs::copy(file, dir.path().join(file.file_name().unwrap())).unwrap();
    }
    Migrator::new(dir.path())
        .await
        .unwrap()
        .run(pool)
        .await
        .unwrap();
}

/// Writes the fixture with the columns of the first schema only: what a
/// deployment of the first release holds.
async fn fill_first_schema(pool: &AnyPool) {
    let org_blob = org().as_bytes().to_vec();
    let key = org_key().public_key();
    let group = GroupId::new(org(), local(DEVS));
    let policy = format!(
        "permit (principal in Acequia::Group::\"{group}\", \
         action == Acequia::Action::\"connect\", \
         resource in Acequia::Group::\"{group}\");\n"
    );
    sqlx::query(
        "INSERT INTO orgs (id, domain, public_key, revision, created_at) VALUES ($1, $2, $3, 1, $4)",
    )
    .bind(org_blob.clone())
    .bind("acme.example")
    .bind(key.as_bytes().to_vec())
    .bind(CREATED)
    .execute(pool)
    .await
    .unwrap();
    for (user, name, admin) in [(ANA, "ana", 1_i64), (BEA, "bea", 0)] {
        sqlx::query(
            "INSERT INTO users (org, id, name, placeholder, admin, created_at) \
             VALUES ($1, $2, $3, 0, $4, $5)",
        )
        .bind(org_blob.clone())
        .bind(local(user).as_bytes().to_vec())
        .bind(name)
        .bind(admin)
        .bind(CREATED)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO groups (org, id, name, created_at) VALUES ($1, $2, 'devs', $3)")
        .bind(org_blob.clone())
        .bind(local(DEVS).as_bytes().to_vec())
        .bind(CREATED)
        .execute(pool)
        .await
        .unwrap();
    for user in [ANA, BEA] {
        sqlx::query("INSERT INTO user_groups (org, user_id, group_id) VALUES ($1, $2, $3)")
            .bind(org_blob.clone())
            .bind(local(user).as_bytes().to_vec())
            .bind(local(DEVS).as_bytes().to_vec())
            .execute(pool)
            .await
            .unwrap();
    }
    for (device, name, owner) in [(LAPTOP, "laptop", ANA), (SERVER, "server", BEA)] {
        sqlx::query(
            "INSERT INTO devices (org, id, name, public_key, owner, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(org_blob.clone())
        .bind(local(device).as_bytes().to_vec())
        .bind(name)
        .bind(vec![device; 32])
        .bind(local(owner).as_bytes().to_vec())
        .bind(CREATED)
        .execute(pool)
        .await
        .unwrap();
    }
    sqlx::query("INSERT INTO policies (org, version, source, created_at) VALUES ($1, 1, $2, $3)")
        .bind(org_blob)
        .bind(policy)
        .bind(CREATED)
        .execute(pool)
        .await
        .unwrap();
}

/// A fresh database URL on `db`, or `None` when Postgres is not set up.
async fn database(db: Db, dir: &Path) -> Option<String> {
    match db {
        Db::Sqlite => Some(format!(
            "sqlite:{}?mode=rwc",
            dir.join("coordinator.db").display()
        )),
        Db::Postgres => {
            let Ok(server) = std::env::var(support::POSTGRES_ENV) else {
                eprintln!(
                    "{} is not set; Postgres variant skipped",
                    support::POSTGRES_ENV
                );
                return None;
            };
            Some(support::fresh_database(&server).await)
        }
    }
}

/// A database stopped at migration `stop`, then upgraded by the
/// coordinator.
async fn upgrade_from(db: Db, stop: usize) {
    let dir = tempfile::tempdir().unwrap();
    let Some(url) = database(db, dir.path()).await else {
        return;
    };
    sqlx::any::install_default_drivers();
    let backend = Backend::from_url(&url).unwrap();
    let pool = AnyPool::connect(&url).await.unwrap();
    migrate_to(&pool, backend, 1).await;
    fill_first_schema(&pool).await;
    migrate_to(&pool, backend, stop).await;
    pool.close().await;

    // The coordinator of this build opens it and upgrades it.
    let store = Store::connect(&url, 2).await.unwrap();
    store.migrate().await.unwrap();
    // A second start finds nothing to do.
    store.migrate().await.unwrap();
    let key_file = OrgKeyFile::from(dir.path().join("state").join("org.key"));
    key_file.create(&org_key()).unwrap();
    let clock = ManualClock::default();
    clock.advance(CREATED + 3_600);
    let coordinator = Coordinator::open(store.clone(), &key_file, clock)
        .await
        .unwrap();

    // The directory survived.
    let ana = coordinator.user("ana").await.unwrap();
    assert_eq!(ana.id, UserId::new(org(), local(ANA)));
    coordinator.user("bea").await.unwrap();
    let devs = coordinator.group("devs").await.unwrap();
    assert_eq!(devs.id, GroupId::new(org(), local(DEVS)));
    let devices = coordinator.devices().await.unwrap();
    assert_eq!(devices.len(), 2, "after migration {stop}");

    // So did access: the laptop reaches the server through the policy.
    let laptop = DeviceId::new(org(), local(LAPTOP));
    let server = DeviceId::new(org(), local(SERVER));
    let netmap = coordinator.netmap(laptop).await.unwrap();
    assert!(
        netmap.peers.contains_key(&server),
        "after migration {stop}: the policy no longer pairs the devices"
    );

    // An administrator of the first schema is an owner now.
    let pool = AnyPool::connect(&url).await.unwrap();
    let owners: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM role_members WHERE role = 'owner'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(owners, 1, "after migration {stop}");
    pool.close().await;
    store.close().await;
}

/// Every stop from the first migration to the current one.
async fn every_stop(db: Db) {
    let count = migrations(match db {
        Db::Sqlite => Backend::Sqlite,
        Db::Postgres => Backend::Postgres,
    })
    .len();
    assert!(count > 1, "migrations are found");
    for stop in 1..=count {
        upgrade_from(db, stop).await;
    }
}

/// Groups that filtered DNS before there were rules: each filter is a rule
/// now, and their devices apply the same as before.
async fn filters_become_rules(db: Db) {
    let dir = tempfile::tempdir().unwrap();
    let Some(url) = database(db, dir.path()).await else {
        return;
    };
    sqlx::any::install_default_drivers();
    let backend = Backend::from_url(&url).unwrap();
    let pool = AnyPool::connect(&url).await.unwrap();
    migrate_to(&pool, backend, 1).await;
    fill_first_schema(&pool).await;
    // The last schema where groups held their lists themselves.
    migrate_to(&pool, backend, 22).await;
    let (org_blob, group) = (org().as_bytes().to_vec(), local(DEVS).as_bytes().to_vec());
    for (id, name) in [
        (1_u8, "https://lists.example/a"),
        (2, "https://lists.example/b"),
    ] {
        sqlx::query(
            "INSERT INTO dns_lists (org, id, name, reason, url, format, notify, requests, \
             created_at) VALUES ($1, $2, $3, '', $3, 'domains', 0, 1, $4)",
        )
        .bind(org_blob.clone())
        .bind(vec![id; 16])
        .bind(name)
        .bind(CREATED)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO group_blocklists (org, group_id, url, format, blake3, pinned_at) \
         VALUES ($1, $2, 'https://lists.example/a', 'domains', $3, $4)",
    )
    .bind(org_blob.clone())
    .bind(group.clone())
    .bind(vec![7_u8; 32])
    .bind(CREATED)
    .execute(&pool)
    .await
    .unwrap();
    for (table, column, value) in [
        ("group_block_doh", "", ""),
        ("group_allowed_domains", ", domain", ", 'school.example'"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO {table} (org, group_id{column}) VALUES ($1, $2{value})"
        )))
        .bind(org_blob.clone())
        .bind(group.clone())
        .execute(&pool)
        .await
        .unwrap();
    }
    pool.close().await;

    let store = Store::connect(&url, 2).await.unwrap();
    store.migrate().await.unwrap();
    let key_file = OrgKeyFile::from(dir.path().join("state").join("org.key"));
    key_file.create(&org_key()).unwrap();
    let coordinator = Coordinator::open(store.clone(), &key_file, ManualClock::default())
        .await
        .unwrap();
    let laptop = DeviceId::new(org(), local(LAPTOP));
    let dns = coordinator.netmap(laptop).await.unwrap().dns;
    let pins: Vec<_> = dns
        .blocklists
        .iter()
        .map(|list| (list.url.as_str(), list.blake3))
        .collect();
    assert_eq!(pins, [("https://lists.example/a", [7; 32])]);
    assert!(dns.allowed.contains("school.example"));
    let told = coordinator.dns_rules_of(laptop).await.unwrap();
    assert_eq!((told.lists.len(), told.rules.len()), (1, 2));
    assert!(told.rules.iter().any(|rule| rule.block_doh));
    // The commands about groups find them.
    let assigned = coordinator.blocklists().await.unwrap();
    assert_eq!(assigned.len(), 1);
    assert_eq!(assigned[0].group, GroupId::new(org(), local(DEVS)));
    store.close().await;
}

mod sqlite {
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upgrades_from_every_migration() {
        super::every_stop(super::Db::Sqlite).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn filters_become_rules() {
        super::filters_become_rules(super::Db::Sqlite).await;
    }
}

mod postgres {
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upgrades_from_every_migration() {
        super::every_stop(super::Db::Postgres).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn filters_become_rules() {
        super::filters_become_rules(super::Db::Postgres).await;
    }
}

#[test]
fn both_backends_have_the_same_migrations() {
    let names = |backend| {
        migrations(backend)
            .iter()
            .map(|path| path.file_name().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(Backend::Sqlite), names(Backend::Postgres));
}

/// Migrations are append-only (docs/compatibility.md): a migration that
/// shipped is never edited, renamed or removed, on either backend. A new
/// one gets its digest with `ACEQUIA_UPDATE_GOLDEN=1`.
#[test]
fn shipped_migrations_never_change() {
    use acequia_core::golden::{self, Form};
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    let mut entries = Vec::new();
    // The directory schema, then the analytics store's.
    for backend in [
        "sqlite",
        "postgres",
        "analytics/sqlite",
        "analytics/postgres",
    ] {
        let mut files: Vec<PathBuf> = std::fs::read_dir(root.join(backend))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        files.sort();
        for file in files {
            let name = file.file_name().unwrap().to_string_lossy().into_owned();
            let digest = blake3::hash(&std::fs::read(&file).unwrap());
            entries.push((
                format!("{backend}/{name}"),
                digest.to_hex().as_str().as_bytes().to_vec(),
            ));
        }
    }
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/migrations.txt");
    golden::check(
        &fixture,
        "Database schema: BLAKE3 of every migration that shipped (append-only).",
        Form::Text,
        &entries,
        &|bytes: &[u8]| Ok(bytes.to_vec()),
    )
    .unwrap_or_else(|report| panic!("{report}"));
    // Every recorded migration still exists.
    let listed = std::fs::read_to_string(&fixture).unwrap();
    for label in listed
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(' ').map(|(label, _)| label))
    {
        assert!(
            entries.iter().any(|(name, _)| name == label),
            "migration {label} shipped and was removed"
        );
    }
}

/// A database a newer coordinator migrated is refused with a typed error
/// and left as it is: this build never runs on a schema it does not know.
async fn newer_databases_are_refused(db: Db) {
    let dir = tempfile::tempdir().unwrap();
    let Some(url) = database(db, dir.path()).await else {
        return;
    };
    let store = Store::connect(&url, 2).await.unwrap();
    store.migrate().await.unwrap();
    store.close().await;
    // What the next release's first migration leaves behind.
    let pool = AnyPool::connect(&url).await.unwrap();
    sqlx::query(
        "INSERT INTO _sqlx_migrations \
         (version, description, success, checksum, execution_time) \
         VALUES (9999, 'from a newer acequia', TRUE, $1, 0)",
    )
    .bind(vec![0u8; 48])
    .execute(&pool)
    .await
    .unwrap();
    let store = Store::connect(&url, 2).await.unwrap();
    let error = store.migrate().await.unwrap_err();
    assert!(
        matches!(
            &error,
            acequia_coordinator::store::StoreError::Migrate(
                sqlx::migrate::MigrateError::VersionMissing(9999)
            )
        ),
        "{error:?}"
    );
    store.close().await;
    let newest: i64 = sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(newest, 9999);
    pool.close().await;
}

mod newer {
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sqlite_databases_of_a_newer_coordinator_are_refused() {
        super::newer_databases_are_refused(super::Db::Sqlite).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn postgres_databases_of_a_newer_coordinator_are_refused() {
        super::newer_databases_are_refused(super::Db::Postgres).await;
    }
}
