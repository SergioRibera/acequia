//! Test harness: a coordinator over a fresh SQLite or Postgres database, a
//! manual clock and helpers to register devices.

use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::{Clock, Device, Timestamp, UserName};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::control::RedeemInvite;
use acequia_core::{DeviceName, DevicePublicKey, OrgDomain, TrustedOrgs};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Environment variable naming a Postgres server the tests may create
/// databases on (`postgres://user@host:port/postgres`).
pub(crate) const POSTGRES_ENV: &str = "ACEQUIA_TEST_POSTGRES";

/// Clock the tests move by hand.
#[derive(Clone, Debug, Default)]
pub(crate) struct ManualClock(Arc<AtomicI64>);

impl ManualClock {
    pub(crate) fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp(self.0.load(Ordering::SeqCst))
    }
}

/// Which database a test runs on.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Db {
    Sqlite,
    Postgres,
}

pub(crate) struct Harness {
    pub(crate) admin: Coordinator<ManualClock>,
    pub(crate) clock: ManualClock,
    pub(crate) store: Store,
    pub(crate) key_file: OrgKeyFile,
    pub(crate) dir: tempfile::TempDir,
    /// The test database, on Postgres.
    #[allow(
        dead_code,
        reason = "read by some of the test binaries sharing this module"
    )]
    pub(crate) postgres: Option<String>,
    next_key: AtomicU32,
    /// Keeps an in-memory database while `store` replaces its connection.
    keeper: Option<Store>,
}

impl Harness {
    /// A harness on `db`, or `None` when Postgres is not configured.
    pub(crate) async fn new(db: Db) -> Option<Self> {
        let (store, postgres) = match db {
            Db::Sqlite => return Some(Self::sqlite_in_memory().await),
            Db::Postgres => {
                let Ok(server) = std::env::var(POSTGRES_ENV) else {
                    eprintln!("{POSTGRES_ENV} is not set; Postgres variant skipped");
                    return None;
                };
                let url = fresh_database(&server).await;
                (Store::connect(&url, 4).await.unwrap(), Some(url))
            }
        };
        Some(Self::with_store(store, postgres, tempfile::tempdir().unwrap()).await)
    }

    /// A harness on SQLite in memory. A replica stopped in the middle of a
    /// query closes its connection, and the database lives while one is
    /// open: a second one, never used, keeps it.
    async fn sqlite_in_memory() -> Self {
        let name = acequia_core::LocalId::random().unwrap();
        let url = format!("sqlite:file:acequia-{name}?mode=memory");
        let keeper = Store::connect(&url, 1).await.unwrap();
        let store = Store::connect(&url, 1).await.unwrap();
        let mut harness = Self::with_store(store, None, tempfile::tempdir().unwrap()).await;
        harness.keeper = Some(keeper);
        harness
    }

    /// A harness on SQLite in a file (`sqlite_file`'s path), for what an
    /// in-memory database cannot do (copies of the file).
    #[allow(
        dead_code,
        reason = "used by some of the test binaries sharing this module"
    )]
    pub(crate) async fn sqlite_file() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let url = format!(
            "sqlite://{}?mode=rwc",
            dir.path().join("coordinator.db").display()
        );
        let store = Store::connect(&url, 4).await.unwrap();
        Self::with_store(store, None, dir).await
    }

    async fn with_store(store: Store, postgres: Option<String>, dir: tempfile::TempDir) -> Self {
        store.migrate().await.unwrap();
        let key_file = OrgKeyFile::from(dir.path().join("state").join("org.key"));
        let clock = ManualClock::default();
        clock.advance(1_797_240_600);
        let admin = Coordinator::init(
            store.clone(),
            OrgDomain::try_from("acme.example").unwrap(),
            &key_file,
            clock.clone(),
        )
        .await
        .unwrap();
        Self {
            admin,
            clock,
            store,
            key_file,
            dir,
            postgres,
            next_key: AtomicU32::new(1),
            keeper: None,
        }
    }

    /// Another replica over the same database and key.
    pub(crate) async fn replica(&self) -> Coordinator<ManualClock> {
        Coordinator::open(self.store.clone(), &self.key_file, self.clock.clone())
            .await
            .unwrap()
    }

    pub(crate) fn trusted(&self) -> TrustedOrgs {
        [self.admin.org_key()].into_iter().collect()
    }

    pub(crate) fn fresh_key(&self) -> DevicePublicKey {
        let n = self.next_key.fetch_add(1, Ordering::SeqCst);
        // The first 255 keys repeat one byte; later ones carry the counter.
        let mut bytes = [0xee; 32];
        match u8::try_from(n) {
            Ok(byte) => bytes = [byte; 32],
            Err(_) => bytes[..4].copy_from_slice(&n.to_le_bytes()),
        }
        DevicePublicKey::from(bytes)
    }

    /// Registers a device named `name` owned by the user named `owner`
    /// (created as a placeholder if missing).
    pub(crate) async fn device(&self, name: &str, owner: &str) -> Device {
        let target = match self.admin.user(owner).await {
            Ok(user) => NewInviteTarget::User(user.id),
            Err(_) => NewInviteTarget::NamedPlaceholder(UserName::try_from(owner).unwrap()),
        };
        let (_, code) = self
            .admin
            .create_invite(NewInvite {
                target,
                max_uses: Some(1),
                ttl: std::time::Duration::from_hours(1),
                groups: Vec::new(),
                approval: acequia_coordinator::model::InviteApproval::None,
            })
            .await
            .unwrap();
        let registration = self
            .admin
            .redeem(&RedeemInvite {
                code,
                name: DeviceName::try_from(name).unwrap(),
                public_key: self.fresh_key(),
                outbound_budget: u32::MAX,
            })
            .await
            .unwrap();
        self.admin
            .device(&registration.record.id().to_string())
            .await
            .unwrap()
    }
}

/// Creates an empty database on the Postgres server and returns its URL.
pub(crate) async fn fresh_database(server: &str) -> String {
    use sqlx::Connection as _;
    sqlx::any::install_default_drivers();
    let name = format!("acequia_test_{}", acequia_core::LocalId::random().unwrap());
    let mut admin = sqlx::AnyConnection::connect(server).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    admin.close().await.unwrap();
    // Swap the database name, keeping any query (e.g. `?host=/socket/dir`).
    let (location, query) = server.split_once('?').unwrap_or((server, ""));
    let (base, _) = location.rsplit_once('/').unwrap();
    if query.is_empty() {
        format!("{base}/{name}")
    } else {
        format!("{base}/{name}?{query}")
    }
}

/// A one-file HTTP server whose response the test changes.
pub(crate) struct ListServer {
    pub(crate) url: String,
    response: Arc<Mutex<(u16, Vec<u8>)>>,
}

impl ListServer {
    pub(crate) async fn start(body: &[u8]) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/list.txt", listener.local_addr().unwrap());
        let response = Arc::new(Mutex::new((200, body.to_vec())));
        let shared = Arc::clone(&response);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let (status, body) = shared.lock().unwrap().clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buffer[..n]),
                        }
                    }
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self { url, response }
    }

    pub(crate) fn serve(&self, status: u16, body: &[u8]) {
        *self.response.lock().unwrap() = (status, body.to_vec());
    }
}
