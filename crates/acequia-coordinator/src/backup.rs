//! Backups of a coordinator: the database and the three secrets that live
//! beside it, never in it.
//!
//! A backup is a directory:
//!
//! - `backup.json`: what was backed up (organization, revision, schema,
//!   the coordinator key nodes pin) and the BLAKE3 hash of every file.
//! - `coordinator.db`: a consistent copy of a SQLite database, taken
//!   online with `VACUUM INTO`. A Postgres database is dumped with
//!   `pg_dump` next to it (docs/ops/backup.md); the coordinator does not
//!   speak the dump format.
//! - `org.key`, `coordinator.key`, `integrations.key` (unless left out):
//!   the organization signing key (losing it loses the organization), the
//!   transport key every node pins, and the key webhook secrets are sealed
//!   under. Every file is `0600` inside a `0700` directory.
//!
//! [`verify`] opens a backup without changing it and checks that it can
//! be restored: files intact, the schema known to this build, the keys
//! matching the database and what nodes pin. [`restore`] puts a verified
//! SQLite backup and its keys where the configuration expects them.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use acequia_core::{CoordinatorKey, OrgId};
use serde::{Deserialize, Serialize};

use crate::config::Settings;
use crate::keys::{IntegrationsKeyFile, KeyError, OrgKeyFile, TransportKeyFile, copy_private};
use crate::model::Timestamp;
use crate::store::{Backend, MigrationRecord, Store, StoreError};

/// The manifest's file name.
pub const MANIFEST: &str = "backup.json";
/// The SQLite copy's file name.
pub const DATABASE: &str = "coordinator.db";
/// The organization key's file name in a backup.
pub const ORG_KEY: &str = "org.key";
/// The transport key's file name in a backup.
pub const TRANSPORT_KEY: &str = "coordinator.key";
/// The integrations key's file name in a backup.
pub const INTEGRATIONS_KEY: &str = "integrations.key";

/// Format of [`Manifest`].
const FORMAT: u32 = 1;

/// Why a backup or restore failed.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// The target directory holds files already.
    #[error("{0} is not empty; back up into a new directory")]
    NotEmpty(PathBuf),
    /// A file could not be read or written.
    #[error("cannot {op} {path}")]
    Io {
        /// What was being done.
        op: &'static str,
        /// The file.
        path: PathBuf,
        /// OS error.
        #[source]
        source: io::Error,
    },
    /// A key file could not be copied or read.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The database failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The database holds no organization.
    #[error("the database holds no organization")]
    NoOrganization,
    /// The manifest does not parse or has another format.
    #[error("{path} is not a backup manifest this build reads")]
    Manifest {
        /// The manifest.
        path: PathBuf,
    },
    /// The backup failed verification.
    #[error("the backup failed verification; nothing was restored")]
    Unverified(Box<Report>),
    /// Restoring would replace a file that exists.
    #[error("{0} exists; stop every replica and pass --force to move it aside")]
    Exists(PathBuf),
    /// The configured database is not a SQLite file.
    #[error("the configured database is not a SQLite file; restore Postgres with pg_restore")]
    NotSqlite,
}

/// What a backup holds, written as `backup.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Manifest format.
    pub format: u32,
    /// When the backup was taken (Unix seconds).
    pub created_at: i64,
    /// `sqlite` or `postgres`.
    pub backend: String,
    /// The organization's id.
    pub org: String,
    /// Its domain.
    pub domain: String,
    /// The directory revision at backup time.
    pub revision: u64,
    /// The last schema migration applied.
    pub schema: i64,
    /// The coordinator key nodes pin, when the transport key was backed up.
    pub coordinator_key: Option<String>,
    /// Files of the backup and their BLAKE3 hashes (hex).
    pub files: BTreeMap<String, String>,
}

/// Where the live secrets are.
#[derive(Clone, Debug)]
pub struct Secrets {
    /// The organization key.
    pub org: OrgKeyFile,
    /// The transport key.
    pub transport: TransportKeyFile,
    /// The integrations key.
    pub integrations: IntegrationsKeyFile,
}

impl From<&Settings> for Secrets {
    fn from(settings: &Settings) -> Self {
        Self {
            org: settings.key_file.clone(),
            transport: settings.transport_key_file.clone(),
            integrations: settings.integrations_key_file.clone(),
        }
    }
}

/// Backs up `store` and, with `keys`, the secrets into `dir`, which must
/// not exist or be empty. The SQLite copy is consistent while replicas
/// serve; on Postgres only the manifest and keys are written and the
/// database is dumped with `pg_dump` beside them.
///
/// # Errors
///
/// [`BackupError`] when anything cannot be read or written; a key file
/// that does not exist is skipped (the integrations key is created on the
/// first start, so it may not exist yet).
pub async fn backup(
    store: &Store,
    secrets: &Secrets,
    dir: &Path,
    keys: bool,
    now: Timestamp,
) -> Result<Manifest, BackupError> {
    if fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some()) {
        return Err(BackupError::NotEmpty(dir.to_owned()));
    }
    crate::keys::create_private_dir(dir)?;
    let mut tx = store.read().await?;
    let org = tx.org().await?.ok_or(BackupError::NoOrganization)?;
    tx.commit().await?;
    let schema = store
        .applied_migrations()
        .await?
        .last()
        .map_or(0, |migration| migration.version);
    let backend = match store.backend() {
        Backend::Sqlite => {
            store.vacuum_into(&dir.join(DATABASE)).await?;
            restrict(&dir.join(DATABASE))?;
            "sqlite"
        }
        Backend::Postgres => "postgres",
    };
    let mut coordinator_key = None;
    if keys {
        for (path, name) in [
            (secrets.org.path(), ORG_KEY),
            (secrets.transport.path(), TRANSPORT_KEY),
            (secrets.integrations.path(), INTEGRATIONS_KEY),
        ] {
            if path.exists() {
                copy_private(path, &dir.join(name))?;
            }
        }
        if secrets.transport.path().exists() {
            coordinator_key = Some(secrets.transport.load()?.coordinator_key().to_string());
        }
    }
    let mut files = BTreeMap::new();
    for name in [DATABASE, ORG_KEY, TRANSPORT_KEY, INTEGRATIONS_KEY] {
        let path = dir.join(name);
        if path.exists() {
            files.insert(name.to_owned(), hash(&path)?);
        }
    }
    let manifest = Manifest {
        format: FORMAT,
        created_at: now.0,
        backend: backend.to_owned(),
        org: org.id.to_string(),
        domain: org.domain.to_string(),
        revision: org.revision,
        schema,
        coordinator_key,
        files,
    };
    let text = serde_json::to_vec_pretty(&manifest).map_err(|error| BackupError::Io {
        op: "encode",
        path: dir.join(MANIFEST),
        source: io::Error::other(error),
    })?;
    let path = dir.join(MANIFEST);
    fs::write(&path, text).map_err(|source| BackupError::Io {
        op: "write",
        path: path.clone(),
        source,
    })?;
    restrict(&path)?;
    Ok(manifest)
}

/// How one check of [`verify`] went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Fine.
    Ok(String),
    /// Restorable, but something needs attention.
    Warn(String),
    /// Not restorable as it is.
    Fail(String),
}

/// One check of [`verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// What was checked.
    pub name: &'static str,
    /// How it went.
    pub outcome: Outcome,
}

/// Everything [`verify`] checked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The checks, in order.
    pub checks: Vec<Check>,
}

impl Report {
    /// Whether no check failed.
    #[must_use]
    pub fn passed(&self) -> bool {
        !self
            .checks
            .iter()
            .any(|check| matches!(check.outcome, Outcome::Fail(_)))
    }

    fn push(&mut self, name: &'static str, outcome: Outcome) {
        self.checks.push(Check { name, outcome });
    }
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for check in &self.checks {
            let (mark, text) = match &check.outcome {
                Outcome::Ok(text) => ("ok  ", text),
                Outcome::Warn(text) => ("warn", text),
                Outcome::Fail(text) => ("FAIL", text),
            };
            writeln!(f, "{mark} {:<16} {text}", check.name)?;
        }
        Ok(())
    }
}

/// What to verify a backup against.
#[derive(Clone, Debug, Default)]
pub struct VerifyOptions {
    /// A Postgres database the dump was restored into; without it the
    /// backup's SQLite copy is opened.
    pub database_url: Option<String>,
    /// The coordinator key nodes pin today (`acequia-coordinator
    /// coordinator-key` on a live replica).
    pub pinned: Option<CoordinatorKey>,
}

/// Checks the backup in `dir` can be restored, without changing it.
///
/// # Errors
///
/// [`BackupError::Manifest`] when `dir` holds no manifest; every other
/// problem is a failed check of the report.
pub async fn verify(dir: &Path, options: &VerifyOptions) -> Result<Report, BackupError> {
    let manifest = read_manifest(dir)?;
    let mut report = Report::default();
    check_files(dir, &manifest, &mut report);
    let url = match &options.database_url {
        Some(url) => url.clone(),
        None if manifest.files.contains_key(DATABASE) => {
            format!("sqlite://{}?mode=ro", dir.join(DATABASE).display())
        }
        None => {
            report.push(
                "database",
                Outcome::Fail(
                    "no SQLite copy in the backup; restore the pg_dump and pass --database-url"
                        .to_owned(),
                ),
            );
            return Ok(report);
        }
    };
    let store = match Store::connect(&url, 1).await {
        Ok(store) => store,
        Err(error) => {
            report.push(
                "database",
                Outcome::Fail(format!("cannot open it: {error}")),
            );
            return Ok(report);
        }
    };
    let checked = check_database(&store, dir, &manifest, options, &mut report).await;
    store.close().await;
    if let Err(error) = checked {
        report.push("database", Outcome::Fail(error.to_string()));
    }
    Ok(report)
}

/// Verifies the SQLite backup in `dir`, then copies its database and keys
/// to where `settings` expects them. Every replica must be stopped. Files
/// already there are refused, or with `force` renamed to
/// `<name>.before-restore`; keys already there that are the same file are
/// kept.
///
/// # Errors
///
/// [`BackupError::Unverified`] when verification failed (nothing was
/// changed), [`BackupError::NotSqlite`] for a Postgres configuration,
/// [`BackupError::Exists`] without `force`, [`BackupError::Io`].
pub async fn restore(dir: &Path, settings: &Settings, force: bool) -> Result<Report, BackupError> {
    let target = sqlite_file(&settings.database_url).ok_or(BackupError::NotSqlite)?;
    let report = verify(dir, &VerifyOptions::default()).await?;
    if !report.passed() {
        return Err(BackupError::Unverified(Box::new(report)));
    }
    let secrets = Secrets::from(settings);
    let mut moves = vec![(dir.join(DATABASE), target.clone())];
    for (name, path) in [
        (ORG_KEY, secrets.org.path()),
        (TRANSPORT_KEY, secrets.transport.path()),
        (INTEGRATIONS_KEY, secrets.integrations.path()),
    ] {
        let from = dir.join(name);
        if from.exists() && !same_contents(&from, path) {
            moves.push((from, path.to_owned()));
        }
    }
    // SQLite's journal files belong to the database they sit next to.
    let journals = ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = target.clone().into_os_string();
        name.push(suffix);
        PathBuf::from(name)
    });
    let occupied: Vec<PathBuf> = moves
        .iter()
        .map(|(_, to)| to.clone())
        .chain(journals)
        .filter(|path| path.exists())
        .collect();
    if let Some(first) = occupied.first()
        && !force
    {
        return Err(BackupError::Exists(first.clone()));
    }
    for path in occupied {
        let mut aside = path.clone().into_os_string();
        aside.push(".before-restore");
        fs::rename(&path, &aside).map_err(|source| BackupError::Io {
            op: "move aside",
            path,
            source,
        })?;
    }
    for (from, to) in moves {
        copy_private(&from, &to)?;
    }
    Ok(report)
}

/// The file a `sqlite:` URL names; `None` for other engines and memory.
#[must_use]
pub fn sqlite_file(url: &str) -> Option<PathBuf> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    let path = rest.split('?').next().unwrap_or(rest);
    (!path.is_empty() && !path.contains(":memory:")).then(|| PathBuf::from(path))
}

/// Reads `dir`'s manifest.
///
/// # Errors
///
/// [`BackupError::Manifest`] when it is missing, malformed or of another
/// format.
pub fn read_manifest(dir: &Path) -> Result<Manifest, BackupError> {
    let path = dir.join(MANIFEST);
    let bad = || BackupError::Manifest { path: path.clone() };
    let text = fs::read(&path).map_err(|_| bad())?;
    let manifest: Manifest = serde_json::from_slice(&text).map_err(|_| bad())?;
    if manifest.format != FORMAT {
        return Err(bad());
    }
    Ok(manifest)
}

fn check_files(dir: &Path, manifest: &Manifest, report: &mut Report) {
    let mut broken = Vec::new();
    for (name, expected) in &manifest.files {
        match hash(&dir.join(name)) {
            Ok(actual) if &actual == expected => {}
            Ok(_) => broken.push(format!("{name} changed")),
            Err(_) => broken.push(format!("{name} missing")),
        }
    }
    report.push(
        "files",
        if broken.is_empty() {
            Outcome::Ok(format!("{} files intact", manifest.files.len()))
        } else {
            Outcome::Fail(broken.join(", "))
        },
    );
}

async fn check_database(
    store: &Store,
    dir: &Path,
    manifest: &Manifest,
    options: &VerifyOptions,
    report: &mut Report,
) -> Result<(), BackupError> {
    report.push("schema", schema_outcome(store).await?);
    let mut tx = store.read().await?;
    let org = tx.org().await?.ok_or(BackupError::NoOrganization)?;
    let integrations_check = tx.integrations_key_check(org.id).await?;
    tx.commit().await?;
    report.push(
        "organization",
        if manifest
            .org
            .parse::<OrgId>()
            .is_ok_and(|recorded| recorded == org.id)
        {
            Outcome::Ok(format!("{} at revision {}", org.domain, org.revision))
        } else {
            Outcome::Fail(format!(
                "the database holds {}, the manifest {}",
                org.domain, manifest.domain
            ))
        },
    );
    report.push("org.key", org_key_outcome(dir, &org.public_key));
    report.push("coordinator.key", transport_outcome(dir, manifest, options));
    report.push(
        "integrations.key",
        integrations_outcome(dir, integrations_check.as_deref()),
    );
    Ok(())
}

async fn schema_outcome(store: &Store) -> Result<Outcome, BackupError> {
    let applied = store.applied_migrations().await?;
    let known: BTreeMap<i64, Vec<u8>> = store
        .known_migrations()
        .into_iter()
        .map(|MigrationRecord { version, checksum }| (version, checksum))
        .collect();
    let mut unknown = Vec::new();
    let mut changed = Vec::new();
    for migration in &applied {
        match known.get(&migration.version) {
            None => unknown.push(migration.version),
            Some(checksum) if *checksum != migration.checksum => changed.push(migration.version),
            Some(_) => {}
        }
    }
    let pending = known.len().saturating_sub(applied.len() - unknown.len());
    let last = applied.last().map_or(0, |migration| migration.version);
    Ok(if !unknown.is_empty() {
        Outcome::Fail(format!(
            "migrations {unknown:?} are newer than this build; restore with the release that took the backup"
        ))
    } else if !changed.is_empty() {
        Outcome::Fail(format!("migrations {changed:?} differ from this build's"))
    } else if pending > 0 {
        Outcome::Warn(format!(
            "at migration {last}; {pending} newer migrations run at the next start"
        ))
    } else {
        Outcome::Ok(format!("at migration {last}, current"))
    })
}

fn org_key_outcome(dir: &Path, public: &acequia_core::OrgPublicKey) -> Outcome {
    let path = dir.join(ORG_KEY);
    if !path.exists() {
        return Outcome::Warn(
            "not in the backup: without the organization's org.key the database cannot be opened"
                .to_owned(),
        );
    }
    match OrgKeyFile::from(path).load() {
        Ok(key) if key.public_key() == *public => {
            Outcome::Ok("signs for the organization in the database".to_owned())
        }
        Ok(_) => Outcome::Fail("another organization's key".to_owned()),
        Err(error) => Outcome::Fail(error.to_string()),
    }
}

fn transport_outcome(dir: &Path, manifest: &Manifest, options: &VerifyOptions) -> Outcome {
    let path = dir.join(TRANSPORT_KEY);
    if !path.exists() {
        return Outcome::Warn(
            "not in the backup: nodes pin the coordinator key; a new one makes every node join again"
                .to_owned(),
        );
    }
    let key = match TransportKeyFile::from(path).load() {
        Ok(keypair) => keypair.coordinator_key(),
        Err(error) => return Outcome::Fail(error.to_string()),
    };
    if manifest
        .coordinator_key
        .as_deref()
        .is_some_and(|recorded| recorded.parse::<CoordinatorKey>() != Ok(key))
    {
        return Outcome::Fail("not the key the manifest records".to_owned());
    }
    match options.pinned {
        Some(pinned) if pinned != key => {
            Outcome::Fail(format!("nodes pin {pinned}, the backup holds {key}"))
        }
        Some(_) => Outcome::Ok(format!("{key}, the key nodes pin")),
        None => Outcome::Ok(format!("{key} (compare with what nodes pin)")),
    }
}

fn integrations_outcome(dir: &Path, stored: Option<&[u8]>) -> Outcome {
    let path = dir.join(INTEGRATIONS_KEY);
    let Some(stored) = stored else {
        return Outcome::Ok("no webhook secrets sealed yet".to_owned());
    };
    if !path.exists() {
        return Outcome::Warn(
            "not in the backup: webhook secrets cannot be unsealed without it".to_owned(),
        );
    }
    match IntegrationsKeyFile::from(path).load() {
        Ok(key) if key.check().as_slice() == stored => {
            Outcome::Ok("unseals the database's webhook secrets".to_owned())
        }
        Ok(_) => Outcome::Fail("not the key the webhook secrets are sealed under".to_owned()),
        Err(error) => Outcome::Fail(error.to_string()),
    }
}

fn hash(path: &Path) -> Result<String, BackupError> {
    let mut hasher = blake3::Hasher::new();
    let mut file = fs::File::open(path).map_err(|source| BackupError::Io {
        op: "read",
        path: path.to_owned(),
        source,
    })?;
    io::copy(&mut file, &mut hasher).map_err(|source| BackupError::Io {
        op: "read",
        path: path.to_owned(),
        source,
    })?;
    Ok(hasher.finalize().to_hex().to_string())
}

fn same_contents(a: &Path, b: &Path) -> bool {
    matches!((fs::read(a), fs::read(b)), (Ok(a), Ok(b)) if a == b)
}

/// Makes `path` readable by its owner only.
fn restrict(path: &Path) -> Result<(), BackupError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            BackupError::Io {
                op: "restrict",
                path: path.to_owned(),
                source,
            }
        })?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::sqlite_file;

    #[test]
    fn sqlite_urls_name_their_file() {
        assert_eq!(
            sqlite_file("sqlite:///var/lib/acequia-coordinator/coordinator.db?mode=rwc"),
            Some("/var/lib/acequia-coordinator/coordinator.db".into())
        );
        assert_eq!(sqlite_file("sqlite:data.db"), Some("data.db".into()));
        assert_eq!(sqlite_file("sqlite::memory:"), None);
        assert_eq!(sqlite_file("postgres://db/acequia"), None);
    }
}
