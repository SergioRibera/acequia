//! `backup`, `backup verify` and `restore`: copies of the database and the
//! secrets beside it (docs/ops/backup.md).

use std::path::PathBuf;

use acequia_coordinator::backup::{self, BackupError, Secrets, VerifyOptions};
use acequia_coordinator::config::Settings;
use acequia_coordinator::model::{Clock as _, SystemClock};
use acequia_coordinator::store::{Backend, Store};
use acequia_core::CoordinatorKey;
use clap::{Args, Subcommand};

use super::CliError;

/// `backup`: take one, or check one.
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub(crate) struct BackupArgs {
    /// New, empty directory to write the backup into.
    #[arg(required = true)]
    dir: Option<PathBuf>,
    /// Leave the key files out (keep them in a separate, safer place: they
    /// are not in the database and the organization cannot be opened
    /// without org.key).
    #[arg(long)]
    no_keys: bool,
    #[command(subcommand)]
    command: Option<BackupCommand>,
}

#[derive(Debug, Subcommand)]
enum BackupCommand {
    /// Check a backup can be restored, without changing anything: files
    /// intact, schema known to this build, keys matching the database.
    Verify {
        /// The backup directory.
        dir: PathBuf,
        /// A Postgres database the backup's dump was restored into (the
        /// SQLite copy in the backup otherwise).
        #[arg(long, value_name = "URL")]
        database_url: Option<String>,
        /// The coordinator key nodes pin today, to check the backup's
        /// transport key against.
        #[arg(long, value_name = "KEY")]
        expect_coordinator_key: Option<CoordinatorKey>,
    },
}

impl BackupArgs {
    pub(crate) async fn run(self, settings: &Settings) -> Result<(), CliError> {
        match (self.command, self.dir) {
            (
                Some(BackupCommand::Verify {
                    dir,
                    database_url,
                    expect_coordinator_key,
                }),
                _,
            ) => {
                let options = VerifyOptions {
                    database_url,
                    pinned: expect_coordinator_key,
                };
                let report = backup::verify(&dir, &options).await?;
                print!("{report}");
                if report.passed() {
                    Ok(())
                } else {
                    Err(BackupError::Unverified(Box::new(report)).into())
                }
            }
            (None, Some(dir)) => take(settings, &dir, !self.no_keys).await,
            (None, None) => Err(CliError::Missing("the backup directory")),
        }
    }
}

async fn take(settings: &Settings, dir: &std::path::Path, keys: bool) -> Result<(), CliError> {
    // No migration: the backup is of the database as the replicas use it.
    let store = Store::connect(&settings.database_url, 1).await?;
    let taken = backup::backup(
        &store,
        &Secrets::from(settings),
        dir,
        keys,
        SystemClock.now(),
    )
    .await;
    let backend = store.backend();
    store.close().await;
    let manifest = taken?;
    println!(
        "backup of {} at revision {} (migration {}) in {}",
        manifest.domain,
        manifest.revision,
        manifest.schema,
        dir.display()
    );
    for name in manifest.files.keys() {
        println!("  {name}");
    }
    if backend == Backend::Postgres {
        println!(
            "Postgres: dump the database next to it now, for example\n  \
             pg_dump --format=custom --file {}/coordinator.pgdump \"$DATABASE_URL\"",
            dir.display()
        );
    }
    if keys {
        println!(
            "The key files are secrets: store the backup encrypted and readable by \
             operators only."
        );
    } else {
        println!(
            "Keys left out: back up org.key, coordinator.key and integrations.key \
             separately; they are not in the database."
        );
    }
    Ok(())
}

/// `restore`: put a verified SQLite backup where the configuration expects
/// it.
pub(crate) async fn restore(
    settings: &Settings,
    dir: PathBuf,
    force: bool,
) -> Result<(), CliError> {
    let report = backup::restore(&dir, settings, force).await?;
    print!("{report}");
    println!(
        "Restored. Start the coordinator; nodes holding newer netmaps get a \
         snapshot when they reconnect. Re-apply what changed after the backup \
         (revocations above all)."
    );
    Ok(())
}
