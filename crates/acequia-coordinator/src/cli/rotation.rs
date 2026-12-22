//! `coordinator-key rotate|finish|cancel` and `integrations-key rotate`:
//! replacing the coordinator's transport key and the integrations key
//! (docs/ops/key-rotation.md).

use acequia_coordinator::Reseal;
use acequia_coordinator::config::Settings;
use acequia_coordinator::keys::{IntegrationsKey, KeyError};
use acequia_core::StaticKeypair;
use clap::Subcommand;

use super::{CliError, open};

/// The steps of a coordinator key rotation.
#[derive(Clone, Copy, Debug, Subcommand)]
pub(super) enum KeyRotation {
    /// Create the next key (`coordinator.key.next`) beside the current
    /// one. Copy it to every replica; they announce it to connected nodes
    /// within one heartbeat, and nodes accept it from then on.
    Rotate,
    /// Make the next key the current one on this replica (the old secret
    /// is removed), then restart it. Run on every replica, then restart
    /// them together.
    Finish,
    /// Give up a rotation: remove the next key on this replica.
    Cancel,
}

/// `integrations-key` commands.
#[derive(Clone, Copy, Debug, Subcommand)]
pub(super) enum IntegrationsKeyCommand {
    /// Re-seal every webhook secret under a fresh key and replace
    /// integrations.key with it. Stop every replica first, then copy the
    /// new file to each of them before starting them again.
    Rotate {
        /// Rotate even though replicas look alive (a replica that crashed
        /// keeps its registration for `serve.replica_expiry_secs`).
        #[arg(long)]
        force: bool,
    },
}

impl KeyRotation {
    pub(super) fn run(self, settings: &Settings) -> Result<(), CliError> {
        let current = &settings.transport_key_file;
        let next = current.next();
        match self {
            Self::Rotate => {
                let key = if let Some(key) = next.load_if_present()? {
                    println!("a rotation is already under way");
                    key
                } else {
                    let key = StaticKeypair::generate().map_err(CliError::Randomness)?;
                    next.create(&key)?;
                    key
                };
                println!("next coordinator key {}", key.coordinator_key());
                println!(
                    "copy {} to every replica's state directory; they announce it within one heartbeat",
                    next.path().display()
                );
                println!(
                    "once the nodes had time to connect, run `coordinator-key finish` on every replica and restart them"
                );
            }
            Self::Finish => {
                let key = current.promote_next()?;
                println!("coordinator key {}", key.coordinator_key());
                println!("restart this replica; nodes that never learned this key must join again");
            }
            Self::Cancel => match next.load_if_present()? {
                Some(_) => {
                    next.remove()?;
                    println!(
                        "rotation given up on this replica; remove the file on the others too"
                    );
                }
                None => println!("no rotation under way"),
            },
        }
        Ok(())
    }
}

impl IntegrationsKeyCommand {
    pub(super) async fn run(self, settings: &Settings) -> Result<(), CliError> {
        let Self::Rotate { force } = self;
        let current = &settings.integrations_key_file;
        let old = current.load()?;
        // The new key is written before anything is re-sealed under it, so
        // a rotation interrupted after its transaction can be finished.
        let next = current.next();
        let new = match next.load() {
            Ok(key) => key,
            Err(KeyError::Missing { .. }) => {
                let key = IntegrationsKey::generate().map_err(CliError::Randomness)?;
                next.create(&key)?;
                key
            }
            Err(error) => return Err(error.into()),
        };
        let admin = open(settings).await?;
        let result = admin
            .reseal_integrations(&old, &new, settings.serve.replica_expiry, force)
            .await;
        admin.store().close().await;
        match result? {
            Reseal::Resealed { webhooks } => {
                println!("re-sealed the secrets of {webhooks} webhook(s)");
            }
            Reseal::Done => println!("the secrets were re-sealed already"),
        }
        current.promote_next()?;
        println!(
            "{} replaced; copy it to every replica before starting them",
            current.path().display()
        );
        Ok(())
    }
}
