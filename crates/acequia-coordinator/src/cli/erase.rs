//! `user erase`: erasing everything held about one person.

use acequia_coordinator::ErasureOptions;
use acequia_coordinator::analytics::AnalyticsStore;
use acequia_coordinator::config::Settings;
use clap::Args;

use super::confirm::confirm;
use super::{CliError, open};

/// Whom to erase and how.
#[derive(Debug, Args)]
pub(super) struct Erase {
    /// User name or id.
    user: String,
    /// Another name they are known by in notes and descriptions, replaced
    /// too (may be repeated).
    #[arg(long, value_name = "NAME")]
    also: Vec<String>,
    /// Go on although rules, groups or other configuration in use still
    /// name them: it stays as it is.
    #[arg(long)]
    keep_mentions: bool,
    /// Erase without asking. Without it nothing changes unless `yes` is
    /// typed on a terminal.
    #[arg(long)]
    yes: bool,
}

impl Erase {
    pub(super) async fn run(self, settings: &Settings) -> Result<(), CliError> {
        let analytics =
            AnalyticsStore::connect(&settings.analytics_url, settings.analytics_max_connections)
                .await?;
        analytics.migrate().await?;
        let admin = open(settings).await?.with_analytics(analytics);
        let result = self.erase(&admin).await;
        admin.close().await;
        result
    }

    async fn erase(self, admin: &super::Admin) -> Result<(), CliError> {
        let options = ErasureOptions {
            also: self.also,
            keep_mentions: self.keep_mentions,
        };
        let user = admin.user(&self.user).await?;
        let plan = admin.plan_erasure(user.id, &options).await?;
        println!("to erase: {} ({})", plan.user.name, plan.user.id);
        println!("  records will name   {}", plan.pseudonym);
        println!("  replaced in records {}", plan.names.join(", "));
        let list = |what: &str, names: Vec<String>| {
            if !names.is_empty() {
                println!("  {what:<19} {}", names.join(", "));
            }
        };
        list(
            "devices",
            plan.devices
                .iter()
                .map(|device| device.name.as_str().to_owned())
                .collect(),
        );
        list(
            "roles",
            plan.roles
                .iter()
                .map(|role| role.as_str().to_owned())
                .collect(),
        );
        // Whoever depends on these must make new ones.
        list("API tokens, gone", plan.tokens.clone());
        list("webhooks, gone", plan.webhooks.clone());
        if plan.requests > 0 {
            println!("  change requests     {}, gone", plan.requests);
        }
        if !plan.in_use.is_empty() {
            println!("still named by configuration in use:");
            for mention in &plan.in_use {
                println!("  {mention}");
            }
            if !options.keep_mentions {
                eprintln!("edit those first, or pass --keep-mentions to leave them as they are");
                return Err(CliError::StillNamed);
            }
        }
        confirm(self.yes, &format!("erase {} for good", plan.user.name))?;
        let done = admin.erase_user(user.id, &options).await?;
        println!(
            "erased {}: {} device(s), {} record(s) rewritten, {} analytics row(s) deleted",
            plan.pseudonym, done.devices, done.records, done.analytics
        );
        if let Err(error) = admin.compact().await {
            tracing::warn!(%error, "the database file was not compacted");
            eprintln!(
                "deleted rows may remain in the database file until its space is used again: \
                 run `VACUUM` on it when the coordinator is stopped"
            );
        }
        eprintln!(
            "backups, logs and what webhooks delivered keep what they had (docs/ops/operations.md)"
        );
        Ok(())
    }
}
