//! `webhook list|create|delete|test`: webhooks for the operator. A webhook
//! is created on behalf of an owner (`--as`), who becomes its creator; the
//! operator's creation applies without approval, like its other changes.

use std::collections::BTreeSet;

use acequia_coordinator::Coordinator;
use acequia_coordinator::config::Settings;
use acequia_coordinator::model::SystemClock;
use acequia_core::WebhookId;
use acequia_core::control::admin::{
    AdminError, EventSelection, EventType, Field, Problem, WebhookContent, WebhookSpec,
};
use clap::Subcommand;

use super::CliError;

type Admin = Coordinator<SystemClock>;

#[derive(Debug, Subcommand)]
pub(super) enum WebhookCommand {
    /// List webhooks.
    List,
    /// Create a webhook and print its signing secret (shown only once).
    Create {
        /// Name: lowercase letters, digits and dashes.
        name: String,
        /// Where deliveries go (`https://`).
        url: String,
        /// The owner who creates it (name or id).
        #[arg(long = "as", value_name = "OWNER")]
        owner: String,
        /// An event type (`invite.used`); repeat for several. Without any,
        /// every type.
        #[arg(long = "event")]
        events: Vec<String>,
        /// Payloads carry names, summaries and references too, not only
        /// identifiers.
        #[arg(long)]
        full: bool,
        /// Create it switched off.
        #[arg(long)]
        disabled: bool,
    },
    /// Delete a webhook (by name or id) and its deliveries.
    Delete {
        /// Name or id.
        webhook: String,
    },
    /// Send a `webhook.test` event now and print the answer.
    Test {
        /// Name or id.
        webhook: String,
    },
}

fn invalid(message: String) -> CliError {
    CliError::Admin(AdminError::Invalid(vec![Problem {
        field: Field::Request,
        message,
    }]))
}

/// The organization with the integrations key, created on its first use
/// (the first replica's start).
pub(super) async fn with_webhooks(admin: Admin, settings: &Settings) -> Result<Admin, CliError> {
    let file = &settings.integrations_key_file;
    let (key, created) = file.load_or_create()?;
    match admin
        .with_webhooks(key, settings.webhook_destinations)
        .await
    {
        Ok(admin) => Ok(admin),
        Err(error) => {
            if created && let Err(cleanup) = file.remove() {
                tracing::warn!(error = %cleanup, "cannot remove an unused integrations key");
            }
            Err(error.into())
        }
    }
}

async fn find(admin: &Admin, webhook: &str) -> Result<WebhookId, CliError> {
    if let Ok(local) = webhook.parse() {
        return Ok(WebhookId::new(admin.org_id(), local));
    }
    admin
        .webhooks_for_operator()
        .await
        .map_err(CliError::Admin)?
        .into_iter()
        .find(|found| found.name == webhook)
        .map(|found| found.id)
        .ok_or(CliError::Admin(AdminError::NotFound))
}

impl WebhookCommand {
    pub(super) async fn run(self, admin: Admin, settings: &Settings) -> Result<(), CliError> {
        let admin = with_webhooks(admin, settings).await?;
        match self {
            Self::List => {
                for webhook in admin
                    .webhooks_for_operator()
                    .await
                    .map_err(CliError::Admin)?
                {
                    let state = match webhook.paused {
                        None => "active".to_owned(),
                        Some(pause) => format!("paused ({pause:?})").to_ascii_lowercase(),
                    };
                    println!(
                        "{} {:<24} {:<22} {:<12} queued {:<5} {}",
                        webhook.id.local(),
                        webhook.name,
                        state,
                        webhook.content.as_str(),
                        webhook.queued,
                        webhook.url
                    );
                }
            }
            Self::Create {
                name,
                url,
                owner,
                events,
                full,
                disabled,
            } => {
                let owner = admin.user(&owner).await?.id;
                let events = if events.is_empty() {
                    EventSelection::All
                } else {
                    EventSelection::Only(
                        events
                            .iter()
                            .map(|event| event.parse::<EventType>().map_err(invalid))
                            .collect::<Result<BTreeSet<_>, _>>()?,
                    )
                };
                let spec = WebhookSpec {
                    name,
                    url,
                    events,
                    content: if full {
                        WebhookContent::Full
                    } else {
                        WebhookContent::Identifiers
                    },
                    enabled: !disabled,
                };
                let (webhook, secret) = admin
                    .create_webhook_as_operator(owner, spec)
                    .await
                    .map_err(CliError::Admin)?;
                println!("{}", secret.expose());
                eprintln!(
                    "webhook {} ({}); the signing secret is shown only now",
                    webhook.name,
                    webhook.id.local()
                );
            }
            Self::Delete { webhook } => {
                let id = find(&admin, &webhook).await?;
                admin
                    .delete_webhook_as_operator(id)
                    .await
                    .map_err(CliError::Admin)?;
                println!("deleted {webhook}");
            }
            Self::Test { webhook } => {
                let id = find(&admin, &webhook).await?;
                let delivery = admin
                    .test_webhook_as_operator(id)
                    .await
                    .map_err(CliError::Admin)?;
                let answer = match (delivery.status, delivery.error) {
                    (Some(status), None) => status.to_string(),
                    (_, Some(error)) => error.as_str().to_owned(),
                    (None, None) => "no answer".to_owned(),
                };
                println!(
                    "{} {} in {} ms",
                    delivery.state.as_str(),
                    answer,
                    delivery.duration_ms.unwrap_or(0)
                );
                if !delivery.response_excerpt.is_empty() {
                    println!("{}", delivery.response_excerpt);
                }
            }
        }
        Ok(())
    }
}
