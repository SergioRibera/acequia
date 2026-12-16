//! `token create|list|revoke`: API tokens for the operator. A token always
//! acts on behalf of an owner (`--as`), who must hold the owner role; the
//! operator's creation applies without approval, like its other changes.

use std::collections::BTreeSet;

use acequia_coordinator::Coordinator;
use acequia_coordinator::model::SystemClock;
use acequia_core::control::admin::{AdminError, Field, Problem, Scope, TokenLifetime, TokenSpec};
use acequia_core::{IpNetwork, TokenId};
use clap::Subcommand;

use super::CliError;
use super::access::RoleArg;

type Admin = Coordinator<SystemClock>;

#[derive(Debug, Subcommand)]
pub(super) enum TokenCommand {
    /// Create an API token and print it (shown only once).
    Create {
        /// Name: lowercase letters, digits and dashes.
        name: String,
        /// The owner it acts on behalf of (name or id).
        #[arg(long = "as", value_name = "OWNER")]
        owner: String,
        /// The role it acts as (never owner).
        #[arg(long, value_enum)]
        role: RoleArg,
        /// A scope (`invites:create`); repeat for several.
        #[arg(long = "scope", required = true)]
        scopes: Vec<String>,
        /// Days it lives: 30, 90, 365 or `never`.
        #[arg(long, default_value = "90")]
        expires: String,
        /// Acknowledge a token that never expires (`--expires never`).
        #[arg(long)]
        acknowledge_no_expiry: bool,
        /// A client network allowed to use it (CIDR); repeat for several.
        /// Without any, every address may.
        #[arg(long = "allow")]
        networks: Vec<String>,
    },
    /// List tokens.
    List,
    /// Revoke a token (by name or id) at once.
    Revoke {
        /// Name or id.
        token: String,
        /// Why.
        #[arg(long, default_value = "")]
        reason: String,
    },
}

fn invalid(message: String) -> CliError {
    CliError::Admin(AdminError::Invalid(vec![Problem {
        field: Field::Request,
        message,
    }]))
}

impl TokenCommand {
    pub(super) async fn run(self, admin: &Admin) -> Result<(), CliError> {
        match self {
            Self::Create {
                name,
                owner,
                role,
                scopes,
                expires,
                acknowledge_no_expiry,
                networks,
            } => {
                let owner = admin.user(&owner).await?.id;
                let scopes = scopes
                    .iter()
                    .map(|scope| scope.parse::<Scope>().map_err(invalid))
                    .collect::<Result<BTreeSet<_>, _>>()?;
                let lifetime = match expires.as_str() {
                    "never" => Some(TokenLifetime::Never),
                    days => days.parse().ok().and_then(TokenLifetime::from_days),
                }
                .filter(|lifetime| *lifetime != TokenLifetime::Never || expires == "never")
                .ok_or_else(|| invalid("--expires is 30, 90, 365 or never".to_owned()))?;
                let ip_allow = networks
                    .iter()
                    .map(|net| {
                        net.parse::<IpNetwork>()
                            .map_err(|error| invalid(format!("--allow {net}: {error}")))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let spec = TokenSpec {
                    name,
                    role: role.into(),
                    scopes,
                    ip_allow,
                    lifetime,
                    acknowledge_no_expiry,
                };
                let (token, secret) = admin
                    .create_token_as_operator(owner, spec)
                    .await
                    .map_err(CliError::Admin)?;
                println!("{secret}");
                eprintln!(
                    "token {} ({}), {}; shown only now",
                    token.name,
                    token.id.local(),
                    token.expires_at.map_or_else(
                        || "never expires".to_owned(),
                        |at| format!("expires {}", acequia_coordinator::model::Timestamp(at))
                    )
                );
            }
            Self::List => {
                for token in admin.tokens_for_operator().await? {
                    let scopes = token
                        .scopes
                        .iter()
                        .map(|scope| scope.as_str())
                        .collect::<Vec<_>>()
                        .join(",");
                    let expires = match (token.expires_at, token.lifetime) {
                        (Some(at), _) => acequia_coordinator::model::Timestamp(at).to_string(),
                        (None, TokenLifetime::Never) => "never".to_owned(),
                        (None, _) => "-".to_owned(),
                    };
                    println!(
                        "{} {:<24} {:<10} {:<14} expires {:<20} {}",
                        token.id.local(),
                        token.name,
                        token.state.as_str(),
                        token.role.as_str(),
                        expires,
                        scopes
                    );
                }
            }
            Self::Revoke { token, reason } => {
                let id = match token.parse() {
                    Ok(local) => TokenId::new(admin.org_id(), local),
                    Err(_) => admin
                        .tokens_for_operator()
                        .await?
                        .into_iter()
                        .find(|found| found.name == token)
                        .map(|found| found.id)
                        .ok_or(CliError::Admin(AdminError::NotFound))?,
                };
                let revoked = admin
                    .revoke_token_as_operator(id, &reason)
                    .await
                    .map_err(CliError::Admin)?;
                println!("revoked {}", revoked.name);
            }
        }
        Ok(())
    }
}
