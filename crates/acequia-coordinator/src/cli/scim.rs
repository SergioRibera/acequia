//! `scim ...`: the organization's directory for the operator: connecting
//! the identity provider, telling its people from accounts that exist and
//! mapping its groups.

use acequia_coordinator::config::Settings;
use acequia_coordinator::model::SystemClock;
use acequia_coordinator::{
    Coordinator, Disconnect, MapTo, OnDeactivate, SCIM_ROTATION_GRACE_SECS, ScimError,
    ScimProvider, ScimTarget,
};
use acequia_core::ScimToken;
use clap::{Args, Subcommand};

use super::CliError;

type Admin = Coordinator<SystemClock>;

#[derive(Debug, Subcommand)]
pub(super) enum ScimCommand {
    /// Show the connection: its state, people and groups.
    Status,
    /// Connect an identity provider and print the URL and token to give it
    /// (the token is shown only once).
    Connect {
        /// `okta`, `entra`, `authentik` or `generic`.
        provider: ScimProvider,
        /// What happens to people it turns off or deletes: `suspend`, or
        /// `revoke` to revoke their devices and invitations too.
        #[arg(long, default_value = "suspend")]
        on_deactivate: OnDeactivate,
    },
    /// Replace the token; the previous one works for another hour.
    Rotate,
    /// Change what happens to people it turns off from now on.
    OnDeactivate {
        /// `suspend` or `revoke`.
        what: OnDeactivate,
    },
    /// Disconnect it. Nothing is deleted; people and groups are
    /// administered here again.
    Disconnect {
        /// Let in everyone it suspended.
        #[arg(long)]
        reactivate: bool,
    },
    /// List people who share an address or name with an account that
    /// exists: `link` or `separate` each.
    Pending,
    /// Say that a pending person is the account that shares their address:
    /// the directory manages it from now on.
    Link {
        /// User name or id, as `pending` lists them.
        person: String,
    },
    /// Say that a pending person is somebody else: they get an account of
    /// their own.
    Separate {
        /// User name or id, as `pending` lists them.
        person: String,
    },
    /// List its groups and what each is mapped to.
    Groups,
    /// Map one of its groups. The people of the group it is mapped to
    /// become exactly those of the directory.
    Map {
        /// Name or id, as `groups` lists them.
        group: String,
        #[command(flatten)]
        to: Target,
    },
    /// Show what it did, newest first.
    Events {
        /// How many.
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub(super) struct Target {
    /// An existing group (name or id).
    #[arg(long, value_name = "GROUP")]
    to: Option<String>,
    /// A new group with this name.
    #[arg(long, value_name = "NAME")]
    new: Option<String>,
    /// Nothing; the group it was mapped to keeps its people.
    #[arg(long)]
    none: bool,
    /// Nothing, and stop listing it as unassigned.
    #[arg(long)]
    ignore: bool,
}

fn show_token(settings: &Settings, token: &ScimToken) {
    match &settings.scim.base_url {
        Some(url) => println!("url    {url}"),
        None => println!("url    /scim/v2 on the public URL (web.public_url is not set)"),
    }
    println!("token  {token}");
    println!("The token is not shown again.");
    if !settings.scim.enabled {
        println!("The server is off: set `enabled = true` under [scim] and restart.");
    }
}

fn unknown(error: ScimError, what: &str) -> CliError {
    match error {
        ScimError::Other(error) => error.into(),
        error => CliError::Directory {
            what: what.to_owned(),
            source: Box::new(error),
        },
    }
}

impl ScimCommand {
    pub(super) async fn run(self, admin: &Admin, settings: &Settings) -> Result<(), CliError> {
        match self {
            Self::Status => status(admin, settings).await?,
            Self::Connect {
                provider,
                on_deactivate,
            } => show_token(
                settings,
                &admin.scim_connect(provider, on_deactivate).await?,
            ),
            Self::Rotate => {
                show_token(settings, &admin.scim_rotate().await?);
                println!(
                    "The previous token works for {} minutes more.",
                    SCIM_ROTATION_GRACE_SECS / 60
                );
            }
            Self::OnDeactivate { what } => admin.scim_set_on_deactivate(what).await?,
            Self::Disconnect { reactivate } => {
                let how = if reactivate {
                    Disconnect::Reactivate
                } else {
                    Disconnect::KeepSuspended
                };
                let back = admin.scim_disconnect(how).await?;
                println!("disconnected; {} people let back in", back.len());
            }
            Self::Pending => {
                for user in admin.scim_unlinked().await? {
                    println!(
                        "{}  {:<32}  {}",
                        user.id,
                        user.person.user_name,
                        user.candidate
                            .map_or_else(|| "-".to_owned(), |id| id.to_string())
                    );
                }
            }
            Self::Link { person } => {
                let (_, account) = admin
                    .scim_link(&person)
                    .await
                    .map_err(|error| unknown(error, &person))?;
                println!("{person} is {} ({})", account.name, account.id);
            }
            Self::Separate { person } => {
                let (_, account) = admin
                    .scim_separate(&person)
                    .await
                    .map_err(|error| unknown(error, &person))?;
                println!(
                    "{person} is the new account {} ({})",
                    account.name, account.id
                );
            }
            Self::Groups => groups(admin).await?,
            Self::Map { group, to } => {
                let to = to.resolve(admin).await?;
                admin
                    .scim_map(&group, to)
                    .await
                    .map_err(|error| unknown(error, &group))?;
            }
            Self::Events { limit } => {
                for event in admin.scim_events(limit).await? {
                    println!(
                        "{}  {:<17}  {}  {}",
                        event.at,
                        event.kind.as_str(),
                        event.subject,
                        event.detail
                    );
                }
            }
        }
        Ok(())
    }
}

impl Target {
    async fn resolve(self, admin: &Admin) -> Result<MapTo, CliError> {
        Ok(match self {
            Self { to: Some(name), .. } => MapTo::Existing(admin.group(&name).await?.id),
            Self {
                new: Some(name), ..
            } => MapTo::New(super::group_name(&name)?),
            Self { ignore: true, .. } => MapTo::Ignore,
            Self { .. } => MapTo::Nothing,
        })
    }
}

async fn status(admin: &Admin, settings: &Settings) -> Result<(), CliError> {
    let served = if settings.scim.enabled { "on" } else { "off" };
    println!("server         {served}");
    let Some(status) = admin.scim_status().await? else {
        println!("connection     none");
        return Ok(());
    };
    println!("provider       {}", status.provider);
    println!("state          {}", status.state.as_str());
    println!("on deactivate  {}", status.on_deactivate.as_str());
    println!("connected      {}", status.created_at);
    if let Some(at) = status.last_success_at {
        println!("last call      {at}");
    }
    println!(
        "people         {} ({} pending)",
        status.people, status.unlinked
    );
    println!("groups         {}", status.groups);
    Ok(())
}

async fn groups(admin: &Admin) -> Result<(), CliError> {
    let names = admin.groups().await?;
    for group in admin.scim_all_groups().await? {
        let target = match group.target {
            ScimTarget::Unassigned => "unassigned".to_owned(),
            ScimTarget::Ignored => "ignored".to_owned(),
            ScimTarget::Group(id) => names
                .iter()
                .find(|group| group.id == id)
                .map_or_else(|| id.to_string(), |group| group.name.to_string()),
        };
        println!(
            "{}  {:<32}  {:>5} people  {target}",
            group.id,
            group.display_name,
            group.members.len()
        );
    }
    Ok(())
}
