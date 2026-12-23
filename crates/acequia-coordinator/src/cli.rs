//! Admin command line.

mod access;
mod backup;
mod bulk;
mod confirm;
mod doctor;
mod erase;
mod export;
mod output;
mod reauth;
mod rotation;
mod scim;
mod serve;
mod tokens;
mod webhooks;

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use acequia_coordinator::analytics::AnalyticsStore;
use acequia_coordinator::config::{Config, ConfigError, Overrides, Paths, Settings};
use acequia_coordinator::keys::{KeyError, create_private_dir};
use acequia_coordinator::model::{
    ExternalIdentity, GroupName, InviteApproval, NameError, SystemClock, UserName,
};
use acequia_coordinator::server::ServeError;
use acequia_coordinator::store::{Store, StoreError};
use acequia_coordinator::{
    BLOCKLIST_REFRESH_INTERVAL, ClaimTarget, Coordinator, Error, InviteLinks, NewInvite,
    NewInviteTarget, RefreshScope,
};
use acequia_core::{
    BlocklistFormat, DeviceName, DnsNameError, InviteId, LocalId, OrgDomain, StaticKeypair,
};
use acequia_dns::{FetchConfig, FetchError, Fetcher};
use clap::{Args, Parser, Subcommand, ValueEnum};

/// acequia coordinator: administer the organization's control plane.
#[derive(Debug, Parser)]
#[command(version, about)]
pub(crate) struct Cli {
    /// Configuration file [default: config.toml in the configuration directory].
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Database URL (`sqlite:…` or `postgres://…`), overriding the configuration.
    #[arg(long, global = true, value_name = "URL")]
    database_url: Option<String>,
    /// State directory (database, organization key), overriding the configuration.
    #[arg(long, global = true, value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Log filter (`info`, `acequia_coordinator=debug`), overriding the configuration.
    #[arg(long, global = true, value_name = "FILTER")]
    log: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the organization: its key files and database.
    Init {
        /// Organization domain, the DNS suffix of every device [default: org.domain].
        #[arg(long)]
        domain: Option<String>,
    },
    /// Serve nodes over zudp until stopped (systemd, launchd, the Windows
    /// service manager or a terminal).
    Serve {
        /// UDP address to listen on, overriding serve.listen.
        #[arg(long, value_name = "ADDR")]
        listen: Option<SocketAddr>,
        /// Run where the coordinator is only a preview (Windows), as
        /// `preview = true` does.
        #[arg(long)]
        preview: bool,
    },
    /// Print the first owner's invite that the first start wrote (or a new
    /// one with --new).
    SetupLink {
        /// Issue a new one-use owner invite and replace the stored one.
        #[arg(long)]
        new: bool,
    },
    /// Print the coordinator key nodes pin, or rotate it.
    CoordinatorKey {
        /// Create the key file first if it does not exist (copy the file to
        /// every replica instead of creating one per replica).
        #[arg(long)]
        create: bool,
        /// A step of a key rotation (docs/ops/key-rotation.md).
        #[command(subcommand)]
        rotation: Option<rotation::KeyRotation>,
    },
    /// Rotate the key webhook secrets are sealed under.
    IntegrationsKey {
        #[command(subcommand)]
        command: rotation::IntegrationsKeyCommand,
    },
    /// Back up the database and the key files beside it into a new
    /// directory (`backup <dir>`), or check a backup (`backup verify`).
    Backup(backup::BackupArgs),
    /// Restore a verified SQLite backup and its keys to the configured
    /// paths. Stop every replica first.
    Restore {
        /// The backup directory.
        dir: PathBuf,
        /// Move files already there aside (`.before-restore`) instead of
        /// refusing.
        #[arg(long)]
        force: bool,
    },
    /// Check the installation: configuration, database, keys, clock, ports,
    /// public addresses, sign-in providers and backups. Changes nothing.
    /// Exits with 1 when something is wrong and 3 when there are only
    /// warnings.
    Doctor(doctor::Doctor),
    #[command(flatten)]
    Admin(AdminCommand),
}

/// Commands on an initialized organization.
#[derive(Debug, Subcommand)]
enum AdminCommand {
    /// Show the organization.
    Org,
    /// Print the public link to join without an invite (open enrollment
    /// or a provider login), with the pinned keys and no secret.
    JoinLink {
        /// Also draw the https spelling as a QR code.
        #[arg(long)]
        qr: bool,
    },
    /// Manage invite codes.
    #[command(subcommand)]
    Invite(InviteCommand),
    /// Manage users.
    #[command(subcommand)]
    User(UserCommand),
    /// Manage groups.
    #[command(subcommand)]
    Group(GroupCommand),
    /// Manage devices.
    #[command(subcommand)]
    Device(DeviceCommand),
    /// Manage the Cedar access policy.
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Manage DNS blocklists assigned to groups.
    #[command(subcommand)]
    Blocklist(BlocklistCommand),
    /// Inspect netmaps.
    #[command(subcommand)]
    Netmap(NetmapCommand),
    /// Manage roles (`role add <user> owner` makes the first owner).
    #[command(subcommand)]
    Role(access::RoleCommand),
    /// Manage exit nodes.
    #[command(subcommand)]
    Exit(access::ExitCommand),
    /// Show or change organization settings.
    #[command(subcommand)]
    Settings(access::SettingsCommand),
    /// Show or change how often people prove their devices are theirs.
    #[command(subcommand)]
    Reauth(reauth::ReauthCommand),
    /// Show a device's last posture report.
    Posture {
        /// Device name or id.
        device: String,
    },
    /// Show the latest admin actions that are not policy versions.
    Audit,
    /// Write the organization's directory (people, groups, devices, rules,
    /// settings) as JSON, without secrets. It cannot be imported: `backup`
    /// and `restore` move an organization.
    Export {
        /// A new file, instead of standard output.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Manage API tokens of the HTTP admin API.
    #[command(subcommand)]
    Token(tokens::TokenCommand),
    /// Manage webhooks.
    #[command(subcommand)]
    Webhook(webhooks::WebhookCommand),
    /// Manage the organization's directory: the identity provider that
    /// creates and turns off people over SCIM.
    #[command(subcommand)]
    Scim(scim::ScimCommand),
    /// Explain why one device may or may not reach another now.
    Explain {
        /// Connecting device, name or id.
        from: String,
        /// Target device, name or id.
        to: String,
        /// Protocol and port (`tcp/22`, `udp/53`, `icmp/0`); any traffic when absent.
        #[arg(long)]
        port: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum InviteCommand {
    /// Create an invite and print its code (shown only once).
    Create(InviteCreate),
    /// List invites.
    List,
    /// Revoke an invite (by id, as `invite list` shows it).
    Revoke {
        /// Invite id.
        invite: String,
    },
}

#[derive(Debug, Args)]
struct InviteCreate {
    /// Register devices under this existing user.
    #[arg(long, conflicts_with = "name")]
    user: Option<String>,
    /// Register devices under a placeholder with this name (created if needed).
    /// Without --user or --name, each device gets a new random placeholder.
    #[arg(long)]
    name: Option<String>,
    /// Number of devices the code may register [default: from the configuration].
    #[arg(long, conflicts_with = "unlimited", value_parser = clap::value_parser!(u32).range(1..))]
    uses: Option<u32>,
    /// No limit on the number of devices.
    #[arg(long)]
    unlimited: bool,
    /// Hours until the code expires [default: from the configuration].
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    ttl_hours: Option<u32>,
    /// A group the owner of each registered device joins (name or id;
    /// repeat for several).
    #[arg(long = "group")]
    groups: Vec<String>,
    /// Registered devices wait for approval (`device approve`).
    #[arg(long)]
    approval: bool,
    /// Also draw the invite link as a QR code on standard error (needs
    /// invite.endpoints).
    #[arg(long)]
    qr: bool,
}

#[derive(Debug, Subcommand)]
enum UserCommand {
    /// Add a member.
    Add {
        /// Unique name.
        name: String,
        /// Make the user an organization admin.
        #[arg(long)]
        admin: bool,
        /// Identity provider of the account to bind (with --subject).
        #[arg(long, requires = "subject")]
        provider: Option<String>,
        /// Account subject at the provider (with --provider).
        #[arg(long, requires = "provider")]
        subject: Option<String>,
    },
    /// List users.
    List,
    /// Show a user with its groups and devices.
    Show {
        /// User name or id.
        user: String,
    },
    /// Rename a user.
    Rename {
        /// User name or id.
        user: String,
        /// New name.
        name: String,
    },
    /// Grant or revoke organization admin rights.
    Admin {
        /// User name or id.
        user: String,
        /// Whether the user is an admin.
        #[arg(action = clap::ArgAction::Set)]
        admin: bool,
    },
    /// Suspend a user: account, devices, groups and roles stay and give no
    /// access until `reactivate`.
    Suspend {
        /// User name or id.
        user: String,
    },
    /// Lift a user's suspension, whoever suspended them.
    Reactivate {
        /// User name or id.
        user: String,
    },
    /// Delete a user without live devices. Records keep their name: see
    /// `erase`.
    Delete {
        /// User name or id.
        user: String,
    },
    /// Erase a person: their account, devices and everything held about
    /// them go, and records name a pseudonym instead.
    Erase(erase::Erase),
    /// Write everything held about a person as JSON. Texts people wrote may
    /// name others: read it before handing it over.
    Export {
        /// User name or id.
        user: String,
        /// Another name they are known by, looked for in notes and
        /// descriptions too (may be repeated).
        #[arg(long, value_name = "NAME")]
        also: Vec<String>,
        /// A new file, instead of standard output.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Replace a placeholder with a member or a provider account; its
    /// devices stay.
    Claim(UserClaim),
}

#[derive(Debug, Args)]
struct UserClaim {
    /// Placeholder name or id.
    placeholder: String,
    /// Merge into this existing member.
    #[arg(long, conflicts_with_all = ["provider", "subject", "name"], required_unless_present = "provider")]
    into: Option<String>,
    /// Identity provider of the person's account (with --subject).
    #[arg(long, requires = "subject")]
    provider: Option<String>,
    /// Account subject at the provider (with --provider).
    #[arg(long, requires = "provider")]
    subject: Option<String>,
    /// New name when the placeholder becomes the account's user.
    #[arg(long)]
    name: Option<String>,
}

#[derive(Debug, Subcommand)]
enum GroupCommand {
    /// Create a group.
    Add {
        /// Unique name.
        name: String,
        /// Groups to nest it in.
        #[arg(long = "parent")]
        parents: Vec<String>,
    },
    /// List groups.
    List,
    /// Show a group with its direct members and blocklists.
    Show {
        /// Group name or id.
        group: String,
    },
    /// Rename a group.
    Rename {
        /// Group name or id.
        group: String,
        /// New name.
        name: String,
    },
    /// Delete a group.
    Delete {
        /// Group name or id.
        group: String,
    },
    /// Nest a group in another.
    Nest {
        /// Group to nest.
        child: String,
        /// Group to nest it in.
        parent: String,
    },
    /// Un-nest a group.
    Unnest {
        /// Nested group.
        child: String,
        /// Its parent.
        parent: String,
    },
    /// Add a user to a group.
    AddUser {
        /// Group name or id.
        group: String,
        /// User name or id.
        user: String,
    },
    /// Remove a user from a group.
    RemoveUser {
        /// Group name or id.
        group: String,
        /// User name or id.
        user: String,
    },
    /// Add a device to a group directly.
    AddDevice {
        /// Group name or id.
        group: String,
        /// Device name or id.
        device: String,
    },
    /// Remove a device from a group.
    RemoveDevice {
        /// Group name or id.
        group: String,
        /// Device name or id.
        device: String,
    },
}

#[derive(Debug, Subcommand)]
enum DeviceCommand {
    /// List devices.
    List {
        /// Include revoked devices.
        #[arg(long)]
        all: bool,
    },
    /// Show a device.
    Show {
        /// Device name or id.
        device: String,
    },
    /// Rename a device.
    Rename {
        /// Device name or id.
        device: String,
        /// New host name.
        name: String,
    },
    /// Revoke a device: it leaves every netmap.
    Revoke {
        /// Device name or id.
        device: String,
    },
    /// Revoke every device matching the options, after showing them: for
    /// incidents.
    RevokeBulk(bulk::BulkRevoke),
    /// Have a device replace its key as soon as it is connected.
    RotateKey {
        /// Device name or id.
        device: String,
    },
    /// Vouch for a device: its re-authentication period starts again, and
    /// an expired device returns.
    Renew {
        /// Device name or id.
        device: String,
    },
    /// List devices waiting for approval.
    Pending,
    /// Approve a device waiting for approval: it joins the network.
    Approve {
        /// Device name or id.
        device: String,
    },
    /// Reject a device waiting for approval: it is revoked.
    Reject {
        /// Device name or id.
        device: String,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Validate and save a policy (`-` reads standard input).
    Set {
        /// Cedar policy file.
        file: PathBuf,
    },
    /// Print the current policy.
    Show,
    /// Validate a policy and evaluate it over the directory without saving.
    Check {
        /// Cedar policy file (`-` reads standard input).
        file: PathBuf,
    },
    /// List policy versions, newest first.
    History,
}

#[derive(Debug, Subcommand)]
enum BlocklistCommand {
    /// Assign a blocklist source to a group. Without --blake3 or --file the
    /// source is fetched now and its content pinned.
    Add {
        /// Group name or id.
        group: String,
        /// Where the list is downloaded from.
        #[arg(long)]
        url: String,
        /// Pin this BLAKE3 hash (hex) instead of fetching the source.
        #[arg(long, conflicts_with = "file")]
        blake3: Option<String>,
        /// Pin the hash of this local copy instead of fetching the source.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Line format of the list.
        #[arg(long, value_enum, default_value_t = Format::Domains)]
        format: Format,
    },
    /// Remove a blocklist from a group.
    Remove {
        /// Group name or id.
        group: String,
        /// The list's URL.
        url: String,
    },
    /// List assignments.
    List,
    /// Fetch sources and pin content that changed.
    Refresh {
        /// Only sources not fetched in the last 24 hours.
        #[arg(long)]
        due: bool,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Format {
    /// `hosts` file lines.
    Hosts,
    /// One domain per line.
    Domains,
    /// Adblock network rules.
    Adblock,
}

impl From<Format> for BlocklistFormat {
    fn from(format: Format) -> Self {
        match format {
            Format::Hosts => Self::Hosts,
            Format::Domains => Self::Domains,
            Format::Adblock => Self::Adblock,
        }
    }
}

#[derive(Debug, Subcommand)]
enum NetmapCommand {
    /// Print a device's current netmap.
    Show {
        /// Device name or id.
        device: String,
    },
}

/// Why a command failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CliError {
    /// `serve` on Windows without the preview opt-in.
    #[cfg(windows)]
    #[error(
        "the Windows coordinator is a preview: it has never run on Windows (its owner-only key \
         file ACLs included); pass `serve --preview` or set `preview = true` (ACEQUIA_COORDINATOR_PREVIEW=true) to run it \
         anyway (docs/ops/install.md)"
    )]
    PreviewPlatform,
    /// The configuration is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The database failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The state directory could not be created.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// A person or group of the directory could not be changed.
    #[error("`{what}`: {source}")]
    Directory {
        /// As the operator named it.
        what: String,
        /// Why.
        source: Box<acequia_coordinator::ScimError>,
    },
    /// The operation failed.
    #[error(transparent)]
    Coordinator(#[from] Error),
    /// The identity providers could not be set up.
    #[error(transparent)]
    Oidc(#[from] acequia_coordinator::oidc::OidcError),
    /// The HTTP endpoint could not start.
    #[error(transparent)]
    Web(#[from] acequia_coordinator::web::WebError),
    /// The metrics listener failed.
    #[error(transparent)]
    Metrics(#[from] acequia_coordinator::metrics::MetricsError),
    /// A backup, its verification or a restore failed.
    #[error(transparent)]
    Backup(#[from] acequia_coordinator::backup::BackupError),
    /// The log filter does not parse.
    #[error("invalid log filter `{filter}`")]
    LogFilter {
        /// The filter.
        filter: String,
        /// Parser error.
        #[source]
        source: tracing_subscriber::filter::ParseError,
    },
    /// `init` needs a domain.
    #[error("no organization domain: pass --domain or set org.domain")]
    NoDomain,
    /// A domain or device name is not a DNS name.
    #[error("invalid {what} `{value}`")]
    DnsName {
        /// Which argument.
        what: &'static str,
        /// The value.
        value: String,
        /// Why.
        #[source]
        source: DnsNameError,
    },
    /// A user or group name is invalid.
    #[error("invalid name `{value}`")]
    Name {
        /// The value.
        value: String,
        /// Why.
        #[source]
        source: NameError,
    },
    /// The blocklist downloader could not start.
    #[error("cannot create the blocklist downloader")]
    Fetch(#[source] FetchError),
    /// The async runtime could not start.
    #[error("cannot start the async runtime")]
    Runtime(#[source] std::io::Error),
    /// A destructive command was not confirmed.
    #[error("nothing was changed: pass --yes, or type `yes` on a terminal")]
    Unconfirmed,
    /// An export could not be written as JSON.
    #[error("cannot write the export as JSON")]
    ExportJson(#[source] serde_json::Error),
    /// The file of an export could not be written.
    #[error("cannot write {path}")]
    ExportFile {
        /// The file.
        path: PathBuf,
        /// OS error.
        #[source]
        source: std::io::Error,
    },
    /// Configuration in use names the person to erase.
    #[error("nothing was changed: configuration in use names them")]
    StillNamed,
    /// A required argument is missing.
    #[error("missing {0}")]
    Missing(&'static str),
    /// An invite id does not parse.
    #[error("`{0}` is not an invite id")]
    InviteId(String),
    /// A BLAKE3 hash is not 64 hex digits.
    #[error("`{0}` is not a BLAKE3 hash (64 hex digits)")]
    Hash(String),
    /// The control server failed.
    #[error(transparent)]
    Serve(#[from] ServeError),
    /// The first start could not prepare the organization.
    #[error(transparent)]
    Setup(#[from] acequia_coordinator::setup::SetupError),
    /// The service host failed.
    #[error("the service host failed")]
    ServiceHost(#[source] istmo_plugins::ServiceHostError),
    /// The istmo runtime could not start.
    #[error("cannot start the istmo runtime")]
    Istmo(#[source] istmo_core::IstmoError),
    /// Randomness for a new key was unavailable.
    #[error("no randomness available")]
    Randomness(#[source] getrandom::Error),
    /// An admin operation was refused.
    #[error(transparent)]
    Admin(acequia_core::control::admin::AdminError),
    /// A file could not be read.
    #[error("cannot read {path}")]
    Read {
        /// The file.
        path: PathBuf,
        /// OS error.
        #[source]
        source: std::io::Error,
    },
}

type Admin = Coordinator<SystemClock>;

impl Cli {
    /// Loads the configuration and starts logging.
    pub(crate) fn settings(&self) -> Result<Settings, CliError> {
        let paths = Paths::platform();
        let file = self.config.clone().unwrap_or_else(|| paths.config_file());
        let overrides = Overrides {
            database_url: self.database_url.clone(),
            state_dir: self.state_dir.clone(),
            log: self.log.clone(),
            listen: match &self.command {
                Command::Serve { listen, .. } => *listen,
                _ => None,
            },
            preview: matches!(self.command, Command::Serve { preview: true, .. }),
        };
        let settings = Config::load(&file, self.config.is_some(), overrides)?.resolve(&paths)?;
        let filter = tracing_subscriber::EnvFilter::try_new(&settings.log).map_err(|source| {
            CliError::LogFilter {
                filter: settings.log.clone(),
                source,
            }
        })?;
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init();
        Ok(settings)
    }

    /// The `doctor` command, which reports a rejected configuration instead
    /// of failing on it: [`Cli::doctor`].
    pub(crate) const fn is_doctor(&self) -> bool {
        matches!(self.command, Command::Doctor(_))
    }

    /// Runs `doctor`.
    pub(crate) async fn doctor(
        self,
        settings: Result<Settings, CliError>,
    ) -> Result<ExitCode, CliError> {
        match self.command {
            Command::Doctor(doctor) => doctor.run(settings).await,
            _ => Box::pin(self.run(settings?))
                .await
                .map(|()| ExitCode::SUCCESS),
        }
    }

    /// Whether the command is `serve`, which blocks under the service host
    /// and starts its own async runtime: [`Cli::serve`].
    pub(crate) const fn is_serve(&self) -> bool {
        matches!(self.command, Command::Serve { .. })
    }

    /// Runs `serve` until the service manager (or Ctrl+C) stops it.
    pub(crate) fn serve(settings: Settings) -> Result<(), CliError> {
        serve::run(settings)
    }

    pub(crate) async fn run(self, settings: Settings) -> Result<(), CliError> {
        let command = match self.command {
            Command::Init { domain } => return init(&settings, domain.as_deref()).await,
            Command::CoordinatorKey {
                rotation: Some(rotation),
                ..
            } => return rotation.run(&settings),
            Command::CoordinatorKey {
                create,
                rotation: None,
            } => return coordinator_key(&settings, create),
            Command::IntegrationsKey { command } => return command.run(&settings).await,
            Command::Backup(args) => return args.run(&settings).await,
            Command::Restore { dir, force } => return backup::restore(&settings, dir, force).await,
            Command::SetupLink { new: false } => {
                print!("{}", acequia_coordinator::setup::read_setup(&settings)?);
                return Ok(());
            }
            Command::SetupLink { new: true } => {
                let admin = open(&settings).await?;
                let setup = acequia_coordinator::setup::issue_owner_invite(&admin, &settings).await;
                admin.store().close().await;
                print!("{}", setup?.text);
                return Ok(());
            }
            // `main` runs `serve` outside any async runtime; see `Cli::serve`.
            Command::Serve { .. } => return serve::run(settings),
            Command::Doctor(doctor) => return doctor.run(Ok(settings)).await.map(drop),
            Command::Admin(command) => command,
        };
        let admin = open(&settings).await?;
        let result = Box::pin(command.run(&admin, &settings)).await;
        admin.store().close().await;
        result
    }
}

/// What invite links carry, when `invite.endpoints` lists any.
fn invite_links(settings: &Settings, key: &StaticKeypair) -> Option<InviteLinks> {
    let links = &settings.invite_links;
    (!links.endpoints.is_empty()).then(|| InviteLinks {
        name: links.name.clone(),
        endpoints: links.endpoints.clone(),
        coordinator_key: key.coordinator_key(),
        web_host: links.web_host.clone(),
    })
}

/// Enrollment and the identity providers as configured.
fn enrollment(settings: &Settings) -> Result<acequia_coordinator::Enrollment, CliError> {
    let config = &settings.enrollment;
    let oidc = match &config.public_url {
        Some(origin) if !config.providers.is_empty() => {
            Some(std::sync::Arc::new(acequia_coordinator::oidc::Oidc::new(
                config.providers.clone(),
                format!("{origin}/auth/callback"),
            )?))
        }
        Some(_) | None => None,
    };
    Ok(acequia_coordinator::Enrollment {
        mode: config.mode,
        approval: config.approval,
        default_groups: config.default_groups.clone(),
        max_devices_per_user: config.max_devices_per_user,
        oidc,
        origin: config.public_url.clone(),
    })
}

/// Opens the organization and checks the configured domain.
async fn open(settings: &Settings) -> Result<Admin, CliError> {
    let store = connect(settings).await?;
    let admin = Coordinator::open(store, &settings.key_file, SystemClock).await?;
    if let Some(configured) = &settings.domain
        && configured != admin.domain()
    {
        return Err(Error::DomainMismatch {
            configured: configured.clone(),
            stored: admin.domain().clone(),
        }
        .into());
    }
    Ok(admin
        .with_scim_identities(settings.scim.identities.clone())
        .with_scim_server(settings.scim.enabled, settings.scim.base_url.clone()))
}

fn coordinator_key(settings: &Settings, create: bool) -> Result<(), CliError> {
    let file = &settings.transport_key_file;
    let key = match file.load() {
        Ok(key) => key,
        Err(KeyError::Missing { .. }) if create => {
            let key = StaticKeypair::generate().map_err(CliError::Randomness)?;
            file.create(&key)?;
            key
        }
        Err(error) => return Err(error.into()),
    };
    output::coordinator_key(key.coordinator_key());
    Ok(())
}

async fn connect(settings: &Settings) -> Result<Store, CliError> {
    let store = Store::connect(&settings.database_url, settings.max_connections).await?;
    store.migrate().await?;
    Ok(store)
}

async fn init(settings: &Settings, domain: Option<&str>) -> Result<(), CliError> {
    let domain = match domain {
        Some(domain) => OrgDomain::try_from(domain).map_err(|source| CliError::DnsName {
            what: "domain",
            value: domain.to_owned(),
            source,
        })?,
        None => settings.domain.clone().ok_or(CliError::NoDomain)?,
    };
    create_private_dir(&settings.state_dir)?;
    let store = connect(settings).await?;
    let admin = Coordinator::init(store, domain, &settings.key_file, SystemClock).await?;
    // A key file copied from another replica of the same organization stays.
    let key = StaticKeypair::generate().map_err(CliError::Randomness)?;
    match settings.transport_key_file.create(&key) {
        Ok(()) | Err(KeyError::Exists { .. }) => {}
        Err(error) => return Err(error.into()),
    }

    output::org(&admin.org().await?, settings);
    admin.store().close().await;
    Ok(())
}

/// [`open`], with the analytics store too.
async fn open_with_analytics(settings: &Settings) -> Result<Admin, CliError> {
    let analytics =
        AnalyticsStore::connect(&settings.analytics_url, settings.analytics_max_connections)
            .await?;
    analytics.migrate().await?;
    Ok(open(settings).await?.with_analytics(analytics))
}

impl AdminCommand {
    async fn run(self, admin: &Admin, settings: &Settings) -> Result<(), CliError> {
        match self {
            Self::Org => output::org(&admin.org().await?, settings),
            Self::JoinLink { qr } => {
                let key = settings.transport_key_file.load()?;
                let links = invite_links(settings, &key);
                match links.as_ref().and_then(|links| admin.open_link_with(links)) {
                    Some(link) => {
                        let web_host = links.and_then(|links| links.web_host);
                        output::join_link(&link, web_host.as_ref(), qr);
                    }
                    None => eprintln!(
                        "no join link: list the coordinator's public endpoints in invite.endpoints"
                    ),
                }
                if settings.enrollment.mode == acequia_core::control::EnrollmentMode::Invite {
                    eprintln!(
                        "enrollment.mode is \"invite\": devices joining with this link still need an invite or an existing account"
                    );
                }
            }

            Self::Invite(command) => command.run(admin, settings).await?,
            Self::User(command) => command.run(admin, settings).await?,
            Self::Group(command) => command.run(admin).await?,
            Self::Device(command) => command.run(admin).await?,
            Self::Policy(command) => command.run(admin).await?,
            Self::Blocklist(command) => command.run(admin, settings).await?,
            Self::Netmap(NetmapCommand::Show { device }) => {
                let device = admin.device(&device).await?;
                let netmap = admin.netmap(device.id).await?;
                let directory = output::Names::load(admin).await?;
                output::netmap(&netmap, &directory);
            }
            Self::Role(command) => command.run(admin).await?,
            Self::Exit(command) => command.run(admin).await?,
            Self::Settings(command) => command.run(admin).await?,
            Self::Reauth(command) => {
                // The providers decide who renews a device by signing in.
                let admin = open(settings).await?.with_enrollment(enrollment(settings)?);
                let result = command.run(&admin).await;
                admin.store().close().await;
                result?;
            }
            Self::Posture { device } => access::posture(admin, &device).await?,
            Self::Audit => access::audit(admin).await?,
            Self::Export { out } => {
                export::write(&admin.export_directory().await?, out.as_deref())?;
            }
            Self::Token(command) => command.run(admin).await?,
            Self::Webhook(command) => {
                Box::pin(command.run(open(settings).await?, settings)).await?;
            }
            Self::Scim(command) => Box::pin(command.run(admin, settings)).await?,
            Self::Explain { from, to, port } => {
                access::explain(admin, &from, &to, port.as_deref()).await?;
            }
        }
        Ok(())
    }
}

impl InviteCommand {
    async fn run(self, admin: &Admin, settings: &Settings) -> Result<(), CliError> {
        match self {
            Self::Create(create) => {
                let target = match (create.user, create.name) {
                    (Some(user), _) => NewInviteTarget::User(admin.user(&user).await?.id),
                    (None, Some(name)) => NewInviteTarget::NamedPlaceholder(user_name(&name)?),
                    (None, None) => NewInviteTarget::RandomPlaceholder,
                };
                let max_uses = if create.unlimited {
                    None
                } else {
                    create.uses.or(settings.invite.max_uses)
                };
                let ttl = create.ttl_hours.map_or(settings.invite.ttl, |hours| {
                    Duration::from_hours(u64::from(hours))
                });
                let mut groups = Vec::with_capacity(create.groups.len());
                for group in &create.groups {
                    groups.push(admin.group(group).await?.id);
                }
                let (invite, code) = admin
                    .create_invite(NewInvite {
                        target,
                        max_uses,
                        ttl,
                        groups,
                        approval: if create.approval {
                            InviteApproval::Required
                        } else {
                            InviteApproval::None
                        },
                    })
                    .await?;
                let names = output::Names::load(admin).await?;
                // The link needs the transport key; without it the code alone
                // still works with `--coordinator`.
                let link = match settings.transport_key_file.load() {
                    Ok(key) => invite_links(settings, &key).and_then(|links| {
                        let web_host = links.web_host.clone();
                        let link = admin.invite_link_with(&links, &code)?;
                        Some((link, web_host))
                    }),
                    Err(error) => {
                        tracing::warn!(%error, "no invite link without the coordinator key");
                        None
                    }
                };
                output::invite_created(&invite, &code, link.as_ref(), create.qr, &names);
            }
            Self::List => {
                let names = output::Names::load(admin).await?;
                output::invites(&admin.invites().await?, &names);
            }
            Self::Revoke { invite } => {
                let id = invite_id(admin, &invite)?;
                admin.revoke_invite(id).await?;
                println!("revoked invite {}", id.local());
            }
        }
        Ok(())
    }
}

impl UserCommand {
    async fn run(self, admin: &Admin, settings: &Settings) -> Result<(), CliError> {
        match self {
            Self::Add {
                name,
                admin: is_admin,
                provider,
                subject,
            } => {
                let identity = provider
                    .zip(subject)
                    .map(|(provider, subject)| ExternalIdentity { provider, subject });
                let user = admin
                    .create_user(user_name(&name)?, is_admin, identity)
                    .await?;
                println!("created user {} ({})", user.name, user.id);
            }
            Self::List => {
                let names = output::Names::load(admin).await?;
                output::users(&admin.users().await?, &names);
            }
            Self::Show { user } => {
                let user = admin.user(&user).await?;
                let names = output::Names::load(admin).await?;
                let devices = admin.devices().await?;
                output::user(&user, &devices, &names);
            }
            Self::Rename { user, name } => {
                let user = admin.user(&user).await?;
                let user = admin.rename_user(user.id, user_name(&name)?).await?;
                println!("renamed user {} to {}", user.id, user.name);
            }
            Self::Admin {
                user,
                admin: is_admin,
            } => {
                let user = admin.user(&user).await?;
                admin.set_admin(user.id, is_admin).await?;
                println!(
                    "{} is {}an admin",
                    user.name,
                    if is_admin { "" } else { "no longer " }
                );
            }
            Self::Delete { user } => {
                let user = admin.user(&user).await?;
                admin.delete_user(user.id).await?;
                println!("deleted user {}", user.name);
            }
            Self::Suspend { user } => {
                let user = admin.user(&user).await?;
                if admin.suspend_user(user.id).await? {
                    println!(
                        "suspended user {}: their devices lose access now",
                        user.name
                    );
                } else {
                    println!("user {} was suspended already", user.name);
                }
            }
            Self::Reactivate { user } => {
                let user = admin.user(&user).await?;
                if admin.reactivate_user(user.id).await? {
                    println!("user {} has access again", user.name);
                } else {
                    println!("user {} was not suspended", user.name);
                }
            }
            Self::Erase(erase) => erase.run(settings).await?,
            Self::Export { user, also, out } => {
                let admin = open_with_analytics(settings).await?;
                let user = admin.user(&user).await?;
                let export = admin.export_person(user.id, also).await;
                admin.close().await;
                export::write(&export?, out.as_deref())?;
            }
            Self::Claim(claim) => {
                let placeholder = admin.user(&claim.placeholder).await?;
                let target = match (claim.into, claim.provider, claim.subject) {
                    (Some(into), _, _) => ClaimTarget::User(admin.user(&into).await?.id),
                    (None, Some(provider), Some(subject)) => ClaimTarget::Identity {
                        identity: ExternalIdentity { provider, subject },
                        name: claim.name.as_deref().map(user_name).transpose()?,
                    },
                    (None, _, _) => {
                        return Err(CliError::Missing("--into or --provider/--subject"));
                    }
                };
                let user = admin.claim_placeholder(placeholder.id, target).await?;
                println!("{} is now {} ({})", placeholder.name, user.name, user.id);
            }
        }
        Ok(())
    }
}

impl GroupCommand {
    async fn run(self, admin: &Admin) -> Result<(), CliError> {
        match self {
            Self::Add { name, parents } => {
                let mut ids = std::collections::BTreeSet::new();
                for parent in &parents {
                    ids.insert(admin.group(parent).await?.id);
                }
                let group = admin.create_group(group_name(&name)?, ids).await?;
                println!("created group {} ({})", group.name, group.id);
            }
            Self::List => {
                let names = output::Names::load(admin).await?;
                output::groups(&admin.groups().await?, &names);
            }
            Self::Show { group } => {
                let group = admin.group(&group).await?;
                let members = admin.group_members(group.id).await?;
                let blocklists = admin.blocklists().await?;
                let names = output::Names::load(admin).await?;
                output::group(&group, &members, &blocklists, &names);
            }
            Self::Rename { group, name } => {
                let group = admin.group(&group).await?;
                let group = admin.rename_group(group.id, group_name(&name)?).await?;
                println!("renamed group {} to {}", group.id, group.name);
            }
            Self::Delete { group } => {
                let group = admin.group(&group).await?;
                admin.delete_group(group.id).await?;
                println!("deleted group {}", group.name);
            }
            Self::Nest { child, parent } => {
                let (child, parent) = (admin.group(&child).await?, admin.group(&parent).await?);
                let changed = admin.nest_group(child.id, parent.id).await?;
                output::changed(
                    changed,
                    &format!("{} is nested in {}", child.name, parent.name),
                );
            }
            Self::Unnest { child, parent } => {
                let (child, parent) = (admin.group(&child).await?, admin.group(&parent).await?);
                let changed = admin.unnest_group(child.id, parent.id).await?;
                output::changed(
                    changed,
                    &format!("{} is not nested in {}", child.name, parent.name),
                );
            }
            Self::AddUser { group, user } => {
                let (group, user) = (admin.group(&group).await?, admin.user(&user).await?);
                let changed = admin.add_user_to_group(user.id, group.id).await?;
                output::changed(changed, &format!("{} is in {}", user.name, group.name));
            }
            Self::RemoveUser { group, user } => {
                let (group, user) = (admin.group(&group).await?, admin.user(&user).await?);
                let changed = admin.remove_user_from_group(user.id, group.id).await?;
                output::changed(changed, &format!("{} is not in {}", user.name, group.name));
            }
            Self::AddDevice { group, device } => {
                let (group, device) = (admin.group(&group).await?, admin.device(&device).await?);
                let changed = admin.add_device_to_group(device.id, group.id).await?;
                output::changed(changed, &format!("{} is in {}", device.name, group.name));
            }
            Self::RemoveDevice { group, device } => {
                let (group, device) = (admin.group(&group).await?, admin.device(&device).await?);
                let changed = admin.remove_device_from_group(device.id, group.id).await?;
                output::changed(
                    changed,
                    &format!("{} is not in {}", device.name, group.name),
                );
            }
        }
        Ok(())
    }
}

impl DeviceCommand {
    async fn run(self, admin: &Admin) -> Result<(), CliError> {
        match self {
            Self::List { all } => {
                let names = output::Names::load(admin).await?;
                let devices: Vec<_> = admin
                    .devices()
                    .await?
                    .into_iter()
                    .filter(|device| all || device.is_live())
                    .collect();
                output::devices(&devices, &names);
            }
            Self::Show { device } => {
                let device = admin.device(&device).await?;
                let names = output::Names::load(admin).await?;
                output::device(&device, &names);
            }
            Self::Rename { device, name } => {
                let device = admin.device(&device).await?;
                let name =
                    DeviceName::try_from(name.as_str()).map_err(|source| CliError::DnsName {
                        what: "device name",
                        value: name.clone(),
                        source,
                    })?;
                let device = admin.rename_device(device.id, name).await?;
                println!("renamed device {} to {}", device.id, device.name);
            }
            Self::Revoke { device } => {
                let device = admin.device(&device).await?;
                admin.revoke_device(device.id).await?;
                println!("revoked device {} ({})", device.name, device.id);
            }
            Self::RevokeBulk(args) => args.run(admin).await?,
            Self::RotateKey { device } => {
                let device = admin.device(&device).await?;
                admin.rotate_device_key(device.id).await?;
                println!("device {} replaces its key once connected", device.name);
            }
            Self::Renew { device } => {
                let device = admin.device(&device).await?;
                admin.renew_device(device.id).await?;
                println!("renewed device {} ({})", device.name, device.id);
            }
            Self::Pending => {
                let names = output::Names::load(admin).await?;
                let devices: Vec<_> = admin
                    .pending_devices()
                    .await?
                    .into_iter()
                    .map(|(device, _)| device)
                    .collect();
                output::devices(&devices, &names);
            }
            Self::Approve { device } => {
                let device = admin.device(&device).await?;
                admin.approve_device(device.id).await?;
                println!("approved device {} ({})", device.name, device.id);
            }
            Self::Reject { device } => {
                let device = admin.device(&device).await?;
                admin.reject_device(device.id).await?;
                println!("rejected device {} ({})", device.name, device.id);
            }
        }
        Ok(())
    }
}

impl PolicyCommand {
    async fn run(self, admin: &Admin) -> Result<(), CliError> {
        match self {
            Self::Set { file } => {
                let revision = admin.set_policy(&read_input(&file)?).await?;
                println!("saved policy version {}", revision.version);
            }
            Self::Show => match admin.policy().await? {
                Some(revision) => {
                    println!(
                        "// version {}, saved {}",
                        revision.version, revision.created_at
                    );
                    print!("{}", revision.source);
                    if !revision.source.ends_with('\n') {
                        println!();
                    }
                }
                None => println!("no policy saved; devices reach no one"),
            },
            Self::Check { file } => {
                let report = admin.check_policy(&read_input(&file)?).await?;
                output::policy_report(&report);
            }
            Self::History => access::history(admin).await?,
        }
        Ok(())
    }
}

impl BlocklistCommand {
    async fn run(self, admin: &Admin, settings: &Settings) -> Result<(), CliError> {
        match self {
            Self::Add {
                group,
                url,
                blake3,
                file,
                format,
            } => {
                let group = admin.group(&group).await?;
                let hash = match (blake3, file) {
                    (Some(hex), _) => Some(parse_hash(&hex)?),
                    (None, Some(file)) => {
                        let bytes = std::fs::read(&file).map_err(|source| CliError::Read {
                            path: file.clone(),
                            source,
                        })?;
                        Some(*blake3::hash(&bytes).as_bytes())
                    }
                    (None, None) => None,
                };
                let assignment = admin
                    .assign_blocklist(group.id, &url, format.into(), hash)
                    .await?;
                println!("assigned {} to {}", assignment.url, group.name);
                if hash.is_none() {
                    let report = admin
                        .refresh_blocklists(&fetcher(settings)?, RefreshScope::Url(url))
                        .await?;
                    output::refresh(&report);
                }
            }
            Self::Remove { group, url } => {
                let group = admin.group(&group).await?;
                let changed = admin.unassign_blocklist(group.id, &url).await?;
                output::changed(changed, &format!("{url} is not assigned to {}", group.name));
            }
            Self::List => {
                let names = output::Names::load(admin).await?;
                output::blocklists(&admin.blocklists().await?, &names);
            }
            Self::Refresh { due } => {
                let scope = if due {
                    RefreshScope::Due(BLOCKLIST_REFRESH_INTERVAL)
                } else {
                    RefreshScope::All
                };
                let report = admin.refresh_blocklists(&fetcher(settings)?, scope).await?;
                output::refresh(&report);
            }
        }
        Ok(())
    }
}

/// Downloader with acequia-dns's limits. Its cache directory is never
/// written: the coordinator only downloads sources to hash them.
fn fetcher(settings: &Settings) -> Result<Fetcher, CliError> {
    Fetcher::new(FetchConfig {
        destinations: settings.blocklist_destinations,
        ..FetchConfig::new(settings.state_dir.join("blocklists"))
    })
    .map_err(CliError::Fetch)
}

fn user_name(value: &str) -> Result<UserName, CliError> {
    UserName::try_from(value).map_err(|source| CliError::Name {
        value: value.to_owned(),
        source,
    })
}

fn group_name(value: &str) -> Result<GroupName, CliError> {
    GroupName::try_from(value).map_err(|source| CliError::Name {
        value: value.to_owned(),
        source,
    })
}

/// An invite id: the local part `invite list` prints, or a full id.
fn invite_id(admin: &Admin, text: &str) -> Result<InviteId, CliError> {
    if let Ok(id) = text.parse::<InviteId>() {
        return Ok(id);
    }
    text.parse::<LocalId>()
        .map(|local| InviteId::new(admin.org_id(), local))
        .map_err(|_| CliError::InviteId(text.to_owned()))
}

fn parse_hash(hex: &str) -> Result<[u8; 32], CliError> {
    blake3::Hash::from_hex(hex.trim())
        .map(|hash| *hash.as_bytes())
        .map_err(|_| CliError::Hash(hex.to_owned()))
}

/// Contents of `path`, or standard input for `-`.
fn read_input(path: &Path) -> Result<String, CliError> {
    let read_error = |source| CliError::Read {
        path: path.to_owned(),
        source,
    };
    if path == Path::new("-") {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(read_error)?;
        Ok(text)
    } else {
        std::fs::read_to_string(path).map_err(read_error)
    }
}
