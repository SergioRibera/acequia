//! Configuration: a TOML file in the configuration directory, overridden by
//! `ACEQUIA_COORDINATOR_*` environment variables, overridden by command-line
//! flags (merged by confex in that order).
//!
//! Default directories come from istmo's platform paths for the app id
//! `acequia-coordinator`. The systemd unit points `XDG_CONFIG_HOME`,
//! `XDG_STATE_HOME` and friends at `/etc`, `/var/lib` and `/var/log`, so a
//! packaged coordinator reads `/etc/acequia-coordinator/config.toml` and
//! keeps its state in `/var/lib/acequia-coordinator`.
//!
//! ```toml
//! log = "info,sqlx=warn"
//! state_dir = "/var/lib/acequia-coordinator"
//!
//! [database]
//! url = "postgres://acequia@db.internal/acequia"
//! max_connections = 16
//!
//! [org]
//! domain = "acme.example"
//! name = "Acme"
//! key_file = "/var/lib/acequia-coordinator/org.key"
//!
//! [invite]
//! ttl_hours = 168
//! max_uses = 1
//! endpoints = ["vpn.acme.example:7447"]
//! web_host = "join.acme.example"
//!
//! [serve]
//! listen = "[::]:7447"
//! key_file = "/var/lib/acequia-coordinator/coordinator.key"
//! max_sessions = 10000
//! max_unidentified = 1024
//! unidentified_per_source = 64
//! auth_timeout_secs = 10
//! session_timeout_secs = 60
//! revision_poll_ms = 1000
//! advertise = "10.0.0.5:7447"
//! replica_heartbeat_secs = 10
//! replica_expiry_secs = 30
//! peer_timeout_secs = 30
//! send_timeout_secs = 10
//! relay_port = 7448
//! exit_down_after_secs = 300
//!
//! [netmap]
//! max_outbound = 20000
//! max_on_demand = 4096
//! requests_per_sec = 20
//! request_burst = 100
//!
//! [blocklists]
//! allow_private_destinations = false
//!
//! # Devices joining without an invite and identity providers.
//! [enrollment]
//! mode = "providers"            # "invite" (default), "providers" or "open"
//! approval = false
//! default_groups = ["staff"]
//! max_devices_per_user = 10
//! joins_per_source_per_hour = 10
//! logins_per_source_per_hour = 60
//!
//! # Plain HTTP behind the TLS proxy serving the public URL: the
//! # providers' callback (`/auth/callback`) and the link page (`/invite`).
//! [web]
//! listen = "127.0.0.1:7480"
//! public_url = "https://join.acme.example"
//!
//! [[providers]]
//! id = "google"
//! name = "Google"
//! issuer = "https://accounts.google.com"
//! client_id = "1234.apps.googleusercontent.com"
//! client_secret_file = "/etc/acequia-coordinator/google.secret"
//! scopes = ["openid", "email", "profile"]
//! allowed_domains = ["acme.example"]
//! [providers.required_claims]
//! hd = ["acme.example"]
//! ```
//!
//! Environment variables use `__` for nesting:
//! `ACEQUIA_COORDINATOR_DATABASE__URL`, `ACEQUIA_COORDINATOR_LOG`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use acequia_core::control::{EnrollmentMode, ProviderId, ProviderName};
use acequia_core::{
    CoordinatorCountError, CoordinatorEndpoint, DnsNameError, HostName, MAX_COORDINATORS,
    OrgDomain, OrgName, OrgNameError,
};
use acequia_dns::Destinations;
use confex::{
    CliSource, ConfigLoader, ConfigSchema, ConfigValue, EnvSource, FileSource, LoadError,
    TomlFormat,
};
use serde::{Deserialize, Serialize};

use crate::keys::{OrgKeyFile, TransportKeyFile};
use crate::model::GroupName;
use crate::oidc::{ClientSecret, ProviderSettings};
use crate::server::ServerConfig;

/// App id for istmo's paths: the directory name under each base directory.
pub const APP_ID: &str = env!("CARGO_PKG_NAME");
/// Prefix of the environment overrides.
pub const ENV_PREFIX: &str = "ACEQUIA_COORDINATOR";
/// Name of the configuration file in the configuration directory.
pub const CONFIG_FILE: &str = "config.toml";
/// Name of the SQLite database in the state directory.
pub const SQLITE_FILE: &str = "coordinator.db";
/// Name of the organization key file in the state directory.
pub const KEY_FILE: &str = "org.key";
/// Name of the coordinator's transport key file in the state directory.
pub const TRANSPORT_KEY_FILE: &str = "coordinator.key";

/// Configuration as written in the file and environment. Every field is
/// optional; [`Config::resolve`] fills the defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ConfigSchema)]
#[config(app_name = "acequia-coordinator", version = 1)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// `tracing` filter directives (`info`, `acequia_coordinator=debug`).
    pub log: Option<String>,
    /// Directory for the SQLite database and the organization key.
    pub state_dir: Option<PathBuf>,
    // Sections merge key by key across layers: overriding one key (say
    // `--database-url`) keeps the section's other keys from the file.
    /// Database settings.
    #[config(merge = "deep")]
    pub database: DatabaseConfig,
    /// Organization settings.
    #[config(merge = "deep")]
    pub org: OrgConfig,
    /// Defaults for new invites.
    #[config(merge = "deep")]
    pub invite: InviteConfig,
    /// The control server (`serve`).
    #[config(merge = "deep")]
    pub serve: ServeConfig,
    /// What nodes receive ahead of time and on demand.
    #[config(merge = "deep")]
    pub netmap: NetmapConfig,
    /// Downloads of blocklist sources.
    #[config(merge = "deep")]
    pub blocklists: BlocklistsConfig,
    /// Devices joining without an invite.
    #[config(merge = "deep")]
    pub enrollment: EnrollmentConfig,
    /// The HTTP endpoint behind the TLS proxy.
    #[config(merge = "deep")]
    pub web: WebConfig,
    /// Identity providers, in the order sign-in buttons show them.
    pub providers: Option<Vec<ProviderConfig>>,
}

/// `enrollment.mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnrollmentModeConfig {
    /// Only invites.
    Invite,
    /// Invites, and provider logins creating accounts.
    Providers,
    /// Anyone, as a guest; provider logins too.
    Open,
}

/// `[enrollment]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnrollmentConfig {
    /// How devices may join. Default: `invite`.
    pub mode: Option<EnrollmentModeConfig>,
    /// Devices that join without an invite wait for an admin's approval.
    /// Default: false.
    pub approval: Option<bool>,
    /// Groups accounts created by enrollment join (by name).
    pub default_groups: Option<Vec<String>>,
    /// Live devices an account may have before it can register more by
    /// itself; 0 for no limit. Default: 0.
    pub max_devices_per_user: Option<u32>,
    /// Registrations without an invite one IPv4 `/24` or IPv6 `/56` may
    /// attempt per hour. Default: 10.
    pub joins_per_source_per_hour: Option<u32>,
    /// Provider logins one source may start per hour. Default: 60.
    pub logins_per_source_per_hour: Option<u32>,
}

/// `[web]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebConfig {
    /// TCP address of the plain HTTP listener; without it nothing is
    /// served. Put a TLS proxy in front of it.
    pub listen: Option<SocketAddr>,
    /// Public origin of the listener (`https://host[:port]`), where
    /// providers redirect to (`<public_url>/auth/callback`, registered at
    /// every provider) and where the link page lives
    /// (`<public_url>/invite`). Default: `https://<invite.web_host>`, the
    /// origin of the https links.
    pub public_url: Option<String>,
}

/// One `[[providers]]` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProviderConfig {
    /// Id nodes name it by (`[a-z0-9-]`, at most 32).
    pub id: String,
    /// Sign-in button text. Default: the id.
    pub name: Option<String>,
    /// Issuer URL, exactly as its ID tokens carry it.
    pub issuer: String,
    /// The coordinator's client id at the provider.
    pub client_id: String,
    /// The client secret; prefer `client_secret_file`.
    pub client_secret: Option<String>,
    /// File holding the client secret (one line; not readable by group or
    /// others).
    pub client_secret_file: Option<PathBuf>,
    /// Scopes asked for. Default: `openid email profile`.
    pub scopes: Option<Vec<String>>,
    /// Admit only verified emails in these domains.
    pub allowed_domains: Option<Vec<String>>,
    /// Claims accounts must carry, each with the values accepted.
    pub required_claims: Option<BTreeMap<String, Vec<String>>>,
}

/// `[blocklists]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlocklistsConfig {
    /// Lets sources resolve to loopback, private, link-local (cloud
    /// metadata), shared or unique local addresses, for lists served
    /// inside the network. Off, an administrator cannot make the
    /// coordinator reach internal services through a source URL.
    /// Default: false.
    pub allow_private_destinations: Option<bool>,
}

/// `[netmap]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetmapConfig {
    /// Most outbound peers a netmap carries ahead of time, whatever budget
    /// the node declares; a node that may connect to more devices gets a
    /// lazy netmap and looks peers up. Default: 20 000.
    pub max_outbound: Option<u32>,
    /// On-demand pairs kept per session; the oldest is ended to make room.
    /// Default: 4 096.
    pub max_on_demand: Option<u32>,
    /// Lookups and connects a session may make per second, sustained.
    /// Default: 20.
    pub requests_per_sec: Option<u32>,
    /// Lookups and connects a session may make in a burst. Default: 100.
    pub request_burst: Option<u32>,
}

/// `[database]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    /// `sqlite:…` or `postgres://…`. Default: SQLite in the state directory.
    pub url: Option<String>,
    /// Pool size. Default: 8.
    pub max_connections: Option<u32>,
}

/// `[org]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OrgConfig {
    /// Organization domain for `init`; once initialized, the stored domain
    /// must match it.
    pub domain: Option<String>,
    /// Display name shown when someone opens an invite link (`n`).
    pub name: Option<String>,
    /// Organization key file. Default: `org.key` in the state directory.
    pub key_file: Option<PathBuf>,
}

/// `[invite]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InviteConfig {
    /// Hours until a new invite expires. Default: 168 (one week).
    pub ttl_hours: Option<u32>,
    /// Uses of a new invite; 0 for unlimited. Default: 1.
    pub max_uses: Option<u32>,
    /// Public control endpoints (`host[:port]`, at most 2) written into
    /// invite links, in the order devices try them: the addresses devices
    /// reach, not `serve.advertise` (which replicas use and may be
    /// private). Without any, invites have a code but no link.
    pub endpoints: Option<Vec<CoordinatorEndpoint>>,
    /// Host of a web page at `https://<web_host>/invite` that hands the
    /// link in its fragment to the app; invites then also get the https
    /// form, for places where `acequia://` links are not clickable.
    pub web_host: Option<HostName>,
}

/// `[serve]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServeConfig {
    /// UDP address of the zudp control listener. Default: `[::]:7447`
    /// ([`crate::server::DEFAULT_PORT`] on every address, IPv4 included where the system
    /// maps it into IPv6).
    pub listen: Option<SocketAddr>,
    /// The coordinator's transport key (X25519), the key nodes pin.
    /// Default: `coordinator.key` in the state directory.
    pub key_file: Option<PathBuf>,
    /// Concurrent node sessions; when full, the oldest session that has
    /// not identified a device yet makes room, and handshakes are dropped
    /// only when every session has. Default: 10 000.
    pub max_sessions: Option<u32>,
    /// Sessions that have not identified a device yet; a new one beyond it
    /// evicts the oldest. Default: 1 024.
    pub max_unidentified: Option<u32>,
    /// Unidentified sessions from one IPv4 `/24` or IPv6 `/56`; a new one
    /// beyond it evicts that source's oldest. Default: 64.
    pub unidentified_per_source: Option<u32>,
    /// Seconds a session may take from its handshake to a registered or
    /// authenticated device. Default: 10.
    pub auth_timeout_secs: Option<u32>,
    /// Seconds of silence after which a session is closed (nodes send
    /// keepalives well inside it). Default: 60.
    pub session_timeout_secs: Option<u32>,
    /// Milliseconds between checks of the directory revision, which push
    /// netmap updates to connected nodes. Default: 1000.
    pub revision_poll_ms: Option<u32>,
    /// Address other replicas reach this one at (registered in the
    /// database). Default: `listen` when it names one host; with neither,
    /// this replica does not link to others.
    pub advertise: Option<SocketAddr>,
    /// Seconds between heartbeats in the replica registry. Default: 10.
    pub replica_heartbeat_secs: Option<u32>,
    /// Seconds without a heartbeat after which a replica's registration is
    /// deleted. Default: 30.
    pub replica_expiry_secs: Option<u32>,
    /// Seconds of transport silence after which a node or a replica link is
    /// dropped. Default: 30.
    pub peer_timeout_secs: Option<u32>,
    /// Seconds a node or replica may keep its reliable stream without room
    /// (zudp flow control) before its session or link is closed.
    /// Default: 10.
    pub send_timeout_secs: Option<u32>,
    /// UDP port of the data-plane relay, on the listening address; nodes
    /// with a session here fall back on it to reach peers they cannot
    /// reach directly. 0 runs no relay. Default:
    /// [`crate::server::DEFAULT_RELAY_PORT`] (7448).
    pub relay_port: Option<u16>,
    /// Seconds an approved exit node may be without a control session
    /// before network admins are told it is down. Default: 300.
    pub exit_down_after_secs: Option<u32>,
}

/// Overrides from the command line; `None` leaves the lower layers alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overrides {
    /// `--database-url`.
    pub database_url: Option<String>,
    /// `--state-dir`.
    pub state_dir: Option<PathBuf>,
    /// `--log`.
    pub log: Option<String>,
    /// `serve --listen`.
    pub listen: Option<SocketAddr>,
}

impl From<Overrides> for CliSource {
    fn from(overrides: Overrides) -> Self {
        let text = |value: String| ConfigValue::String(value);
        let path = |value: PathBuf| ConfigValue::String(value.to_string_lossy().into_owned());
        let mut pairs = Vec::new();
        if let Some(url) = overrides.database_url {
            pairs.push((
                "database".to_owned(),
                ConfigValue::Table(BTreeMap::from([("url".to_owned(), text(url))])),
            ));
        }
        if let Some(dir) = overrides.state_dir {
            pairs.push(("state_dir".to_owned(), path(dir)));
        }
        if let Some(log) = overrides.log {
            pairs.push(("log".to_owned(), text(log)));
        }
        if let Some(listen) = overrides.listen {
            pairs.push((
                "serve".to_owned(),
                ConfigValue::Table(BTreeMap::from([(
                    "listen".to_owned(),
                    text(listen.to_string()),
                )])),
            ));
        }
        pairs.into_iter().collect()
    }
}

/// Why the configuration could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// An explicitly named file does not exist.
    #[error("configuration file {path} not found")]
    Missing {
        /// The file.
        path: PathBuf,
    },
    /// confex could not read, merge or deserialize the layers.
    #[error("invalid configuration (file {path}, environment {ENV_PREFIX}_*)")]
    Load {
        /// The file consulted.
        path: PathBuf,
        /// What confex rejected.
        #[source]
        source: LoadError,
    },
    /// `org.domain` is not a DNS name.
    #[error("invalid org.domain")]
    Domain(#[source] DnsNameError),
    /// `invite.ttl_hours` is zero.
    #[error("invite.ttl_hours must be at least 1")]
    InviteTtl,
    /// `invite.endpoints` lists more than a link carries.
    #[error("invite.endpoints lists at most {MAX_COORDINATORS} endpoints")]
    InviteEndpoints(#[source] CoordinatorCountError),
    /// `org.name` is not a display name.
    #[error("invalid org.name")]
    OrgName(#[source] OrgNameError),
    /// A `serve` limit or timeout is zero.
    #[error("serve.{0} must be at least 1")]
    ServeZero(&'static str),
    /// A `netmap` limit is zero.
    #[error("netmap.{0} must be at least 1")]
    NetmapZero(&'static str),
    /// An `enrollment` limit is zero.
    #[error("enrollment.{0} must be at least 1")]
    EnrollmentZero(&'static str),
    /// A default group name is not a group name.
    #[error("enrollment.default_groups: `{0}` is not a group name")]
    DefaultGroup(String),
    /// `web.public_url` is not an `https` origin.
    #[error("web.public_url must be an https origin (http only on loopback)")]
    PublicUrl,
    /// Providers are configured but nothing serves their callback.
    #[error("providers need web.listen and a public URL (web.public_url or invite.web_host)")]
    ProvidersWithoutWeb,
    /// A provider entry is invalid.
    #[error("provider `{id}`: {what}")]
    Provider {
        /// The entry's id.
        id: String,
        /// What is wrong.
        what: String,
    },
    /// A provider's secret file cannot be read.
    #[error("provider `{id}`: cannot read client_secret_file {path}")]
    ProviderSecret {
        /// The entry's id.
        id: String,
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
}

/// Platform directories, from istmo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    /// Configuration directory (`/etc/acequia-coordinator` under systemd).
    pub config_dir: PathBuf,
    /// State directory (`/var/lib/acequia-coordinator` under systemd).
    pub state_dir: PathBuf,
}

impl Paths {
    /// istmo's directories for this binary.
    #[must_use]
    pub fn platform() -> Self {
        // istmo-core resolves the per-app subdirectory from the identity of
        // the crate that registers it; without this it would use its own.
        istmo_core::path::set_app_info(None, APP_ID);
        Self {
            config_dir: istmo_core::path::config_dir().to_owned(),
            state_dir: istmo_core::path::state_dir().to_owned(),
        }
    }

    /// Default configuration file.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join(CONFIG_FILE)
    }
}

/// Defaults applied to new invites.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InviteDefaults {
    /// Time until expiry.
    pub ttl: Duration,
    /// Uses; `None` for unlimited.
    pub max_uses: Option<u32>,
}

impl Default for InviteDefaults {
    fn default() -> Self {
        Self {
            ttl: Duration::from_hours(168),
            max_uses: Some(1),
        }
    }
}

/// What invite links carry besides the code and the keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InviteLinkSettings {
    /// The organization's display name.
    pub name: Option<OrgName>,
    /// Public control endpoints; empty: invites get no link.
    pub endpoints: Vec<CoordinatorEndpoint>,
    /// Host of the page that passes links on to the app.
    pub web_host: Option<HostName>,
}

/// Configuration with every default applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `tracing` filter.
    pub log: String,
    /// State directory.
    pub state_dir: PathBuf,
    /// Database URL.
    pub database_url: String,
    /// Pool size.
    pub max_connections: u32,
    /// Domain from the configuration, if set.
    pub domain: Option<OrgDomain>,
    /// Organization key file.
    pub key_file: OrgKeyFile,
    /// Defaults for new invites.
    pub invite: InviteDefaults,
    /// What invite links carry.
    pub invite_links: InviteLinkSettings,
    /// The coordinator's transport key file.
    pub transport_key_file: TransportKeyFile,
    /// The control server.
    pub serve: ServerConfig,
    /// Addresses blocklist sources may be downloaded from.
    pub blocklist_destinations: Destinations,
    /// Enrollment without invites and identity providers.
    pub enrollment: EnrollmentSettings,
}

/// Enrollment and sign-in settings with defaults applied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnrollmentSettings {
    /// The mode.
    pub mode: EnrollmentMode,
    /// Self-enrolled devices wait for approval.
    pub approval: bool,
    /// Groups new self-enrolled accounts join.
    pub default_groups: Vec<GroupName>,
    /// Live devices per account for self-service registration.
    pub max_devices_per_user: Option<u32>,
    /// The HTTP listener, if any.
    pub web_listen: Option<SocketAddr>,
    /// Public origin of the HTTP listener, if known.
    pub public_url: Option<String>,
    /// The providers.
    pub providers: Vec<ProviderSettings>,
}

impl Config {
    /// Loads `file` (optional unless `explicit`), the environment and
    /// `overrides`, in increasing priority.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when an explicit file is missing or a layer is invalid.
    pub fn load(file: &Path, explicit: bool, overrides: Overrides) -> Result<Self, ConfigError> {
        if explicit && !file.is_file() {
            return Err(ConfigError::Missing {
                path: file.to_owned(),
            });
        }
        ConfigLoader::<Self>::default()
            .with_source(FileSource::new([file.to_owned()], TomlFormat))
            .with_source(EnvSource::from(ENV_PREFIX))
            .with_source(CliSource::from(overrides))
            .load()
            .map_err(|source| ConfigError::Load {
                path: file.to_owned(),
                source,
            })
    }

    /// Applies defaults relative to `paths`.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when a value is out of range.
    pub fn resolve(self, paths: &Paths) -> Result<Settings, ConfigError> {
        let state_dir = self.state_dir.unwrap_or_else(|| paths.state_dir.clone());
        let database_url = self.database.url.unwrap_or_else(|| {
            format!(
                "sqlite://{}?mode=rwc",
                state_dir.join(SQLITE_FILE).display()
            )
        });
        let key_file = self
            .org
            .key_file
            .unwrap_or_else(|| state_dir.join(KEY_FILE));
        let domain = self
            .org
            .domain
            .map(|domain| OrgDomain::try_from(domain).map_err(ConfigError::Domain))
            .transpose()?;
        let defaults = InviteDefaults::default();
        let ttl = match self.invite.ttl_hours {
            Some(0) => return Err(ConfigError::InviteTtl),
            Some(hours) => Duration::from_hours(u64::from(hours)),
            None => defaults.ttl,
        };
        let max_uses = match self.invite.max_uses {
            Some(0) => None,
            Some(uses) => Some(uses),
            None => defaults.max_uses,
        };
        let endpoints = self.invite.endpoints.unwrap_or_default();
        if endpoints.len() > MAX_COORDINATORS {
            return Err(ConfigError::InviteEndpoints(CoordinatorCountError {
                count: endpoints.len(),
            }));
        }
        let invite_links = InviteLinkSettings {
            name: self
                .org
                .name
                .map(OrgName::try_from)
                .transpose()
                .map_err(ConfigError::OrgName)?,
            endpoints,
            web_host: self.invite.web_host,
        };
        let transport_key_file = self
            .serve
            .key_file
            .clone()
            .unwrap_or_else(|| state_dir.join(TRANSPORT_KEY_FILE));
        let mut serve = self.serve.resolve()?;
        self.netmap.apply(&mut serve)?;
        let enrollment = resolve_enrollment(
            &self.enrollment,
            &self.web,
            self.providers.as_deref().unwrap_or_default(),
            invite_links.web_host.as_ref(),
            &mut serve,
        )?;
        Ok(Settings {
            log: self.log.unwrap_or_else(|| "info".to_owned()),
            state_dir,
            database_url,
            max_connections: self.database.max_connections.unwrap_or(8),
            domain,
            key_file: OrgKeyFile::from(key_file),
            invite: InviteDefaults { ttl, max_uses },
            invite_links,
            transport_key_file: TransportKeyFile::from(transport_key_file),
            serve,
            blocklist_destinations: if self.blocklists.allow_private_destinations == Some(true) {
                Destinations::Any
            } else {
                Destinations::Public
            },
            enrollment,
        })
    }
}

fn resolve_enrollment(
    config: &EnrollmentConfig,
    web: &WebConfig,
    providers: &[ProviderConfig],
    web_host: Option<&HostName>,
    serve: &mut ServerConfig,
) -> Result<EnrollmentSettings, ConfigError> {
    let positive = |value: Option<u32>, name| match value {
        Some(0) => Err(ConfigError::EnrollmentZero(name)),
        other => Ok(other),
    };
    if let Some(n) = positive(
        config.joins_per_source_per_hour,
        "joins_per_source_per_hour",
    )? {
        serve.enrollments_per_source = n;
    }
    if let Some(n) = positive(
        config.logins_per_source_per_hour,
        "logins_per_source_per_hour",
    )? {
        serve.logins_per_source = n;
    }
    let default_groups = config
        .default_groups
        .iter()
        .flatten()
        .map(|name| {
            GroupName::try_from(name.as_str()).map_err(|_| ConfigError::DefaultGroup(name.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let public_url = match (&web.public_url, web_host) {
        (Some(url), _) => {
            let trimmed = url.trim_end_matches('/');
            let origin = url::Url::parse(trimmed).map_err(|_| ConfigError::PublicUrl)?;
            if !crate::oidc::valid_issuer(trimmed) || origin.path() != "/" {
                return Err(ConfigError::PublicUrl);
            }
            Some(trimmed.to_owned())
        }
        (None, Some(host)) => Some(format!("https://{host}")),
        (None, None) => None,
    };
    let providers = providers
        .iter()
        .map(resolve_provider)
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = std::collections::BTreeSet::new();
    for provider in &providers {
        if !seen.insert(provider.id.clone()) {
            return Err(ConfigError::Provider {
                id: provider.id.to_string(),
                what: "the id is used twice".to_owned(),
            });
        }
    }
    if !providers.is_empty() && (web.listen.is_none() || public_url.is_none()) {
        return Err(ConfigError::ProvidersWithoutWeb);
    }
    Ok(EnrollmentSettings {
        mode: match config.mode {
            None | Some(EnrollmentModeConfig::Invite) => EnrollmentMode::Invite,
            Some(EnrollmentModeConfig::Providers) => EnrollmentMode::Providers,
            Some(EnrollmentModeConfig::Open) => EnrollmentMode::Open,
        },
        approval: config.approval.unwrap_or(false),
        default_groups,
        max_devices_per_user: config.max_devices_per_user.filter(|&max| max > 0),
        web_listen: web.listen,
        public_url,
        providers,
    })
}

fn resolve_provider(config: &ProviderConfig) -> Result<ProviderSettings, ConfigError> {
    let invalid = |what: &str| ConfigError::Provider {
        id: config.id.clone(),
        what: what.to_owned(),
    };
    let id =
        ProviderId::try_from(config.id.as_str()).map_err(|error| invalid(&error.to_string()))?;
    let name = ProviderName::try_from(config.name.clone().unwrap_or_else(|| config.id.clone()))
        .map_err(|error| invalid(&error.to_string()))?;
    if !crate::oidc::valid_issuer(&config.issuer) {
        return Err(invalid(
            "issuer must be an https URL (http only on loopback)",
        ));
    }
    if config.client_id.is_empty() {
        return Err(invalid("client_id is empty"));
    }
    let secret = match (&config.client_secret, &config.client_secret_file) {
        (Some(secret), None) => secret.clone(),
        (None, Some(path)) => read_secret(&config.id, path)?,
        (Some(_), Some(_)) => {
            return Err(invalid("set client_secret or client_secret_file, not both"));
        }
        (None, None) => return Err(invalid("client_secret_file is missing")),
    };
    if secret.is_empty() {
        return Err(invalid("the client secret is empty"));
    }
    Ok(ProviderSettings {
        id,
        name,
        issuer: config.issuer.clone(),
        client_id: config.client_id.clone(),
        client_secret: ClientSecret::from(secret),
        scopes: config.scopes.clone().unwrap_or_default(),
        allowed_domains: config
            .allowed_domains
            .iter()
            .flatten()
            .map(|domain| domain.trim().to_ascii_lowercase())
            .collect(),
        required_claims: config.required_claims.clone().unwrap_or_default(),
    })
}

fn read_secret(id: &str, path: &Path) -> Result<String, ConfigError> {
    let failed = |source| ConfigError::ProviderSecret {
        id: id.to_owned(),
        path: path.to_owned(),
        source,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(failed)?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(ConfigError::Provider {
                id: id.to_owned(),
                what: format!(
                    "{} is readable by group or others; chmod 600 it",
                    path.display()
                ),
            });
        }
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(failed)?);
    Ok(text.trim().to_owned())
}

impl NetmapConfig {
    fn apply(&self, serve: &mut ServerConfig) -> Result<(), ConfigError> {
        let positive = |value: Option<u32>, name| match value {
            Some(0) => Err(ConfigError::NetmapZero(name)),
            other => Ok(other),
        };
        if let Some(cap) = self.max_outbound {
            serve.max_outbound = cap;
        }
        if let Some(pairs) = positive(self.max_on_demand, "max_on_demand")? {
            serve.max_on_demand = pairs as usize;
        }
        if let Some(rate) = positive(self.requests_per_sec, "requests_per_sec")? {
            serve.requests_per_sec = rate;
        }
        if let Some(burst) = positive(self.request_burst, "request_burst")? {
            serve.request_burst = burst;
        }
        Ok(())
    }
}

impl ServeConfig {
    fn resolve(&self) -> Result<ServerConfig, ConfigError> {
        let defaults = ServerConfig::default();
        let positive = |value: Option<u32>, name| match value {
            Some(0) => Err(ConfigError::ServeZero(name)),
            other => Ok(other),
        };
        let seconds = |value: Option<u32>, name, default| {
            Ok::<_, ConfigError>(
                positive(value, name)?.map_or(default, |s| Duration::from_secs(u64::from(s))),
            )
        };
        Ok(ServerConfig {
            listen: self.listen.unwrap_or(defaults.listen),
            max_sessions: positive(self.max_sessions, "max_sessions")?
                .map_or(defaults.max_sessions, |n| n as usize),
            max_unidentified: positive(self.max_unidentified, "max_unidentified")?
                .map_or(defaults.max_unidentified, |n| n as usize),
            unidentified_per_source: positive(
                self.unidentified_per_source,
                "unidentified_per_source",
            )?
            .map_or(defaults.unidentified_per_source, |n| n as usize),
            auth_timeout: seconds(
                self.auth_timeout_secs,
                "auth_timeout_secs",
                defaults.auth_timeout,
            )?,
            session_timeout: seconds(
                self.session_timeout_secs,
                "session_timeout_secs",
                defaults.session_timeout,
            )?,
            revision_poll: positive(self.revision_poll_ms, "revision_poll_ms")?
                .map_or(defaults.revision_poll, |ms| {
                    Duration::from_millis(u64::from(ms))
                }),
            advertise: self.advertise,
            replica_heartbeat: seconds(
                self.replica_heartbeat_secs,
                "replica_heartbeat_secs",
                defaults.replica_heartbeat,
            )?,
            replica_expiry: seconds(
                self.replica_expiry_secs,
                "replica_expiry_secs",
                defaults.replica_expiry,
            )?,
            peer_timeout: seconds(
                self.peer_timeout_secs,
                "peer_timeout_secs",
                defaults.peer_timeout,
            )?,
            send_timeout: seconds(
                self.send_timeout_secs,
                "send_timeout_secs",
                defaults.send_timeout,
            )?,
            relay: match self.relay_port {
                None => Some(crate::server::DEFAULT_RELAY_PORT),
                Some(0) => None,
                Some(port) => Some(port),
            },
            exit_down_after: seconds(
                self.exit_down_after_secs,
                "exit_down_after_secs",
                defaults.exit_down_after,
            )?,
            ..defaults
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn paths(root: &Path) -> Paths {
        Paths {
            config_dir: root.join("etc"),
            state_dir: root.join("lib"),
        }
    }

    #[test]
    fn defaults_live_in_the_platform_directories() {
        let root = Path::new("/srv");
        let settings = Config::default().resolve(&paths(root)).unwrap();
        assert_eq!(settings.state_dir, root.join("lib"));
        assert_eq!(settings.key_file.path(), root.join("lib").join(KEY_FILE));
        assert_eq!(
            settings.database_url,
            "sqlite:///srv/lib/coordinator.db?mode=rwc"
        );
        assert_eq!(settings.invite, InviteDefaults::default());
        assert_eq!(settings.log, "info");
        assert_eq!(
            settings.transport_key_file.path(),
            root.join("lib").join(TRANSPORT_KEY_FILE)
        );
        assert_eq!(
            settings.serve,
            ServerConfig {
                relay: Some(crate::server::DEFAULT_RELAY_PORT),
                ..ServerConfig::default()
            }
        );
        assert_eq!(settings.serve.listen.port(), crate::server::DEFAULT_PORT);
    }

    #[test]
    fn file_then_cli_layers_merge() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(CONFIG_FILE);
        std::fs::write(
            &file,
            "log = \"debug\"\n[database]\nurl = \"sqlite::memory:\"\nmax_connections = 3\n\
             [org]\ndomain = \"Acme.Example\"\n[invite]\nttl_hours = 2\nmax_uses = 0\n\
             endpoints = [\"VPN.acme.example:7447\", \"[2001:db8::1]:7447\"]\n\
             web_host = \"join.acme.example\"\n\
             [serve]\nlisten = \"127.0.0.1:9000\"\nmax_sessions = 5\nrevision_poll_ms = 250\n",
        )
        .unwrap();
        let overrides = Overrides {
            log: Some("warn".to_owned()),
            listen: Some("127.0.0.1:9001".parse().unwrap()),
            ..Overrides::default()
        };
        let settings = Config::load(&file, true, overrides)
            .unwrap()
            .resolve(&paths(dir.path()))
            .unwrap();
        assert_eq!(settings.log, "warn");
        assert_eq!(settings.database_url, "sqlite::memory:");
        assert_eq!(settings.max_connections, 3);
        assert_eq!(settings.domain.unwrap().as_str(), "acme.example");
        assert_eq!(settings.invite.ttl, Duration::from_hours(2));
        assert_eq!(settings.invite.max_uses, None);
        assert_eq!(
            settings
                .invite_links
                .endpoints
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["vpn.acme.example:7447", "[2001:db8::1]:7447"]
        );
        assert_eq!(
            settings.invite_links.web_host.unwrap().as_str(),
            "join.acme.example"
        );
        assert_eq!(
            settings.serve.listen,
            "127.0.0.1:9001".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(settings.serve.max_sessions, 5);
        assert_eq!(settings.serve.revision_poll, Duration::from_millis(250));
    }

    #[test]
    fn unknown_keys_and_missing_explicit_files_fail() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(CONFIG_FILE);
        assert!(matches!(
            Config::load(&file, true, Overrides::default()),
            Err(ConfigError::Missing { .. })
        ));
        assert_eq!(
            Config::load(&file, false, Overrides::default()).unwrap(),
            Config::default()
        );
        std::fs::write(&file, "databse_url = \"x\"\n").unwrap();
        assert!(matches!(
            Config::load(&file, true, Overrides::default()),
            Err(ConfigError::Load { .. })
        ));
    }

    #[test]
    fn blocklist_sources_stay_public_unless_allowed() {
        let root = Path::new("/srv");
        let settings = Config::default().resolve(&paths(root)).unwrap();
        assert_eq!(settings.blocklist_destinations, Destinations::Public);
        let config = Config {
            blocklists: BlocklistsConfig {
                allow_private_destinations: Some(true),
            },
            ..Config::default()
        };
        let settings = config.resolve(&paths(root)).unwrap();
        assert_eq!(settings.blocklist_destinations, Destinations::Any);
    }

    #[test]
    fn providers_and_enrollment_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(CONFIG_FILE);
        let secret = dir.path().join("idp.secret");
        std::fs::write(&secret, "s3cret\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(
            &file,
            format!(
                "[enrollment]\nmode = \"open\"\napproval = true\ndefault_groups = [\"guests\"]\n\
                 max_devices_per_user = 3\njoins_per_source_per_hour = 2\n\
                 [web]\nlisten = \"127.0.0.1:7480\"\npublic_url = \"https://join.acme.example/\"\n\
                 [[providers]]\nid = \"corp\"\nname = \"Corp SSO\"\n\
                 issuer = \"https://idp.acme.example\"\nclient_id = \"acequia\"\n\
                 client_secret_file = {secret:?}\nallowed_domains = [\"ACME.example\"]\n\
                 [providers.required_claims]\ngroups = [\"vpn\"]\n"
            ),
        )
        .unwrap();
        let settings = Config::load(&file, true, Overrides::default())
            .unwrap()
            .resolve(&paths(dir.path()))
            .unwrap();
        let enrollment = &settings.enrollment;
        assert_eq!(enrollment.mode, EnrollmentMode::Open);
        assert!(enrollment.approval);
        assert_eq!(enrollment.max_devices_per_user, Some(3));
        assert_eq!(settings.serve.enrollments_per_source, 2);
        assert_eq!(
            enrollment.public_url.as_deref(),
            Some("https://join.acme.example")
        );
        let provider = &enrollment.providers[0];
        assert_eq!(provider.client_secret.expose(), "s3cret");
        assert_eq!(provider.allowed_domains, ["acme.example"]);
        assert_eq!(provider.required_claims["groups"], ["vpn"]);
        assert!(!format!("{provider:?}").contains("s3cret"));

        // Providers without a callback endpoint are refused.
        let config = Config {
            providers: Some(vec![ProviderConfig {
                id: "corp".to_owned(),
                issuer: "https://idp.acme.example".to_owned(),
                client_id: "acequia".to_owned(),
                client_secret: Some("x".to_owned()),
                ..ProviderConfig::default()
            }]),
            ..Config::default()
        };
        assert!(matches!(
            config.resolve(&paths(dir.path())),
            Err(ConfigError::ProvidersWithoutWeb)
        ));
        let config = Config {
            providers: Some(vec![ProviderConfig {
                id: "corp".to_owned(),
                issuer: "http://idp.acme.example".to_owned(),
                client_id: "acequia".to_owned(),
                client_secret: Some("x".to_owned()),
                ..ProviderConfig::default()
            }]),
            ..Config::default()
        };
        assert!(matches!(
            config.resolve(&paths(dir.path())),
            Err(ConfigError::Provider { .. })
        ));
    }

    #[test]
    fn zero_ttl_is_rejected() {
        let config = Config {
            invite: InviteConfig {
                ttl_hours: Some(0),
                ..InviteConfig::default()
            },
            ..Config::default()
        };
        assert!(matches!(
            config.resolve(&paths(Path::new("/x"))),
            Err(ConfigError::InviteTtl)
        ));
        let endpoint: acequia_core::CoordinatorEndpoint = "vpn.acme.example:7447".parse().unwrap();
        let config = Config {
            invite: InviteConfig {
                endpoints: Some(vec![endpoint; MAX_COORDINATORS + 1]),
                ..InviteConfig::default()
            },
            ..Config::default()
        };
        assert!(matches!(
            config.resolve(&paths(Path::new("/x"))),
            Err(ConfigError::InviteEndpoints(_))
        ));
    }
}
