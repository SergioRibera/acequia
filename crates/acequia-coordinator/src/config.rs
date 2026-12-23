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
//! # Windows only: the coordinator is a preview there (see docs/ops/install.md).
//! preview = false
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
//! [relay]
//! device_mbps = 50
//! address_mbps = 200
//! total_mbps = 500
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
//! # Webhook signing secrets are sealed under this key; every replica
//! # needs the same file (created on the first start when missing).
//! [webhooks]
//! key_file = "/var/lib/acequia-coordinator/integrations.key"
//! allow_private_destinations = false
//!
//! [keys]
//! rotation_days = 30            # age at which devices replace their keys; 0: only when asked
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
//! # Peers whose forwarding header names the client (the TLS proxy);
//! # everyone else is the client itself. Only `forwarded_header` is read
//! # ("x-forwarded-for", the default, or "forwarded"): the proxy must set
//! # or append to it.
//! trusted_proxies = ["127.0.0.1/32", "::1/128"]
//! forwarded_header = "x-forwarded-for"
//!
//! # The HTTP admin API (`/api/v1`) on the web endpoint, for API tokens.
//! # Off by default; when off, `/api/v1` answers 404.
//! [api]
//! enabled = true
//! requests_per_minute = 600
//! burst = 60
//! failed_auth_per_minute = 30
//!
//! # The SCIM 2.0 server (`/scim/v2`) on the web endpoint, for the
//! # organization's identity provider. Off by default; when off,
//! # `/scim/v2` answers 404.
//! [scim]
//! enabled = true
//! requests_per_minute = 1200
//! burst = 120
//! failed_auth_per_minute = 30
//! # The `[[providers]]` id people sign in with, when its account ids are
//! # the directory's external ids (Okta).
//! identity_provider = "okta"
//!
//! # Organization analytics: what nodes report lands in a store of its own
//! # (docs/analytics.md). Default: `analytics.db` beside a SQLite
//! # database, the same database (tables prefixed `analytics_`) on
//! # Postgres.
//! [analytics]
//! database_url = "postgres://acequia@db/acequia"
//! max_connections = 4
//! flush_secs = 60
//!
//! # Operations metrics (OpenMetrics) on a listener of their own, never
//! # on the web endpoint. Off by default; loopback only unless `allow`
//! # names other client networks.
//! [metrics]
//! enabled = true
//! listen = "127.0.0.1:9447"
//! allow = ["127.0.0.1/32", "::1/128"]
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
//!
//! # A plain OAuth 2.0 provider (no ID token): the preset fills the URLs
//! # and fields; accounts are keyed by GitHub's numeric `id`.
//! [[providers]]
//! id = "github"
//! name = "GitHub"
//! preset = "github"                 # "github", "gitlab" or "discord"
//! # base_url = "https://ghe.acme.example"   # GitHub Enterprise, self-managed GitLab
//! client_id = "Ov23li..."
//! client_secret_file = "/etc/acequia-coordinator/github.secret"
//! scopes = ["read:user", "read:org"]
//! # Only members of the `acme` organization.
//! [[providers.checks]]
//! url = "https://api.github.com/user/orgs?per_page=100"
//! field = "login"
//! values = ["acme"]
//!
//! # Any OAuth 2.0 server: endpoints and the stable id field by hand.
//! [[providers]]
//! id = "forge"
//! kind = "oauth2"
//! authorization_url = "https://forge.acme.example/oauth/authorize"
//! token_url = "https://forge.acme.example/oauth/token"
//! userinfo_url = "https://forge.acme.example/api/user"
//! token_auth = "basic"              # or "post"
//! pkce = true
//! id_field = "id"                   # never a login name or an email
//! login_field = "username"
//! name_field = "name"
//! email_field = "email"             # a name only, never used to link
//! client_id = "acequia"
//! client_secret_file = "/etc/acequia-coordinator/forge.secret"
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

use crate::keys::{IntegrationsKeyFile, OrgKeyFile, TransportKeyFile};
use crate::model::GroupName;
use crate::oidc::oauth2::{Check, FieldPath, OAuth2Settings, Preset, PresetDefaults};
use crate::oidc::{ClientSecret, OidcIssuer, Protocol, ProviderSettings, TokenAuth};
use crate::server::{RelayBudget, ServerConfig};

/// App id for istmo's paths: the directory name under each base directory.
pub const APP_ID: &str = env!("CARGO_PKG_NAME");
/// Prefix of the environment overrides.
pub const ENV_PREFIX: &str = "ACEQUIA_COORDINATOR";
/// Name of the configuration file in the configuration directory.
pub const CONFIG_FILE: &str = "config.toml";
/// Name of the SQLite database in the state directory.
pub const SQLITE_FILE: &str = "coordinator.db";
/// Name of the SQLite analytics store in the state directory.
pub const ANALYTICS_FILE: &str = "analytics.db";
/// Name of the organization key file in the state directory.
pub const KEY_FILE: &str = "org.key";
/// Name of the coordinator's transport key file in the state directory.
pub const TRANSPORT_KEY_FILE: &str = "coordinator.key";
/// File name of the integrations key in the state directory.
pub const INTEGRATIONS_KEY_FILE: &str = "integrations.key";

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
    /// Run on a platform that is only a preview for the coordinator
    /// (Windows: never run there, owner-only key file ACLs included).
    pub preview: Option<bool>,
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
    /// How much the data-plane relay carries.
    #[config(merge = "deep")]
    pub relay: RelayConfig,
    /// What nodes receive ahead of time and on demand.
    #[config(merge = "deep")]
    pub netmap: NetmapConfig,
    /// Downloads of blocklist sources.
    #[config(merge = "deep")]
    pub blocklists: BlocklistsConfig,
    /// Webhook deliveries.
    #[config(merge = "deep")]
    pub webhooks: WebhooksConfig,
    /// Replacing devices' keys.
    #[config(merge = "deep")]
    pub keys: KeysConfig,
    /// How long audit entries and history are kept.
    #[config(merge = "deep")]
    pub retention: RetentionConfig,
    /// Devices joining without an invite.
    #[config(merge = "deep")]
    pub enrollment: EnrollmentConfig,
    /// The HTTP endpoint behind the TLS proxy.
    #[config(merge = "deep")]
    pub web: WebConfig,
    /// The HTTP admin API on the web endpoint.
    #[config(merge = "deep")]
    pub api: ApiConfig,
    /// `[scim]` section.
    pub scim: ScimConfig,
    /// Operations metrics.
    #[config(merge = "deep")]
    pub metrics: MetricsConfig,
    /// Organization analytics.
    #[config(merge = "deep")]
    pub analytics: AnalyticsConfig,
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
    /// Networks (CIDR) of the proxies in front of the listener: only their
    /// forwarding header names the client address the API's allowlists,
    /// limits and logs use. Default: none (the peer is the client).
    pub trusted_proxies: Option<Vec<String>>,
    /// The one forwarding header those proxies write: `x-forwarded-for`
    /// (default) or `forwarded`. The other header is ignored, since a
    /// proxy passes it through as the client sent it.
    pub forwarded_header: Option<crate::api::ForwardedHeader>,
}

/// `[api]` section: the HTTP admin API (`/api/v1`) on `[web] listen`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    /// Serve the API. Default: false (`/api/v1` answers 404).
    pub enabled: Option<bool>,
    /// Requests one token may make per minute, sustained. Default: 600.
    pub requests_per_minute: Option<u32>,
    /// Requests one token may make in a burst. Default: 60.
    pub burst: Option<u32>,
    /// Failed authentications one client address may make per minute
    /// before it is answered 429. Default: 30.
    pub failed_auth_per_minute: Option<u32>,
}

/// `[scim]` section: the SCIM 2.0 server (`/scim/v2`) on `[web] listen`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScimConfig {
    /// Serve it. Default: false (`/scim/v2` answers 404).
    pub enabled: Option<bool>,
    /// Requests the identity provider may make per minute, sustained.
    /// Default: 1200.
    pub requests_per_minute: Option<u32>,
    /// Requests it may make in a burst. Default: 120.
    pub burst: Option<u32>,
    /// Failed authentications one client address may make per minute
    /// before it is answered 429. Default: 30.
    pub failed_auth_per_minute: Option<u32>,
    /// Id of the `[[providers]]` entry whose account ids are the
    /// directory's external ids: people the directory creates are then the
    /// ones who sign in with it. True of Okta; not of Microsoft Entra ID,
    /// whose tokens name people by another id. Default: none.
    pub identity_provider: Option<String>,
}

/// `[metrics]` section: OpenMetrics on a listener of its own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    /// Serve `/metrics`. Default: false.
    pub enabled: Option<bool>,
    /// TCP address of the listener. Default: `127.0.0.1:9447`.
    pub listen: Option<SocketAddr>,
    /// Client networks (CIDR) answered; others get 403. Default: loopback
    /// (`127.0.0.1/32`, `::1/128`).
    pub allow: Option<Vec<String>>,
}

/// `[analytics]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnalyticsConfig {
    /// `sqlite:…` or `postgres://…` of the analytics store. Default:
    /// `analytics.db` in the state directory with a SQLite database, the
    /// same database with Postgres.
    pub database_url: Option<String>,
    /// Pool size. Default: 4.
    pub max_connections: Option<u32>,
    /// Seconds between flushes of received reports (each is acknowledged
    /// once flushed). Default: 60.
    pub flush_secs: Option<u32>,
}

/// `providers.kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    /// An `OpenID` Connect issuer (ID tokens).
    Oidc,
    /// A plain OAuth 2.0 server (an access token and a user endpoint).
    OAuth2,
}

/// One `[[providers]]` entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProviderConfig {
    /// Id nodes name it by (`[a-z0-9-]`, at most 32).
    pub id: String,
    /// Sign-in button text. Default: the id.
    pub name: Option<String>,
    /// `oidc` or `oauth2`. Default: `oauth2` with a `preset`, else `oidc`.
    pub kind: Option<ProviderKind>,
    /// `OpenID`: the issuer URL, exactly as its ID tokens carry it.
    /// OAuth 2.0: the namespace account ids are recorded under. Default:
    /// `oauth2:` and the origin of `userinfo_url`.
    pub issuer: Option<String>,
    /// The coordinator's client id at the provider.
    pub client_id: String,
    /// The client secret; prefer `client_secret_file`.
    pub client_secret: Option<String>,
    /// File holding the client secret (one line; not readable by group or
    /// others).
    pub client_secret_file: Option<PathBuf>,
    /// Scopes asked for. Default: `openid email profile`, or the preset's.
    pub scopes: Option<Vec<String>>,
    /// `OpenID` only: admit only verified emails in these domains.
    pub allowed_domains: Option<Vec<String>>,
    /// Claims accounts must carry, each with the values accepted (top-level
    /// fields of the user endpoint's answer for OAuth 2.0).
    pub required_claims: Option<BTreeMap<String, Vec<String>>>,
    /// OAuth 2.0: a well-known provider filling the URLs and fields below.
    pub preset: Option<Preset>,
    /// OAuth 2.0 preset: origin of a GitHub Enterprise Server or a
    /// self-managed GitLab.
    pub base_url: Option<String>,
    /// OAuth 2.0: where the browser signs in.
    pub authorization_url: Option<String>,
    /// OAuth 2.0: where the code is exchanged.
    pub token_url: Option<String>,
    /// OAuth 2.0: the endpoint answering who holds the access token.
    pub userinfo_url: Option<String>,
    /// OAuth 2.0: send PKCE. Default: true.
    pub pkce: Option<bool>,
    /// OAuth 2.0: `basic` or `post`. Default: `basic`, or the preset's.
    pub token_auth: Option<TokenAuth>,
    /// OAuth 2.0: the user endpoint's field holding the stable account id
    /// (dotted path). Never a login name or an email: those change.
    pub id_field: Option<String>,
    /// OAuth 2.0: the login name field, a new account's first name choice.
    pub login_field: Option<String>,
    /// OAuth 2.0: the display name field, the second choice.
    pub name_field: Option<String>,
    /// OAuth 2.0: the email field; only a name, never used to link.
    pub email_field: Option<String>,
    /// OAuth 2.0: requests every account must pass.
    pub checks: Option<Vec<CheckConfig>>,
}

/// One `[[providers.checks]]` entry: `url`, called with the account's
/// access token, answers an object whose `field` is one of `values` (or a
/// list holding one); 403 and 404 refuse.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CheckConfig {
    /// The URL (https).
    pub url: String,
    /// The field compared (dotted path).
    pub field: String,
    /// Values admitted.
    pub values: Vec<String>,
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

/// `[webhooks]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WebhooksConfig {
    /// The key webhook secrets are sealed under. Default:
    /// `integrations.key` in the state directory.
    pub key_file: Option<PathBuf>,
    /// Lets webhooks deliver to loopback, private, link-local, shared and
    /// unique local addresses, and over plain `http://`, for receivers
    /// inside the operator's network. Off, an owner cannot make the
    /// coordinator reach internal services through a webhook URL (the
    /// organization's mesh stays reachable). Default: false.
    pub allow_private_destinations: Option<bool>,
}

/// `[keys]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KeysConfig {
    /// Age in days at which a connected device replaces its key by itself;
    /// 0: only when asked with `device rotate-key`. Default: 30.
    pub rotation_days: Option<u16>,
}

/// `[retention]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    /// Days the admin audit log keeps its entries; 0 (the default): forever.
    /// Otherwise at least 30.
    pub audit_days: Option<u32>,
    /// Days replaced policy versions and decided change requests are kept;
    /// 0 (the default): forever. Otherwise at least 30.
    pub history_days: Option<u32>,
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
    /// This replica's public control endpoint (`host[:port]`), the one
    /// nodes reach it at. Registered with the replica, and listed to nodes
    /// with every other live replica's and `[invite] endpoints`, so they
    /// reconnect to another replica when theirs goes away. Default: none.
    pub advertise_public: Option<CoordinatorEndpoint>,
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

/// `[relay]` section: how much the data-plane relay (`serve.relay_port`)
/// carries, in Mbit/s. A packet counts once, for the device that sends it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RelayConfig {
    /// Per device. Default: 50.
    pub device_mbps: Option<u32>,
    /// Per IPv4 address or IPv6 `/64`, for every device behind it
    /// together. Default: 200, or `device_mbps` when that is more.
    pub address_mbps: Option<u32>,
    /// For the replica. Default: 500, or `address_mbps` when that is more.
    pub total_mbps: Option<u32>,
}

impl RelayConfig {
    fn resolve(self) -> Result<RelayBudget, ConfigError> {
        let defaults = RelayBudget::default();
        let device_mbps = self.device_mbps.unwrap_or(defaults.device_mbps);
        let address_mbps = self
            .address_mbps
            .unwrap_or_else(|| defaults.address_mbps.max(device_mbps));
        let total_mbps = self
            .total_mbps
            .unwrap_or_else(|| defaults.total_mbps.max(address_mbps));
        if device_mbps == 0 {
            return Err(ConfigError::RelayZero);
        }
        if address_mbps < device_mbps {
            return Err(ConfigError::RelayOrder("address_mbps", "device_mbps"));
        }
        if total_mbps < address_mbps {
            return Err(ConfigError::RelayOrder("total_mbps", "address_mbps"));
        }
        Ok(RelayBudget {
            device_mbps,
            address_mbps,
            total_mbps,
        })
    }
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
    /// `serve --preview`.
    pub preview: bool,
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
        if overrides.preview {
            pairs.push(("preview".to_owned(), ConfigValue::Bool(true)));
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
    /// `analytics.flush_secs` is zero.
    #[error("analytics.flush_secs must be at least 1")]
    AnalyticsFlush,
    /// A retention is shorter than what undoing and analytics read.
    #[error("retention.{0} must be 0 (forever) or at least {min}", min = crate::RETENTION_DAYS_MIN)]
    RetentionShort(&'static str),
    /// A `serve` limit or timeout is zero.
    #[error("serve.{0} must be at least 1")]
    ServeZero(&'static str),
    /// `relay.device_mbps` is zero.
    #[error("relay.device_mbps must be at least 1 (serve.relay_port = 0 runs no relay)")]
    RelayZero,
    /// A wider relay budget is smaller than a narrower one, which could
    /// then never be reached.
    #[error("relay.{0} must be at least relay.{1}")]
    RelayOrder(&'static str, &'static str),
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
    /// The API is on but nothing serves it.
    #[error("api.enabled needs web.listen")]
    ApiWithoutWeb,
    /// An `api` limit is zero.
    #[error("api.{0} must be at least 1")]
    ApiZero(&'static str),
    /// The SCIM server is on but nothing serves it.
    #[error("scim.enabled needs web.listen")]
    ScimWithoutWeb,
    /// A `scim` limit is zero.
    #[error("scim.{0} must be at least 1")]
    ScimZero(&'static str),
    /// The directory's sign-in provider is not configured.
    #[error("scim.identity_provider: no provider has the id `{0}`")]
    ScimIdentityProvider(String),
    /// A metrics client network is not a network.
    #[error("metrics.allow: `{0}` is not a network (address/prefix)")]
    MetricsAllow(String),
    /// A trusted proxy is not a network.
    #[error("web.trusted_proxies: `{0}` is not a network (address/prefix)")]
    TrustedProxy(String),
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
    /// Whether to run where the coordinator is only a preview (`preview`).
    pub preview: bool,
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
    /// The key webhook secrets are sealed under.
    pub integrations_key_file: IntegrationsKeyFile,
    /// Where webhooks may deliver.
    pub webhook_destinations: crate::WebhookDestinations,
    /// When devices replace their keys.
    pub key_rotation: crate::KeyRotation,
    /// How long audit entries and history are kept.
    pub retention: crate::Retention,
    /// Enrollment without invites and identity providers.
    pub enrollment: EnrollmentSettings,
    /// The HTTP admin API.
    pub api: crate::api::ApiSettings,
    /// The SCIM server.
    pub scim: crate::scim::ScimSettings,
    /// Where metrics are served; `None`: not at all.
    pub metrics: Option<crate::metrics::MetricsSettings>,
    /// The analytics store.
    pub analytics_url: String,
    /// The analytics store's pool size.
    pub analytics_max_connections: u32,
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
    #[expect(
        clippy::too_many_lines,
        reason = "one default per section, in the order of the file"
    )]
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
        serve
            .public_coordinators
            .clone_from(&invite_links.endpoints);
        serve.relay_budget = self.relay.resolve()?;
        self.netmap.apply(&mut serve)?;
        let api = resolve_api(&self.api, &self.web)?;
        let metrics = resolve_metrics(&self.metrics)?;
        let analytics_url = self.analytics.database_url.clone().unwrap_or_else(|| {
            if database_url.starts_with("sqlite:") {
                format!(
                    "sqlite://{}?mode=rwc",
                    state_dir.join(ANALYTICS_FILE).display()
                )
            } else {
                database_url.clone()
            }
        });
        if let Some(secs) = self.analytics.flush_secs {
            if secs == 0 {
                return Err(ConfigError::AnalyticsFlush);
            }
            serve.analytics_flush = Duration::from_secs(u64::from(secs));
        }
        let enrollment = resolve_enrollment(
            &self.enrollment,
            &self.web,
            self.providers.as_deref().unwrap_or_default(),
            invite_links.web_host.as_ref(),
            &mut serve,
        )?;
        let scim = resolve_scim(self.scim, &api, &enrollment, self.web.listen.is_some())?;
        let integrations_key_file = IntegrationsKeyFile::from(
            self.webhooks
                .key_file
                .unwrap_or_else(|| state_dir.join(INTEGRATIONS_KEY_FILE)),
        );
        Ok(Settings {
            log: self.log.unwrap_or_else(|| "info".to_owned()),
            preview: self.preview == Some(true),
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
            integrations_key_file,
            webhook_destinations: if self.webhooks.allow_private_destinations == Some(true) {
                crate::WebhookDestinations::Any
            } else {
                crate::WebhookDestinations::Public
            },
            key_rotation: self.keys.resolve(),
            retention: self.retention.resolve()?,
            enrollment,
            api,
            scim,
            metrics,
            analytics_url,
            analytics_max_connections: self.analytics.max_connections.unwrap_or(4).max(1),
        })
    }
}

impl RetentionConfig {
    fn resolve(&self) -> Result<crate::Retention, ConfigError> {
        let kept = |name, days: Option<u32>| match days.unwrap_or(0) {
            0 => Ok(None),
            days if days < crate::RETENTION_DAYS_MIN => Err(ConfigError::RetentionShort(name)),
            days => Ok(Some(Duration::from_hours(u64::from(days) * 24))),
        };
        Ok(crate::Retention {
            audit: kept("audit_days", self.audit_days)?,
            history: kept("history_days", self.history_days)?,
        })
    }
}

impl KeysConfig {
    fn resolve(&self) -> crate::KeyRotation {
        let defaults = crate::KeyRotation::default();
        crate::KeyRotation {
            every: match self.rotation_days {
                None => defaults.every,
                Some(0) => None,
                Some(days) => Some(Duration::from_hours(u64::from(days) * 24)),
            },
            ..defaults
        }
    }
}

fn resolve_metrics(
    config: &MetricsConfig,
) -> Result<Option<crate::metrics::MetricsSettings>, ConfigError> {
    if config.enabled != Some(true) {
        return Ok(None);
    }
    let defaults = crate::metrics::MetricsSettings::default();
    let allow = match &config.allow {
        None => defaults.allow,
        Some(networks) => networks
            .iter()
            .map(|text| {
                text.parse()
                    .map_err(|_| ConfigError::MetricsAllow(text.clone()))
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Some(crate::metrics::MetricsSettings {
        listen: config.listen.unwrap_or(defaults.listen),
        allow,
    }))
}

fn resolve_api(
    config: &ApiConfig,
    web: &WebConfig,
) -> Result<crate::api::ApiSettings, ConfigError> {
    let defaults = crate::api::ApiSettings::default();
    let positive = |value: Option<u32>, name, default| match value {
        Some(0) => Err(ConfigError::ApiZero(name)),
        Some(n) => Ok(n),
        None => Ok(default),
    };
    let trusted_proxies = web
        .trusted_proxies
        .iter()
        .flatten()
        .map(|text| {
            text.parse()
                .map_err(|_| ConfigError::TrustedProxy(text.clone()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let enabled = config.enabled.unwrap_or(false);
    if enabled && web.listen.is_none() {
        return Err(ConfigError::ApiWithoutWeb);
    }
    Ok(crate::api::ApiSettings {
        enabled,
        trusted_proxies,
        forwarded_header: web.forwarded_header.unwrap_or_default(),
        requests_per_minute: positive(
            config.requests_per_minute,
            "requests_per_minute",
            defaults.requests_per_minute,
        )?,
        burst: positive(config.burst, "burst", defaults.burst)?,
        failed_auth_per_minute: positive(
            config.failed_auth_per_minute,
            "failed_auth_per_minute",
            defaults.failed_auth_per_minute,
        )?,
    })
}

fn resolve_scim(
    config: ScimConfig,
    api: &crate::api::ApiSettings,
    enrollment: &EnrollmentSettings,
    served: bool,
) -> Result<crate::scim::ScimSettings, ConfigError> {
    let defaults = crate::scim::ScimSettings::default();
    let positive = |value: Option<u32>, name, default| match value {
        Some(0) => Err(ConfigError::ScimZero(name)),
        Some(n) => Ok(n),
        None => Ok(default),
    };
    let enabled = config.enabled.unwrap_or(false);
    if enabled && !served {
        return Err(ConfigError::ScimWithoutWeb);
    }
    let identities = match config.identity_provider {
        Some(id) => Some(
            enrollment
                .providers
                .iter()
                .find(|provider| provider.id.as_str() == id)
                .map(|provider| provider.protocol.namespace().to_owned())
                .ok_or(ConfigError::ScimIdentityProvider(id))?,
        ),
        None => None,
    };
    Ok(crate::scim::ScimSettings {
        enabled,
        base_url: enrollment
            .public_url
            .as_deref()
            .map(|url| format!("{}{}", url.trim_end_matches('/'), crate::scim::SCIM_PATH)),
        // The same proxy is in front of both.
        trusted_proxies: api.trusted_proxies.clone(),
        forwarded_header: api.forwarded_header,
        requests_per_minute: positive(
            config.requests_per_minute,
            "requests_per_minute",
            defaults.requests_per_minute,
        )?,
        burst: positive(config.burst, "burst", defaults.burst)?,
        failed_auth_per_minute: positive(
            config.failed_auth_per_minute,
            "failed_auth_per_minute",
            defaults.failed_auth_per_minute,
        )?,
        identities,
    })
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
    let preset = config
        .preset
        .map(|preset| preset.defaults(config.base_url.as_deref()))
        .transpose()
        .map_err(|error| invalid(&error.to_string()))?;
    let kind = match (config.kind, &preset) {
        (Some(ProviderKind::Oidc), Some(_)) => {
            return Err(invalid("a preset is an oauth2 provider"));
        }
        (Some(kind), _) => kind,
        (None, Some(_)) => ProviderKind::OAuth2,
        (None, None) => ProviderKind::Oidc,
    };
    let (protocol, scopes) = match kind {
        ProviderKind::Oidc => (
            Protocol::Oidc(config.oidc_issuer().map_err(|what| invalid(&what))?),
            config.scopes.clone().unwrap_or_default(),
        ),
        ProviderKind::OAuth2 => (
            Protocol::OAuth2(
                config
                    .oauth2(preset.as_ref())
                    .map_err(|what| invalid(&what))?,
            ),
            config.scopes.clone().unwrap_or_else(|| {
                preset
                    .iter()
                    .flat_map(|preset| preset.scopes)
                    .map(|&scope| scope.to_owned())
                    .collect()
            }),
        ),
    };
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
        client_id: config.client_id.clone(),
        client_secret: ClientSecret::from(secret),
        scopes,
        required_claims: config.required_claims.clone().unwrap_or_default(),
        protocol,
    })
}

impl ProviderConfig {
    /// The first key set that only OAuth 2.0 providers take.
    fn oauth2_key(&self) -> Option<&'static str> {
        [
            ("preset", self.preset.is_some()),
            ("base_url", self.base_url.is_some()),
            ("authorization_url", self.authorization_url.is_some()),
            ("token_url", self.token_url.is_some()),
            ("userinfo_url", self.userinfo_url.is_some()),
            ("pkce", self.pkce.is_some()),
            ("token_auth", self.token_auth.is_some()),
            ("id_field", self.id_field.is_some()),
            ("login_field", self.login_field.is_some()),
            ("name_field", self.name_field.is_some()),
            ("email_field", self.email_field.is_some()),
            ("checks", self.checks.is_some()),
        ]
        .into_iter()
        .find_map(|(key, set)| set.then_some(key))
    }

    fn oidc_issuer(&self) -> Result<OidcIssuer, String> {
        if let Some(key) = self.oauth2_key() {
            return Err(format!("{key} is only for oauth2 providers"));
        }
        let issuer = self.issuer.as_deref().unwrap_or_default();
        if !crate::oidc::valid_issuer(issuer) {
            return Err("issuer must be an https URL (http only on loopback)".to_owned());
        }
        Ok(OidcIssuer {
            issuer: issuer.to_owned(),
            allowed_domains: self
                .allowed_domains
                .iter()
                .flatten()
                .map(|domain| domain.trim().to_ascii_lowercase())
                .collect(),
        })
    }

    fn oauth2(&self, preset: Option<&PresetDefaults>) -> Result<OAuth2Settings, String> {
        if self.allowed_domains.is_some() {
            // OAuth 2.0 user endpoints do not say whether an email is
            // verified, and emails never decide who an account is.
            return Err(
                "allowed_domains is only for oidc providers; use checks or required_claims"
                    .to_owned(),
            );
        }
        if self.base_url.is_some() && preset.is_none() {
            return Err("base_url needs a preset".to_owned());
        }
        let url = |given: &Option<String>, preset: Option<&str>, key: &str| {
            let url = given
                .as_deref()
                .or(preset)
                .ok_or_else(|| format!("{key} is required"))?;
            if crate::oidc::valid_endpoint(url) {
                Ok(url.to_owned())
            } else {
                Err(format!(
                    "{key} must be an https URL (http only on loopback)"
                ))
            }
        };
        let field = |given: &Option<String>, preset: Option<&str>, key: &str| {
            given
                .as_deref()
                .or(preset)
                .map(|path| FieldPath::try_from(path).map_err(|error| format!("{key}: {error}")))
                .transpose()
        };
        let authorization_url = url(
            &self.authorization_url,
            preset.map(|preset| preset.authorization_url.as_str()),
            "authorization_url",
        )?;
        let token_url = url(
            &self.token_url,
            preset.map(|preset| preset.token_url.as_str()),
            "token_url",
        )?;
        let userinfo_url = url(
            &self.userinfo_url,
            preset.map(|preset| preset.userinfo_url.as_str()),
            "userinfo_url",
        )?;
        let namespace = match &self.issuer {
            Some(namespace) if namespace.trim().is_empty() || namespace.len() > 255 => {
                return Err("issuer (the account namespace) must be 1 to 255 characters".to_owned());
            }
            Some(namespace) => namespace.clone(),
            None => OAuth2Settings::default_namespace(&userinfo_url)
                .ok_or_else(|| "userinfo_url has no origin".to_owned())?,
        };
        let checks = self
            .checks
            .iter()
            .flatten()
            .map(CheckConfig::resolve)
            .collect::<Result<_, _>>()?;
        Ok(OAuth2Settings {
            authorization_url,
            token_url,
            userinfo_url,
            namespace,
            pkce: self.pkce.unwrap_or(true),
            token_auth: self
                .token_auth
                .or(preset.map(|preset| preset.token_auth))
                .unwrap_or_default(),
            id_field: field(
                &self.id_field,
                preset.map(|preset| preset.id_field),
                "id_field",
            )?
            .ok_or_else(|| "id_field is required".to_owned())?,
            login_field: field(
                &self.login_field,
                preset.map(|preset| preset.login_field),
                "login_field",
            )?,
            name_field: field(
                &self.name_field,
                preset.map(|preset| preset.name_field),
                "name_field",
            )?,
            email_field: field(
                &self.email_field,
                preset.map(|preset| preset.email_field),
                "email_field",
            )?,
            checks,
        })
    }
}

impl CheckConfig {
    fn resolve(&self) -> Result<Check, String> {
        if !crate::oidc::valid_endpoint(&self.url) {
            return Err("checks: url must be an https URL (http only on loopback)".to_owned());
        }
        if self.values.is_empty() {
            return Err("checks: values is empty".to_owned());
        }
        Ok(Check {
            url: self.url.clone(),
            field: FieldPath::try_from(self.field.as_str())
                .map_err(|error| format!("checks: {error}"))?,
            values: self.values.clone(),
        })
    }
}

fn read_secret(id: &str, path: &Path) -> Result<String, ConfigError> {
    let failed = |source| ConfigError::ProviderSecret {
        id: id.to_owned(),
        path: path.to_owned(),
        source,
    };
    if let Some(exposure) = istmo_plugins::private_files::exposure(path).map_err(failed)? {
        return Err(ConfigError::Provider {
            id: id.to_owned(),
            what: format!(
                "{} is readable by other users ({exposure}); restrict it to its owner",
                path.display()
            ),
        });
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
            advertise_public: self.advertise_public.clone(),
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
    fn relay_budgets_default_to_no_less_than_the_narrower_one() {
        let budget = |device_mbps, address_mbps, total_mbps| {
            let config = RelayConfig {
                device_mbps,
                address_mbps,
                total_mbps,
            };
            config
                .resolve()
                .map(|b| (b.device_mbps, b.address_mbps, b.total_mbps))
        };
        assert_eq!(budget(None, None, None).unwrap(), (50, 200, 500));
        assert_eq!(budget(Some(800), None, None).unwrap(), (800, 800, 800));
        assert_eq!(budget(Some(5), Some(5), Some(20)).unwrap(), (5, 5, 20));
        assert!(matches!(
            budget(Some(0), None, None),
            Err(ConfigError::RelayZero)
        ));
        assert!(matches!(
            budget(None, Some(20), None),
            Err(ConfigError::RelayOrder("address_mbps", "device_mbps"))
        ));
        assert!(matches!(
            budget(None, None, Some(100)),
            Err(ConfigError::RelayOrder("total_mbps", "address_mbps"))
        ));
        let config: Config = serde_json::from_str(r#"{"relay":{"device_mbps":80}}"#).unwrap();
        let settings = config.resolve(&paths(Path::new("/srv"))).unwrap();
        assert_eq!(settings.serve.relay_budget.device_mbps, 80);
    }

    #[test]
    fn the_preview_opt_in_comes_from_the_file_or_the_flag() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(CONFIG_FILE);
        let load = |text: &str, preview: bool| {
            std::fs::write(&file, text).unwrap();
            let overrides = Overrides {
                preview,
                ..Overrides::default()
            };
            Config::load(&file, true, overrides)
                .unwrap()
                .resolve(&paths(dir.path()))
                .unwrap()
                .preview
        };
        assert!(!load("", false));
        assert!(load("preview = true\n", false));
        assert!(load("", true));
        assert!(!load("preview = false\n", false));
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
        let Protocol::Oidc(issuer) = &provider.protocol else {
            panic!("not an OpenID provider: {provider:?}");
        };
        assert_eq!(issuer.allowed_domains, ["acme.example"]);
        assert_eq!(provider.required_claims["groups"], ["vpn"]);
        assert!(!format!("{provider:?}").contains("s3cret"));

        // Providers without a callback endpoint are refused.
        let config = Config {
            providers: Some(vec![ProviderConfig {
                id: "corp".to_owned(),
                issuer: Some("https://idp.acme.example".to_owned()),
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
                issuer: Some("http://idp.acme.example".to_owned()),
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
    fn oauth2_providers_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(CONFIG_FILE);
        std::fs::write(
            &file,
            "[web]\nlisten = \"127.0.0.1:7480\"\npublic_url = \"https://join.acme.example\"\n\
             [[providers]]\nid = \"github\"\nname = \"GitHub\"\npreset = \"github\"\n\
             client_id = \"Iv1.abc\"\nclient_secret = \"s\"\nscopes = [\"read:user\", \"read:org\"]\n\
             [[providers.checks]]\nurl = \"https://api.github.com/user/orgs?per_page=100\"\n\
             field = \"login\"\nvalues = [\"acme\"]\n\
             [[providers]]\nid = \"gitlab\"\npreset = \"gitlab\"\nbase_url = \"https://git.acme.example\"\n\
             client_id = \"c\"\nclient_secret = \"s\"\n\
             [[providers]]\nid = \"forge\"\nkind = \"oauth2\"\n\
             authorization_url = \"https://forge.acme.example/oauth/authorize\"\n\
             token_url = \"https://forge.acme.example/oauth/token\"\n\
             userinfo_url = \"https://forge.acme.example/api/me\"\n\
             issuer = \"forge\"\npkce = false\ntoken_auth = \"post\"\n\
             id_field = \"data.uid\"\nlogin_field = \"data.handle\"\n\
             client_id = \"c\"\nclient_secret = \"s\"\n\
             [providers.required_claims]\nactive = [\"true\"]\n",
        )
        .unwrap();
        let settings = Config::load(&file, true, Overrides::default())
            .unwrap()
            .resolve(&paths(dir.path()))
            .unwrap();
        let providers = &settings.enrollment.providers;
        let oauth2 = |index: usize| match &providers[index].protocol {
            Protocol::OAuth2(oauth2) => oauth2.clone(),
            Protocol::Oidc(_) => panic!("not an OAuth 2.0 provider"),
        };
        let github = oauth2(0);
        assert_eq!(github.userinfo_url, "https://api.github.com/user");
        assert_eq!(github.namespace, "oauth2:https://api.github.com");
        assert_eq!(github.id_field.to_string(), "id");
        assert_eq!(github.token_auth, TokenAuth::Post);
        assert!(github.pkce);
        assert_eq!(github.checks[0].values, ["acme"]);
        assert_eq!(providers[0].scopes, ["read:user", "read:org"]);
        let gitlab = oauth2(1);
        assert_eq!(gitlab.userinfo_url, "https://git.acme.example/api/v4/user");
        assert_eq!(gitlab.namespace, "oauth2:https://git.acme.example");
        assert_eq!(providers[1].scopes, ["read_user"]);
        let forge = oauth2(2);
        assert_eq!(forge.namespace, "forge");
        assert!(!forge.pkce);
        assert_eq!(forge.token_auth, TokenAuth::Post);
        assert_eq!(forge.id_field.to_string(), "data.uid");
        assert_eq!(forge.name_field, None);
        assert_eq!(providers[2].required_claims["active"], ["true"]);
    }

    #[test]
    fn oauth2_mistakes_are_refused() {
        let base = ProviderConfig {
            id: "p".to_owned(),
            client_id: "c".to_owned(),
            client_secret: Some("s".to_owned()),
            ..ProviderConfig::default()
        };
        let generic = ProviderConfig {
            kind: Some(ProviderKind::OAuth2),
            authorization_url: Some("https://forge.example/authorize".to_owned()),
            token_url: Some("https://forge.example/token".to_owned()),
            userinfo_url: Some("https://forge.example/me".to_owned()),
            id_field: Some("id".to_owned()),
            ..base.clone()
        };
        for wrong in [
            // No stable id field.
            ProviderConfig {
                id_field: None,
                ..generic.clone()
            },
            ProviderConfig {
                id_field: Some("a..b".to_owned()),
                ..generic.clone()
            },
            ProviderConfig {
                userinfo_url: Some("http://forge.example/me".to_owned()),
                ..generic.clone()
            },
            ProviderConfig {
                allowed_domains: Some(vec!["acme.example".to_owned()]),
                ..generic.clone()
            },
            ProviderConfig {
                base_url: Some("https://forge.example".to_owned()),
                ..generic.clone()
            },
            ProviderConfig {
                checks: Some(vec![CheckConfig {
                    url: "https://forge.example/orgs".to_owned(),
                    field: "login".to_owned(),
                    values: Vec::new(),
                }]),
                ..generic.clone()
            },
            ProviderConfig {
                kind: Some(ProviderKind::Oidc),
                preset: Some(Preset::GitHub),
                ..base.clone()
            },
            ProviderConfig {
                preset: Some(Preset::Discord),
                base_url: Some("https://discord.example".to_owned()),
                ..base.clone()
            },
            // OAuth 2.0 keys on an OpenID provider.
            ProviderConfig {
                issuer: Some("https://idp.acme.example".to_owned()),
                userinfo_url: Some("https://idp.acme.example/me".to_owned()),
                ..base.clone()
            },
        ] {
            let error = resolve_provider(&wrong).unwrap_err();
            assert!(
                matches!(&error, ConfigError::Provider { id, .. } if id == "p"),
                "{wrong:?}: {error}"
            );
        }
        resolve_provider(&generic).unwrap();
    }

    #[test]
    fn retention_is_forever_unless_long_enough() {
        let resolve = |audit_days, history_days| {
            RetentionConfig {
                audit_days,
                history_days,
            }
            .resolve()
        };
        assert_eq!(resolve(None, Some(0)).unwrap(), crate::Retention::default());
        assert_eq!(
            resolve(Some(30), Some(365)).unwrap(),
            crate::Retention {
                audit: Some(Duration::from_hours(30 * 24)),
                history: Some(Duration::from_hours(365 * 24)),
            }
        );
        assert!(matches!(
            resolve(Some(29), None),
            Err(ConfigError::RetentionShort("audit_days"))
        ));
        assert!(matches!(
            resolve(None, Some(1)),
            Err(ConfigError::RetentionShort("history_days"))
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
