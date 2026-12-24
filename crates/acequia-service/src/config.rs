//! Configuration: a TOML file in the configuration directory, overridden by
//! `ACEQUIA_SERVICE_*` environment variables, overridden by command-line
//! flags (merged by confex in that order; sections merge key by key).
//!
//! Default directories come from istmo's platform paths for the app id
//! `acequia-service`. The systemd unit points `XDG_CONFIG_HOME`,
//! `XDG_STATE_HOME` and `XDG_CACHE_HOME` at `/etc/acequia-service`,
//! `/var/lib/acequia-service` and `/var/cache/acequia-service`.
//!
//! ```toml
//! log = "info"
//! state_dir = "/var/lib/acequia-service"
//! cache_dir = "/var/cache/acequia-service"
//! # Name asked for at registration when `login` names none.
//! device_name = "laptop"
//!
//! # Default coordinator for `login`; both keys or neither.
//! [coordinator]
//! address = "203.0.113.7:7447"
//! key = "<64 hex digits from `acequia-coordinator coordinator-key`>"
//!
//! [tunnel]
//! name = "acequia%d"
//! queues = 1
//! mtu = 1280
//! offload = true
//! # Root qdisc of the interface (Linux): "noqueue" lets GSO super-packets
//! # reach the tunnel whole; "system" keeps `net.core.default_qdisc`.
//! qdisc = "noqueue"
//!
//! [dns]
//! # Configure the system resolver (also needs the `accept_dns` preference).
//! system = true
//! # Send every lookup to the stub: always (true) or never (false, and then
//! # the network's DNS rules only see mesh names). Unset: while the network
//! # blocks names on this device.
//! default_route = true
//! # Who configures the system resolver: "auto" (detected), or one of
//! # "systemd-resolved", "network-manager", "openresolv",
//! # "debian-resolvconf", "resolv-conf" (Linux), "macos", "nrpt" (Windows).
//! backend = "auto"
//! # Download pinned blocklists from non-public addresses too (loopback,
//! # LAN, link-local, the mesh); by default only public ones are contacted.
//! blocklists_from_private = false
//!
//! [peers]
//! # Peers this node accepts in its netmap ahead of time; a node that may
//! # reach more looks each one up when it needs it. Default 20000 on desktop
//! # and servers, 2900 on Android and iOS.
//! outbound_budget = 20000
//!
//! [dataplane]
//! # UDP port of the encrypted data plane; 0 picks a free one.
//! port = 0
//! # Public address of that port when this host does not have it: published
//! # by a container engine or forwarded by a router. Needs `port`.
//! # public_endpoint = "203.0.113.7:7449"
//! # Small receive buffers (about 0.1 MiB, no UDP GRO) for memory-limited
//! # hosts, at some CPU cost under load.
//! compact_buffers = false
//! # Threads decrypting large receive batches (default: one per core, up
//! # to 4).
//! decrypt_threads = 4
//! # Seconds between keepalives of idle sessions (they keep NAT mappings
//! # open); a peer silent for three of them is dropped and dialed again.
//! keepalive_secs = 10
//!
//! [exit]
//! # Forward the internet traffic of the devices the coordinator lists as
//! # this node's exit users (they also need an approved advertisement:
//! # `acequia exit advertise`). Turns on IP forwarding and source NAT.
//! # Linux and macOS only: Windows has no guard keeping forwarded traffic
//! # to the tunnel, so the service refuses to start with it.
//! enabled = false
//! # Non-public destinations exit users may still reach through this node,
//! # such as its LAN; by default only public addresses are forwarded.
//! allowed_private = []
//! # Connections each exit user may hold through this node at once.
//! max_flows_per_user = 4096
//! # Where exit users' DNS queries go; default: this node's own resolvers.
//! dns_upstreams = []
//! # When the exit node this device uses goes away: false sends internet
//! # traffic directly until it is back, true blocks it.
//! kill_switch = false
//! # Linux, while this device's internet traffic goes through an exit node
//! # (or the kill switch holds it): switch strict IPv4 reverse path
//! # filtering (rp_filter = 1) on the physical interface to loose (2), which
//! # the replies to the tunnel's own sockets need, and put the previous
//! # values back afterwards. Off: the service only warns.
//! loosen_rp_filter = false
//!
//! [update]
//! # Read the release manifest about once a day and tell about newer
//! # versions.
//! check = true
//! # Where it is; its signature is at the same address plus ".sig". The
//! # keys it is checked against are part of the build.
//! manifest_url = "https://github.com/SergioRibera/acequia/releases/latest/download/latest.json"
//! # Install new versions with the system's package manager, restarting the
//! # service. Needs a build with a release key and an installation from the
//! # release's packages.
//! automatic = false
//! # Hours between seeing a version and installing it by itself; a version
//! # the organization's rules require is installed at once.
//! delay_hours = 24
//! # Download from private addresses and over plain http too, for a mirror
//! # inside the network.
//! from_private = false
//! ```
//!
//! Environment variables use `__` for nesting:
//! `ACEQUIA_SERVICE_TUNNEL__MTU`, `ACEQUIA_SERVICE_LOG`.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use acequia_core::{CoordinatorKey, DeviceName, DnsNameError};
use acequia_dns::Destinations;
use acequia_ipc::CoordinatorTarget;
use acequia_tunnel::update::UpdateConfig;
use confex::{
    CliSource, ConfigLoader, ConfigSchema, ConfigValue, EnvSource, FileSource, LoadError,
    TomlFormat,
};
use istmo_vpn::desktop::{QueueDiscipline, SocketBypassConfig, TunConfig};
use serde::{Deserialize, Serialize};

use crate::dataplane::ZudpSettings;
use crate::dns::DnsBackendChoice;
use crate::exit::{DEFAULT_MAX_FLOWS_PER_USER, DestinationPolicy, ForwardPolicy, IpPrefix};
use crate::netconf::DEFAULT_MTU;

/// App id for istmo's paths: the directory name under each base directory.
pub const APP_ID: &str = env!("CARGO_PKG_NAME");
/// Prefix of the environment overrides.
pub const ENV_PREFIX: &str = "ACEQUIA_SERVICE";
/// Name of the configuration file in the configuration directory.
pub const CONFIG_FILE: &str = "config.toml";

/// Smallest tunnel MTU: the IPv6 minimum.
const MIN_MTU: u32 = 1280;
/// Largest tunnel MTU the engine handles in one frame.
const MAX_MTU: u32 = 65_535;
/// Most TUN queues.
const MAX_QUEUES: u32 = 64;
/// `IFNAMSIZ` minus the terminating NUL.
const MAX_INTERFACE_NAME: usize = 15;

/// Configuration as written in the file and environment. Every field is
/// optional; [`Config::resolve`] fills the defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ConfigSchema)]
#[config(app_name = "acequia-service", version = 1)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// `tracing` filter directives.
    pub log: Option<String>,
    /// Directory of the device key, identity, preferences and netmap.
    pub state_dir: Option<PathBuf>,
    /// Directory of downloaded blocklists.
    pub cache_dir: Option<PathBuf>,
    /// Device name asked for at registration when the login names none.
    pub device_name: Option<String>,
    /// Default coordinator for logins.
    #[config(merge = "deep")]
    pub coordinator: CoordinatorConfig,
    /// The tunnel interface.
    #[config(merge = "deep")]
    pub tunnel: TunnelConfig,
    /// DNS.
    #[config(merge = "deep")]
    pub dns: DnsConfig,
    /// The IPC endpoint.
    #[config(merge = "deep")]
    pub ipc: IpcConfig,
    /// Peers ahead of time and on demand.
    #[config(merge = "deep")]
    pub peers: PeersConfig,
    /// The encrypted data plane.
    #[config(merge = "deep")]
    pub dataplane: DataPlaneConfig,
    /// Exit nodes: serving as one, and using one.
    #[config(merge = "deep")]
    pub exit: ExitConfig,
    /// Updates of acequia itself.
    #[config(merge = "deep")]
    pub update: UpdateSection,
}

/// `[update]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdateSection {
    /// Look for newer versions about once a day. Default: true.
    pub check: Option<bool>,
    /// The release manifest. Default: the build's.
    pub manifest_url: Option<String>,
    /// Install them without being asked. Default: false.
    pub automatic: Option<bool>,
    /// Hours between seeing a version and installing it by itself, 0 to
    /// 720. Default: 24.
    pub delay_hours: Option<u32>,
    /// Download from private addresses and over plain http too. Default:
    /// false.
    pub from_private: Option<bool>,
}

/// `[exit]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExitConfig {
    /// Forward exit users' internet traffic. Default: false.
    pub enabled: Option<bool>,
    /// Non-public prefixes exit users may reach (`"192.168.1.0/24"`).
    pub allowed_private: Option<Vec<String>>,
    /// Connections per exit user, 1 to 1 000 000. Default: 4096.
    pub max_flows_per_user: Option<u32>,
    /// Resolvers for exit users' DNS queries. Default: this node's.
    pub dns_upstreams: Option<Vec<SocketAddr>>,
    /// Block internet traffic while the exit node in use is gone.
    /// Default: false (send it directly).
    pub kill_switch: Option<bool>,
    /// Linux: loosen strict reverse path filtering while the tunnel's own
    /// sockets bypass a tunnel holding the default route. Default: false.
    pub loosen_rp_filter: Option<bool>,
}

/// `[dataplane]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DataPlaneConfig {
    /// UDP port; 0 (default) picks a free one.
    pub port: Option<u16>,
    /// Public address of that port, when it is published by a container
    /// engine or forwarded by a router. Default: none.
    pub public_endpoint: Option<SocketAddr>,
    /// Small receive buffers for memory-limited hosts. Default: false.
    pub compact_buffers: Option<bool>,
    /// Threads decrypting large receive batches, 1 to 64. Default: one per
    /// core, up to 4.
    pub decrypt_threads: Option<u32>,
    /// Seconds between keepalives of idle sessions, 1 to 600; a peer
    /// silent for three of them is dropped. Default: 10.
    pub keepalive_secs: Option<u32>,
}

/// `[peers]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PeersConfig {
    /// Outbound peers accepted in the netmap; above it the node looks peers
    /// up on demand. Default: the platform's
    /// ([`acequia_session::default_outbound_budget`]).
    pub outbound_budget: Option<u32>,
}

/// `[coordinator]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CoordinatorConfig {
    /// UDP address of the coordinator.
    pub address: Option<SocketAddr>,
    /// Its transport key (64 hex digits).
    pub key: Option<String>,
}

/// `[tunnel]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TunnelConfig {
    /// Interface name; `%d` lets the kernel number it. Default `acequia%d`.
    pub name: Option<String>,
    /// TUN queues. Default 1.
    pub queues: Option<u32>,
    /// MTU. Default 1280.
    pub mtu: Option<u32>,
    /// Checksum and segmentation offloads. Default on.
    pub offload: Option<bool>,
    /// Root qdisc of the interface (Linux). Default `noqueue`.
    pub qdisc: Option<QdiscChoice>,
}

/// Root qdisc of the tunnel interface (`[tunnel] qdisc`). Only Linux has
/// one; macOS and Windows ignore it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QdiscChoice {
    /// `noqueue` (the default): packets go straight to the device and GSO
    /// super-packets arrive whole. Qdiscs such as `cake` split them, which
    /// costs most of the bulk throughput.
    #[default]
    Noqueue,
    /// Whatever the system attaches (`net.core.default_qdisc`), for hosts
    /// that shape the tunnel's traffic themselves.
    System,
}

impl From<&TunnelSettings> for TunConfig {
    fn from(settings: &TunnelSettings) -> Self {
        Self::default()
            .name(settings.name.clone())
            .mtu(settings.mtu)
            .queues(settings.queues)
            .offload(settings.offload)
            .queue_discipline(settings.qdisc.into())
    }
}

impl From<QdiscChoice> for QueueDiscipline {
    fn from(choice: QdiscChoice) -> Self {
        match choice {
            QdiscChoice::Noqueue => Self::NoQueue,
            QdiscChoice::System => Self::System,
        }
    }
}

/// `[dns]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    /// Configure the system resolver. Default on.
    pub system: Option<bool>,
    /// Send every name to the stub. Default: while the network blocks
    /// names on this device.
    pub default_route: Option<bool>,
    /// System resolver backend. Default: detected.
    pub backend: Option<DnsBackendChoice>,
    /// Download blocklists from non-public addresses too. Default off.
    pub blocklists_from_private: Option<bool>,
}

/// `[ipc]` section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IpcConfig {
    /// Directory of the endpoint's socket instead of istmo's default
    /// (`/run/istmo` on Linux). Unix only.
    pub directory: Option<PathBuf>,
}

/// Overrides from the command line; `None` leaves the lower layers alone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Overrides {
    /// `--state-dir`.
    pub state_dir: Option<PathBuf>,
    /// `--log`.
    pub log: Option<String>,
    /// `--tun-name`.
    pub tun_name: Option<String>,
}

impl From<Overrides> for CliSource {
    fn from(overrides: Overrides) -> Self {
        let text = |value: String| ConfigValue::String(value);
        let mut pairs = Vec::new();
        if let Some(dir) = overrides.state_dir {
            pairs.push((
                "state_dir".to_owned(),
                text(dir.to_string_lossy().into_owned()),
            ));
        }
        if let Some(log) = overrides.log {
            pairs.push(("log".to_owned(), text(log)));
        }
        if let Some(name) = overrides.tun_name {
            pairs.push((
                "tunnel".to_owned(),
                ConfigValue::Table(BTreeMap::from([("name".to_owned(), text(name))])),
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
    /// `device_name` is not a DNS label.
    #[error("invalid device_name")]
    DeviceName(#[source] DnsNameError),
    /// Only one of `coordinator.address` and `coordinator.key` is set.
    #[error("coordinator.address and coordinator.key go together")]
    CoordinatorIncomplete,
    /// `coordinator.key` is not 64 hex digits.
    #[error("coordinator.key is not a coordinator key (64 hex digits)")]
    CoordinatorKey,
    /// A setting this platform cannot honour safely.
    #[error("{key} is not supported on this platform: {reason}")]
    Unsupported {
        /// The key.
        key: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// A value is out of range.
    #[error("{key} must be {expected}")]
    OutOfRange {
        /// The key.
        key: &'static str,
        /// What is accepted.
        expected: &'static str,
    },
}

/// Platform directories, from istmo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    /// Configuration directory.
    pub config_dir: PathBuf,
    /// State directory.
    pub state_dir: PathBuf,
    /// Cache directory.
    pub cache_dir: PathBuf,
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
            cache_dir: istmo_core::path::cache_dir().to_owned(),
        }
    }

    /// Default configuration file.
    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join(CONFIG_FILE)
    }
}

/// The tunnel interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelSettings {
    /// Interface name (`%d` numbered by the kernel).
    pub name: String,
    /// Queues.
    pub queues: NonZeroUsize,
    /// MTU.
    pub mtu: u32,
    /// Offloads.
    pub offload: bool,
    /// Root qdisc.
    pub qdisc: QdiscChoice,
}

/// DNS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DnsSettings {
    /// Configure the system resolver.
    pub system: bool,
    /// Send every name to the stub; `None` while the network blocks names
    /// on this device.
    pub default_route: Option<bool>,
    /// System resolver backend.
    pub backend: DnsBackendChoice,
    /// Addresses blocklists may be downloaded from.
    pub blocklist_destinations: Destinations,
}

/// Exit nodes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitSettings {
    /// Forward exit users' internet traffic.
    pub enabled: bool,
    /// What is forwarded for them.
    pub forward: ForwardPolicy,
    /// Resolvers for their DNS queries; empty: this node's.
    pub dns_upstreams: Vec<SocketAddr>,
    /// Block internet traffic while the exit node in use is gone.
    pub kill_switch: bool,
    /// Loosen strict reverse path filtering (Linux) while the tunnel's own
    /// sockets bypass a tunnel holding the default route.
    pub loosen_rp_filter: bool,
}

impl ExitSettings {
    /// How the tunnel's own sockets bypass a tunnel holding the default
    /// route: istmo's defaults, loosening strict reverse path filtering
    /// only when configured.
    #[must_use]
    pub fn socket_bypass(&self) -> SocketBypassConfig {
        SocketBypassConfig::default().loosen_rp_filter(self.loosen_rp_filter)
    }
}

/// Timings of the control session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionTuning {
    /// Interval between keepalive probes.
    pub keepalive: Duration,
    /// Silence after which the session reconnects.
    pub timeout: Duration,
    /// First reconnection delay.
    pub backoff_initial: Duration,
    /// Longest reconnection delay.
    pub backoff_max: Duration,
}

impl Default for SessionTuning {
    fn default() -> Self {
        Self {
            keepalive: Duration::from_secs(15),
            timeout: Duration::from_secs(45),
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
        }
    }
}

/// Configuration with every default applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `tracing` filter.
    pub log: String,
    /// State directory.
    pub state_dir: PathBuf,
    /// Cache directory.
    pub cache_dir: PathBuf,
    /// Default device name.
    pub device_name: Option<DeviceName>,
    /// Default coordinator.
    pub coordinator: Option<CoordinatorTarget>,
    /// The tunnel interface.
    pub tunnel: TunnelSettings,
    /// DNS.
    pub dns: DnsSettings,
    /// Directory of the IPC endpoint; `None`: istmo's default.
    pub ipc_directory: Option<PathBuf>,
    /// Control session timings (not configurable from the file).
    pub session: SessionTuning,
    /// Outbound peers accepted in the netmap ahead of time.
    pub outbound_budget: u32,
    /// The encrypted data plane.
    pub dataplane: ZudpSettings,
    /// Exit nodes.
    pub exit: ExitSettings,
    /// Updates of acequia itself.
    pub update: UpdateConfig,
}

impl Config {
    /// Loads `file` (optional unless `explicit`), the environment and
    /// `overrides`, in increasing priority.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when an explicit file is missing or a layer is
    /// invalid.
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

    /// Applies defaults relative to `paths` and validates every value.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] when a value is invalid or out of range.
    pub fn resolve(self, paths: &Paths) -> Result<Settings, ConfigError> {
        let device_name = self
            .device_name
            .map(|name| DeviceName::try_from(name).map_err(ConfigError::DeviceName))
            .transpose()?;
        let coordinator = match (self.coordinator.address, self.coordinator.key) {
            (None, None) => None,
            (Some(address), Some(key)) => Some(CoordinatorTarget {
                address,
                key: key
                    .trim()
                    .parse::<CoordinatorKey>()
                    .map_err(|_| ConfigError::CoordinatorKey)?,
            }),
            _ => return Err(ConfigError::CoordinatorIncomplete),
        };
        let name = self.tunnel.name.unwrap_or_else(|| "acequia%d".to_owned());
        let name_ok = (1..=MAX_INTERFACE_NAME).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'/' && b != b':');
        if !name_ok {
            return Err(ConfigError::OutOfRange {
                key: "tunnel.name",
                expected: "1-15 printable ASCII characters without `/` or `:`",
            });
        }
        let queues = self.tunnel.queues.unwrap_or(1);
        let queues = (1..=MAX_QUEUES)
            .contains(&queues)
            .then(|| usize::try_from(queues).ok().and_then(NonZeroUsize::new))
            .flatten()
            .ok_or(ConfigError::OutOfRange {
                key: "tunnel.queues",
                expected: "between 1 and 64",
            })?;
        let mtu = self.tunnel.mtu.unwrap_or(DEFAULT_MTU);
        if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
            return Err(ConfigError::OutOfRange {
                key: "tunnel.mtu",
                expected: "between 1280 and 65535",
            });
        }
        let dataplane = self.dataplane.resolve()?;
        let exit = self.exit.resolve()?;
        let state_dir = self.state_dir.unwrap_or_else(|| paths.state_dir.clone());
        let update = self.update.resolve(state_dir.clone())?;
        Ok(Settings {
            log: self.log.unwrap_or_else(|| "info".to_owned()),
            state_dir,
            cache_dir: self.cache_dir.unwrap_or_else(|| paths.cache_dir.clone()),
            device_name,
            coordinator,
            tunnel: TunnelSettings {
                name,
                queues,
                mtu,
                offload: self.tunnel.offload.unwrap_or(true),
                qdisc: self.tunnel.qdisc.unwrap_or_default(),
            },
            dns: DnsSettings {
                system: self.dns.system.unwrap_or(true),
                default_route: self.dns.default_route,
                backend: self.dns.backend.unwrap_or_default(),
                blocklist_destinations: if self.dns.blocklists_from_private == Some(true) {
                    Destinations::Any
                } else {
                    Destinations::Public
                },
            },
            ipc_directory: self.ipc.directory,
            session: SessionTuning::default(),
            outbound_budget: self
                .peers
                .outbound_budget
                .unwrap_or_else(acequia_session::default_outbound_budget),
            dataplane,
            exit,
            update,
        })
    }
}

impl UpdateSection {
    fn resolve(self, state_dir: PathBuf) -> Result<UpdateConfig, ConfigError> {
        let defaults = UpdateConfig::new(state_dir);
        let from_private = self.from_private.unwrap_or(false);
        let manifest_url = self.manifest_url.unwrap_or(defaults.manifest_url);
        if !(manifest_url.starts_with("https://")
            || from_private && manifest_url.starts_with("http://"))
        {
            return Err(ConfigError::OutOfRange {
                key: "update.manifest_url",
                expected: "an https:// address (http:// only with update.from_private)",
            });
        }
        let delay_hours = self.delay_hours.unwrap_or(24);
        if delay_hours > 720 {
            return Err(ConfigError::OutOfRange {
                key: "update.delay_hours",
                expected: "between 0 and 720",
            });
        }
        Ok(UpdateConfig {
            // A build updated by a store never looks, whatever is asked.
            check: defaults.check && self.check.unwrap_or(true),
            manifest_url,
            automatic: self.automatic.unwrap_or(false),
            delay: Duration::from_secs(u64::from(delay_hours) * 60 * 60),
            from_private,
            ..defaults
        })
    }
}

impl DataPlaneConfig {
    fn resolve(self) -> Result<ZudpSettings, ConfigError> {
        let decrypt_threads = self
            .decrypt_threads
            .map(|threads| {
                (1..=64)
                    .contains(&threads)
                    .then(|| usize::try_from(threads).ok().and_then(NonZeroUsize::new))
                    .flatten()
                    .ok_or(ConfigError::OutOfRange {
                        key: "dataplane.decrypt_threads",
                        expected: "between 1 and 64",
                    })
            })
            .transpose()?;
        let port = self.port.unwrap_or(0);
        if let Some(public) = self.public_endpoint {
            // Nothing can be published towards a port picked at each start.
            if port == 0 || public.port() == 0 || public.ip().is_unspecified() {
                return Err(ConfigError::OutOfRange {
                    key: "dataplane.public_endpoint",
                    expected: "an address and port, with dataplane.port set",
                });
            }
        }
        let defaults = ZudpSettings::default();
        let keepalive = match self.keepalive_secs {
            None => defaults.keepalive,
            Some(secs @ 1..=600) => Duration::from_secs(u64::from(secs)),
            Some(_) => {
                return Err(ConfigError::OutOfRange {
                    key: "dataplane.keepalive_secs",
                    expected: "between 1 and 600",
                });
            }
        };
        Ok(ZudpSettings {
            port,
            public_endpoint: self.public_endpoint,
            compact: self.compact_buffers.unwrap_or(false),
            decrypt_threads,
            keepalive,
            ..defaults
        })
    }
}

/// Whether this platform keeps forwarded exit traffic confined to the
/// tunnel: istmo's `Forwarding` installs a host guard (nftables, pf) on
/// Linux and macOS; on Windows it only turns on routing, which would
/// forward between every interface of the host.
const EXIT_FORWARDING_GUARDED: bool = !cfg!(windows);

impl ExitConfig {
    fn resolve(self) -> Result<ExitSettings, ConfigError> {
        self.resolve_on(EXIT_FORWARDING_GUARDED)
    }

    fn resolve_on(self, forwarding_guarded: bool) -> Result<ExitSettings, ConfigError> {
        if self.enabled == Some(true) && !forwarding_guarded {
            return Err(ConfigError::Unsupported {
                key: "exit.enabled",
                reason: "serving as an exit node needs a forwarding guard this platform lacks",
            });
        }
        let allowed = self
            .allowed_private
            .unwrap_or_default()
            .iter()
            .map(|text| text.parse::<IpPrefix>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ConfigError::OutOfRange {
                key: "exit.allowed_private",
                expected: "a list of prefixes such as \"192.168.1.0/24\"",
            })?;
        let max_flows = match self.max_flows_per_user {
            None => DEFAULT_MAX_FLOWS_PER_USER,
            Some(max @ 1..=1_000_000) => usize::try_from(max).unwrap_or(usize::MAX),
            Some(_) => {
                return Err(ConfigError::OutOfRange {
                    key: "exit.max_flows_per_user",
                    expected: "between 1 and 1000000",
                });
            }
        };
        Ok(ExitSettings {
            enabled: self.enabled.unwrap_or(false),
            forward: ForwardPolicy {
                destinations: DestinationPolicy::allowing(allowed),
                max_flows_per_user: max_flows,
            },
            dns_upstreams: self.dns_upstreams.unwrap_or_default(),
            kill_switch: self.kill_switch.unwrap_or(false),
            loosen_rp_filter: self.loosen_rp_filter.unwrap_or(false),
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
            cache_dir: root.join("cache"),
        }
    }

    #[test]
    fn exit_nodes_need_a_forwarding_guard() {
        let enabled = ExitConfig {
            enabled: Some(true),
            ..ExitConfig::default()
        };
        assert!(matches!(
            enabled.clone().resolve_on(false),
            Err(ConfigError::Unsupported {
                key: "exit.enabled",
                ..
            })
        ));
        assert!(enabled.resolve_on(true).unwrap().enabled);
        assert!(!ExitConfig::default().resolve_on(false).unwrap().enabled);
    }

    #[test]
    fn a_public_endpoint_needs_a_fixed_port() {
        let with = |port, public: &str| {
            DataPlaneConfig {
                port,
                public_endpoint: Some(public.parse().unwrap()),
                ..DataPlaneConfig::default()
            }
            .resolve()
        };
        let settings = with(Some(7449), "203.0.113.7:7449").unwrap();
        assert_eq!(settings.port, 7449);
        assert_eq!(
            settings.public_endpoint,
            Some("203.0.113.7:7449".parse().unwrap())
        );
        for (port, public) in [
            (None, "203.0.113.7:7449"),
            (Some(0), "203.0.113.7:7449"),
            (Some(7449), "203.0.113.7:0"),
            (Some(7449), "0.0.0.0:7449"),
        ] {
            assert!(matches!(
                with(port, public),
                Err(ConfigError::OutOfRange {
                    key: "dataplane.public_endpoint",
                    ..
                })
            ));
        }
    }

    #[test]
    fn reverse_path_filtering_is_loosened_only_when_asked() {
        let default = ExitConfig::default().resolve_on(true).unwrap();
        assert!(!default.loosen_rp_filter);
        assert_eq!(default.socket_bypass(), SocketBypassConfig::default());
        assert!(!default.socket_bypass().loosens_rp_filter());

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(CONFIG_FILE);
        std::fs::write(&file, "[exit]\nloosen_rp_filter = true\n").unwrap();
        let settings = Config::load(&file, true, Overrides::default())
            .unwrap()
            .resolve(&paths(dir.path()))
            .unwrap();
        assert!(settings.exit.loosen_rp_filter);
        assert_eq!(
            settings.exit.socket_bypass(),
            SocketBypassConfig::default().loosen_rp_filter(true)
        );
    }

    #[test]
    fn updates_are_told_and_not_installed_by_default() {
        let root = Path::new("/srv");
        let update = Config::default().resolve(&paths(root)).unwrap().update;
        assert!(update.check);
        assert!(!update.automatic);
        assert!(!update.from_private);
        assert_eq!(update.delay, Duration::from_hours(24));
        assert_eq!(update.state_dir, root.join("lib"));

        let with = |section: UpdateSection| section.resolve(root.to_owned());
        let plain = UpdateSection {
            manifest_url: Some("http://192.0.2.1/latest.json".to_owned()),
            ..UpdateSection::default()
        };
        assert!(matches!(
            with(plain.clone()),
            Err(ConfigError::OutOfRange {
                key: "update.manifest_url",
                ..
            })
        ));
        assert!(
            with(UpdateSection {
                from_private: Some(true),
                ..plain
            })
            .is_ok()
        );
        assert!(matches!(
            with(UpdateSection {
                delay_hours: Some(721),
                ..UpdateSection::default()
            }),
            Err(ConfigError::OutOfRange {
                key: "update.delay_hours",
                ..
            })
        ));
    }

    #[test]
    fn defaults_live_in_the_platform_directories() {
        let root = Path::new("/srv");
        let settings = Config::default().resolve(&paths(root)).unwrap();
        assert_eq!(settings.state_dir, root.join("lib"));
        assert_eq!(settings.cache_dir, root.join("cache"));
        assert_eq!(settings.log, "info");
        assert_eq!(settings.coordinator, None);
        assert_eq!(settings.device_name, None);
        assert_eq!(settings.tunnel.name, "acequia%d");
        assert_eq!(settings.tunnel.queues.get(), 1);
        assert_eq!(settings.tunnel.mtu, DEFAULT_MTU);
        assert!(settings.tunnel.offload);
        assert_eq!(settings.tunnel.qdisc, QdiscChoice::Noqueue);
        assert!(settings.dns.system);
        assert_eq!(settings.dns.default_route, None);
        assert_eq!(settings.dns.backend, DnsBackendChoice::Auto);
        assert_eq!(settings.dns.blocklist_destinations, Destinations::Public);
        assert_eq!(settings.ipc_directory, None);
        assert_eq!(
            settings.outbound_budget,
            acequia_session::default_outbound_budget()
        );
    }

    #[test]
    fn file_then_cli_layers_merge_key_by_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(CONFIG_FILE);
        let key = "ab".repeat(32);
        std::fs::write(
            &file,
            format!(
                "log = \"debug\"\ndevice_name = \"Laptop\"\n\
                 [coordinator]\naddress = \"192.0.2.1:7447\"\nkey = \"{key}\"\n\
                 [tunnel]\nname = \"aq0\"\nmtu = 1400\nqueues = 2\nqdisc = \"system\"\n\
                 [dns]\ndefault_route = true\nbackend = \"resolv-conf\"\nblocklists_from_private = true\n\
                 [peers]\noutbound_budget = 0\n"
            ),
        )
        .unwrap();
        let overrides = Overrides {
            log: Some("warn".to_owned()),
            tun_name: Some("aq9".to_owned()),
            ..Overrides::default()
        };
        let settings = Config::load(&file, true, overrides)
            .unwrap()
            .resolve(&paths(dir.path()))
            .unwrap();
        assert_eq!(settings.log, "warn");
        assert_eq!(settings.device_name.unwrap().as_str(), "laptop");
        let coordinator = settings.coordinator.unwrap();
        assert_eq!(
            coordinator.address,
            "192.0.2.1:7447".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(coordinator.key.to_string(), key);
        // The flag replaced the name and kept the file's other tunnel keys.
        assert_eq!(settings.tunnel.name, "aq9");
        assert_eq!(settings.tunnel.mtu, 1400);
        assert_eq!(settings.tunnel.queues.get(), 2);
        assert_eq!(settings.tunnel.qdisc, QdiscChoice::System);
        assert_eq!(settings.dns.default_route, Some(true));
        assert!(settings.dns.system);
        assert_eq!(settings.dns.backend, DnsBackendChoice::ResolvConf);
        assert_eq!(settings.dns.blocklist_destinations, Destinations::Any);
        assert_eq!(settings.outbound_budget, 0);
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
        std::fs::write(&file, "[tunnel]\nmut = 1400\n").unwrap();
        assert!(matches!(
            Config::load(&file, true, Overrides::default()),
            Err(ConfigError::Load { .. })
        ));
    }

    #[test]
    fn invalid_values_are_rejected() {
        let root = Path::new("/x");
        let resolve = |config: Config| config.resolve(&paths(root));
        let half = Config {
            coordinator: CoordinatorConfig {
                address: Some("192.0.2.1:7447".parse().unwrap()),
                key: None,
            },
            ..Config::default()
        };
        assert!(matches!(
            resolve(half),
            Err(ConfigError::CoordinatorIncomplete)
        ));
        let bad_key = Config {
            coordinator: CoordinatorConfig {
                address: Some("192.0.2.1:7447".parse().unwrap()),
                key: Some("zz".to_owned()),
            },
            ..Config::default()
        };
        assert!(matches!(resolve(bad_key), Err(ConfigError::CoordinatorKey)));
        for tunnel in [
            TunnelConfig {
                mtu: Some(1279),
                ..TunnelConfig::default()
            },
            TunnelConfig {
                queues: Some(0),
                ..TunnelConfig::default()
            },
            TunnelConfig {
                queues: Some(65),
                ..TunnelConfig::default()
            },
            TunnelConfig {
                name: Some("a-very-long-interface".to_owned()),
                ..TunnelConfig::default()
            },
            TunnelConfig {
                name: Some("../x".to_owned()),
                ..TunnelConfig::default()
            },
        ] {
            let config = Config {
                tunnel: tunnel.clone(),
                ..Config::default()
            };
            assert!(
                matches!(resolve(config), Err(ConfigError::OutOfRange { .. })),
                "{tunnel:?}"
            );
        }
        let name = Config {
            device_name: Some("not a label".to_owned()),
            ..Config::default()
        };
        assert!(matches!(resolve(name), Err(ConfigError::DeviceName(_))));
    }
}
