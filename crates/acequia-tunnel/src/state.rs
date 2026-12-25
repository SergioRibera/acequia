//! What a node keeps across restarts, in its state directory (`0700`,
//! every file `0600`): the desktop service's, or the mobile tunnel's.
//!
//! - `device.key`: the device's X25519 static key, its identity
//!   ([`DeviceKeyFile`]). Never leaves this directory.
//! - `next-device-key`: the key the device is moving to, stored before the
//!   coordinator hears of it and until it accepts the device with it.
//! - `previous-device-key`: the key before `device.key`, for a coordinator
//!   restored to before the device replaced it ([`DeviceKeys`]).
//! - `identity`: who the device is once registered ([`Identity`]): device
//!   id, organization key and domain, coordinator address and pinned
//!   transport key, device name.
//! - `prefs`: what the user chose, in the shape the host defines
//!   ([`StateDir::prefs`]): up or down, DNS, exit node, operator account.
//! - `netmap`: the last netmap, without peer endpoints (session state that
//!   is never persisted), so a restart brings the tunnel up at once and the
//!   coordinator answers with a delta.
//! - `on-demand`: the on-demand pairs held with that netmap, also without
//!   endpoints, so a restart re-declares them and the coordinator
//!   revalidates them.
//! - `coordinators`: the organization's coordinators as the session last
//!   knew them (those an invite or open link named, then the lists
//!   coordinators send), so a restart can reach another replica when the
//!   one in `identity` is down.
//! - `next-coordinator-key`: the transport key the organization's
//!   coordinators announced they are rotating to, accepted next to the one
//!   in `identity` until a coordinator authenticates with it (then it
//!   replaces that one and the file goes).
//! - `dns-history`: the names the DNS filter blocked while this network was
//!   active, and whether to record them ([`DnsHistoryFile`]). Per network,
//!   since each organization pins its own lists; never sent anywhere.
//!
//! `identity`, `prefs`, `netmap`, `on-demand`, `coordinators`,
//! `next-coordinator-key` and `dns-history` are a
//! magic line followed by postcard, written to a temporary file and
//! renamed into place.
//!
//! A node keeps several networks ([`networks`]): the state directory holds
//! what the device shares across them (its `prefs`, the host's) and
//! `networks/`, whose every network directory is a [`StateDir`] of its own
//! with the files above.

mod keyfile;
pub mod networks;

use std::fs;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use acequia_core::control::analytics::{AnalyticsPolicy, HourReport};
use acequia_core::control::{CoordinatorList, NextCoordinatorKey, OnDemandPeer};
use acequia_core::format::newer_version;
use acequia_core::{
    CoordinatorEndpoint, CoordinatorKey, DeviceId, DeviceName, DevicePublicKey, Netmap, OrgDomain,
    OrgPublicKey, StaticKeypair,
};
use acequia_ipc::dns_history::DnsBlock;
use acequia_session::SessionConfig;
use istmo_plugins::private_files::{self, Exposure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub use self::keyfile::DeviceKeyFile;

/// The keys a device holds: the one it uses and those a replacement cut
/// short may have left the coordinator with.
#[derive(Debug, Clone)]
pub struct DeviceKeys {
    /// The device's key.
    pub current: StaticKeypair,
    /// The key it is moving to.
    pub next: Option<StaticKeypair>,
    /// The key it had before.
    pub previous: Option<StaticKeypair>,
}

impl From<StaticKeypair> for DeviceKeys {
    /// The key of a device that never replaced one.
    fn from(current: StaticKeypair) -> Self {
        Self {
            current,
            next: None,
            previous: None,
        }
    }
}

impl DeviceKeys {
    /// Hands the keys to a session of the device.
    #[must_use]
    pub fn configure(&self, config: SessionConfig) -> SessionConfig {
        SessionConfig {
            keypair: self.current.clone(),
            next_keypair: self.next.clone(),
            previous_keypair: self.previous.clone(),
            ..config
        }
    }
}

/// Largest netmap snapshot read back (bytes).
const MAX_NETMAP_FILE: u64 = 64 << 20;
/// Largest identity or preferences file read back (bytes).
const MAX_SMALL_FILE: u64 = 64 << 10;
/// Largest DNS history read back (bytes): 500 names of up to 253 bytes
/// with their list origins fit well below it.
const MAX_DNS_HISTORY_FILE: u64 = 1 << 20;

/// Largest analytics buffer read back (bytes): above the desktop bound of
/// 512 KiB of closed hours plus the open hour.
const MAX_ANALYTICS_FILE: u64 = 1 << 20;

/// The `analytics` file: what the node collects for its organization and
/// has not had acknowledged yet.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AnalyticsFile {
    /// The policy the coordinator last pushed.
    pub policy: Option<AnalyticsPolicy>,
    /// The policy before it, in force until a rise of `policy` takes
    /// effect.
    pub previous: Option<AnalyticsPolicy>,
    /// The hour being collected, with everything collected so far.
    pub open: Option<HourReport>,
    /// Closed hours not acknowledged, oldest first.
    pub closed: Vec<HourReport>,
    /// Hours lost to the buffer's bounds since the last report.
    pub dropped: u16,
}

/// The `update` file: what the device remembers about updates, in the state
/// directory every network shares.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UpdateFile {
    /// When the manifest was last read (Unix seconds).
    pub checked_at: Option<i64>,
    /// The newest version a verified manifest named: an older manifest is
    /// a replay.
    pub newest: Option<SeenVersion>,
    /// The last install started, until the service runs that version.
    pub attempt: Option<SeenVersion>,
}

/// The `local-network` file: what the device's operator chose about the
/// network it is connected to, in the state directory every network shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNetworkFile {
    /// Its private addresses stay reachable while an exit node is in use.
    pub allowed: bool,
}

impl Default for LocalNetworkFile {
    fn default() -> Self {
        Self { allowed: true }
    }
}

/// The `dns-filter-lock` file: whether the network's organization keeps
/// this device's DNS filter on, so it holds before the coordinator answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsFilterLockFile {
    /// The filter stays on.
    pub locked: bool,
}

/// A version and when it was first seen or tried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenVersion {
    /// The version.
    pub version: String,
    /// Unix seconds.
    pub at: i64,
}

/// The `dns-history` file.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsHistoryFile {
    /// Whether blocked names are recorded.
    pub recording: bool,
    /// The names, last blocked first.
    pub names: Vec<DnsBlock>,
}

/// Why state could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// The file does not exist.
    #[error("{path} not found")]
    Missing {
        /// The file.
        path: PathBuf,
    },
    /// Refusing to overwrite an existing key.
    #[error("{path} already exists; refusing to overwrite it")]
    Exists {
        /// The file.
        path: PathBuf,
    },
    /// Reading, writing or creating directories failed.
    #[error("cannot {op} {path}")]
    Io {
        /// What was being done.
        op: &'static str,
        /// The path involved.
        path: PathBuf,
        /// OS error.
        #[source]
        source: io::Error,
    },
    /// The file is accessible by other users.
    #[error(
        "{path} is accessible by other users ({exposure}); restrict it to its owner \
         (chmod 600 on Unix)"
    )]
    Permissions {
        /// The file.
        path: PathBuf,
        /// Who else can open it.
        exposure: Exposure,
    },
    /// The file is not in the expected format.
    #[error("{path} is malformed")]
    Malformed {
        /// The file.
        path: PathBuf,
    },
    /// The file was written by a newer acequia, in a format version this
    /// build does not read (docs/compatibility.md). It is left as it is:
    /// nothing reads past it and nothing writes over it.
    #[error("{path} is format version {found}, newer than this acequia reads; upgrade acequia")]
    NewerVersion {
        /// The file.
        path: PathBuf,
        /// The version it declares.
        found: u32,
    },
    /// The file is larger than any valid one.
    #[error("{path} exceeds {limit} bytes")]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The limit.
        limit: u64,
    },
    /// The OS random source failed.
    #[error("cannot generate a key")]
    Randomness(#[source] getrandom::Error),
}

impl StateError {
    fn io(op: &'static str, path: &Path, source: io::Error) -> Self {
        Self::Io {
            op,
            path: path.to_owned(),
            source,
        }
    }
}

/// Who the device is, once registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// The coordinator it registered with.
    pub coordinator: SocketAddr,
    /// The coordinator's transport key, pinned at registration.
    pub coordinator_key: CoordinatorKey,
    /// The device.
    pub device: DeviceId,
    /// The organization key, pinned at registration.
    pub org_key: OrgPublicKey,
    /// The organization domain.
    pub domain: OrgDomain,
    /// The device's name as the coordinator last reported it.
    pub name: DeviceName,
}

/// The state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDir {
    root: PathBuf,
}

impl From<PathBuf> for StateDir {
    fn from(root: PathBuf) -> Self {
        Self { root }
    }
}

impl StateDir {
    /// Creates the directory (`0700`) if needed.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn create(&self) -> Result<(), StateError> {
        create_private_dir(&self.root)
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// The device key file.
    #[must_use]
    pub fn device_key(&self) -> DeviceKeyFile {
        DeviceKeyFile::from(self.root.join("device.key"))
    }

    fn next_device_key(&self) -> DeviceKeyFile {
        DeviceKeyFile::from(self.root.join("next-device-key"))
    }

    fn previous_device_key(&self) -> DeviceKeyFile {
        DeviceKeyFile::from(self.root.join("previous-device-key"))
    }

    /// The device's keys. The next and previous ones are left out when
    /// their files cannot be used: the device works without them.
    ///
    /// # Errors
    ///
    /// As [`DeviceKeyFile::load`] for the current key.
    pub fn device_keys(&self) -> Result<DeviceKeys, StateError> {
        let spare = |file: &DeviceKeyFile| {
            optional(file.load()).unwrap_or_else(|error| {
                tracing::warn!(error = %crate::error_chain(&error), "a spare device key cannot be used");
                None
            })
        };
        Ok(DeviceKeys {
            current: self.device_key().load()?,
            next: spare(&self.next_device_key()),
            previous: spare(&self.previous_device_key()),
        })
    }

    /// The key the device moves to: the one an earlier attempt stored, or
    /// a new one. It is on disk when this returns.
    ///
    /// # Errors
    ///
    /// As [`DeviceKeyFile::load_or_create`].
    pub fn prepare_next_device_key(&self) -> Result<StaticKeypair, StateError> {
        let file = self.next_device_key();
        let key = file.load_or_create()?;
        sync_parent(file.path())?;
        Ok(key)
    }

    /// Throws the next key away (the coordinator does not take it).
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn drop_next_device_key(&self) -> Result<(), StateError> {
        self.next_device_key().remove()
    }

    /// The coordinator accepted the device with `key`, its next or its
    /// previous one: that is the device's key now, and the one it used
    /// becomes the previous one. Every step leaves files a restart can go
    /// on from. Returns the keys as they are afterwards.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the keys cannot be read or written; the
    /// coordinator still knows one of those on disk.
    pub fn adopt_device_key(&self, key: DevicePublicKey) -> Result<DeviceKeys, StateError> {
        let keys = self.device_keys()?;
        let is = |held: &Option<StaticKeypair>| {
            held.as_ref().is_some_and(|held| held.device_key() == key)
        };
        if is(&keys.next) {
            self.previous_device_key().replace(&keys.current)?;
            self.next_device_key().rename_to(&self.device_key())?;
        } else if is(&keys.previous) {
            self.next_device_key().replace(&keys.current)?;
            self.previous_device_key().rename_to(&self.device_key())?;
            self.next_device_key()
                .rename_to(&self.previous_device_key())?;
        }
        self.device_keys()
    }

    /// The registered identity, if any.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used.
    pub fn identity(&self) -> Result<Option<Identity>, StateError> {
        optional(read_file(&self.file(IDENTITY), MAX_SMALL_FILE))
    }

    /// Saves the identity.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn save_identity(&self, identity: &Identity) -> Result<(), StateError> {
        write_file(&self.file(IDENTITY), identity)
    }

    /// The preferences (whatever the host keeps there); defaults when none
    /// were saved.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used.
    pub fn prefs<P: DeserializeOwned + Default>(&self) -> Result<P, StateError> {
        Ok(optional(read_file(&self.file(PREFS), MAX_SMALL_FILE))?.unwrap_or_default())
    }

    /// Saves the preferences.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn save_prefs<P: Serialize>(&self, prefs: &P) -> Result<(), StateError> {
        write_file(&self.file(PREFS), prefs)
    }

    /// The held netmap of `device`, if one was saved for it. A snapshot of
    /// another device (a previous identity) is ignored.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used.
    pub fn netmap(&self, device: DeviceId) -> Result<Option<Netmap>, StateError> {
        let netmap: Option<Netmap> = optional(read_file(&self.file(NETMAP), MAX_NETMAP_FILE))?;
        Ok(netmap.filter(|netmap| netmap.node == device))
    }

    /// Saves `netmap` without its peers' endpoints.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn save_netmap(&self, netmap: &Netmap) -> Result<(), StateError> {
        let mut stored = netmap.clone();
        for peer in stored.peers.values_mut() {
            peer.endpoints.clear();
        }
        write_file(&self.file(NETMAP), &stored)
    }

    /// The on-demand pairs `device` held, if any were saved for it.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used.
    pub fn on_demand(&self, device: DeviceId) -> Result<Vec<OnDemandPeer>, StateError> {
        let held: Option<HeldPairs> = optional(read_file(&self.file(ON_DEMAND), MAX_NETMAP_FILE))?;
        Ok(held
            .filter(|held| held.node == device)
            .map(|held| held.pairs)
            .unwrap_or_default())
    }

    /// Saves the on-demand pairs of `node` without their peers' endpoints.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn save_on_demand<'a>(
        &self,
        node: DeviceId,
        pairs: impl IntoIterator<Item = &'a OnDemandPeer>,
    ) -> Result<(), StateError> {
        let pairs = pairs
            .into_iter()
            .map(|pair| {
                let mut pair = pair.clone();
                pair.peer.endpoints.clear();
                pair
            })
            .collect();
        write_file(&self.file(ON_DEMAND), &HeldPairs { node, pairs })
    }

    /// The coordinators last known for this network, in the order to try
    /// them; empty when none were saved.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used.
    pub fn coordinators(&self) -> Result<Vec<CoordinatorEndpoint>, StateError> {
        let list: Option<CoordinatorList> =
            optional(read_file(&self.file(COORDINATORS), MAX_SMALL_FILE))?;
        Ok(list.map(|list| list.endpoints).unwrap_or_default())
    }

    /// Saves the coordinators to try, in order.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`], or [`StateError::NewerVersion`] when a newer
    /// acequia wrote the file.
    pub fn save_coordinators(&self, endpoints: &[CoordinatorEndpoint]) -> Result<(), StateError> {
        let list = CoordinatorList {
            endpoints: endpoints.to_vec(),
        };
        write_file(&self.file(COORDINATORS), &list)
    }

    /// The coordinator key the organization is rotating to, when its
    /// coordinators announced one.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used.
    pub fn next_coordinator_key(&self) -> Result<Option<CoordinatorKey>, StateError> {
        let next: Option<NextCoordinatorKey> =
            optional(read_file(&self.file(NEXT_COORDINATOR_KEY), MAX_SMALL_FILE))?;
        Ok(next.map(|next| next.key))
    }

    /// Saves the coordinator key the organization is rotating to, or
    /// forgets it (`None`).
    ///
    /// # Errors
    ///
    /// [`StateError::Io`], or [`StateError::NewerVersion`] when a newer
    /// acequia wrote the file (it is left as it is).
    pub fn save_next_coordinator_key(&self, key: Option<CoordinatorKey>) -> Result<(), StateError> {
        let file = self.file(NEXT_COORDINATOR_KEY);
        if let Some(key) = key {
            return write_file(&file, &NextCoordinatorKey { key });
        }
        // Read first: a newer acequia's file is not removed.
        let _held: Option<NextCoordinatorKey> = optional(read_file(&file, MAX_SMALL_FILE))?;
        remove_if_present(&file.path)
    }

    /// A coordinator authenticated with the announced next key: it becomes
    /// the identity's pinned key and the next key is forgotten. Returns
    /// the updated identity (`None` when there is none).
    ///
    /// # Errors
    ///
    /// [`StateError`] when the identity cannot be read or written.
    pub fn adopt_coordinator_key(
        &self,
        key: CoordinatorKey,
    ) -> Result<Option<Identity>, StateError> {
        let Some(mut identity) = self.identity()? else {
            return Ok(None);
        };
        identity.coordinator_key = key;
        self.save_identity(&identity)?;
        self.save_next_coordinator_key(None)?;
        Ok(Some(identity))
    }

    /// The DNS history saved for this network, if any.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used
    /// ([`StateError::NewerVersion`] when a newer acequia wrote it).
    pub fn dns_history(&self) -> Result<Option<DnsHistoryFile>, StateError> {
        optional(read_file(&self.file(DNS_HISTORY), MAX_DNS_HISTORY_FILE))
    }

    /// Saves the DNS history.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`], or [`StateError::NewerVersion`] when a newer
    /// acequia wrote the file (it is left as it is).
    pub fn save_dns_history(&self, history: &DnsHistoryFile) -> Result<(), StateError> {
        write_file(&self.file(DNS_HISTORY), history)
    }

    /// The analytics buffer saved for this network, if any.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used
    /// ([`StateError::NewerVersion`] when a newer acequia wrote it).
    pub fn analytics(&self) -> Result<Option<AnalyticsFile>, StateError> {
        optional(read_file(&self.file(ANALYTICS), MAX_ANALYTICS_FILE))
    }

    /// Saves the analytics buffer.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`], or [`StateError::NewerVersion`] when a newer
    /// acequia wrote the file (it is left as it is).
    pub fn save_analytics(&self, analytics: &AnalyticsFile) -> Result<(), StateError> {
        write_file(&self.file(ANALYTICS), analytics)
    }

    /// What the device remembers about updates, if anything.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used
    /// ([`StateError::NewerVersion`] when a newer acequia wrote it).
    pub fn update(&self) -> Result<Option<UpdateFile>, StateError> {
        optional(read_file(&self.file(UPDATE), MAX_SMALL_FILE))
    }

    /// Saves what the device remembers about updates.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`], or [`StateError::NewerVersion`] when a newer
    /// acequia wrote the file (it is left as it is).
    pub fn save_update(&self, update: &UpdateFile) -> Result<(), StateError> {
        write_file(&self.file(UPDATE), update)
    }

    /// What was chosen about the local network, `None` before anything
    /// was.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used
    /// ([`StateError::NewerVersion`] when a newer acequia wrote it).
    pub fn local_network(&self) -> Result<Option<LocalNetworkFile>, StateError> {
        optional(read_file(&self.file(LOCAL_NETWORK), MAX_SMALL_FILE))
    }

    /// Saves what was chosen about the local network.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`], or [`StateError::NewerVersion`] when a newer
    /// acequia wrote the file (it is left as it is).
    pub fn save_local_network(&self, chosen: LocalNetworkFile) -> Result<(), StateError> {
        write_file(&self.file(LOCAL_NETWORK), &chosen)
    }

    /// Whether this network's organization keeps the DNS filter on, as last
    /// told.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used
    /// ([`StateError::NewerVersion`] when a newer acequia wrote it).
    pub fn dns_filter_lock(&self) -> Result<Option<DnsFilterLockFile>, StateError> {
        optional(read_file(&self.file(DNS_FILTER_LOCK), MAX_SMALL_FILE))
    }

    /// Saves whether this network's organization keeps the DNS filter on.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`], or [`StateError::NewerVersion`] when a newer
    /// acequia wrote the file (it is left as it is).
    pub fn save_dns_filter_lock(&self, lock: DnsFilterLockFile) -> Result<(), StateError> {
        write_file(&self.file(DNS_FILTER_LOCK), &lock)
    }

    /// Forgets the identity, the device key, the netmap, the on-demand
    /// pairs, the coordinators, the next coordinator key and the DNS
    /// history (logout).
    /// Preferences stay.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`] when a file cannot be removed.
    pub fn forget(&self) -> Result<(), StateError> {
        remove_if_present(&self.file(IDENTITY).path)?;
        remove_if_present(&self.file(NETMAP).path)?;
        remove_if_present(&self.file(ON_DEMAND).path)?;
        remove_if_present(&self.file(COORDINATORS).path)?;
        remove_if_present(&self.file(NEXT_COORDINATOR_KEY).path)?;
        remove_if_present(&self.file(DNS_HISTORY).path)?;
        remove_if_present(&self.file(ANALYTICS).path)?;
        remove_if_present(&self.file(DNS_FILTER_LOCK).path)?;
        self.next_device_key().remove()?;
        self.previous_device_key().remove()?;
        self.device_key().remove()
    }

    fn file(&self, kind: Kind) -> StateFile {
        StateFile {
            path: self.root.join(kind.name),
            magic: kind.magic,
        }
    }
}

/// A kind of state file: its name and the magic line it starts with.
#[derive(Clone, Copy)]
struct Kind {
    name: &'static str,
    magic: &'static [u8],
}

const IDENTITY: Kind = Kind {
    name: "identity",
    magic: b"acequia-identity v1\n",
};
const PREFS: Kind = Kind {
    name: "prefs",
    magic: b"acequia-prefs v1\n",
};
const NETMAP: Kind = Kind {
    name: "netmap",
    magic: b"acequia-netmap v1\n",
};
const ON_DEMAND: Kind = Kind {
    name: "on-demand",
    magic: b"acequia-on-demand v1\n",
};
const COORDINATORS: Kind = Kind {
    name: "coordinators",
    magic: b"acequia-coordinators v1\n",
};
const NEXT_COORDINATOR_KEY: Kind = Kind {
    name: "next-coordinator-key",
    magic: b"acequia-next-coordinator-key v1\n",
};
const DNS_HISTORY: Kind = Kind {
    name: "dns-history",
    magic: b"acequia-dns-history v1\n",
};
const ANALYTICS: Kind = Kind {
    name: "analytics",
    magic: b"acequia-analytics v1\n",
};
const UPDATE: Kind = Kind {
    name: "update",
    magic: b"acequia-update v1\n",
};
const LOCAL_NETWORK: Kind = Kind {
    name: "local-network",
    magic: b"acequia-local-network v1\n",
};

const DNS_FILTER_LOCK: Kind = Kind {
    name: "dns-filter-lock",
    magic: b"acequia-dns-filter-lock v1\n",
};

/// The `on-demand` file: the pairs and the node that held them.
#[derive(Serialize, Deserialize)]
struct HeldPairs {
    node: DeviceId,
    pairs: Vec<OnDemandPeer>,
}

struct StateFile {
    path: PathBuf,
    magic: &'static [u8],
}

fn optional<T>(result: Result<T, StateError>) -> Result<Option<T>, StateError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(StateError::Missing { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_file<T: DeserializeOwned>(file: &StateFile, limit: u64) -> Result<T, StateError> {
    let path = &file.path;
    let metadata = fs::metadata(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            StateError::Missing { path: path.clone() }
        } else {
            StateError::io("inspect", path, source)
        }
    })?;
    if metadata.len() > limit {
        return Err(StateError::TooLarge {
            path: path.clone(),
            limit,
        });
    }
    check_private(path)?;
    let bytes = fs::read(path).map_err(|source| StateError::io("read", path, source))?;
    let malformed = || StateError::Malformed { path: path.clone() };
    let body = bytes.strip_prefix(file.magic).ok_or_else(|| {
        newer_version(file.magic, &bytes).map_or_else(malformed, |found| StateError::NewerVersion {
            path: path.clone(),
            found,
        })
    })?;
    let (value, rest) = postcard::take_from_bytes(body).map_err(|_| malformed())?;
    if !rest.is_empty() {
        return Err(malformed());
    }
    Ok(value)
}

fn write_file<T: Serialize>(file: &StateFile, value: &T) -> Result<(), StateError> {
    let path = &file.path;
    refuse_newer(path, file.magic)?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        create_private_dir(dir)?;
    }
    let mut bytes = file.magic.to_vec();
    bytes = postcard::to_extend(value, bytes)
        .map_err(|_| StateError::Malformed { path: path.clone() })?;
    let mut temporary = path.clone().into_os_string();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    // A temporary file left by a crash is ours to replace.
    remove_if_present(&temporary)?;
    let mut out = open_new_private(&temporary)
        .map_err(|source| StateError::io("create", &temporary, source))?;
    out.write_all(&bytes)
        .and_then(|()| out.sync_all())
        .map_err(|source| StateError::io("write", &temporary, source))?;
    fs::rename(&temporary, path).map_err(|source| StateError::io("replace", path, source))
}

/// Fails when `path` holds what a newer acequia wrote with the header
/// `magic`: that file is not ours to replace.
fn refuse_newer(path: &Path, magic: &[u8]) -> Result<(), StateError> {
    use std::io::Read as _;
    let mut head = [0u8; 64];
    let read = match fs::File::open(path) {
        Ok(mut file) => file
            .read(&mut head)
            .map_err(|source| StateError::io("read", path, source))?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(StateError::io("read", path, source)),
    };
    match newer_version(magic, head.get(..read).unwrap_or_default()) {
        Some(found) => Err(StateError::NewerVersion {
            path: path.to_owned(),
            found,
        }),
        None => Ok(()),
    }
}

fn remove_if_present(path: &Path) -> Result<(), StateError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StateError::io("remove", path, source)),
    }
}

/// Makes a rename or a new file in the directory of `path` survive a power
/// loss (Unix; Windows has no such call and orders them itself).
#[cfg_attr(
    not(unix),
    expect(clippy::unnecessary_wraps, reason = "it can fail on Unix")
)]
fn sync_parent(path: &Path) -> Result<(), StateError> {
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|source| StateError::io("write", dir, source))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Creates `dir` and its parents; the directories it creates are private
/// (`0700` on Unix, an owner-only DACL on Windows).
fn create_private_dir(dir: &Path) -> Result<(), StateError> {
    private_files::create_dir_all(dir)
        .map_err(|source| StateError::io("create directory", dir, source))
}

fn open_new_private(path: &Path) -> io::Result<fs::File> {
    private_files::create_new(path)
}

/// Refuses `path` when anyone but its owner (and the system) can open it.
fn check_private(path: &Path) -> Result<(), StateError> {
    match private_files::exposure(path).map_err(|source| StateError::io("inspect", path, source))? {
        Some(exposure) => Err(StateError::Permissions {
            path: path.to_owned(),
            exposure,
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::OrgSigningKey;

    use super::*;
    use crate::testing::NetmapFixture;

    #[test]
    fn a_key_replacement_survives_a_stop_at_every_step() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().join("state"));
        let old = state.device_key().load_or_create().unwrap();
        let next = state.prepare_next_device_key().unwrap();
        // Asked again, the same key goes on.
        assert_eq!(
            state.prepare_next_device_key().unwrap().device_key(),
            next.device_key()
        );
        let public = |keys: &DeviceKeys| {
            (
                keys.current.device_key(),
                keys.next.as_ref().map(StaticKeypair::device_key),
                keys.previous.as_ref().map(StaticKeypair::device_key),
            )
        };
        // Stopped after keeping the old key: both are still there.
        state.previous_device_key().replace(&old).unwrap();
        assert_eq!(
            public(&state.device_keys().unwrap()),
            (
                old.device_key(),
                Some(next.device_key()),
                Some(old.device_key())
            )
        );
        let moved = (next.device_key(), None, Some(old.device_key()));
        assert_eq!(
            public(&state.adopt_device_key(next.device_key()).unwrap()),
            moved
        );
        // Told again: nothing to do.
        assert_eq!(
            public(&state.adopt_device_key(next.device_key()).unwrap()),
            moved
        );
        // Back to the old one, after the coordinator was restored; stopped
        // half way, the newer key waits as the next one.
        state.next_device_key().replace(&next).unwrap();
        state
            .previous_device_key()
            .rename_to(&state.device_key())
            .unwrap();
        assert_eq!(
            public(&state.device_keys().unwrap()),
            (old.device_key(), Some(next.device_key()), None)
        );
        state.adopt_device_key(next.device_key()).unwrap();
        assert_eq!(
            public(&state.adopt_device_key(old.device_key()).unwrap()),
            (old.device_key(), None, Some(next.device_key()))
        );
        state.prepare_next_device_key().unwrap();
        state.drop_next_device_key().unwrap();
        assert!(state.device_keys().unwrap().next.is_none());
        state.forget().unwrap();
        assert!(matches!(
            state.device_keys(),
            Err(StateError::Missing { .. })
        ));
        assert_eq!(fs::read_dir(state.path()).unwrap().count(), 0);
    }

    /// Preferences as a host might keep them.
    #[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
    struct Prefs {
        want_up: bool,
        accept_dns: bool,
        exit_node: Option<DeviceId>,
        operator: Option<String>,
    }

    fn identity(device: DeviceId) -> Identity {
        let key = OrgSigningKey::from_secret(&[3; 32]);
        Identity {
            coordinator: "192.0.2.1:7447".parse().unwrap(),
            coordinator_key: CoordinatorKey::from([9; 32]),
            device,
            org_key: key.public_key(),
            domain: OrgDomain::try_from("acme.example").unwrap(),
            name: DeviceName::try_from("laptop").unwrap(),
        }
    }

    #[test]
    fn identity_prefs_and_netmap_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().join("state"));
        let fx = NetmapFixture::default();
        let node = fx.device(0);
        assert_eq!(state.identity().unwrap(), None);
        assert_eq!(state.prefs::<Prefs>().unwrap(), Prefs::default());
        assert_eq!(state.netmap(node).unwrap(), None);

        state.save_identity(&identity(node)).unwrap();
        assert_eq!(state.identity().unwrap(), Some(identity(node)));
        let prefs = Prefs {
            want_up: true,
            accept_dns: false,
            exit_node: Some(fx.device(1)),
            operator: Some("alice".to_owned()),
        };
        state.save_prefs(&prefs).unwrap();
        assert_eq!(state.prefs::<Prefs>().unwrap(), prefs);

        let mut netmap = fx.netmap(node, &[1, 2]);
        for peer in netmap.peers.values_mut() {
            peer.endpoints = vec!["198.51.100.7:41641".parse().unwrap()];
        }
        state.save_netmap(&netmap).unwrap();
        let held = state.netmap(node).unwrap().unwrap();
        assert_eq!(held.peers.len(), 2);
        assert!(
            held.peers.values().all(|peer| peer.endpoints.is_empty()),
            "endpoints are never persisted"
        );
        // Another device's snapshot is not held.
        assert_eq!(state.netmap(fx.device(1)).unwrap(), None);

        let mut pair = OnDemandPeer {
            peer: fx.peer(5, None, std::collections::BTreeSet::new()),
            outbound: true,
            inbound: None,
        };
        pair.peer.endpoints = vec!["198.51.100.8:41641".parse().unwrap()];
        state.save_on_demand(node, [&pair]).unwrap();
        let held = state.on_demand(node).unwrap();
        assert_eq!(held.len(), 1);
        assert!(
            held[0].peer.endpoints.is_empty(),
            "endpoints are never persisted"
        );
        assert_eq!(held[0].peer.record, pair.peer.record);
        assert_eq!(state.on_demand(fx.device(1)).unwrap().len(), 0);

        state.forget().unwrap();
        assert_eq!(state.identity().unwrap(), None);
        assert_eq!(state.netmap(node).unwrap(), None);
        assert_eq!(state.on_demand(node).unwrap().len(), 0);
        assert_eq!(
            state.prefs::<Prefs>().unwrap(),
            prefs,
            "preferences survive logout"
        );
    }

    #[test]
    fn corrupt_and_foreign_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().to_owned());
        let fx = NetmapFixture::default();
        state.save_identity(&identity(fx.device(0))).unwrap();
        let path = dir.path().join("identity");
        let mut bytes = fs::read(&path).unwrap();
        bytes.push(0);
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            state.identity(),
            Err(StateError::Malformed { .. })
        ));
        // A preferences file is not an identity file.
        state.save_prefs(&Prefs::default()).unwrap();
        fs::copy(dir.path().join("prefs"), &path).unwrap();
        assert!(matches!(
            state.identity(),
            Err(StateError::Malformed { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn state_files_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().join("state"));
        state.save_prefs(&Prefs::default()).unwrap();
        let path = dir.path().join("state").join("prefs");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            state.prefs::<Prefs>(),
            Err(StateError::Permissions { .. })
        ));
    }
}
