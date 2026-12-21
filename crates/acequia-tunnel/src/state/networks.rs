//! The saved networks of a node (design/networks.md): one directory per
//! organization the device registered with, plus an index and the active
//! one, all under `networks/` in the state directory.
//!
//! - `networks/index`: the saved networks in the order they were added
//!   ([`SavedNetwork`]): local label, when added and last active, where the
//!   device stands there, when it was last checked.
//! - `networks/active`: the active network's id. Written last in a switch,
//!   so a crash leaves the previous one active.
//! - `networks/<org>/`: a [`StateDir`] of its own: device key (a new key
//!   per network, never reused, so organizations cannot correlate the
//!   device), identity, preferences, held netmap and on-demand pairs.
//! - `networks/joining/`: the key and files of a registration under way,
//!   moved to `networks/<org>/` once the coordinator registered it.
//!
//! Both files are a magic line followed by postcard, written to a
//! temporary file and renamed into place like every other state file.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use acequia_core::{OrgId, OrgName};
use acequia_ipc::NetworkLabel;
use serde::{Deserialize, Serialize};

use super::{
    Kind, MAX_SMALL_FILE, StateDir, StateError, StateFile, create_private_dir, optional, read_file,
    write_file,
};

const INDEX: Kind = Kind {
    name: "index",
    magic: b"acequia-networks v2\n",
};
/// The index before networks kept when they were revoked; read once and
/// written back as [`INDEX`].
const INDEX_V1: Kind = Kind {
    name: "index",
    magic: b"acequia-networks v1\n",
};
const ACTIVE: Kind = Kind {
    name: "active",
    magic: b"acequia-active-network v1\n",
};

/// Name of the directory of a registration under way.
const JOINING: &str = "joining";

/// Where the device stands with a saved network, as last known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Standing {
    /// Registered and admitted.
    #[default]
    Ready,
    /// Registered, waiting for an admin's approval.
    Pending,
    /// Approved while dormant; shown with a badge until it is used.
    Approved,
    /// The provider session of its account expired.
    NeedsLogin,
    /// The organization revoked or rejected the device.
    Revoked,
}

/// One entry of `networks/index`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedNetwork {
    /// The organization.
    pub id: OrgId,
    /// Local name, never sent anywhere.
    pub label: NetworkLabel,
    /// The organization's display name from the invite, if it had one.
    pub org_name: Option<OrgName>,
    /// When it was added (Unix seconds).
    pub added_at: u64,
    /// When it was last the active network (Unix seconds).
    pub last_active_at: Option<u64>,
    /// Where the device stands there.
    pub standing: Standing,
    /// When the device last checked a pending registration (Unix seconds).
    pub checked_at: Option<u64>,
    /// The account the device belongs to there, once known.
    pub account: Option<String>,
    /// When the device learned the organization revoked or rejected it
    /// (Unix seconds).
    pub revoked_at: Option<u64>,
}

impl SavedNetwork {
    /// Records that the device stands as `standing` there since `now`
    /// (Unix seconds); a revocation keeps the time it was first learned.
    pub fn set_standing(&mut self, standing: Standing, now: u64) {
        if standing == Standing::Revoked {
            self.revoked_at.get_or_insert(now);
        } else {
            self.revoked_at = None;
        }
        self.standing = standing;
    }
}

/// [`SavedNetwork`] as the first index layout stored it.
#[derive(Deserialize)]
struct SavedNetworkV1 {
    id: OrgId,
    label: NetworkLabel,
    org_name: Option<OrgName>,
    added_at: u64,
    last_active_at: Option<u64>,
    standing: Standing,
    checked_at: Option<u64>,
    account: Option<String>,
}

impl From<SavedNetworkV1> for SavedNetwork {
    fn from(v1: SavedNetworkV1) -> Self {
        Self {
            id: v1.id,
            label: v1.label,
            org_name: v1.org_name,
            added_at: v1.added_at,
            last_active_at: v1.last_active_at,
            standing: v1.standing,
            checked_at: v1.checked_at,
            account: v1.account,
            revoked_at: None,
        }
    }
}

/// The `networks/` directory of a state directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkStore {
    root: PathBuf,
}

impl NetworkStore {
    /// The saved networks under `state`.
    #[must_use]
    pub fn of(state: &StateDir) -> Self {
        Self {
            root: state.path().join("networks"),
        }
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// The saved networks, in the order they were added; empty when none
    /// was saved.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the index exists but cannot be used.
    pub fn index(&self) -> Result<Vec<SavedNetwork>, StateError> {
        match optional(read_file(&self.file(INDEX), MAX_SMALL_FILE)) {
            Ok(index) => Ok(index.unwrap_or_default()),
            Err(error @ StateError::Malformed { .. }) => {
                let Ok(v1) = read_file::<Vec<SavedNetworkV1>>(&self.file(INDEX_V1), MAX_SMALL_FILE)
                else {
                    return Err(error);
                };
                Ok(v1.into_iter().map(SavedNetwork::from).collect())
            }
            Err(error) => Err(error),
        }
    }

    /// Replaces the index.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn save_index(&self, networks: &[SavedNetwork]) -> Result<(), StateError> {
        write_file(&self.file(INDEX), &networks)
    }

    /// The active network, if any.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file exists but cannot be used.
    pub fn active(&self) -> Result<Option<OrgId>, StateError> {
        let active: Option<Option<OrgId>> =
            optional(read_file(&self.file(ACTIVE), MAX_SMALL_FILE))?;
        Ok(active.flatten())
    }

    /// Records the active network (`None`: none is).
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn set_active(&self, active: Option<OrgId>) -> Result<(), StateError> {
        write_file(&self.file(ACTIVE), &active)
    }

    /// The directory of the network of `org`.
    #[must_use]
    pub fn network(&self, org: OrgId) -> StateDir {
        StateDir::from(self.root.join(org.to_string()))
    }

    /// The directory of a registration under way: its key is created
    /// there and it moves to [`NetworkStore::network`] once registered.
    #[must_use]
    pub fn joining(&self) -> StateDir {
        StateDir::from(self.root.join(JOINING))
    }

    /// Forgets the registration under way: its key and anything it wrote.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn discard_joining(&self) -> Result<(), StateError> {
        remove_dir_if_present(&self.root.join(JOINING))
    }

    /// Moves the registration under way into the directory of `org`. A
    /// directory left there by an earlier registration of that
    /// organization (a removal that did not finish) is replaced.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn adopt_joining(&self, org: OrgId) -> Result<StateDir, StateError> {
        let target = self.network(org);
        remove_dir_if_present(target.path())?;
        let from = self.root.join(JOINING);
        fs::rename(&from, target.path())
            .map_err(|source| StateError::io("move", target.path(), source))?;
        Ok(target)
    }

    /// Deletes the directory of `org`: its key, identity, preferences,
    /// netmap and pairs.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn remove(&self, org: OrgId) -> Result<(), StateError> {
        remove_dir_if_present(self.network(org).path())
    }

    /// Creates `networks/` (`0700`) if needed.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub fn create(&self) -> Result<(), StateError> {
        create_private_dir(&self.root)
    }

    fn file(&self, kind: Kind) -> StateFile {
        StateFile {
            path: self.root.join(kind.name),
            magic: kind.magic,
        }
    }
}

fn remove_dir_if_present(dir: &Path) -> Result<(), StateError> {
    match fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(StateError::io("remove", dir, source)),
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::OrgSigningKey;

    use super::*;

    fn org(seed: u8) -> OrgId {
        OrgSigningKey::from_secret(&[seed; 32])
            .public_key()
            .org_id()
    }

    fn saved(seed: u8, label: &str) -> SavedNetwork {
        SavedNetwork {
            id: org(seed),
            label: NetworkLabel::try_from(label).unwrap(),
            org_name: None,
            added_at: 1_000,
            last_active_at: None,
            standing: Standing::Ready,
            checked_at: None,
            account: None,
            revoked_at: None,
        }
    }

    #[test]
    fn a_first_layout_index_is_read() {
        #[derive(Serialize)]
        struct V1 {
            id: OrgId,
            label: NetworkLabel,
            org_name: Option<OrgName>,
            added_at: u64,
            last_active_at: Option<u64>,
            standing: Standing,
            checked_at: Option<u64>,
            account: Option<String>,
        }
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().join("state"));
        let store = NetworkStore::of(&state);
        let old = vec![V1 {
            id: org(1),
            label: NetworkLabel::try_from("Trabajo").unwrap(),
            org_name: None,
            added_at: 1_000,
            last_active_at: Some(2_000),
            standing: Standing::Revoked,
            checked_at: Some(3_000),
            account: Some("ana".to_owned()),
        }];
        write_file(&store.file(INDEX_V1), &old).unwrap();
        let read = store.index().unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].account.as_deref(), Some("ana"));
        assert_eq!(read[0].standing, Standing::Revoked);
        assert_eq!(read[0].revoked_at, None);
        store.save_index(&read).unwrap();
        assert_eq!(store.index().unwrap(), read);
    }

    #[test]
    fn index_and_active_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().join("state"));
        let store = NetworkStore::of(&state);
        assert_eq!(store.index().unwrap().len(), 0);
        assert_eq!(store.active().unwrap(), None);
        let networks = vec![saved(1, "Trabajo"), saved(2, "Casa")];
        store.save_index(&networks).unwrap();
        assert_eq!(store.index().unwrap(), networks);
        store.set_active(Some(org(2))).unwrap();
        assert_eq!(store.active().unwrap(), Some(org(2)));
        store.set_active(None).unwrap();
        assert_eq!(store.active().unwrap(), None);
    }

    #[test]
    fn a_registration_moves_into_its_network_and_keys_differ() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().join("state"));
        let store = NetworkStore::of(&state);
        let first = store.joining().device_key().load_or_create().unwrap();
        let work = store.adopt_joining(org(1)).unwrap();
        assert_eq!(
            work.device_key().load().unwrap().public(),
            first.public(),
            "the key moves with the registration"
        );
        assert!(!store.joining().path().exists());
        let second = store.joining().device_key().load_or_create().unwrap();
        assert_ne!(
            second.public(),
            first.public(),
            "every network gets a key of its own"
        );
        store.adopt_joining(org(2)).unwrap();
        store.remove(org(1)).unwrap();
        assert!(!work.path().exists());
        assert!(store.network(org(2)).device_key().load().is_ok());
        // Discarding a registration that never started is fine.
        store.discard_joining().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn network_directories_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().join("state"));
        let store = NetworkStore::of(&state);
        store.joining().device_key().load_or_create().unwrap();
        let work = store.adopt_joining(org(1)).unwrap();
        for path in [store.path(), work.path()] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                path.display()
            );
        }
    }
}
