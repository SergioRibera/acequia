//! The coordinator's secret keys on disk.
//!
//! Keys live in files of their own in the state directory, never in the
//! database: a database dump or replica does not carry them, and the files
//! are created `0600` inside a `0700` directory on Unix (loading refuses
//! files other users can read). Every replica needs both files.
//!
//! - [`OrgKeyFile`]: the organization's Ed25519 signing key, one line
//!   `acequia-org-key v1 <64 hex digits>`.
//! - [`TransportKeyFile`]: the coordinator's X25519 static key for the zudp
//!   control transport, which nodes pin, one line
//!   `acequia-coordinator-key v1 <64 hex digits>`.
//! - [`IntegrationsKeyFile`]: the key webhook signing secrets are sealed
//!   under in the database ([`IntegrationsKey`]), one line
//!   `acequia-integrations-key v1 <64 hex digits>`.
//!
//! Every copy of a secret this module makes (the file's text, the decoded
//! bytes) is wiped with `zeroize` before it is freed, errors included; the
//! keys themselves wipe on drop (`ed25519-dalek`, `StaticKeypair`, zudp's
//! `Keypair`). On Windows the file inherits the state directory's ACL:
//! istmo has no helper to set an owner-only ACL yet, so the service
//! installer must create the state directory for `LocalSystem` and
//! administrators only.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use acequia_core::{OrgSigningKey, StaticKeypair};
use zeroize::Zeroizing;

/// Why a key file could not be written or read.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Refusing to overwrite an existing key.
    #[error("key file {path} already exists; refusing to overwrite it")]
    Exists {
        /// The key file.
        path: PathBuf,
    },
    /// The key file does not exist.
    #[error("key file {path} not found; run `acequia-coordinator init` first")]
    Missing {
        /// The key file.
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
    /// The file is readable by other users.
    #[error("key file {path} is accessible by other users (mode {mode:o}); chmod 600 it")]
    Permissions {
        /// The key file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// The file does not hold a key in the expected format.
    #[error("key file {path} is malformed")]
    Malformed {
        /// The key file.
        path: PathBuf,
    },
    /// A newer acequia wrote the file in a format version this build does
    /// not read (docs/compatibility.md); it is left as it is.
    #[error(
        "key file {path} is format version {found}, newer than this acequia reads; upgrade acequia"
    )]
    NewerVersion {
        /// The key file.
        path: PathBuf,
        /// The version it declares.
        found: u32,
    },
}

/// Location of the organization key file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgKeyFile(SecretFile);

impl From<PathBuf> for OrgKeyFile {
    fn from(path: PathBuf) -> Self {
        Self(SecretFile {
            path,
            header: "acequia-org-key v1 ",
        })
    }
}

impl OrgKeyFile {
    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// Writes `key` to a new file, creating private parent directories as
    /// needed.
    ///
    /// # Errors
    ///
    /// [`KeyError::Exists`] when the file exists, [`KeyError::Io`] when it
    /// cannot be written.
    pub fn create(&self, key: &OrgSigningKey) -> Result<(), KeyError> {
        let secret = Zeroizing::new(key.to_secret());
        self.0.create(&secret)
    }

    /// Reads the key.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the file is missing, unreadable, accessible to
    /// other users (Unix) or malformed.
    pub fn load(&self) -> Result<OrgSigningKey, KeyError> {
        let secret = self.0.load()?;
        Ok(OrgSigningKey::from_secret(&secret))
    }

    /// Deletes the file (used to undo a failed `init`).
    pub(crate) fn remove(&self) -> Result<(), KeyError> {
        self.0.remove()
    }
}

/// Location of the coordinator's transport key file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportKeyFile(SecretFile);

impl From<PathBuf> for TransportKeyFile {
    fn from(path: PathBuf) -> Self {
        Self(SecretFile {
            path,
            header: "acequia-coordinator-key v1 ",
        })
    }
}

impl TransportKeyFile {
    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// Writes `key` to a new file, creating private parent directories as
    /// needed.
    ///
    /// # Errors
    ///
    /// [`KeyError::Exists`] when the file exists, [`KeyError::Io`] when it
    /// cannot be written.
    pub fn create(&self, key: &StaticKeypair) -> Result<(), KeyError> {
        self.0.create(key.secret())
    }

    /// Reads the key.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the file is missing, unreadable, accessible to
    /// other users (Unix) or malformed.
    pub fn load(&self) -> Result<StaticKeypair, KeyError> {
        let secret = self.0.load()?;
        Ok(StaticKeypair::from_secret(&secret))
    }

    /// The key the coordinators rotate to: the same format beside this
    /// file, with `.next` appended to its name. While it exists, replicas
    /// announce its public half to nodes (docs/ops/key-rotation.md).
    #[must_use]
    pub fn next(&self) -> Self {
        Self::from(self.0.with_suffix(".next"))
    }

    /// Reads the key when the file exists.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the file exists but cannot be used.
    pub fn load_if_present(&self) -> Result<Option<StaticKeypair>, KeyError> {
        match self.load() {
            Ok(key) => Ok(Some(key)),
            Err(KeyError::Missing { .. }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Ends a rotation: the next key ([`Self::next`]) replaces this one,
    /// which is gone afterwards. Checks the next key loads first.
    ///
    /// # Errors
    ///
    /// [`KeyError::Missing`] when no rotation is under way, [`KeyError`]
    /// when the next key cannot be used or the rename fails.
    pub fn promote_next(&self) -> Result<StaticKeypair, KeyError> {
        let next = self.next();
        let key = next.load()?;
        fs::rename(&next.0.path, &self.0.path).map_err(|source| self.0.io("replace", source))?;
        Ok(key)
    }

    /// Deletes the file (a rotation given up).
    ///
    /// # Errors
    ///
    /// [`KeyError::Io`].
    pub fn remove(&self) -> Result<(), KeyError> {
        self.0.remove()
    }
}

/// Location of the integrations key file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegrationsKeyFile(SecretFile);

impl From<PathBuf> for IntegrationsKeyFile {
    fn from(path: PathBuf) -> Self {
        Self(SecretFile {
            path,
            header: "acequia-integrations-key v1 ",
        })
    }
}

impl IntegrationsKeyFile {
    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0.path
    }

    /// Writes `key` to a new file, creating private parent directories as
    /// needed.
    ///
    /// # Errors
    ///
    /// [`KeyError::Exists`] when the file exists, [`KeyError::Io`] when it
    /// cannot be written.
    pub fn create(&self, key: &IntegrationsKey) -> Result<(), KeyError> {
        self.0.create(&key.0)
    }

    /// Reads the key.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the file is missing, unreadable, accessible to
    /// other users (Unix) or malformed.
    pub fn load(&self) -> Result<IntegrationsKey, KeyError> {
        Ok(IntegrationsKey(self.0.load()?))
    }

    /// Reads the key, creating the file with a fresh key when it does not
    /// exist yet; whether it was created.
    ///
    /// # Errors
    ///
    /// [`KeyError`] as [`Self::load`] and [`Self::create`];
    /// [`KeyError::Io`] when no randomness is available.
    pub fn load_or_create(&self) -> Result<(IntegrationsKey, bool), KeyError> {
        match self.load() {
            Ok(key) => Ok((key, false)),
            Err(KeyError::Missing { .. }) => {
                let key = IntegrationsKey::generate().map_err(|error| KeyError::Io {
                    op: "generate a key for",
                    path: self.0.path.clone(),
                    source: io::Error::other(error),
                })?;
                self.create(&key)?;
                Ok((key, true))
            }
            Err(error) => Err(error),
        }
    }

    /// Deletes the file (a key another replica's did not match).
    ///
    /// # Errors
    ///
    /// [`KeyError::Io`].
    pub fn remove(&self) -> Result<(), KeyError> {
        self.0.remove()
    }

    /// Where a rotation keeps the new key until the secrets are re-sealed
    /// under it: this file's name with `.next` appended.
    #[must_use]
    pub fn next(&self) -> Self {
        Self::from(self.0.with_suffix(".next"))
    }

    /// Ends a rotation: the next key ([`Self::next`]) replaces this one.
    ///
    /// # Errors
    ///
    /// [`KeyError::Missing`] when there is no next key, [`KeyError`] when
    /// it cannot be used or the rename fails.
    pub fn promote_next(&self) -> Result<IntegrationsKey, KeyError> {
        let next = self.next();
        let key = next.load()?;
        fs::rename(&next.0.path, &self.0.path).map_err(|source| self.0.io("replace", source))?;
        Ok(key)
    }
}

/// The key webhook signing secrets are sealed under (ChaCha20-Poly1305,
/// a random nonce per seal, the webhook's id as associated data, so a
/// sealed secret moved to another row does not open). Wiped on drop.
#[derive(Clone)]
pub struct IntegrationsKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for IntegrationsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IntegrationsKey(<redacted>)")
    }
}

/// A sealed secret did not open: another key, or a corrupt value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a sealed secret does not open with integrations.key")]
pub struct UnsealError;

/// Bytes of the nonce in front of a sealed value.
const NONCE_LEN: usize = 12;

impl IntegrationsKey {
    /// A fresh random key.
    ///
    /// # Errors
    ///
    /// When the operating system has no randomness.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut())?;
        Ok(Self(key))
    }

    /// The key from its 32 bytes (tests and tools).
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// A value the database keeps so replicas can tell they hold the same
    /// key without storing it.
    #[must_use]
    pub fn check(&self) -> [u8; 32] {
        blake3::derive_key("acequia 2026-12-16 integrations key check", self.0.as_ref())
    }

    fn cipher(&self) -> ring::aead::LessSafeKey {
        let unbound = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, self.0.as_ref())
            .expect("invariant: ChaCha20-Poly1305 keys are 32 bytes");
        ring::aead::LessSafeKey::new(unbound)
    }

    /// Seals `secret` bound to `context`: nonce, ciphertext and tag.
    ///
    /// # Errors
    ///
    /// When the operating system has no randomness.
    ///
    /// # Panics
    ///
    /// Never: secrets are far below the AEAD's length limit.
    pub fn seal(&self, context: &[u8], secret: &[u8]) -> Result<Vec<u8>, getrandom::Error> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce)?;
        let mut sealed = Vec::with_capacity(NONCE_LEN + secret.len() + 16);
        sealed.extend_from_slice(&nonce);
        let mut body = Zeroizing::new(secret.to_vec());
        let tag = self
            .cipher()
            .seal_in_place_separate_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(context),
                body.as_mut_slice(),
            )
            .expect("invariant: secrets are far below the AEAD length limit");
        sealed.extend_from_slice(&body);
        sealed.extend_from_slice(tag.as_ref());
        Ok(sealed)
    }

    /// Opens what [`Self::seal`] made for `context`.
    ///
    /// # Errors
    ///
    /// [`UnsealError`] for another key, another context or a corrupt value.
    pub fn open(&self, context: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, UnsealError> {
        let (nonce, body) = sealed.split_at_checked(NONCE_LEN).ok_or(UnsealError)?;
        let nonce = <[u8; NONCE_LEN]>::try_from(nonce).map_err(|_| UnsealError)?;
        let mut body = Zeroizing::new(body.to_vec());
        let plain = self
            .cipher()
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(context),
                body.as_mut_slice(),
            )
            .map_err(|_| UnsealError)?;
        Ok(Zeroizing::new(plain.to_vec()))
    }
}

/// A file holding one 32-byte secret after a format header.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SecretFile {
    path: PathBuf,
    header: &'static str,
}

impl SecretFile {
    /// This file's path with `suffix` appended to its name.
    fn with_suffix(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(suffix);
        PathBuf::from(name)
    }

    fn create(&self, secret: &[u8; 32]) -> Result<(), KeyError> {
        if let Some(dir) = self.path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            create_private_dir(dir)?;
        }
        let mut file = open_new_private(&self.path).map_err(|source| {
            if source.kind() == io::ErrorKind::AlreadyExists {
                KeyError::Exists {
                    path: self.path.clone(),
                }
            } else {
                self.io("create", source)
            }
        })?;
        let mut line = Zeroizing::new(Vec::with_capacity(self.header.len() + 65));
        line.extend_from_slice(self.header.as_bytes());
        for &byte in secret {
            line.extend_from_slice(&hex_pair(byte));
        }
        line.push(b'\n');
        file.write_all(&line)
            .and_then(|()| file.sync_all())
            .map_err(|source| self.io("write", source))
    }

    fn load(&self) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        let text = fs::read(&self.path).map(Zeroizing::new).map_err(|source| {
            if source.kind() == io::ErrorKind::NotFound {
                KeyError::Missing {
                    path: self.path.clone(),
                }
            } else {
                self.io("read", source)
            }
        })?;
        self.check_permissions()?;
        let malformed = || KeyError::Malformed {
            path: self.path.clone(),
        };
        let hex = text
            .trim_ascii_end()
            .strip_prefix(self.header.as_bytes())
            .ok_or_else(|| {
                acequia_core::format::newer_version(self.header.as_bytes(), &text).map_or_else(
                    malformed,
                    |found| KeyError::NewerVersion {
                        path: self.path.clone(),
                        found,
                    },
                )
            })?;
        if hex.len() != 64 {
            return Err(malformed());
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        for (byte, pair) in secret.iter_mut().zip(hex.chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| malformed())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| malformed())?;
        }
        Ok(secret)
    }

    fn remove(&self) -> Result<(), KeyError> {
        fs::remove_file(&self.path).map_err(|source| self.io("remove", source))
    }

    fn io(&self, op: &'static str, source: io::Error) -> KeyError {
        KeyError::Io {
            op,
            path: self.path.clone(),
            source,
        }
    }

    #[cfg(unix)]
    fn check_permissions(&self) -> Result<(), KeyError> {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&self.path)
            .map_err(|source| self.io("inspect", source))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(KeyError::Permissions {
                path: self.path.clone(),
                mode: mode & 0o777,
            });
        }
        Ok(())
    }

    // istmo gap: no owner-only ACL helper for Windows yet (see the module
    // documentation); the state directory's ACL protects the file.
    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "same signature as the Unix check; Windows relies on the state directory ACL"
    )]
    fn check_permissions(&self) -> Result<(), KeyError> {
        Ok(())
    }
}

/// Creates `dir` and its parents; on Unix the directories it creates are
/// `0700`.
///
/// # Errors
///
/// [`KeyError::Io`] when a directory cannot be created.
pub fn create_private_dir(dir: &Path) -> Result<(), KeyError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|source| KeyError::Io {
        op: "create directory",
        path: dir.to_owned(),
        source,
    })
}

fn hex_pair(byte: u8) -> [u8; 2] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    [
        DIGITS[usize::from(byte >> 4)],
        DIGITS[usize::from(byte & 0x0f)],
    ]
}

/// Copies the file at `from` to a new file `to` readable by its owner only
/// (`0600` on Unix): key files and database copies in backups. Creates the
/// parent directories (`0700`); refuses to overwrite `to`.
///
/// # Errors
///
/// [`KeyError::Exists`] when `to` exists, [`KeyError::Io`] otherwise.
pub fn copy_private(from: &Path, to: &Path) -> Result<(), KeyError> {
    if let Some(dir) = to.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        create_private_dir(dir)?;
    }
    let io = |op, path: &Path| {
        let path = path.to_owned();
        move |source| KeyError::Io { op, path, source }
    };
    let mut source = fs::File::open(from).map_err(io("read", from))?;
    let mut target = open_new_private(to).map_err(|source| {
        if source.kind() == io::ErrorKind::AlreadyExists {
            KeyError::Exists {
                path: to.to_owned(),
            }
        } else {
            io("create", to)(source)
        }
    })?;
    io::copy(&mut source, &mut target)
        .and_then(|_| target.sync_all())
        .map_err(io("write", to))
}

fn open_new_private(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_round_trips_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let file = OrgKeyFile::from(dir.path().join("state").join("org.key"));
        let key = OrgSigningKey::generate().unwrap();
        file.create(&key).unwrap();
        assert_eq!(file.load().unwrap().public_key(), key.public_key());
        assert!(matches!(file.create(&key), Err(KeyError::Exists { .. })));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(file.path()), 0o600);
            assert_eq!(mode(&dir.path().join("state")), 0o700);
            fs::set_permissions(file.path(), fs::Permissions::from_mode(0o644)).unwrap();
            assert!(matches!(file.load(), Err(KeyError::Permissions { .. })));
        }
    }

    #[test]
    fn next_keys_sit_beside_and_replace_the_current_ones() {
        let dir = tempfile::tempdir().unwrap();
        let file = TransportKeyFile::from(dir.path().join("coordinator.key"));
        file.create(&StaticKeypair::from_secret(&[1; 32])).unwrap();
        assert_eq!(file.next().path(), dir.path().join("coordinator.key.next"));
        assert!(file.next().load_if_present().unwrap().is_none());
        assert!(matches!(file.promote_next(), Err(KeyError::Missing { .. })));
        let next = StaticKeypair::from_secret(&[2; 32]);
        file.next().create(&next).unwrap();
        assert_eq!(
            file.promote_next().unwrap().coordinator_key(),
            next.coordinator_key()
        );
        assert_eq!(
            file.load().unwrap().coordinator_key(),
            next.coordinator_key()
        );
        assert!(file.next().load_if_present().unwrap().is_none());

        let integrations = IntegrationsKeyFile::from(dir.path().join("integrations.key"));
        let (old, _) = integrations.load_or_create().unwrap();
        let new = IntegrationsKey::generate().unwrap();
        integrations.next().create(&new).unwrap();
        assert_eq!(integrations.promote_next().unwrap().check(), new.check());
        assert_ne!(integrations.load().unwrap().check(), old.check());
    }

    #[test]
    fn integrations_key_seals_per_context_and_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = IntegrationsKeyFile::from(dir.path().join("state").join("integrations.key"));
        let (key, created) = file.load_or_create().unwrap();
        assert!(created);
        let (again, created) = file.load_or_create().unwrap();
        assert!(!created);
        assert_eq!(key.check(), again.check());
        let sealed = key.seal(b"webhook-1", b"secret bytes").unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        assert_eq!(
            again.open(b"webhook-1", &sealed).unwrap().as_slice(),
            b"secret bytes"
        );
        assert_eq!(key.open(b"webhook-2", &sealed), Err(UnsealError));
        let other = IntegrationsKey::generate().unwrap();
        assert_eq!(other.open(b"webhook-1", &sealed), Err(UnsealError));
        assert_ne!(other.check(), key.check());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(file.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn transport_key_round_trips_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let file = TransportKeyFile::from(dir.path().join("state").join("coordinator.key"));
        let key = StaticKeypair::generate().unwrap();
        file.create(&key).unwrap();
        assert_eq!(file.load().unwrap().public(), key.public());
        assert!(matches!(file.create(&key), Err(KeyError::Exists { .. })));
        // An organization key file is not a transport key file.
        let org = OrgKeyFile::from(dir.path().join("org.key"));
        org.create(&OrgSigningKey::generate().unwrap()).unwrap();
        assert!(matches!(
            TransportKeyFile::from(org.path().to_owned()).load(),
            Err(KeyError::Malformed { .. })
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(file.path(), fs::Permissions::from_mode(0o640)).unwrap();
            assert!(matches!(file.load(), Err(KeyError::Permissions { .. })));
        }
    }

    #[test]
    fn missing_and_malformed_files_fail() {
        let dir = tempfile::tempdir().unwrap();
        let file = OrgKeyFile::from(dir.path().join("org.key"));
        assert!(matches!(file.load(), Err(KeyError::Missing { .. })));
        open_new_private(file.path())
            .unwrap()
            .write_all(b"acequia-org-key v1 zz\n")
            .unwrap();
        assert!(matches!(file.load(), Err(KeyError::Malformed { .. })));
    }

    /// The key files' one-line format is frozen (docs/compatibility.md).
    #[test]
    fn key_files_are_frozen() {
        use acequia_core::golden::{self, Form};
        let dir = tempfile::tempdir().unwrap();
        let org = OrgKeyFile::from(dir.path().join("org.key"));
        org.create(&OrgSigningKey::from_secret(&[1; 32])).unwrap();
        let transport = TransportKeyFile::from(dir.path().join("coordinator.key"));
        transport
            .create(&StaticKeypair::from_secret(&[2; 32]))
            .unwrap();
        let integrations = IntegrationsKeyFile::from(dir.path().join("integrations.key"));
        integrations
            .create(&IntegrationsKey::from_bytes([3; 32]))
            .unwrap();
        let line = |path: &Path| {
            let mut text = fs::read(path).unwrap();
            assert_eq!(text.pop(), Some(b'\n'));
            text
        };
        let entries = [
            ("org.key".to_owned(), line(org.path())),
            ("coordinator.key".to_owned(), line(transport.path())),
            ("integrations.key".to_owned(), line(integrations.path())),
        ];
        let reencode = |bytes: &[u8]| {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("key");
            let mut file = open_new_private(&path).map_err(|e| e.to_string())?;
            file.write_all(bytes).map_err(|e| e.to_string())?;
            file.write_all(b"\n").map_err(|e| e.to_string())?;
            let again = dir.path().join("again");
            if let Ok(key) = OrgKeyFile::from(path.clone()).load() {
                OrgKeyFile::from(again.clone()).create(&key)
            } else if let Ok(key) = TransportKeyFile::from(path.clone()).load() {
                TransportKeyFile::from(again.clone()).create(&key)
            } else {
                let key = IntegrationsKeyFile::from(path)
                    .load()
                    .map_err(|e| e.to_string())?;
                IntegrationsKeyFile::from(again.clone()).create(&key)
            }
            .map_err(|e| e.to_string())?;
            Ok(line(&again))
        };
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/key_files.txt");
        golden::check(
            &fixture,
            "Coordinator key files (org.key, coordinator.key, integrations.key), one line each.",
            Form::Text,
            &entries,
            &reencode,
        )
        .unwrap_or_else(|report| panic!("{report}"));
    }

    /// A key file a newer acequia wrote is refused as such, and the
    /// integrations key is not replaced by a fresh one.
    #[test]
    fn newer_key_files_are_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("integrations.key");
        let newer = format!("acequia-integrations-key v2 {}\n", "00".repeat(32));
        open_new_private(&path)
            .unwrap()
            .write_all(newer.as_bytes())
            .unwrap();
        let file = IntegrationsKeyFile::from(path.clone());
        assert!(matches!(
            file.load_or_create(),
            Err(KeyError::NewerVersion { found: 2, .. })
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), newer);
        let org = dir.path().join("org.key");
        open_new_private(&org)
            .unwrap()
            .write_all(b"acequia-org-key v7 later\n")
            .unwrap();
        assert!(matches!(
            OrgKeyFile::from(org).load(),
            Err(KeyError::NewerVersion { found: 7, .. })
        ));
    }
}
