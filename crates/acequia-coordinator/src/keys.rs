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
}

/// A file holding one 32-byte secret after a format header.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SecretFile {
    path: PathBuf,
    header: &'static str,
}

impl SecretFile {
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
            .ok_or_else(malformed)?;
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
}
