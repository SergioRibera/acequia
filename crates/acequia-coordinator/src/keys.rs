//! The organization signing key on disk.
//!
//! The key lives in a file of its own in the state directory, never in the
//! database: a database dump or replica does not carry it, and the file is
//! created `0600` inside a `0700` directory on Unix. Format: one line
//! `acequia-org-key v1 <64 hex digits>`.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use acequia_core::OrgSigningKey;

const HEADER: &str = "acequia-org-key v1 ";

/// Why the key file could not be written or read.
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
pub struct OrgKeyFile {
    path: PathBuf,
}

impl From<PathBuf> for OrgKeyFile {
    fn from(path: PathBuf) -> Self {
        Self { path }
    }
}

impl OrgKeyFile {
    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes `key` to a new file, creating private parent directories as
    /// needed.
    ///
    /// # Errors
    ///
    /// [`KeyError::Exists`] when the file exists, [`KeyError::Io`] when it
    /// cannot be written.
    pub fn create(&self, key: &OrgSigningKey) -> Result<(), KeyError> {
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
        let mut secret = key.to_secret();
        let mut line = Vec::with_capacity(HEADER.len() + 65);
        line.extend_from_slice(HEADER.as_bytes());
        for byte in secret {
            line.extend_from_slice(&hex_pair(byte));
        }
        line.push(b'\n');
        let written = file.write_all(&line).and_then(|()| file.sync_all());
        // Overwrite the secret's copies before freeing them.
        line.fill(0);
        secret.fill(0);
        written.map_err(|source| self.io("write", source))
    }

    /// Reads the key.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the file is missing, unreadable, accessible to
    /// other users (Unix) or malformed.
    pub fn load(&self) -> Result<OrgSigningKey, KeyError> {
        let text = fs::read_to_string(&self.path).map_err(|source| {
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
        let hex = text.trim_end().strip_prefix(HEADER).ok_or_else(malformed)?;
        if hex.len() != 64 {
            return Err(malformed());
        }
        let mut secret = [0u8; 32];
        for (byte, pair) in secret.iter_mut().zip(hex.as_bytes().chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| malformed())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| malformed())?;
        }
        let key = OrgSigningKey::from_secret(&secret);
        secret.fill(0);
        Ok(key)
    }

    /// Deletes the file (used to undo a failed `init`).
    pub(crate) fn remove(&self) -> Result<(), KeyError> {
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
