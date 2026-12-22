//! The device's X25519 static key on disk: one line
//! `acequia-device-key v1 <64 hex digits>`, created `0600` inside a `0700`
//! directory and refused when other users can read it (Unix), like the
//! coordinator's key files.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use acequia_core::StaticKeypair;
use zeroize::Zeroizing;

use super::{StateError, open_new_private};

const HEADER: &str = "acequia-device-key v1 ";

/// Location of the device key file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKeyFile {
    path: PathBuf,
}

impl From<PathBuf> for DeviceKeyFile {
    fn from(path: PathBuf) -> Self {
        Self { path }
    }
}

impl DeviceKeyFile {
    /// The file's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the key, or generates and writes one when the file does not
    /// exist.
    ///
    /// # Errors
    ///
    /// [`StateError`] when the file is unreadable, accessible to other
    /// users, malformed, or cannot be created.
    pub fn load_or_create(&self) -> Result<StaticKeypair, StateError> {
        match self.load() {
            Err(StateError::Missing { .. }) => {}
            other => return other,
        }
        let key = StaticKeypair::generate().map_err(StateError::Randomness)?;
        self.create(&key)?;
        tracing::info!(path = %self.path.display(), "device key created");
        Ok(key)
    }

    /// Reads the key.
    ///
    /// # Errors
    ///
    /// [`StateError::Missing`] when the file does not exist; otherwise as
    /// [`Self::load_or_create`].
    pub fn load(&self) -> Result<StaticKeypair, StateError> {
        // The file text and the decoded secret are wiped however this ends.
        let text = Zeroizing::new(fs::read_to_string(&self.path).map_err(|source| {
            if source.kind() == io::ErrorKind::NotFound {
                StateError::Missing {
                    path: self.path.clone(),
                }
            } else {
                StateError::io("read", &self.path, source)
            }
        })?);
        super::check_private(&self.path)?;
        let malformed = || StateError::Malformed {
            path: self.path.clone(),
        };
        let hex = text.trim_end().strip_prefix(HEADER).ok_or_else(|| {
            acequia_core::format::newer_version(HEADER.as_bytes(), text.as_bytes()).map_or_else(
                malformed,
                |found| StateError::NewerVersion {
                    path: self.path.clone(),
                    found,
                },
            )
        })?;
        if hex.len() != 64 {
            return Err(malformed());
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        for (byte, pair) in secret.iter_mut().zip(hex.as_bytes().chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| malformed())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| malformed())?;
        }
        Ok(StaticKeypair::from_secret(&secret))
    }

    /// Writes `key` to a new file.
    ///
    /// # Errors
    ///
    /// [`StateError::Exists`] when the file exists, [`StateError::Io`] when
    /// it cannot be written.
    pub fn create(&self, key: &StaticKeypair) -> Result<(), StateError> {
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            super::create_private_dir(dir)?;
        }
        let mut file = open_new_private(&self.path).map_err(|source| {
            if source.kind() == io::ErrorKind::AlreadyExists {
                StateError::Exists {
                    path: self.path.clone(),
                }
            } else {
                StateError::io("create", &self.path, source)
            }
        })?;
        let mut line = Zeroizing::new(Vec::with_capacity(HEADER.len() + 65));
        line.extend_from_slice(HEADER.as_bytes());
        for &byte in key.secret() {
            line.extend_from_slice(&hex_pair(byte));
        }
        line.push(b'\n');
        let written = file.write_all(&line).and_then(|()| file.sync_all());
        written.map_err(|source| StateError::io("write", &self.path, source))
    }

    /// Writes `key` in the place of whatever the file held, at once: a
    /// crash leaves the old key or the new one, never neither.
    ///
    /// # Errors
    ///
    /// [`StateError::NewerVersion`] when a newer acequia wrote the file (it
    /// is left as it is), [`StateError::Io`] when it cannot be written.
    pub fn replace(&self, key: &StaticKeypair) -> Result<(), StateError> {
        super::refuse_newer(&self.path, HEADER.as_bytes())?;
        let mut temporary = self.path.clone().into_os_string();
        temporary.push(".tmp");
        let temporary = Self::from(PathBuf::from(temporary));
        // A temporary file left by a crash is ours to replace.
        temporary.remove()?;
        temporary.create(key)?;
        temporary.rename_to(self)
    }

    /// Moves the key into the place of `to`, whose key is gone then.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`].
    pub(super) fn rename_to(&self, to: &Self) -> Result<(), StateError> {
        fs::rename(&self.path, &to.path)
            .map_err(|source| StateError::io("replace", &to.path, source))?;
        super::sync_parent(&to.path)
    }

    /// Deletes the key (logout). A missing file is fine.
    ///
    /// # Errors
    ///
    /// [`StateError::Io`] when the file exists but cannot be removed.
    pub fn remove(&self) -> Result<(), StateError> {
        super::remove_if_present(&self.path)
    }
}

fn hex_pair(byte: u8) -> [u8; 2] {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    [
        DIGITS[usize::from(byte >> 4)],
        DIGITS[usize::from(byte & 0x0f)],
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_once_and_reloads_the_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let file = DeviceKeyFile::from(dir.path().join("state").join("device.key"));
        let key = file.load_or_create().unwrap();
        assert_eq!(file.load_or_create().unwrap().public(), key.public());
        assert!(matches!(file.create(&key), Err(StateError::Exists { .. })));
        file.remove().unwrap();
        file.remove().unwrap();
        assert!(matches!(file.load(), Err(StateError::Missing { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn is_private_and_refused_when_readable_by_others() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let file = DeviceKeyFile::from(dir.path().join("state").join("device.key"));
        file.load_or_create().unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(file.path()), 0o600);
        assert_eq!(mode(&dir.path().join("state")), 0o700);
        for loose in [0o640, 0o604, 0o660] {
            fs::set_permissions(file.path(), fs::Permissions::from_mode(loose)).unwrap();
            assert!(
                matches!(file.load(), Err(StateError::Permissions { .. })),
                "{loose:o}"
            );
            // A loose file is never silently replaced either.
            assert!(matches!(
                file.load_or_create(),
                Err(StateError::Permissions { .. })
            ));
        }
    }

    #[test]
    fn malformed_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        for bad in [
            "acequia-device-key v1 zz\n".to_owned(),
            format!("acequia-coordinator-key v1 {}\n", "0".repeat(64)),
            format!("acequia-device-key v1 {}\n", "0".repeat(62)),
        ] {
            let _ = fs::remove_file(&path);
            open_new_private(&path)
                .unwrap()
                .write_all(bad.as_bytes())
                .unwrap();
            assert!(
                matches!(
                    DeviceKeyFile::from(path.clone()).load(),
                    Err(StateError::Malformed { .. })
                ),
                "{bad}"
            );
        }
    }

    /// A key a newer acequia wrote is refused as such and left in place.
    #[test]
    fn newer_files_are_refused_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.key");
        let newer = format!("acequia-device-key v2 {}\n", "0".repeat(64));
        open_new_private(&path)
            .unwrap()
            .write_all(newer.as_bytes())
            .unwrap();
        let file = DeviceKeyFile::from(path.clone());
        assert!(matches!(
            file.load(),
            Err(StateError::NewerVersion { found: 2, .. })
        ));
        assert!(matches!(
            file.load_or_create(),
            Err(StateError::NewerVersion { found: 2, .. })
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), newer);
    }
}
