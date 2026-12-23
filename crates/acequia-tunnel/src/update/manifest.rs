//! The release manifest (`latest.json`) and the keys its signature is
//! checked against.
//!
//! `latest.json.sig` holds one base64 Ed25519 signature per line, each over
//! [`SIGNED_PREFIX`] followed by the manifest's exact bytes. One line must
//! verify with one pinned key; several of each let a key be replaced.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, VerifyingKey};
use semver::Version;
use serde::Deserialize;

/// What a manifest's signature covers before the manifest itself, so a
/// signature made for anything else never passes for one.
pub const SIGNED_PREFIX: &[u8] = b"acequia-release-manifest-v1\n";
/// Signature lines read; the rest are ignored.
const MAX_SIGNATURES: usize = 8;
/// The public keys this build trusts, one per line: set when compiling, so
/// neither a configuration nor the environment of an installed service can
/// change them. Empty in builds made without them.
const PINNED: &str = match option_env!("ACEQUIA_UPDATE_PUBLIC_KEY") {
    Some(keys) => keys,
    None => "",
};
/// Longest page address taken from a manifest.
const MAX_PAGE_LEN: usize = 512;

/// Why a manifest is not used.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    /// No signature line verifies with a pinned key.
    #[error("no signature by a pinned release key")]
    Signature,
    /// It is not the JSON this version reads.
    #[error("malformed release manifest")]
    Json(#[from] serde_json::Error),
    /// Its version is not semantic versioning.
    #[error("the manifest's version is not a version")]
    Version(#[from] semver::Error),
    /// It names no package, or several, for this installation.
    #[error("{found} packages for {target}")]
    Package {
        /// What was looked for.
        target: PackageTarget,
        /// How many match.
        found: usize,
    },
    /// The package's hash is not 64 hex digits.
    #[error("the package's SHA-256 is malformed")]
    Hash,
}

/// A line of the pinned keys that is not a key.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("line {line} is not a base64 Ed25519 public key")]
pub struct ReleaseKeyError {
    /// The line, from 1.
    line: usize,
}

/// The public keys release manifests are checked against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReleaseKeys(Vec<VerifyingKey>);

impl ReleaseKeys {
    /// The keys pinned in this build (`ACEQUIA_UPDATE_PUBLIC_KEY` when it
    /// was compiled).
    ///
    /// # Errors
    ///
    /// [`ReleaseKeyError`] when it was compiled with something else (the
    /// release workflow refuses to).
    pub fn pinned() -> Result<Self, ReleaseKeyError> {
        Self::parse(PINNED)
    }

    /// Reads one base64 key per line; blank lines and `#` comments aside.
    ///
    /// # Errors
    ///
    /// [`ReleaseKeyError`] naming the first line that is not a key.
    pub fn parse(text: &str) -> Result<Self, ReleaseKeyError> {
        text.lines()
            .enumerate()
            .map(|(index, line)| (index + 1, line.trim()))
            .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
            .map(|(line, text)| {
                STANDARD
                    .decode(text)
                    .ok()
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                    .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
                    .filter(|key| !key.is_weak())
                    .ok_or(ReleaseKeyError { line })
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }

    /// Whether no key is pinned: nothing can be verified.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Checks that `signatures` (the `.sig` file) holds a signature of
    /// `manifest` by one of the keys.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Signature`] when none does.
    pub fn verify(&self, manifest: &[u8], signatures: &[u8]) -> Result<(), ManifestError> {
        let signed = [SIGNED_PREFIX, manifest].concat();
        let text = std::str::from_utf8(signatures).map_err(|_| ManifestError::Signature)?;
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .take(MAX_SIGNATURES)
            .filter_map(|line| STANDARD.decode(line).ok())
            .filter_map(|bytes| Signature::from_slice(&bytes).ok())
            .any(|signature| {
                self.0
                    .iter()
                    .any(|key| key.verify_strict(&signed, &signature).is_ok())
            })
            .then_some(())
            .ok_or(ManifestError::Signature)
    }
}

impl From<Vec<VerifyingKey>> for ReleaseKeys {
    fn from(keys: Vec<VerifyingKey>) -> Self {
        Self(keys)
    }
}

/// A release, as `latest.json` describes it. Fields this version does not
/// know are ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    /// Its version.
    pub version: Version,
    page: String,
    assets: Vec<Asset>,
}

/// `latest.json`, the fields read.
#[derive(Deserialize)]
struct ManifestFile {
    version: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    assets: Vec<Asset>,
}

/// A file of the release.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Asset {
    product: String,
    platform: String,
    arch: String,
    kind: String,
    url: String,
    size: u64,
    sha256: String,
}

impl Manifest {
    /// Reads a manifest whose signature was checked, or one nothing but a
    /// version is taken from.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Json`] or [`ManifestError::Version`].
    pub fn parse(bytes: &[u8]) -> Result<Self, ManifestError> {
        let file: ManifestFile = serde_json::from_slice(bytes)?;
        Ok(Self {
            version: Version::parse(&file.version)?,
            page: file.url,
            assets: file.assets,
        })
    }

    /// The release's page, when it is an ordinary https address.
    #[must_use]
    pub fn page(&self) -> Option<&str> {
        let page = self.page.as_str();
        (page.starts_with("https://")
            && page.len() <= MAX_PAGE_LEN
            && page.bytes().all(|byte| byte.is_ascii_graphic()))
        .then_some(page)
    }

    /// The one package of the release for `target`.
    ///
    /// # Errors
    ///
    /// [`ManifestError::Package`] when none or several match,
    /// [`ManifestError::Hash`] when its hash is malformed.
    pub fn package(&self, target: PackageTarget) -> Result<Package, ManifestError> {
        let matching: Vec<&Asset> = self
            .assets
            .iter()
            .filter(|asset| {
                asset.product == target.product.as_str()
                    && asset.platform == target.platform
                    && asset.arch == target.arch
                    && asset.kind == target.kind.as_str()
            })
            .collect();
        let [asset] = matching.as_slice() else {
            return Err(ManifestError::Package {
                target,
                found: matching.len(),
            });
        };
        Ok(Package {
            url: asset.url.clone(),
            size: asset.size,
            sha256: sha256(&asset.sha256).ok_or(ManifestError::Hash)?,
        })
    }
}

/// 64 hex digits as bytes.
fn sha256(text: &str) -> Option<[u8; 32]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != 32 {
        return None;
    }
    let mut hash = [0u8; 32];
    for (byte, pair) in hash.iter_mut().zip(pairs) {
        let mut value = 0;
        for &digit in pair {
            value = value * 16 + char::from(digit).to_digit(16)?;
        }
        *byte = u8::try_from(value).ok()?;
    }
    Some(hash)
}

/// A package to download: where, and what it must be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Where the release keeps it.
    pub url: String,
    /// Its size, bytes.
    pub size: u64,
    /// Its SHA-256.
    pub sha256: [u8; 32],
}

/// Which package of a release an installation takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageTarget {
    /// The product installed.
    pub product: Product,
    /// `linux`, `macos` or `windows`.
    pub platform: &'static str,
    /// `x86_64` or `aarch64`.
    pub arch: &'static str,
    /// The format.
    pub kind: PackageKind,
}

impl PackageTarget {
    /// The package of `product` in format `kind` for this platform.
    #[must_use]
    pub const fn here(product: Product, kind: PackageKind) -> Self {
        Self {
            product,
            platform: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            kind,
        }
    }
}

impl std::fmt::Display for PackageTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} {} {}",
            self.product.as_str(),
            self.platform,
            self.arch,
            self.kind.as_str()
        )
    }
}

/// The products that carry the client service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    /// The app, the service and the command line.
    Client,
    /// The service and the command line.
    Node,
}

impl Product {
    /// Its name in the manifest.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Node => "node",
        }
    }
}

/// Package formats the service installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageKind {
    /// Debian and Ubuntu.
    Deb,
    /// Fedora, RHEL, openSUSE.
    Rpm,
    /// Arch Linux.
    Archlinux,
    /// macOS.
    Pkg,
    /// Windows Installer.
    Msi,
}

impl PackageKind {
    /// Its name in the manifest.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deb => "deb",
            Self::Rpm => "rpm",
            Self::Archlinux => "archlinux",
            Self::Pkg => "pkg",
            Self::Msi => "msi",
        }
    }

    /// The name a downloaded package gets: never the manifest's.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Deb => "acequia-update.deb",
            Self::Rpm => "acequia-update.rpm",
            Self::Archlinux => "acequia-update.pkg.tar.zst",
            Self::Pkg => "acequia-update.pkg",
            Self::Msi => "acequia-update.msi",
        }
    }
}
