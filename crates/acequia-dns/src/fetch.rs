//! Downloads of pinned blocklists with an on-disk cache keyed by content
//! hash. A list is downloaded once per pinned hash: when the coordinator pins
//! new content, the next load fetches it; otherwise the cached copy is
//! verified and reused, also across restarts and when the list host is down.
//!
//! Logs and errors name a list by its scheme and host only: paths and
//! queries may carry access tokens. Nodes download only from public
//! addresses unless configured otherwise ([`FetchConfig::public_only`]): a
//! list URL (or a redirect, or a name that resolves) pointing at loopback,
//! the LAN, link-local cloud metadata or the mesh is refused.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use acequia_core::BlocklistRef;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, Url, redirect};

use crate::blocklist::{self, Blocklist, BlocklistError};

/// Download limits and cache location.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FetchConfig {
    /// Directory of cached lists, one file per content hash.
    pub cache_dir: PathBuf,
    /// Largest list accepted, bytes.
    pub max_bytes: u64,
    /// Connection timeout.
    pub connect_timeout: Duration,
    /// Timeout of a whole download.
    pub timeout: Duration,
    /// Download only from public unicast addresses: URLs, redirects and
    /// resolved names pointing at loopback, private, link-local, shared
    /// (CGNAT, the mesh's alias range), unique local (the mesh's ULAs),
    /// multicast or reserved addresses are refused, and no proxy is used.
    /// For nodes, whose lists are named by the coordinator.
    pub public_only: bool,
}

impl FetchConfig {
    /// Defaults (64 MiB, 10 s to connect, 120 s per download, any
    /// destination) caching in `cache_dir`.
    #[must_use]
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            max_bytes: 64 * 1024 * 1024,
            connect_timeout: Duration::from_secs(10),
            timeout: Duration::from_secs(120),
            public_only: false,
        }
    }

    /// The defaults for a node: as [`FetchConfig::new`], downloading only
    /// from public addresses.
    #[must_use]
    pub fn node(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            public_only: true,
            ..Self::new(cache_dir)
        }
    }
}

/// A list URL as logs and errors show it: scheme, host and port, without
/// the path and query (which may carry access tokens).
#[derive(Clone, Copy, Debug)]
pub struct UrlOrigin<'a>(pub &'a str);

impl fmt::Display for UrlOrigin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Ok(url) = Url::parse(self.0) else {
            return f.write_str("<invalid URL>");
        };
        let Some(host) = url.host_str() else {
            return write!(f, "{}:", url.scheme());
        };
        write!(f, "{}://{host}", url.scheme())?;
        match url.port() {
            Some(port) => write!(f, ":{port}"),
            None => Ok(()),
        }
    }
}

/// Whether a download may go to `addr` when only public destinations are
/// allowed.
#[must_use]
pub fn is_public_destination(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let segments = v6.segments();
            let reserved = v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                // Unique local (fc00::/7) and link-local (fe80::/10).
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                // Site-local (fec0::/10, deprecated).
                || segments[0] & 0xffc0 == 0xfec0
                // IPv4-compatible (::/96) and discard (100::/64).
                || segments[..6] == [0; 6]
                || segments[..4] == [0x100, 0, 0, 0]
                // NAT64 (64:ff9b::/96, 64:ff9b:1::/48): they reach IPv4
                // destinations this check cannot see.
                || segments[..2] == [0x64, 0xff9b]
                // Teredo (2001::/32), documentation (2001:db8::/32) and
                // 6to4 (2002::/16): tunnels to IPv4, or not routed.
                || segments[..2] == [0x2001, 0]
                || segments[..2] == [0x2001, 0xdb8]
                || segments[0] == 0x2002;
            !reserved
        }
    }
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    let reserved = a == 0
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_documentation()
        // Shared address space (100.64.0.0/10): CGNAT and the mesh aliases.
        || (a == 100 && b & 0xc0 == 64)
        // IETF protocol assignments (192.0.0.0/24).
        || (a == 192 && b == 0 && c == 0)
        // Benchmarking (198.18.0.0/15).
        || (a == 198 && b & 0xfe == 18)
        // Reserved (240.0.0.0/4).
        || a >= 240;
    !reserved
}

/// Resolves names with the system resolver and keeps only public
/// addresses.
#[derive(Debug)]
struct PublicResolver;

/// Why a name was not resolved to a destination.
#[derive(Debug, thiserror::Error)]
#[error("{name} has no public address")]
struct NoPublicAddress {
    name: String,
}

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|addr| is_public_destination(addr.ip()))
                .collect();
            if resolved.is_empty() {
                return Err(NoPublicAddress { name: host }.into());
            }
            Ok(Box::new(resolved.into_iter()) as Addrs)
        })
    }
}

/// Whether `url` names a literal address that is not public (names are
/// checked when they resolve).
fn literal_is_private(url: &Url) -> bool {
    url.host_str()
        .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
        .and_then(|host| host.parse::<IpAddr>().ok())
        .is_some_and(|addr| !is_public_destination(addr))
}

/// Why a list could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// The HTTP client could not be created (TLS setup).
    #[error("cannot create the HTTP client")]
    Client(#[source] reqwest::Error),
    /// The URL is not an `http` or `https` URL.
    #[error("blocklist URL {url} is not http(s)")]
    UnsupportedUrl {
        /// The rejected URL's scheme and host ([`UrlOrigin`]).
        url: String,
    },
    /// The URL names an address that is not public, and the fetcher only
    /// downloads from public ones ([`FetchConfig::public_only`]).
    #[error("blocklist {url} is not on a public address")]
    PrivateDestination {
        /// The list URL's scheme and host ([`UrlOrigin`]).
        url: String,
    },
    /// The request failed (connection, TLS, timeout, body, a name without
    /// public addresses or a redirect to a private one).
    #[error("downloading blocklist {url} failed")]
    Request {
        /// The list URL's scheme and host ([`UrlOrigin`]).
        url: String,
        /// Cause.
        #[source]
        source: reqwest::Error,
    },
    /// The server answered with a non-success status.
    #[error("blocklist {url} answered HTTP {status}")]
    Status {
        /// The list URL's scheme and host ([`UrlOrigin`]).
        url: String,
        /// HTTP status code.
        status: u16,
    },
    /// The list is larger than [`FetchConfig::max_bytes`].
    #[error("blocklist {url} exceeds {limit} bytes")]
    TooLarge {
        /// The list URL's scheme and host ([`UrlOrigin`]).
        url: String,
        /// Configured limit.
        limit: u64,
    },
    /// The downloaded content is not the pinned one.
    #[error(transparent)]
    Verify(#[from] BlocklistError),
    /// Reading or writing the cache failed.
    #[error("blocklist cache {path} failed")]
    Cache {
        /// File or directory involved.
        path: PathBuf,
        /// Cause.
        #[source]
        source: io::Error,
    },
    /// The parsing thread panicked.
    #[error("parsing blocklist {url} failed")]
    Parse {
        /// The list URL's scheme and host ([`UrlOrigin`]).
        url: String,
        /// Cause.
        #[source]
        source: tokio::task::JoinError,
    },
}

/// Result of loading several lists: the ones that loaded and why the others
/// did not. Callers apply what loaded and retry the failures later.
#[derive(Debug, Default)]
pub struct Loaded {
    /// Verified, parsed lists.
    pub lists: Vec<Blocklist>,
    /// Lists that could not be loaded.
    pub failures: Vec<(BlocklistRef, FetchError)>,
}

/// Downloads and caches pinned blocklists.
#[derive(Clone, Debug)]
pub struct Fetcher {
    client: Client,
    config: FetchConfig,
}

/// Redirects followed per download.
const MAX_REDIRECTS: usize = 5;

impl Fetcher {
    /// Fetcher with its own HTTP client.
    ///
    /// # Errors
    ///
    /// [`FetchError::Client`] when the HTTP client cannot be built.
    pub fn new(config: FetchConfig) -> Result<Self, FetchError> {
        let public_only = config.public_only;
        let redirects = redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else if public_only && literal_is_private(attempt.url()) {
                attempt.error("redirect to an address that is not public")
            } else {
                attempt.follow()
            }
        });
        let mut builder = Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.timeout)
            .redirect(redirects)
            .user_agent(concat!("acequia-dns/", env!("CARGO_PKG_VERSION")));
        if public_only {
            // A proxy would resolve and connect on the fetcher's behalf.
            builder = builder.dns_resolver(Arc::new(PublicResolver)).no_proxy();
        }
        let client = builder.build().map_err(FetchError::Client)?;
        Ok(Self { client, config })
    }

    /// Loads one list: from the cache when a copy with the pinned hash is
    /// there, otherwise downloaded, verified and cached.
    ///
    /// # Errors
    ///
    /// Any [`FetchError`]; a corrupt cached copy is not an error (it is
    /// replaced by a fresh download).
    pub async fn load(&self, reference: &BlocklistRef) -> Result<Blocklist, FetchError> {
        let content = if let Some(content) = self.read_cached(reference).await? {
            content
        } else {
            let content = self.download(&reference.url).await?;
            blocklist::verify(reference, &content)?;
            self.write_cached(reference, &content).await?;
            content
        };
        let owned = reference.clone();
        tokio::task::spawn_blocking(move || Blocklist::load(&owned, &content))
            .await
            .map_err(|source| FetchError::Parse {
                url: UrlOrigin(&reference.url).to_string(),
                source,
            })?
            .map_err(FetchError::from)
    }

    /// Loads every list, one after another (lists are large; downloading
    /// them in parallel would only multiply peak memory).
    pub async fn load_all<'a>(
        &self,
        references: impl IntoIterator<Item = &'a BlocklistRef>,
    ) -> Loaded {
        let mut loaded = Loaded::default();
        for reference in references {
            match self.load(reference).await {
                Ok(list) => loaded.lists.push(list),
                Err(error) => {
                    tracing::warn!(url = %UrlOrigin(&reference.url), %error, "blocklist not loaded");
                    loaded.failures.push((reference.clone(), error));
                }
            }
        }
        loaded
    }

    /// Deletes cached lists that are not in `keep`. Returns how many files
    /// were removed.
    ///
    /// # Errors
    ///
    /// [`FetchError::Cache`] when the cache directory cannot be read or a
    /// file cannot be removed.
    pub async fn prune(&self, keep: &BTreeSet<BlocklistRef>) -> Result<usize, FetchError> {
        let dir = &self.config.cache_dir;
        let keep: BTreeSet<String> = keep.iter().map(cache_file_name).collect();
        let mut entries = match tokio::fs::read_dir(dir).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(source) => {
                return Err(FetchError::Cache {
                    path: dir.clone(),
                    source,
                });
            }
        };
        let mut removed = 0;
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|source| FetchError::Cache {
                path: dir.clone(),
                source,
            })?
        {
            let name = entry.file_name();
            if keep.contains(name.to_string_lossy().as_ref()) {
                continue;
            }
            let path = entry.path();
            tokio::fs::remove_file(&path)
                .await
                .map_err(|source| FetchError::Cache { path, source })?;
            removed += 1;
        }
        Ok(removed)
    }

    fn cache_path(&self, reference: &BlocklistRef) -> PathBuf {
        self.config.cache_dir.join(cache_file_name(reference))
    }

    /// Cached content if present, within limits and matching the pin.
    async fn read_cached(&self, reference: &BlocklistRef) -> Result<Option<Vec<u8>>, FetchError> {
        let path = self.cache_path(reference);
        let metadata = match tokio::fs::metadata(&path).await {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(FetchError::Cache { path, source }),
        };
        if metadata.len() <= self.config.max_bytes {
            let content = tokio::fs::read(&path)
                .await
                .map_err(|source| FetchError::Cache {
                    path: path.clone(),
                    source,
                })?;
            if blocklist::verify(reference, &content).is_ok() {
                return Ok(Some(content));
            }
        }
        tracing::warn!(path = %path.display(), "cached blocklist is corrupt; downloading again");
        remove_if_exists(&path).await?;
        Ok(None)
    }

    /// Downloads `url` within the size and time limits, without checking
    /// the content against a pin: for the coordinator, which fetches list
    /// sources to pin their hash.
    ///
    /// # Errors
    ///
    /// [`FetchError::UnsupportedUrl`], [`FetchError::Request`],
    /// [`FetchError::Status`] or [`FetchError::TooLarge`].
    pub async fn download(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        let origin = UrlOrigin(url).to_string();
        let parsed = Url::parse(url)
            .ok()
            .filter(|parsed| matches!(parsed.scheme(), "http" | "https"))
            .ok_or_else(|| FetchError::UnsupportedUrl {
                url: origin.clone(),
            })?;
        if self.config.public_only && literal_is_private(&parsed) {
            return Err(FetchError::PrivateDestination { url: origin });
        }
        let request_error = |source| FetchError::Request {
            url: origin.clone(),
            source,
        };
        let too_large = || FetchError::TooLarge {
            url: origin.clone(),
            limit: self.config.max_bytes,
        };
        tracing::info!(url = %origin, "downloading blocklist");
        let mut response = self
            .client
            .get(parsed)
            .send()
            .await
            .map_err(request_error)?;
        let status = response.status();
        if !status.is_success() {
            return Err(FetchError::Status {
                url: origin,
                status: status.as_u16(),
            });
        }
        if response
            .content_length()
            .is_some_and(|len| len > self.config.max_bytes)
        {
            return Err(too_large());
        }
        let mut content = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(request_error)? {
            let total = u64::try_from(content.len() + chunk.len()).unwrap_or(u64::MAX);
            if total > self.config.max_bytes {
                return Err(too_large());
            }
            content.extend_from_slice(&chunk);
        }
        Ok(content)
    }

    /// Writes through a temporary file and a rename, so a crash never
    /// leaves a partial list under its final name.
    async fn write_cached(
        &self,
        reference: &BlocklistRef,
        content: &[u8],
    ) -> Result<(), FetchError> {
        let dir = &self.config.cache_dir;
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|source| FetchError::Cache {
                path: dir.clone(),
                source,
            })?;
        let path = self.cache_path(reference);
        let mut suffix = [0u8; 8];
        getrandom::fill(&mut suffix).map_err(|error| FetchError::Cache {
            path: path.clone(),
            source: io::Error::other(error),
        })?;
        let temporary = path.with_extension(format!("part-{}", u64::from_le_bytes(suffix)));
        let result = async {
            tokio::fs::write(&temporary, content).await?;
            tokio::fs::rename(&temporary, &path).await
        }
        .await;
        if let Err(source) = result {
            // Best effort: the temporary file is garbage either way and
            // `prune` removes leftovers.
            if let Err(error) = tokio::fs::remove_file(&temporary).await {
                tracing::debug!(%error, "temporary blocklist file not removed");
            }
            return Err(FetchError::Cache { path, source });
        }
        Ok(())
    }
}

/// Cache file of a list: its pinned hash in hex.
fn cache_file_name(reference: &BlocklistRef) -> String {
    blake3::Hash::from_bytes(reference.blake3)
        .to_hex()
        .to_string()
}

async fn remove_if_exists(path: &Path) -> Result<(), FetchError> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(FetchError::Cache {
            path: path.to_owned(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_hide_paths_and_queries() {
        assert_eq!(
            UrlOrigin("https://lists.example/secret/list.txt?token=abc").to_string(),
            "https://lists.example"
        );
        assert_eq!(
            UrlOrigin("http://user:pw@[2001:db8::1]:8080/x").to_string(),
            "http://[2001:db8::1]:8080"
        );
        assert_eq!(UrlOrigin("not a url").to_string(), "<invalid URL>");
    }

    #[test]
    fn only_public_unicast_destinations_pass() {
        for public in ["9.9.9.9", "1.1.1.1", "2620:fe::fe", "2a00:1450::1"] {
            assert!(is_public_destination(public.parse().unwrap()), "{public}");
        }
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.100.100",
            "0.0.0.0",
            "198.18.0.1",
            "192.0.0.8",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2001:0:4136:e378::1",
            "2001:db8::1",
        ] {
            assert!(
                !is_public_destination(private.parse().unwrap()),
                "{private}"
            );
        }
    }
}
