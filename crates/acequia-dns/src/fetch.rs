//! Downloads of pinned blocklists with an on-disk cache keyed by content
//! hash. A list is downloaded once per pinned hash: when the coordinator pins
//! new content, the next load fetches it; otherwise the cached copy is
//! verified and reused, also across restarts and when the list host is down.
//!
//! Logs and errors name a list by its origin only ([`UrlOrigin`]): paths and
//! queries may carry access tokens. Downloads go to public addresses only
//! unless configured otherwise ([`FetchConfig::destinations`]): a list URL,
//! a redirect or a name resolving to loopback, the LAN, link-local cloud
//! metadata or the mesh is refused.

mod destinations;

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use acequia_core::BlocklistRef;
use reqwest::{Client, Url, redirect};
use tokio::io::AsyncWriteExt as _;

use crate::blocklist::{self, Blocklist, BlocklistError};
use destinations::GuardedResolver;
pub use destinations::{Destinations, UrlOrigin};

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
    /// Addresses downloads may connect to.
    pub destinations: Destinations,
}

impl FetchConfig {
    /// Defaults (64 MiB, 10 s to connect, 120 s per download, public
    /// destinations only) caching in `cache_dir`.
    #[must_use]
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            max_bytes: 64 * 1024 * 1024,
            connect_timeout: Duration::from_secs(10),
            timeout: Duration::from_secs(120),
            destinations: Destinations::Public,
        }
    }
}

/// Why a list could not be loaded or a file downloaded.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// The HTTP client could not be created (TLS setup).
    #[error("cannot create the HTTP client")]
    Client(#[source] reqwest::Error),
    /// The URL is not an `http` or `https` URL.
    #[error("URL {url} is not http(s)")]
    UnsupportedUrl {
        /// Origin of the rejected URL ([`UrlOrigin`]).
        url: String,
    },
    /// The URL names an address [`FetchConfig::destinations`] refuses.
    #[error("URL {url} names an address downloads may not use")]
    RefusedDestination {
        /// Origin of the URL ([`UrlOrigin`]).
        url: String,
    },
    /// The request failed (connection, TLS, timeout, body, a name that
    /// resolves to no admitted address or a redirect to a refused one).
    #[error("downloading from {url} failed")]
    Request {
        /// Origin of the list URL ([`UrlOrigin`]).
        url: String,
        /// Cause.
        #[source]
        source: reqwest::Error,
    },
    /// The server answered with a non-success status.
    #[error("{url} answered HTTP {status}")]
    Status {
        /// Origin of the list URL ([`UrlOrigin`]).
        url: String,
        /// HTTP status code.
        status: u16,
    },
    /// The list is larger than [`FetchConfig::max_bytes`].
    #[error("the answer of {url} exceeds {limit} bytes")]
    TooLarge {
        /// Origin of the list URL ([`UrlOrigin`]).
        url: String,
        /// Configured limit.
        limit: u64,
    },
    /// The downloaded content is not the pinned one.
    #[error(transparent)]
    Verify(#[from] BlocklistError),
    /// Reading or writing the cache or the download's file failed.
    #[error("cannot use {path}")]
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
        /// Origin of the list URL ([`UrlOrigin`]).
        url: String,
        /// Cause.
        #[source]
        source: tokio::task::JoinError,
    },
}

impl FetchError {
    /// A failed request to the origin `url`. reqwest errors carry the whole
    /// URL; only its origin is kept.
    fn request(url: &str, source: reqwest::Error) -> Self {
        Self::Request {
            url: url.to_owned(),
            source: source.without_url(),
        }
    }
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

/// The body of an answer, read within the size limit.
struct Body {
    response: reqwest::Response,
    /// Origin of the URL ([`UrlOrigin`]).
    url: String,
    received: u64,
    limit: u64,
}

impl Body {
    /// The next piece; `None` at the end.
    async fn next(&mut self) -> Result<Option<bytes::Bytes>, FetchError> {
        let Some(chunk) = self
            .response
            .chunk()
            .await
            .map_err(|source| FetchError::request(&self.url, source))?
        else {
            return Ok(None);
        };
        self.received = self
            .received
            .saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        if self.received > self.limit {
            return Err(FetchError::TooLarge {
                url: self.url.clone(),
                limit: self.limit,
            });
        }
        Ok(Some(chunk))
    }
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
        let destinations = config.destinations;
        let redirects = redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                attempt.error("too many redirects")
            } else if destinations.admits_url(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("redirected to an address downloads may not use")
            }
        });
        let mut builder = Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.timeout)
            .redirect(redirects)
            .user_agent(concat!("acequia-dns/", env!("CARGO_PKG_VERSION")));
        #[cfg(target_os = "android")]
        {
            builder = builder.tls_certs_only(android_roots());
        }
        if destinations == Destinations::Public {
            // A proxy would resolve and connect on the fetcher's behalf.
            builder = builder
                .no_proxy()
                .dns_resolver(Arc::new(GuardedResolver { destinations }));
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
            tracing::info!(url = %UrlOrigin(&reference.url), "downloading blocklist");
            let content = self.download(&reference.url).await?;
            blocklist::verify(reference, &content)?;
            self.write_cached(reference, &content).await?;
            content
        };
        self.parse(reference, content).await
    }

    /// Loads one list from `content` got elsewhere: verified against the
    /// pin and cached like a download.
    ///
    /// # Errors
    ///
    /// As [`Fetcher::load`].
    pub async fn load_content(
        &self,
        reference: &BlocklistRef,
        content: Vec<u8>,
    ) -> Result<Blocklist, FetchError> {
        blocklist::verify(reference, &content)?;
        self.write_cached(reference, &content).await?;
        self.parse(reference, content).await
    }

    async fn parse(
        &self,
        reference: &BlocklistRef,
        content: Vec<u8>,
    ) -> Result<Blocklist, FetchError> {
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

    /// Largest list this fetcher takes.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.config.max_bytes
    }

    /// Downloads `url` within the size and time limits, without checking
    /// the content against a pin: for the coordinator, which fetches list
    /// sources to pin their hash, and for release manifests, checked by
    /// their signature.
    ///
    /// # Errors
    ///
    /// [`FetchError::UnsupportedUrl`], [`FetchError::RefusedDestination`],
    /// [`FetchError::Request`], [`FetchError::Status`] or
    /// [`FetchError::TooLarge`].
    pub async fn download(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        let mut body = self.open(url).await?;
        let mut content = Vec::new();
        while let Some(chunk) = body.next().await? {
            content.extend_from_slice(&chunk);
        }
        Ok(content)
    }

    /// Downloads `url` into `file` (named `path` in errors) within the same
    /// limits, without holding it in memory; the bytes written. The caller
    /// checks the content: nothing here says what it should be.
    ///
    /// # Errors
    ///
    /// As [`Fetcher::download`], and [`FetchError::Cache`] when the file
    /// cannot be written.
    pub async fn download_to(
        &self,
        url: &str,
        file: std::fs::File,
        path: &Path,
    ) -> Result<u64, FetchError> {
        let failed = |source| FetchError::Cache {
            path: path.to_owned(),
            source,
        };
        let mut body = self.open(url).await?;
        let mut file = tokio::fs::File::from_std(file);
        while let Some(chunk) = body.next().await? {
            file.write_all(&chunk).await.map_err(failed)?;
        }
        file.flush().await.map_err(failed)?;
        file.sync_all().await.map_err(failed)?;
        Ok(body.received)
    }

    /// Requests `url` and checks its destination, status and announced
    /// size.
    async fn open(&self, url: &str) -> Result<Body, FetchError> {
        let shown = UrlOrigin(url).to_string();
        let parsed = Url::parse(url)
            .ok()
            .filter(|parsed| matches!(parsed.scheme(), "http" | "https"))
            .ok_or_else(|| FetchError::UnsupportedUrl { url: shown.clone() })?;
        if !self.config.destinations.admits_url(&parsed) {
            return Err(FetchError::RefusedDestination { url: shown });
        }
        tracing::debug!(url = %shown, "downloading");
        let response = self
            .client
            .get(parsed)
            .send()
            .await
            .map_err(|source| FetchError::request(&shown, source))?;
        let status = response.status();
        if !status.is_success() {
            return Err(FetchError::Status {
                url: shown,
                status: status.as_u16(),
            });
        }
        let limit = self.config.max_bytes;
        if response.content_length().is_some_and(|len| len > limit) {
            return Err(FetchError::TooLarge { url: shown, limit });
        }
        Ok(Body {
            response,
            url: shown,
            received: 0,
            limit,
        })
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

/// Mozilla's roots: the platform verifier needs the app's JVM context
/// on Android, which a tunnel in the app's process is not handed.
#[cfg(target_os = "android")]
fn android_roots() -> Vec<reqwest::Certificate> {
    webpki_root_certs::TLS_SERVER_ROOT_CERTS
        .iter()
        .filter_map(|der| reqwest::Certificate::from_der(der).ok())
        .collect()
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
