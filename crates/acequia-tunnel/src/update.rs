//! Updates: reading the release manifest, telling about a newer version
//! and, where the host can, installing it.
//!
//! - **Reading** ([`Updates::start`]): a few minutes after the start and
//!   then about once a day, at random offsets, the manifest at
//!   [`UpdateConfig::manifest_url`] is downloaded through the guarded
//!   [`Fetcher`]. Nothing published there, or no network, is not an error
//!   anyone hears about unless they asked for the check.
//! - **Trust** ([`manifest`]): with release keys pinned in the build, the
//!   manifest's signature is checked before anything in it is read, and a
//!   manifest naming an older version than one seen before is refused.
//!   Without keys only the version is taken from it, nothing is installed.
//! - **Installing** ([`Installer`]): the package for this installation is
//!   downloaded into an owner-only directory under a fixed name, its size
//!   and SHA-256 are compared with the signed manifest's, and the host's
//!   package tool gets it. An administrator asks for it, or
//!   [`UpdateConfig::automatic`] does [`UpdateConfig::delay`] after the
//!   version was first seen (at once when a rule of the organization
//!   requires it), each version once.
//! - **Restarting**: the package restarts the service, which resumes from
//!   its saved state; no install starts while the driver is in the middle
//!   of something a restart would undo ([`Shared::unsettled`]).
//!
//! Everything known is in [`Shared::updates`].

pub mod manifest;
#[cfg(test)]
mod tests;

use std::borrow::Borrow;
use std::future::Future;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use acequia_dns::{Destinations, FetchConfig, FetchError, Fetcher};
use acequia_ipc::IpcError;
use acequia_ipc::updates::{
    AvailableUpdate, UpdatePhase, UpdateProblem, UpdateStatus, UpdateSupport,
};
use istmo_plugins::private_files;
use semver::Version;
use sha2::{Digest as _, Sha256};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use self::manifest::{Manifest, ManifestError, Package, PackageTarget, ReleaseKeys};
use crate::state::{SeenVersion, StateDir, UpdateFile};
use crate::status::Shared;

/// Where releases publish their manifest, unless the build names another
/// place.
pub const DEFAULT_MANIFEST_URL: &str = match option_env!("ACEQUIA_UPDATE_MANIFEST_URL") {
    Some(url) => url,
    None => "https://github.com/SergioRibera/acequia/releases/latest/download/latest.json",
};
/// The page shown for a version whose manifest names none, or is not
/// verified.
pub const RELEASES_PAGE: &str = "https://github.com/SergioRibera/acequia/releases";
/// What updates installations of this build: `play` for the Play Store
/// (which forbids others), or a distribution's name. `None` for the
/// releases' own packages.
pub const DISTRIBUTION: Option<&str> = option_env!("ACEQUIA_DISTRIBUTION");
/// [`DISTRIBUTION`] of builds published on Google Play.
const PLAY: &str = "play";

/// Largest manifest read.
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
/// Largest package downloaded.
const MAX_PACKAGE_BYTES: u64 = 512 << 20;
/// Time a manifest or signature download may take.
const MANIFEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Time a package download may take.
const PACKAGE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// First check after the start, plus up to [`FIRST_CHECK_SPREAD`].
const FIRST_CHECK: Duration = Duration::from_secs(2 * 60);
const FIRST_CHECK_SPREAD: Duration = Duration::from_secs(10 * 60);
/// Time between checks, plus up to [`CHECK_SPREAD`].
const CHECK_INTERVAL: Duration = Duration::from_secs(23 * 60 * 60);
const CHECK_SPREAD: Duration = Duration::from_secs(2 * 60 * 60);
/// How often an automatic install is considered.
const CONSIDER_INTERVAL: Duration = Duration::from_secs(10 * 60);
/// An automatic install reads the manifest again when it is older than
/// this: the release may have been replaced since.
const FRESH_MANIFEST: Duration = Duration::from_secs(60 * 60);
/// Shortest time between two checks people ask for.
const ASK_INTERVAL: Duration = Duration::from_secs(60);
/// How long the service waits to be restarted once the package tool ended.
const RESTART_GRACE: Duration = Duration::from_secs(60);
/// How long an install waits for a registration or a network switch.
const SETTLE_WAIT: Duration = Duration::from_secs(5 * 60);
/// Directory of the state directory a package is downloaded into.
const DOWNLOAD_DIR: &str = "updates";
/// Requests waiting for the task.
const ASK_QUEUE: usize = 4;

/// How updates are looked for and installed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateConfig {
    /// The version running.
    pub current: Version,
    /// Look for updates; otherwise only the organization's required
    /// version is told.
    pub check: bool,
    /// The manifest; its signature is at the same address plus `.sig`.
    pub manifest_url: String,
    /// The keys its signature is checked against. Set from the build
    /// ([`ReleaseKeys::pinned`]), never from a configuration.
    pub keys: ReleaseKeys,
    /// Install new versions without being asked.
    pub automatic: bool,
    /// How long after a version was first seen it is installed by itself.
    pub delay: Duration,
    /// Download from private addresses and over plain http too (a mirror
    /// inside the network).
    pub from_private: bool,
    /// The state directory every network shares.
    pub state_dir: PathBuf,
}

impl UpdateConfig {
    /// This build's version, manifest and keys, told about and not
    /// installed, remembering what it saw in `state_dir`.
    #[must_use]
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            current: running_version(),
            check: DISTRIBUTION != Some(PLAY),
            manifest_url: DEFAULT_MANIFEST_URL.to_owned(),
            keys: ReleaseKeys::pinned().unwrap_or_else(|error| {
                tracing::error!(%error, "the pinned release keys are not usable");
                ReleaseKeys::default()
            }),
            automatic: false,
            delay: Duration::from_secs(24 * 60 * 60),
            from_private: false,
            state_dir,
        }
    }

    fn fetcher(&self, max_bytes: u64, timeout: Duration) -> Result<Fetcher, FetchError> {
        Fetcher::new(FetchConfig {
            max_bytes,
            timeout,
            destinations: if self.from_private {
                Destinations::Any
            } else {
                Destinations::Public
            },
            // Only pinned lists are cached.
            ..FetchConfig::new(PathBuf::new())
        })
    }
}

/// This build's version.
fn running_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).unwrap_or(Version::new(0, 0, 0))
}

/// Who can update an installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallMethod {
    /// The host's package tool, with this package of a release.
    Package(PackageTarget),
    /// Something else manages it: a distribution, Nix, a store.
    Managed(String),
    /// Nothing the service knows.
    Manual,
}

/// Why a package tool did not install a package.
#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    /// It could not be started.
    #[error("cannot run {tool}")]
    Start {
        /// The program.
        tool: &'static str,
        /// OS error.
        #[source]
        source: std::io::Error,
    },
    /// It ended with an error.
    #[error("{tool} ended with {status}: {output}")]
    Failed {
        /// The program.
        tool: &'static str,
        /// Its exit status.
        status: std::process::ExitStatus,
        /// The end of what it wrote.
        output: String,
    },
    /// This installation has no package tool.
    #[error("this installation cannot be updated by the service")]
    Unsupported,
}

/// The host's side of installing: which package this installation came
/// from, and its package tool.
pub trait Installer: Send + Sync + 'static {
    /// Who updates this installation.
    fn method(&self) -> InstallMethod;

    /// Installs `package`, already verified. The service is restarted by
    /// the package (or by this), so it may never return.
    fn install<'a>(
        &'a self,
        package: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), InstallError>> + Send + 'a>>;
}

/// A host that only tells about updates (phones: the system's installer or
/// store asks for confirmation and does the rest).
#[derive(Debug, Clone, Copy, Default)]
pub struct TellOnly;

impl Installer for TellOnly {
    fn method(&self) -> InstallMethod {
        DISTRIBUTION.map_or(InstallMethod::Manual, |name| {
            InstallMethod::Managed(name.to_owned())
        })
    }

    fn install<'a>(
        &'a self,
        _package: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), InstallError>> + Send + 'a>> {
        Box::pin(std::future::ready(Err(InstallError::Unsupported)))
    }
}

/// Why a check or an install failed.
#[derive(Debug, thiserror::Error)]
enum UpdateError {
    #[error("the manifest was not downloaded")]
    Manifest(#[source] FetchError),
    #[error("the manifest has no signature file")]
    Unsigned(#[source] FetchError),
    #[error(transparent)]
    Rejected(#[from] ManifestError),
    #[error("the manifest names {found}, older than {newest} seen before")]
    Rollback { found: Version, newest: Version },
    #[error("the package is served over plain http")]
    PlainHttp,
    #[error("the package was not downloaded")]
    Download(#[source] FetchError),
    #[error("cannot {op} {path}")]
    File {
        op: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the package has {found} bytes, the manifest says {expected}")]
    Size { found: u64, expected: u64 },
    #[error("the package's SHA-256 is not the manifest's")]
    Hash,
    #[error(transparent)]
    Install(#[from] InstallError),
    #[error("a registration or a network switch is under way")]
    Unsettled,
    #[error("the service was not restarted into the new version")]
    NotRestarted,
}

impl UpdateError {
    const fn problem(&self) -> UpdateProblem {
        match self {
            Self::Manifest(_) => UpdateProblem::Unreachable,
            Self::Unsigned(_) | Self::Rejected(ManifestError::Signature) => {
                UpdateProblem::Signature
            }
            Self::Rejected(ManifestError::Package { .. }) => UpdateProblem::NoPackage,
            Self::Rejected(
                ManifestError::Json(_) | ManifestError::Version(_) | ManifestError::Hash,
            ) => UpdateProblem::Malformed,
            Self::Rollback { .. } => UpdateProblem::Rollback,
            Self::PlainHttp | Self::Download(_) | Self::File { .. } => UpdateProblem::Download,
            Self::Size { .. } | Self::Hash => UpdateProblem::Mismatch,
            Self::Unsettled => UpdateProblem::Busy,
            Self::Install(_) => UpdateProblem::Installer,
            Self::NotRestarted => UpdateProblem::NotInstalled,
        }
    }
}

/// What the task is asked.
#[derive(Debug)]
enum Ask {
    Check,
    Install(Version),
}

/// Where the task writes what it knows.
type Board = Arc<dyn Borrow<Shared> + Send + Sync>;

/// The running update task and what may be asked of it.
pub struct Updates {
    asks: mpsc::Sender<Ask>,
    board: Board,
    check: bool,
    last_ask: Mutex<Option<Instant>>,
    task: JoinHandle<()>,
}

impl std::fmt::Debug for Updates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Updates").finish_non_exhaustive()
    }
}

impl Drop for Updates {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Updates {
    /// Starts looking for updates on the current tokio runtime, telling
    /// `board` what it finds.
    #[must_use]
    pub fn start(config: UpdateConfig, installer: Arc<dyn Installer>, board: Board) -> Self {
        let (asks, inbox) = mpsc::channel(ASK_QUEUE);
        let check = config.check;
        let updater = Updater::new(config, installer, Arc::clone(&board));
        let task = tokio::spawn(updater.run(inbox));
        Self {
            asks,
            board,
            check,
            last_ask: Mutex::new(None),
            task,
        }
    }

    /// What is known now.
    #[must_use]
    pub fn status(&self) -> UpdateStatus {
        shared(&self.board).updates()
    }

    /// Reads the manifest now, unless a check or an install is under way,
    /// one was asked for less than a minute ago or updates are not looked
    /// for; what is known when it starts.
    pub fn check(&self) -> UpdateStatus {
        let status = self.status();
        if !self.check || status.phase.is_busy() {
            return status;
        }
        let mut last = self.last_ask.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|at| at.elapsed() < ASK_INTERVAL) {
            return status;
        }
        if self.asks.try_send(Ask::Check).is_ok() {
            *last = Some(Instant::now());
            shared(&self.board).update_updates(|updates| updates.phase = UpdatePhase::Checking);
        }
        self.status()
    }

    /// Installs `version`, the one available, for an administrator.
    ///
    /// # Errors
    ///
    /// [`IpcError::Invalid`] when it is not the available version or this
    /// installation is updated some other way, [`IpcError::Busy`] while a
    /// check, an install, a registration or a network switch is under way.
    pub fn install(&self, version: &str) -> Result<(), IpcError> {
        let status = self.status();
        if status.phase.is_busy() || shared(&self.board).unsettled() {
            return Err(IpcError::Busy);
        }
        if !matches!(status.support, UpdateSupport::Installs { .. }) {
            return Err(IpcError::Invalid(
                "this installation is not updated by the service".to_owned(),
            ));
        }
        let version = Version::parse(version)
            .ok()
            .filter(|asked| {
                status
                    .available
                    .as_ref()
                    .is_some_and(|available| available.version == asked.to_string())
            })
            .ok_or_else(|| IpcError::Invalid("not the version available".to_owned()))?;
        self.asks
            .try_send(Ask::Install(version))
            .map_err(|_| IpcError::Busy)?;
        shared(&self.board).update_updates(|updates| updates.phase = UpdatePhase::Downloading);
        Ok(())
    }
}

fn shared(board: &Board) -> &Shared {
    (**board).borrow()
}

/// A version newer than the running one.
#[derive(Debug, Clone)]
struct Found {
    version: Version,
    /// What people are told about it.
    available: AvailableUpdate,
    /// The package for this installation, from a verified manifest.
    package: Option<Package>,
    /// When the manifest that named it was read.
    read: Instant,
}

/// The task: one check or install at a time.
struct Updater {
    config: UpdateConfig,
    installer: Arc<dyn Installer>,
    method: InstallMethod,
    board: Board,
    state: StateDir,
    file: UpdateFile,
    found: Option<Found>,
}

impl Updater {
    fn new(config: UpdateConfig, installer: Arc<dyn Installer>, board: Board) -> Self {
        let state = StateDir::from(config.state_dir.clone());
        let file = state.update().unwrap_or_else(|error| {
            tracing::warn!(error = %crate::error_chain(&error), "what was known about updates is ignored");
            None
        });
        let method = installer.method();
        let mut updater = Self {
            config,
            installer,
            method,
            board,
            state,
            file: file.unwrap_or_default(),
            found: None,
        };
        updater.settle_attempt();
        updater
    }

    /// Tells how the install the last run started ended, and what this
    /// installation can do.
    fn settle_attempt(&mut self) {
        let mut phase = if self.config.check {
            UpdatePhase::Idle
        } else {
            UpdatePhase::Off
        };
        if let Some(attempt) = &self.file.attempt {
            if Version::parse(&attempt.version).is_ok_and(|tried| self.config.current >= tried) {
                tracing::info!(version = %self.config.current, "updated");
                self.file.attempt = None;
                self.save();
            } else if self.config.check {
                tracing::warn!(version = %attempt.version, "the last update did not change the version running");
                phase = UpdatePhase::Failed(UpdateProblem::NotInstalled);
            }
        }
        // Whatever an interrupted install left.
        if let Err(error) = std::fs::remove_dir_all(self.download_dir())
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::debug!(%error, "old update downloads not removed");
        }
        let current = self.config.current.to_string();
        let support = self.support();
        let checked_at = self.file.checked_at;
        shared(&self.board).update_updates(|updates| {
            updates.current = current;
            updates.support = support;
            updates.phase = phase;
            updates.checked_at = checked_at;
        });
    }

    fn support(&self) -> UpdateSupport {
        match &self.method {
            InstallMethod::Managed(by) => UpdateSupport::Managed { by: by.clone() },
            InstallMethod::Manual => UpdateSupport::Manual,
            InstallMethod::Package(_) if self.config.keys.is_empty() => UpdateSupport::Unverifiable,
            InstallMethod::Package(_) => UpdateSupport::Installs {
                automatic: self.config.automatic,
            },
        }
    }

    fn download_dir(&self) -> PathBuf {
        self.config.state_dir.join(DOWNLOAD_DIR)
    }

    fn save(&self) {
        if let Err(error) = self.state.save_update(&self.file) {
            tracing::warn!(error = %crate::error_chain(&error), "what is known about updates is not saved");
        }
    }

    async fn run(mut self, mut asks: mpsc::Receiver<Ask>) {
        let mut next_check = Instant::now() + spread(FIRST_CHECK, FIRST_CHECK_SPREAD);
        let mut consider = tokio::time::interval(CONSIDER_INTERVAL);
        consider.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let check_at = tokio::time::Instant::from_std(next_check);
            tokio::select! {
                ask = asks.recv() => match ask {
                    None => return,
                    Some(Ask::Check) => self.check(true).await,
                    Some(Ask::Install(version)) => self.install(&version).await,
                },
                () = tokio::time::sleep_until(check_at), if self.config.check => {
                    next_check = Instant::now() + spread(CHECK_INTERVAL, CHECK_SPREAD);
                    self.check(false).await;
                }
                _ = consider.tick() => {}
            }
            self.install_if_due().await;
        }
    }

    /// Reads the manifest and tells what it says. A failure is told only
    /// when a person `asked`.
    async fn check(&mut self, asked: bool) {
        let failed = matches!(
            shared(&self.board).updates().phase,
            UpdatePhase::Failed(UpdateProblem::NotInstalled | UpdateProblem::Installer)
        );
        let outcome = self.read().await;
        let phase = match &outcome {
            Err(error) => {
                let problem = error.problem();
                let error = crate::error_chain(error);
                if matches!(problem, UpdateProblem::Unreachable) {
                    tracing::debug!(%error, "no release manifest");
                } else {
                    tracing::warn!(%error, "the release manifest is not used");
                }
                asked.then_some(UpdatePhase::Failed(problem))
            }
            // A failed install stays told until it is tried again or a
            // person looks again.
            Ok(()) if failed && !asked => None,
            Ok(()) => Some(UpdatePhase::Idle),
        };
        if let Err(error) = &outcome
            && !matches!(error, UpdateError::Manifest(_))
        {
            // An unreachable manifest changes nothing known; a refused one
            // does: what an earlier one said is no longer vouched for.
            self.found = None;
        }
        let checked_at = self.file.checked_at;
        let available = self.found.as_ref().map(|found| found.available.clone());
        shared(&self.board).update_updates(|updates| {
            updates.available = available;
            updates.checked_at = checked_at;
            if let Some(phase) = phase {
                updates.phase = phase;
            }
        });
    }

    /// Downloads, verifies and reads the manifest into `found`.
    async fn read(&mut self) -> Result<(), UpdateError> {
        let url = &self.config.manifest_url;
        let fetcher = self
            .config
            .fetcher(MAX_MANIFEST_BYTES, MANIFEST_TIMEOUT)
            .map_err(UpdateError::Manifest)?;
        let bytes = fetcher.download(url).await.map_err(UpdateError::Manifest)?;
        let verified = !self.config.keys.is_empty();
        if verified {
            let signature = fetcher
                .download(&format!("{url}.sig"))
                .await
                .map_err(|error| match error {
                    FetchError::Status { status: 404, .. } => UpdateError::Unsigned(error),
                    _ => UpdateError::Manifest(error),
                })?;
            self.config.keys.verify(&bytes, &signature)?;
        }
        let manifest = Manifest::parse(&bytes)?;
        let now = unix_now();
        if verified {
            self.remember(&manifest.version, now)?;
        }
        self.file.checked_at = Some(now);
        self.save();
        self.found = None;
        if manifest.version <= self.config.current {
            return Ok(());
        }
        let package = match (&self.method, verified) {
            (InstallMethod::Package(target), true) => manifest
                .package(*target)
                .inspect_err(|error| tracing::warn!(%error, "the new version cannot be installed"))
                .ok(),
            _ => None,
        };
        tracing::info!(version = %manifest.version, "a new version is available");
        let page = manifest
            .page()
            .filter(|_| verified)
            .unwrap_or(RELEASES_PAGE);
        self.found = Some(Found {
            available: AvailableUpdate {
                version: manifest.version.to_string(),
                page: page.to_owned(),
                verified,
            },
            version: manifest.version,
            package,
            read: Instant::now(),
        });
        Ok(())
    }

    /// Remembers `version` as the newest a verified manifest named, or
    /// refuses it as a replay of an older one.
    fn remember(&mut self, version: &Version, now: i64) -> Result<(), UpdateError> {
        let newest = self
            .file
            .newest
            .as_ref()
            .and_then(|seen| Version::parse(&seen.version).ok());
        match newest {
            Some(newest) if *version < newest => Err(UpdateError::Rollback {
                found: version.clone(),
                newest,
            }),
            Some(newest) if *version == newest => Ok(()),
            _ => {
                self.file.newest = Some(SeenVersion {
                    version: version.to_string(),
                    at: now,
                });
                Ok(())
            }
        }
    }

    /// Whether the version found is to be installed without being asked.
    fn due(&self, now: i64) -> bool {
        let Some(found) = self.found.as_ref().filter(|found| found.package.is_some()) else {
            return false;
        };
        let version = found.version.to_string();
        let tried = self
            .file
            .attempt
            .as_ref()
            .is_some_and(|attempt| attempt.version == version);
        if !self.config.automatic || tried || shared(&self.board).unsettled() {
            return false;
        }
        let required = shared(&self.board)
            .updates()
            .required
            .is_some_and(|required| {
                found.version
                    >= Version::new(
                        required.major.into(),
                        required.minor.into(),
                        required.patch.into(),
                    )
            });
        let waited = self
            .file
            .newest
            .as_ref()
            .filter(|seen| seen.version == version)
            .and_then(|seen| u64::try_from(now.saturating_sub(seen.at)).ok())
            .is_some_and(|secs| secs >= self.config.delay.as_secs());
        required || waited
    }

    async fn install_if_due(&mut self) {
        if !self.due(unix_now()) {
            return;
        }
        if self
            .found
            .as_ref()
            .is_some_and(|found| found.read.elapsed() > FRESH_MANIFEST)
        {
            self.check(false).await;
            if !self.due(unix_now())
                || self
                    .found
                    .as_ref()
                    .is_none_or(|found| found.read.elapsed() > FRESH_MANIFEST)
            {
                return;
            }
        }
        if let Some(version) = self.found.as_ref().map(|found| found.version.clone()) {
            self.install(&version).await;
        }
    }

    /// Installs `version`, the one found, and tells how that failed if it
    /// did: a success ends this process.
    async fn install(&mut self, version: &Version) {
        let outcome = match self.found.clone().filter(|found| found.version == *version) {
            Some(found) => self.install_found(&found).await,
            // The manifest moved on between the request and this.
            None => {
                self.tell(UpdatePhase::Idle);
                return;
            }
        };
        if let Err(error) = outcome {
            tracing::warn!(%version, error = %crate::error_chain(&error), "update not installed");
            if let Err(error) = std::fs::remove_dir_all(self.download_dir()) {
                tracing::debug!(%error, "update download not removed");
            }
            self.tell(UpdatePhase::Failed(error.problem()));
        }
    }

    fn tell(&self, phase: UpdatePhase) {
        shared(&self.board).update_updates(|updates| updates.phase = phase);
    }

    async fn install_found(&mut self, found: &Found) -> Result<(), UpdateError> {
        let InstallMethod::Package(target) = self.method else {
            return Err(InstallError::Unsupported.into());
        };
        // An install tried once is not tried again by itself, whichever
        // step it fails at.
        self.file.attempt = Some(SeenVersion {
            version: found.version.to_string(),
            at: unix_now(),
        });
        self.save();
        let package = found
            .package
            .as_ref()
            .ok_or(ManifestError::Package { target, found: 0 })?;
        self.tell(UpdatePhase::Downloading);
        tracing::info!(version = %found.version, %target, "downloading the update");
        let path = self.download_dir().join(target.kind.file_name());
        self.download(package, &path).await?;
        self.settled().await?;
        self.tell(UpdatePhase::Installing);
        tracing::info!(version = %found.version, "installing the update; the service restarts");
        self.installer.install(&path).await?;
        tokio::time::sleep(RESTART_GRACE).await;
        Err(UpdateError::NotRestarted)
    }

    /// Waits until a restart undoes nothing under way.
    async fn settled(&mut self) -> Result<(), UpdateError> {
        let wait = async {
            while shared(&self.board).unsettled() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        if tokio::time::timeout(SETTLE_WAIT, wait).await.is_ok() {
            return Ok(());
        }
        // Nothing was tried: the next occasion is as good.
        self.file.attempt = None;
        self.save();
        Err(UpdateError::Unsettled)
    }

    /// Downloads `package` to `path` in a fresh owner-only directory and
    /// checks what is on disk.
    async fn download(&self, package: &Package, path: &Path) -> Result<(), UpdateError> {
        if !package.url.starts_with("https://") && !self.config.from_private {
            return Err(UpdateError::PlainHttp);
        }
        let dir = self.download_dir();
        let failed = |op, path: &Path, source| UpdateError::File {
            op,
            path: path.to_owned(),
            source,
        };
        match std::fs::remove_dir_all(&dir) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(failed("clear", &dir, error));
            }
            _ => {}
        }
        private_files::create_dir_all(&dir)
            .map_err(|source| failed("create directory", &dir, source))?;
        let file =
            private_files::create_new(path).map_err(|source| failed("create", path, source))?;
        let limit = package.size.min(MAX_PACKAGE_BYTES);
        self.config
            .fetcher(limit, PACKAGE_TIMEOUT)
            .map_err(UpdateError::Download)?
            .download_to(&package.url, file, path)
            .await
            .map_err(|error| match error {
                FetchError::TooLarge { .. } if package.size <= MAX_PACKAGE_BYTES => {
                    UpdateError::Size {
                        found: limit.saturating_add(1),
                        expected: package.size,
                    }
                }
                error => UpdateError::Download(error),
            })?;
        let hashed = path.to_owned();
        let (size, hash) = tokio::task::spawn_blocking(move || hash_file(&hashed))
            .await
            .map_err(|error| failed("read", path, std::io::Error::other(error)))?
            .map_err(|source| failed("read", path, source))?;
        if size != package.size {
            return Err(UpdateError::Size {
                found: size,
                expected: package.size,
            });
        }
        if hash != package.sha256 {
            return Err(UpdateError::Hash);
        }
        Ok(())
    }
}

/// The size and SHA-256 of a file.
fn hash_file(path: &Path) -> std::io::Result<(u64, [u8; 32])> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok((size, hasher.finalize().into()));
        }
        hasher.update(buffer.get(..read).unwrap_or_default());
        size = size.saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
    }
}

/// `base` plus a random part of `extra`, so devices do not ask at once.
fn spread(base: Duration, extra: Duration) -> Duration {
    let mut random = [0u8; 4];
    if getrandom::fill(&mut random).is_err() {
        return base;
    }
    base + extra.mul_f64(f64::from(u32::from_le_bytes(random)) / f64::from(u32::MAX))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}
