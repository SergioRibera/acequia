//! `acequia-service`: the privileged daemon owning the tunnel interface,
//! routes, packet filter and DNS stub. The acequia app and its command
//! line (`acequia <command>`) talk to it over istmo IPC.
//!
//! istmo's `ServiceHost` speaks to whatever started the process (systemd
//! `Type=notify` with its watchdog, launchd, the Windows service manager, or
//! a terminal with Ctrl+C) and turns its stop request into the daemon's
//! shutdown, which reverts system DNS and removes the interface.

#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use acequia_ipc::diagnostics::crash::CrashDir;
use acequia_service::config::{Config, ConfigError, Overrides, Paths, Settings};
use acequia_service::dataplane::ZudpDataPlane;
use acequia_service::logs::LogRing;
use acequia_service::{CRASH_DIR, Daemon, DaemonError, SERVICE_COMPONENT};
use clap::Parser;
use istmo_core::{Runtime, RuntimeConfig, RuntimeInit};
use istmo_plugins::{Readiness, ServiceContext, ServiceHost};
use tracing_subscriber::Layer as _;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

/// The name service managers know the service by.
const SERVICE_NAME: &str = "acequia-service";
/// Time a stop may take (session, DNS revert, netlink cleanup).
const STOP_TIMEOUT: Duration = Duration::from_secs(20);

/// acequia client service.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// Configuration file (default: `config.toml` in the configuration
    /// directory).
    #[arg(long)]
    config: Option<PathBuf>,
    /// State directory.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// `tracing` filter directives.
    #[arg(long)]
    log: Option<String>,
    /// Tunnel interface name (`%d` numbered by the kernel).
    #[arg(long)]
    tun_name: Option<String>,
}

/// Why the service stopped with an error.
#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("invalid log filter `{filter}`")]
    LogFilter {
        filter: String,
        #[source]
        source: tracing_subscriber::filter::ParseError,
    },
    #[error("cannot start the async runtime")]
    Runtime(#[source] std::io::Error),
    #[error("cannot start the istmo runtime")]
    Istmo(#[source] istmo_core::IstmoError),
    #[error("the service host failed")]
    ServiceHost(#[source] istmo_plugins::ServiceHostError),
    #[error(transparent)]
    Daemon(#[from] DaemonError),
}

#[istmo_macros::service(
    name = "acequia.service",
    crate = "::istmo_core",
    plugins = "::istmo_plugins"
)]
trait ClientService {
    async fn on_start(&self, ctx: ServiceContext) -> Result<(), Failed>;
}

/// `on_start` failed; the error itself is kept for `main` to report.
#[derive(Debug)]
struct Failed;

struct Service {
    settings: Settings,
    logs: Arc<LogRing>,
    failure: Arc<Mutex<Option<ServiceError>>>,
}

impl ClientService for Service {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the service trait is async; this body blocks on a runtime of its own"
    )]
    async fn on_start(&self, ctx: ServiceContext) -> Result<(), Failed> {
        let result = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("acequia-service")
            .build()
            .map_err(ServiceError::Runtime)
            .and_then(|runtime| {
                runtime.block_on(serve(self.settings.clone(), Arc::clone(&self.logs), &ctx))
            });
        result.map_err(|error| {
            *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
            Failed
        })
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let logs = Arc::new(LogRing::default());
    match settings(&cli, &logs).and_then(|settings| run(settings, logs)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let mut message = error.to_string();
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                message.push_str(": ");
                message.push_str(&cause.to_string());
                source = cause.source();
            }
            tracing::error!("{message}");
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Loads the configuration and installs logging (stderr, so journald, plus
/// the in-memory ring served over IPC).
fn settings(cli: &Cli, logs: &Arc<LogRing>) -> Result<Settings, ServiceError> {
    let paths = Paths::platform();
    let (file, explicit) = match &cli.config {
        Some(path) => (path.clone(), true),
        None => (paths.config_file(), false),
    };
    let overrides = Overrides {
        state_dir: cli.state_dir.clone(),
        log: cli.log.clone(),
        tun_name: cli.tun_name.clone(),
    };
    let settings = Config::load(&file, explicit, overrides)?.resolve(&paths)?;
    let filter = tracing_subscriber::EnvFilter::try_new(&settings.log).map_err(|source| {
        ServiceError::LogFilter {
            filter: settings.log.clone(),
            source,
        }
    })?;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(filter),
        )
        .with(logs.layer())
        .init();
    // Panics are recorded for the next diagnostics report.
    CrashDir::new(
        settings.state_dir.join(CRASH_DIR),
        SERVICE_COMPONENT,
        env!("CARGO_PKG_VERSION"),
    )
    .install();
    Ok(settings)
}

fn run(settings: Settings, logs: Arc<LogRing>) -> Result<(), ServiceError> {
    let RuntimeInit { runtime, outbound } =
        Runtime::init(RuntimeConfig::inline()).map_err(ServiceError::Istmo)?;
    // Every call is served in this process; nothing goes out.
    std::thread::Builder::new()
        .name("istmo-outbound".to_owned())
        .spawn(move || while outbound.recv().is_ok() {})
        .map_err(ServiceError::Runtime)?;
    let failure = Arc::new(Mutex::new(None));
    let service = Service {
        settings,
        logs,
        failure: Arc::clone(&failure),
    };
    let hosted = ServiceHost::new(SERVICE_NAME)
        .with_readiness(Readiness::Explicit)
        .with_stop_timeout(STOP_TIMEOUT)
        .run(&runtime, ClientServiceAdapter::new(service));
    if let Some(error) = failure
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    {
        return Err(error);
    }
    hosted.map_err(ServiceError::ServiceHost)
}

async fn serve(
    settings: Settings,
    logs: Arc<LogRing>,
    ctx: &ServiceContext,
) -> Result<(), ServiceError> {
    let data_plane = ZudpDataPlane::new(settings.dataplane);
    let daemon = Box::pin(Daemon::start(settings, data_plane, logs)).await?;
    if let Err(error) = ctx.ready() {
        tracing::warn!(%error, "cannot report readiness to the service manager");
    }
    let mut status = daemon.status_line();
    tokio::select! {
        () = ctx.stopped() => {}
        never = watchdog(ctx) => match never {},
        never = report_status(ctx, &mut status) => match never {},
    }
    daemon.shutdown().await;
    Ok(())
}

/// Mirrors the daemon's status line into the service manager.
async fn report_status(
    ctx: &ServiceContext,
    status: &mut tokio::sync::watch::Receiver<String>,
) -> Infallible {
    loop {
        let line = status.borrow_and_update().clone();
        if let Err(error) = ctx.set_status(&line) {
            tracing::debug!(%error, "cannot report the status to the service manager");
        }
        if status.changed().await.is_err() {
            // The daemon is gone; the stop branch ends the service.
            std::future::pending::<()>().await;
        }
    }
}

/// Pets the systemd watchdog at half its interval, when the unit sets one.
async fn watchdog(ctx: &ServiceContext) -> Infallible {
    match ctx.watchdog_interval() {
        None => std::future::pending().await,
        Some(interval) => {
            let mut ticks = tokio::time::interval(interval / 2);
            loop {
                ticks.tick().await;
                if let Err(error) = ctx.watchdog() {
                    tracing::warn!(%error, "cannot notify the watchdog");
                }
            }
        }
    }
}
