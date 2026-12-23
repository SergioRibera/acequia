//! `serve`: the control server as a system service. istmo's `ServiceHost`
//! speaks to whatever started the process (systemd `Type=notify` with its
//! watchdog, launchd, the Windows service manager, or a terminal with
//! Ctrl+C) and turns its stop request into the server's shutdown.

use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use acequia_coordinator::analytics::AnalyticsStore;
use acequia_coordinator::api::Api;
use acequia_coordinator::config::Settings;
use acequia_coordinator::metrics::MetricsServer;
use acequia_coordinator::scim::Scim;
use acequia_coordinator::server::Server;
use acequia_coordinator::web::WebServer;
use istmo_core::{Runtime, RuntimeConfig, RuntimeInit};
use istmo_plugins::{Readiness, ServiceContext, ServiceHost};

use acequia_coordinator::keys::create_private_dir;
use acequia_coordinator::model::SystemClock;
use acequia_coordinator::setup::initialize_if_empty;

use super::{CliError, connect, enrollment, fetcher, invite_links, open};

/// The name service managers know the coordinator by: systemd unit, launchd
/// label and Windows service name.
const SERVICE_NAME: &str = "acequia-coordinator";

/// Time a stop may take (sessions close at once, the database pool drains).
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

#[istmo_macros::service(
    name = "acequia.coordinator",
    crate = "::istmo_core",
    plugins = "::istmo_plugins"
)]
pub(crate) trait CoordinatorService {
    async fn on_start(&self, ctx: ServiceContext) -> Result<(), ServeFailed>;
}

/// `on_start` failed; the error itself is kept for [`run`] to report.
#[derive(Debug)]
pub(crate) struct ServeFailed;

struct Service {
    settings: Settings,
    failure: Arc<Mutex<Option<CliError>>>,
}

impl CoordinatorService for Service {
    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the service trait is async; this body blocks on a runtime of its own"
    )]
    async fn on_start(&self, ctx: ServiceContext) -> Result<(), ServeFailed> {
        let result = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("acequia-coordinator")
            .build()
            .map_err(CliError::Runtime)
            .and_then(|runtime| runtime.block_on(serve(&self.settings, &ctx)));
        result.map_err(|error| {
            *self.failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(error);
            ServeFailed
        })
    }
}

/// The Windows coordinator is a preview for 1.0: it has never run on
/// Windows (the owner-only DACLs istmo gives its key files included), so it
/// runs only when the operator opts in.
#[cfg(windows)]
fn refuse_preview_platform(settings: &Settings) -> Result<(), CliError> {
    if settings.preview {
        tracing::warn!("the Windows coordinator is a preview: it has never run on Windows");
        Ok(())
    } else {
        Err(CliError::PreviewPlatform)
    }
}

#[cfg(not(windows))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "same signature as the Windows check; other platforms are supported"
)]
fn refuse_preview_platform(_settings: &Settings) -> Result<(), CliError> {
    Ok(())
}

/// Runs the server under the service host until a stop is requested.
pub(super) fn run(settings: Settings) -> Result<(), CliError> {
    let RuntimeInit { runtime, outbound } =
        Runtime::init(RuntimeConfig::inline()).map_err(CliError::Istmo)?;
    // Every call is served in this process; nothing goes out.
    std::thread::Builder::new()
        .name("istmo-outbound".to_owned())
        .spawn(move || while outbound.recv().is_ok() {})
        .map_err(CliError::Runtime)?;
    let failure = Arc::new(Mutex::new(None));
    let service = Service {
        settings,
        failure: Arc::clone(&failure),
    };
    let hosted = ServiceHost::new(SERVICE_NAME)
        .with_readiness(Readiness::Explicit)
        .with_stop_timeout(STOP_TIMEOUT)
        .run(&runtime, CoordinatorServiceAdapter::new(service));
    if let Some(error) = failure
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
    {
        return Err(error);
    }
    hosted.map_err(CliError::ServiceHost)
}

#[expect(
    clippy::too_many_lines,
    reason = "every listener and store of a replica starts here, in order"
)]
async fn serve(settings: &Settings, ctx: &ServiceContext) -> Result<(), CliError> {
    refuse_preview_platform(settings)?;
    // First start of a packaged coordinator: no `init` was run.
    {
        // SQLite creates the database file, not its directory.
        create_private_dir(&settings.state_dir)?;
        let store = connect(settings).await?;
        let setup = initialize_if_empty(&store, settings, SystemClock).await;
        store.close().await;
        if let Some(setup) = setup? {
            // The invite is a bearer secret: it stays in the owner-only
            // file, never in logs (journald is readable beyond root).
            tracing::info!(
                file = %setup.path.display(),
                "first owner invite written; run `acequia-coordinator setup-link` as root to show it"
            );
        }
    }
    let key = settings.transport_key_file.load()?;
    let admin = super::webhooks::with_webhooks(open(settings).await?, settings).await?;
    let admin = match invite_links(settings, &key) {
        Some(links) => admin.with_invite_links(links),
        None => admin,
    };
    let analytics =
        AnalyticsStore::connect(&settings.analytics_url, settings.analytics_max_connections)
            .await?;
    analytics.migrate().await?;
    let admin = admin
        .with_enrollment(enrollment(settings)?)
        .with_analytics(analytics)
        .with_key_rotation(settings.key_rotation)
        .with_retention(settings.retention);
    admin.refresh_analytics_policy().await?;
    let admin = Arc::new(admin);
    let web = match settings.enrollment.web_listen {
        Some(addr) => Some(WebServer::bind(addr).await?),
        None => None,
    };
    let server = Server::bind(Arc::clone(&admin), &key, settings.serve.clone())
        .await?
        .with_blocklist_refresh(fetcher(settings)?)
        .with_next_key_file(settings.transport_key_file.next());
    let web = web.map(|web| {
        web.with_api(Api::from(settings.api.clone()).with_router(server.router()))
            .with_scim(Scim::from(settings.scim.clone()).with_router(&server.router()))
    });
    tracing::info!(
        org = %admin.org_id(),
        domain = %admin.domain(),
        coordinator_key = %key.coordinator_key(),
        listen = %server.local_addr()?,
        "coordinator serving"
    );
    let (metrics_stop, metrics_stopped) = tokio::sync::oneshot::channel::<()>();
    let metrics_task = match &settings.metrics {
        Some(metrics) => {
            let listener = MetricsServer::bind(metrics.clone()).await?;
            tracing::info!(
                listen = %listener.local_addr()?,
                allowed = metrics.allow.len(),
                "metrics serving"
            );
            Some(tokio::spawn(listener.run(Arc::clone(&admin), async {
                let _ = metrics_stopped.await;
            })))
        }
        None => None,
    };
    let (web_stop, web_stopped) = tokio::sync::oneshot::channel::<()>();
    let web_task = match web {
        Some(web) => {
            tracing::info!(
                listen = %web.local_addr()?,
                api = settings.api.enabled,
                scim = settings.scim.enabled,
                "web endpoint serving"
            );
            Some(tokio::spawn(web.run(Arc::clone(&admin), async {
                let _ = web_stopped.await;
            })))
        }
        None => None,
    };
    if let Err(error) = ctx.ready() {
        tracing::warn!(%error, "cannot report readiness to the service manager");
    }
    if let Err(error) = ctx.set_status("serving") {
        tracing::warn!(%error, "cannot report the status to the service manager");
    }
    let result = tokio::select! {
        result = server.run(ctx.stopped()) => result,
        never = watchdog(ctx) => match never {},
    };
    let _ = web_stop.send(());
    if let Some(task) = web_task
        && let Err(error) = task.await
    {
        tracing::error!(%error, "web endpoint task failed");
    }
    let _ = metrics_stop.send(());
    if let Some(task) = metrics_task
        && let Err(error) = task.await
    {
        tracing::error!(%error, "metrics task failed");
    }
    if let Some(analytics) = admin.analytics_store() {
        analytics.close().await;
    }
    admin.store().close().await;
    Ok(result?)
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
