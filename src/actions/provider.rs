//! The D-Bus side: `io.github.app_actions.Provider1`, which only the broker
//! may call.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use acequia_i18n::t;
use app_actions::{Error, InvokeOptions, Outcome, PassedFile, parse_arguments, require_broker};
use futures_channel::mpsc::UnboundedSender;
use futures_channel::oneshot;
use serde_json::Value;
use zbus::message::Header;
use zbus::object_server::SignalEmitter;
use zbus::{Connection, interface};

/// The app id as an object path, as for `DBusActivatable`.
const PATH: &str = "/rs/sergioribera/acequia";
pub(super) const MANIFEST: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/linux/rs.sergioribera.acequia.json"
));

/// An action to run, handed from the bus to the thread that owns the backend.
#[derive(Debug)]
pub(super) struct Job {
    pub(super) action: String,
    pub(super) arguments: Value,
    pub(super) files: Vec<PassedFile>,
    pub(super) cancelled: oneshot::Receiver<()>,
    pub(super) reply: oneshot::Sender<Result<Outcome, Error>>,
}

#[derive(Debug)]
struct Provider {
    jobs: UnboundedSender<Job>,
    /// `None` once it was cancelled and has not ended yet.
    running: Mutex<HashMap<String, Option<oneshot::Sender<()>>>>,
}

/// Passes every action to `jobs`, for as long as the connection lives.
/// Whoever takes the app id on it makes the actions reachable.
pub(super) async fn serve(jobs: UnboundedSender<Job>) -> zbus::Result<Connection> {
    let provider = Provider {
        jobs,
        running: Mutex::default(),
    };
    zbus::connection::Builder::session()
        .serve_at(PATH, provider)
        .build()
        .await
}

impl Provider {
    fn running(&self) -> MutexGuard<'_, HashMap<String, Option<oneshot::Sender<()>>>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn run(
        &self,
        action: &str,
        arguments: Value,
        files: Vec<PassedFile>,
        cancelled: oneshot::Receiver<()>,
    ) -> Result<Outcome, Error> {
        let closing = || Error::Failed(t!("actions-closing").to_owned());
        let (reply, answer) = oneshot::channel();
        self.jobs
            .unbounded_send(Job {
                action: action.to_owned(),
                arguments,
                files,
                cancelled,
                reply,
            })
            .map_err(|_| closing())?;
        answer.await.map_err(|_| closing())?
    }
}

#[interface(name = "io.github.app_actions.Provider1")]
impl Provider {
    #[zbus(out_args("manifest"))]
    async fn get_manifest(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<&'static str, Error> {
        require_broker(connection, &header).await?;
        Ok(MANIFEST)
    }

    #[zbus(out_args("result"))]
    async fn invoke(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        invocation: &str,
        action: &str,
        arguments: &str,
        options: InvokeOptions,
    ) -> Result<Outcome, Error> {
        require_broker(connection, &header).await?;
        let arguments = parse_arguments(arguments)?;
        let (cancel, cancelled) = oneshot::channel();
        self.running().insert(invocation.to_owned(), Some(cancel));
        let outcome = self
            .run(
                action,
                arguments,
                options.files.unwrap_or_default(),
                cancelled,
            )
            .await;
        self.running().remove(invocation);
        outcome
    }

    async fn cancel(
        &self,
        #[zbus(connection)] connection: &Connection,
        #[zbus(header)] header: Header<'_>,
        invocation: &str,
    ) -> Result<(), Error> {
        require_broker(connection, &header).await?;
        let cancel = self
            .running()
            .get_mut(invocation)
            .ok_or_else(|| Error::NotFound(format!("'{invocation}' is not running")))?
            .take();
        if let Some(cancel) = cancel {
            // It may have ended just now.
            let _ = cancel.send(());
        }
        Ok(())
    }

    #[zbus(signal)]
    async fn progress(
        emitter: &SignalEmitter<'_>,
        invocation: &str,
        fraction: f64,
        message: &str,
    ) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn manifest_changed(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;
}
