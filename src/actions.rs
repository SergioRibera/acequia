//! What other programs can ask the app to do on Linux, over App Actions
//! (<https://github.com/app-actions/app-actions>).
//!
//! The broker of the session finds the actions in `linux/rs.sergioribera.acequia.json`, asks the person
//! before those that lose something or reach other people, and calls
//! [`provider`].
//!
//! Every action does what a screen does, through the same [`Backend`]. Things
//! are named as the person sees them: the interface's ids are counters of one
//! process, and the broker shows the arguments when it asks. No action returns
//! a secret; a new invitation goes to the clipboard.
//!
//! [`Backend`]: crate::backend::Backend

#![expect(
    clippy::future_not_send,
    reason = "the backend and its futures stay on the thread of the actions"
)]
#![expect(
    clippy::empty_enums,
    reason = "serde writes one for the arguments of actions that take none"
)]

mod admin;
mod find;
mod member;
mod provider;
mod rules;
mod view;

use std::fs::File;
use std::future::Future;
use std::hash::{BuildHasher as _, RandomState};
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::OwnedFd;
use std::pin::{Pin, pin};
use std::rc::Rc;

use acequia_i18n::{Lang, t};
use app_actions::{Error, Outcome, PassedFile};
use futures_channel::mpsc::{UnboundedReceiver, unbounded};
use futures_util::future::{Either, select};
use futures_util::stream::{FuturesUnordered, StreamExt as _};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::backend::{BackendError, BackendHandle, Submitted};
use provider::Job;

/// What an action needs of the desktop besides the backend.
pub trait Desk {
    /// Copies a secret so that clipboard histories leave it out; `false`
    /// when there is no such clipboard.
    fn copy_secret(&self, text: String) -> Pin<Box<dyn Future<Output = bool>>>;
    /// Opens an `acequia://` link in the window, now or once there is one;
    /// `false` when the app is closing.
    fn show(&self, link: String) -> bool;
}

/// Serves the actions on a connection to the session bus.
///
/// The notifications use it too: they take the app id on it, which has one
/// owner. `start` makes the backend and the desk on the thread that uses them.
#[must_use]
pub fn offer(
    start: impl FnOnce() -> (BackendHandle, Rc<dyn Desk>) + Send + 'static,
) -> Option<zbus::Connection> {
    let (jobs, inbox) = unbounded();
    let connection = zbus::block_on(provider::serve(jobs))
        .inspect_err(|error| log::warn!("actions for other programs unavailable: {error}"))
        .ok()?;
    std::thread::Builder::new()
        .name("acequia-actions".into())
        .spawn(move || {
            let (backend, desk) = start();
            pollster::block_on(Runner::new(backend, desk).follow(inbox));
        })
        .inspect_err(|error| log::warn!("actions for other programs unavailable: {error}"))
        .ok()?;
    Some(connection)
}

/// Runs the actions, on the thread the backend lives on.
pub struct Runner {
    backend: BackendHandle,
    desk: Rc<dyn Desk>,
    /// Tells the references of this process ([`Reference`]) from those of an
    /// earlier one, whose numbers may name something else.
    session: String,
}

impl std::fmt::Debug for Runner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Runner").finish_non_exhaustive()
    }
}

/// What an action gives back.
#[derive(Debug, Default)]
struct Answer {
    /// For the person, in their language; without it, that the action is done.
    text: Option<String>,
    data: Option<Value>,
    file: Option<PassedFile>,
}

impl Answer {
    fn said(text: impl Into<String>) -> Self {
        Self {
            text: Some(text.into()),
            ..Self::default()
        }
    }

    fn with(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    /// A line for each item, and all of them under `name`.
    fn list<T>(name: &str, items: &[T], show: impl Fn(&T) -> (String, Value)) -> Self {
        let (lines, items): (Vec<String>, Vec<Value>) = items.iter().map(show).unzip();
        let text = if lines.is_empty() {
            t!("actions-nothing").to_owned()
        } else {
            lines.join("\n")
        };
        Self::said(text).with(json!({ name: items }))
    }

    /// Says that the list goes on after what is shown.
    fn more(mut self, more: bool) -> Self {
        if let Some(data) = &mut self.data {
            data["more"] = json!(more);
        }
        self
    }

    /// Text as a file, which the client can only read.
    fn file(name: &str, mime_type: &str, text: &str) -> std::io::Result<Self> {
        let mut file = tempfile::NamedTempFile::new()?;
        file.write_all(text.as_bytes())?;
        // Opened again to give away no permission to write. The descriptor
        // outlives the path.
        let readable = OwnedFd::from(File::open(file.path())?);
        Ok(Self {
            file: Some((name.to_owned(), mime_type.to_owned(), readable.into())),
            ..Self::default()
        })
    }
}

impl From<BackendError> for Error {
    fn from(error: BackendError) -> Self {
        match error {
            BackendError::Invalid(fields) => Self::InvalidArguments(
                fields
                    .into_iter()
                    .map(|field| field.message)
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
            other => Self::Failed(other.to_string()),
        }
    }
}

/// What a [`Reference`] names. Each kind counts from one.
#[derive(Clone, Copy)]
enum Kind {
    Change,
    Invitation,
    Request,
}

impl Kind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Change => "change",
            Self::Invitation => "invitation",
            Self::Request => "request",
        }
    }
}

/// Names something that has no name, such as a change waiting for approval:
/// its kind, the process that listed it, its number there and the revision
/// read.
struct Reference {
    id: u32,
    revision: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nothing {}

fn read<T: DeserializeOwned>(arguments: Value) -> Result<T, Error> {
    serde_json::from_value(arguments).map_err(|error| Error::InvalidArguments(error.to_string()))
}

/// The title of an action in the language of the interface.
fn title(id: &str) -> Option<String> {
    let manifest: Value = serde_json::from_str(provider::MANIFEST).ok()?;
    let action = manifest["actions"]
        .as_array()?
        .iter()
        .find(|action| action["id"] == id)?;
    let translated = match acequia_i18n::language() {
        Lang::En => None,
        lang @ Lang::Es => action[format!("title[{lang}]")].as_str(),
    };
    translated
        .or_else(|| action["title"].as_str())
        .map(str::to_owned)
}

impl Runner {
    #[must_use]
    pub fn new(backend: BackendHandle, desk: Rc<dyn Desk>) -> Self {
        Self {
            backend,
            desk,
            session: format!("{:08x}", RandomState::new().hash_one(0) >> 32),
        }
    }

    async fn follow(self, mut inbox: UnboundedReceiver<Job>) {
        let mut running = FuturesUnordered::new();
        loop {
            futures_util::select! {
                job = inbox.next() => match job {
                    Some(job) => running.push(self.answer(job)),
                    None => break,
                },
                () = running.select_next_some() => {}
            }
        }
    }

    async fn answer(&self, job: Job) {
        let work = pin!(self.run(&job.action, job.arguments, job.files));
        let outcome = match select(work, job.cancelled).await {
            Either::Left((outcome, _)) => outcome,
            Either::Right((Ok(()), _)) => Err(Error::Cancelled(t!("actions-cancelled").to_owned())),
            Either::Right((Err(_), work)) => work.await,
        };
        if job.reply.send(outcome).is_err() {
            log::debug!("nobody waits for the result of the action");
        }
    }

    /// Runs one action.
    ///
    /// # Errors
    ///
    /// Those of the App Actions draft: an action or a thing that does not
    /// exist, arguments that do not fit, or what the backend refused.
    pub async fn run(
        &self,
        action: &str,
        arguments: Value,
        files: Vec<PassedFile>,
    ) -> Result<Outcome, Error> {
        let title =
            title(action).ok_or_else(|| Error::NotFound(format!("no action '{action}'")))?;
        let answer = self.perform(action, arguments, files, &title).await?;
        Ok(Outcome {
            text: Some(
                answer
                    .text
                    .unwrap_or_else(|| t!("actions-done", action = title)),
            ),
            data: answer.data.map(|data| data.to_string()),
            files: answer.file.map(|file| vec![file]),
        })
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "one line for each action of the manifest"
    )]
    async fn perform(
        &self,
        action: &str,
        arguments: Value,
        files: Vec<PassedFile>,
        title: &str,
    ) -> Result<Answer, Error> {
        let backend = &self.backend;
        let submitted = |submitted| Self::submitted(title, submitted);
        match action {
            // The connection.
            "show-status" => self.status(read(arguments)?).await,
            "connect" => self.connect(read(arguments)?, true).await,
            "disconnect" => self.connect(read(arguments)?, false).await,
            "list-devices" => self.devices(read(arguments)?).await,
            "show-device" => self.device(read(arguments)?).await,
            "ping-device" => self.ping(read(arguments)?).await,
            "explain-my-access" => self.explain_mine(read(arguments)?).await,
            "list-exit-nodes" => self.exit_nodes(read(arguments)?).await,
            "use-exit-node" => self.use_exit_node(read(arguments)?).await,
            "stop-exit-node" => {
                let Nothing {} = read(arguments)?;
                backend.set_exit_node(None).await?;
                Ok(Answer::default())
            }
            "set-local-network" => self.local_network(read(arguments)?).await,
            // The DNS filter of this device.
            "show-dns-filter" => self.dns_filter(read(arguments)?).await,
            "turn-on-dns-filter" => self.turn_dns_filter(read(arguments)?, true).await,
            "turn-off-dns-filter" => self.turn_dns_filter(read(arguments)?, false).await,
            "list-blocked-names" => self.blocked_names(read(arguments)?).await,
            "clear-blocked-names" => {
                let Nothing {} = read(arguments)?;
                backend.clear_dns_history().await?;
                Ok(Answer::default())
            }
            "record-blocked-names" => self.record_blocked(read(arguments)?).await,
            // Asking administrators.
            "request-access" => self.request_access(read(arguments)?).await,
            "request-unblock" => self.request_unblock(read(arguments)?).await,
            "list-my-requests" => self.my_asks(read(arguments)?).await,
            // The account and the networks of this device.
            "show-account" => self.account(read(arguments)?).await,
            "list-my-devices" => self.my_devices(read(arguments)?).await,
            "check-requirements" => self.requirements(read(arguments)?).await,
            "list-networks" => self.networks(read(arguments)?).await,
            "switch-network" => self.switch_network(read(arguments)?).await,
            "rename-network" => self.rename_network(read(arguments)?).await,
            "remove-network" => self.remove_network(read(arguments)?).await,
            "log-out" => {
                let Nothing {} = read(arguments)?;
                backend.logout().await?;
                Ok(Answer::default())
            }
            // The app.
            "show-diagnostics" => self.diagnostics(read(arguments)?).await,
            "export-logs" => self.logs(read(arguments)?).await,
            "create-diagnostics-report" => self.report(read(arguments)?).await,
            "check-updates" => self.updates(read(arguments)?).await,
            "open-screen" => self.open_screen(&read(arguments)?),
            "open-invitation" => self.open_invitation(&read(arguments)?),
            // Administration: people and devices.
            "show-organization" => self.organization(read(arguments)?).await,
            "list-pending-devices" => self.pending_devices(read(arguments)?).await,
            "approve-device" => self.decide_device(read(arguments)?, true).await,
            "reject-device" => self.decide_device(read(arguments)?, false).await,
            "list-invitations" => self.invitations(read(arguments)?).await,
            "create-invitation" => self.create_invitation(read(arguments)?).await,
            "revoke-invitation" => self.revoke_invitation(read(arguments)?).await,
            "list-people" => self.people(read(arguments)?).await,
            "show-person" => self.person(read(arguments)?).await,
            "rename-person" => self.rename_person(read(arguments)?).await,
            "suspend-person" => self.suspend(read(arguments)?, true).await,
            "restore-person" => self.suspend(read(arguments)?, false).await,
            "delete-person" => self.delete_person(read(arguments)?).await,
            "rename-device" => self.rename_device(read(arguments)?).await,
            "revoke-device" => self.revoke_device(read(arguments)?).await,
            "renew-device" => self.renew_device(read(arguments)?).await,
            "show-device-requirements" => self.device_requirements(read(arguments)?).await,
            "list-groups" => self.groups(read(arguments)?).await,
            "show-group" => self.group(read(arguments)?).await,
            "create-group" => self.create_group(read(arguments)?).await,
            "rename-group" => self.rename_group(read(arguments)?).await,
            "delete-group" => self.delete_group(read(arguments)?).await,
            "add-to-group" => Ok(submitted(self.move_people(read(arguments)?, true).await?)),
            "remove-from-group" => Ok(submitted(self.move_people(read(arguments)?, false).await?)),
            "list-roles" => self.roles(read(arguments)?).await,
            "give-role" => self.set_role(read(arguments)?, true).await,
            "take-role" => self.set_role(read(arguments)?, false).await,
            "list-requests" => self.asks(read(arguments)?).await,
            "answer-request" => self.answer_ask(read(arguments)?).await,
            // Administration: what may reach what.
            "list-rules" => self.rules(read(arguments)?).await,
            "show-rule" => self.rule(read(arguments)?).await,
            "create-rule" => Ok(submitted(self.create_rule(read(arguments)?).await?)),
            "change-rule" => Ok(submitted(self.change_rule(read(arguments)?).await?)),
            "turn-on-rule" => Ok(submitted(self.turn_rule(read(arguments)?, true).await?)),
            "turn-off-rule" => Ok(submitted(self.turn_rule(read(arguments)?, false).await?)),
            "delete-rule" => Ok(submitted(self.delete_rule(read(arguments)?).await?)),
            "explain-access" => self.explain(read(arguments)?).await,
            "list-changes" => self.changes(read(arguments)?).await,
            "show-change" => self.change(read(arguments)?).await,
            "approve-change" => self.approve_change(read(arguments)?).await,
            "reject-change" => self.reject_change(read(arguments)?).await,
            "withdraw-change" => self.withdraw_change(read(arguments)?).await,
            "show-history" => self.history(read(arguments)?).await,
            "undo-version" => Ok(submitted(self.undo(read(arguments)?).await?)),
            "restore-version" => Ok(submitted(self.restore(read(arguments)?).await?)),
            "list-organization-exit-nodes" => self.all_exit_nodes(read(arguments)?).await,
            "approve-exit-node" => Ok(submitted(self.decide_exit(read(arguments)?, true).await?)),
            "reject-exit-node" => Ok(submitted(self.decide_exit(read(arguments)?, false).await?)),
            // Administration: the DNS filter.
            "list-dns-lists" => self.dns_lists(read(arguments)?).await,
            "add-dns-list" => Ok(submitted(self.add_dns_list(read(arguments)?, files).await?)),
            "refresh-dns-list" => self.refresh_dns_list(read(arguments)?).await,
            "delete-dns-list" => Ok(submitted(self.delete_dns_list(read(arguments)?).await?)),
            "list-dns-rules" => self.dns_rules(read(arguments)?).await,
            "create-dns-rule" => Ok(submitted(self.create_dns_rule(read(arguments)?).await?)),
            "turn-on-dns-rule" => Ok(submitted(self.turn_dns_rule(read(arguments)?, true).await?)),
            "turn-off-dns-rule" => Ok(submitted(
                self.turn_dns_rule(read(arguments)?, false).await?,
            )),
            "delete-dns-rule" => Ok(submitted(self.delete_dns_rule(read(arguments)?).await?)),
            "explain-dns" => self.explain_dns(read(arguments)?).await,
            "lock-dns-filter" => self.lock_dns_filter(read(arguments)?, true).await,
            "unlock-dns-filter" => self.lock_dns_filter(read(arguments)?, false).await,
            // Administration: the organization.
            "show-settings" => self.settings(read(arguments)?).await,
            "change-settings" => self.change_settings(read(arguments)?).await,
            "show-infrastructure" => self.infrastructure(read(arguments)?).await,
            "show-analytics" => self.analytics(read(arguments)?).await,
            "list-alerts" => self.alerts(read(arguments)?).await,
            "delete-alert" => self.delete_alert(read(arguments)?).await,
            "list-tokens" => self.tokens(read(arguments)?).await,
            "revoke-token" => self.revoke_token(read(arguments)?).await,
            "list-webhooks" => self.webhooks(read(arguments)?).await,
            "turn-on-webhook" => self.turn_webhook(read(arguments)?, true).await,
            "turn-off-webhook" => self.turn_webhook(read(arguments)?, false).await,
            "test-webhook" => self.test_webhook(read(arguments)?).await,
            "delete-webhook" => self.delete_webhook(read(arguments)?).await,
            "show-directory" => self.directory(read(arguments)?).await,
            _ => Err(Error::NotFound(format!("no action '{action}'"))),
        }
    }

    /// Some changes wait for another administrator.
    fn submitted(title: &str, submitted: Submitted) -> Answer {
        match submitted {
            Submitted::Applied { version } => {
                Answer::default().with(json!({"applied": true, "version": version}))
            }
            Submitted::Requested { approver, .. } => {
                Answer::said(t!("actions-waits", action = title, who = approver))
                    .with(json!({"applied": false, "waits_for": approver}))
            }
            Submitted::Updated { .. } => Answer::default().with(json!({"applied": false})),
        }
    }

    fn reference(&self, kind: Kind, id: u32, revision: Option<u64>) -> String {
        let (kind, session) = (kind.as_str(), &self.session);
        revision.map_or_else(
            || format!("{kind}-{session}-{id}"),
            |revision| format!("{kind}-{session}-{id}-{revision}"),
        )
    }

    fn referred(&self, kind: Kind, text: &str) -> Result<Reference, Error> {
        let mut parts = text.split('-');
        if parts.next() != Some(kind.as_str()) {
            return Err(Error::InvalidArguments(format!(
                "'{text}' is not the reference of a {}",
                kind.as_str()
            )));
        }
        if parts.next() != Some(&self.session) {
            return Err(Error::NotFound(format!(
                "'{text}' comes from an earlier list; list them again"
            )));
        }
        let id = parts.next().and_then(|id| id.parse().ok());
        let revision = parts.next().map(str::parse).transpose();
        match (id, revision) {
            (Some(id), Ok(revision)) => Ok(Reference { id, revision }),
            _ => Err(Error::InvalidArguments(format!(
                "'{text}' is not a reference"
            ))),
        }
    }
}

/// The content of the file `name`, at most `most` bytes.
fn content(files: Vec<PassedFile>, name: &str, most: u64) -> Result<Vec<u8>, Error> {
    let (_, _, descriptor) = files
        .into_iter()
        .find(|(passed, _, _)| passed == name)
        .ok_or_else(|| Error::InvalidArguments(format!("no file '{name}' was passed")))?;
    let failed = |error: std::io::Error| Error::Failed(format!("{name}: {error}"));
    let mut file = File::from(OwnedFd::from(descriptor));
    // The client may have read from it, and both share the position.
    file.rewind().map_err(failed)?;
    let mut content = Vec::new();
    file.take(most + 1)
        .read_to_end(&mut content)
        .map_err(failed)?;
    if u64::try_from(content.len()).is_ok_and(|length| length <= most) {
        Ok(content)
    } else {
        Err(Error::InvalidArguments(format!(
            "{name} is larger than {most} bytes"
        )))
    }
}
