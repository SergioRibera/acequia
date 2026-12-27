//! The service side of the IPC API (`acequia-ipc`): decoding, authorization
//! and dispatch of each request.
//!
//! The endpoint admits every local user ([`AccessPolicy::AnyUser`]); each
//! request is authorized from the peer's OS credentials ([`Caller`]) and
//! the daemon's [`Gate`]: reads are allowed to everyone, changes only to
//! administrators (root, elevated Windows administrators, `LocalSystem`)
//! and the operator account, which only administrators may choose
//! (`SetOperator`, [`Access::Admin`]). Registering the device
//! ([`Access::Register`]) is open to every local user while nobody holds
//! it (no identity, no registration under way, no operator designated by
//! an administrator); the daemon task checks that again when it takes the
//! login, and the user who registers becomes the operator. That user then
//! owns the device's membership on this machine: other local users still
//! read its state, and an administrator can always log it out or name
//! another operator. Admin calls, coordinator notices and posture act
//! as (or read about) the device's owner and follow the rule of changes
//! ([`Access::Account`]): the coordinator then authorizes each admin call
//! by that person's roles. Requests are capped at
//! [`acequia_ipc::MAX_ADMIN_REQUEST_BYTES`] before decoding and at
//! [`acequia_ipc::MAX_REQUEST_BYTES`] for everything but admin calls.
//! While the organization keeps the active network's connection on
//! ([`acequia_ipc::Status::locked`]), what would turn it off
//! ([`Request::locked_action`]) is refused with [`IpcError::Locked`] to
//! everyone but administrators, the operator included;
//! refusals are logged with the caller's account and the request's name
//! only, at most a few times a minute.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use acequia_core::control::admin::AdminCall;
use acequia_ipc::{
    ADMIN_TIMEOUT, Access, DEVICE_CHECKS_WAIT, InvitePreview, IpcError, Join, LocalNetwork,
    MAX_ADMIN_REQUEST_BYTES, MAX_LOG_LINES, MAX_MESSAGE_BYTES, MAX_PEERS_PAGE, MAX_REQUEST_BYTES,
    PROTOCOL_VERSION, Reply, Request, Response, Topics, codec,
};
use acequia_session::CoordinatorResolver;
use acequia_tunnel::account::LoginCommand;
use acequia_tunnel::update::Updates;
use istmo_plugins::{AccessPolicy, PeerCredentials, Service, UserId};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};

use crate::daemon::{Change, Command, NetworkChange, Shared};
use crate::posture::DeviceChecks;
use crate::state::AccountId;

/// Largest topics message a subscriber may send.
const MAX_TOPICS_BYTES: usize = 64;
/// How long a change waits for the daemon task to take and answer it.
const CHANGE_TIMEOUT: Duration = Duration::from_secs(8);
/// How long an admin call waits for the daemon task to relay and answer
/// it: the daemon's own coordinator timeout plus the time to hand it over.
const ADMIN_WAIT: Duration = ADMIN_TIMEOUT.saturating_add(Duration::from_secs(1));
/// Refusals logged at `WARN` per minute; the rest go to `DEBUG`.
const DENIALS_LOGGED_PER_MINUTE: u64 = 10;

/// Who sent a request, as the OS reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    account: AccountId,
    admin: bool,
}

impl Caller {
    /// A caller running as `user`, with administrator rights or not.
    #[must_use]
    pub fn new(user: &UserId, admin: bool) -> Self {
        Self {
            account: AccountId::from(user),
            admin,
        }
    }

    /// Whether this caller may send a request of `access` past `gate`.
    #[must_use]
    pub fn may(&self, access: Access, gate: &Gate) -> bool {
        let changes = self.admin || gate.operator.as_ref() == Some(&self.account);
        match access {
            Access::Read => true,
            Access::Change | Access::Account => changes,
            Access::Register => changes || gate.open,
            Access::Admin => self.admin,
        }
    }

    /// The caller's account.
    #[must_use]
    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    /// Whether the caller has administrator rights.
    #[must_use]
    pub const fn is_admin(&self) -> bool {
        self.admin
    }
}

impl From<&PeerCredentials> for Caller {
    fn from(peer: &PeerCredentials) -> Self {
        Self::new(peer.user(), peer.is_admin())
    }
}

/// What decides who may change the service besides administrators.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gate {
    /// The operator account, when one is set and resolves.
    pub operator: Option<AccountId>,
    /// Any local user may register the device: it has no identity, no
    /// registration is under way and no administrator designated an
    /// operator.
    pub open: bool,
}

/// The endpoint's access policy: every local user, authorized per request.
#[must_use]
pub fn access_policy() -> AccessPolicy {
    AccessPolicy::AnyUser
}

/// Decodes the topics of a subscription.
pub(crate) fn topics(bytes: &[u8]) -> Option<Topics> {
    codec::decode::<Topics>(bytes, MAX_TOPICS_BYTES).ok()
}

/// Answers requests: reads from the shared state, changes through the
/// daemon task.
#[derive(Debug, Clone)]
pub struct IpcHandler {
    shared: Arc<Shared>,
    updates: Arc<Updates>,
    checks: DeviceChecks,
    commands: mpsc::Sender<Command>,
    runtime: Handle,
    denials: Arc<DenialLog>,
}

impl IpcHandler {
    pub(crate) fn new(
        shared: Arc<Shared>,
        updates: Arc<Updates>,
        checks: DeviceChecks,
        commands: mpsc::Sender<Command>,
        runtime: Handle,
    ) -> Self {
        Self {
            shared,
            updates,
            checks,
            commands,
            runtime,
            denials: Arc::default(),
        }
    }

    /// Answers one encoded request of `caller` with an encoded
    /// [`Response`].
    ///
    /// Blocks until a change is accepted; call it from a thread outside the
    /// daemon's runtime (istmo runs each request on a thread of its own).
    ///
    /// # Panics
    ///
    /// On a thread of the daemon's tokio runtime, for changes.
    #[must_use]
    pub fn handle(&self, caller: &Caller, request: &[u8]) -> Vec<u8> {
        let response = self.respond(caller, request);
        let encoded = match codec::encode(&response) {
            Ok(encoded) if encoded.len() <= MAX_MESSAGE_BYTES as usize => Ok(encoded),
            Ok(_) => Err(IpcError::ReplyTooLarge),
            Err(error) => {
                tracing::error!(%error, "cannot encode an IPC reply");
                Err(IpcError::Failed("internal error".to_owned()))
            }
        };
        encoded.unwrap_or_else(|error| codec::encode(&Response::Err(error)).unwrap_or_default())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per request of the API, each short"
    )]
    fn respond(&self, caller: &Caller, bytes: &[u8]) -> Response {
        let request = codec::decode_request(bytes, MAX_ADMIN_REQUEST_BYTES).map_err(|error| {
            tracing::debug!(%error, "undecodable IPC request");
            match error {
                codec::CodecError::TooLarge { .. } => IpcError::TooLarge,
                // Only admin calls may be this long.
                codec::CodecError::Malformed if bytes.len() > MAX_REQUEST_BYTES => {
                    IpcError::TooLarge
                }
                codec::CodecError::UnsupportedVersion { .. } => IpcError::UnsupportedVersion {
                    supported: PROTOCOL_VERSION,
                },
                // A newer app or command line: say so, keep serving.
                codec::CodecError::Unsupported { .. } => IpcError::Unsupported,
                codec::CodecError::Malformed | codec::CodecError::Encode => IpcError::Malformed,
            }
        })?;
        if bytes.len() > request.max_len() {
            return Err(IpcError::TooLarge);
        }
        if !caller.may(request.access(), &self.shared.gate()) {
            self.denials.log(caller, request.name());
            return Err(IpcError::Denied);
        }
        // The organization keeps the connection or the DNS filter on: nobody but the
        // machine's administrators turns it off (root can always stop the
        // service itself; that is the OS's trust boundary).
        if !caller.is_admin()
            && let Some(action) = self.shared.refuses(&request)
        {
            self.denials.log(caller, request.name());
            return Err(IpcError::Locked(action));
        }
        match request {
            Request::Status => Ok(Reply::Status(Box::new(self.shared.status()))),
            Request::Peers { offset, limit } => {
                if !(1..=MAX_PEERS_PAGE).contains(&limit) {
                    return Err(IpcError::Invalid(format!(
                        "limit must be between 1 and {MAX_PEERS_PAGE}"
                    )));
                }
                Ok(Reply::Peers(self.shared.peers(offset, limit)))
            }
            Request::Dns => Ok(Reply::Dns(Box::new(self.shared.dns()))),
            Request::Logs { lines } => {
                if !(1..=MAX_LOG_LINES).contains(&lines) {
                    return Err(IpcError::Invalid(format!(
                        "lines must be between 1 and {MAX_LOG_LINES}"
                    )));
                }
                Ok(Reply::Logs(self.shared.logs().tail(usize::from(lines))))
            }
            Request::Up => self.change(Change::Up),
            Request::Down => self.change(Change::Down),
            Request::StopService => crate::unit::stop().map(|()| Reply::Done),
            Request::Login(login) => {
                self.change(Change::Login(login, caller.clone(), None, Vec::new()))
            }
            Request::Logout => self.change(Change::Logout),
            Request::SetOperator { user } => self.change(Change::SetOperator(user)),
            Request::SetPreferences(update) => self.change(Change::SetPreferences(update)),
            Request::Admin(call) => self.admin(call),
            Request::Posture => Ok(Reply::Posture(Box::new(self.shared.posture()))),
            Request::DeviceChecks => Ok(Reply::DeviceChecks(Box::new(
                self.checks.now(DEVICE_CHECKS_WAIT),
            ))),
            Request::ExitNodes => Ok(Reply::ExitNodes(self.shared.exit_nodes())),
            Request::Ping { peer } => self
                .runtime
                .block_on(self.shared.ping(peer))
                .map(Reply::Pong),
            Request::Metrics => Ok(Reply::Metrics(self.shared.metrics().map(Box::new))),
            Request::DnsHistory(query) => self
                .shared
                .dns_history()
                .page(&query)
                .map(|page| Reply::DnsHistory(Box::new(page))),
            Request::DnsLists => Ok(Reply::DnsLists(self.shared.dns_lists())),
            Request::DnsRules => Ok(Reply::DnsRules(self.shared.dns_rules())),
            Request::ClearDnsHistory => {
                self.shared.dns_history().clear();
                Ok(Reply::Done)
            }
            Request::RecordDnsHistory { record } => {
                self.shared.dns_history().set_recording(record);
                Ok(Reply::Done)
            }
            Request::Reauthentication => {
                Ok(Reply::Reauthentication(self.shared.reauthentication()))
            }
            Request::Suspension => Ok(Reply::Suspension(self.shared.suspension())),
            Request::DnsFilterLock => Ok(Reply::DnsFilterLock(self.shared.dns_filter_lock())),
            Request::LocalNetwork => Ok(Reply::LocalNetwork(LocalNetwork {
                allowed: self.shared.local_network(),
                adjustable: true,
            })),
            Request::SetLocalNetwork { allowed } => self.change(Change::SetLocalNetwork(allowed)),
            Request::AnalyticsPreview => Ok(Reply::AnalyticsPreview(Box::new(
                self.shared.analytics().preview(),
            ))),
            Request::Updates => Ok(Reply::Updates(Box::new(self.updates.status()))),
            Request::CheckUpdates => Ok(Reply::Updates(Box::new(self.updates.check()))),
            Request::InstallUpdate { version } => {
                tracing::info!(account = %caller.account(), %version, "update asked for");
                self.updates.install(&version).map(|()| Reply::Done)
            }
            Request::Diagnostics(request) => Ok(Reply::Diagnostics(Box::new(
                self.shared.diagnostics(request, self.shared.host_report()),
            ))),
            Request::InspectInvite(link) => Ok(Reply::Invite(Box::new(InvitePreview::new(
                &link,
                &self.shared.status().login,
                &self.shared.networks(),
            )))),
            Request::Networks => Ok(Reply::Networks(Box::new(self.shared.networks()))),
            Request::SwitchNetwork { id, confirmed } => {
                self.network(NetworkChange::Switch { id, confirmed })
            }
            Request::CancelSwitch => self.network(NetworkChange::Cancel),
            Request::RenameNetwork { id, label } => {
                self.network(NetworkChange::Rename { id, label })
            }
            Request::RemoveNetwork { id, leave } => {
                self.network(NetworkChange::Remove { id, leave })
            }
            Request::CheckNetwork { id } => self.network(NetworkChange::Check { id }),
            Request::Join(join) => self.join(*join, caller),
            Request::Enrollment(target) => {
                let target = self.resolve(*target)?;
                self.login_command(LoginCommand::Enrollment(target))
            }
            Request::LoginStart(request) => {
                let target = self.resolve(request.target)?;
                self.login_command(LoginCommand::Start(target, request.start))
            }
            Request::LinkLogin(proof) => self.login_command(LoginCommand::Link(*proof)),
            Request::Enroll(request) => self.enroll(request, caller),
        }
    }

    /// Resolves an open link's coordinator here, outside the daemon task,
    /// and hands the daemon the enrollment with every coordinator the link
    /// names.
    fn enroll(&self, mut request: Box<acequia_ipc::EnrollRequest>, caller: &Caller) -> Response {
        let coordinators = request
            .target
            .link
            .as_ref()
            .map(|link| link.coordinators().to_vec())
            .unwrap_or_default();
        request.target = self.resolve(request.target)?;
        self.change(Change::Enroll(request, caller.clone(), coordinators))
    }

    /// Resolves an open link's coordinator here, outside the daemon task.
    fn resolve(
        &self,
        target: acequia_ipc::EnrollTarget,
    ) -> Result<acequia_ipc::EnrollTarget, IpcError> {
        self.runtime
            .block_on(acequia_tunnel::account::resolve_target(target))
    }

    /// Relays a login call through the daemon task.
    fn login_command(&self, command: LoginCommand) -> Response {
        let (reply, answer) = oneshot::channel();
        let commands = self.commands.clone();
        self.runtime.block_on(async move {
            tokio::time::timeout(ADMIN_WAIT, async {
                commands
                    .send(Command::Login(Box::new(command), reply))
                    .await
                    .map_err(|_| IpcError::Failed("the service is stopping".to_owned()))?;
                answer
                    .await
                    .map_err(|_| IpcError::Failed("the service is stopping".to_owned()))?
            })
            .await
            .map_err(|_| IpcError::Timeout)?
        })
    }

    /// Resolves the link's coordinator here, outside the daemon task, then
    /// hands the daemon the login it amounts to: the address resolved and
    /// both keys from the link.
    fn join(&self, join: Join, caller: &Caller) -> Response {
        InvitePreview::new(
            &join.link,
            &self.shared.status().login,
            &self.shared.networks(),
        )
        .membership
        .admits_join()
        .map_err(IpcError::Join)?;
        let address = self
            .runtime
            .block_on(CoordinatorResolver::default().resolve(join.link.coordinators()))
            .map_err(|error| IpcError::Failed(acequia_tunnel::error_chain(&error)))?;
        let name = join.link.name().cloned();
        let coordinators = join.link.coordinators().to_vec();
        self.change(Change::Login(
            Box::new(join.login(address)),
            caller.clone(),
            name,
            coordinators,
        ))
    }

    /// Hands a saved-network request to the daemon task.
    fn network(&self, change: NetworkChange) -> Response {
        let (reply, answer) = oneshot::channel();
        let commands = self.commands.clone();
        self.runtime.block_on(async move {
            tokio::time::timeout(CHANGE_TIMEOUT, async {
                commands
                    .send(Command::Network(change, reply))
                    .await
                    .map_err(|_| IpcError::Failed("the service is stopping".to_owned()))?;
                answer
                    .await
                    .map_err(|_| IpcError::Failed("the service is stopping".to_owned()))?
            })
            .await
            .map_err(|_| IpcError::Busy)?
        })
    }

    /// Relays an admin call through the daemon task, which owns the
    /// control session.
    fn admin(&self, call: Box<AdminCall>) -> Response {
        let (reply, answer) = oneshot::channel();
        let commands = self.commands.clone();
        self.runtime.block_on(async move {
            tokio::time::timeout(ADMIN_WAIT, async {
                commands
                    .send(Command::Admin(call, reply))
                    .await
                    .map_err(|_| IpcError::Failed("the service is stopping".to_owned()))?;
                answer
                    .await
                    .map_err(|_| IpcError::Failed("the service is stopping".to_owned()))?
            })
            .await
            .map_err(|_| IpcError::Timeout)?
            .map(|reply| Reply::Admin(Box::new(reply)))
        })
    }

    fn change(&self, change: Change) -> Response {
        let (reply, answer) = oneshot::channel();
        let commands = self.commands.clone();
        self.runtime.block_on(async move {
            tokio::time::timeout(CHANGE_TIMEOUT, async {
                commands
                    .send(Command::Change(change, reply))
                    .await
                    .map_err(|_| IpcError::Failed("the service is stopping".to_owned()))?;
                answer
                    .await
                    .map_err(|_| IpcError::Failed("the service is stopping".to_owned()))?
            })
            .await
            .map_err(|_| IpcError::Busy)?
            .map(|()| Reply::Done)
        })
    }

    /// Answers a subscription: everyone may follow state and peers;
    /// notices and posture need [`Access::Account`].
    fn subscribe(&self, caller: &Caller, topics_bytes: &[u8]) -> Option<Vec<u8>> {
        let topics = topics(topics_bytes)?;
        if !topics.any() {
            return None;
        }
        if !caller.may(topics.access(), &self.shared.gate()) {
            self.denials.log(caller, "subscribe");
            return None;
        }
        codec::encode(&self.shared.snapshot(topics)).ok()
    }
}

/// The istmo service: credentials in, [`IpcHandler`] out.
pub(crate) struct IpcService(pub(crate) IpcHandler);

impl Service for IpcService {
    fn request(&self, peer: &PeerCredentials, request: Vec<u8>) -> Option<Vec<u8>> {
        Some(self.0.handle(&Caller::from(peer), &request))
    }

    fn subscribe(&self, peer: &PeerCredentials, topics: &[u8]) -> Option<Vec<u8>> {
        self.0.subscribe(&Caller::from(peer), topics)
    }
}

/// Logs refused changes at `WARN` a few times a minute, so a local user
/// cannot flood the journal by sending refused requests in a loop.
#[derive(Debug, Default)]
struct DenialLog {
    minute: AtomicU64,
    count: AtomicU64,
}

impl DenialLog {
    fn log(&self, caller: &Caller, request: &'static str) {
        let minute = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs() / 60);
        if self.minute.swap(minute, Ordering::Relaxed) != minute {
            self.count.store(0, Ordering::Relaxed);
        }
        if self.count.fetch_add(1, Ordering::Relaxed) < DENIALS_LOGGED_PER_MINUTE {
            tracing::warn!(account = %caller.account, request, "IPC change refused: not an administrator or the operator");
        } else {
            tracing::debug!(account = %caller.account, request, "IPC change refused");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn user(uid: u32) -> UserId {
        UserId::from_uid(uid)
    }

    #[cfg(unix)]
    #[test]
    fn reads_are_open_and_changes_need_an_admin_or_the_operator() {
        let root = Caller::new(&user(0), true);
        let operator = Caller::new(&user(1000), false);
        let other = Caller::new(&user(1001), false);
        let held = Gate {
            operator: Some(AccountId::from(&user(1000))),
            open: false,
        };
        let nobody = Gate::default();
        for caller in [&root, &operator, &other] {
            assert!(caller.may(Access::Read, &nobody));
            assert!(caller.may(Access::Read, &held));
        }
        assert!(root.may(Access::Change, &nobody));
        assert!(root.may(Access::Change, &held));
        assert!(operator.may(Access::Change, &held));
        assert!(
            !operator.may(Access::Change, &nobody),
            "no operator configured"
        );
        assert!(!other.may(Access::Change, &held));
        assert!(!other.may(Access::Change, &nobody));
        // Admin calls, notices and posture: the same rule.
        assert!(root.may(Access::Account, &nobody));
        assert!(operator.may(Access::Account, &held));
        assert!(!operator.may(Access::Account, &nobody));
        assert!(!other.may(Access::Account, &held));
        // Only administrators choose the operator: the operator cannot
        // hand its rights to another account.
        assert!(root.may(Access::Admin, &held));
        assert!(!operator.may(Access::Admin, &held));
        assert!(!other.may(Access::Admin, &held));
    }

    #[cfg(unix)]
    #[test]
    fn anyone_registers_a_device_nobody_holds() {
        let root = Caller::new(&user(0), true);
        let operator = Caller::new(&user(1000), false);
        let other = Caller::new(&user(1001), false);
        let open = Gate {
            operator: None,
            open: true,
        };
        for caller in [&root, &operator, &other] {
            assert!(caller.may(Access::Register, &open));
            // Opening registration opens nothing else.
            assert_eq!(caller.may(Access::Change, &open), caller.is_admin());
            assert_eq!(caller.may(Access::Account, &open), caller.is_admin());
            assert_eq!(caller.may(Access::Admin, &open), caller.is_admin());
        }
        // Held (registered, registering or designated): administrators and
        // the operator only.
        let held = Gate {
            operator: Some(AccountId::from(&user(1000))),
            open: false,
        };
        assert!(root.may(Access::Register, &held));
        assert!(operator.may(Access::Register, &held));
        assert!(!other.may(Access::Register, &held));
        assert!(!other.may(Access::Register, &Gate::default()));
    }

    #[test]
    fn topics_are_bounded() {
        let asked = Topics {
            state: true,
            notices: true,
            ..Topics::default()
        };
        let bytes = codec::encode(&asked).unwrap();
        assert_eq!(topics(&bytes), Some(asked));
        assert_eq!(topics(&[0u8; MAX_TOPICS_BYTES + 1]), None);
        assert_eq!(topics(b"state"), None);
    }
}
