//! Member side over the client service IPC (`acequia-ipc`); admin calls go
//! to the in-memory admin backend until the coordinator admin API exists.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use acequia_ipc::{
    Client, ClientError, Event, IpcError, Login, LoginState, PeerInfo, PreferencesUpdate, Reply,
    Request, SessionState, Topics, TunnelState,
};
use futures_channel::mpsc::unbounded;

use super::mock::MockBackend;
use super::{Backend, BackendError, BackendEvent, Events, Pending};
use crate::backend::types::{
    Account, AdminOverview, Ago, Change, ChangeRequest, Connection, CoordinatorInfo,
    DeviceApproval, DeviceId, DeviceKind, DevicePosture, Diagnostics, DnsAdmin, DnsGroup, DnsInfo,
    Enrollment, ExitChoice, ExitNodeAdmin, Explanation, Federation, FederationPreview, GroupDetail,
    GroupId, GroupSummary, HistoryFilter, IdentitySettings, Infrastructure, Invite, Mailbox,
    Moment, MyDevice, NetworkEntry, NewInvite, NewProvider, Peer, PeerDetail, PeerPath, PickScope,
    PolicyVersion, Preview, RequestDetail, RequestId, Role, RoleDetail, RoleSummary, Rule,
    RuleFilter, RuleId, RuleList, SearchResults, SelfExplanation, Share, Status, Submitted,
    TargetKind, UserDetail, UserId, UserSummary,
};

/// Real member backend for desktop builds.
#[derive(Clone)]
pub struct IpcBackend {
    client: Client,
    ids: Arc<Mutex<Vec<acequia_core::DeviceId>>>,
    admin: MockBackend,
}

impl std::fmt::Debug for IpcBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcBackend").finish_non_exhaustive()
    }
}

impl Default for IpcBackend {
    fn default() -> Self {
        Self::new(Client::default())
    }
}

impl IpcBackend {
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self {
            client,
            ids: Arc::new(Mutex::new(Vec::new())),
            admin: MockBackend::default(),
        }
    }

    fn call(
        &self,
        request: Request,
    ) -> impl std::future::Future<Output = Result<Reply, BackendError>> + 'static {
        let client = self.client.clone();
        async move { client.request_async(&request).await.map_err(map_error) }
    }

    fn done(&self, request: Request) -> Pending<()> {
        let call = self.call(request);
        Box::pin(async move {
            call.await?;
            Ok(())
        })
    }
}

fn map_error(err: ClientError) -> BackendError {
    match err {
        ClientError::Endpoint(_) | ClientError::Codec(_) => BackendError::ServiceDown,
        ClientError::Service(IpcError::Denied) => BackendError::Denied,
        ClientError::Service(other) => BackendError::Refused(other.to_string()),
    }
}

fn local_id(ids: &Mutex<Vec<acequia_core::DeviceId>>, id: acequia_core::DeviceId) -> DeviceId {
    let index = {
        let mut ids = ids.lock().unwrap_or_else(PoisonError::into_inner);
        ids.iter()
            .position(|known| *known == id)
            .unwrap_or_else(|| {
                ids.push(id);
                ids.len() - 1
            })
    };
    DeviceId(u32::try_from(index).unwrap_or(u32::MAX))
}

fn remote_id(
    ids: &Mutex<Vec<acequia_core::DeviceId>>,
    id: DeviceId,
) -> Option<acequia_core::DeviceId> {
    ids.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(id.0 as usize)
        .copied()
}

fn map_status(status: &acequia_ipc::Status, ids: &Mutex<Vec<acequia_core::DeviceId>>) -> Status {
    let (enrollment, org, device, ipv6) = match &status.login {
        LoginState::LoggedOut => (
            Enrollment::None,
            String::new(),
            String::new(),
            String::new(),
        ),
        LoginState::Registering => (
            Enrollment::Pending {
                device: String::new(),
                code: String::new(),
            },
            String::new(),
            String::new(),
            String::new(),
        ),
        LoginState::LoggedIn(me) => (
            Enrollment::Enrolled,
            me.domain.to_string(),
            me.name.to_string(),
            me.ipv6.to_string(),
        ),
    };
    let peers = status.netmap.as_ref().map_or(0, |n| n.peers);
    let connection = match (&status.session, &status.tunnel, status.want_up) {
        (_, TunnelState::Failed { .. }, _) => Connection::ServiceDown { retry_in: 5 },
        (SessionState::Stopped { .. }, _, _) => Connection::SessionExpired,
        (_, _, false) => Connection::Disconnected,
        (SessionState::Connected, TunnelState::Up { .. }, true) => Connection::Connected,
        (SessionState::Disconnected { .. }, TunnelState::Up { .. }, true) => Connection::Degraded,
        _ => Connection::Connecting { peers },
    };
    Status {
        enrollment,
        connection,
        org,
        initials: device.chars().take(2).collect::<String>().to_uppercase(),
        device,
        ipv6,
        exit_node: status.preferences.exit_node.map(|id| ExitChoice {
            id: local_id(ids, id),
            name: String::new(),
            region: String::new(),
            path: PeerPath::Connecting,
        }),
        dns_blocked_today: 0,
        dns_active: status.preferences.accept_dns,
        admin: None,
        pending_approvals: 0,
        version: status.version.clone(),
    }
}

fn map_peer(info: &PeerInfo, ids: &Mutex<Vec<acequia_core::DeviceId>>) -> Peer {
    Peer {
        id: local_id(ids, info.id),
        name: info.name.to_string(),
        kind: DeviceKind::Laptop,
        owner: info.fqdn.clone().unwrap_or_default(),
        groups: vec![],
        this_device: false,
        path: if info.online {
            PeerPath::Direct { latency_ms: 0 }
        } else {
            PeerPath::Offline { since: Ago(0) }
        },
    }
}

async fn all_peers(
    client: Client,
    ids: Arc<Mutex<Vec<acequia_core::DeviceId>>>,
) -> Result<Vec<PeerInfo>, BackendError> {
    let mut out = Vec::new();
    loop {
        let offset = u32::try_from(out.len()).unwrap_or(u32::MAX);
        let reply = client
            .request_async(&Request::Peers {
                offset,
                limit: acequia_ipc::MAX_PEERS_PAGE,
            })
            .await
            .map_err(map_error)?;
        let Reply::Peers(page) = reply else {
            return Err(BackendError::Refused(
                "respuesta inesperada del servicio".into(),
            ));
        };
        let done = page.peers.is_empty()
            || offset + u32::try_from(page.peers.len()).unwrap_or(0) >= page.total;
        out.extend(page.peers);
        if done {
            for peer in &out {
                local_id(&ids, peer.id);
            }
            return Ok(out);
        }
    }
}

impl Backend for IpcBackend {
    fn events(&self) -> Events {
        let (tx, rx) = unbounded();
        let client = self.client.clone();
        let ids = Arc::clone(&self.ids);
        let spawned = std::thread::Builder::new()
            .name("acequia-ipc-events".into())
            .spawn(move || {
                loop {
                    let stream = match client.subscribe(Topics {
                        state: true,
                        peers: true,
                        ..Topics::default()
                    }) {
                        Ok(stream) => stream,
                        Err(err) => {
                            log::debug!("service events unavailable: {err}");
                            if tx.is_closed() {
                                return;
                            }
                            std::thread::sleep(Duration::from_secs(5));
                            continue;
                        }
                    };
                    for event in
                        stream
                            .snapshot()
                            .iter()
                            .cloned()
                            .map(Ok)
                            .chain(std::iter::from_fn(|| {
                                match stream.recv_timeout(Duration::from_secs(30)) {
                                    Ok(Some(event)) => Some(Ok(event)),
                                    Ok(None) => Some(Err(false)),
                                    Err(_) => None,
                                }
                            }))
                    {
                        let mapped = match event {
                            Ok(Event::State(status)) => {
                                BackendEvent::Status(map_status(&status, &ids))
                            }
                            Ok(Event::Peers { .. }) => match pollster_peers(&client, &ids) {
                                Some(peers) => BackendEvent::Peers(peers),
                                None => continue,
                            },
                            Err(_) => continue,
                        };
                        if tx.unbounded_send(mapped).is_err() {
                            return;
                        }
                    }
                }
            });
        if let Err(err) = spawned {
            log::error!("cannot watch the acequia service: {err}");
        }
        rx
    }

    fn status(&self) -> Pending<Status> {
        let call = self.call(Request::Status);
        let ids = Arc::clone(&self.ids);
        Box::pin(async move {
            match call.await {
                Ok(Reply::Status(status)) => Ok(map_status(&status, &ids)),
                Ok(_) => Err(BackendError::Refused(
                    "respuesta inesperada del servicio".into(),
                )),
                Err(BackendError::ServiceDown) => Ok(Status {
                    enrollment: Enrollment::ServiceMissing,
                    connection: Connection::ServiceDown { retry_in: 5 },
                    org: String::new(),
                    device: String::new(),
                    ipv6: String::new(),
                    initials: String::new(),
                    exit_node: None,
                    dns_blocked_today: 0,
                    dns_active: false,
                    admin: None,
                    pending_approvals: 0,
                    version: String::new(),
                }),
                Err(err) => Err(err),
            }
        })
    }

    fn peers(&self) -> Pending<Vec<Peer>> {
        let client = self.client.clone();
        let ids = Arc::clone(&self.ids);
        Box::pin(async move {
            let peers = all_peers(client, Arc::clone(&ids)).await?;
            Ok(peers.iter().map(|p| map_peer(p, &ids)).collect())
        })
    }

    fn peer(&self, id: DeviceId) -> Pending<PeerDetail> {
        let client = self.client.clone();
        let ids = Arc::clone(&self.ids);
        Box::pin(async move {
            let peers = all_peers(client, Arc::clone(&ids)).await?;
            let wanted = remote_id(&ids, id).ok_or(BackendError::Unavailable)?;
            let info = peers
                .iter()
                .find(|p| p.id == wanted)
                .ok_or(BackendError::Unavailable)?;
            Ok(PeerDetail {
                peer: map_peer(info, &ids),
                os: String::new(),
                seen: Ago(0),
                fqdn: info.fqdn.clone().unwrap_or_default(),
                ipv6: info.ipv6.to_string(),
                ipv4: info.ipv4.map(|v| v.to_string()),
                access: None,
                my_groups: vec![],
                posture_block: None,
            })
        })
    }

    fn set_connected(&self, up: bool) -> Pending<()> {
        self.done(if up { Request::Up } else { Request::Down })
    }

    fn exit_nodes_available(&self) -> Pending<Vec<ExitChoice>> {
        let peers = self.peers();
        Box::pin(async move {
            Ok(peers
                .await?
                .into_iter()
                .map(|p| ExitChoice {
                    id: p.id,
                    region: p.owner,
                    name: p.name,
                    path: p.path,
                })
                .collect())
        })
    }

    fn set_exit_node(&self, exit: Option<DeviceId>) -> Pending<()> {
        let exit_node = match exit {
            None => acequia_ipc::ExitNode::None,
            Some(id) => match remote_id(&self.ids, id) {
                Some(remote) => acequia_ipc::ExitNode::Device(remote),
                None => return Box::pin(async { Err(BackendError::Unavailable) }),
            },
        };
        self.done(Request::SetPreferences(PreferencesUpdate {
            accept_dns: None,
            exit_node: Some(exit_node),
        }))
    }

    fn set_local_network(&self, _allowed: bool) -> Pending<()> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn dns(&self) -> Pending<DnsInfo> {
        let call = self.call(Request::Dns);
        let status = self.call(Request::Status);
        Box::pin(async move {
            let Reply::Dns(dns) = call.await? else {
                return Err(BackendError::Refused(
                    "respuesta inesperada del servicio".into(),
                ));
            };
            let enabled = matches!(status.await?, Reply::Status(s) if s.preferences.accept_dns);
            Ok(DnsInfo {
                enabled,
                enforced: false,
                policy_group: dns.domain.map(|d| d.to_string()).unwrap_or_default(),
                lists: u32::try_from(dns.blocklists.len()).unwrap_or(u32::MAX),
                blocked_today: u32::try_from(dns.stats.blocked).unwrap_or(u32::MAX),
                queries_today: u32::try_from(dns.stats.queries).unwrap_or(u32::MAX),
                recent: vec![],
            })
        })
    }

    fn set_dns_enabled(&self, enabled: bool) -> Pending<()> {
        self.done(Request::SetPreferences(PreferencesUpdate {
            accept_dns: Some(enabled),
            exit_node: None,
        }))
    }

    fn request_unblock(&self, _domain: String) -> Pending<()> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn request_access(&self, _peer: DeviceId) -> Pending<()> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn account(&self) -> Pending<Account> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn my_devices(&self) -> Pending<Vec<MyDevice>> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn networks(&self) -> Pending<Vec<NetworkEntry>> {
        let status = self.status();
        Box::pin(async move {
            let status = status.await?;
            Ok(vec![NetworkEntry {
                domain: status.org,
                label: "Red".into(),
                detail: "conectado".into(),
                active: true,
            }])
        })
    }

    fn switch_network(&self, _domain: String) -> Pending<()> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn diagnostics(&self) -> Pending<Diagnostics> {
        let call = self.call(Request::Status);
        Box::pin(async move {
            let Reply::Status(status) = call.await? else {
                return Err(BackendError::Refused(
                    "respuesta inesperada del servicio".into(),
                ));
            };
            let coordinator = match &status.login {
                LoginState::LoggedIn(me) => me.coordinator.to_string(),
                _ => "Sin red".into(),
            };
            Ok(Diagnostics {
                service: format!("Corriendo, {}", status.version),
                service_ok: true,
                coordinator,
                nat: status
                    .last_error
                    .clone()
                    .unwrap_or_else(|| "Sin errores".into()),
                interface: match &status.tunnel {
                    TunnelState::Up { interface } => interface.clone(),
                    TunnelState::Down => "Apagada".into(),
                    TunnelState::Failed { reason } => reason.clone(),
                },
            })
        })
    }

    fn export_logs(&self) -> Pending<String> {
        let call = self.call(Request::Logs {
            lines: acequia_ipc::MAX_LOG_LINES,
        });
        Box::pin(async move {
            match call.await? {
                Reply::Logs(lines) => Ok(lines.join("\n")),
                _ => Err(BackendError::Refused(
                    "respuesta inesperada del servicio".into(),
                )),
            }
        })
    }

    fn support_report(&self) -> Pending<String> {
        self.export_logs()
    }

    fn logout(&self) -> Pending<()> {
        self.done(Request::Logout)
    }

    fn explain_self(&self, _target: DeviceId) -> Pending<SelfExplanation> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn check_posture(&self) -> Pending<SelfExplanation> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn probe_coordinator(&self, address: String) -> Pending<CoordinatorInfo> {
        Box::pin(async move {
            Ok(CoordinatorInfo {
                domain: address.trim().to_owned(),
                providers: vec![],
                invites_allowed: true,
            })
        })
    }

    fn sign_in(&self, _provider: String) -> Pending<Enrollment> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn redeem_invite(&self, code: String) -> Pending<Enrollment> {
        let parsed = code.trim().parse::<acequia_core::InviteCode>();
        let Ok(code) = parsed else {
            return Box::pin(async {
                Err(BackendError::Refused("El código no es válido.".into()))
            });
        };
        let call = self.call(Request::Login(Box::new(Login {
            code,
            name: None,
            coordinator: None,
        })));
        Box::pin(async move {
            call.await?;
            Ok(Enrollment::Enrolled)
        })
    }

    fn cancel_enrollment(&self) -> Pending<()> {
        self.done(Request::Logout)
    }

    fn install_service(&self) -> Pending<()> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn link_account(&self, _provider: String) -> Pending<()> {
        Box::pin(async { Err(BackendError::Unavailable) })
    }

    fn admin_overview(&self) -> Pending<AdminOverview> {
        self.admin.admin_overview()
    }
    fn approvals(&self) -> Pending<Vec<DeviceApproval>> {
        self.admin.approvals()
    }
    fn decide_approval(&self, device: DeviceId, approve: bool) -> Pending<()> {
        self.admin.decide_approval(device, approve)
    }
    fn set_approve_members(&self, on: bool) -> Pending<()> {
        self.admin.set_approve_members(on)
    }
    fn invites(&self) -> Pending<Vec<Invite>> {
        self.admin.invites()
    }
    fn create_invite(&self, invite: NewInvite) -> Pending<Invite> {
        self.admin.create_invite(invite)
    }
    fn users(&self, query: String) -> Pending<Vec<UserSummary>> {
        self.admin.users(query)
    }
    fn user(&self, id: UserId) -> Pending<UserDetail> {
        self.admin.user(id)
    }
    fn set_user_admin(&self, id: UserId, admin: bool) -> Pending<()> {
        self.admin.set_user_admin(id, admin)
    }
    fn suspend_user(&self, id: UserId, suspended: bool) -> Pending<()> {
        self.admin.suspend_user(id, suspended)
    }
    fn delete_user(&self, id: UserId) -> Pending<()> {
        self.admin.delete_user(id)
    }
    fn rename_user(&self, id: UserId, name: String) -> Pending<()> {
        self.admin.rename_user(id, name)
    }
    fn groups(&self) -> Pending<Vec<GroupSummary>> {
        self.admin.groups()
    }
    fn group(&self, id: GroupId) -> Pending<GroupDetail> {
        self.admin.group(id)
    }
    fn delete_group(&self, id: GroupId) -> Pending<()> {
        self.admin.delete_group(id)
    }
    fn infrastructure(&self) -> Pending<Infrastructure> {
        self.admin.infrastructure()
    }
    fn identity(&self) -> Pending<IdentitySettings> {
        self.admin.identity()
    }
    fn save_provider(&self, provider: NewProvider) -> Pending<()> {
        self.admin.save_provider(provider)
    }
    fn federations(&self) -> Pending<Vec<Federation>> {
        self.admin.federations()
    }
    fn preview_federation(&self, code: String) -> Pending<FederationPreview> {
        self.admin.preview_federation(code)
    }
    fn confirm_federation(&self, code: String, shared: Vec<GroupId>) -> Pending<()> {
        self.admin.confirm_federation(code, shared)
    }
    fn rules_list(&self, filter: RuleFilter, query: String) -> Pending<RuleList> {
        self.admin.rules_list(filter, query)
    }
    fn rule(&self, id: RuleId) -> Pending<Rule> {
        self.admin.rule(id)
    }
    fn directory_search(
        &self,
        query: String,
        kind: TargetKind,
        scope: PickScope,
    ) -> Pending<SearchResults> {
        self.admin.directory_search(query, kind, scope)
    }
    fn changes_preview(&self, change: Change) -> Pending<Preview> {
        self.admin.changes_preview(change)
    }
    fn changes_submit(&self, change: Change, note: String) -> Pending<Submitted> {
        self.admin.changes_submit(change, note)
    }
    fn requests_list(&self, mailbox: Mailbox) -> Pending<Vec<ChangeRequest>> {
        self.admin.requests_list(mailbox)
    }
    fn request(&self, id: RequestId) -> Pending<RequestDetail> {
        self.admin.request(id)
    }
    fn approve_request(&self, id: RequestId) -> Pending<u64> {
        self.admin.approve_request(id)
    }
    fn reject_request(&self, id: RequestId, reason: String) -> Pending<()> {
        self.admin.reject_request(id, reason)
    }
    fn withdraw_request(&self, id: RequestId) -> Pending<()> {
        self.admin.withdraw_request(id)
    }
    fn ask_update(&self, id: RequestId) -> Pending<()> {
        self.admin.ask_update(id)
    }
    fn explain(
        &self,
        from: DeviceId,
        to: DeviceId,
        port: Option<u16>,
        at: Moment,
    ) -> Pending<Explanation> {
        self.admin.explain(from, to, port, at)
    }
    fn history(&self, filter: HistoryFilter) -> Pending<Vec<PolicyVersion>> {
        self.admin.history(filter)
    }
    fn version(&self, version: u64) -> Pending<PolicyVersion> {
        self.admin.version(version)
    }
    fn roles(&self) -> Pending<Vec<RoleSummary>> {
        self.admin.roles()
    }
    fn role(&self, role: Role) -> Pending<RoleDetail> {
        self.admin.role(role)
    }
    fn set_role_member(&self, role: Role, user: UserId, member: bool) -> Pending<()> {
        self.admin.set_role_member(role, user, member)
    }
    fn exit_node_admin(&self) -> Pending<Vec<ExitNodeAdmin>> {
        self.admin.exit_node_admin()
    }
    fn shares(&self) -> Pending<Vec<Share>> {
        self.admin.shares()
    }
    fn dns_profiles(&self) -> Pending<DnsAdmin> {
        self.admin.dns_profiles()
    }
    fn dns_group(&self, group: GroupId) -> Pending<DnsGroup> {
        self.admin.dns_group(group)
    }
    fn posture(&self, device: DeviceId) -> Pending<DevicePosture> {
        self.admin.posture(device)
    }
}

/// Blocking fetch of the whole peer list from the event thread.
fn pollster_peers(client: &Client, ids: &Mutex<Vec<acequia_core::DeviceId>>) -> Option<Vec<Peer>> {
    let mut out = Vec::new();
    loop {
        let offset = u32::try_from(out.len()).unwrap_or(u32::MAX);
        let Ok(Reply::Peers(page)) = client.request(&Request::Peers {
            offset,
            limit: acequia_ipc::MAX_PEERS_PAGE,
        }) else {
            return None;
        };
        let done = page.peers.is_empty()
            || offset + u32::try_from(page.peers.len()).unwrap_or(0) >= page.total;
        out.extend(page.peers.iter().map(|p| map_peer(p, ids)));
        if done {
            return Some(out);
        }
    }
}
