//! A stand-in for the client service: the real istmo endpoint in a private
//! directory, answering the IPC requests the app sends with a small
//! organization held in memory, and relaying admin calls to a fake
//! coordinator that applies changes as a sole administrator would.

use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, Change, DeviceView, DirectoryCounts, DirectoryEntries,
    Effect, Explanation, Finding, GroupEntry, GroupMember, GroupView, Impact, InviteStatus,
    InviteView, Member, MemberView, Notice, OrgSettings, PAGE_MAX, PendingDeviceView, PortRule,
    Preview, RESOLVE_MAX, Role, RoleMember, RuleKey, RuleSpec, RuleSummary, RuleView, ScheduleSpec,
    SearchHit, Selector, Submitted, Target, UserView, Verdict, VersionView, WhoAmI,
};
use acequia_core::{
    DeviceId, DeviceName, GroupId, InviteCode, InviteId, LocalId, OrgDomain, OrgId, PortRange,
    RuleId, UserId,
};
use acequia_ipc::{
    Event, IpcError, LoginState, Preferences, Reply, Request, Response, SelfDevice, SessionState,
    Status, Topics, Traffic, TunnelState, codec,
};
use istmo_plugins::{AccessPolicy, EventPublisher, PeerCredentials, Service, SystemServer};

fn id<K: acequia_core::IdKind>(n: u8) -> acequia_core::Id<K> {
    acequia_core::Id::new(OrgId::from([7; 32]), LocalId::from([n; 16]))
}

/// The organization the fake coordinator holds.
#[derive(Debug)]
pub struct World {
    pub version: u64,
    pub rule: RuleSpec,
    /// Every change submitted, in order.
    pub submitted: Vec<Change>,
    /// Every invitation created, as the call that created it.
    pub invites: Vec<AdminCall>,
    /// Devices waiting for approval.
    pub pending: Vec<PendingDeviceView>,
    /// Devices approved (`true`) or rejected, in order.
    pub decided: Vec<(DeviceId, bool)>,
    /// Registrations without an invite, as asked.
    pub enrolled: Vec<acequia_ipc::EnrollRequest>,
    /// The device has no identity yet (onboarding).
    pub logged_out: bool,
    /// Saved networks: Acme (active) and Cliente.
    pub networks: acequia_ipc::Networks,
    /// Switches asked for: the target and whether it was confirmed.
    pub switches: Vec<(OrgId, bool)>,
    /// Networks removed and whether the coordinator was asked first.
    pub removed: Vec<(OrgId, bool)>,
    /// Joins asked for, in order.
    pub joins: Vec<acequia_ipc::Join>,
    /// A registration is under way: the coordinator has not answered.
    pub registering: bool,
    /// The last error the node met while registering.
    pub registration_error: Option<String>,
    /// Logouts asked for (cancelled registrations included).
    pub logouts: usize,
    /// Groups created, by name.
    pub created_groups: Vec<String>,
    /// Organization settings.
    pub settings: OrgSettings,
    /// The node's peers.
    pub peers: Vec<acequia_ipc::PeerInfo>,
    /// Echoes asked for, by peer.
    pub pings: Vec<DeviceId>,
    /// Names the DNS filter blocked in the last day.
    pub blocked_last_day: u64,
    /// The person wants the tunnel up.
    pub want_up: bool,
    /// `Up` and `Down` are answered this late (a tunnel that starts
    /// slowly, the VPN consent on a phone).
    pub up_delay: Option<std::time::Duration>,
    /// `Dns` is answered this late (a busy service).
    pub dns_delay: Option<std::time::Duration>,
    /// `Up` and `Down` are refused with this reason.
    pub up_refused: Option<String>,
    /// People in the organization besides Alice.
    pub crowd: u16,
    /// Directory entries read by id.
    pub resolved: usize,
}

/// The organization of the second saved network.
pub fn cliente_org() -> OrgId {
    OrgId::from([9; 32])
}

fn saved_networks() -> acequia_ipc::Networks {
    let network = |id: OrgId, label: &str, domain: &str, state| acequia_ipc::NetworkInfo {
        id,
        label: acequia_ipc::NetworkLabel::try_from(label).unwrap(),
        org_name: None,
        domain: OrgDomain::try_from(domain).unwrap(),
        account: None,
        device_name: DeviceName::try_from("laptop").unwrap(),
        state,
        last_active: None,
        attention: false,
        coordinator: "192.0.2.1:7447".parse().unwrap(),
        added: 1_766_000_000,
        checked: None,
        revoked_at: None,
    };
    acequia_ipc::Networks {
        networks: vec![
            network(
                OrgId::from([7; 32]),
                "Acme",
                "acme.example",
                acequia_ipc::NetworkState::Active,
            ),
            network(
                cliente_org(),
                "Cliente",
                "cliente.example",
                acequia_ipc::NetworkState::Dormant,
            ),
        ],
        active: Some(OrgId::from([7; 32])),
    }
}

pub fn alice() -> UserId {
    id(1)
}
pub fn laptop() -> DeviceId {
    id(2)
}
pub fn db() -> DeviceId {
    id(3)
}
pub fn devs() -> GroupId {
    id(4)
}
pub fn rule_id() -> RuleId {
    id(5)
}
/// A group only owners hand out.
pub fn admins() -> GroupId {
    id(6)
}
/// A device waiting for approval.
pub fn tablet() -> DeviceId {
    id(8)
}

/// The `n`th person of the crowd ([`World::crowd`]).
pub fn person(n: u16) -> UserId {
    let mut id = [0xc0; 16];
    id[..2].copy_from_slice(&n.to_be_bytes());
    UserId::new(alice().org(), LocalId::from(id))
}

fn groups() -> Vec<GroupView> {
    [(devs(), "devs", false), (admins(), "admins", true)]
        .into_iter()
        .map(|(id, name, owner_only)| GroupView {
            id,
            name: name.to_owned(),
            parents: Vec::new(),
            devices: 1,
            owner_only,
        })
        .collect()
}

fn devices() -> Vec<DeviceView> {
    [(laptop(), "laptop"), (db(), "db")]
        .into_iter()
        .map(|(id, name)| DeviceView {
            id,
            name: DeviceName::try_from(name).unwrap(),
            owner: alice(),
            groups: if id == laptop() { vec![devs()] } else { vec![] },
            created_at: 0,
            revoked_at: None,
            exit: None,
            pending: false,
        })
        .collect()
}

/// The entries matching `query` after `cursor`, as many as a page holds.
fn page<T, I: PartialEq>(
    entries: Vec<T>,
    query: &str,
    cursor: Option<I>,
    key: impl Fn(&T) -> (I, String),
) -> Vec<T> {
    let query = query.to_lowercase();
    let mut entries = entries
        .into_iter()
        .filter(|e| key(e).1.to_lowercase().contains(&query));
    if let Some(cursor) = cursor {
        entries.by_ref().find(|e| key(e).0 == cursor).unwrap();
    }
    entries.take(PAGE_MAX).collect()
}

impl Default for World {
    fn default() -> Self {
        Self {
            version: 16,
            rule: RuleSpec {
                name: "devs a db".to_owned(),
                description: String::new(),
                effect: Effect::Allow,
                enabled: true,
                who: Selector {
                    any_of: vec![Target::Group(devs())],
                    except: Vec::new(),
                },
                reaches: Selector {
                    any_of: vec![Target::Device(db())],
                    except: Vec::new(),
                },
                ports: vec![
                    PortRule::Tcp(PortRange::single(22)),
                    PortRule::Tcp(PortRange::single(443)),
                ],
                schedule: Some(ScheduleSpec {
                    days: 0b001_1111,
                    from: 8 * 60,
                    to: 20 * 60,
                    zone: "America/Argentina/Buenos_Aires".to_owned(),
                }),
                requires: Vec::new(),
            },
            submitted: Vec::new(),
            enrolled: Vec::new(),
            logged_out: false,
            invites: Vec::new(),
            pending: vec![PendingDeviceView {
                device: tablet(),
                name: DeviceName::try_from("tablet").unwrap(),
                owner: alice(),
                invite: None,
                groups: vec![devs()],
                created_at: 0,
                other_approver: false,
            }],
            decided: Vec::new(),
            networks: saved_networks(),
            switches: Vec::new(),
            removed: Vec::new(),
            joins: Vec::new(),
            registering: false,
            registration_error: None,
            logouts: 0,
            created_groups: Vec::new(),
            settings: OrgSettings {
                posture_stale_secs: 86_400,
                request_expiry_secs: 7 * 86_400,
                people_admins_create_tokens: false,
                connection_lock: acequia_core::control::admin::ConnectionLock::default(),
            },
            peers: Vec::new(),
            pings: Vec::new(),
            blocked_last_day: 0,
            want_up: true,
            up_delay: None,
            dns_delay: None,
            up_refused: None,
            crowd: 0,
            resolved: 0,
        }
    }
}

/// The database server, a peer reached directly in 3 ms.
pub fn db_peer() -> acequia_ipc::PeerInfo {
    acequia_ipc::PeerInfo {
        id: db(),
        name: DeviceName::try_from("db").unwrap(),
        fqdn: Some("db.acme.example".to_owned()),
        ipv6: "fd00::db".parse().unwrap(),
        ipv4: Some("100.64.0.9".parse().unwrap()),
        online: true,
        on_demand: false,
        owner: Some("ana".to_owned()),
        groups: vec!["devs".to_owned()],
        path: acequia_ipc::PeerPath::Direct,
        rtt: Some(std::time::Duration::from_micros(2_400)),
    }
}

impl World {
    fn summary(&self) -> RuleSummary {
        RuleSummary {
            rule: RuleView::Visual {
                id: rule_id(),
                rule: self.rule.clone(),
            },
            sentence: "devs can access db".to_owned(),
            created_by: Some(alice()),
            updated_at: Some(0),
            version: Some(self.version),
            pending: None,
            who_devices: 1,
            reaches_devices: 1,
            compliant: 1,
            broken: false,
        }
    }

    /// Alice and the crowd, by name.
    fn users(&self) -> Vec<UserView> {
        let alice = UserView {
            id: alice(),
            name: "Alice".to_owned(),
            placeholder: false,
            roles: vec![Role::Owner, Role::NetworkAdmin],
            groups: vec![devs()],
            devices: 1,
        };
        let crowd = (1..=self.crowd).map(|n| UserView {
            id: person(n),
            name: format!("Persona {n:04}"),
            placeholder: false,
            roles: Vec::new(),
            groups: Vec::new(),
            devices: 0,
        });
        std::iter::once(alice).chain(crowd).collect()
    }

    fn admin(&mut self, call: AdminCall) -> Result<AdminReply, AdminError> {
        Ok(match call {
            AdminCall::WhoAmI => AdminReply::WhoAmI(WhoAmI {
                user: alice(),
                name: "Alice".to_owned(),
                roles: vec![Role::Owner, Role::NetworkAdmin],
                device: laptop(),
                policy_version: self.version,
            }),
            AdminCall::Requests { .. } => AdminReply::Requests(Vec::new()),
            AdminCall::MyAccount => {
                AdminReply::MyAccount(acequia_core::control::admin::MyAccount {
                    user: alice(),
                    name: "Alice".to_owned(),
                    guest: false,
                    provider: Some("Corp SSO".to_owned()),
                    email: Some("alice@acme.example".to_owned()),
                    devices: vec![
                        acequia_core::control::admin::MyDevice {
                            id: laptop(),
                            name: DeviceName::try_from("laptop").unwrap(),
                            created_at: 1,
                            online: true,
                            pending: false,
                            this: true,
                        },
                        acequia_core::control::admin::MyDevice {
                            id: tablet(),
                            name: DeviceName::try_from("tablet").unwrap(),
                            created_at: 2,
                            online: false,
                            pending: true,
                            this: false,
                        },
                    ],
                })
            }
            AdminCall::Users { query, cursor } => {
                AdminReply::Users(page(self.users(), &query, cursor, |u| {
                    (u.id, u.name.clone())
                }))
            }
            AdminCall::Groups { query, cursor } => {
                AdminReply::Groups(page(groups(), &query, cursor, |g| (g.id, g.name.clone())))
            }
            AdminCall::Devices { query, cursor } => {
                AdminReply::Devices(page(devices(), &query, cursor, |d| {
                    (d.id, d.name.to_string())
                }))
            }
            AdminCall::Resolve(refs) => {
                assert!(refs.len() <= RESOLVE_MAX, "{} ids at once", refs.len());
                self.resolved += refs.len();
                let mut users = self.users();
                users.retain(|u| refs.users.contains(&u.id));
                let mut found = groups();
                found.retain(|g| refs.groups.contains(&g.id));
                let mut devices = devices();
                devices.retain(|d| refs.devices.contains(&d.id));
                AdminReply::Resolved(Box::new(DirectoryEntries {
                    users,
                    groups: found
                        .into_iter()
                        .map(|group| GroupEntry { group, people: 1 })
                        .collect(),
                    devices,
                }))
            }
            AdminCall::DirectoryCounts => AdminReply::DirectoryCounts(DirectoryCounts {
                users: u32::from(self.crowd) + 1,
                groups: 2,
                devices: 2,
                blocklists: 0,
            }),
            AdminCall::GroupMembers { skip, .. } => AdminReply::GroupMembers {
                members: self
                    .users()
                    .into_iter()
                    .skip(usize::try_from(skip).unwrap())
                    .take(PAGE_MAX)
                    .map(|u| MemberView {
                        member: GroupMember::User(u.id),
                        name: u.name,
                    })
                    .collect(),
                total: u32::from(self.crowd) + 1,
            },
            AdminCall::UserDevices { user, .. } => {
                let mut devices = devices();
                devices.retain(|d| d.owner == user);
                AdminReply::Devices(devices)
            }
            AdminCall::DnsGroups { .. } => AdminReply::DnsGroups(Vec::new()),
            AdminCall::ExitNodes => AdminReply::ExitNodes(Vec::new()),
            AdminCall::Roles => AdminReply::Roles(
                [Role::Owner, Role::NetworkAdmin]
                    .into_iter()
                    .map(|role| RoleMember {
                        role,
                        user: alice(),
                        since: 0,
                    })
                    .collect(),
            ),
            AdminCall::Rules { cursor: 0, .. } => AdminReply::Rules {
                rules: vec![self.summary()],
                version: self.version,
            },
            AdminCall::Rules { .. } => AdminReply::Rules {
                rules: Vec::new(),
                version: self.version,
            },
            AdminCall::Rule { id } if id == rule_id() => AdminReply::Rule(Box::new(self.summary())),
            AdminCall::Search { .. } => AdminReply::Search {
                hits: vec![SearchHit {
                    target: Target::Group(devs()),
                    name: "devs".to_owned(),
                    devices: 1,
                    people: 1,
                    partner_domain: None,
                }],
                total: 1,
            },
            AdminCall::Preview { base_version, .. } => {
                if base_version != self.version {
                    return Err(AdminError::StaleBase {
                        current: self.version,
                    });
                }
                AdminReply::Preview(Box::new(Preview {
                    impact: Impact {
                        gain_devices: 1,
                        updated_nodes: 2,
                        ..Impact::default()
                    },
                    summary: "devs can access db".to_owned(),
                    needs_approval: false,
                    pending_conflict: None,
                }))
            }
            AdminCall::Submit {
                change,
                base_version,
                ..
            } => {
                if base_version != self.version {
                    return Err(AdminError::StaleBase {
                        current: self.version,
                    });
                }
                if let Change::RuleUpdate { rule, .. } = &change {
                    self.rule = rule.clone();
                }
                self.submitted.push(change);
                self.version += 1;
                AdminReply::Submitted(Submitted::Applied {
                    version: self.version,
                })
            }
            AdminCall::History { .. } => AdminReply::History(vec![VersionView {
                version: self.version,
                author: Some(alice()),
                approver: None,
                request: None,
                summary: "Edited devs a db".to_owned(),
                note: String::new(),
                impact: None,
                change: self.submitted.last().cloned(),
                created_at: 0,
            }]),
            AdminCall::Explain { .. } => AdminReply::Explanation(Box::new(Explanation {
                verdict: Verdict::Allowed,
                deciding: vec![Finding {
                    rule: RuleKey::Rule(rule_id()),
                    name: Some(self.rule.name.clone()),
                    block: false,
                    grant: Vec::new(),
                    principal_path: Vec::new(),
                    resource_path: Vec::new(),
                    owner: None,
                    schedule: None,
                    requirements: Vec::new(),
                }],
                overridden: Vec::new(),
                unmet: Vec::new(),
                other_ports: Vec::new(),
                posture_age: None,
            })),
            AdminCall::InviteCreate {
                ref target,
                max_uses,
                ttl_secs,
                ref groups,
                approval,
            } => {
                let n = u8::try_from(self.invites.len()).unwrap() + 20;
                let user = match target {
                    acequia_core::control::admin::InviteTargetSpec::User(user) => Some(*user),
                    _ => None,
                };
                let view = InviteView {
                    id: InviteId::new(alice().org(), LocalId::from([n; 16])),
                    user,
                    max_uses,
                    uses: 0,
                    expires_at: i64::from(ttl_secs) + 1_800_000_000,
                    status: InviteStatus::Active,
                    groups: groups.clone(),
                    approval,
                    created_by_token: None,
                    external_ref: None,
                };
                self.invites.push(call.clone());
                AdminReply::Invite {
                    invite: view,
                    code: InviteCode::from_parts(LocalId::from([n; 16]), [n; 20]),
                    link: None,
                    web_host: None,
                }
            }
            AdminCall::Invites => AdminReply::Invites(Vec::new()),
            AdminCall::GroupCreate { name } => {
                self.created_groups.push(name.clone());
                AdminReply::Group(GroupView {
                    id: id(30),
                    name,
                    parents: Vec::new(),
                    devices: 0,
                    owner_only: false,
                })
            }
            AdminCall::Settings => AdminReply::Settings(self.settings.clone()),
            AdminCall::SettingsSet { settings } => {
                self.settings = settings.clone();
                AdminReply::Settings(settings)
            }
            AdminCall::PendingDevices => AdminReply::PendingDevices(self.pending.clone()),
            AdminCall::DeviceApprove { device } | AdminCall::DeviceReject { device } => {
                let approve = matches!(call, AdminCall::DeviceApprove { .. });
                let Some(at) = self.pending.iter().position(|p| p.device == device) else {
                    return Err(AdminError::NotFound);
                };
                let waiting = self.pending.remove(at);
                self.decided.push((device, approve));
                AdminReply::Device(DeviceView {
                    id: device,
                    name: waiting.name,
                    owner: waiting.owner,
                    groups: Vec::new(),
                    created_at: 0,
                    revoked_at: (!approve).then_some(1),
                    exit: None,
                    pending: !approve,
                })
            }
            _ => return Err(AdminError::Forbidden),
        })
    }
}

fn status_of(world: &Mutex<World>) -> Status {
    let mut status = status();
    let world = world.lock().unwrap();
    if world.logged_out {
        status.login = LoginState::LoggedOut;
    }
    if !world.want_up {
        status.want_up = false;
        status.session = SessionState::Idle;
        status.tunnel = TunnelState::Down;
    }
    if world.registering {
        status.login = LoginState::Registering;
        status.session = SessionState::Idle;
        status.last_error.clone_from(&world.registration_error);
    }
    status
}

fn status() -> Status {
    Status {
        version: "0.1.0".to_owned(),
        login: LoginState::LoggedIn(Box::new(SelfDevice {
            id: laptop(),
            name: DeviceName::try_from("laptop").unwrap(),
            domain: OrgDomain::try_from("acme.example").unwrap(),
            ipv6: Ipv6Addr::LOCALHOST,
            ipv4: None,
            coordinator: "127.0.0.1:7447".parse().unwrap(),
        })),
        want_up: true,
        session: SessionState::Connected,
        tunnel: TunnelState::Up {
            interface: "acequia0".to_owned(),
        },
        netmap: None,
        traffic: Traffic::default(),
        preferences: Preferences {
            accept_dns: true,
            exit_node: None,
        },
        operator: None,
        last_error: None,
        join_error: None,
        enroll_error: None,
        exit: acequia_ipc::ExitStatus::default(),
        network: None,
        switch: None,
        locked: false,
    }
}

struct Fake(Arc<Mutex<World>>, Arc<OnceLock<EventPublisher>>);

impl Fake {
    fn publish(&self, event: &Event) {
        if let (Some(publisher), Ok(bytes)) = (self.1.get(), codec::encode(event)) {
            let _ = publisher.publish(&bytes);
        }
    }

    /// Switches at once, as a service whose target answers does.
    fn switch(&self, id: OrgId, confirmed: bool) -> Response {
        let (from, networks) = {
            let mut world = self.0.lock().unwrap();
            world.switches.push((id, confirmed));
            if world.networks.get(id).is_none() {
                return Err(IpcError::Network(acequia_ipc::NetworkError::Unknown));
            }
            let from = world.networks.active;
            world.networks.active = Some(id);
            for network in &mut world.networks.networks {
                network.state = if network.id == id {
                    acequia_ipc::NetworkState::Active
                } else {
                    acequia_ipc::NetworkState::Dormant
                };
            }
            (from, world.networks.clone())
        };
        self.publish(&Event::NetworksChanged(Box::new(networks)));
        self.publish(&Event::NetworkSwitched { from, to: Some(id) });
        Ok(Reply::Switching)
    }

    fn remove(&self, id: OrgId, leave: bool) -> Reply {
        let (was_active, networks) = {
            let mut world = self.0.lock().unwrap();
            world.removed.push((id, leave));
            world.networks.networks.retain(|n| n.id != id);
            let was_active = world.networks.active == Some(id);
            if was_active {
                world.networks.active = None;
                world.logged_out = true;
            }
            (was_active, world.networks.clone())
        };
        self.publish(&Event::NetworksChanged(Box::new(networks)));
        if was_active {
            self.publish(&Event::State(Box::new(status_of(&self.0))));
            self.publish(&Event::NetworkSwitched {
                from: Some(id),
                to: None,
            });
        }
        Reply::Done
    }
}

impl Service for Fake {
    fn request(&self, _peer: &PeerCredentials, request: Vec<u8>) -> Option<Vec<u8>> {
        let request =
            codec::decode::<Request>(&request, acequia_ipc::MAX_ADMIN_REQUEST_BYTES).ok()?;
        let response: Response = match request {
            Request::Status => Ok(Reply::Status(Box::new(status_of(&self.0)))),
            Request::Networks => Ok(Reply::Networks(Box::new(
                self.0.lock().unwrap().networks.clone(),
            ))),
            Request::SwitchNetwork { id, confirmed } => self.switch(id, confirmed),
            Request::RemoveNetwork { id, leave } => Ok(self.remove(id, leave)),
            Request::Peers { offset, .. } => {
                let peers = self.0.lock().unwrap().peers.clone();
                Ok(Reply::Peers(acequia_ipc::PeerPage {
                    netmap_version: 1,
                    total: u32::try_from(peers.len()).unwrap(),
                    offset,
                    peers: if offset == 0 { peers } else { Vec::new() },
                }))
            }
            Request::Ping { peer } => {
                self.0.lock().unwrap().pings.push(peer);
                Ok(Reply::Pong(acequia_ipc::Pong {
                    rtt: Some(std::time::Duration::from_micros(4_200)),
                    path: acequia_ipc::PeerPath::Direct,
                }))
            }
            Request::Dns => {
                let delay = self.0.lock().unwrap().dns_delay;
                if let Some(delay) = delay {
                    std::thread::sleep(delay);
                }
                Ok(Reply::Dns(Box::new(acequia_ipc::DnsStatus {
                    stub: None,
                    system: acequia_ipc::SystemDns::Off,
                    domain: Some(OrgDomain::try_from("acme.example").unwrap()),
                    names: 2,
                    upstreams: Vec::new(),
                    blocklists: Vec::new(),
                    stats: acequia_ipc::DnsStats {
                        queries: 40,
                        blocked: 9,
                        blocked_last_day: self.0.lock().unwrap().blocked_last_day,
                        ..acequia_ipc::DnsStats::default()
                    },
                })))
            }
            Request::Admin(call) => self
                .0
                .lock()
                .unwrap()
                .admin(*call)
                .map(|reply| Reply::Admin(Box::new(reply)))
                .map_err(IpcError::Admin),
            // An open network with one provider.
            Request::Enrollment(_) => {
                Ok(Reply::Enrollment(Box::new(acequia_ipc::EnrollmentView {
                    info: acequia_core::control::EnrollmentInfo {
                        mode: acequia_core::control::EnrollmentMode::Open,
                        providers: vec![acequia_core::control::ProviderInfo {
                            id: "corp".parse().unwrap(),
                            name: acequia_core::control::ProviderName::try_from(
                                "Corp SSO".to_owned(),
                            )
                            .unwrap(),
                        }],
                        approval: false,
                    },
                    domain: acequia_core::OrgDomain::try_from("acme.example").unwrap(),
                    org_key: acequia_core::OrgSigningKey::from_secret(&[1; 32]).public_key(),
                })))
            }
            Request::InspectInvite(link) => {
                let networks = self.0.lock().unwrap().networks.clone();
                Ok(Reply::Invite(Box::new(acequia_ipc::InvitePreview::new(
                    &link,
                    &status_of(&self.0).login,
                    &networks,
                ))))
            }
            // The coordinator does not answer: the registration stays
            // under way.
            Request::Join(join) => {
                {
                    let mut world = self.0.lock().unwrap();
                    world.joins.push(*join);
                    world.registering = true;
                }
                self.publish(&Event::State(Box::new(status_of(&self.0))));
                Ok(Reply::Done)
            }
            Request::Up | Request::Down => {
                let up = matches!(request, Request::Up);
                let (refused, delay) = {
                    let world = self.0.lock().unwrap();
                    (world.up_refused.clone(), world.up_delay)
                };
                if let Some(delay) = delay {
                    std::thread::sleep(delay);
                }
                if let Some(reason) = refused {
                    Err(IpcError::Failed(reason))
                } else {
                    self.0.lock().unwrap().want_up = up;
                    self.publish(&Event::State(Box::new(status_of(&self.0))));
                    Ok(Reply::Done)
                }
            }
            Request::Logout => {
                {
                    let mut world = self.0.lock().unwrap();
                    world.logouts += 1;
                    world.registering = false;
                    world.logged_out = true;
                }
                Ok(Reply::Done)
            }
            Request::Enroll(request) => {
                {
                    let mut world = self.0.lock().unwrap();
                    world.enrolled.push(*request);
                    world.logged_out = false;
                }
                Ok(Reply::Done)
            }
            _ => Err(IpcError::Invalid("not in the fake".to_owned())),
        };
        codec::encode(&response).ok()
    }

    fn subscribe(&self, _peer: &PeerCredentials, topics: &[u8]) -> Option<Vec<u8>> {
        let topics = codec::decode::<Topics>(topics, 64).ok()?;
        let mut snapshot = Vec::new();
        if topics.state {
            snapshot.push(Event::State(Box::new(status_of(&self.0))));
        }
        if topics.peers {
            snapshot.push(Event::Peers {
                netmap_version: 1,
                total: 0,
                online: 0,
            });
        }
        codec::encode(&snapshot).ok()
    }
}

/// The fake service, serving in `dir` until dropped.
pub struct FakeService {
    pub world: Arc<Mutex<World>>,
    server: SystemServer,
}

impl FakeService {
    pub fn start(dir: &Path) -> Self {
        let world = Arc::new(Mutex::new(World::default()));
        let publisher = Arc::new(OnceLock::new());
        let server = acequia_ipc::endpoint()
            .with_directory(dir)
            .serve_service(
                AccessPolicy::AnyUser,
                Fake(Arc::clone(&world), Arc::clone(&publisher)),
            )
            .unwrap();
        let _ = publisher.set(server.publisher());
        Self { world, server }
    }

    /// The tunnel goes up or down from outside the app (the tray of
    /// another session, `acequia down`), as the service publishes it.
    pub fn set_up(&self, up: bool) {
        {
            let mut world = self.world.lock().unwrap();
            world.want_up = up;
        }
        self.publish_state();
    }

    /// Publishes the current status to state subscribers.
    pub fn publish_state(&self) {
        let bytes = codec::encode(&Event::State(Box::new(status_of(&self.world)))).unwrap();
        self.server.publisher().publish(&bytes).unwrap();
    }

    /// Pushes a coordinator notice to the subscribers.
    pub fn notify(&self, notice: Notice) {
        let bytes = codec::encode(&Event::Notice(Box::new(notice))).unwrap();
        self.server.publisher().publish(&bytes).unwrap();
    }
}
