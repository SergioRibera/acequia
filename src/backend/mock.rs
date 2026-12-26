//! In-memory backend with the organization of the boards.
//!
//! Scaled up on demand, with latency and failure injection. Used by the
//! screenshots and interaction tests, selectable at run time in debug
//! builds, and serving the admin side until the coordinator admin API exists.

use crate::backend::types::{
    AlertId, AlertSpec, AlertView, AnalyticsDomainsSpec, AnalyticsDomainsView,
    AnalyticsMoreDomainsSpec, AnalyticsMoreDomainsView, AnalyticsPreview, AnalyticsQuery,
    AnalyticsResult, AnalyticsSettingsSpec, AnalyticsSettingsView, Dataset, ExportDay,
};
use acequia_i18n::t;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use acequia_ipc::updates::{UpdatePhase, UpdateStatus};
use futures_channel::mpsc::{UnboundedSender, unbounded};

mod analytics;
mod analytics_net;
mod asks;
mod dns_lists;
mod dns_rules;
mod integrations;
mod networks;
mod reported;
mod scim;

pub use networks::{DemoNetwork, LIMIT as NETWORK_LIMIT};

use super::{Backend, BackendError, BackendEvent, Events, Pending};
use crate::backend::clock::{Clock, describe_schedule};
use crate::backend::types::{
    Account, AdminOverview, AdminRoles, Ago, BlockedBy, BlockedDomain, Change, ChangeRequest,
    Condition, Connection, CoordinatorInfo, DeviceApproval, DeviceCheck, DeviceId, DeviceKind,
    DevicePosture, Diagnostics, DiffRow, DnsHistory, DnsInfo, Effect, Enrollment, ExitApproval,
    ExitChoice, ExitNodeAdmin, Explanation, Feature, Federation, FederationPreview, Field,
    FieldError, GroupDetail, GroupId, GroupSummary, HistoryFilter, IdentitySettings, Impact,
    InfraNode, Infrastructure, Invite, InviteFor, InviteId, InviteInfo, InviteMembership,
    InviteState, InviteUses, JoinProblem, Mailbox, MembershipChange, Moment, MyDevice, NetworkId,
    Networks, NewInvite, NewProvider, Notice, OrgSettings, Page, Peer, PeerAccess, PeerDetail,
    PeerPath, PendingAction, PickScope, PolicyVersion, PortRange, PostureCheck, PostureItem,
    Preview, Protocol, Provider, ReauthDevice, ReauthSettings, Reauthentication, RequestDetail,
    RequestId, RequestStatus, Role, RoleDetail, RoleMember, RoleSummary, Rule, RuleFilter, RuleId,
    RuleKind, RuleList, Schedule, SearchHit, SearchResults, Selector, SelfExplanation, Share,
    ShareId, StaleInfo, Status, Submitted, SwitchOutcome, SwitchProgress, Target, TargetKind,
    UserDetail, UserId, UserState, UserSummary, Verdict, Warning,
};
use crate::backend::types::{
    Ask, AskBox, AskId, AskSubject, ScimCredentials, ScimEvent, ScimGroup, ScimLeaver, ScimMapping,
    ScimPerson, ScimProvider, ScimState, ScimStatus,
};
use crate::backend::types::{
    Created, DelegableRole, Delivery, DeliveryState, IntegrationsSummary, NewToken, NewWebhook,
    Secret, Token, TokenCall, TokenId, Tokens, Webhook, WebhookId,
};
use crate::backend::types::{
    DnsExplained, DnsFilterLockForm, DnsFilterLockInfo, DnsKeptBy, DnsList, DnsListId, DnsListSpec,
    DnsRule, DnsRuleForm, DnsRuleId, DnsRuleReach, PickedText,
};

/// Starting state of the mock, one per family of boards.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Scenario {
    /// Member, connected, 12 peers (M01).
    #[default]
    Member,
    /// Admin holding owner and network admin roles, 3 approvals (A01).
    Admin,
    /// Admin who is the only network admin: changes apply directly.
    SoleAdmin,
    /// Auditor: rules are read-only (P29).
    Auditor,
    /// Not enrolled yet (O1).
    Onboarding,
    /// Waiting for an admin (O6).
    PendingApproval,
    /// Desktop service missing (O7).
    ServiceMissing,
    /// Guest that came in with an invite (M18).
    Guest,
}

/// Knobs of the mock.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MockConfig {
    pub scenario: Scenario,
    /// Extra generated peers, groups, users and rules on top of the boards.
    pub scale: u32,
    /// Delay of every call.
    pub latency: Duration,
    /// Features answered as missing, one bit per [`Feature`].
    missing: u16,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            scenario: Scenario::Member,
            scale: 0,
            latency: Duration::ZERO,
            missing: 0,
        }
    }
}

impl MockConfig {
    #[must_use]
    pub const fn scenario(mut self, scenario: Scenario) -> Self {
        self.scenario = scenario;
        self
    }

    #[must_use]
    pub const fn scale(mut self, scale: u32) -> Self {
        self.scale = scale;
        self
    }

    #[must_use]
    pub const fn latency(mut self, latency: Duration) -> Self {
        self.latency = latency;
        self
    }

    /// Answers `feature` as missing, as the real backend does for calls
    /// with no coordinator support yet.
    #[must_use]
    pub const fn without(mut self, feature: Feature) -> Self {
        self.missing |= feature_bit(feature);
        self
    }

    /// Every feature the real backend does not offer yet missing.
    #[must_use]
    pub const fn as_service(self) -> Self {
        self.without(Feature::ApproveMembers)
            .without(Feature::AskUpdate)
            .without(Feature::InstallService)
            .without(Feature::EditIdentityProviders)
            .without(Feature::Federation)
    }
}

const fn feature_bit(feature: Feature) -> u16 {
    1 << match feature {
        Feature::LocalNetwork => 0,
        Feature::RequestAccess => 1,
        Feature::RequestUnblock => 2,
        Feature::ApproveMembers => 3,
        Feature::SuspendUser => 4,
        Feature::AskUpdate => 5,
        Feature::InstallService => 6,
        Feature::IdentityProviders => 7,
        Feature::Federation => 8,
        Feature::Integrations => 9,
        Feature::Analytics => 10,
        Feature::EditIdentityProviders => 11,
        Feature::Scim => 12,
    }
}

/// A failure the next calls return, to exercise error states.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Fault {
    ServiceDown,
    CoordinatorUnreachable,
    TimedOut,
    /// Calls the service does not offer in this version.
    Unavailable,
    Refused(String),
    /// Like the real service: everything but the status fails while the
    /// connection is off, and works again once it is on.
    WhileDisconnected,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "independent knobs tests turn on one by one"
)]
#[derive(Debug)]
struct World {
    status: Status,
    peers: Vec<Peer>,
    exit_choices: Vec<ExitChoice>,
    local_network: bool,
    dns: DnsInfo,
    account: Account,
    approvals: Vec<DeviceApproval>,
    approve_members: bool,
    invites: Vec<Invite>,
    users: Vec<UserSummary>,
    groups: Vec<GroupSummary>,
    rules: Vec<Rule>,
    requests: Vec<(ChangeRequest, RequestDetail)>,
    history: Vec<PolicyVersion>,
    version: u64,
    network_admins: Vec<RoleMember>,
    shares: Vec<Share>,
    next_id: u32,
    /// People who joined or left a group, by name.
    moved: Vec<(GroupId, String, bool)>,
    /// What the next `join` answers instead of registering (E01 to E04).
    join_failure: Option<JoinProblem>,
    /// Saved networks (page 09) and the switch under way.
    networks: Networks,
    switch: Option<SwitchProgress>,
    /// `[exit] kill_switch` of the service.
    kill_switch: bool,
    /// Switches stop at "Verificando" until `finish_switch`.
    hold_switch: bool,
    /// Networks whose coordinator does not answer (N06).
    unreachable: Vec<NetworkId>,
    /// Status and peers of the boards' own network, kept while another
    /// one is active.
    home: Option<(Status, Vec<Peer>)>,
    /// Networks removed, and whether the coordinator was asked to remove
    /// this device.
    left: Vec<(NetworkId, bool)>,
    /// The next check of a pending network finds it approved.
    approves_on_check: bool,
    /// Networks joined from now on wait for approval.
    join_pending: bool,
    /// Devices of people revoked from the admin screens, and renamed ones.
    revoked_devices: Vec<DeviceId>,
    renamed_devices: Vec<(DeviceId, String)>,
    settings: OrgSettings,
    reauth: ReauthSettings,
    /// API tokens and webhooks (page 10).
    integrations: integrations::Integrations,
    /// The organization's directory (S01 to S12).
    scim: scim::Scim,
    /// What members asked for.
    asks: Vec<Ask>,
    /// DNS block lists and who applies them.
    dns_lists: dns_lists::DnsLists,
    dns_rules: dns_rules::DnsRules,
    /// Organization analytics (page 12).
    analytics: analytics::Analytics,
    updates: UpdateStatus,
}

/// The mock backend.
#[derive(Clone)]
pub struct MockBackend {
    world: Rc<RefCell<World>>,
    config: Rc<Cell<MockConfig>>,
    fault: Rc<RefCell<Option<Fault>>>,
    listeners: Rc<RefCell<Vec<UnboundedSender<BackendEvent>>>>,
}

impl std::fmt::Debug for MockBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockBackend")
            .field("config", &self.config.get())
            .finish_non_exhaustive()
    }
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new(MockConfig::default())
    }
}

impl MockBackend {
    #[must_use]
    pub fn new(config: MockConfig) -> Self {
        let mut world = World::build(config);
        world.seed_networks();
        Self {
            world: Rc::new(RefCell::new(world)),
            config: Rc::new(Cell::new(config)),
            fault: Rc::new(RefCell::new(None)),
            listeners: Rc::new(RefCell::new(Vec::new())),
        }
    }

    /// Makes every following call fail with `fault` (or succeed again).
    pub fn inject(&self, fault: Option<Fault>) {
        self.fault.replace(fault);
    }

    pub fn set_latency(&self, latency: Duration) {
        let mut config = self.config.get();
        config.latency = latency;
        self.config.set(config);
    }

    /// Changes the connection as the service would, and tells subscribers.
    pub fn set_connection(&self, connection: Connection) {
        let status = {
            let mut world = self.world.borrow_mut();
            world.status.connection = connection;
            world.status.clone()
        };
        self.emit(&BackendEvent::Status(status));
    }

    /// What the service knows about updates changed, and tells subscribers.
    pub fn set_updates(&self, updates: UpdateStatus) {
        self.world.borrow_mut().updates = updates.clone();
        self.emit(&BackendEvent::Updates(updates));
    }

    /// Pushes a notice, as the coordinator does for approvals and access.
    pub fn notify(&self, notice: Notice) {
        self.emit(&BackendEvent::Notice(notice));
    }

    fn emit(&self, event: &BackendEvent) {
        self.listeners
            .borrow_mut()
            .retain(|tx| tx.unbounded_send(event.clone()).is_ok());
    }

    fn reply<T: 'static>(
        &self,
        value: impl FnOnce(&mut World) -> Result<T, BackendError> + 'static,
    ) -> Pending<T> {
        self.answer(true, value)
    }

    /// [`MockBackend::reply`]; `offline_fails` is false for the calls that
    /// answer with the connection off (the status).
    fn answer<T: 'static>(
        &self,
        offline_fails: bool,
        value: impl FnOnce(&mut World) -> Result<T, BackendError> + 'static,
    ) -> Pending<T> {
        let latency = self.config.get().latency;
        let fault = self.fault.borrow().clone();
        let world = Rc::clone(&self.world);
        Box::pin(async move {
            if !latency.is_zero() {
                async_io::Timer::after(latency).await;
            }
            match fault {
                Some(Fault::ServiceDown) => return Err(BackendError::ServiceDown),
                // The service answers its status whatever the coordinator
                // or the call does.
                Some(_) if !offline_fails => {}
                Some(Fault::CoordinatorUnreachable) => {
                    return Err(BackendError::CoordinatorUnreachable);
                }
                Some(Fault::TimedOut) => return Err(BackendError::TimedOut),
                Some(Fault::Unavailable) => return Err(BackendError::Unavailable),
                Some(Fault::Refused(reason)) => return Err(BackendError::Refused(reason)),
                Some(Fault::WhileDisconnected) if !world.borrow().status.connection.wants_up() => {
                    return Err(BackendError::CoordinatorUnreachable);
                }
                Some(Fault::WhileDisconnected) | None => {}
            }
            value(&mut world.borrow_mut())
        })
    }

    /// Like [`MockBackend::reply`], for calls that emit their own events.
    fn deferred<T: 'static>(
        &self,
        value: impl FnOnce(&Self) -> Result<T, BackendError> + 'static,
    ) -> Pending<T> {
        let gate = self.reply(|_| Ok(()));
        let this = self.clone();
        Box::pin(async move {
            gate.await?;
            value(&this)
        })
    }

    fn read<T: 'static>(&self, value: impl FnOnce(&World) -> T + 'static) -> Pending<T> {
        self.reply(move |world| Ok(value(world)))
    }

    fn read_mut<T: 'static>(&self, value: impl FnOnce(&mut World) -> T + 'static) -> Pending<T> {
        self.reply(move |world| Ok(value(world)))
    }

    fn after_change(&self) {
        let (status, peers) = {
            let world = self.world.borrow();
            (world.status.clone(), world.peers.clone())
        };
        self.emit(&BackendEvent::Status(status));
        self.emit(&BackendEvent::Peers(peers));
    }

    fn change<T: 'static>(
        &self,
        value: impl FnOnce(&mut World) -> Result<T, BackendError> + 'static,
    ) -> Pending<T> {
        let this = self.clone();
        let inner = self.reply(value);
        Box::pin(async move {
            let out = inner.await;
            if out.is_ok() {
                this.after_change();
            }
            out
        })
    }
}

/// Everything after the first `skip`, as one page.
fn paged<T>(items: Vec<T>, skip: usize) -> Page<T> {
    Page {
        items: items.into_iter().skip(skip).collect(),
        more: false,
    }
}

fn initials(name: &str) -> String {
    name.split_whitespace()
        .filter_map(|w| w.chars().next())
        .take(2)
        .collect::<String>()
        .to_uppercase()
}

/// Entries of a page, as many as the coordinator's.
const PAGE: usize = 50;

/// The page of `items` after the one `is_last` tells, or the first page.
fn page_after<T>(
    items: impl IntoIterator<Item = T>,
    is_last: impl Fn(&T) -> bool,
    first: bool,
) -> Page<T> {
    let mut items = items.into_iter();
    if !first {
        let _ = items.by_ref().find(is_last);
    }
    let shown: Vec<T> = items.by_ref().take(PAGE).collect();
    Page {
        items: shown,
        more: items.next().is_some(),
    }
}

fn group(id: u32, name: &str, people: u32, devices: u32) -> Target {
    Target::Group {
        id: GroupId(id),
        name: name.into(),
        people,
        devices,
    }
}

const fn tcp(from: u32, to: u32) -> PortRange {
    PortRange {
        protocol: Protocol::Tcp,
        from,
        to,
    }
}

fn weekdays() -> Schedule {
    Schedule {
        days: [true, true, true, true, true, false, false],
        from: (8, 0),
        to: (20, 0),
        zone: "America/Argentina/Buenos_Aires".into(),
    }
}

/// Ports as the cards show them: "TCP 22 (SSH) y 443 (HTTPS)".
#[must_use]
pub fn describe_ports(ports: &[PortRange]) -> String {
    if ports.is_empty() {
        return "Todo el tráfico".into();
    }
    let name = |p: &PortRange| -> String {
        let well_known = match (p.protocol, p.from, p.to) {
            (Protocol::Tcp, 22, 22) => Some("SSH"),
            (Protocol::Tcp, 443, 443) => Some("HTTPS"),
            (Protocol::Tcp, 80, 80) => Some("HTTP"),
            (Protocol::Tcp, 3389, 3389) => Some("RDP"),
            (Protocol::Tcp, 5432, 5432) => Some("PostgreSQL"),
            (Protocol::Tcp, 3306, 3306) => Some("MySQL"),
            (Protocol::Tcp, 5900, 5900) => Some("VNC"),
            (Protocol::Tcp, 445, 445) => Some("SMB"),
            _ => None,
        };
        let range = if p.from == p.to {
            p.from.to_string()
        } else {
            format!("{}-{}", p.from, p.to)
        };
        match well_known {
            Some(w) if ports.len() <= 2 => format!("{range} ({w})"),
            _ => range,
        }
    };
    let mut out = String::new();
    for proto in [Protocol::Tcp, Protocol::Udp, Protocol::Icmp] {
        let items: Vec<String> = ports
            .iter()
            .filter(|p| p.protocol == proto)
            .map(name)
            .collect();
        if items.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push_str(", ");
        }
        let label = match proto {
            Protocol::Tcp => "TCP",
            Protocol::Udp => "UDP",
            Protocol::Icmp => {
                out.push_str("Ping (ICMP)");
                continue;
            }
        };
        out.push_str(label);
        out.push(' ');
        match items.len() {
            1 => out.push_str(&items[0]),
            n => {
                out.push_str(&items[..n - 1].join(", "));
                out.push_str(" y ");
                out.push_str(&items[n - 1]);
            }
        }
    }
    out
}

/// One sentence for the whole rule ("devs puede acceder a build-servers").
#[must_use]
pub fn describe_rule(rule: &Rule) -> String {
    let join = |s: &Selector| {
        s.any_of
            .iter()
            .map(Target::label)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let verb = match rule.effect {
        Effect::Allow => "puede acceder a",
        Effect::Block => "bloquea",
    };
    format!("{} {verb} {}", join(&rule.who), join(&rule.reaches))
}

impl World {
    /// A change of the network: applied, or a request while another
    /// administrator has to approve it.
    fn applied(&mut self) -> Submitted {
        if self.integrations.owners > 1 {
            return Submitted::Requested {
                id: RequestId(self.fresh_id()),
                approver: "lucia".into(),
            };
        }
        self.version += 1;
        Submitted::Applied {
            version: self.version,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the seed data of every board lives in one place"
    )]
    fn build(config: MockConfig) -> Self {
        let admin = matches!(
            config.scenario,
            Scenario::Admin | Scenario::SoleAdmin | Scenario::Auditor
        );
        let roles = match config.scenario {
            Scenario::Admin | Scenario::SoleAdmin => Some(AdminRoles {
                owner: true,
                network: true,
                people: false,
                auditor: false,
            }),
            Scenario::Auditor => Some(AdminRoles {
                auditor: true,
                ..AdminRoles::default()
            }),
            _ => None,
        };
        let enrollment = match config.scenario {
            Scenario::Onboarding => Enrollment::None,
            Scenario::PendingApproval => Enrollment::Pending {
                device: "laptop-sergio".into(),
                code: "4F12 9B20".into(),
            },
            Scenario::ServiceMissing => Enrollment::ServiceMissing,
            _ => Enrollment::Enrolled,
        };
        let path = |ms| PeerPath::Direct {
            latency_ms: Some(ms),
        };
        let mut peers = vec![
            Peer {
                id: DeviceId(1),
                name: "laptop-sergio".into(),
                kind: DeviceKind::Laptop,
                owner: "Este dispositivo".into(),
                groups: vec!["devs".into()],
                this_device: true,
                path: path(3),
            },
            Peer {
                id: DeviceId(2),
                name: "build-01".into(),
                kind: DeviceKind::Server,
                owner: "infra".into(),
                groups: vec!["build-servers".into()],
                this_device: false,
                path: PeerPath::Relay {
                    region: Some("sa-east".into()),
                    latency_ms: Some(41),
                },
            },
            Peer {
                id: DeviceId(3),
                name: "pixel-sergio".into(),
                kind: DeviceKind::Phone,
                owner: "sergio".into(),
                groups: vec!["hogar".into()],
                this_device: false,
                path: path(12),
            },
            Peer {
                id: DeviceId(4),
                name: "nas-casa".into(),
                kind: DeviceKind::Server,
                owner: "sergio".into(),
                groups: vec!["hogar".into()],
                this_device: false,
                path: PeerPath::Connecting,
            },
            Peer {
                id: DeviceId(5),
                name: "tv-living".into(),
                kind: DeviceKind::Laptop,
                owner: "sergio".into(),
                groups: vec!["hogar".into()],
                this_device: false,
                path: PeerPath::Offline {
                    since: Some(Ago(7_200)),
                },
            },
            Peer {
                id: DeviceId(6),
                name: "printer-3f".into(),
                kind: DeviceKind::Server,
                owner: String::new(),
                groups: vec!["oficina".into()],
                this_device: false,
                path: PeerPath::Blocked,
            },
        ];
        let extra_names = [
            ("ci-runner-01", "infra", "build-servers"),
            ("ci-runner-02", "infra", "build-servers"),
            ("lucia-mbp", "lucia", "devs"),
            ("ana-thinkpad", "ana", "devs"),
            ("staging-api", "infra", "build-servers"),
            ("gw-ba", "infra", "build-servers"),
        ];
        let generated = 6 + config.scale;
        for i in 0..generated {
            let (base, owner, grp) = extra_names[(i as usize) % extra_names.len()];
            let name = if i < 6 {
                base.to_owned()
            } else {
                format!("{base}-{i}")
            };
            let id = DeviceId(100 + i);
            let kind = if owner == "infra" {
                DeviceKind::Server
            } else {
                DeviceKind::Laptop
            };
            let path = match i % 7 {
                0..=2 => PeerPath::Direct {
                    latency_ms: Some(4 + i % 30),
                },
                3 => PeerPath::Relay {
                    region: Some("us-east".into()),
                    latency_ms: Some(80 + i % 40),
                },
                4 => PeerPath::Offline {
                    since: Some(Ago(u64::from(i) * 600)),
                },
                5 => PeerPath::Direct {
                    latency_ms: Some(18),
                },
                _ => PeerPath::Connecting,
            };
            peers.push(Peer {
                id,
                name,
                kind,
                owner: owner.into(),
                groups: vec![grp.into()],
                this_device: false,
                path,
            });
        }

        let exit_choices = vec![
            ExitChoice {
                id: DeviceId(200),
                name: "gw-ba".into(),
                region: "Buenos Aires".into(),
                path: PeerPath::Direct {
                    latency_ms: Some(8),
                },
            },
            ExitChoice {
                id: DeviceId(2),
                name: "build-01".into(),
                region: "San Pablo".into(),
                path: PeerPath::Relay {
                    region: Some("sa-east".into()),
                    latency_ms: Some(41),
                },
            },
            ExitChoice {
                id: DeviceId(201),
                name: "gw-us".into(),
                region: "Virginia".into(),
                path: PeerPath::Offline {
                    since: Some(Ago(10_800)),
                },
            },
        ];

        let guest = config.scenario == Scenario::Guest;
        let account = if guest {
            Account {
                name: "invitado-ámbar-42".into(),
                email: None,
                provider: None,
                initials: String::new(),
                guest: true,
                devices: 2,
                providers: vec!["Google".into(), "GitHub".into(), "Acme SSO".into()],
            }
        } else {
            Account {
                name: "Sergio Ribera".into(),
                email: Some("sergio@acme.example".into()),
                provider: Some("Google".into()),
                initials: "SR".into(),
                guest: false,
                devices: 3,
                providers: vec!["Google".into(), "GitHub".into(), "Acme SSO".into()],
            }
        };

        let devs = group(10, "devs", 41, 48);
        let build = group(11, "build-servers", 0, 6);
        let contractors = group(12, "contratistas", 9, 12);
        let prod = group(13, "prod-db", 0, 3);
        let travelers = group(14, "viajeros", 12, 12);
        let hogar = group(15, "hogar", 3, 5);
        let nas = Target::Device {
            id: DeviceId(4),
            name: "nas-casa".into(),
            owner: "sergio".into(),
        };
        let base = |id: u32,
                    name: &str,
                    effect,
                    who: Vec<Target>,
                    reaches: Vec<Target>,
                    ports: Vec<PortRange>| Rule {
            id: RuleId(id),
            name: name.into(),
            description: String::new(),
            effect,
            enabled: true,
            who: Selector {
                any_of: who,
                except: vec![],
            },
            reaches: Selector {
                any_of: reaches,
                except: vec![],
            },
            ports,
            schedule: None,
            requires: vec![],
            client_version: crate::backend::app_version(),
            kind: RuleKind::Visual,
            source: None,
            version: 12,
            devices: 0,
            pending: None,
            error: None,
        };
        let mut seeded = vec![
            Rule {
                devices: 12,
                description: "Auditoría de producción".into(),
                ..base(1, "contratistas bloquea prod-db", Effect::Block, vec![contractors], vec![prod], vec![])
            },
            Rule {
                devices: 48,
                schedule: Some(weekdays()),
                requires: vec![PostureCheck::DiskEncrypted, PostureCheck::OsCurrent],
                description: "Desarrollo a servidores de build".into(),
                ..base(2, "devs puede acceder a build-servers", Effect::Allow, vec![devs.clone()], vec![build], vec![tcp(22, 22), tcp(443, 443)])
            },
            Rule {
                devices: 12,
                enabled: false,
                requires: vec![PostureCheck::DiskEncrypted],
                pending: Some((RequestId(1), PendingAction::Enable)),
                ..base(
                    3,
                    "viajeros puede acceder a Internet por exit-fra",
                    Effect::Allow,
                    vec![travelers],
                    vec![Target::Internet {
                        exit: DeviceId(300),
                        name: "exit-fra".into(),
                        online: true,
                        place: "Frankfurt".into(),
                    }],
                    vec![],
                )
            },
            Rule {
                devices: 5,
                description: "Acceso de la familia al NAS".into(),
                ..base(4, "hogar puede acceder a nas-casa", Effect::Allow, vec![hogar], vec![nas], vec![])
            },
            Rule {
                devices: 48,
                error: Some("El grupo qa ya no existe. Quitalo o elegí otro.".into()),
                ..base(5, "devs puede acceder a qa", Effect::Allow, vec![devs], vec![Target::Missing { name: "qa".into() }], vec![tcp(22, 22), tcp(443, 443)])
            },
            Rule {
                devices: 312,
                description: "Cada persona llega a sus equipos".into(),
                ..base(
                    6,
                    "Toda la organización puede acceder a sus propios dispositivos",
                    Effect::Allow,
                    vec![Target::Org {
                        name: "acme.example".into(),
                        devices: 312,
                    }],
                    vec![Target::OwnDevices],
                    vec![],
                )
            },
            Rule {
                devices: 4,
                kind: RuleKind::Advanced,
                version: 9,
                source: Some(
                    "permit (principal, action, resource)\nwhen {\n  (principal in Group::\"oncall\" &&\n   resource in Group::\"prod\") ||\n  (principal in Group::\"sre\" &&\n   resource in Group::\"staging\")\n};"
                        .into(),
                ),
                ..base(7, "oncall y sre a prod y staging", Effect::Allow, vec![group(16, "oncall", 4, 4)], vec![group(17, "prod", 0, 3)], vec![])
            },
        ];
        for i in 0..config.scale.min(400) / 4 {
            seeded.push(Rule {
                devices: 3 + i % 40,
                description: format!("Equipo {i} a sus servidores"),
                ..base(
                    1_000 + i,
                    &format!("equipo-{i} puede acceder a servidores-{i}"),
                    Effect::Allow,
                    vec![group(1_000 + i, &format!("equipo-{i}"), 4, 6)],
                    vec![group(2_000 + i, &format!("servidores-{i}"), 0, 3)],
                    vec![tcp(22, 22)],
                )
            });
        }

        let mut users = vec![
            UserSummary {
                id: UserId(1),
                name: "Sergio Ribera".into(),
                email: Some("sergio@acme.example".into()),
                initials: "SR".into(),
                devices: 3,
                admin: true,
                groups: vec!["devs".into()],
                state: UserState::Active,
            },
            UserSummary {
                id: UserId(2),
                name: "Lucía Gómez".into(),
                email: Some("lucia@acme.example".into()),
                initials: "LG".into(),
                devices: 2,
                admin: false,
                groups: vec!["devs".into(), "qa".into()],
                state: UserState::Active,
            },
            UserSummary {
                id: UserId(3),
                name: "invitado-ámbar-42".into(),
                email: None,
                initials: String::new(),
                devices: 1,
                admin: false,
                groups: vec!["hogar".into()],
                state: UserState::Guest,
            },
            UserSummary {
                id: UserId(4),
                name: "Martín Paz".into(),
                email: Some("martin@acme.example".into()),
                initials: "MP".into(),
                devices: 1,
                admin: false,
                groups: vec![],
                state: UserState::Suspended,
            },
        ];
        for i in 0..config.scale.min(2_000) {
            let name = format!("Persona {i}");
            users.push(UserSummary {
                id: UserId(100 + i),
                initials: initials(&name),
                email: Some(format!("persona{i}@acme.example")),
                name,
                devices: 1 + i % 3,
                admin: false,
                groups: vec![["devs", "qa", "oficina"][(i % 3) as usize].into()],
                state: UserState::Active,
            });
        }

        let mut groups = vec![
            GroupSummary {
                id: GroupId(10),
                name: "devs".into(),
                people: 8,
                devices: 0,
                rules: 4,
                owner_only: false,
            },
            GroupSummary {
                id: GroupId(11),
                name: "build-servers".into(),
                people: 0,
                devices: 5,
                rules: 2,
                owner_only: false,
            },
            GroupSummary {
                id: GroupId(15),
                name: "hogar".into(),
                people: 3,
                devices: 0,
                rules: 1,
                owner_only: false,
            },
            GroupSummary {
                id: GroupId(18),
                name: "qa".into(),
                people: 4,
                devices: 0,
                rules: 0,
                owner_only: false,
            },
            GroupSummary {
                id: GroupId(19),
                name: "oficina".into(),
                people: 0,
                devices: 7,
                rules: 1,
                owner_only: false,
            },
        ];
        for i in 0..config.scale.min(400) / 4 {
            groups.push(GroupSummary {
                id: GroupId(1_000 + i),
                name: format!("equipo-{i}"),
                people: 4,
                devices: 0,
                rules: 1,
                owner_only: false,
            });
        }

        let viaje = seeded[2].clone();
        let mut edited = seeded[1].clone();
        edited.ports.push(tcp(8_000, 8_100));
        let requests = vec![
            (
                ChangeRequest {
                    id: RequestId(1),
                    author: "Sergio Ribera".into(),
                    author_initials: "SR".into(),
                    when: Ago(600),
                    summary: "Activar la regla viajeros puede acceder a Internet por exit-fra."
                        .into(),
                    status: RequestStatus::Pending,
                    gain: 12,
                    lose: 0,
                    mine: false,
                },
                RequestDetail {
                    request: ChangeRequest {
                        id: RequestId(1),
                        author: "Sergio Ribera".into(),
                        author_initials: "SR".into(),
                        when: Ago(600),
                        summary: String::new(),
                        status: RequestStatus::Pending,
                        gain: 12,
                        lose: 0,
                        mine: false,
                    },
                    note: "Para el viaje del equipo a Berlín, del 16 al 20 de diciembre.".into(),
                    change: Change::RuleEnable {
                        rule: Box::new(viaje),
                        enabled: true,
                    },
                    diff: vec![DiffRow {
                        field: "Estado".into(),
                        before: "Desactivada".into(),
                        after: "Activada".into(),
                    }],
                    impact: Impact {
                        gain: 12,
                        updated: 13,
                        ..Impact::default()
                    },
                    current_version: 15,
                    revision: 0,
                    stale: None,
                    decided_by: None,
                    reason: None,
                },
            ),
            (
                ChangeRequest {
                    id: RequestId(2),
                    author: "Sergio Ribera".into(),
                    author_initials: "SR".into(),
                    when: Ago(3_600),
                    summary: "Editar devs puede acceder a build-servers: agregar TCP 8000-8100."
                        .into(),
                    status: RequestStatus::Stale,
                    gain: 48,
                    lose: 0,
                    mine: false,
                },
                RequestDetail {
                    request: ChangeRequest {
                        id: RequestId(2),
                        author: "Sergio Ribera".into(),
                        author_initials: "SR".into(),
                        when: Ago(3_600),
                        summary: String::new(),
                        status: RequestStatus::Stale,
                        gain: 48,
                        lose: 0,
                        mine: false,
                    },
                    note: String::new(),
                    change: Change::RuleUpdate {
                        before: Box::new(seeded[1].clone()),
                        after: Box::new(edited.clone()),
                    },
                    diff: vec![DiffRow {
                        field: "Puertos en la solicitud".into(),
                        before: "TCP 22 y 443".into(),
                        after: "TCP 22, 443 y 8000-8100".into(),
                    }],
                    impact: Impact {
                        gain: 48,
                        updated: 54,
                        ..Impact::default()
                    },
                    current_version: 16,
                    revision: 0,
                    stale: Some(StaleInfo {
                        by: "Marta".into(),
                        version: 16,
                        today: DiffRow {
                            field: "Puertos hoy (v16)".into(),
                            before: "TCP 22 y 443".into(),
                            after: "TCP 22".into(),
                        },
                    }),
                    decided_by: None,
                    reason: None,
                },
            ),
            (
                ChangeRequest {
                    id: RequestId(3),
                    author: "Vos".into(),
                    author_initials: "SR".into(),
                    when: Ago(5_400),
                    summary: "Editar devs puede acceder a build-servers: agregar TCP 8000-8100."
                        .into(),
                    status: RequestStatus::Rejected,
                    gain: 48,
                    lose: 0,
                    mine: true,
                },
                RequestDetail {
                    request: ChangeRequest {
                        id: RequestId(3),
                        author: "Vos".into(),
                        author_initials: "SR".into(),
                        when: Ago(5_400),
                        summary: String::new(),
                        status: RequestStatus::Rejected,
                        gain: 48,
                        lose: 0,
                        mine: true,
                    },
                    note: String::new(),
                    change: Change::RuleUpdate {
                        before: Box::new(seeded[1].clone()),
                        after: Box::new(edited),
                    },
                    diff: vec![],
                    impact: Impact::default(),
                    current_version: 16,
                    revision: 0,
                    stale: None,
                    decided_by: Some("Marta Gómez, hoy 11:42".into()),
                    reason: Some("Prefiero abrir solo 8080 en lugar del rango completo.".into()),
                },
            ),
        ];

        let history = vec![
            PolicyVersion {
                version: 16,
                author: "Marta".into(),
                when: "hace 5 minutos".into(),
                summary: "Editó devs puede acceder a build-servers: quitó TCP 443.".into(),
                approver: Some("Sergio".into()),
                note: None,
                lose: 6,
                gain: 0,
                current: true,
                rule: Some(seeded[1].clone()),
                requested_at: "Marta Gómez, 15 dic 10:05".into(),
                approved_at: Some("Sergio Ribera, 15 dic 10:12".into()),
            },
            PolicyVersion {
                version: 15,
                author: "Sergio".into(),
                when: "ayer 18:02".into(),
                summary: "Desactivó hogar puede acceder a nas-casa.".into(),
                approver: Some("Marta".into()),
                note: None,
                lose: 0,
                gain: 0,
                current: false,
                rule: Some(seeded[3].clone()),
                requested_at: "Sergio Ribera, 14 dic 18:00".into(),
                approved_at: Some("Marta Gómez, 14 dic 18:02".into()),
            },
            PolicyVersion {
                version: 14,
                author: "Marta".into(),
                when: "12 de diciembre".into(),
                summary: "Nueva: contratistas bloquea prod-db.".into(),
                approver: Some("Sergio".into()),
                note: Some("Auditoría de producción".into()),
                lose: 12,
                gain: 0,
                current: false,
                rule: Some(seeded[0].clone()),
                requested_at: "Marta Gómez, 12 dic 10:05".into(),
                approved_at: Some("Sergio Ribera, 12 dic 10:40".into()),
            },
        ];

        let mut network_admins = vec![RoleMember {
            user: UserId(1),
            name: "Sergio Ribera".into(),
            initials: "SR".into(),
            detail: "También propietario".into(),
        }];
        if config.scenario != Scenario::SoleAdmin {
            network_admins.push(RoleMember {
                user: UserId(5),
                name: "Marta Gómez".into(),
                initials: "MG".into(),
                detail: "Desde el 3 de diciembre".into(),
            });
        }

        let approvals = if admin {
            vec![
                DeviceApproval {
                    device: DeviceId(400),
                    name: "lucia-mbp".into(),
                    kind: DeviceKind::Laptop,
                    via: "lucia@acme.example".into(),
                    when: Ago(300),
                    code: "7A21".into(),
                },
                DeviceApproval {
                    device: DeviceId(401),
                    name: "ci-runner-04".into(),
                    kind: DeviceKind::Server,
                    via: "Invitación aq-rs3bbeap".into(),
                    when: Ago(3_600),
                    code: "C0D9".into(),
                },
                DeviceApproval {
                    device: DeviceId(402),
                    name: "Tablet sin nombre".into(),
                    kind: DeviceKind::Phone,
                    via: "invitado-ámbar-42".into(),
                    when: Ago(7_200),
                    code: "4F12".into(),
                },
            ]
        } else {
            vec![]
        };

        let status = Status {
            enrollment,
            connection: Connection::Connected,
            org: "acme.example".into(),
            device: "laptop-sergio".into(),
            ipv6: "fd7a:3c1e::4f12".into(),
            initials: if guest { String::new() } else { "SR".into() },
            exit_node: None,
            internet_blocked: false,
            dns_blocked_day: Some(128),
            dns_active: true,
            admin: roles,
            pending_approvals: u32::try_from(approvals.len()).unwrap_or(u32::MAX),
            version: "0.1.0".into(),
            registration_problem: None,
            locked: false,
            reauthentication: Reauthentication::default(),
            suspended: false,
            dns_filter_locked: false,
        };

        Self {
            status,
            peers,
            exit_choices,
            local_network: true,
            dns: DnsInfo {
                enabled: true,
                kept_on: None,
                policy_group: "devs".into(),
                lists: 3,
                blocked_day: 128,
                blocked: 128,
                queries: 3_112,
                history: Some(demo_dns_history()),
                allowed: dns_rules::allowed(),
            },
            account,
            approvals,
            approve_members: true,
            invites: vec![
                Invite {
                    id: InviteId(1),
                    code: "aq-rs3bbeap".into(),
                    link: None,
                    target: "ci-runners".into(),
                    groups: vec!["build-servers".into()],
                    used: 2,
                    uses: InviteUses::Many(10),
                    expires_days: 6,
                    state: InviteState::Active,
                    needs_approval: true,
                },
                Invite {
                    id: InviteId(2),
                    code: "aq-pl4q11zx".into(),
                    link: None,
                    target: "invitado-ámbar-42".into(),
                    groups: vec!["hogar".into()],
                    used: 1,
                    uses: InviteUses::One,
                    expires_days: 3,
                    state: InviteState::Used,
                    needs_approval: false,
                },
                Invite {
                    id: InviteId(3),
                    code: "aq-9kd2aa03".into(),
                    link: None,
                    target: "equipo QA".into(),
                    groups: vec!["qa".into()],
                    used: 0,
                    uses: InviteUses::Many(5),
                    expires_days: -1,
                    state: InviteState::Expired,
                    needs_approval: true,
                },
            ],
            users,
            groups,
            rules: seeded,
            requests,
            history,
            version: 16,
            network_admins,
            shares: vec![
                Share {
                    id: ShareId(1),
                    group: "staging".into(),
                    partner: "cliente.example".into(),
                    ports: "TCP 443 (HTTPS)".into(),
                    enabled: true,
                    pending: false,
                    offered: true,
                    devices: 4,
                    used_by: "Lo usan 2 reglas de cliente.example, 7 dispositivos de ellos".into(),
                },
                Share {
                    id: ShareId(2),
                    group: "docs-internos".into(),
                    partner: "socio.example".into(),
                    ports: "TCP 443 (HTTPS)".into(),
                    enabled: true,
                    pending: true,
                    offered: true,
                    devices: 2,
                    used_by: String::new(),
                },
                Share {
                    id: ShareId(3),
                    group: "build-servers".into(),
                    partner: "cliente.example".into(),
                    ports: "TCP 22 y 443".into(),
                    enabled: true,
                    pending: false,
                    offered: false,
                    devices: 3,
                    used_by: "Lo usa 1 regla nuestra".into(),
                },
            ],
            next_id: 10_000,
            moved: Vec::new(),
            join_failure: None,
            networks: Networks::default(),
            switch: None,
            kill_switch: false,
            hold_switch: false,
            unreachable: Vec::new(),
            home: None,
            left: Vec::new(),
            approves_on_check: false,
            join_pending: false,
            revoked_devices: Vec::new(),
            renamed_devices: Vec::new(),
            reauth: demo_reauth(),
            settings: OrgSettings {
                posture_stale_hours: 24,
                request_expiry_days: 7,
                people_admins_create_tokens: false,
                lock_connection: false,
                lock_exempts_admins: true,
            },
            integrations: integrations::Integrations::seed(
                if config.scenario == Scenario::SoleAdmin {
                    1
                } else {
                    2
                },
            ),
            scim: scim::Scim::default(),
            dns_lists: dns_lists::DnsLists::default(),
            dns_rules: dns_rules::DnsRules::default(),
            asks: asks::seed(),
            analytics: analytics::Analytics::seed(),
            updates: UpdateStatus {
                phase: UpdatePhase::Idle,
                checked_at: Some(analytics::NOW - 3 * 3_600),
                ..UpdateStatus::default()
            },
        }
    }

    const fn fresh_id(&mut self) -> u32 {
        self.next_id += 1;
        self.next_id
    }

    fn validate(rule: &Rule) -> Vec<FieldError> {
        let mut errors = Vec::new();
        if rule.who.any_of.is_empty() {
            errors.push(FieldError {
                field: Field::Who,
                message: "Elegí al menos un grupo, persona o dispositivo.".into(),
            });
        }
        if rule.reaches.any_of.is_empty() {
            errors.push(FieldError {
                field: Field::Reaches,
                message: "Elegí al menos un destino.".into(),
            });
        }
        if let Some(Target::Missing { name }) = rule
            .reaches
            .any_of
            .iter()
            .find(|t| matches!(t, Target::Missing { .. }))
        {
            errors.push(FieldError {
                field: Field::Reaches,
                message: format!("El grupo {name} ya no existe. Quitalo o elegí otro."),
            });
        }
        for port in &rule.ports {
            if port.protocol == Protocol::Icmp {
                continue;
            }
            if port.to > 65_535 || port.from > 65_535 || port.from == 0 {
                errors.push(FieldError {
                    field: Field::Ports,
                    message: format!(
                        "{} no es un puerto: van de 1 a 65535.",
                        port.to.max(port.from)
                    ),
                });
            } else if port.from > port.to {
                errors.push(FieldError {
                    field: Field::Ports,
                    message: "El rango va de menor a mayor, por ejemplo 8000-8100.".into(),
                });
            }
        }
        if let Some(schedule) = &rule.schedule
            && !schedule.days.iter().any(|d| *d)
        {
            errors.push(FieldError {
                field: Field::Schedule,
                message: "Elegí al menos un día.".into(),
            });
        }
        errors
    }

    fn preview(&self, change: &Change, roles: Option<AdminRoles>) -> Preview {
        let mut impact = Impact::default();
        let mut diff = Vec::new();
        let mut errors = Vec::new();
        match change {
            Change::RuleCreate(rule) => {
                errors = Self::validate(rule);
                if rule.effect == Effect::Block {
                    impact.lose = rule.devices.max(12);
                    impact.connected_losing = 3;
                    impact.updated = impact.lose + 2;
                    impact.wins_over = self
                        .rules
                        .iter()
                        .filter(|r| {
                            r.effect == Effect::Allow
                                && r.reaches
                                    .any_of
                                    .iter()
                                    .any(|t| rule.reaches.any_of.contains(t))
                        })
                        .cloned()
                        .collect();
                } else {
                    impact.gain = rule
                        .who
                        .any_of
                        .iter()
                        .map(target_devices)
                        .sum::<u32>()
                        .max(1);
                    impact.updated = impact.gain + 6;
                    impact.max_outbound = Some(("build-01".into(), 312, 0));
                    impact.examples.push((
                        "lucia-mbp a build-01".into(),
                        "Ahora también puede acceder".into(),
                        "Nuevo".into(),
                    ));
                }
                diff.push(DiffRow {
                    field: "Regla".into(),
                    before: "No existía".into(),
                    after: describe_rule(rule),
                });
            }
            Change::RuleUpdate { before, after } => {
                errors = Self::validate(after);
                if before.ports != after.ports {
                    diff.push(DiffRow {
                        field: "Puertos".into(),
                        before: describe_ports(&before.ports),
                        after: describe_ports(&after.ports),
                    });
                }
                if before.who != after.who {
                    diff.push(DiffRow {
                        field: "Quién".into(),
                        before: before
                            .who
                            .any_of
                            .iter()
                            .map(Target::label)
                            .collect::<Vec<_>>()
                            .join(", "),
                        after: after
                            .who
                            .any_of
                            .iter()
                            .map(Target::label)
                            .collect::<Vec<_>>()
                            .join(", "),
                    });
                }
                if before.reaches != after.reaches {
                    diff.push(DiffRow {
                        field: "Puede acceder a".into(),
                        before: before
                            .reaches
                            .any_of
                            .iter()
                            .map(Target::label)
                            .collect::<Vec<_>>()
                            .join(", "),
                        after: after
                            .reaches
                            .any_of
                            .iter()
                            .map(Target::label)
                            .collect::<Vec<_>>()
                            .join(", "),
                    });
                }
                if before.schedule != after.schedule {
                    diff.push(DiffRow {
                        field: "Cuándo".into(),
                        before: before
                            .schedule
                            .as_ref()
                            .map_or_else(|| "Siempre".into(), describe_schedule),
                        after: after
                            .schedule
                            .as_ref()
                            .map_or_else(|| "Siempre".into(), describe_schedule),
                    });
                }
                if before.effect != after.effect {
                    diff.push(DiffRow {
                        field: "Efecto".into(),
                        before: effect_label(before.effect).into(),
                        after: effect_label(after.effect).into(),
                    });
                }
                impact.gain = after.devices;
                impact.updated = after.devices + 6;
                impact.max_outbound = Some(("build-01".into(), 312, 0));
                impact.examples.push((
                    "lucia-mbp a build-01".into(),
                    "Ahora también TCP 8000-8100".into(),
                    "Nuevo".into(),
                ));
                if self.rules.iter().any(|r| {
                    r.id != after.id
                        && r.effect == Effect::Allow
                        && r.who == after.who
                        && r.reaches == after.reaches
                }) {
                    impact.warnings.push(Warning::NoEffect {
                        covered_by: "admins a toda la organización".into(),
                    });
                }
            }
            Change::RuleDelete(rule) => {
                impact.lose = rule.devices;
                impact.updated = rule.devices;
                diff.push(DiffRow {
                    field: "Regla".into(),
                    before: describe_rule(rule),
                    after: "Borrada".into(),
                });
            }
            Change::RuleEnable { rule, enabled } => {
                if *enabled {
                    impact.gain = rule.devices;
                } else {
                    impact.lose = rule.devices;
                }
                impact.updated = rule.devices + 1;
                diff.push(DiffRow {
                    field: "Estado".into(),
                    before: if *enabled { "Desactivada" } else { "Activada" }.into(),
                    after: if *enabled { "Activada" } else { "Desactivada" }.into(),
                });
            }
            Change::Undo { version } | Change::Restore { version } => {
                impact.gain = 12;
                impact.updated = 14;
                diff.push(DiffRow {
                    field: "Versión".into(),
                    before: format!("v{}", self.version),
                    after: format!("Como en v{version}"),
                });
            }
        }
        let others: Vec<(String, String)> = self
            .network_admins
            .iter()
            .filter(|m| m.user != UserId(1))
            .map(|m| (m.name.clone(), m.initials.clone()))
            .collect();
        Preview {
            impact,
            errors,
            diff,
            needs_approval: !others.is_empty() && roles.is_some_and(AdminRoles::can_change_rules),
            approvers: others,
            role: "Admin de red".into(),
            role_members: u32::try_from(self.network_admins.len()).unwrap_or(u32::MAX),
            base_version: self.version,
        }
    }

    fn apply(&mut self, change: &Change) {
        match change {
            Change::RuleCreate(rule) => {
                let mut rule = (**rule).clone();
                rule.id = RuleId(self.fresh_id());
                rule.version = self.version + 1;
                self.rules.push(rule);
            }
            Change::RuleUpdate { after, .. } => {
                if let Some(slot) = self.rules.iter_mut().find(|r| r.id == after.id) {
                    *slot = (**after).clone();
                    slot.pending = None;
                    slot.error = None;
                }
            }
            Change::RuleDelete(rule) => self.rules.retain(|r| r.id != rule.id),
            Change::RuleEnable { rule, enabled } => {
                if let Some(slot) = self.rules.iter_mut().find(|r| r.id == rule.id) {
                    slot.enabled = *enabled;
                    slot.pending = None;
                }
            }
            Change::Undo { .. } | Change::Restore { .. } => {}
        }
        self.version += 1;
        for v in &mut self.history {
            v.current = false;
        }
        let summary = change.rule().map_or_else(
            || "Volvió a una versión anterior.".into(),
            |r| format!("{}.", describe_rule(r)),
        );
        self.history.insert(
            0,
            PolicyVersion {
                version: self.version,
                author: "Sergio".into(),
                when: "ahora".into(),
                summary,
                approver: None,
                note: None,
                lose: 0,
                gain: 0,
                current: true,
                rule: change.rule().cloned(),
                requested_at: "Sergio Ribera, ahora".into(),
                approved_at: None,
            },
        );
    }
}

const fn target_devices(target: &Target) -> u32 {
    match target {
        Target::Org { devices, .. }
        | Target::Group { devices, .. }
        | Target::User { devices, .. } => *devices,
        Target::Device { .. } => 1,
        _ => 0,
    }
}

const fn effect_label(effect: Effect) -> &'static str {
    match effect {
        Effect::Allow => "Permite",
        Effect::Block => "Bloquea",
    }
}

fn search_pool(world: &World) -> Vec<SearchHit> {
    let mut hits = vec![
        SearchHit {
            target: group(10, "devs", 41, 48),
            detail: "Grupo: 41 personas, 48 dispositivos".into(),
        },
        SearchHit {
            target: group(20, "devops", 9, 12),
            detail: "Grupo: 9 personas, 12 dispositivos".into(),
        },
        SearchHit {
            target: Target::User {
                id: UserId(30),
                name: "Devon Ruiz".into(),
                devices: 3,
            },
            detail: "Persona en devs, 3 dispositivos".into(),
        },
        SearchHit {
            target: Target::Device {
                id: DeviceId(31),
                name: "dev-runner-01".into(),
                owner: "Ops".into(),
            },
            detail: "Dispositivo de Ops, en build-servers".into(),
        },
        SearchHit {
            target: group(11, "build-servers", 0, 6),
            detail: "Grupo: 6 dispositivos".into(),
        },
        SearchHit {
            target: group(12, "contratistas", 9, 12),
            detail: "Grupo: 9 personas, 12 dispositivos".into(),
        },
        SearchHit {
            target: group(13, "prod-db", 0, 3),
            detail: "Grupo: 3 dispositivos".into(),
        },
        SearchHit {
            target: group(14, "viajeros", 12, 12),
            detail: "Grupo: 12 personas, 12 dispositivos".into(),
        },
        SearchHit {
            target: group(15, "hogar", 3, 5),
            detail: "Grupo: 3 personas, 5 dispositivos".into(),
        },
    ];
    for g in &world.groups {
        if !hits.iter().any(|h| h.target.label() == g.name) {
            hits.push(SearchHit {
                target: group(g.id.0, &g.name, g.people, g.devices),
                detail: format!("Grupo: {} personas", g.people),
            });
        }
    }
    for u in world.users.iter().take(500) {
        hits.push(SearchHit {
            target: Target::User {
                id: u.id,
                name: u.name.clone(),
                devices: u.devices,
            },
            detail: format!("Persona, {} dispositivos", u.devices),
        });
    }
    for p in &world.peers {
        hits.push(SearchHit {
            target: Target::Device {
                id: p.id,
                name: p.name.clone(),
                owner: p.owner.clone(),
            },
            detail: format!("Dispositivo de {}", p.owner),
        });
    }
    hits
}

fn device_named(world: &World, id: DeviceId) -> Option<&Peer> {
    world.peers.iter().find(|p| p.id == id)
}

impl Backend for MockBackend {
    fn offers(&self, feature: Feature) -> bool {
        self.config.get().missing & feature_bit(feature) == 0
    }

    fn events(&self) -> Events {
        let (tx, rx) = unbounded();
        self.listeners.borrow_mut().push(tx);
        rx
    }

    fn status(&self) -> Pending<Status> {
        self.answer(false, |w| Ok(w.status.clone()))
    }

    fn peers(&self) -> Pending<Vec<Peer>> {
        self.read(|w| w.peers.clone())
    }

    fn peer(&self, id: DeviceId) -> Pending<PeerDetail> {
        self.reply(move |w| {
            let peer = device_named(w, id).cloned().ok_or_else(|| BackendError::Refused("ese dispositivo ya no existe".into()))?;
            let blocked = peer.path == PeerPath::Blocked;
            let last = peer.id.0 % 250;
            Ok(PeerDetail {
                os: match peer.kind {
                    DeviceKind::Phone => "Android".into(),
                    DeviceKind::Server => "Linux".into(),
                    DeviceKind::Laptop => "macOS".into(),
                },
                seen: Some(Ago(0)),
                fqdn: format!("{}.acme.example", peer.name),
                ipv6: format!("fd7a:3c1e::{:x}", 0x9b00 + peer.id.0 * 37),
                ipv4: (!blocked).then(|| format!("100.64.0.{last}")),
                access: (!blocked).then(|| PeerAccess {
                    ports: if peer.kind == DeviceKind::Server { "TCP 22, 443, 8080".into() } else { "TCP 22, 443".into() },
                    rule_from: "devs".into(),
                    rule_to: peer.groups.first().cloned().unwrap_or_else(|| "hogar".into()),
                }),
                allowed: Some(!blocked),
                my_groups: vec!["devs".into(), "hogar".into()],
                posture_block: (peer.name == "staging-api" && w.status.admin.is_none()).then(|| SelfExplanation {
                    target: "build-servers".into(),
                    unmet: vec![PostureCheck::DiskEncrypted],
                    how_to: "Activá BitLocker en Configuración, Privacidad y seguridad, Cifrado del dispositivo. Puede tardar un rato.".into(),
                    schedule: Some("La regla funciona de lunes a viernes, de 8:00 a 20:00".into()),
                }),
                peer,
            })
        })
    }

    fn ping(&self, peer: DeviceId) -> Pending<Option<u32>> {
        self.reply(move |w| {
            let peer = device_named(w, peer)
                .ok_or_else(|| BackendError::Refused("ese dispositivo ya no existe".into()))?;
            Ok(match &peer.path {
                PeerPath::Direct { latency_ms } | PeerPath::Relay { latency_ms, .. } => *latency_ms,
                _ => None,
            })
        })
    }

    fn set_connected(&self, up: bool) -> Pending<()> {
        let this = self.clone();
        let latency = self.config.get().latency;
        let fault = self.fault.borrow().clone();
        Box::pin(async move {
            if fault.is_some_and(|f| f != Fault::WhileDisconnected)
                || matches!(
                    this.world.borrow().status.connection,
                    Connection::ServiceDown { .. }
                )
            {
                return Err(BackendError::ServiceDown);
            }
            if !up && this.world.borrow().status.locked {
                return Err(BackendError::Refused(
                    t!("backend-organization-keeps-connection-on").into(),
                ));
            }
            if up {
                if !latency.is_zero() {
                    let peers = u32::try_from(this.world.borrow().peers.len()).unwrap_or(u32::MAX);
                    this.set_connection(Connection::Connecting { peers });
                    async_io::Timer::after(latency * 3).await;
                }
                this.set_connection(Connection::Connected);
            } else {
                this.set_connection(Connection::Disconnected);
            }
            Ok(())
        })
    }

    fn exit_nodes_available(&self) -> Pending<Vec<ExitChoice>> {
        self.read(|w| w.exit_choices.clone())
    }

    fn set_exit_node(&self, exit: Option<DeviceId>) -> Pending<()> {
        self.change(move |w| {
            w.status.internet_blocked = false;
            w.status.exit_node =
                exit.and_then(|id| w.exit_choices.iter().find(|c| c.id == id).cloned());
            Ok(())
        })
    }

    fn local_network(&self) -> Pending<Option<bool>> {
        self.read(|w| Some(w.local_network))
    }

    fn set_local_network(&self, allowed: bool) -> Pending<()> {
        self.change(move |w| {
            w.local_network = allowed;
            Ok(())
        })
    }

    fn dns(&self) -> Pending<DnsInfo> {
        self.read(|w| {
            let mut dns = w.dns.clone();
            if let Some(history) = &mut dns.history {
                history.names.truncate(5);
            }
            dns
        })
    }

    fn dns_history(&self) -> Pending<DnsHistory> {
        self.read(|w| w.dns.history.clone().unwrap_or_default())
    }

    fn clear_dns_history(&self) -> Pending<()> {
        self.change(|w| {
            if let Some(history) = &mut w.dns.history {
                history.names.clear();
                history.total = 0;
            }
            Ok(())
        })
    }

    fn set_dns_history_recording(&self, recording: bool) -> Pending<()> {
        self.change(move |w| {
            if let Some(history) = &mut w.dns.history {
                history.recording = recording;
                if !recording {
                    history.names.clear();
                    history.total = 0;
                }
            }
            Ok(())
        })
    }

    fn set_dns_enabled(&self, enabled: bool) -> Pending<()> {
        self.change(move |w| {
            if w.dns.kept_on.is_some() {
                return Err(BackendError::Refused(
                    "tu organización exige el filtro".into(),
                ));
            }
            w.dns.enabled = enabled;
            w.status.dns_active = enabled;
            Ok(())
        })
    }

    fn request_unblock(&self, domain: String, note: String) -> Pending<()> {
        self.read_mut(move |w| w.ask(AskSubject::Domain(domain), &note))
    }

    fn request_access(&self, peer: DeviceId, note: String) -> Pending<()> {
        self.reply(move |w| {
            let peer = device_named(w, peer)
                .cloned()
                .ok_or_else(|| BackendError::Refused("ese dispositivo ya no existe".into()))?;
            let subject = AskSubject::Device(Target::Device {
                id: peer.id,
                name: peer.name,
                owner: peer.owner,
            });
            w.ask(subject, &note);
            Ok(())
        })
    }

    fn asks(&self, mailbox: AskBox, skip: usize) -> Pending<Page<Ask>> {
        self.read(move |w| paged(w.asks_in(mailbox), skip))
    }

    fn answer_ask(&self, id: AskId, granted: bool, reason: String) -> Pending<()> {
        self.reply(move |w| w.answer_ask(id, granted, reason))
    }

    fn scim(&self) -> Pending<ScimStatus> {
        self.read(|w| w.scim.status())
    }
    fn scim_groups(&self, skip: usize) -> Pending<Page<ScimGroup>> {
        self.read(move |w| paged(w.scim.groups(), skip))
    }
    fn scim_events(&self, skip: usize) -> Pending<Page<ScimEvent>> {
        self.read(move |w| paged(w.scim.events(), skip))
    }
    fn scim_people(&self, skip: usize) -> Pending<Page<ScimPerson>> {
        self.read(move |w| paged(w.scim.people(), skip))
    }
    fn connect_scim(
        &self,
        provider: ScimProvider,
        on_leave: ScimLeaver,
    ) -> Pending<ScimCredentials> {
        self.reply(move |w| w.scim.connect(provider, on_leave))
    }
    fn rotate_scim(&self) -> Pending<ScimCredentials> {
        self.read_mut(|w| w.scim.rotate())
    }
    fn set_scim_on_leave(&self, on_leave: ScimLeaver) -> Pending<()> {
        self.read_mut(move |w| w.scim.on_leave(on_leave))
    }
    fn disconnect_scim(&self, _reactivate: bool) -> Pending<()> {
        self.read_mut(|w| w.scim.state(ScimState::Disconnected))
    }
    fn map_scim_group(&self, group: acequia_core::LocalId, to: ScimMapping) -> Pending<()> {
        self.read_mut(move |w| {
            let name = match &to {
                ScimMapping::Existing(id) => w.groups.iter().find(|g| g.id == *id),
                ScimMapping::Nothing | ScimMapping::Ignore | ScimMapping::New(_) => None,
            }
            .map_or_else(String::new, |g| g.name.clone());
            w.scim.map(group, to, name);
        })
    }
    fn link_scim_person(&self, person: acequia_core::LocalId, _same: bool) -> Pending<()> {
        self.read_mut(move |w| w.scim.link(person))
    }

    fn account(&self) -> Pending<Account> {
        self.read(|w| w.account.clone())
    }

    fn my_devices(&self) -> Pending<Vec<MyDevice>> {
        self.read(|_| {
            vec![
                MyDevice {
                    id: DeviceId(1),
                    name: "laptop-sergio".into(),
                    kind: DeviceKind::Laptop,
                    os: "Linux".into(),
                    this_device: true,
                    key_expires_days: None,
                    path: PeerPath::Direct { latency_ms: None },
                },
                MyDevice {
                    id: DeviceId(3),
                    name: "pixel-sergio".into(),
                    kind: DeviceKind::Phone,
                    os: "Android".into(),
                    this_device: false,
                    key_expires_days: Some(82),
                    path: PeerPath::Direct {
                        latency_ms: Some(12),
                    },
                },
                MyDevice {
                    id: DeviceId(4),
                    name: "nas-casa".into(),
                    kind: DeviceKind::Server,
                    os: "Linux".into(),
                    this_device: false,
                    key_expires_days: Some(3),
                    path: PeerPath::Offline {
                        since: Some(Ago(7_200)),
                    },
                },
            ]
        })
    }

    fn networks(&self) -> Pending<Networks> {
        self.answer(false, |w| Ok(w.networks.clone()))
    }

    fn switch_network(&self, id: NetworkId, confirmed: bool) -> Pending<SwitchOutcome> {
        self.deferred(move |this| this.switch_to(&id, confirmed))
    }

    fn cancel_switch(&self) -> Pending<()> {
        self.deferred(Self::cancel)
    }

    fn rename_network(&self, id: NetworkId, label: String) -> Pending<()> {
        self.deferred(move |this| this.rename(&id, &label))
    }

    fn remove_network(&self, id: NetworkId, leave: bool) -> Pending<()> {
        self.deferred(move |this| this.remove(&id, leave))
    }

    fn check_network(&self, id: NetworkId) -> Pending<()> {
        self.deferred(move |this| this.check(&id))
    }

    fn diagnostics(&self) -> Pending<Diagnostics> {
        self.read(|w| Diagnostics {
            service: format!("Corriendo, versión {}", w.status.version),
            service_ok: true,
            coordinator: "coord-1.acme.example, 18 ms".into(),
            nat: Some("NAT de cono restringido: rutas directas posibles".into()),
            last_error: None,
            interface: "Interfaz acequia0, MTU 1380".into(),
        })
    }

    fn export_logs(&self) -> Pending<String> {
        self.read(|w| {
            format!(
                "acequia {} en {}: servicio corriendo\ntúnel arriba, {} peers",
                w.status.version,
                w.status.org,
                w.peers.len()
            )
        })
    }

    fn diagnostics_report(
        &self,
        include_names: bool,
    ) -> Pending<acequia_ipc::diagnostics::Diagnostics> {
        self.read(move |w| mock_diagnostics(w, include_names))
    }

    fn logout(&self) -> Pending<()> {
        self.deferred(|this| {
            if this.world.borrow().status.locked {
                return Err(BackendError::Refused(
                    t!("backend-organization-keeps-connection-on").into(),
                ));
            }
            let active = this.world.borrow().networks.active.clone();
            if let Some(id) = active {
                return this.remove(&id, false);
            }
            {
                let mut w = this.world.borrow_mut();
                w.status.enrollment = Enrollment::None;
                w.status.connection = Connection::Disconnected;
            }
            this.after_change();
            Ok(())
        })
    }

    fn explain_self(&self, _target: DeviceId) -> Pending<SelfExplanation> {
        self.reply(|_| {
            Ok(SelfExplanation {
                target: "build-servers".into(),
                unmet: vec![PostureCheck::DiskEncrypted],
                how_to: "Activá BitLocker en Configuración, Privacidad y seguridad, Cifrado del dispositivo. Puede tardar un rato.".into(),
                schedule: Some("La regla funciona de lunes a viernes, de 8:00 a 20:00".into()),
            })
        })
    }

    fn device_checks(&self) -> Pending<Vec<DeviceCheck>> {
        let check = |check, meets, required| DeviceCheck {
            check,
            meets,
            required,
            detail: (check == PostureCheck::ClientVersion).then(|| "1.4.2".into()),
        };
        self.read(move |_| {
            vec![
                check(PostureCheck::OsCurrent, Some(true), true),
                check(PostureCheck::DiskEncrypted, Some(false), true),
                check(PostureCheck::ScreenLock, Some(true), false),
                check(PostureCheck::Firewall, None, false),
                check(PostureCheck::ClientVersion, Some(true), false),
            ]
        })
    }

    fn probe_coordinator(&self, address: String) -> Pending<CoordinatorInfo> {
        self.reply(move |_| {
            let address = address.trim().to_owned();
            if address.is_empty() || !address.contains('.') || address.contains("exmaple") {
                return Err(BackendError::CoordinatorUnreachable);
            }
            let domain = address.trim_start_matches("acequia.").to_owned();
            Ok(CoordinatorInfo {
                domain,
                providers: vec!["Google".into(), "GitHub".into(), "Acme SSO".into()],
                invites_allowed: true,
                open: false,
            })
        })
    }

    fn sign_in(&self, _provider: String) -> Pending<Enrollment> {
        self.change(|w| {
            w.status.enrollment = Enrollment::Pending {
                device: w.status.device.clone(),
                code: "4F12 9B20".into(),
            };
            Ok(w.status.enrollment.clone())
        })
    }

    fn join_open(&self, _device_name: String) -> Pending<Enrollment> {
        self.change(|w| {
            w.status.enrollment = Enrollment::Enrolled;
            let org = w.status.org.clone();
            w.first_network(&org, &org);
            w.status.connection = Connection::Connected;
            Ok(Enrollment::Enrolled)
        })
    }

    fn redeem_invite(&self, code: String) -> Pending<Enrollment> {
        self.change(move |w| {
            let clean: String = code.chars().filter(char::is_ascii_alphanumeric).collect();
            if clean.len() < 10 {
                return Err(BackendError::Refused(
                    "El código no es válido o venció.".into(),
                ));
            }
            w.status.enrollment = Enrollment::Enrolled;
            let org = w.status.org.clone();
            w.first_network(&org, &org);
            w.status.connection = Connection::Connected;
            Ok(Enrollment::Enrolled)
        })
    }

    fn inspect_invite(&self, link: String) -> Pending<InviteInfo> {
        self.reply(move |w| {
            let link = link
                .trim()
                .parse::<acequia_core::InviteLink>()
                .map_err(|error| {
                    BackendError::Join(JoinProblem::from(&acequia_ipc::JoinError::from(&error)))
                })?;
            let mut info = InviteInfo::new(
                &link,
                &acequia_ipc::InvitePreview::new(
                    &link,
                    &acequia_ipc::LoginState::LoggedOut,
                    &acequia_ipc::Networks::default(),
                ),
            );
            let saved = u32::try_from(w.networks.list.len()).unwrap_or(u32::MAX);
            info.membership = if let Some(n) =
                w.networks.list.iter().find(|n| n.domain == info.domain)
            {
                InviteMembership::Member {
                    device: n.device.clone(),
                }
            } else if saved >= w.networks.limit {
                InviteMembership::TooMany {
                    saved,
                    limit: w.networks.limit,
                }
            } else if w.status.enrollment == Enrollment::Enrolled && w.networks.active.is_some() {
                InviteMembership::Other {
                    domain: w.status.org.clone(),
                }
            } else {
                InviteMembership::None
            };
            Ok(info)
        })
    }

    fn join(&self, link: String, device_name: String, activate: bool) -> Pending<Enrollment> {
        self.deferred(move |this| {
            let parsed = link
                .trim()
                .parse::<acequia_core::InviteLink>()
                .map_err(|error| {
                    BackendError::Join(JoinProblem::from(&acequia_ipc::JoinError::from(&error)))
                })?;
            let domain = parsed.domain().to_string();
            let label = parsed
                .name()
                .map_or_else(|| domain.clone(), ToString::to_string);
            let additional = {
                let mut w = this.world.borrow_mut();
                if let Some(problem) = w.join_failure.take() {
                    return Err(BackendError::Join(problem));
                }
                w.networks.active.is_some()
            };
            if additional {
                return this.add_network(&label, &domain, &device_name, activate);
            }
            {
                let mut w = this.world.borrow_mut();
                if !device_name.trim().is_empty() {
                    device_name.trim().clone_into(&mut w.status.device);
                }
                w.status.org.clone_from(&domain);
                w.status.enrollment = Enrollment::Enrolled;
                w.status.connection = Connection::Connected;
                w.first_network(&label, &domain);
            }
            this.after_change();
            Ok(Enrollment::Enrolled)
        })
    }

    fn cancel_enrollment(&self) -> Pending<()> {
        self.change(|w| {
            w.status.enrollment = Enrollment::None;
            Ok(())
        })
    }

    fn install_service(&self) -> Pending<()> {
        self.change(|w| {
            w.status.enrollment = Enrollment::None;
            Ok(())
        })
    }

    fn link_account(&self, provider: String) -> Pending<()> {
        self.change(move |w| {
            w.account.guest = false;
            w.account.name = "Sergio Ribera".into();
            w.account.initials = "SR".into();
            w.account.email = Some("sergio@acme.example".into());
            w.account.provider = Some(provider);
            w.status.initials = "SR".into();
            w.status.reauthentication = Reauthentication::default();
            Ok(())
        })
    }

    fn reauthentication(&self) -> Pending<ReauthSettings> {
        self.read(|w| w.reauth.clone())
    }

    fn set_reauthentication(&self, settings: ReauthSettings) -> Pending<Submitted> {
        self.change(move |w| {
            if w.integrations.owners > 1 {
                return Ok(Submitted::Requested {
                    id: RequestId(w.fresh_id()),
                    approver: "ana".to_owned(),
                });
            }
            w.reauth = settings;
            Ok(Submitted::Applied { version: 41 })
        })
    }

    fn renew_device(&self, id: DeviceId) -> Pending<()> {
        self.change(move |w| {
            w.reauth.devices.retain(|device| device.id != id);
            Ok(())
        })
    }

    fn sign_in_providers(&self) -> Pending<Vec<String>> {
        self.read(|_| vec!["Google".to_owned(), "GitHub".to_owned()])
    }

    fn admin_overview(&self) -> Pending<AdminOverview> {
        self.read(|w| AdminOverview {
            approvals: u32::try_from(w.approvals.len()).unwrap_or(u32::MAX),
            active_invites: 5,
            users: match w.users.len() {
                1 => 1,
                listed => 24 + u32::try_from(listed).unwrap_or(0).saturating_sub(4),
            },
            groups: 6 + u32::try_from(w.groups.len()).unwrap_or(0).saturating_sub(5),
            rules: if w.rules.is_empty() {
                0
            } else {
                u32::try_from(w.rules.len()).unwrap_or(u32::MAX) + 6
            },
            requests: u32::try_from(
                w.requests
                    .iter()
                    .filter(|(r, _)| {
                        !r.mine && matches!(r.status, RequestStatus::Pending | RequestStatus::Stale)
                    })
                    .count(),
            )
            .unwrap_or(0),
            dns_lists: 3,
            infra_warnings: Some(1),
            providers: Some(2),
            federations: Some(1),
            asks: w
                .status
                .admin
                .filter(|roles| roles.owner || roles.network || roles.auditor)
                .map(|_| u32::try_from(w.asks_in(AskBox::Pending).len()).unwrap_or(0)),
            exit_nodes: 2,
            shares: u32::try_from(w.shares.len()).unwrap_or(0),
        })
    }

    fn approvals(&self) -> Pending<Vec<DeviceApproval>> {
        self.read(|w| w.approvals.clone())
    }

    fn decide_approval(&self, device: DeviceId, _approve: bool) -> Pending<()> {
        let this = self.clone();
        let inner = self.change(move |w| {
            w.approvals.retain(|a| a.device != device);
            w.status.pending_approvals = u32::try_from(w.approvals.len()).unwrap_or(0);
            Ok(())
        });
        Box::pin(async move {
            inner.await?;
            let n = this.world.borrow().approvals.len();
            this.emit(&BackendEvent::Approvals(u32::try_from(n).unwrap_or(0)));
            Ok(())
        })
    }

    fn set_approve_members(&self, on: bool) -> Pending<()> {
        self.change(move |w| {
            w.approve_members = on;
            Ok(())
        })
    }

    fn invites(&self) -> Pending<Vec<Invite>> {
        self.read(|w| w.invites.clone())
    }

    fn create_invite(&self, invite: NewInvite) -> Pending<Invite> {
        self.change(move |w| {
            let target = match &invite.target {
                InviteFor::NewPerson(name) if name.trim().is_empty() => {
                    return Err(BackendError::Invalid(vec![FieldError {
                        field: Field::Name,
                        message: "Poné un nombre para quien entra.".into(),
                    }]));
                }
                InviteFor::NewPerson(name) => name.trim().to_owned(),
                InviteFor::Existing(user) => w
                    .users
                    .iter()
                    .find(|u| u.id == *user)
                    .map(|u| u.name.clone())
                    .ok_or_else(|| {
                        BackendError::Refused("Esa persona ya no está en la red.".into())
                    })?,
                InviteFor::Guest => "Invitado anónimo por uso".to_owned(),
            };
            let groups = invite
                .groups
                .iter()
                .filter_map(|g| w.groups.iter().find(|x| x.id == *g))
                .map(|g| g.name.clone())
                .collect();
            let id = w.fresh_id();
            let link = demo_invite_link(id.to_le_bytes()[0]);
            let code = link
                .parse::<acequia_core::InviteLink>()
                .map(|l| l.code().to_string())
                .unwrap_or_default();
            let created = Invite {
                id: InviteId(id),
                code,
                link: Some(link),
                target,
                groups,
                used: 0,
                uses: invite.uses,
                expires_days: i32::try_from(invite.expires_days).unwrap_or(i32::MAX),
                state: InviteState::Active,
                needs_approval: invite.needs_approval,
            };
            w.invites.insert(0, created.clone());
            Ok(created)
        })
    }

    fn revoke_invite(&self, id: InviteId) -> Pending<()> {
        self.change(move |w| {
            let invite = w
                .invites
                .iter_mut()
                .find(|i| i.id == id)
                .ok_or_else(|| BackendError::Refused("Ya no existe.".into()))?;
            invite.state = InviteState::Revoked;
            Ok(())
        })
    }

    fn users(&self, query: String, after: Option<UserId>) -> Pending<Page<UserSummary>> {
        self.read(move |w| {
            let q = query.to_lowercase();
            let users = w
                .users
                .iter()
                .filter(|u| {
                    q.is_empty()
                        || u.name.to_lowercase().contains(&q)
                        || u.email.as_deref().is_some_and(|e| e.contains(&q))
                })
                .cloned();
            page_after(users, |u| Some(u.id) == after, after.is_none())
        })
    }

    fn user(&self, id: UserId) -> Pending<UserDetail> {
        self.reply(move |w| {
            let summary = w
                .users
                .iter()
                .find(|u| u.id == id)
                .cloned()
                .ok_or_else(|| BackendError::Refused("ese usuario ya no existe".into()))?;
            let guest = summary.state == UserState::Guest;
            let first = acequia_core::DeviceName::from_host_name(
                summary.name.split_whitespace().next().unwrap_or("x"),
            )
            .map_or_else(|| "x".to_owned(), String::from);
            let devices = [
                MyDevice {
                    id: DeviceId(400 + id.0),
                    name: format!("{first}-mbp"),
                    kind: DeviceKind::Laptop,
                    os: "macOS, aprobado hoy".into(),
                    this_device: false,
                    key_expires_days: None,
                    path: PeerPath::Direct {
                        latency_ms: Some(6),
                    },
                },
                MyDevice {
                    id: DeviceId(500 + id.0),
                    name: format!("{first}-phone"),
                    kind: DeviceKind::Phone,
                    os: "iOS, visto hace 3 días".into(),
                    this_device: false,
                    key_expires_days: None,
                    path: PeerPath::Offline {
                        since: Some(Ago(7_200)),
                    },
                },
            ]
            .into_iter()
            .filter(|d| !w.revoked_devices.contains(&d.id))
            .map(|mut d| {
                if let Some((_, name)) = w.renamed_devices.iter().find(|(r, _)| *r == d.id) {
                    d.name.clone_from(name);
                }
                d
            })
            .collect();
            Ok(UserDetail {
                provider: (!guest).then(|| "GitHub".into()),
                since: "desde marzo".into(),
                invite: guest.then(|| "aq-pl4q11zx".into()),
                joined: Ago(172_800),
                devices,
                summary,
            })
        })
    }

    fn set_user_admin(&self, id: UserId, admin: bool) -> Pending<()> {
        self.change(move |w| {
            if let Some(u) = w.users.iter_mut().find(|u| u.id == id) {
                u.admin = admin;
            }
            Ok(())
        })
    }

    fn suspend_user(&self, id: UserId, suspended: bool) -> Pending<()> {
        self.change(move |w| {
            if let Some(u) = w.users.iter_mut().find(|u| u.id == id) {
                u.state = if suspended {
                    UserState::Suspended
                } else {
                    UserState::Active
                };
            }
            Ok(())
        })
    }

    fn delete_user(&self, id: UserId) -> Pending<()> {
        self.change(move |w| {
            w.users.retain(|u| u.id != id);
            Ok(())
        })
    }

    fn rename_user(&self, id: UserId, name: String) -> Pending<()> {
        self.change(move |w| {
            if let Some(u) = w.users.iter_mut().find(|u| u.id == id) {
                u.name = name;
            }
            Ok(())
        })
    }

    fn rename_device(&self, id: DeviceId, name: String) -> Pending<()> {
        self.change(move |w| {
            let name = name.trim().to_owned();
            if acequia_core::DeviceName::try_from(name.as_str()).is_err() {
                return Err(BackendError::Refused(
                    "Usá letras minúsculas, números y guiones, sin espacios.".into(),
                ));
            }
            w.renamed_devices.retain(|(d, _)| *d != id);
            w.renamed_devices.push((id, name));
            Ok(())
        })
    }

    fn revoke_device(&self, id: DeviceId) -> Pending<()> {
        self.change(move |w| {
            w.revoked_devices.push(id);
            if let Some(user) = w.users.iter_mut().find(|u| u.id.0 == id.0 % 100) {
                user.devices = user.devices.saturating_sub(1);
            }
            Ok(())
        })
    }

    fn groups(&self, query: String, after: Option<GroupId>) -> Pending<Page<GroupSummary>> {
        self.read(move |w| {
            let q = query.to_lowercase();
            let groups = w
                .groups
                .iter()
                .filter(|g| g.name.to_lowercase().contains(&q))
                .cloned();
            page_after(groups, |g| Some(g.id) == after, after.is_none())
        })
    }

    fn group_members(&self, _id: GroupId, skip: usize) -> Pending<Page<String>> {
        self.read(move |w| {
            let names = w.users.iter().map(|u| u.name.clone()).skip(skip);
            page_after(names, |_| false, true)
        })
    }

    fn create_group(&self, name: String) -> Pending<GroupId> {
        self.change(move |w| {
            let name = name.trim().to_owned();
            if name.is_empty() {
                return Err(BackendError::Refused(
                    "Poné un nombre para el grupo.".into(),
                ));
            }
            if w.groups.iter().any(|g| g.name.eq_ignore_ascii_case(&name)) {
                return Err(BackendError::Refused(
                    "Ya hay un grupo con ese nombre.".into(),
                ));
            }
            let id = GroupId(w.fresh_id());
            w.groups.push(GroupSummary {
                id,
                name,
                people: 0,
                devices: 0,
                rules: 0,
                owner_only: false,
            });
            Ok(id)
        })
    }

    fn rename_group(&self, id: GroupId, name: String) -> Pending<()> {
        self.change(move |w| {
            let name = name.trim().to_owned();
            if name.is_empty() {
                return Err(BackendError::Refused(
                    "Poné un nombre para el grupo.".into(),
                ));
            }
            if w.groups
                .iter()
                .any(|g| g.id != id && g.name.eq_ignore_ascii_case(&name))
            {
                return Err(BackendError::Refused(
                    "Ya hay un grupo con ese nombre.".into(),
                ));
            }
            let group = w
                .groups
                .iter_mut()
                .find(|g| g.id == id)
                .ok_or_else(|| BackendError::Refused("ese grupo ya no existe".into()))?;
            group.name = name;
            Ok(())
        })
    }

    fn org_settings(&self) -> Pending<OrgSettings> {
        self.read(|w| w.settings)
    }

    fn set_org_settings(&self, settings: OrgSettings) -> Pending<OrgSettings> {
        self.change(move |w| {
            if w.status.admin.is_some_and(|r| !r.owner) {
                return Err(BackendError::Denied);
            }
            if !(1..=720).contains(&settings.posture_stale_hours)
                || !(1..=90).contains(&settings.request_expiry_days)
            {
                return Err(BackendError::Refused(
                    "La postura vence entre 1 hora y 30 días; las solicitudes, entre 1 y 90 días."
                        .into(),
                ));
            }
            let ends_tokens =
                w.settings.people_admins_create_tokens && !settings.people_admins_create_tokens;
            w.settings = settings;
            // The viewer holds a role: exempt while administrators are.
            w.status.locked = settings.lock_connection
                && !(settings.lock_exempts_admins && w.status.admin.is_some());
            if ends_tokens {
                w.end_people_admin_tokens();
            }
            Ok(settings)
        })
    }

    fn group(&self, id: GroupId) -> Pending<GroupDetail> {
        self.reply(move |w| {
            let summary = w
                .groups
                .iter()
                .find(|g| g.id == id)
                .cloned()
                .ok_or_else(|| BackendError::Refused("ese grupo ya no existe".into()))?;
            let rules = w
                .rules
                .iter()
                .filter(|r| {
                    r.who
                        .any_of
                        .iter()
                        .chain(&r.reaches.any_of)
                        .any(|t| t.label() == summary.name)
                })
                .take(3)
                .cloned()
                .collect();
            let mut members: Vec<String> =
                ["Sergio Ribera", "Lucía Gómez", "Ana Ruiz", "ci-runner-04"]
                    .map(Into::into)
                    .into();
            for (_, name, joined) in w.moved.iter().filter(|(group, ..)| *group == id) {
                members.retain(|member| member != name);
                if *joined {
                    members.insert(0, name.clone());
                }
            }
            Ok(GroupDetail {
                managed_by: w.scim.manager_of(id),
                zone: format!("*.{}.acme.example", summary.name),
                members_total: summary
                    .people
                    .max(u32::try_from(members.len()).unwrap_or(u32::MAX)),
                members,
                rules,
                summary,
            })
        })
    }

    fn change_membership(&self, changes: Vec<MembershipChange>) -> Pending<Submitted> {
        self.change(move |w| {
            for change in &changes {
                let group = w
                    .groups
                    .iter_mut()
                    .find(|g| g.id == change.group)
                    .ok_or_else(|| BackendError::Refused("ese grupo ya no existe".into()))?;
                let user = w
                    .users
                    .iter_mut()
                    .find(|u| u.id == change.user)
                    .ok_or_else(|| BackendError::Refused("ese usuario ya no existe".into()))?;
                user.groups.retain(|name| *name != group.name);
                if change.join {
                    user.groups.push(group.name.clone());
                    group.people += 1;
                } else {
                    group.people = group.people.saturating_sub(1);
                }
                w.moved
                    .retain(|(id, name, _)| *id != change.group || *name != user.name);
                w.moved.push((change.group, user.name.clone(), change.join));
            }
            Ok(Submitted::Applied { version: 41 })
        })
    }

    fn delete_group(&self, id: GroupId) -> Pending<()> {
        self.change(move |w| {
            w.groups.retain(|g| g.id != id);
            Ok(())
        })
    }

    fn infrastructure(&self) -> Pending<Infrastructure> {
        self.read(|_| Infrastructure {
            coordinators: vec![
                InfraNode {
                    name: "coord-1, Buenos Aires".into(),
                    detail: "Líder, migrando de SQLite a Postgres, 18 ms".into(),
                    path: PeerPath::Direct {
                        latency_ms: Some(18),
                    },
                    exit: false,
                },
                InfraNode {
                    name: "coord-2, San Pablo".into(),
                    detail: "Sincronizando, 2 min de atraso".into(),
                    path: PeerPath::Connecting,
                    exit: false,
                },
            ],
            relays: vec![
                InfraNode {
                    name: "gw-ba".into(),
                    detail: "Relay y exit node, 142 sesiones".into(),
                    path: PeerPath::Direct {
                        latency_ms: Some(8),
                    },
                    exit: false,
                },
                InfraNode {
                    name: "build-01".into(),
                    detail: "Exit node por relay".into(),
                    path: PeerPath::Relay {
                        region: Some("sa-east".into()),
                        latency_ms: Some(41),
                    },
                    exit: true,
                },
                InfraNode {
                    name: "gw-us".into(),
                    detail: "Fuera de línea hace 3 h".into(),
                    path: PeerPath::Offline {
                        since: Some(Ago(10_800)),
                    },
                    exit: false,
                },
            ],
            warning: Some("gw-us".into()),
        })
    }

    fn identity(&self) -> Pending<IdentitySettings> {
        self.read(|_| IdentitySettings {
            providers: vec![
                Provider {
                    name: "Google".into(),
                    detail: "acme.example, 18 usuarios".into(),
                },
                Provider {
                    name: "GitHub".into(),
                    detail: "Organización acme-dev, 6 usuarios".into(),
                },
            ],
            invites_without_account: true,
        })
    }

    fn save_provider(&self, provider: NewProvider) -> Pending<()> {
        self.reply(move |_| {
            if !provider.issuer.starts_with("https://") {
                return Err(BackendError::Refused(
                    "El issuer tiene que empezar con https://".into(),
                ));
            }
            Ok(())
        })
    }

    fn federations(&self) -> Pending<Vec<Federation>> {
        self.read(|_| {
            vec![
                Federation {
                    domain: "cliente.example".into(),
                    detail: "Compartís build-servers y recibís staging".into(),
                    active: true,
                },
                Federation {
                    domain: "proveedor.example".into(),
                    detail: "Esperando que confirmen la huella".into(),
                    active: false,
                },
            ]
        })
    }

    fn preview_federation(&self, code: String) -> Pending<FederationPreview> {
        self.reply(move |_| {
            if !code.starts_with("ACQF-") {
                return Err(BackendError::Refused(
                    "Ese código no es de una organización.".into(),
                ));
            }
            Ok(FederationPreview {
                domain: "cliente.example".into(),
                fingerprint: "8D2F 11A0 C3E9 7B42".into(),
                shareable: vec![
                    (GroupId(11), "build-servers".into()),
                    (GroupId(21), "staging".into()),
                    (GroupId(19), "oficina".into()),
                ],
            })
        })
    }

    fn confirm_federation(&self, _code: String, _shared: Vec<GroupId>) -> Pending<()> {
        self.reply(|_| Ok(()))
    }

    fn rules_list(&self, filter: RuleFilter, query: String) -> Pending<RuleList> {
        self.read(move |w| {
            let q = query.to_lowercase();
            let rules = w
                .rules
                .iter()
                .filter(|r| match filter {
                    RuleFilter::All => true,
                    RuleFilter::Blocks => r.effect == Effect::Block,
                    RuleFilter::Errors => r.error.is_some(),
                    RuleFilter::Pending => r.pending.is_some(),
                })
                .filter(|r| {
                    q.is_empty()
                        || describe_rule(r).to_lowercase().contains(&q)
                        || r.description.to_lowercase().contains(&q)
                })
                .cloned()
                .collect();
            RuleList {
                rules,
                requests_to_approve: u32::try_from(
                    w.requests
                        .iter()
                        .filter(|(r, _)| {
                            !r.mine
                                && matches!(r.status, RequestStatus::Pending | RequestStatus::Stale)
                        })
                        .count(),
                )
                .unwrap_or(0),
                read_only: w.status.admin.is_some_and(|r| !r.can_change_rules()),
                single_admin: w.network_admins.len() < 2,
            }
        })
    }

    fn rule(&self, id: RuleId) -> Pending<Rule> {
        self.reply(move |w| {
            w.rules
                .iter()
                .find(|r| r.id == id)
                .cloned()
                .ok_or_else(|| BackendError::Refused("esa regla ya no existe".into()))
        })
    }

    fn directory_search(
        &self,
        query: String,
        kind: TargetKind,
        scope: PickScope,
    ) -> Pending<SearchResults> {
        self.read(move |w| {
            let q = query.to_lowercase();
            let matching: Vec<SearchHit> = search_pool(w)
                .into_iter()
                .filter(|h| kind == TargetKind::All || h.target.kind() == kind)
                .filter(|h| q.is_empty() || h.target.label().to_lowercase().contains(&q))
                .collect();
            let total = u32::try_from(matching.len()).unwrap_or(u32::MAX);
            let org = SearchHit {
                target: Target::Org {
                    name: "acme.example".into(),
                    devices: 312,
                },
                detail: "acme.example, 312 dispositivos".into(),
            };
            let reaches = scope == PickScope::Reaches;
            SearchResults {
                hits: matching
                    .into_iter()
                    .take(if q.is_empty() && reaches { 0 } else { 20 })
                    .collect(),
                total,
                shortcuts: if reaches {
                    vec![
                        SearchHit {
                            target: Target::OwnDevices,
                            detail: "Cada persona llega a los dispositivos que son suyos".into(),
                        },
                        org,
                    ]
                } else {
                    vec![org]
                },
                exits: if reaches {
                    vec![
                        SearchHit {
                            target: Target::Internet {
                                exit: DeviceId(300),
                                name: "exit-fra".into(),
                                online: true,
                                place: "Frankfurt".into(),
                            },
                            detail: "Frankfurt, en línea".into(),
                        },
                        SearchHit {
                            target: Target::Internet {
                                exit: DeviceId(301),
                                name: "exit-sao".into(),
                                online: false,
                                place: "San Pablo".into(),
                            },
                            detail: "San Pablo, sin conexión hace 2 h".into(),
                        },
                    ]
                } else {
                    vec![]
                },
                partners: if reaches {
                    vec![SearchHit {
                        target: Target::Shared {
                            share: ShareId(3),
                            name: "build-servers".into(),
                            partner: "cliente.example".into(),
                            ports: "TCP 22 y 443".into(),
                        },
                        detail: "Compartido por cliente.example, TCP 22 y 443".into(),
                    }]
                } else {
                    vec![]
                },
            }
        })
    }

    fn changes_preview(&self, change: Change) -> Pending<Preview> {
        self.read(move |w| w.preview(&change, w.status.admin))
    }

    fn changes_submit(&self, change: Change, note: String) -> Pending<Submitted> {
        self.change(move |w| {
            let preview = w.preview(&change, w.status.admin);
            if !preview.errors.is_empty() {
                return Err(BackendError::Invalid(preview.errors));
            }
            if w.status.admin.is_some_and(|r| !r.can_change_rules()) {
                return Err(BackendError::Denied);
            }
            if preview.needs_approval {
                let id = RequestId(w.fresh_id());
                let action = match &change {
                    Change::RuleEnable { enabled: true, .. } => PendingAction::Enable,
                    Change::RuleEnable { enabled: false, .. } => PendingAction::Disable,
                    Change::RuleDelete(_) => PendingAction::Delete,
                    _ => PendingAction::Edit,
                };
                if let Some(rule) = change.rule()
                    && let Some(slot) = w.rules.iter_mut().find(|r| r.id == rule.id)
                {
                    slot.pending = Some((id, action));
                }
                let summary = change.rule().map_or_else(String::new, describe_rule);
                let request = ChangeRequest {
                    id,
                    author: "Vos".into(),
                    author_initials: "SR".into(),
                    when: Ago(0),
                    summary,
                    status: RequestStatus::Pending,
                    gain: preview.impact.gain,
                    lose: preview.impact.lose,
                    mine: true,
                };
                let approver = preview
                    .approvers
                    .first()
                    .map(|(n, _)| n.split_whitespace().next().unwrap_or("").to_owned())
                    .unwrap_or_default();
                w.requests.push((
                    request.clone(),
                    RequestDetail {
                        request,
                        note,
                        diff: preview.diff,
                        impact: preview.impact,
                        current_version: w.version,
                        revision: 0,
                        change,
                        stale: None,
                        decided_by: None,
                        reason: None,
                    },
                ));
                Ok(Submitted::Requested { id, approver })
            } else {
                w.apply(&change);
                Ok(Submitted::Applied { version: w.version })
            }
        })
    }

    fn requests_list(&self, mailbox: Mailbox) -> Pending<Vec<ChangeRequest>> {
        self.read(move |w| {
            w.requests
                .iter()
                .map(|(r, _)| r)
                .filter(|r| match mailbox {
                    Mailbox::ToApprove => {
                        !r.mine && matches!(r.status, RequestStatus::Pending | RequestStatus::Stale)
                    }
                    Mailbox::Mine => r.mine,
                    Mailbox::Closed => matches!(
                        r.status,
                        RequestStatus::Approved
                            | RequestStatus::Rejected
                            | RequestStatus::Withdrawn
                            | RequestStatus::Expired
                    ),
                })
                .cloned()
                .collect()
        })
    }

    fn request(&self, id: RequestId) -> Pending<RequestDetail> {
        self.reply(move |w| {
            w.requests
                .iter()
                .find(|(r, _)| r.id == id)
                .map(|(r, d)| {
                    let mut d = d.clone();
                    d.request = r.clone();
                    d
                })
                .ok_or_else(|| BackendError::Refused("esa solicitud ya no existe".into()))
        })
    }

    fn approve_request(&self, id: RequestId, revision: u64) -> Pending<u64> {
        self.change(move |w| {
            let Some(pos) = w.requests.iter().position(|(r, _)| r.id == id) else {
                return Err(BackendError::Refused("esa solicitud ya no existe".into()));
            };
            let current = w.requests[pos].1.revision;
            if current != revision {
                return Err(BackendError::RequestChanged { revision: current });
            }
            if w.requests[pos].0.status == RequestStatus::Stale {
                return Err(BackendError::StaleBase { current: w.version });
            }
            let change = w.requests[pos].1.change.clone();
            w.apply(&change);
            w.requests[pos].0.status = RequestStatus::Approved;
            Ok(w.version)
        })
    }

    fn reject_request(&self, id: RequestId, revision: u64, reason: String) -> Pending<()> {
        self.change(move |w| {
            if let Some((_, d)) = w.requests.iter().find(|(r, _)| r.id == id)
                && d.revision != revision
            {
                return Err(BackendError::RequestChanged {
                    revision: d.revision,
                });
            }
            if let Some((r, d)) = w.requests.iter_mut().find(|(r, _)| r.id == id) {
                r.status = RequestStatus::Rejected;
                d.reason = Some(reason);
            }
            for rule in &mut w.rules {
                if rule.pending.is_some_and(|(rid, _)| rid == id) {
                    rule.pending = None;
                }
            }
            Ok(())
        })
    }

    fn withdraw_request(&self, id: RequestId) -> Pending<()> {
        self.change(move |w| {
            if let Some((r, _)) = w.requests.iter_mut().find(|(r, _)| r.id == id) {
                r.status = RequestStatus::Withdrawn;
            }
            Ok(())
        })
    }

    fn update_request(&self, id: RequestId, change: Change) -> Pending<Submitted> {
        self.change(move |w| {
            let preview = w.preview(&change, w.status.admin);
            if !preview.errors.is_empty() {
                return Err(BackendError::Invalid(preview.errors));
            }
            let version = w.version;
            let (request, detail) = w
                .requests
                .iter_mut()
                .find(|(r, _)| r.id == id && r.mine)
                .ok_or_else(|| BackendError::Refused("esa solicitud ya no existe".into()))?;
            if !matches!(
                request.status,
                RequestStatus::Pending | RequestStatus::Stale
            ) {
                return Err(BackendError::Refused(
                    "Solo se edita una solicitud pendiente.".into(),
                ));
            }
            request.status = RequestStatus::Pending;
            request.when = Ago(0);
            request.summary = change.rule().map_or_else(String::new, describe_rule);
            request.gain = preview.impact.gain;
            request.lose = preview.impact.lose;
            detail.diff = preview.diff;
            detail.impact = preview.impact;
            detail.current_version = version;
            detail.revision += 1;
            detail.change = change;
            detail.stale = None;
            Ok(Submitted::Updated { id })
        })
    }

    fn ask_update(&self, _id: RequestId) -> Pending<()> {
        self.reply(|_| Ok(()))
    }

    fn explain(
        &self,
        from: DeviceId,
        to: DeviceId,
        _port: Option<u16>,
        at: Moment,
    ) -> Pending<Explanation> {
        self.read(move |w| {
            let allow = w.rules.iter().find(|r| r.id == RuleId(2)).cloned();
            let block = w.rules.iter().find(|r| r.id == RuleId(1)).cloned();
            let from_name = device_named(w, from).map_or_else(|| "lucia-mbp".into(), |p| p.name.clone());
            match (from.0, to.0, &at) {
                (_, 13, _) | (12, _, _) => Explanation {
                    verdict: Verdict::BlockedByRule,
                    summary: "Un bloqueo siempre gana, aunque otra regla lo permita.".into(),
                    deciding: block.into_iter().collect(),
                    overridden: allow.into_iter().collect(),
                    path: vec![],
                    conditions: vec![],
                    moment_label: "Ahora".into(),
                },
                (_, _, Moment::At(label)) => Explanation {
                    verdict: Verdict::NotNow,
                    summary: "La única regla que lo permitiría tiene dos condiciones que no se cumplen.".into(),
                    deciding: allow.into_iter().collect(),
                    overridden: vec![],
                    path: vec![],
                    conditions: vec![
                        Condition::OutsideSchedule("Fuera de horario: lunes a viernes, 8:00 a 20:00. Vuelve el lunes a las 8:00.".into()),
                        Condition::Unmet("No cumple: disco sin cifrar, informado hace 2 horas.".into()),
                        Condition::Met("Cumple: sistema al día.".into()),
                    ],
                    moment_label: label.clone(),
                },
                (_, 6, _) => Explanation {
                    verdict: Verdict::NoRule,
                    summary: "Ninguna regla une devs ni qa con oficina. Todo lo no permitido queda cerrado.".into(),
                    deciding: vec![],
                    overridden: vec![],
                    path: vec![],
                    conditions: vec![],
                    moment_label: "Ahora".into(),
                },
                _ => Explanation {
                    verdict: Verdict::Allowed,
                    summary: "TCP 22 y 443. Lo abre 1 regla y ningún bloqueo aplica.".into(),
                    deciding: allow.into_iter().collect(),
                    overridden: vec![],
                    path: vec![format!("{from_name} es de Lucía, que está en devs"), "build-01 está en build-servers".into()],
                    conditions: vec![
                        Condition::Met("Lunes a viernes, 8:00 a 20:00. Activa ahora".into()),
                        Condition::Met("Cumple: disco cifrado y sistema al día".into()),
                    ],
                    moment_label: "Ahora".into(),
                },
            }
        })
    }

    fn history(&self, filter: HistoryFilter, before: Option<u64>) -> Pending<Page<PolicyVersion>> {
        self.read(move |w| {
            let versions = w
                .history
                .iter()
                .filter(|v| match &filter {
                    HistoryFilter::All => true,
                    HistoryFilter::Mine => v.author == "Sergio",
                    HistoryFilter::Rule(id) => v.rule.as_ref().is_some_and(|r| r.id == *id),
                })
                .cloned();
            page_after(versions, |v| Some(v.version) == before, before.is_none())
        })
    }

    fn version(&self, version: u64) -> Pending<PolicyVersion> {
        self.reply(move |w| {
            w.history
                .iter()
                .find(|v| v.version == version)
                .cloned()
                .ok_or_else(|| BackendError::Refused("esa versión no existe".into()))
        })
    }

    fn roles(&self) -> Pending<Vec<RoleSummary>> {
        self.read(|w| {
            vec![
                RoleSummary {
                    role: Role::Owner,
                    description: "Todo, incluidos los roles y la organización".into(),
                    members: 1,
                },
                RoleSummary {
                    role: Role::NetworkAdmin,
                    description: "Reglas, exit nodes, compartidos y filtro DNS".into(),
                    members: u32::try_from(w.network_admins.len()).unwrap_or(0),
                },
                RoleSummary {
                    role: Role::PeopleAdmin,
                    description: "Usuarios, grupos, invitaciones y dispositivos nuevos".into(),
                    members: 1,
                },
                RoleSummary {
                    role: Role::Auditor,
                    description: "Ve todo y prueba acceso; no cambia nada".into(),
                    members: 1,
                },
            ]
        })
    }

    fn role(&self, role: Role) -> Pending<RoleDetail> {
        self.read(move |w| RoleDetail {
            role,
            members: match role {
                Role::NetworkAdmin => w.network_admins.clone(),
                _ => vec![RoleMember {
                    user: UserId(1),
                    name: "Sergio Ribera".into(),
                    initials: "SR".into(),
                    detail: "Desde el inicio".into(),
                }],
            },
            permissions: match role {
                Role::Owner => vec![
                    "Todo lo de los demás roles".into(),
                    "Asignar roles".into(),
                    "Configurar la organización".into(),
                ],
                Role::NetworkAdmin => vec![
                    "Crear, editar, activar y desactivar reglas".into(),
                    "Exit nodes y compartidos con otras organizaciones".into(),
                    "Filtro DNS de los grupos".into(),
                    "Aprobar cambios de otros admins de red".into(),
                ],
                Role::PeopleAdmin => vec![
                    "Usuarios y grupos".into(),
                    "Invitaciones".into(),
                    "Aprobar dispositivos nuevos".into(),
                ],
                Role::Auditor => vec![
                    "Ver todo".into(),
                    "Probar acceso".into(),
                    "Leer el historial".into(),
                ],
            },
            can_assign: w.status.admin.is_some_and(|r| r.owner),
        })
    }

    fn set_role_member(&self, role: Role, user: UserId, member: bool) -> Pending<()> {
        self.change(move |w| {
            if role == Role::NetworkAdmin {
                if member {
                    if !w.network_admins.iter().any(|m| m.user == user) {
                        let name = w
                            .users
                            .iter()
                            .find(|u| u.id == user)
                            .map_or_else(|| "Persona".into(), |u| u.name.clone());
                        w.network_admins.push(RoleMember {
                            user,
                            initials: initials(&name),
                            name,
                            detail: "Desde hoy".into(),
                        });
                    }
                } else {
                    w.network_admins.retain(|m| m.user != user);
                }
            }
            Ok(())
        })
    }

    fn access_devices(&self, query: String, include: Vec<DeviceId>) -> Pending<Vec<Peer>> {
        self.read(move |w| {
            let q = query.to_lowercase();
            w.peers
                .iter()
                .filter(|p| p.this_device || include.contains(&p.id) || p.name.contains(&q))
                .take(PAGE)
                .cloned()
                .collect()
        })
    }

    fn decide_exit_node(&self, _device: DeviceId, _approve: bool) -> Pending<Submitted> {
        self.read(|w| Submitted::Applied {
            version: w.version + 1,
        })
    }

    fn exit_node_admin(&self) -> Pending<Vec<ExitNodeAdmin>> {
        self.read(|_| {
            vec![
                ExitNodeAdmin {
                    device: DeviceId(302),
                    name: "exit-mia".into(),
                    detail: "Lo ofrece mia-gw-01 de Ops en Miami, hace 1 hora".into(),
                    approval: ExitApproval::Pending,
                    online: true,
                    latency_ms: None,
                    users_now: 0,
                    rules: 0,
                },
                ExitNodeAdmin {
                    device: DeviceId(300),
                    name: "exit-fra".into(),
                    detail: "Frankfurt, fra-gw-01".into(),
                    approval: ExitApproval::Approved,
                    online: true,
                    latency_ms: Some(14),
                    users_now: 9,
                    rules: 2,
                },
                ExitNodeAdmin {
                    device: DeviceId(301),
                    name: "exit-sao".into(),
                    detail: "San Pablo, sin conexión hace 2 horas. 1 regla lo usa.".into(),
                    approval: ExitApproval::Approved,
                    online: false,
                    latency_ms: None,
                    users_now: 0,
                    rules: 1,
                },
                ExitNodeAdmin {
                    device: DeviceId(303),
                    name: "exit-casa".into(),
                    detail: "Rechazado en Casa de Lucía".into(),
                    approval: ExitApproval::Rejected,
                    online: true,
                    latency_ms: None,
                    users_now: 0,
                    rules: 0,
                },
            ]
        })
    }

    fn shares(&self) -> Pending<Vec<Share>> {
        self.read(|w| w.shares.clone())
    }

    fn dns_lists(&self) -> Pending<Vec<DnsList>> {
        self.read(World::dns_lists)
    }
    fn save_dns_list(
        &self,
        id: Option<DnsListId>,
        spec: DnsListSpec,
        file: Option<PickedText>,
    ) -> Pending<Submitted> {
        self.reply(move |w| {
            w.dns_lists.save(id, spec, file)?;
            Ok(w.applied())
        })
    }
    fn delete_dns_list(&self, id: DnsListId) -> Pending<Submitted> {
        self.reply(move |w| {
            if !w.rules_of_list(id).is_empty() {
                return Err(BackendError::Refused("hay reglas que la usan".into()));
            }
            w.dns_lists.delete(id)?;
            Ok(w.applied())
        })
    }
    fn refresh_dns_list(&self, id: DnsListId) -> Pending<()> {
        self.read_mut(move |w| w.dns_lists.refresh(id))
    }
    fn clock(&self) -> Clock {
        dns_rules::clock()
    }
    fn dns_rules(&self) -> Pending<Vec<DnsRule>> {
        self.read(World::dns_rules)
    }
    fn preview_dns_rule(&self, _id: Option<DnsRuleId>, rule: DnsRuleForm) -> Pending<DnsRuleReach> {
        self.read(move |w| w.dns_rule_reach(rule))
    }
    fn save_dns_rule(
        &self,
        id: Option<DnsRuleId>,
        rule: DnsRuleForm,
        _note: String,
    ) -> Pending<Submitted> {
        self.reply(move |w| {
            let submitted = w.applied();
            if matches!(submitted, Submitted::Applied { .. }) {
                w.save_dns_rule(id, rule)?;
            }
            Ok(submitted)
        })
    }
    fn turn_dns_rule(&self, id: DnsRuleId, enabled: bool) -> Pending<Submitted> {
        self.reply(move |w| {
            let submitted = w.applied();
            if matches!(submitted, Submitted::Applied { .. }) {
                w.turn_dns_rule(id, enabled)?;
            }
            Ok(submitted)
        })
    }
    fn dns_filter_lock(&self) -> Pending<DnsFilterLockInfo> {
        self.read(World::dns_filter_lock)
    }
    fn set_dns_filter_lock(&self, lock: DnsFilterLockForm) -> Pending<DnsFilterLockInfo> {
        self.reply(move |w| Ok(w.set_dns_filter_lock(lock)))
    }
    fn delete_dns_rule(&self, id: DnsRuleId) -> Pending<Submitted> {
        self.reply(move |w| {
            let submitted = w.applied();
            if matches!(submitted, Submitted::Applied { .. }) {
                w.delete_dns_rule(id)?;
            }
            Ok(submitted)
        })
    }
    fn explain_dns(&self, who: Target, name: String) -> Pending<DnsExplained> {
        self.read(move |w| w.explain_dns(who, name))
    }

    fn posture(&self, device: DeviceId) -> Pending<DevicePosture> {
        self.read(move |w| DevicePosture {
            device: device_named(w, device)
                .map_or_else(|| "tomas-thinkpad".into(), |p| p.name.clone()),
            items: vec![
                PostureItem {
                    check: PostureCheck::OsCurrent,
                    detail: "Windows 11, actualizado hace 6 días".into(),
                    meets: Some(true),
                },
                PostureItem {
                    check: PostureCheck::DiskEncrypted,
                    detail: "BitLocker apagado".into(),
                    meets: Some(false),
                },
                PostureItem {
                    check: PostureCheck::ScreenLock,
                    detail: "A los 5 minutos".into(),
                    meets: Some(true),
                },
                PostureItem {
                    check: PostureCheck::Firewall,
                    detail: "Activo".into(),
                    meets: Some(true),
                },
                PostureItem {
                    check: PostureCheck::ClientVersion,
                    detail: "1.4.2".into(),
                    meets: None,
                },
            ],
            reported: Some(Ago(7_200)),
            stale: false,
        })
    }
    fn analytics_settings(&self) -> Pending<AnalyticsSettingsView> {
        self.read(|w| w.analytics.view.clone())
    }

    fn analytics_query(&self, query: AnalyticsQuery) -> Pending<AnalyticsResult> {
        self.reply(move |w| w.analytics.query(&query))
    }

    fn analytics_exports(
        &self,
        dataset: Dataset,
        from_day: u32,
        to_day: u32,
    ) -> Pending<Vec<ExportDay>> {
        self.read(move |w| w.analytics.exports(dataset, from_day, to_day))
    }

    fn analytics_export(&self, dataset: Dataset, day: u32) -> Pending<String> {
        self.reply(move |w| w.analytics.csv(dataset, day))
    }

    fn set_analytics(&self, spec: AnalyticsSettingsSpec) -> Pending<Submitted> {
        self.change(move |w| {
            let owners = w.integrations.owners;
            let request = RequestId(w.fresh_id());
            w.analytics.set(spec, owners, request)
        })
    }

    fn analytics_domains(&self) -> Pending<AnalyticsDomainsView> {
        self.read(|w| w.analytics.domains)
    }

    fn set_analytics_domains(&self, spec: AnalyticsDomainsSpec) -> Pending<Submitted> {
        self.change(move |w| {
            let owners = w.integrations.owners;
            let request = RequestId(w.fresh_id());
            w.analytics.set_domains(spec, owners, request)
        })
    }

    fn analytics_more_domains(&self) -> Pending<AnalyticsMoreDomainsView> {
        self.read(|w| w.analytics.more)
    }

    fn set_analytics_more_domains(&self, spec: AnalyticsMoreDomainsSpec) -> Pending<Submitted> {
        self.change(move |w| {
            let owners = w.integrations.owners;
            let request = RequestId(w.fresh_id());
            w.analytics.set_more(spec, owners, request)
        })
    }

    fn analytics_alerts(&self) -> Pending<Vec<AlertView>> {
        self.read(|w| w.analytics.alerts.clone())
    }

    fn save_analytics_alert(&self, id: Option<AlertId>, spec: AlertSpec) -> Pending<AlertView> {
        self.reply(move |w| w.analytics.save_alert(id, spec))
    }

    fn delete_analytics_alert(&self, id: AlertId) -> Pending<()> {
        self.reply(move |w| w.analytics.delete_alert(id))
    }

    fn updates(&self) -> Pending<UpdateStatus> {
        self.answer(false, |w| Ok(w.updates.clone()))
    }

    fn check_updates(&self) -> Pending<UpdateStatus> {
        self.answer(false, |w| {
            w.updates.checked_at = Some(analytics::NOW);
            Ok(w.updates.clone())
        })
    }

    fn analytics_preview(&self) -> Pending<AnalyticsPreview> {
        self.read(|w| w.analytics.preview.clone())
    }

    fn analytics_now(&self) -> i64 {
        analytics::NOW
    }

    fn integrations(&self) -> Pending<IntegrationsSummary> {
        self.read(World::integrations_summary)
    }

    fn tokens(&self) -> Pending<Tokens> {
        self.reply(|w| w.tokens_list())
    }

    fn past_tokens(&self, after: Option<TokenId>) -> Pending<Page<Token>> {
        self.reply(move |w| {
            let past = w.past_tokens_list()?;
            Ok(page_after(past, |t| Some(t.id) == after, after.is_none()))
        })
    }

    fn token(&self, id: TokenId) -> Pending<Token> {
        self.reply(move |w| w.token_of(id))
    }

    fn token_activity(&self, id: TokenId, after: Option<TokenCall>) -> Pending<Page<TokenCall>> {
        self.reply(move |w| {
            let calls = w.token_calls(id)?;
            Ok(page_after(
                calls,
                |c| Some(c) == after.as_ref(),
                after.is_none(),
            ))
        })
    }

    fn token_delegable(&self) -> Pending<Vec<DelegableRole>> {
        self.reply(|w| w.delegable())
    }

    fn create_token(&self, token: NewToken, _note: String) -> Pending<Created<Token>> {
        self.change(move |w| w.new_token(token))
    }

    fn claim_token(&self, id: TokenId) -> Pending<Secret> {
        self.change(move |w| w.claim(id))
    }

    fn revoke_token(&self, id: TokenId, reason: String) -> Pending<()> {
        self.change(move |w| w.revoke(id, reason))
    }

    fn webhooks(&self) -> Pending<Vec<Webhook>> {
        self.reply(|w| w.webhooks_list())
    }

    fn webhook(&self, id: WebhookId) -> Pending<Webhook> {
        self.reply(move |w| w.webhook_of(id))
    }

    fn webhook_deliveries(
        &self,
        id: WebhookId,
        state: Option<DeliveryState>,
        after: Option<Delivery>,
    ) -> Pending<Page<Delivery>> {
        self.reply(move |w| {
            let all = w.deliveries_of(id, state)?;
            Ok(page_after(
                all,
                |d| after.as_ref().is_some_and(|last| last.id == d.id),
                after.is_none(),
            ))
        })
    }

    fn webhook_delivery(&self, webhook: WebhookId, id: String) -> Pending<Delivery> {
        self.reply(move |w| w.delivery_of(webhook, &id))
    }

    fn create_webhook(&self, webhook: NewWebhook, _note: String) -> Pending<Created<Webhook>> {
        self.change(move |w| w.new_webhook(webhook))
    }

    fn update_webhook(
        &self,
        id: WebhookId,
        webhook: NewWebhook,
        _note: String,
    ) -> Pending<Submitted> {
        self.change(move |w| w.edit_webhook(id, webhook))
    }

    fn claim_webhook_secret(&self, id: WebhookId) -> Pending<Secret> {
        self.change(move |w| w.webhook_claim(id))
    }

    fn set_webhook_enabled(&self, id: WebhookId, enabled: bool) -> Pending<()> {
        self.change(move |w| w.webhook_enabled(id, enabled))
    }

    fn rotate_webhook_secret(&self, id: WebhookId) -> Pending<Secret> {
        self.change(move |w| w.webhook_rotate(id))
    }

    fn delete_webhook(&self, id: WebhookId) -> Pending<()> {
        self.change(move |w| w.webhook_delete(id))
    }

    fn test_webhook(&self, id: WebhookId) -> Pending<Delivery> {
        self.change(move |w| w.webhook_test(id))
    }

    fn retry_delivery(&self, webhook: WebhookId, id: String) -> Pending<Delivery> {
        self.change(move |w| w.delivery_retry(webhook, &id))
    }

    fn resume_webhook(&self, id: WebhookId) -> Pending<u32> {
        self.change(move |w| w.webhook_resume(id))
    }
}

/// Every 90 days, told a week before; one device past its date and one
/// close to it.
fn demo_reauth() -> ReauthSettings {
    let device = |id, name: &str, owner: &str, days: i64| ReauthDevice {
        id: DeviceId(id),
        name: name.to_owned(),
        owner: owner.to_owned(),
        due: analytics::NOW + days * 86_400 + 3_600,
        expired: days < 0,
    };
    ReauthSettings {
        period_days: 90,
        warning_days: 7,
        admin_renews: false,
        exempt_groups: Vec::new(),
        exempt_devices: 2,
        providers: 2,
        devices: vec![
            device(901, "pixel-marta", "marta", -3),
            device(902, "laptop-ana", "ana", 4),
        ],
    }
}

/// Mutable access for scenario tweaks in tests and screenshots.
impl MockBackend {
    pub fn with_world(&self, edit: impl FnOnce(&mut MockWorld<'_>)) {
        let mut world = self.world.borrow_mut();
        edit(&mut MockWorld(&mut world));
    }
}

/// Narrow view of the mock state for tests.
#[derive(Debug)]
pub struct MockWorld<'a>(&'a mut World);

impl MockWorld<'_> {
    /// The device's own address.
    pub fn address(&mut self, ipv6: &str) {
        ipv6.clone_into(&mut self.0.status.ipv6);
    }
    /// Okta is connected, in `state`.
    pub fn directory(&mut self, state: ScimState) {
        self.0.scim = scim::Scim::connected();
        self.0.scim.state(state);
    }
    /// The coordinator's configuration does not serve SCIM.
    pub const fn directory_off(&mut self) {
        self.0.scim.off = true;
    }
    /// What was asked for, answered or not.
    #[must_use]
    pub fn asks(&self) -> Vec<Ask> {
        self.0.asks.clone()
    }
    pub const fn connection(&mut self, connection: Connection) {
        self.0.status.connection = connection;
    }
    /// The organization keeps this connection on.
    pub const fn lock_connection(&mut self, on: bool) {
        self.0.status.locked = on;
        self.0.settings.lock_connection = on;
    }
    /// This device's person is suspended, or no longer is.
    pub const fn suspended(&mut self, suspended: bool) {
        self.0.status.suspended = suspended;
    }

    /// The organization asks this device's person to sign in again.
    pub const fn reauthentication(&mut self, state: Reauthentication) {
        self.0.status.reauthentication = state;
    }
    /// The setting in force, and the devices due.
    #[must_use]
    pub fn reauth_settings(&self) -> ReauthSettings {
        self.0.reauth.clone()
    }
    /// Whether the organization's settings lock the connection.
    #[must_use]
    pub const fn connection_locked(&self) -> bool {
        self.0.settings.lock_connection
    }
    /// The network this device is in (its domain).
    pub fn org(&mut self, domain: &str) {
        domain.clone_into(&mut self.0.status.org);
    }
    /// This device's name in the status (empty: not named yet).
    pub fn device(&mut self, name: &str) {
        name.clone_into(&mut self.0.status.device);
    }
    /// Names this device `name` everywhere it shows (status and peers).
    pub fn name_this_device(&mut self, name: &str) {
        self.device(name);
        for peer in self.0.peers.iter_mut().filter(|peer| peer.this_device) {
            name.clone_into(&mut peer.name);
        }
    }
    /// The next join is refused with `problem` (E01 to E04).
    pub fn join_fails(&mut self, problem: JoinProblem) {
        self.0.join_failure = Some(problem);
    }
    pub fn enrollment(&mut self, enrollment: Enrollment) {
        self.0.status.enrollment = enrollment;
    }
    /// The saved networks (page 09 boards): `list`, `active` in use.
    pub fn networks(&mut self, list: &[DemoNetwork], active: Option<DemoNetwork>) {
        self.0.networks = DemoNetwork::networks(list, active);
    }
    /// The network `id` wants attention (an approval arrived).
    pub fn network_attention(&mut self, id: &NetworkId) {
        if let Some(n) = self.0.networks.list.iter_mut().find(|n| &n.id == id) {
            n.state = crate::backend::types::NetworkState::Approved;
            n.attention = true;
        }
    }
    /// `[exit] kill_switch` of the service.
    pub const fn kill_switch(&mut self, on: bool) {
        self.0.kill_switch = on;
    }
    /// Switches stop at "Verificando" until `MockBackend::finish_switch`.
    pub const fn hold_switches(&mut self, hold: bool) {
        self.0.hold_switch = hold;
    }
    /// The coordinator of `id` does not answer (N06).
    pub fn unreachable(&mut self, id: NetworkId) {
        self.0.unreachable.push(id);
    }
    /// The next check of a pending network finds it approved.
    pub const fn approves_on_check(&mut self) {
        self.0.approves_on_check = true;
    }
    /// Networks joined from now on wait for approval.
    pub const fn joins_wait_for_approval(&mut self) {
        self.0.join_pending = true;
    }
    /// The switch under way, as the service reports it.
    pub fn switch(&mut self, switch: Option<SwitchProgress>) {
        self.0.switch = switch;
    }
    /// Whether the local network stays reachable through an exit node.
    #[must_use]
    pub const fn local_network(&self) -> bool {
        self.0.local_network
    }
    /// Networks removed so far, with whether the coordinator was asked.
    #[must_use]
    pub fn removed(&self) -> Vec<(NetworkId, bool)> {
        self.0.left.clone()
    }
    #[must_use]
    pub fn saved_networks(&self) -> Networks {
        self.0.networks.clone()
    }
    pub fn clear_peers(&mut self) {
        self.0.peers.truncate(1);
    }
    /// The exit node in use is gone and nothing leaves without it.
    pub const fn internet_blocked(&mut self) {
        self.0.status.internet_blocked = true;
    }
    pub fn exit_node(&mut self, index: usize) {
        self.0.status.exit_node = self.0.exit_choices.get(index).cloned();
    }
    pub const fn dns_enforced(&mut self, enforced: bool) {
        self.0.dns.kept_on = if enforced {
            Some(DnsKeptBy::Connection)
        } else {
            None
        };
    }
    /// "Nadie puede apagar el filtro" reaches this device.
    pub const fn dns_filter_locked(&mut self) {
        self.0.dns.kept_on = Some(DnsKeptBy::Filter);
        self.0.status.dns_filter_locked = true;
    }
    /// Nothing blocked yet.
    pub fn dns_history_empty(&mut self) {
        if let Some(history) = &mut self.0.dns.history {
            history.names.clear();
            history.total = 0;
        }
    }
    /// Blocked names are not recorded.
    pub fn dns_history_off(&mut self) {
        self.0.dns.history = Some(DnsHistory::default());
    }
    /// This person may not read the blocked names (another account's
    /// device).
    pub fn dns_history_hidden(&mut self) {
        self.0.dns.history = None;
    }
    pub fn dns_empty(&mut self) {
        self.dns_history_empty();
        self.0.dns.blocked_day = 0;
        self.0.dns.blocked = 0;
        self.0.dns.queries = 214;
        self.0.status.dns_blocked_day = Some(0);
    }
    pub fn clear_approvals(&mut self) {
        self.0.approvals.clear();
        self.0.status.pending_approvals = 0;
    }
    /// The author updates request `id` with `note`: its revision moves,
    /// so a decision taken on the earlier one is refused.
    pub fn update_request(&mut self, id: RequestId, note: &str) {
        if let Some((_, detail)) = self.0.requests.iter_mut().find(|(r, _)| r.id == id) {
            detail.revision += 1;
            note.clone_into(&mut detail.note);
        }
    }
    /// Leaves the account without a provider behind it, on a network that
    /// offers `providers`.
    pub fn unlink_account(&mut self, providers: &[&str]) {
        let account = &mut self.0.account;
        account.guest = false;
        account.email = None;
        account.provider = None;
        account.providers = providers.iter().map(|&p| p.to_owned()).collect();
    }
    /// An organization just set up: the owner, one device, no rules.
    pub fn just_set_up(&mut self) {
        self.unlink_account(&["Google"]);
        self.0.account.devices = 1;
        self.0.users.truncate(1);
        self.0.rules.clear();
    }
    pub fn clear_rules(&mut self) {
        self.0.rules.clear();
    }
    pub const fn dns_paused(&mut self) {
        self.0.dns.enabled = false;
        self.0.status.dns_active = false;
    }
    /// Peers in a given path, for state screenshots.
    pub fn all_peers(&mut self, path: &PeerPath) {
        for peer in &mut self.0.peers {
            peer.path = path.clone();
        }
    }
    #[must_use]
    pub const fn peer_count(&self) -> usize {
        self.0.peers.len()
    }
    #[must_use]
    pub const fn rule_count(&self) -> usize {
        self.0.rules.len()
    }
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.0.version
    }
}

/// The invite link of the boards' organization (Acme, two coordinators,
/// `join.acequia.dev`), for invite `seed`: the same seed always gives the
/// same link and QR code.
#[must_use]
pub fn demo_invite_link(seed: u8) -> String {
    network_invite_link(seed, "Acme", "acme.example")
}

/// An invite link of another organization (`name`, `domain`), for adding
/// a network (E05, N15, N16).
#[must_use]
pub fn network_invite_link(seed: u8, name: &str, domain: &str) -> String {
    use acequia_core::{
        CoordinatorKey, HostName, InviteCode, InviteLink, LocalId, OrgDomain, OrgName,
        OrgSigningKey,
    };
    let code = InviteCode::from_parts(LocalId::from([seed; 16]), [seed.wrapping_add(7); 20]);
    let coordinators = [format!("coord-1.{domain}"), format!("coord-2.{domain}")]
        .iter()
        .filter_map(|c| c.parse().ok())
        .collect();
    let org_secret = if domain == "acme.example" {
        3
    } else {
        domain.bytes().fold(5_u8, u8::wrapping_add)
    };
    let (Ok(domain), Ok(name), Ok(host)) = (
        OrgDomain::try_from(domain),
        OrgName::try_from(name.to_owned()),
        HostName::try_from("join.acequia.dev"),
    ) else {
        return String::new();
    };
    let key = OrgSigningKey::from_secret(&[org_secret; 32]);
    InviteLink::new(
        code,
        Some(name),
        domain,
        key.public_key(),
        coordinators,
        CoordinatorKey::from([2; 32]),
    )
    .ok()
    .and_then(|link| link.signed(&key).ok())
    .map(|link| link.web_uri(&host))
    .unwrap_or_default()
}

/// A diagnostics report of the mock's world, as the service would send it.
fn mock_diagnostics(w: &World, include_names: bool) -> acequia_ipc::diagnostics::Diagnostics {
    use acequia_ipc::diagnostics::{
        BuildInfo, Detail, Diagnostics, DnsSummary, NamedPeer, PeerSummary, PlatformInfo,
        StateSummary,
    };
    use acequia_ipc::{DnsStats, ExitStatus, PathCounts, Traffic};

    let total = u32::try_from(w.peers.len()).unwrap_or(u32::MAX);
    let named = if include_names {
        w.peers
            .iter()
            .map(|peer| NamedPeer {
                name: peer.name.clone(),
                online: true,
                on_demand: false,
                path: acequia_ipc::PeerPath::Direct,
                rtt: None,
            })
            .collect()
    } else {
        Vec::new()
    };
    Diagnostics {
        created_at: 1_766_300_000,
        build: BuildInfo {
            component: "acequia-service".to_owned(),
            version: w.status.version.clone(),
            target: "linux-x86_64".to_owned(),
            debug: false,
        },
        platform: PlatformInfo {
            os: "linux".to_owned(),
            os_version: Some("6.18".to_owned()),
            arch: "x86_64".to_owned(),
            details: vec![Detail::new("cpu cores", "8")],
        },
        names_included: include_names,
        state: StateSummary {
            registered: true,
            device: include_names.then(|| w.status.device.clone()),
            domain: include_names.then(|| w.status.org.clone()),
            want_up: true,
            session: acequia_ipc::SessionState::Connected,
            tunnel: acequia_ipc::TunnelState::Up {
                interface: "acequia0".to_owned(),
            },
            netmap: None,
            networks: 1,
            switching: false,
            locked: w.status.locked,
            accept_dns: true,
            operator: true,
            exit: ExitStatus::default(),
            last_error: None,
            join_error: None,
            enroll_error: None,
            traffic: Traffic::default(),
        },
        dns: DnsSummary {
            stub: true,
            system: acequia_ipc::SystemDns::Configured {
                backend: "systemd-resolved".to_owned(),
            },
            names: total,
            upstreams: 2,
            blocklists: Vec::new(),
            stats: DnsStats::default(),
        },
        metrics: None,
        peers: PeerSummary {
            total,
            online: total,
            on_demand: 0,
            paths: PathCounts {
                direct: total,
                relayed: 0,
                none: 0,
            },
            named,
        },
        logs: vec![
            "1766300000 INFO acequia_tunnel::node: netmap applied peers=3".to_owned(),
            "1766300001 WARN acequia_session: coordinator slow to answer".to_owned(),
        ],
        errors: vec!["1766300001 WARN acequia_session: coordinator slow to answer".to_owned()],
        crashes: Vec::new(),
        exits: Vec::new(),
    }
}

/// The names the boards show blocked, newest first.
fn demo_dns_history() -> DnsHistory {
    let list = |host: &str| BlockedBy::List(host.to_owned());
    let names = [
        ("ads.tracker.example", list("Publicidad y rastreo"), 60, 12),
        (
            "telemetry.vendor.example",
            list("Publicidad y rastreo"),
            240,
            48,
        ),
        ("dns.google", BlockedBy::Local, 720, 3),
        ("malware-cdn.example", list("Amenazas"), 3_600, 1),
        ("www.facebook.com", list("Redes sociales"), 5_400, 7),
        (
            "metrics.app.example",
            list("Publicidad y rastreo"),
            9_000,
            22,
        ),
        (
            "beacon.shop.example",
            list("Publicidad y rastreo"),
            30_000,
            2,
        ),
        (
            "cdn.trackers.example",
            list("Publicidad y rastreo"),
            90_000,
            5,
        ),
        ("phish-login.example", list("Amenazas"), 200_000, 1),
        ("cloudflare-dns.com", BlockedBy::Local, 300_000, 4),
    ];
    let names: Vec<BlockedDomain> = names
        .into_iter()
        .map(|(domain, blocked_by, ago, count)| BlockedDomain {
            domain: domain.to_owned(),
            reason: if blocked_by == BlockedBy::List("Redes sociales".into()) {
                "No se usan en las computadoras de la oficina".to_owned()
            } else {
                String::new()
            },
            asks: blocked_by != BlockedBy::List("Amenazas".into()),
            until: (blocked_by == BlockedBy::List("Redes sociales".into()))
                .then_some(dns_rules::OFFICE_ENDS),
            blocked_by,
            when: Ago(ago),
            count,
        })
        .collect();
    DnsHistory {
        recording: true,
        total: u32::try_from(names.len()).unwrap_or(u32::MAX),
        names,
    }
}
