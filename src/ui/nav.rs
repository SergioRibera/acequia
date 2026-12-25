//! Navigation: one stack per tab (design/UX.md), plus the onboarding stack.

use freya::prelude::*;

use crate::backend::{
    Ask, CoordinatorInfo, DeviceId, GroupId, Invite, NetworkId, RequestId, Role, RuleId,
    ScimCredentials, ScimGroup, ScimProvider, TokenId, UserId, WebhookId,
};
use crate::ui::screens::integrations::{Shown, Waiting};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Tab {
    Network,
    Dns,
    Admin,
    Settings,
}

impl Tab {
    const fn index(self) -> usize {
        match self {
            Self::Network => 0,
            Self::Dns => 1,
            Self::Admin => 2,
            Self::Settings => 3,
        }
    }
}

/// How a phone enters a network once the VPN was explained and accepted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Entry {
    /// An `aq-` invitation code.
    Code(String),
    /// Signing in with this identity provider.
    Provider(String),
    /// As a guest of an open network.
    Guest,
}

/// Every screen that can sit on a stack.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Route {
    // Tab roots.
    Network,
    Dns,
    Admin,
    Settings,
    // Member.
    Peer(DeviceId),
    ExitNode,
    PostureBlocked(DeviceId),
    Account,
    MyDevices,
    /// What this person asked administrators for.
    MyAsks,
    /// Requisitos de este dispositivo.
    DeviceChecks,
    /// N19 Ajustes, Redes.
    Networks,
    /// N08 and its dialog N10.
    NetworkDetail(NetworkId),
    /// N09.
    RenameNetwork(NetworkId),
    /// N11 / MN04.
    AddNetwork,
    /// N12.
    NetworkPending(NetworkId),
    /// N13.
    NetworkLogin(NetworkId),
    /// Proving again whose device this is, on the network in use.
    SignInAgain,
    /// N14.
    NetworkRevoked(NetworkId),
    /// N20 / MN08 / DN07.
    NetworkLimit,
    Diagnostics,
    /// M21b Compartir diagnóstico.
    ShareDiagnostics,
    /// AC01 Actualizaciones.
    Updates,
    /// Lo bloqueado: every name the DNS filter blocked on this device.
    DnsHistory,
    /// AS04 Ejecución en segundo plano (Android).
    BackgroundRun,
    // Onboarding.
    Welcome,
    JoinAddress,
    ChooseAccess(CoordinatorInfo),
    InviteCode,
    VpnPermission(Entry),
    // Admin.
    Approvals,
    /// What members ask for.
    Asks,
    Ask(Box<Ask>),
    Invites,
    NewInvite,
    /// I01 / I02.
    PickInviteTarget,
    /// I03.
    PickInviteGroups,
    PickInviteExpiry,
    InviteCreated(Invite),
    Users,
    User(UserId),
    Groups,
    Group(GroupId),
    /// Who is in a group.
    GroupPeople(GroupId),
    /// The groups a person is in.
    PersonGroups(UserId),
    Rules,
    RuleEditor,
    PickWho {
        except: bool,
    },
    PickReaches,
    PickPorts,
    PickSchedule,
    /// The time zone of a schedule.
    PickZone(crate::ui::screens::rules::ScheduleOf),
    PickPosture,
    Review,
    Requests,
    Request(RequestId),
    CheckAccess {
        from: Option<DeviceId>,
        to: Option<DeviceId>,
    },
    History,
    Version(u64),
    Roles,
    Role(Role),
    ExitNodes,
    Shares,
    DnsAdmin,
    /// The DNS rule being written.
    DnsRule,
    PickDnsWho {
        except: bool,
    },
    PickDnsLists,
    PickDnsNames,
    PickDnsSchedule,
    PickDnsUntil,
    /// Whose devices keep the DNS filter on.
    DnsFilterLock,
    PickDnsLockWho {
        except: bool,
    },
    /// "¿Por qué se bloquea?" and whom it asks about.
    DnsExplain,
    PickDnsPerson,
    DnsLists,
    /// The public lists, an address or a file.
    AddDnsList,
    DnsList(crate::backend::DnsListId),
    DnsListForm(crate::ui::screens::dns_lists::ListStart),
    DevicePosture(DeviceId),
    AdvancedRule(RuleId),
    Infrastructure,
    Identity,
    NewProvider,
    Federations,
    NewFederation,
    /// One device of a person (from A09), to rename or revoke it.
    PersonDevice {
        user: UserId,
        device: DeviceId,
    },
    OrgSettings,
    /// How often devices prove their person again.
    ReauthSettings,
    /// G02 / G05 / G06 Integraciones.
    Integrations,
    /// S04, S05, S09, S10, S11: the organization's directory.
    Scim,
    /// S01.
    ScimProvider,
    /// S02: the last step of connecting this provider, or a change.
    ScimLeave(Option<ScimProvider>),
    /// S03.
    ScimCredentials(ScimCredentials),
    /// S06.
    ScimGroups,
    /// S07.
    ScimGroup(Box<ScimGroup>),
    /// S08.
    ScimEvents,
    /// People to tell from accounts that exist.
    ScimPeople,
    /// K01 / K02 / K18 / K22.
    Tokens,
    /// K08, K10, K11, K15, K19.
    Token(TokenId),
    /// K03, K14, K16, K17, K20.
    NewToken,
    /// K04.
    PickTokenRole,
    /// K05 / K21.
    PickTokenScopes,
    /// K06 / K07 / W05: a secret shown once.
    SecretShown(Shown),
    /// K12: a creation waiting for another owner.
    Waiting(Waiting),
    /// W01 / W02.
    Webhooks,
    /// W06 / W10 / W11 / W14.
    Webhook(WebhookId),
    /// W03 / W13, also to change one (the draft says which).
    WebhookForm,
    /// W04.
    PickWebhookEvents,
    /// W07.
    Deliveries(WebhookId),
    /// W08.
    Delivery {
        webhook: WebhookId,
        id: String,
    },
    /// Q01 Analítica.
    Analytics,
    /// Q02.
    AnalyticsDns,
    /// Q03.
    AnalyticsDomains,
    /// Q04.
    AnalyticsFilters,
    /// Q13.
    AnalyticsSettings,
    /// Q14.
    AnalyticsExport,
    /// Q22 Lo que se envía.
    AnalyticsSent,
    /// Q24 Privacidad de la red.
    AnalyticsPrivacy,
    /// Q05 Conectividad.
    AnalyticsConnectivity,
    /// Q06 Tráfico.
    AnalyticsTraffic,
    /// Q07 Reglas.
    AnalyticsRules,
    /// Q15 Alertas.
    AnalyticsAlerts,
    /// Q15's form: a new alert, or one to edit.
    AnalyticsAlert {
        id: Option<crate::backend::AlertId>,
    },
    /// What owners collect of connectivity, traffic and policy.
    AnalyticsCollect,
    /// Q08 Exit nodes.
    AnalyticsExits,
    /// Q09 Postura.
    AnalyticsPosture,
    /// Q10 Altas e identidad.
    AnalyticsEnrollment,
    /// Q11 Administración.
    AnalyticsAdministration,
    /// Q12 Integraciones.
    AnalyticsIntegrations,
}

impl Route {
    /// Editors, pickers and reviews hide the tab bar and use an action bar.
    #[must_use]
    pub const fn hides_tabs(&self) -> bool {
        matches!(
            self,
            Self::RuleEditor
                | Self::PickWho { .. }
                | Self::PickReaches
                | Self::PickPorts
                | Self::PickSchedule
                | Self::PickZone(_)
                | Self::PickPosture
                | Self::Review
                | Self::Request(_)
                | Self::Ask(_)
                | Self::Version(_)
                | Self::Welcome
                | Self::JoinAddress
                | Self::ChooseAccess(_)
                | Self::InviteCode
                | Self::VpnPermission(_)
                | Self::PickInviteTarget
                | Self::PickInviteGroups
                | Self::GroupPeople(_)
                | Self::PersonGroups(_)
                | Self::PickInviteExpiry
                | Self::NetworkDetail(_)
                | Self::RenameNetwork(_)
                | Self::NetworkPending(_)
                | Self::NetworkLogin(_)
                | Self::NetworkRevoked(_)
                | Self::NetworkLimit
                | Self::NewToken
                | Self::PickTokenRole
                | Self::PickTokenScopes
                | Self::SecretShown(_)
                | Self::WebhookForm
                | Self::DnsListForm(_)
                | Self::DnsRule
                | Self::PickDnsWho { .. }
                | Self::DnsFilterLock
                | Self::PickDnsLockWho { .. }
                | Self::PickDnsLists
                | Self::PickDnsNames
                | Self::PickDnsSchedule
                | Self::PickDnsUntil
                | Self::PickDnsPerson
                | Self::PickWebhookEvents
                | Self::ScimProvider
                | Self::ScimLeave(_)
                | Self::ScimCredentials(_)
                | Self::ScimGroup(_)
        )
    }
}

/// The stacks and the selected tab.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Nav {
    pub tab: Tab,
    stacks: [Vec<Route>; 4],
    onboarding: Vec<Route>,
}

impl Default for Nav {
    fn default() -> Self {
        Self {
            tab: Tab::Network,
            stacks: [
                vec![Route::Network],
                vec![Route::Dns],
                vec![Route::Admin],
                vec![Route::Settings],
            ],
            onboarding: vec![Route::Welcome],
        }
    }
}

impl Nav {
    /// Top of the current tab's stack.
    #[must_use]
    pub fn current(&self) -> &Route {
        self.stacks[self.tab.index()]
            .last()
            .unwrap_or(&Route::Network)
    }

    #[must_use]
    pub fn onboarding(&self) -> &Route {
        self.onboarding.last().unwrap_or(&Route::Welcome)
    }

    #[must_use]
    pub const fn depth(&self) -> usize {
        self.stacks[self.tab.index()].len()
    }

    pub fn push(&mut self, route: Route) {
        self.stacks[self.tab.index()].push(route);
    }

    pub fn push_onboarding(&mut self, route: Route) {
        self.onboarding.push(route);
    }

    /// Goes back one screen; returns false at a root.
    pub fn back(&mut self) -> bool {
        let stack = &mut self.stacks[self.tab.index()];
        if stack.len() > 1 {
            stack.pop();
            true
        } else {
            false
        }
    }

    pub fn back_onboarding(&mut self) -> bool {
        if self.onboarding.len() > 1 {
            self.onboarding.pop();
            true
        } else {
            false
        }
    }

    /// Pops until `keep` matches the top, or the root.
    pub fn back_to(&mut self, keep: impl Fn(&Route) -> bool) {
        let stack = &mut self.stacks[self.tab.index()];
        while stack.len() > 1 && !stack.last().is_some_and(&keep) {
            stack.pop();
        }
    }

    /// Selects a tab; selecting the current one returns to its root.
    pub fn select(&mut self, tab: Tab) {
        if self.tab == tab {
            self.stacks[tab.index()].truncate(1);
        }
        self.tab = tab;
    }

    /// Opens `route` on `tab` from its root (deep links, notifications).
    pub fn open(&mut self, tab: Tab, route: Route) {
        self.tab = tab;
        let stack = &mut self.stacks[tab.index()];
        stack.truncate(1);
        if *stack.first().unwrap_or(&Route::Network) != route {
            stack.push(route);
        }
    }

    pub fn reset_onboarding(&mut self) {
        self.onboarding.truncate(1);
    }
}

/// The navigation state provided at the root.
#[must_use]
pub fn use_nav() -> State<Nav> {
    use_consume::<State<Nav>>()
}
