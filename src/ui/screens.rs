//! Screens, one module per tab or flow.

pub mod admin;
pub mod analytics;
pub mod asks;
pub mod background;
pub mod checks;
pub mod disclosure;
pub mod dns;
pub mod dns_lists;
pub mod dns_rules;
pub mod ended;
pub mod first_steps;
pub mod integrations;
pub mod invites;
pub mod join;
pub mod membership;
pub mod network;
pub mod networks;
pub mod onboarding;
pub mod reauth;
pub mod rules;
pub mod settings;
pub mod updates;

use acequia_i18n::t;
use freya::prelude::*;

use crate::backend::{
    BackendError, Connection, DeviceId, Enrollment, Networks, RequestId, SessionEnd, Status,
};
use crate::ui::kit::{Action, Art, Btn, StateScreen, loading};
use crate::ui::nav::{Route, Tab};
use crate::ui::store::{Load, PageGate, Pager, Store, use_backend, use_store};
use crate::ui::theme::{Palette, use_look};

/// A route's screen with its [`PageGate`]: [`page`] keeps the body
/// invisible until the loads it started while mounting have answered.
#[derive(Clone, PartialEq, Eq)]
pub struct ScreenHost {
    pub route: Route,
}

impl Component for ScreenHost {
    fn render(&self) -> impl IntoElement {
        PageGate::provide();
        screen(&self.route)
    }
}

/// The component of a route.
#[must_use]
pub fn screen(route: &Route) -> Element {
    match route.clone() {
        Route::Network => network::NetworkScreen.into_element(),
        Route::Peer(id) => network::PeerScreen { id }.into_element(),
        Route::ExitNode => network::ExitNodeScreen.into_element(),
        Route::PostureBlocked(id) => network::PostureBlockedScreen { id }.into_element(),
        Route::Dns => dns::DnsScreen.into_element(),
        Route::DnsHistory => dns::DnsHistoryScreen.into_element(),
        Route::Settings => settings::SettingsScreen.into_element(),
        Route::Account => settings::AccountScreen.into_element(),
        Route::MyAsks => asks::MyAsksScreen.into_element(),
        Route::DeviceChecks => checks::DeviceChecksScreen.into_element(),
        Route::Asks => asks::AsksScreen.into_element(),
        Route::Ask(ask) => asks::AskScreen { ask: *ask }.into_element(),
        Route::MyDevices => settings::MyDevicesScreen.into_element(),
        Route::Networks => networks::NetworksScreen.into_element(),
        Route::NetworkDetail(id) => networks::DetailScreen { id }.into_element(),
        Route::RenameNetwork(id) => networks::RenameScreen { id }.into_element(),
        Route::AddNetwork => networks::AddScreen.into_element(),
        Route::NetworkPending(id) => networks::PendingScreen { id }.into_element(),
        Route::SignInAgain => reauth::SignInAgainScreen.into_element(),
        Route::ReauthSettings => reauth::ReauthSettingsScreen.into_element(),
        Route::NetworkLogin(id) => networks::LoginScreen { id }.into_element(),
        Route::NetworkRevoked(id) => networks::RevokedScreen { id }.into_element(),
        Route::NetworkLimit => networks::LimitScreen.into_element(),
        Route::Diagnostics => settings::DiagnosticsScreen.into_element(),
        Route::Updates => updates::UpdatesScreen.into_element(),
        Route::ShareDiagnostics => settings::ShareDiagnosticsScreen.into_element(),
        Route::BackgroundRun => background::BackgroundRunScreen.into_element(),
        Route::Welcome
        | Route::JoinAddress
        | Route::ChooseAccess(_)
        | Route::InviteCode
        | Route::VpnPermission(_) => onboarding::step(route).into_element(),
        Route::Admin => admin::AdminHome.into_element(),
        Route::Approvals => admin::ApprovalsScreen.into_element(),
        Route::Invites => invites::InvitesScreen.into_element(),
        Route::NewInvite => invites::NewInviteScreen.into_element(),
        Route::PickInviteTarget => invites::PickTargetScreen.into_element(),
        Route::PickInviteGroups => invites::PickGroupsScreen.into_element(),
        Route::PickInviteExpiry => invites::PickExpiryScreen.into_element(),
        Route::InviteCreated(invite) => invites::InviteCreatedScreen { invite }.into_element(),
        Route::Users => admin::UsersScreen.into_element(),
        Route::User(id) => admin::UserScreen { id }.into_element(),
        Route::Groups => admin::GroupsScreen.into_element(),
        Route::Group(id) => admin::GroupScreen { id }.into_element(),
        Route::GroupPeople(group) => membership::GroupPeopleScreen { group }.into_element(),
        Route::PersonGroups(user) => membership::PersonGroupsScreen { user }.into_element(),
        Route::PersonDevice { user, device } => {
            admin::PersonDeviceScreen { user, device }.into_element()
        }
        Route::OrgSettings => admin::OrgSettingsScreen.into_element(),
        Route::Integrations => integrations::IntegrationsScreen.into_element(),
        Route::Scim => integrations::ScimScreen.into_element(),
        Route::ScimProvider => integrations::ScimProviderScreen.into_element(),
        Route::ScimLeave(provider) => integrations::ScimLeaveScreen { provider }.into_element(),
        Route::ScimCredentials(credentials) => {
            integrations::ScimCredentialsScreen { credentials }.into_element()
        }
        Route::ScimGroups => integrations::ScimGroupsScreen.into_element(),
        Route::ScimGroup(group) => integrations::ScimGroupScreen { group: *group }.into_element(),
        Route::ScimEvents => integrations::ScimEventsScreen.into_element(),
        Route::ScimPeople => integrations::ScimPeopleScreen.into_element(),
        Route::Tokens => integrations::TokensScreen.into_element(),
        Route::Token(id) => integrations::TokenScreen { id }.into_element(),
        Route::NewToken => integrations::NewTokenScreen.into_element(),
        Route::PickTokenRole => integrations::PickRoleScreen.into_element(),
        Route::PickTokenScopes => integrations::PickScopesScreen.into_element(),
        Route::SecretShown(shown) => integrations::SecretScreen { shown }.into_element(),
        Route::Waiting(waiting) => integrations::WaitingScreen { waiting }.into_element(),
        Route::Webhooks => integrations::WebhooksScreen.into_element(),
        Route::Webhook(id) => integrations::WebhookScreen { id }.into_element(),
        Route::WebhookForm => integrations::WebhookFormScreen.into_element(),
        Route::PickWebhookEvents => integrations::PickEventsScreen.into_element(),
        Route::Deliveries(id) => integrations::DeliveriesScreen { id }.into_element(),
        Route::Delivery { webhook, id } => {
            integrations::DeliveryScreen { webhook, id }.into_element()
        }
        Route::Infrastructure => admin::InfrastructureScreen.into_element(),
        Route::Identity => admin::IdentityScreen.into_element(),
        Route::NewProvider => admin::NewProviderScreen.into_element(),
        Route::Federations => admin::FederationsScreen.into_element(),
        Route::NewFederation => admin::NewFederationScreen.into_element(),
        Route::Rules => rules::RulesScreen.into_element(),
        Route::RuleEditor => rules::EditorScreen.into_element(),
        Route::PickWho { except } => rules::PickTargetScreen {
            scope: rules::PickFor::Who { except },
        }
        .into_element(),
        Route::PickReaches => rules::PickTargetScreen {
            scope: rules::PickFor::Reaches,
        }
        .into_element(),
        Route::PickPorts => rules::PortsScreen.into_element(),
        Route::PickSchedule => rules::ScheduleScreen {
            of: rules::ScheduleOf::Access,
        }
        .into_element(),
        Route::PickDnsSchedule => rules::ScheduleScreen {
            of: rules::ScheduleOf::Dns,
        }
        .into_element(),
        Route::PickZone(of) => rules::ZoneScreen { of }.into_element(),
        Route::PickPosture => rules::PostureScreen.into_element(),
        Route::Review => rules::ReviewScreen.into_element(),
        Route::Requests => rules::RequestsScreen.into_element(),
        Route::Request(id) => rules::RequestScreen { id }.into_element(),
        Route::CheckAccess { from, to } => rules::CheckAccessScreen { from, to }.into_element(),
        Route::History => rules::HistoryScreen.into_element(),
        Route::Version(v) => rules::VersionScreen { version: v }.into_element(),
        Route::Roles => rules::RolesScreen.into_element(),
        Route::Role(role) => rules::RoleScreen { role }.into_element(),
        Route::ExitNodes => rules::ExitNodesScreen.into_element(),
        Route::Shares => rules::SharesScreen.into_element(),
        Route::DnsAdmin => dns_rules::DnsAdminScreen.into_element(),
        Route::DnsRule => dns_rules::DnsRuleScreen.into_element(),
        Route::PickDnsWho { except } => rules::PickTargetScreen {
            scope: rules::PickFor::Dns { except },
        }
        .into_element(),
        Route::DnsFilterLock => dns_rules::DnsFilterLockScreen.into_element(),
        Route::PickDnsLockWho { except } => rules::PickTargetScreen {
            scope: rules::PickFor::DnsLock { except },
        }
        .into_element(),
        Route::PickDnsPerson => rules::PickTargetScreen {
            scope: rules::PickFor::DnsPerson,
        }
        .into_element(),
        Route::PickDnsLists => dns_rules::DnsRuleListsScreen.into_element(),
        Route::PickDnsNames => dns_rules::DnsRuleNamesScreen.into_element(),
        Route::PickDnsUntil => dns_rules::DnsRuleUntilScreen.into_element(),
        Route::DnsExplain => dns_rules::DnsExplainScreen.into_element(),
        Route::DnsLists => dns_lists::DnsListsScreen.into_element(),
        Route::AddDnsList => dns_lists::AddDnsListScreen.into_element(),
        Route::DnsList(id) => dns_lists::DnsListScreen { id }.into_element(),
        Route::DnsListForm(start) => dns_lists::DnsListFormScreen { start }.into_element(),
        Route::Analytics => analytics::AnalyticsScreen.into_element(),
        Route::AnalyticsDns => analytics::AnalyticsDnsScreen.into_element(),
        Route::AnalyticsDomains => analytics::AnalyticsDomainsScreen.into_element(),
        Route::AnalyticsFilters => analytics::AnalyticsFiltersScreen.into_element(),
        Route::AnalyticsSettings => analytics::AnalyticsSettingsScreen.into_element(),
        Route::AnalyticsExport => analytics::AnalyticsExportScreen.into_element(),
        Route::AnalyticsSent => analytics::AnalyticsSentScreen.into_element(),
        Route::AnalyticsPrivacy => analytics::AnalyticsPrivacyScreen.into_element(),
        Route::AnalyticsConnectivity => analytics::AnalyticsConnectivityScreen.into_element(),
        Route::AnalyticsTraffic => analytics::AnalyticsTrafficScreen.into_element(),
        Route::AnalyticsRules => analytics::AnalyticsRulesScreen.into_element(),
        Route::AnalyticsAlerts => analytics::AnalyticsAlertsScreen.into_element(),
        Route::AnalyticsAlert { id } => analytics::AnalyticsAlertScreen { id }.into_element(),
        Route::AnalyticsCollect => analytics::AnalyticsCollectScreen.into_element(),
        Route::AnalyticsExits => analytics::AnalyticsExitsScreen.into_element(),
        Route::AnalyticsPosture => analytics::AnalyticsPostureScreen.into_element(),
        Route::AnalyticsEnrollment => analytics::AnalyticsEnrollmentScreen.into_element(),
        Route::AnalyticsAdministration => analytics::AnalyticsAdministrationScreen.into_element(),
        Route::AnalyticsIntegrations => analytics::AnalyticsIntegrationsScreen.into_element(),
        Route::DevicePosture(id) => rules::DevicePostureScreen { id }.into_element(),
        Route::AdvancedRule(id) => rules::AdvancedRuleScreen { id }.into_element(),
    }
}

/// Opens an `acequia://` link from a notification, a snackbar or the OS.
/// Invite links (either spelling) open the join flow, which reads them
/// without contacting anyone and asks before joining.
pub fn open_link(store: Store, link: &str) {
    if let Some(invite) = crate::backend::IncomingInvite::from_uri(link.to_owned(), None) {
        join::open(store, invite.link);
        return;
    }
    // A damaged or newer invite link still opens the flow, which says
    // what is wrong with it (E07, E08) instead of ignoring the tap.
    let lower = link.trim().to_ascii_lowercase();
    if lower.starts_with("acequia://join")
        || (lower.starts_with("https://") && lower.contains("#v="))
    {
        join::open(store, link.trim().to_owned());
        return;
    }
    let path = link.trim_start_matches("acequia://");
    if let Some(rest) = path.strip_prefix("analytics") {
        analytics::open_link(store, rest.trim_start_matches('/'));
        return;
    }
    if let Some(rest) = path.strip_prefix("integrations") {
        integrations::open_link(store, rest.trim_start_matches('/'));
        return;
    }
    let mut parts = path.split('/');
    match (parts.next(), parts.next()) {
        (Some("requests"), Some(id)) => {
            if let Ok(id) = id.parse() {
                store.open(Tab::Admin, Route::Request(RequestId(id)));
            }
        }
        (Some("requests"), None) => store.open(Tab::Admin, Route::Requests),
        (Some("asks"), Some(_)) => store.open(Tab::Settings, Route::MyAsks),
        (Some("asks"), None) => store.open(Tab::Admin, Route::Asks),
        (Some("posture"), Some(id)) => {
            if let Ok(id) = id.parse() {
                store.open(Tab::Network, Route::PostureBlocked(DeviceId(id)));
            }
        }
        (Some("exit-nodes"), _) => store.open(Tab::Admin, Route::ExitNodes),
        (Some("approvals"), _) => store.open(Tab::Admin, Route::Approvals),
        (Some("rules"), _) => store.open(Tab::Admin, Route::Rules),
        (Some("exit-node"), _) => store.open(Tab::Network, Route::ExitNode),
        (Some("settings"), _) => store.open(Tab::Settings, Route::Settings),
        (Some("network"), Some(id)) => store.open(
            Tab::Settings,
            Route::NetworkDetail(crate::backend::NetworkId(id.to_owned())),
        ),
        (Some("updates"), _) => store.open(Tab::Settings, Route::Updates),
        (Some("sign-in-again"), _) => store.open(Tab::Settings, Route::SignInAgain),
        (Some("networks"), _) => store.open(Tab::Settings, Route::Networks),
        (Some("dns"), Some("ask")) => {
            store.open(Tab::Dns, Route::Dns);
            if let Some(name) = parts.next().filter(|name| dns::is_name(name)) {
                let mut unblock = store.unblock;
                unblock.set(Some(name.to_owned()));
            }
        }
        (Some("dns"), _) => store.open(Tab::Dns, Route::Dns),
        (Some("peer"), Some(id)) => {
            if let Ok(id) = id.parse() {
                store.open(Tab::Network, Route::Peer(DeviceId(id)));
            }
        }
        _ => store.open(Tab::Network, Route::Network),
    }
}

/// Header, scrolling body and an optional sticky action bar.
pub fn page(header: impl IntoElement, body: Vec<Element>, bar: Option<Element>) -> Rect {
    // Laid out from the first frame, drawn once the screen's first loads
    // answered (no gate outside a route's host: shown at once).
    let shown = try_consume_context::<PageGate>().is_none_or(PageGate::shown);
    let mut content = rect()
        .width(Size::fill())
        .padding((4., 16., 16., 16.))
        .spacing(12.)
        .opacity(if shown { 1. } else { 0. })
        .maybe(!shown, |r| r.a11y_builder(crate::ui::kit::hidden));
    for child in body {
        content = content.child(child);
    }
    rect()
        .expanded()
        .content(Content::flex())
        .child(header)
        .child(
            crate::ui::kit::KeyboardScroll::new()
                .height(Size::flex(1.))
                .show_scrollbar(false)
                .child(content),
        )
        .maybe_child(bar)
}

/// Body for a fetch: spinner, error with retry, or the content.
pub fn loaded<T: Clone>(
    state: &Load<T>,
    p: Palette,
    retry: impl Fn() + 'static,
    ready: impl FnOnce(&T) -> Vec<Element>,
) -> Vec<Element> {
    match state {
        Load::Loading => vec![loading(p).into_element()],
        Load::Failed(err) => vec![failure(err, retry)],
        Load::Ready(v) => ready(v),
    }
}

/// "Mostrar más" under a list with pages left to read.
#[must_use]
pub fn show_more<T: 'static>(pager: Pager<T>) -> Option<Element> {
    let more = pager.state.read().ready().is_some_and(|page| page.more);
    more.then(|| {
        Btn::new(t!("kit-show-more"))
            .secondary()
            .fill()
            .loading(*pager.busy.read())
            .on_press(move || pager.more())
            .into_element()
    })
}

/// The full-screen state of a fetch that failed.
pub fn failure(err: &BackendError, retry: impl Fn() + 'static) -> Element {
    LoadFailure {
        error: err.clone(),
        retry: Action::new(retry),
    }
    .into_element()
}

/// Why a screen has nothing to show, decided from what the service
/// reports first and from the error only after: with the connection off
/// every fetch fails, and the cause to show is the connection.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Trouble {
    /// The connection is off (or coming up).
    ConnectionOff,
    /// Connected, but the coordinator does not answer.
    Reconnecting,
    /// The local service does not answer; `retry_in` when it says when it
    /// tries again.
    ServiceDown {
        retry_in: Option<u32>,
    },
    TimedOut,
    /// This version of the service does not offer it.
    Unavailable,
    /// No network is active on this device.
    NotJoined,
    /// The coordinator ended this device's session for good.
    Ended(SessionEnd),
    /// Anything else, with the error's own words.
    Failed(String),
}

impl Trouble {
    /// The cause of `err` given what the service reports and the saved
    /// networks. Phones have no separate service: a tunnel that does not
    /// run is a connection off.
    #[must_use]
    pub fn of(
        status: Option<&Status>,
        networks: Option<&Networks>,
        err: &BackendError,
        phone: bool,
    ) -> Self {
        let service_down = |retry_in| {
            if phone {
                Self::ConnectionOff
            } else {
                Self::ServiceDown { retry_in }
            }
        };
        if *err == BackendError::Unavailable {
            return Self::Unavailable;
        }
        if networks.is_some_and(|n| n.active.is_none() && !n.list.is_empty()) {
            return Self::NotJoined;
        }
        if let Some(status) = status {
            match status.enrollment {
                Enrollment::None => return Self::NotJoined,
                Enrollment::ServiceMissing => return service_down(None),
                Enrollment::Pending { .. } | Enrollment::Enrolled => {}
            }
            match status.connection {
                Connection::ServiceDown { retry_in } => {
                    return service_down((retry_in > 0).then_some(retry_in));
                }
                Connection::Disconnected | Connection::Connecting { .. } => {
                    return Self::ConnectionOff;
                }
                Connection::Degraded
                    if matches!(
                        err,
                        BackendError::CoordinatorUnreachable | BackendError::TimedOut
                    ) =>
                {
                    return Self::Reconnecting;
                }
                Connection::SessionEnded(end) => return Self::Ended(end),
                Connection::Connected | Connection::Degraded => {}
            }
        }
        match err {
            BackendError::ServiceDown => service_down(None),
            BackendError::CoordinatorUnreachable => Self::Reconnecting,
            BackendError::TimedOut => Self::TimedOut,
            other => Self::Failed(other.to_string()),
        }
    }
}

/// How far the device is from working; a failed fetch is tried again
/// when the device reaches a working connection.
fn reach(status: Option<&Status>) -> u8 {
    let Some(status) = status else { return 0 };
    if status.enrollment != Enrollment::Enrolled {
        return 0;
    }
    match status.connection {
        Connection::ServiceDown { .. } | Connection::SessionEnded(_) => 0,
        Connection::Disconnected => 1,
        Connection::Connecting { .. } => 2,
        Connection::Degraded => 3,
        Connection::Connected => 4,
    }
}

/// The lowest [`reach`] of a working connection.
const WORKING: u8 = 3;

/// How to start the desktop service on this system: a sentence and the
/// command, when there is one to type.
fn start_service_hint() -> (String, &'static str) {
    if cfg!(target_os = "windows") {
        (
            t!("state-service-run-as-admin").to_owned(),
            "sc start acequia-service",
        )
    } else if cfg!(target_os = "macos") {
        (t!("state-service-start-macos").to_owned(), "")
    } else {
        (
            t!("state-service-run-as-admin").to_owned(),
            "sudo systemctl start acequia-service",
        )
    }
}

/// A fetch that failed, explained as a [`StateScreen`].
#[derive(Clone, PartialEq)]
struct LoadFailure {
    error: BackendError,
    retry: Action,
}

impl Component for LoadFailure {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let store = use_store();
        let backend = use_backend();
        let status = store.status.read().clone();
        let networks = store.networks.read().clone();
        let trouble = Trouble::of(
            status.as_ref(),
            networks.as_ref(),
            &self.error,
            look.form.is_phone(),
        );
        // Coming back to a working connection loads again by itself.
        let mut was = use_state(|| reach(store.status.peek().as_ref()));
        let retry = self.retry.clone();
        use_side_effect(move || {
            let now = reach(store.status.read().as_ref());
            let before = *was.peek();
            if now != before {
                was.set(now);
                if now > before && now >= WORKING {
                    retry.call();
                }
            }
        });
        let retry = self.retry.clone();
        let again = move || retry.call();
        match trouble {
            Trouble::ConnectionOff => {
                let busy = *store.asked_up.read() == Some(true)
                    || status
                        .as_ref()
                        .is_some_and(|s| matches!(s.connection, Connection::Connecting { .. }));
                StateScreen::new(
                    Art::ConnectionOff,
                    t!("state-connection-off"),
                    t!("state-connection-off-body"),
                )
                .primary(
                    if busy {
                        t!("state-connecting")
                    } else {
                        t!("state-connect")
                    },
                    busy,
                    move || network::follow_toggle(store, &backend, true),
                )
            }
            Trouble::Reconnecting => StateScreen::new(
                Art::Reconnecting,
                t!("state-reconnecting"),
                t!("state-reconnecting-body"),
            )
            .primary(t!("state-try-now"), false, again)
            .secondary(t!("state-see-diagnostics"), move || {
                store.open(Tab::Settings, Route::Diagnostics);
            }),
            Trouble::ServiceDown { retry_in } => {
                let (lead, command) = start_service_hint();
                let screen = StateScreen::new(
                    Art::ServiceDown,
                    t!("state-service-down"),
                    t!("state-service-down-body"),
                )
                .primary(t!("state-retry"), false, again)
                .disclosure(
                    t!("state-how-to-start-it"),
                    t!("state-hide-how-to-start-it"),
                    Some(lead),
                    command,
                );
                match retry_in {
                    Some(seconds) => screen.note(t!("state-trying-again-in", seconds = seconds)),
                    None => screen,
                }
            }
            Trouble::TimedOut => StateScreen::new(
                Art::TimedOut,
                t!("state-timed-out"),
                t!("state-timed-out-body"),
            )
            .primary(t!("state-retry"), false, again),
            Trouble::Unavailable => StateScreen::new(
                Art::Unavailable,
                t!("state-unavailable"),
                t!("state-unavailable-body"),
            ),
            Trouble::NotJoined => {
                let saved = networks.as_ref().is_some_and(|n| !n.list.is_empty());
                let screen = StateScreen::new(
                    Art::NotJoined,
                    t!("state-not-joined"),
                    t!("state-not-joined-body"),
                );
                if saved {
                    screen.primary(t!("state-choose-network"), false, move || {
                        let mut open = store.switcher;
                        open.set(true);
                    })
                } else {
                    screen.primary(t!("state-join-network"), false, move || {
                        store.open(Tab::Settings, Route::AddNetwork);
                    })
                }
            }
            Trouble::Ended(end) => {
                let name = status
                    .as_ref()
                    .map(|status| ended::network(store, status))
                    .unwrap_or_default();
                let (label, act) = ended::action(store, end);
                StateScreen::new(Art::Failed, ended::title(end, &name), ended::body(end))
                    .primary(label, false, act)
            }
            Trouble::Failed(detail) => StateScreen::new(
                Art::Failed,
                t!("state-couldn-t-load"),
                t!("state-couldn-t-load-body"),
            )
            .primary(t!("state-retry"), false, again)
            .disclosure(t!("state-details"), t!("state-hide-details"), None, detail),
        }
    }
}

/// Two buttons side by side, each half the width.
#[must_use]
pub fn pair(left: Btn, right: Btn) -> Rect {
    rect()
        .horizontal()
        .content(Content::flex())
        .width(Size::fill())
        .spacing(8.)
        .child(rect().width(Size::flex(1.)).child(left.fill()))
        .child(rect().width(Size::flex(1.)).child(right.fill()))
}

/// Centred hero block of onboarding and full-screen states.
#[must_use]
pub fn hero(icon: Option<Element>, title: &str, body: &str, p: Palette) -> Rect {
    use crate::ui::kit::text;
    rect()
        .width(Size::fill())
        .spacing(12.)
        .cross_align(Alignment::center())
        .maybe_child(icon)
        .child(
            text(title.to_owned(), 20., 600, p.ink)
                .text_align(TextAlign::Center)
                .width(Size::fill()),
        )
        .child(
            text(body.to_owned(), 14., 400, p.ink_muted)
                .text_align(TextAlign::Center)
                .width(Size::fill()),
        )
}
