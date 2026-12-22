//! Screens, one module per tab or flow.

pub mod admin;
pub mod background;
pub mod dns;
pub mod integrations;
pub mod invites;
pub mod join;
pub mod network;
pub mod networks;
pub mod onboarding;
pub mod rules;
pub mod settings;

use acequia_i18n::t;
use freya::prelude::*;

use crate::backend::{BackendError, DeviceId, RequestId};
use crate::ui::kit::{Banner, Btn, Tone, loading};
use crate::ui::nav::{Route, Tab};
use crate::ui::store::{Load, Store};
use crate::ui::theme::Palette;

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
        Route::MyDevices => settings::MyDevicesScreen.into_element(),
        Route::Networks => networks::NetworksScreen.into_element(),
        Route::NetworkDetail(id) => networks::DetailScreen { id }.into_element(),
        Route::RenameNetwork(id) => networks::RenameScreen { id }.into_element(),
        Route::AddNetwork => networks::AddScreen.into_element(),
        Route::NetworkPending(id) => networks::PendingScreen { id }.into_element(),
        Route::NetworkLogin(id) => networks::LoginScreen { id }.into_element(),
        Route::NetworkRevoked(id) => networks::RevokedScreen { id }.into_element(),
        Route::NetworkLimit => networks::LimitScreen.into_element(),
        Route::Diagnostics => settings::DiagnosticsScreen.into_element(),
        Route::ShareDiagnostics => settings::ShareDiagnosticsScreen.into_element(),
        Route::BackgroundRun => background::BackgroundRunScreen.into_element(),
        Route::Welcome
        | Route::JoinAddress
        | Route::ChooseAccess(_)
        | Route::InviteCode
        | Route::VpnPermission => onboarding::step(route).into_element(),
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
        Route::PersonDevice { user, device } => {
            admin::PersonDeviceScreen { user, device }.into_element()
        }
        Route::OrgSettings => admin::OrgSettingsScreen.into_element(),
        Route::Integrations => integrations::IntegrationsScreen.into_element(),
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
        Route::PickSchedule => rules::ScheduleScreen.into_element(),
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
        Route::DnsAdmin => admin::DnsAdminScreen.into_element(),
        Route::DnsGroup(id) => rules::DnsGroupScreen { id }.into_element(),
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
        (Some("networks"), _) => store.open(Tab::Settings, Route::Networks),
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
    let mut content = rect()
        .width(Size::fill())
        .padding((4., 16., 16., 16.))
        .spacing(12.);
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

/// Error banner with a retry action.
pub fn failure(err: &BackendError, retry: impl Fn() + 'static) -> Element {
    let (title, body) = match err {
        BackendError::ServiceDown => (
            t!("app-acequia-s-service-isn-t-responding"),
            t!("app-app-can-t-talk-to-acequia").to_owned(),
        ),
        BackendError::CoordinatorUnreachable => (
            t!("app-no-connection-to-coordinator"),
            t!("app-shown-while-connected").to_owned(),
        ),
        BackendError::TimedOut => (
            t!("app-acequia-didn-t-answer-in-time"),
            t!("app-change-may-have-been-applied-check").to_owned(),
        ),
        BackendError::Unavailable => (
            t!("app-not-available-yet"),
            t!("app-this-version-of-service-doesn-t").to_owned(),
        ),
        other => (t!("app-couldn-t-load"), other.to_string()),
    };
    Banner::new(Tone::Danger, title, body)
        .action(t!("app-retry"), retry)
        .into_element()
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
