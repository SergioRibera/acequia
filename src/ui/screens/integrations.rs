//! Admin, Integraciones (design/integrations.md, page 10): the hub, API
//! tokens and webhooks.
//!
//! Owners manage both; people admins create tokens of their own role when
//! owners allow it; network admins and auditors read everything and
//! change nothing. Secrets are shown once and copied as sensitive.

mod scim;
mod tokens;
mod webhooks;

pub use scim::*;
pub use tokens::*;
pub use webhooks::*;

use acequia_i18n::t;
use freya::prelude::*;

use super::{loaded, page};
use crate::backend::{
    AdminRoles, EventType, Feature, IntegrationsSummary, OrgSettings, Role, Scope, Secret, TokenId,
    TokenLifetime, WebhookContent, WebhookId,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Banner, Btn, DetailRow, NavRow, SecretField, SecretShow, Snack, StackHeader, Tone, Trailing,
    caps, hint, rows, stack_bar,
};
use crate::ui::nav::{Route, Tab};
use crate::ui::shell::use_platform;
use crate::ui::store::{Store, detach, use_backend, use_load, use_store};
use crate::ui::theme::use_look;

/// What the viewer's roles let them do with integrations (section 1).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is a permission of its own, any mix of roles is possible"
)]
pub struct Access {
    /// Owners manage tokens, webhooks and the setting.
    pub owner: bool,
    /// A people admin while owners let them create tokens (G05).
    pub people_creator: bool,
    /// Network admins and auditors read everything (G06).
    pub reader: bool,
    /// The directory shows, also to people admins without tokens (G03).
    pub directory: bool,
}

impl Access {
    #[must_use]
    pub const fn of(roles: Option<AdminRoles>, people_tokens: bool, directory: bool) -> Self {
        let Some(r) = roles else {
            return Self {
                owner: false,
                people_creator: false,
                reader: false,
                directory: false,
            };
        };
        Self {
            owner: r.owner,
            people_creator: !r.owner && r.people && people_tokens,
            reader: !r.owner && (r.network || r.auditor),
            directory,
        }
    }

    /// Whether the Integraciones row shows at all (G01).
    #[must_use]
    pub const fn sees(self) -> bool {
        self.owner || self.people_creator || self.reader || self.directory
    }

    #[must_use]
    pub const fn creates_tokens(self) -> bool {
        self.owner || self.people_creator
    }

    /// Tokens show to whoever creates or reads them.
    #[must_use]
    pub const fn sees_tokens(self) -> bool {
        self.owner || self.people_creator || self.reader
    }

    /// Webhooks are listed for owners and readers, never for people admins.
    #[must_use]
    pub const fn sees_webhooks(self) -> bool {
        self.owner || self.reader
    }

    /// Read-only roles see an explanation instead of missing buttons.
    #[must_use]
    pub const fn read_only(self) -> bool {
        !self.owner && !self.people_creator
    }
}

/// The viewer's access from the status and the organization's setting.
fn access(store: Store, people_tokens: bool) -> Access {
    Access::of(
        store.status.read().as_ref().and_then(|s| s.admin),
        people_tokens,
        false,
    )
}

/// What a secret screen names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecretOf {
    Token,
    Webhook(WebhookId),
}

/// A secret to show once, with what it belongs to (K06, W05).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Shown {
    pub of: SecretOf,
    pub name: String,
    pub secret: Secret,
    /// Label and value rows under the secret.
    pub details: Vec<(String, String)>,
}

/// A creation waiting for another owner (K12).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Waiting {
    pub webhook: bool,
    pub name: String,
}

/// The token being written (K03) and its pickers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TokenDraft {
    pub role: Option<Role>,
    pub scopes: Vec<Scope>,
    pub lifetime: TokenLifetime,
    pub acknowledged: bool,
}

impl Default for TokenDraft {
    fn default() -> Self {
        Self {
            role: None,
            scopes: Vec::new(),
            lifetime: TokenLifetime::Days90,
            acknowledged: false,
        }
    }
}

/// The webhook being written (W03) or changed, and its event picker.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WebhookDraft {
    /// The webhook being changed; `None` for a new one.
    pub editing: Option<WebhookId>,
    pub all: bool,
    pub events: Vec<EventType>,
    pub content: WebhookContent,
    pub enabled: bool,
}

impl Default for WebhookDraft {
    fn default() -> Self {
        Self {
            editing: None,
            all: false,
            events: Vec::new(),
            content: WebhookContent::Identifiers,
            enabled: true,
        }
    }
}

/// Drafts of the forms, kept while their pickers are on screen.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Drafts {
    pub token: State<TokenDraft>,
    pub token_name: State<String>,
    pub token_networks: State<String>,
    pub webhook: State<WebhookDraft>,
    pub webhook_name: State<String>,
    pub webhook_url: State<String>,
}

impl Drafts {
    #[must_use]
    pub fn create() -> Self {
        Self {
            token: State::create(TokenDraft::default()),
            token_name: State::create(String::new()),
            token_networks: State::create(String::new()),
            webhook: State::create(WebhookDraft::default()),
            webhook_name: State::create(String::new()),
            webhook_url: State::create(String::new()),
        }
    }

    /// Starts a new token form.
    pub fn new_token(self, draft: TokenDraft, name: String, networks: String) {
        let (mut token, mut token_name, mut token_networks) =
            (self.token, self.token_name, self.token_networks);
        token.set(draft);
        token_name.set(name);
        token_networks.set(networks);
    }

    /// Starts the webhook form, empty or with a webhook's values.
    pub fn webhook_form(self, draft: WebhookDraft, name: String, url: String) {
        let (mut webhook, mut webhook_name, mut webhook_url) =
            (self.webhook, self.webhook_name, self.webhook_url);
        webhook.set(draft);
        webhook_name.set(name);
        webhook_url.set(url);
    }
}

/// Opens an `acequia://integrations/...` link (notifications).
pub fn open_link(store: Store, path: &str) {
    let mut parts = path.split('/').filter(|p| !p.is_empty());
    let route = match (parts.next(), parts.next(), parts.next()) {
        (Some("tokens"), Some(id), _) => id.parse().ok().map(|id| Route::Token(TokenId(id))),
        (Some("tokens"), None, _) => Some(Route::Tokens),
        (Some("webhooks"), Some(id), Some("deliveries")) => {
            id.parse().ok().map(|id| Route::Deliveries(WebhookId(id)))
        }
        (Some("webhooks"), Some(id), _) => id.parse().ok().map(|id| Route::Webhook(WebhookId(id))),
        (Some("webhooks"), None, _) => Some(Route::Webhooks),
        (Some("scim"), _, _) => Some(Route::Scim),
        _ => None,
    };
    let mut nav = store.nav;
    nav.write().open(Tab::Admin, Route::Integrations);
    if let Some(route) = route {
        nav.write().push(route);
    }
}

/// "1 con fallos" or the number of active integrations (G01).
#[must_use]
pub fn row_value(summary: &IntegrationsSummary, access: Access) -> String {
    let failing = summary.webhooks_failing.len();
    if failing > 0 && access.sees_webhooks() {
        return t!("integrations-failing", failing = failing);
    }
    let active = if access.people_creator {
        summary.tokens_mine
    } else {
        summary.tokens_active
            + if access.sees_webhooks() {
                summary.webhooks
            } else {
                0
            }
    };
    match active {
        0 => t!("integrations-none").to_owned(),
        1 => t!("integrations-1-active").to_owned(),
        n => t!("integrations-active", n = n),
    }
}

/// G02 Integraciones (owner), G05 (people admin with tokens), G06 (read
/// only).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IntegrationsScreen;

impl Component for IntegrationsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let summary = use_load(|b| b.integrations());
        let directory = use_load(|b| b.scim());
        let offers_directory = backend.offers(Feature::Scim);
        let settings = use_load(|b| b.org_settings());
        let busy = use_state(|| false);
        let base = settings.state.read().ready().copied();
        let body = loaded(
            &summary.state.read(),
            p,
            move || summary.reload(),
            |s| {
                let a = Access::of(
                    store.status.read().as_ref().and_then(|s| s.admin),
                    s.people_admins_create_tokens,
                    offers_directory,
                );
                let mut out = Vec::new();
                if a.sees_webhooks() && !s.webhooks_failing.is_empty() {
                    let names = crate::ui::kit::and_list(&s.webhooks_failing);
                    let n = s.webhooks_failing.len();
                    out.push(
                        Banner::new(
                            Tone::Warning,
                            if n == 1 {
                                t!("integrations-1-webhook-failing").to_owned()
                            } else {
                                t!("integrations-webhooks-failing", n = n)
                            },
                            t!("integrations-isn-t-getting-events-they-re", names = names),
                        )
                        .action(t!("integrations-see-webhooks"), move || {
                            store.go(Route::Webhooks);
                        })
                        .into_element(),
                    );
                }
                if a.people_creator {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("integrations-you-can-create-tokens"),
                            t!("integrations-only-of-your-role-people-admin"),
                        )
                        .into_element(),
                    );
                } else if a.reader {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("integrations-read-only"),
                            t!("integrations-you-see-tokens-with-their-activity"),
                        )
                        .into_element(),
                    );
                }
                let mut entries = Vec::new();
                if a.sees_tokens() {
                    entries.push(
                        NavRow::new(IconName::Key, t!("integrations-api-tokens"))
                            .value(if a.people_creator {
                                match s.tokens_mine {
                                    1 => t!("integrations-1-yours").to_owned(),
                                    n => t!("integrations-yours", n = n),
                                }
                            } else {
                                match s.tokens_active {
                                    1 => t!("integrations-1-active-2").to_owned(),
                                    n => t!("integrations-active-2", n = n),
                                }
                            })
                            .on_press(move || store.go(Route::Tokens))
                            .into_element(),
                    );
                }
                if a.sees_webhooks() {
                    entries.push(
                        NavRow::new(IconName::Webhook, t!("integrations-webhooks"))
                            .value(match s.webhooks_failing.len() {
                                0 => s.webhooks.to_string(),
                                n => t!("integrations-failing-2", n = n),
                            })
                            .on_press(move || store.go(Route::Webhooks))
                            .into_element(),
                    );
                }
                if a.directory {
                    let row = NavRow::new(IconName::Users, t!("scim-title"));
                    entries.push(
                        match directory.state.read().ready() {
                            Some(status) => row.value(directory_value(status)),
                            None => row,
                        }
                        .on_press(move || store.go(Route::Scim))
                        .into_element(),
                    );
                }
                out.push(rows(p, entries).into_element());
                if a.owner {
                    let on = s.people_admins_create_tokens;
                    let backend = backend.clone();
                    out.push(caps(t!("integrations-administrator-permissions"), p).into_element());
                    out.push(
                        rows(
                            p,
                            vec![
                                NavRow::new(
                                    IconName::Users,
                                    t!("integrations-people-admins-create-tokens"),
                                )
                                .trailing(Trailing::Toggle { on, locked: false })
                                .enabled(base.is_some() && !*busy.read())
                                .on_press(move || {
                                    let Some(base) = base else { return };
                                    set_people_tokens(store, &backend, base, !on, busy, true);
                                })
                                .into_element(),
                            ],
                        )
                        .into_element(),
                    );
                    out.push(
                        hint(t!("integrations-with-this-on-whoever-has-people"), p).into_element(),
                    );
                }
                out
            },
        );
        page(
            StackHeader::new(t!("integrations-integrations"), store.back_action()),
            body,
            None,
        )
    }
}

/// Changes "Admin de personas crea tokens" (G04), with an undo snackbar.
fn set_people_tokens(
    store: Store,
    backend: &crate::backend::BackendHandle,
    base: OrgSettings,
    on: bool,
    mut busy: State<bool>,
    undo: bool,
) {
    busy.set(true);
    let future = backend.set_org_settings(OrgSettings {
        people_admins_create_tokens: on,
        ..base
    });
    let backend = backend.clone();
    detach(async move {
        let result = future.await;
        busy.set(false);
        match result {
            Ok(saved) => {
                store.bump();
                let mut snack = Snack::success(
                    "people-tokens",
                    if on {
                        t!("integrations-people-admins-create-tokens")
                    } else {
                        t!("integrations-people-admins-no-longer-create-tokens")
                    },
                );
                if undo {
                    snack = snack.action(t!("integrations-undo"), move || {
                        set_people_tokens(store, &backend, saved, !on, busy, false);
                    });
                }
                store.snack(snack);
            }
            Err(e) => store.snack(Snack::error(
                "people-tokens",
                t!("integrations-couldn-t-change-it", e = e),
            )),
        }
    });
}

/// K06 / K07 / W05: the secret, shown once, copied as sensitive.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretScreen {
    pub shown: Shown,
}

impl Component for SecretScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let platform = use_platform();
        let backend = use_backend();
        let mut testing = use_state(|| false);
        let shown = &self.shown;
        let (title, what, copied) = match shown.of {
            SecretOf::Token => (
                t!("integrations-token-created"),
                t!("integrations-token"),
                t!("integrations-token-copied-it-s-cleared-in"),
            ),
            SecretOf::Webhook(_) => (
                t!("integrations-webhook-secret"),
                t!("integrations-signing-secret"),
                t!("integrations-secret-copied-it-s-cleared-in"),
            ),
        };
        let secret = shown.secret.clone();
        let copy = move || {
            platform.copy_secret(secret.expose());
            store.snack(Snack::success("secret", copied));
        };
        let mut details =
            vec![DetailRow::text(t!("integrations-name"), shown.name.clone()).into_element()];
        details.extend(
            shown
                .details
                .iter()
                .map(|(label, value)| DetailRow::text(label.clone(), value.clone()).into_element()),
        );
        let body = vec![
            Banner::new(
                Tone::Warning,
                t!("integrations-copy-it-now-it-s-shown"),
                t!("integrations-keep-in-secret-manager-of-system", what = what),
            )
            .into_element(),
            SecretField::new(SecretShow::Revealed(shown.secret.expose().to_owned()))
                .on_press(copy)
                .into_element(),
            rows(p, details).into_element(),
        ];
        let mut buttons = Vec::new();
        if let SecretOf::Webhook(id) = shown.of {
            buttons.push(
                Btn::new(t!("integrations-send-test"))
                    .secondary()
                    .fill()
                    .loading(*testing.read())
                    .on_press(move || {
                        testing.set(true);
                        let future = backend.test_webhook(id);
                        detach(async move {
                            let result = future.await;
                            testing.set(false);
                            store.snack(test_snack(result));
                        });
                    })
                    .into_element(),
            );
        }
        let webhook = matches!(shown.of, SecretOf::Webhook(_));
        buttons.push(
            Btn::new(t!("integrations-i-saved-it"))
                .fill()
                .on_press(move || {
                    let mut nav = store.nav;
                    nav.write().back_to(|r| {
                        if webhook {
                            matches!(r, Route::Webhooks | Route::Webhook(_))
                        } else {
                            matches!(r, Route::Tokens | Route::Token(_))
                        }
                    });
                    store.bump();
                })
                .into_element(),
        );
        page(
            StackHeader::new(title, store.back_action()),
            body,
            Some(stack_bar(buttons, p).into_element()),
        )
    }
}

/// The snackbar of a webhook test (W09), or why it failed (W10).
fn test_snack(result: Result<crate::backend::Delivery, crate::backend::BackendError>) -> Snack {
    match result {
        Ok(d) if d.status.is_some_and(|s| (200..300).contains(&s)) => Snack::success(
            "webhook-test",
            t!(
                "integrations-test-delivered-in-ms",
                status = d.status.unwrap_or_default(),
                duration_ms = d.duration_ms.unwrap_or_default()
            ),
        ),
        Ok(d) => Snack::error(
            "webhook-test",
            match (d.status, d.error) {
                (Some(status), _) => t!("integrations-test-failed-it-answered", status = status),
                (None, Some(error)) => t!(
                    "integrations-test-failed",
                    value = crate::backend::delivery_error_text(error).to_lowercase()
                ),
                (None, None) => t!("integrations-test-failed-2").to_owned(),
            },
        ),
        Err(e) => Snack::error("webhook-test", t!("integrations-couldn-t-test-it", e = e)),
    }
}

/// K12: a token or webhook waiting for another owner's approval.
#[derive(Clone, PartialEq, Eq)]
pub struct WaitingScreen {
    pub waiting: Waiting,
}

impl Component for WaitingScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let w = &self.waiting;
        let (title, body) = if w.webhook {
            (
                t!("integrations-waiting-for-another-owner-s-approval"),
                t!(
                    "integrations-is-created-when-another-owner-approves",
                    w = w.name
                ),
            )
        } else {
            (
                t!("integrations-waiting-for-another-owner-s-approval"),
                t!(
                    "integrations-token-is-created-when-another-owner",
                    w = w.name
                ),
            )
        };
        let webhook = w.webhook;
        let body = vec![
            Banner::new(Tone::Info, title, body).into_element(),
            hint(t!("integrations-we-ll-let-you-know-when"), p).into_element(),
        ];
        page(
            StackHeader::new(
                if webhook {
                    t!("integrations-webhook-awaiting-approval")
                } else {
                    t!("integrations-token-awaiting-approval")
                },
                store.back_action(),
            ),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("integrations-see-requests"))
                            .secondary()
                            .fill()
                            .on_press(move || store.go(Route::Requests))
                            .into_element(),
                        Btn::new(if webhook {
                            t!("integrations-back-to-webhooks")
                        } else {
                            t!("integrations-back-to-tokens")
                        })
                        .fill()
                        .on_press(move || {
                            let mut nav = store.nav;
                            nav.write().back_to(|r| {
                                matches!(r, Route::Tokens | Route::Webhooks | Route::Integrations)
                            });
                            store.bump();
                        })
                        .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// The days of a span of seconds, rounded up ("Vence en 6 días").
#[must_use]
pub(crate) const fn days_left(seconds: i64) -> i64 {
    (seconds + 86_399).div_euclid(86_400)
}

/// "en 6 días", "mañana", "hoy".
#[must_use]
pub(crate) fn in_days(days: i64) -> String {
    match days {
        ..=0 => t!("integrations-today").to_owned(),
        1 => t!("integrations-tomorrow").to_owned(),
        n => t!("integrations-in-days", n = n),
    }
}
