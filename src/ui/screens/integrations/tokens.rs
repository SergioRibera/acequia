//! API tokens: K01 to K22.

use acequia_i18n::t;
use freya::prelude::*;

use super::{Access, SecretOf, Shown, TokenDraft, Waiting, access, days_left, in_days};
use crate::backend::{
    BackendError, Created, Field, NewToken, PendingToken, Role, Scope, Token, TokenCall,
    TokenLifetime, TokenState, Tokens, role_scopes, scope_owner, scope_sentence,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, BadgeTone, Banner, Btn, CheckOption, ChipTone, ConfirmDialog, DetailRow, DetailValue,
    FieldMessage, FieldMode, ListLead, ListRow, Mark, PickKind, PickMode, PickerField, PickerRow,
    SecretField, SecretShow, Segmented, Snack, StackHeader, TextField, Tone, caps, hint, keyed,
    line, loading, mono, rows, stack_bar,
};
use crate::ui::nav::Route;
use crate::ui::screens::{loaded, page, show_more};
use crate::ui::store::{Load, Store, run, use_backend, use_load, use_pages, use_store};
use crate::ui::theme::use_look;

/// Seconds before expiry from which a token's row warns.
const EXPIRY_WARNING: i64 = 14 * 86_400;

/// The expiry options of K03, in the Segmented's order.
const LIFETIMES: [TokenLifetime; 4] = [
    TokenLifetime::Days30,
    TokenLifetime::Days90,
    TokenLifetime::Days365,
    TokenLifetime::Never,
];

fn lifetime_label(lifetime: TokenLifetime) -> &'static str {
    match lifetime {
        TokenLifetime::Days30 => t!("tokens-30-days"),
        TokenLifetime::Days90 => t!("tokens-90-days"),
        TokenLifetime::Days365 => t!("tokens-365-days"),
        TokenLifetime::Never => t!("tokens-never-expires"),
    }
}

fn permissions(n: usize) -> String {
    match n {
        1 => t!("tokens-1-permission").to_owned(),
        n => t!("tokens-permissions", n = n),
    }
}

/// The state chip of a token (section 3, "State is a chip with a word").
fn state_chip(t: &Token) -> Option<(String, ChipTone)> {
    match t.state {
        TokenState::Unclaimed if t.mine => Some((t!("tokens-to-view-once").into(), ChipTone::Info)),
        TokenState::Unclaimed => Some((t!("tokens-unclaimed").into(), ChipTone::Info)),
        TokenState::Expired => Some((t!("tokens-expired").into(), ChipTone::Danger)),
        TokenState::Revoked => Some((t!("tokens-revoked").into(), ChipTone::Danger)),
        TokenState::Active if t.never_expires() => {
            Some((t!("tokens-no-expiry").into(), ChipTone::Danger))
        }
        TokenState::Active => t.expires_in.filter(|s| *s < EXPIRY_WARNING).map(|s| {
            (
                t!("tokens-expires", value = in_days(days_left(s))),
                ChipTone::Warning,
            )
        }),
    }
}

/// When a token expires, as the detail reads it.
fn expiry_text(t: &Token) -> String {
    match (t.state, t.expires_in) {
        (_, _) if t.never_expires() => t!("tokens-no-expiry").to_owned(),
        (TokenState::Unclaimed, _) => t!(
            "tokens-after-viewing-it",
            value = lifetime_label(t.lifetime).to_lowercase()
        ),
        (_, Some(s)) if s < 0 => t!("tokens-expired-1-day-days-ago", value = (-s) / 86_400),
        (_, Some(s)) => {
            let text = in_days(days_left(s));
            let mut chars = text.chars();
            chars.next().map_or_else(String::new, |c| {
                c.to_uppercase().collect::<String>() + chars.as_str()
            })
        }
        (_, None) => String::new(),
    }
}

fn token_row(t: &Token, store: Store) -> Element {
    let id = t.id;
    let mut row = ListRow::new(
        ListLead::Icon {
            icon: IconName::Key,
            accent: t.state == TokenState::Active,
        },
        t.name.clone(),
    )
    .mono()
    .line(t!(
        "tokens-by",
        role = t.role.label(),
        value = permissions(t.scopes.len()),
        created_by = t.created_by
    ))
    .line(match &t.last_used {
        Some(used) => t!("tokens-used", ago = used.ago),
        None => t!("tokens-not-used-yet").to_owned(),
    })
    .on_press(move || store.go(Route::Token(id)));
    if let Some((label, tone)) = state_chip(t) {
        row = row.chip(label, tone);
    }
    keyed(("token", t.id.0), row)
}

fn pending_row(t: &PendingToken, store: Store) -> Element {
    let waiting = Waiting {
        webhook: false,
        name: t.name.clone(),
    };
    let request = t.request;
    let mine = t.mine;
    keyed(
        ("pending", t.request.0),
        ListRow::new(
            ListLead::Icon {
                icon: IconName::Clock,
                accent: false,
            },
            t.name.clone(),
        )
        .mono()
        .line(t!(
            "tokens-requested-by",
            role = t.role.label(),
            value = permissions(t.scopes),
            value2 = if mine {
                t!("tokens-you")
            } else {
                t.author.as_str()
            }
        ))
        .chip(t!("tokens-to-approve"), ChipTone::Warning)
        .on_press(move || {
            if mine {
                store.go(Route::Waiting(waiting.clone()));
            } else {
                store.go(Route::Request(request));
            }
        }),
    )
}

/// Starts the K03 form, empty or like `like` ("Crear uno igual", K10).
fn start_form(store: Store, access: Access, like: Option<&Token>) {
    let role = if access.people_creator {
        Some(Role::PeopleAdmin)
    } else {
        like.map(|t| t.role)
    };
    let draft = TokenDraft {
        role,
        scopes: like.map(|t| t.scopes.clone()).unwrap_or_default(),
        lifetime: like.map_or(TokenLifetime::Days90, |t| {
            if t.never_expires() {
                TokenLifetime::Days90
            } else {
                t.lifetime
            }
        }),
        acknowledged: false,
    };
    store.integrations.new_token(
        draft,
        like.map(|t| format!("{}-2", t.name)).unwrap_or_default(),
        like.map(|t| t.networks.join(", ")).unwrap_or_default(),
    );
    store.go(Route::NewToken);
}

/// K01 vacío, K02 lista, K18 with a token that never expires, K22 read
/// only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokensScreen;

impl Component for TokensScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let data = use_load(|b| {
            let summary = b.integrations();
            let tokens = b.tokens();
            Box::pin(async move { Ok((summary.await?, tokens.await?)) })
        });
        let past = use_pages(|b, shown: &[Token]| b.past_tokens(shown.last().map(|t| t.id)));
        let gone = past
            .state
            .read()
            .ready()
            .map(|page| page.items.clone())
            .unwrap_or_default();
        let people_tokens = data
            .state
            .read()
            .ready()
            .is_some_and(|(s, _)| s.people_admins_create_tokens);
        let a = access(store, people_tokens);
        let body = loaded(
            &data.state.read(),
            p,
            move || data.reload(),
            |(_, list): &(_, Tokens)| {
                let mut out = Vec::new();
                if a.read_only() {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("tokens-read-only"),
                            t!("tokens-you-see-tokens-and-their-calls"),
                        )
                        .into_element(),
                    );
                }
                if list.tokens.is_empty() && list.pending.is_empty() && gone.is_empty() {
                    let mut empty = crate::ui::kit::StateScreen::new(
                        crate::ui::kit::Art::Empty,
                        t!("tokens-no-tokens-yet"),
                        t!("tokens-token-lets-another-system-like-hr"),
                    );
                    if a.creates_tokens() {
                        empty = empty.primary(t!("tokens-new-token"), false, move || {
                            start_form(store, a, None);
                        });
                    }
                    out.push(empty.into_element());
                    return out;
                }
                let mut active: Vec<&Token> = list
                    .tokens
                    .iter()
                    .filter(|t| matches!(t.state, TokenState::Active | TokenState::Unclaimed))
                    .collect();
                // Tokens that never expire lead the list (K18).
                active.sort_by_key(|t| !t.never_expires());
                if !active.is_empty() {
                    out.push(caps(t!("tokens-active"), p).into_element());
                    out.push(
                        rows(p, active.iter().map(|t| token_row(t, store)).collect())
                            .into_element(),
                    );
                }
                if !list.pending.is_empty() {
                    out.push(caps(t!("tokens-to-approve"), p).into_element());
                    out.push(
                        rows(
                            p,
                            list.pending.iter().map(|t| pending_row(t, store)).collect(),
                        )
                        .into_element(),
                    );
                }
                if !gone.is_empty() {
                    out.push(caps(t!("tokens-expired-and-revoked"), p).into_element());
                    let gone = gone.iter().map(|t| token_row(t, store)).collect();
                    out.push(rows(p, gone).into_element());
                    out.extend(show_more(past));
                }
                out
            },
        );
        let mut header = StackHeader::new(t!("tokens-api-tokens"), store.back_action());
        if a.creates_tokens() {
            header = header.action(IconName::Plus, t!("tokens-new-token"), move || {
                start_form(store, a, None);
            });
        }
        page(header, body, None)
    }
}

/// K08 detalle y actividad; K10 vencido; K11 revocado; K15 aprobado, verlo
/// una vez; K19 sin vencimiento.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenScreen {
    pub id: crate::backend::TokenId,
}

impl Component for TokenScreen {
    #[expect(
        clippy::too_many_lines,
        reason = "one board with its five states, read top to bottom"
    )]
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.id;
        let data = use_load(move |b| {
            let summary = b.integrations();
            let token = b.token(id);
            Box::pin(async move { Ok((summary.await?, token.await?)) })
        });
        let activity =
            use_pages(move |b, shown: &[TokenCall]| b.token_activity(id, shown.last().cloned()));
        let mut confirm = use_state(|| false);
        let revoking = use_state(|| false);
        let claiming = use_state(|| false);
        let people_tokens = data
            .state
            .read()
            .ready()
            .is_some_and(|(s, _)| s.people_admins_create_tokens);
        let a = access(store, people_tokens);
        let name = data
            .state
            .read()
            .ready()
            .map(|(_, t)| t.name.clone())
            .unwrap_or_default();
        let body = loaded(
            &data.state.read(),
            p,
            move || data.reload(),
            |(_, t)| {
                let mut out = Vec::new();
                match t.state {
                    TokenState::Expired => out.push({
                        let like = t.clone();
                        let banner = Banner::new(
                            Tone::Danger,
                            t!("tokens-this-token-expired"),
                            t!("tokens-whoever-uses-it-gets-401-token"),
                        );
                        if a.creates_tokens() {
                            banner
                                .action(t!("tokens-create-identical-one"), move || {
                                    start_form(store, a, Some(&like));
                                })
                                .into_element()
                        } else {
                            banner.into_element()
                        }
                    }),
                    TokenState::Revoked => out.push(
                        Banner::new(
                            Tone::Danger,
                            t!("tokens-token-revoked"),
                            t!(
                                "tokens-revoked-by-whoever-uses-it-gets",
                                value = t
                                    .revoked_by
                                    .clone()
                                    .unwrap_or_else(|| t!("tokens-operator").into()),
                                value2 = t.revoked.map(|a| a.to_string()).unwrap_or_default(),
                                value3 = if t.reason.is_empty() {
                                    String::new()
                                } else {
                                    format!(": {}", t.reason)
                                }
                            ),
                        )
                        .into_element(),
                    ),
                    TokenState::Unclaimed if t.mine => {
                        let left = t.claim_left.map_or(24, |s| (s / 3_600).max(1));
                        out.push(
                            Banner::new(
                                Tone::Success,
                                t!(
                                    "tokens-approved-token",
                                    value = t
                                        .approved_by
                                        .clone()
                                        .unwrap_or_else(|| t!("tokens-another-owner").into())
                                ),
                                t!("tokens-you-can-view-it-once-in", left = left),
                            )
                            .into_element(),
                        );
                        let backend = backend.clone();
                        let token = t.clone();
                        out.push(
                            SecretField::new(SecretShow::Reveal(
                                crate::backend::TOKEN_PREFIX.to_owned(),
                            ))
                            .busy(*claiming.read())
                            .on_press(move || {
                                let token = token.clone();
                                run(claiming, backend.claim_token(token.id), move |r| match r {
                                    Ok(secret) => {
                                        store.bump();
                                        store.go(Route::SecretShown(Shown {
                                            of: SecretOf::Token,
                                            name: token.name.clone(),
                                            secret,
                                            details: token_details(&token),
                                        }));
                                    }
                                    Err(e) => store.snack(Snack::error(
                                        "token",
                                        t!("tokens-couldn-t-show-it", e = e),
                                    )),
                                });
                            })
                            .into_element(),
                        );
                    }
                    TokenState::Unclaimed => out.push(
                        Banner::new(
                            Tone::Info,
                            t!("tokens-approved-unclaimed"),
                            t!("tokens-only-can-view-it-once-in", created_by = t.created_by),
                        )
                        .into_element(),
                    ),
                    TokenState::Active if t.never_expires() => out.push(
                        Banner::new(
                            Tone::Danger,
                            t!("tokens-this-token-doesn-t-expire"),
                            t!("tokens-if-it-leaks-it-works-until"),
                        )
                        .into_element(),
                    ),
                    TokenState::Active => {}
                }
                if a.read_only() {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("tokens-read-only"),
                            t!("tokens-owner-revokes-it"),
                        )
                        .into_element(),
                    );
                }
                let (state_label, state_tone) = match t.state {
                    TokenState::Active => (t!("tokens-active-2"), BadgeTone::Success),
                    TokenState::Unclaimed => (t!("tokens-unclaimed"), BadgeTone::Neutral),
                    TokenState::Expired => (t!("tokens-expired"), BadgeTone::Danger),
                    TokenState::Revoked => (t!("tokens-revoked"), BadgeTone::Danger),
                };
                let expiry = if t.never_expires() {
                    DetailValue::Badge {
                        label: t!("tokens-no-expiry").into(),
                        icon: None,
                        tone: BadgeTone::Danger,
                    }
                } else {
                    DetailValue::Text(expiry_text(t))
                };
                let mut details = vec![
                    DetailRow::new(
                        t!("tokens-state"),
                        DetailValue::Badge {
                            label: state_label.into(),
                            icon: (t.state == TokenState::Active).then_some(IconName::Check),
                            tone: state_tone,
                        },
                    )
                    .into_element(),
                    DetailRow::text(t!("tokens-role"), t.role.label()).into_element(),
                    DetailRow::text(t!("tokens-created-by"), t.created_by.clone()).into_element(),
                ];
                if let Some(by) = &t.approved_by {
                    details
                        .push(DetailRow::text(t!("tokens-approved-by"), by.clone()).into_element());
                }
                details.push(DetailRow::new(t!("tokens-expires-2"), expiry).into_element());
                details.push(
                    DetailRow::text(
                        t!("tokens-allowed-ips"),
                        if t.networks.is_empty() {
                            t!("tokens-any").to_owned()
                        } else {
                            t.networks.join(", ")
                        },
                    )
                    .into_element(),
                );
                details.push(
                    DetailRow::text(
                        t!("tokens-last-used"),
                        t.last_used.as_ref().map_or_else(
                            || t!("tokens-not-used-yet").to_owned(),
                            |u| t!("tokens-from", ago = u.ago, from = u.from),
                        ),
                    )
                    .into_element(),
                );
                out.push(rows(p, details).into_element());
                out.push(
                    caps(&t!("tokens-permissions-2", count = t.scopes.len()), p).into_element(),
                );
                out.push(
                    rows(
                        p,
                        t.scopes
                            .iter()
                            .map(|s| {
                                rect()
                                    .width(Size::fill())
                                    .padding((10., 12.))
                                    .spacing(2.)
                                    .child(mono(s.as_str(), 13., p.ink).font_weight(500))
                                    .child(line(scope_sentence(*s), 12., 400, p.ink_subtle))
                                    .into_element()
                            })
                            .collect(),
                    )
                    .into_element(),
                );
                out.push(caps(t!("tokens-recent-activity"), p).into_element());
                let calls = activity.state.read();
                let calls = match &*calls {
                    Load::Loading => {
                        out.push(loading(p).into_element());
                        return out;
                    }
                    Load::Failed(error) => {
                        out.push(hint(error.to_string(), p).into_element());
                        return out;
                    }
                    Load::Ready(page) => &page.items,
                };
                if calls.is_empty() {
                    out.push(hint(t!("tokens-no-calls-with-this-token-yet"), p).into_element());
                } else {
                    if t.state == TokenState::Revoked
                        && let Some(after) = t.revoked
                    {
                        let still = calls.iter().filter(|c| c.at < after).count();
                        if still > 0 {
                            out.push(
                                hint(
                                    t!(
                                        "tokens-calls-arrived-after-revoking-it-system",
                                        still = still
                                    ),
                                    p,
                                )
                                .into_element(),
                            );
                        }
                    }
                    out.push(
                        rows(
                            p,
                            calls
                                .iter()
                                .enumerate()
                                .map(|(i, c)| {
                                    keyed(
                                        i,
                                        ListRow::new(
                                            ListLead::Status(Some(c.status)),
                                            c.route.clone(),
                                        )
                                        .mono()
                                        .line(t!(
                                            "tokens-from-2",
                                            method = c.method,
                                            at = c.at,
                                            from = c.from
                                        ))
                                        .line(c.error.clone().unwrap_or_default()),
                                    )
                                })
                                .collect(),
                        )
                        .into_element(),
                    );
                    out.extend(show_more(activity));
                }
                out
            },
        );
        // "Revocar token" is always on the detail of a live token (K19).
        let can_revoke = data.state.read().ready().is_some_and(|(_, t)| {
            matches!(t.state, TokenState::Active | TokenState::Unclaimed)
                && (a.owner || (a.people_creator && t.mine))
        });
        let bar = can_revoke.then(|| {
            stack_bar(
                vec![
                    Btn::new(t!("tokens-revoke-token"))
                        .danger()
                        .fill()
                        .on_press(move || confirm.set(true))
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        page(
            StackHeader::new(
                if name.is_empty() {
                    t!("tokens-api-token").to_owned()
                } else {
                    name.clone()
                },
                store.back_action(),
            ),
            body,
            bar,
        )
        .maybe(*confirm.read(), |r| {
            let backend = backend.clone();
            let name = name.clone();
            r.child(ConfirmDialog {
                title: t!("tokens-revoke", name = name),
                body: t!("tokens-from-now-on-every-call-with").into(),
                confirm: t!("tokens-revoke-2").into(),
                danger: true,
                busy: *revoking.read(),
                on_confirm: Action::new(move || {
                    let name = name.clone();
                    run(
                        revoking,
                        backend.revoke_token(id, String::new()),
                        move |r| {
                            confirm.set(false);
                            match r {
                                Ok(()) => {
                                    store.bump();
                                    store.snack(Snack::success(
                                        "token",
                                        t!("tokens-revoked-2", name = name),
                                    ));
                                }
                                Err(e) => store.snack(Snack::error(
                                    "token",
                                    t!("tokens-couldn-t-revoke-it", e = e),
                                )),
                            }
                        },
                    );
                }),
                on_cancel: Action::new(move || confirm.set(false)),
            })
        })
    }
}

/// Rows under a token's secret (K06).
fn token_details(t: &Token) -> Vec<(String, String)> {
    vec![
        (t!("tokens-role").into(), t.role.label().into()),
        (
            t!("tokens-permissions-3").into(),
            permissions(t.scopes.len()),
        ),
        (
            t!("tokens-expires-2").into(),
            if t.never_expires() {
                t!("tokens-never").into()
            } else {
                t!(
                    "tokens-after-creating-it",
                    value = lifetime_label(t.lifetime).to_lowercase()
                )
            },
        ),
    ]
}

/// K03 Nuevo token, K14 errores, K16 / K17 nunca vence, K20 Admin de
/// personas.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewTokenScreen;

impl Component for NewTokenScreen {
    #[expect(
        clippy::too_many_lines,
        reason = "one form: name, role, scopes, expiry, networks"
    )]
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let drafts = store.integrations;
        let mut draft = drafts.token;
        let d = draft.read().clone();
        let busy = use_state(|| false);
        let mut errors = use_state(Vec::<crate::backend::FieldError>::new);
        let summary = use_load(|b| b.integrations());
        let people_tokens = summary
            .state
            .read()
            .ready()
            .is_some_and(|s| s.people_admins_create_tokens);
        let a = access(store, people_tokens);
        let error_of = |field: Field| {
            errors
                .read()
                .iter()
                .find(|e| e.field == field)
                .map(|e| e.message.clone())
        };
        let never = d.lifetime == TokenLifetime::Never;
        let blocked = never && !d.acknowledged;
        let create = move || {
            let d = draft.peek().clone();
            let name = drafts.token_name.peek().trim().to_owned();
            let mut found = Vec::new();
            if name.is_empty() {
                found.push(crate::backend::FieldError {
                    field: Field::Name,
                    message: t!("tokens-give-token-name").into(),
                });
            }
            let Some(role) = d.role else {
                found.push(crate::backend::FieldError {
                    field: Field::Who,
                    message: t!("tokens-choose-token-s-role").into(),
                });
                errors.set(found);
                return;
            };
            if d.scopes.is_empty() {
                found.push(crate::backend::FieldError {
                    field: Field::Scopes,
                    message: t!("tokens-choose-at-least-one-permission").into(),
                });
            }
            if !found.is_empty() {
                errors.set(found);
                return;
            }
            errors.set(Vec::new());
            let networks = drafts
                .token_networks
                .peek()
                .split([',', ' ', '\n'])
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(str::to_owned)
                .collect();
            let token = NewToken {
                name: name.clone(),
                role,
                scopes: d.scopes.clone(),
                networks,
                lifetime: d.lifetime,
                acknowledge_no_expiry: d.lifetime == TokenLifetime::Never && d.acknowledged,
            };
            run(
                busy,
                backend.create_token(token, String::new()),
                move |r| match r {
                    Ok(Created::Shown { item, secret }) => {
                        store.bump();
                        let mut nav = store.nav;
                        nav.write().back_to(|r| matches!(r, Route::Tokens));
                        nav.write().push(Route::SecretShown(Shown {
                            of: SecretOf::Token,
                            name: item.name.clone(),
                            secret,
                            details: token_details(&item),
                        }));
                    }
                    Ok(Created::Requested { .. }) => {
                        store.bump();
                        let mut nav = store.nav;
                        nav.write().back_to(|r| matches!(r, Route::Tokens));
                        nav.write().push(Route::Waiting(Waiting {
                            webhook: false,
                            name,
                        }));
                    }
                    Err(BackendError::Invalid(found)) => errors.set(found),
                    Err(e) => store.snack(Snack::error(
                        "token",
                        t!("tokens-couldn-t-create-it", e = e),
                    )),
                },
            );
        };
        let role_field = if a.people_creator {
            PickerField::new(t!("tokens-role"), t!("tokens-choose-role"))
                .chosen(Role::PeopleAdmin.label(), None)
                .mode(FieldMode::ReadOnly)
                .helper(t!("tokens-token-can-never-do-more-than"))
        } else {
            let mut field = PickerField::new(t!("tokens-role"), t!("tokens-choose-role"))
                .helper(t!("tokens-token-is-never-owner-and-never"))
                .error(error_of(Field::Who))
                .on_press(move || store.go(Route::PickTokenRole));
            if let Some(role) = d.role {
                field = field.chosen(role.label(), None);
            }
            field
        };
        let mut scopes_field =
            PickerField::new(t!("tokens-permissions-3"), t!("tokens-choose-permissions"))
                .count(match d.scopes.len() {
                    0 => String::new(),
                    1 => t!("tokens-1-chosen").to_owned(),
                    n => t!("tokens-chosen", n = n),
                })
                .helper(if d.role.is_some() {
                    t!("tokens-only-chosen-role-s")
                } else {
                    t!("tokens-choose-role-first")
                })
                .error(error_of(Field::Scopes));
        if d.role.is_some() {
            scopes_field = scopes_field.on_press(move || store.go(Route::PickTokenScopes));
        } else {
            scopes_field = scopes_field.mode(FieldMode::Disabled);
        }
        for scope in &d.scopes {
            let scope = *scope;
            scopes_field = scopes_field.chosen(
                scope.as_str(),
                Some(Action::new(move || {
                    draft.write().scopes.retain(|s| *s != scope);
                })),
            );
        }
        let selected = LIFETIMES.iter().position(|l| *l == d.lifetime).unwrap_or(1);
        let mut body = vec![
            TextField::new(drafts.token_name)
                .label(t!("tokens-name"))
                .placeholder(t!("tokens-name-placeholder"))
                .mono()
                .helper(t!("tokens-lowercase-letters-numbers-and-hyphens-name"))
                .error(error_of(Field::Name))
                .into_element(),
            role_field.into_element(),
            scopes_field.into_element(),
            line(t!("tokens-expires-2"), 13., 500, p.ink_muted).into_element(),
            Segmented::new(&LIFETIMES.map(lifetime_label), selected)
                .on_select(move |i| {
                    let mut d = draft.write();
                    d.lifetime = LIFETIMES.get(i).copied().unwrap_or_default();
                    d.acknowledged = false;
                })
                .into_element(),
        ];
        if never {
            body.push(
                Banner::new(
                    Tone::Danger,
                    t!("tokens-this-token-doesn-t-expire"),
                    t!("tokens-if-it-leaks-it-works-until-2"),
                )
                .into_element(),
            );
            body.push(
                CheckOption::new(
                    if d.acknowledged { Mark::On } else { Mark::Off },
                    t!("tokens-i-understand-this-token-works-until"),
                )
                .on_press(move || {
                    let next = !draft.peek().acknowledged;
                    draft.write().acknowledged = next;
                })
                .into_element(),
            );
        } else {
            body.push(hint(t!("tokens-it-starts-counting-when-it-s"), p).into_element());
        }
        body.push(
            TextField::new(drafts.token_networks)
                .label(t!("tokens-allowed-ips-optional"))
                .placeholder("203.0.113.0/24")
                .mono()
                .helper(t!("tokens-networks-separated-by-commas-empty-from"))
                .error(error_of(Field::Networks))
                .into_element(),
        );
        if let Some(general) = errors.read().iter().find(|e| {
            !matches!(
                e.field,
                Field::Name | Field::Who | Field::Scopes | Field::Networks
            )
        }) {
            body.push(FieldMessage::error(general.message.clone()).into_element());
        }
        page(
            StackHeader::new(t!("tokens-new-token"), store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("tokens-create-token"))
                            .fill()
                            .enabled(!blocked)
                            .loading(*busy.read())
                            .on_press(create)
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// K04 Rol del token: the roles the viewer may delegate; Propietario
/// locked with the reason.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PickRoleScreen;

impl Component for PickRoleScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.integrations.token;
        let chosen = draft.read().role;
        let roles = use_load(|b| b.token_delegable());
        let body = loaded(
            &roles.state.read(),
            p,
            move || roles.reload(),
            |list| {
                let mut items = vec![
                    PickerRow::new(PickMode::Single(false), PickKind::Role, Role::Owner.label())
                        .locked(t!("tokens-token-is-never-owner"))
                        .into_element(),
                ];
                for d in list {
                    let role = d.role;
                    items.push(
                        PickerRow::new(
                            PickMode::Single(chosen == Some(role)),
                            PickKind::Role,
                            role.label(),
                        )
                        .subtitle(permissions(d.scopes.len()) + t!("tokens-possible"))
                        .on_press(move || {
                            let allowed = role_scopes(role);
                            let mut d = draft.write();
                            d.role = Some(role);
                            d.scopes.retain(|s| allowed.contains(s));
                            drop(d);
                            store.back();
                        })
                        .into_element(),
                    );
                }
                vec![
                    crate::ui::kit::RadioGroup::new(t!("tokens-token-role"))
                        .focus_only()
                        .child(rows(p, items))
                        .into_element(),
                    hint(t!("tokens-only-roles-you-can-delegate-token"), p).into_element(),
                ]
            },
        );
        page(
            StackHeader::new(t!("tokens-token-role"), store.back_action()),
            body,
            None,
        )
    }
}

/// K05 Permisos del token, K21 as a people admin: the role's scopes, the
/// rest locked with whose they are.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PickScopesScreen;

impl Component for PickScopesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.integrations.token;
        let initial = draft.read().scopes.clone();
        let mut chosen = use_state(move || initial);
        let role = draft.read().role.unwrap_or(Role::PeopleAdmin);
        let allowed = role_scopes(role);
        let people = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.admin)
            .is_some_and(|r| !r.owner && r.people);
        let picked = chosen.read().clone();
        // The role's scopes first, the locked ones after them.
        let mut order = Scope::ALL.to_vec();
        order.sort_by_key(|s| !allowed.contains(s));
        let items: Vec<Element> = order
            .iter()
            .map(|scope| {
                let scope = *scope;
                let on = picked.contains(&scope);
                let mut row = PickerRow::new(
                    PickMode::Multi(if on { Mark::On } else { Mark::Off }),
                    PickKind::Scope,
                    scope.as_str(),
                )
                .subtitle(scope_sentence(scope));
                if allowed.contains(&scope) {
                    row = row.on_press(move || {
                        let mut c = chosen.write();
                        if let Some(i) = c.iter().position(|s| *s == scope) {
                            c.remove(i);
                        } else {
                            c.push(scope);
                        }
                    });
                } else {
                    let whose =
                        scope_owner(scope).map_or_else(|| t!("tokens-no-role"), Role::label);
                    row = row.locked(if people {
                        t!("tokens-it-isn-t-your-role-s", whose = whose)
                    } else {
                        t!("tokens-it-isn-t-s-it-s", role = role.label(), whose = whose)
                    });
                }
                keyed(scope.as_str(), row)
            })
            .collect();
        let label = match picked.len() {
            0 => t!("tokens-done").to_owned(),
            1 => t!("tokens-done-1-chosen").to_owned(),
            n => t!("tokens-done-chosen", n = n),
        };
        page(
            StackHeader::new(t!("tokens-token-permissions"), store.back_action()),
            vec![
                hint(
                    t!(
                        "tokens-permissions-choose-only-ones-system-needs",
                        role = role.label()
                    ),
                    p,
                )
                .into_element(),
                rows(p, items).into_element(),
            ],
            Some(
                stack_bar(
                    vec![
                        Btn::new(label)
                            .fill()
                            .on_press(move || {
                                let mut picked = chosen.peek().clone();
                                picked.sort_unstable();
                                draft.write().scopes = picked;
                                store.back();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_chips_follow_the_boards() {
        acequia_i18n::set_thread_language(Some(acequia_i18n::Lang::Es));
        let base = Token {
            id: crate::backend::TokenId(1),
            name: "t".into(),
            role: Role::Auditor,
            scopes: vec![Scope::RulesRead],
            networks: Vec::new(),
            lifetime: TokenLifetime::Days90,
            created_by: "sergio".into(),
            mine: true,
            created: crate::backend::Ago(0),
            state: TokenState::Active,
            expires_in: Some(6 * 86_400),
            claim_left: None,
            approved_by: None,
            last_used: None,
            revoked_by: None,
            revoked: None,
            reason: String::new(),
        };
        assert_eq!(
            state_chip(&base),
            Some(("Vence en 6 días".into(), ChipTone::Warning))
        );
        let never = Token {
            lifetime: TokenLifetime::Never,
            expires_in: None,
            ..base.clone()
        };
        assert_eq!(
            state_chip(&never),
            Some(("Sin vencimiento".into(), ChipTone::Danger))
        );
        let far = Token {
            expires_in: Some(60 * 86_400),
            ..base
        };
        assert_eq!(state_chip(&far), None);
    }
}
