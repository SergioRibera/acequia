//! API tokens: K01 to K22.

use freya::prelude::*;

use super::{Access, SecretOf, Shown, TokenDraft, Waiting, access, days_left, in_days};
use crate::backend::{
    BackendError, Created, Field, NewToken, PendingToken, Role, Scope, Token, TokenLifetime,
    TokenState, Tokens, role_scopes, scope_owner, scope_sentence,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, BadgeTone, Banner, Btn, CheckOption, ChipTone, ConfirmDialog, DetailRow, DetailValue,
    EmptyState, FieldMessage, FieldMode, ListLead, ListRow, Mark, PickKind, PickMode, PickerField,
    PickerRow, SecretField, SecretShow, Segmented, Snack, StackHeader, TextField, Tone, caps, hint,
    keyed, line, mono, rows, stack_bar,
};
use crate::ui::nav::Route;
use crate::ui::screens::{loaded, page};
use crate::ui::store::{Store, run, use_backend, use_load, use_store};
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

const fn lifetime_label(lifetime: TokenLifetime) -> &'static str {
    match lifetime {
        TokenLifetime::Days30 => "30 días",
        TokenLifetime::Days90 => "90 días",
        TokenLifetime::Days365 => "365 días",
        TokenLifetime::Never => "Nunca vence",
    }
}

fn permissions(n: usize) -> String {
    match n {
        1 => "1 permiso".to_owned(),
        n => format!("{n} permisos"),
    }
}

/// The state chip of a token (section 3, "State is a chip with a word").
fn state_chip(t: &Token) -> Option<(String, ChipTone)> {
    match t.state {
        TokenState::Unclaimed if t.mine => Some(("Para ver una vez".into(), ChipTone::Info)),
        TokenState::Unclaimed => Some(("Sin reclamar".into(), ChipTone::Info)),
        TokenState::Expired => Some(("Vencido".into(), ChipTone::Danger)),
        TokenState::Revoked => Some(("Revocado".into(), ChipTone::Danger)),
        TokenState::Active if t.never_expires() => {
            Some(("Sin vencimiento".into(), ChipTone::Danger))
        }
        TokenState::Active => t.expires_in.filter(|s| *s < EXPIRY_WARNING).map(|s| {
            (
                format!("Vence {}", in_days(days_left(s))),
                ChipTone::Warning,
            )
        }),
    }
}

/// When a token expires, as the detail reads it.
fn expiry_text(t: &Token) -> String {
    match (t.state, t.expires_in) {
        (_, _) if t.never_expires() => "Sin vencimiento".to_owned(),
        (TokenState::Unclaimed, _) => format!(
            "A los {} de verlo",
            lifetime_label(t.lifetime).to_lowercase()
        ),
        (_, Some(s)) if s < 0 => format!("Venció hace {} días", (-s) / 86_400),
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
    .line(format!(
        "{}, {}, de {}",
        t.role.label(),
        permissions(t.scopes.len()),
        t.created_by
    ))
    .line(match &t.last_used {
        Some(used) => format!("Usado {}", used.ago),
        None => "Sin usar todavía".to_owned(),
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
        .line(format!(
            "{}, {}, lo pidió {}",
            t.role.label(),
            permissions(t.scopes),
            if mine { "vos" } else { t.author.as_str() }
        ))
        .chip("Por aprobar", ChipTone::Warning)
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
                            "Solo lectura",
                            "Ves los tokens y sus llamadas. Los propietarios los crean y los revocan.",
                        )
                        .into_element(),
                    );
                }
                if list.tokens.is_empty() && list.pending.is_empty() {
                    let mut empty = EmptyState::new(
                        IconName::Key,
                        "Todavía no hay tokens",
                        "Un token deja que otro sistema, como la plataforma de RRHH o un script, use la API de administración con los permisos de un rol. Un token nunca es Propietario y nunca aprueba.",
                    );
                    if a.creates_tokens() {
                        empty = empty.button("Nuevo token", IconName::Plus, move || {
                            start_form(store, a, None);
                        });
                    }
                    out.push(crate::ui::kit::card(p).child(empty).into_element());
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
                    out.push(caps("Activos", p).into_element());
                    out.push(
                        rows(p, active.iter().map(|t| token_row(t, store)).collect())
                            .into_element(),
                    );
                }
                if !list.pending.is_empty() {
                    out.push(caps("Por aprobar", p).into_element());
                    out.push(
                        rows(
                            p,
                            list.pending.iter().map(|t| pending_row(t, store)).collect(),
                        )
                        .into_element(),
                    );
                }
                let gone: Vec<Element> = list
                    .tokens
                    .iter()
                    .filter(|t| matches!(t.state, TokenState::Expired | TokenState::Revoked))
                    .map(|t| token_row(t, store))
                    .collect();
                if !gone.is_empty() {
                    out.push(caps("Vencidos y revocados", p).into_element());
                    out.push(rows(p, gone).into_element());
                }
                out
            },
        );
        let mut header = StackHeader::new("Tokens de API", store.back_action());
        if a.creates_tokens() {
            header = header.action(IconName::Plus, "Nuevo token", move || {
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
            let calls = b.token_activity(id);
            Box::pin(async move { Ok((summary.await?, token.await?, calls.await?)) })
        });
        let mut confirm = use_state(|| false);
        let revoking = use_state(|| false);
        let claiming = use_state(|| false);
        let people_tokens = data
            .state
            .read()
            .ready()
            .is_some_and(|(s, _, _)| s.people_admins_create_tokens);
        let a = access(store, people_tokens);
        let name = data
            .state
            .read()
            .ready()
            .map(|(_, t, _)| t.name.clone())
            .unwrap_or_default();
        let body = loaded(
            &data.state.read(),
            p,
            move || data.reload(),
            |(_, t, calls)| {
                let mut out = Vec::new();
                match t.state {
                    TokenState::Expired => out.push({
                        let like = t.clone();
                        let banner = Banner::new(
                            Tone::Danger,
                            "Este token venció",
                            "Quien lo use recibe 401 token_expired. Para seguir, creá uno igual y cambialo en el sistema que lo usa.",
                        );
                        if a.creates_tokens() {
                            banner
                                .action("Crear uno igual", move || {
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
                            "Token revocado",
                            format!(
                                "Lo revocó {} {}{}. Quien lo use recibe 401 token_revoked.",
                                t.revoked_by.clone().unwrap_or_else(|| "el operador".into()),
                                t.revoked.map(|a| a.to_string()).unwrap_or_default(),
                                if t.reason.is_empty() {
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
                                format!(
                                    "{} aprobó el token",
                                    t.approved_by.clone().unwrap_or_else(|| "Otro propietario".into())
                                ),
                                format!(
                                    "Podés verlo una vez en las próximas {left} horas. Después de eso se revoca y hay que pedirlo de nuevo."
                                ),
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
                                        format!("No se pudo mostrar: {e}"),
                                    )),
                                });
                            })
                            .into_element(),
                        );
                    }
                    TokenState::Unclaimed => out.push(
                        Banner::new(
                            Tone::Info,
                            "Aprobado, sin reclamar",
                            format!(
                                "Solo {} puede verlo, una vez, en las próximas 24 horas. Si no lo hace, se revoca.",
                                t.created_by
                            ),
                        )
                        .into_element(),
                    ),
                    TokenState::Active if t.never_expires() => out.push(
                        Banner::new(
                            Tone::Danger,
                            "Este token no vence",
                            "Si se filtra, funciona hasta que alguien lo revoque. Revisá que siga haciendo falta y revocalo cuando no.",
                        )
                        .into_element(),
                    ),
                    TokenState::Active => {}
                }
                if a.read_only() {
                    out.push(
                        Banner::new(Tone::Info, "Solo lectura", "Lo revoca un propietario.")
                            .into_element(),
                    );
                }
                let (state_label, state_tone) = match t.state {
                    TokenState::Active => ("Activo", BadgeTone::Success),
                    TokenState::Unclaimed => ("Sin reclamar", BadgeTone::Neutral),
                    TokenState::Expired => ("Vencido", BadgeTone::Danger),
                    TokenState::Revoked => ("Revocado", BadgeTone::Danger),
                };
                let expiry = if t.never_expires() {
                    DetailValue::Badge {
                        label: "Sin vencimiento".into(),
                        icon: None,
                        tone: BadgeTone::Danger,
                    }
                } else {
                    DetailValue::Text(expiry_text(t))
                };
                let mut details = vec![
                    DetailRow::new(
                        "Estado",
                        DetailValue::Badge {
                            label: state_label.into(),
                            icon: (t.state == TokenState::Active).then_some(IconName::Check),
                            tone: state_tone,
                        },
                    )
                    .into_element(),
                    DetailRow::text("Rol", t.role.label()).into_element(),
                    DetailRow::text("Creado por", t.created_by.clone()).into_element(),
                ];
                if let Some(by) = &t.approved_by {
                    details.push(DetailRow::text("Aprobado por", by.clone()).into_element());
                }
                details.push(DetailRow::new("Vence", expiry).into_element());
                details.push(
                    DetailRow::text(
                        "IP permitidas",
                        if t.networks.is_empty() {
                            "Cualquiera".to_owned()
                        } else {
                            t.networks.join(", ")
                        },
                    )
                    .into_element(),
                );
                details.push(
                    DetailRow::text(
                        "Último uso",
                        t.last_used.as_ref().map_or_else(
                            || "Sin usar todavía".to_owned(),
                            |u| format!("{}, desde {}", u.ago, u.from),
                        ),
                    )
                    .into_element(),
                );
                out.push(rows(p, details).into_element());
                out.push(caps(&format!("Permisos, {}", t.scopes.len()), p).into_element());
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
                out.push(caps("Actividad reciente", p).into_element());
                if calls.is_empty() {
                    out.push(hint("Todavía no hay llamadas con este token.", p).into_element());
                } else {
                    if t.state == TokenState::Revoked
                        && let Some(after) = t.revoked
                    {
                        let still = calls.iter().filter(|c| c.at < after).count();
                        if still > 0 {
                            out.push(
                                hint(
                                    format!(
                                        "{still} llamadas llegaron después de revocarlo: el sistema que lo usa todavía no se enteró."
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
                                        .line(format!("{}, {}, desde {}", c.method, c.at, c.from))
                                        .line(c.error.clone().unwrap_or_default()),
                                    )
                                })
                                .collect(),
                        )
                        .into_element(),
                    );
                }
                out
            },
        );
        // "Revocar token" is always on the detail of a live token (K19).
        let can_revoke = data.state.read().ready().is_some_and(|(_, t, _)| {
            matches!(t.state, TokenState::Active | TokenState::Unclaimed)
                && (a.owner || (a.people_creator && t.mine))
        });
        let bar = can_revoke.then(|| {
            stack_bar(
                vec![
                    Btn::new("Revocar token")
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
                if name.is_empty() { "Token de API".to_owned() } else { name.clone() },
                store.back_action(),
            ),
            body,
            bar,
        )
        .maybe(*confirm.read(), |r| {
            let backend = backend.clone();
            let name = name.clone();
            r.child(ConfirmDialog {
                title: format!("Revocar {name}"),
                body: "Desde ahora, cada llamada con este token falla con 401 token_revoked. El sistema que lo usa deja de funcionar hasta que tenga otro. No se puede deshacer.".into(),
                confirm: "Revocar".into(),
                danger: true,
                busy: *revoking.read(),
                on_confirm: Action::new(move || {
                    let name = name.clone();
                    run(revoking, backend.revoke_token(id, String::new()), move |r| {
                        confirm.set(false);
                        match r {
                            Ok(()) => {
                                store.bump();
                                store.snack(Snack::success("token", format!("{name} revocado")));
                            }
                            Err(e) => store.snack(Snack::error(
                                "token",
                                format!("No se pudo revocar: {e}"),
                            )),
                        }
                    });
                }),
                on_cancel: Action::new(move || confirm.set(false)),
            })
        })
    }
}

/// Rows under a token's secret (K06).
fn token_details(t: &Token) -> Vec<(String, String)> {
    vec![
        ("Rol".into(), t.role.label().into()),
        ("Permisos".into(), permissions(t.scopes.len())),
        (
            "Vence".into(),
            if t.never_expires() {
                "Nunca".into()
            } else {
                format!(
                    "A los {} de crearlo",
                    lifetime_label(t.lifetime).to_lowercase()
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
                    message: "Poné un nombre al token.".into(),
                });
            }
            let Some(role) = d.role else {
                found.push(crate::backend::FieldError {
                    field: Field::Who,
                    message: "Elegí el rol del token.".into(),
                });
                errors.set(found);
                return;
            };
            if d.scopes.is_empty() {
                found.push(crate::backend::FieldError {
                    field: Field::Scopes,
                    message: "Elegí al menos un permiso.".into(),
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
                    Err(e) => store.snack(Snack::error("token", format!("No se pudo crear: {e}"))),
                },
            );
        };
        let role_field = if a.people_creator {
            PickerField::new("Rol", "Elegir rol")
                .chosen(Role::PeopleAdmin.label(), None)
                .mode(FieldMode::ReadOnly)
                .helper("Un token nunca puede más que quien lo crea.")
        } else {
            let mut field = PickerField::new("Rol", "Elegir rol")
                .helper("Un token nunca es Propietario y nunca aprueba.")
                .error(error_of(Field::Who))
                .on_press(move || store.go(Route::PickTokenRole));
            if let Some(role) = d.role {
                field = field.chosen(role.label(), None);
            }
            field
        };
        let mut scopes_field = PickerField::new("Permisos", "Elegir permisos")
            .count(match d.scopes.len() {
                0 => String::new(),
                1 => "1 elegido".to_owned(),
                n => format!("{n} elegidos"),
            })
            .helper(if d.role.is_some() {
                "Solo los del rol elegido."
            } else {
                "Elegí el rol primero."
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
                .label("Nombre")
                .placeholder("terraform-red")
                .mono()
                .helper("Letras minúsculas, números y guiones. Nombrá al sistema que lo usa.")
                .error(error_of(Field::Name))
                .into_element(),
            role_field.into_element(),
            scopes_field.into_element(),
            line("Vence", 13., 500, p.ink_muted).into_element(),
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
                    "Este token no vence",
                    "Si se filtra, funciona hasta que alguien lo revoque. Preferí un vencimiento; si lo necesitás así, revisalo y revocalo cada tanto.",
                )
                .into_element(),
            );
            body.push(
                CheckOption::new(
                    if d.acknowledged { Mark::On } else { Mark::Off },
                    "Entiendo que este token funciona hasta que alguien lo revoque",
                )
                .on_press(move || {
                    let next = !draft.peek().acknowledged;
                    draft.write().acknowledged = next;
                })
                .into_element(),
            );
        } else {
            body.push(
                hint("Empieza a contar cuando se muestra por primera vez.", p).into_element(),
            );
        }
        body.push(
            TextField::new(drafts.token_networks)
                .label("IP permitidas, opcional")
                .placeholder("203.0.113.0/24")
                .mono()
                .helper("Redes separadas por comas. Vacío: desde cualquier red.")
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
            StackHeader::new("Nuevo token", store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new("Crear token")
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
                        .locked("Un token nunca es Propietario")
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
                        .subtitle(permissions(d.scopes.len()) + " posibles")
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
                    rows(p, items).into_element(),
                    hint(
                        "Solo los roles que podés delegar. El token actúa en nombre de quien lo crea, con ese rol.",
                        p,
                    )
                    .into_element(),
                ]
            },
        );
        page(
            StackHeader::new("Rol del token", store.back_action()),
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
                    let whose = scope_owner(scope).map_or("ningún rol", Role::label);
                    row = row.locked(if people {
                        format!("No es de tu rol: es de {whose}")
                    } else {
                        format!("No es de {}: es de {whose}", role.label())
                    });
                }
                keyed(scope.as_str(), row)
            })
            .collect();
        let label = match picked.len() {
            0 => "Listo".to_owned(),
            1 => "Listo, 1 elegido".to_owned(),
            n => format!("Listo, {n} elegidos"),
        };
        page(
            StackHeader::new("Permisos del token", store.back_action()),
            vec![
                hint(
                    format!(
                        "Permisos de {}. Elegí solo los que el sistema necesita.",
                        role.label()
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
