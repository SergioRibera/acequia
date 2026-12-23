//! The organization's directory over SCIM: S01 to S11.
//!
//! Owners connect it, map its groups and tell people from accounts that
//! exist; people admins and auditors read; network admins see its state.

use acequia_i18n::t;
use freya::prelude::*;

use crate::backend::{
    AdminRoles, BackendError, GroupSummary, ScimConnection, ScimCredentials, ScimEvent,
    ScimEventKind, ScimGroup, ScimLeaver, ScimMapping, ScimPerson, ScimProvider, ScimState,
    ScimStatus, ScimTarget, provider_name,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Art, Banner, Btn, ChipTone, ConfirmDialog, DetailRow, InviteLink, ListLead, ListRow,
    NavRow, PickKind, PickMode, PickerRow, RadioGroup, SecretField, SecretShow, SelectCard, Snack,
    StackHeader, StateScreen, Tone, action_bar, caps, card, hint, line, note, rows, section,
    sentence, stack_bar, text,
};
use crate::ui::nav::Route;
use crate::ui::screens::{loaded, page, pair, show_more};
use crate::ui::shell::use_platform;
use crate::ui::store::{Store, run, use_backend, use_live_load, use_load, use_pages, use_store};
use crate::ui::theme::{Palette, use_look};

/// Without a first call for this long, S04 says what to check.
const FIRST_CALL_SECS: u64 = 30 * 60;

/// Events the connection's screen shows before "Ver todo".
const RECENT: usize = 3;

fn roles(store: Store) -> AdminRoles {
    store
        .status
        .read()
        .as_ref()
        .and_then(|s| s.admin)
        .unwrap_or_default()
}

/// Whether the viewer reads the directory's groups, people and events;
/// network admins see its state only.
const fn reads(roles: AdminRoles) -> bool {
    roles.owner || roles.people || roles.auditor
}

/// The provider and how it does, for the row of the hub (G02, G03).
#[must_use]
pub fn directory_value(status: &ScimStatus) -> String {
    match status.live() {
        Some(connection) if connection.state == ScimState::Failing => t!("scim-failing").to_owned(),
        Some(connection) => provider_name(connection.provider).to_owned(),
        None => t!("scim-not-connected").to_owned(),
    }
}

fn failed(what: &'static str, e: &BackendError) -> Snack {
    Snack::error("scim", t!("scim-couldn-t", what = what, e = e))
}

/// S04, S05, S09 and S11: the connection, or how to make one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScimScreen;

impl Component for ScimScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        // Followed: the first call arrives while the owner watches (S04).
        let status = use_live_load(|b| b.scim());
        let roles = roles(store);
        let mut leaving = use_state(|| false);
        let busy = use_state(|| false);
        let mut bar = None;
        let body = loaded(
            &status.state.read(),
            p,
            move || status.reload(),
            |status| {
                let Some(connection) = status.live() else {
                    if status.served && roles.owner {
                        bar = Some(
                            stack_bar(
                                vec![
                                    Btn::new(t!("scim-connect"))
                                        .fill()
                                        .on_press(move || store.go(Route::ScimProvider))
                                        .into_element(),
                                ],
                                p,
                            )
                            .into_element(),
                        );
                    }
                    return absent(status, roles);
                };
                let mut out = Vec::new();
                if !roles.owner {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("integrations-read-only"),
                            t!("scim-owners-change-it"),
                        )
                        .into_element(),
                    );
                }
                if connection.state == ScimState::Waiting {
                    out.extend(waiting(connection));
                } else {
                    out.extend(state_of(connection, p));
                    if reads(roles) {
                        out.push(
                            Contents {
                                connection: connection.clone(),
                            }
                            .into_element(),
                        );
                    }
                }
                if roles.owner {
                    out.extend(controls(connection, store, leaving, p));
                }
                out
            },
        );
        page(
            StackHeader::new(t!("scim-title"), store.back_action()),
            body,
            bar,
        )
        .maybe(*leaving.read(), |r| {
            let provider = status
                .state
                .read()
                .ready()
                .and_then(|s| s.connection.as_ref())
                .map_or("", |c| provider_name(c.provider));
            // S10.
            r.child(ConfirmDialog {
                title: t!("scim-disconnect-from", provider = provider),
                body: t!("scim-disconnect-body").to_owned(),
                confirm: t!("scim-disconnect").to_owned(),
                danger: true,
                busy: *busy.read(),
                on_confirm: Action::new(move || {
                    let future = backend.disconnect_scim(false);
                    run(busy, future, move |r| {
                        leaving.set(false);
                        store.bump();
                        store.snack(match r {
                            Ok(()) => Snack::success("scim", t!("scim-disconnected")),
                            Err(e) => failed(t!("scim-to-disconnect"), &e),
                        });
                    });
                }),
                on_cancel: Action::new(move || leaving.set(false)),
            })
        })
    }
}

/// Nothing connected, or SCIM off in the coordinator's configuration.
fn absent(status: &ScimStatus, roles: AdminRoles) -> Vec<Element> {
    if !status.served {
        return vec![
            StateScreen::new(Art::Unavailable, t!("scim-off"), t!("scim-off-body"))
                .note(t!("scim-off-note"))
                .into_element(),
        ];
    }
    vec![
        StateScreen::new(
            Art::Empty,
            t!("scim-none"),
            if roles.owner {
                t!("scim-none-body")
            } else {
                t!("scim-none-read-only")
            },
        )
        .into_element(),
    ]
}

/// S04 Esperando la primera llamada.
fn waiting(connection: &ScimConnection) -> Vec<Element> {
    let provider = provider_name(connection.provider);
    let mut out = vec![
        StateScreen::new(
            Art::Reconnecting,
            t!("scim-waiting", provider = provider),
            t!("scim-waiting-body", provider = provider),
        )
        .inline()
        .into_element(),
    ];
    if connection.since.0 >= FIRST_CALL_SECS {
        out.push(
            Banner::new(
                Tone::Warning,
                t!("scim-late", when = connection.since),
                t!("scim-late-body"),
            )
            .into_element(),
        );
    }
    out
}

/// S05's state, or S09's error.
fn state_of(connection: &ScimConnection, p: Palette) -> Vec<Element> {
    let provider = provider_name(connection.provider);
    let mut out = Vec::new();
    if connection.state == ScimState::Failing {
        out.push(
            Banner::new(
                Tone::Danger,
                t!("scim-broken", provider = provider),
                t!("scim-broken-body"),
            )
            .into_element(),
        );
    }
    out.push(
        rows(
            p,
            vec![
                DetailRow::text(t!("scim-provider"), provider).into_element(),
                DetailRow::text(
                    t!("scim-state"),
                    if connection.state == ScimState::Failing {
                        t!("scim-failing")
                    } else {
                        t!("scim-connected")
                    },
                )
                .into_element(),
                DetailRow::text(
                    t!("scim-last-call"),
                    connection
                        .last_call
                        .map_or_else(|| t!("scim-never").to_owned(), |ago| ago.to_string()),
                )
                .into_element(),
                DetailRow::text(t!("scim-people"), connection.people.to_string()).into_element(),
            ],
        )
        .into_element(),
    );
    out
}

/// The directory's groups, people to tell apart and last events.
#[derive(Clone, PartialEq)]
struct Contents {
    connection: ScimConnection,
}

impl Component for Contents {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let groups = use_load(|b| b.scim_groups(0));
        let events = use_load(|b| b.scim_events(0));
        let unassigned = groups.state.read().ready().map_or(0, |page| {
            page.items
                .iter()
                .filter(|g| g.target == ScimTarget::Unassigned)
                .count()
        });
        let mut out = rect().width(Size::fill()).spacing(12.);
        if self.connection.unlinked > 0 {
            out = out.child(
                Banner::new(
                    Tone::Warning,
                    t!("scim-unlinked", n = self.connection.unlinked),
                    t!("scim-unlinked-body"),
                )
                .action(t!("scim-review"), move || store.go(Route::ScimPeople)),
            );
        }
        out = out.child(rows(
            p,
            vec![
                NavRow::new(IconName::Users, t!("scim-groups"))
                    .value(if unassigned > 0 {
                        t!("scim-n-unassigned", n = unassigned)
                    } else {
                        self.connection.groups.to_string()
                    })
                    .on_press(move || store.go(Route::ScimGroups))
                    .into_element(),
            ],
        ));
        let recent: Vec<Element> = events.state.read().ready().map_or_else(Vec::new, |page| {
            page.items
                .iter()
                .take(RECENT)
                .map(|event| event_row(event).into_element())
                .collect()
        });
        if !recent.is_empty() {
            let mut items = recent;
            items.push(
                NavRow::new(IconName::Activity, t!("scim-all-events"))
                    .on_press(move || store.go(Route::ScimEvents))
                    .into_element(),
            );
            out = out
                .child(section(t!("scim-recent"), p))
                .child(rows(p, items));
        }
        out
    }
}

/// What the owner changes: people who leave, the token, disconnecting.
fn controls(
    connection: &ScimConnection,
    store: Store,
    mut leaving: State<bool>,
    p: Palette,
) -> Vec<Element> {
    let current = connection.on_leave;
    vec![
        rows(
            p,
            vec![
                NavRow::new(IconName::Logout, t!("scim-when-they-leave"))
                    .value(leaver_label(current))
                    .on_press(move || store.go(Route::ScimLeave(None)))
                    .into_element(),
                Rotate.into_element(),
                NavRow::new(IconName::X, t!("scim-disconnect"))
                    .destructive()
                    .on_press(move || leaving.set(true))
                    .into_element(),
            ],
        )
        .into_element(),
    ]
}

fn leaver_label(leaver: ScimLeaver) -> &'static str {
    match leaver {
        ScimLeaver::Suspend => t!("scim-suspend"),
        ScimLeaver::Revoke => t!("scim-revoke"),
    }
}

/// "Rotar el token", confirmed: the previous one works for another hour.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Rotate;

impl Component for Rotate {
    fn render(&self) -> impl IntoElement {
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| false);
        let mut asking = use_state(|| false);
        rect()
            .width(Size::fill())
            .child(
                NavRow::new(IconName::Refresh, t!("scim-rotate"))
                    .on_press(move || asking.set(true)),
            )
            .maybe(*asking.read(), |r| {
                r.child(ConfirmDialog {
                    title: t!("scim-rotate-title").to_owned(),
                    body: t!("scim-rotate-body").to_owned(),
                    confirm: t!("scim-rotate").to_owned(),
                    danger: false,
                    busy: *busy.read(),
                    on_confirm: Action::new(move || {
                        let future = backend.rotate_scim();
                        run(busy, future, move |r| {
                            asking.set(false);
                            match r {
                                Ok(credentials) => store.go(Route::ScimCredentials(credentials)),
                                Err(e) => store.snack(failed(t!("scim-to-rotate"), &e)),
                            }
                        });
                    }),
                    on_cancel: Action::new(move || asking.set(false)),
                })
            })
    }
}

/// S01 Elegir proveedor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScimProviderScreen;

impl Component for ScimProviderScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut chosen = use_state(|| ScimProvider::Okta);
        let current = *chosen.read();
        let mut options = RadioGroup::new(t!("scim-provider")).spacing(8.);
        for (provider, about) in [
            (ScimProvider::Okta, t!("scim-okta-about")),
            (ScimProvider::Entra, t!("scim-entra-about")),
            (ScimProvider::Authentik, t!("scim-authentik-about")),
            (ScimProvider::Generic, t!("scim-generic-about")),
        ] {
            options = options.child(
                SelectCard::new(current == provider, provider_name(provider), about)
                    .on_press(move || chosen.set(provider)),
            );
        }
        page(
            StackHeader::new(t!("scim-choose-provider"), store.back_action()),
            vec![
                options.into_element(),
                hint(t!("scim-one-at-a-time"), p).into_element(),
            ],
            Some(
                action_bar(
                    None,
                    vec![
                        Btn::new(t!("scim-continue"))
                            .fill()
                            .on_press(move || {
                                store.go(Route::ScimLeave(Some(*chosen.peek())));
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

/// S02 Qué pasa cuando alguien se va: the last step of connecting
/// `provider`, or a change to the connection when there is none.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScimLeaveScreen {
    pub provider: Option<ScimProvider>,
}

impl Component for ScimLeaveScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| false);
        let status = use_load(|b| b.scim());
        let mut picked = use_state(|| None::<ScimLeaver>);
        let saved = status
            .state
            .read()
            .ready()
            .and_then(|s| s.live().map(|c| c.on_leave));
        let current = picked.read().or(saved).unwrap_or(ScimLeaver::Suspend);
        let provider = self.provider;
        let mut options = RadioGroup::new(t!("scim-when-they-leave")).spacing(8.);
        for (leaver, about) in [
            (ScimLeaver::Suspend, t!("scim-suspend-about")),
            (ScimLeaver::Revoke, t!("scim-revoke-about")),
        ] {
            options = options.child(
                SelectCard::new(current == leaver, leaver_label(leaver), about)
                    .on_press(move || picked.set(Some(leaver))),
            );
        }
        let mut body = vec![
            hint(t!("scim-leave-lead"), p).into_element(),
            options.into_element(),
        ];
        if provider.is_some() {
            body.push(caps(t!("scim-what-syncs"), p).into_element());
            body.push(note(t!("scim-what-syncs-body"), p).into_element());
        }
        body.push(Banner::new(Tone::Info, t!("scim-roles"), t!("scim-roles-body")).into_element());
        let label = if provider.is_some() {
            t!("scim-connect")
        } else {
            t!("scim-save")
        };
        let action = Btn::new(label)
            .fill()
            .loading(*busy.read())
            .on_press(move || {
                if let Some(provider) = provider {
                    run(
                        busy,
                        backend.connect_scim(provider, current),
                        move |r| match r {
                            Ok(credentials) => {
                                store.bump();
                                store.go(Route::ScimCredentials(credentials));
                            }
                            Err(e) => store.snack(failed(t!("scim-to-connect"), &e)),
                        },
                    );
                } else {
                    run(busy, backend.set_scim_on_leave(current), move |r| match r {
                        Ok(()) => {
                            store.bump();
                            store.back();
                            store.snack(Snack::success("scim", t!("scim-saved")));
                        }
                        Err(e) => store.snack(failed(t!("scim-to-save"), &e)),
                    });
                }
            });
        page(
            StackHeader::new(t!("scim-when-they-leave"), store.back_action()),
            body,
            Some(action_bar(None, vec![action.into_element()], p).into_element()),
        )
    }
}

/// S03 Credenciales, una vez.
#[derive(Clone, PartialEq, Eq)]
pub struct ScimCredentialsScreen {
    pub credentials: ScimCredentials,
}

impl Component for ScimCredentialsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let platform = use_platform();
        let mut body = vec![
            Banner::new(
                Tone::Warning,
                t!("integrations-copy-it-now-it-s-shown"),
                t!("scim-paste-them"),
            )
            .into_element(),
            caps(t!("scim-url"), p).into_element(),
        ];
        body.push(match self.credentials.url.clone() {
            Some(url) => {
                let platform = platform.clone();
                InviteLink::new(url.clone())
                    .on_copy(move || {
                        platform.copy(&url);
                        store.snack(Snack::success("scim-url", t!("scim-url-copied")));
                    })
                    .into_element()
            }
            None => hint(t!("scim-no-url"), p).into_element(),
        });
        let token = self.credentials.token.clone();
        body.push(caps(t!("scim-token"), p).into_element());
        body.push(
            SecretField::new(SecretShow::Revealed(token.expose().to_owned()))
                .on_press(move || {
                    platform.copy_secret(token.expose());
                    store.snack(Snack::success(
                        "secret",
                        t!("integrations-token-copied-it-s-cleared-in"),
                    ));
                })
                .into_element(),
        );
        page(
            StackHeader::new(t!("scim-credentials"), store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("integrations-i-saved-it"))
                            .fill()
                            .on_press(move || {
                                let mut nav = store.nav;
                                nav.write().back_to(|r| matches!(r, Route::Scim));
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

fn target_label(target: &ScimTarget) -> String {
    match target {
        ScimTarget::Unassigned => t!("scim-unassigned").to_owned(),
        ScimTarget::Ignored => t!("scim-ignored").to_owned(),
        ScimTarget::Group { name, .. } => t!("scim-is-group", name = name),
    }
}

/// S06 Mapeo de grupos.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScimGroupsScreen;

impl Component for ScimGroupsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let owner = roles(store).owner;
        let groups = use_pages(|b, shown: &[ScimGroup]| b.scim_groups(shown.len()));
        let mut body = loaded(
            &groups.state.read(),
            p,
            move || groups.reload(),
            |page| {
                if page.items.is_empty() {
                    return vec![
                        StateScreen::new(
                            Art::Empty,
                            t!("scim-no-groups"),
                            t!("scim-no-groups-body"),
                        )
                        .into_element(),
                    ];
                }
                let items = page
                    .items
                    .iter()
                    .map(|group| {
                        let mut row = ListRow::new(
                            ListLead::Icon {
                                icon: IconName::Users,
                                accent: matches!(group.target, ScimTarget::Group { .. }),
                            },
                            group.name.clone(),
                        )
                        .line(sentence(&match group.target {
                            ScimTarget::Unassigned => vec![t!("scim-n-people", n = group.people)],
                            ScimTarget::Ignored | ScimTarget::Group { .. } => vec![
                                t!("scim-n-people", n = group.people),
                                target_label(&group.target),
                            ],
                        }));
                        if group.target == ScimTarget::Unassigned {
                            row = row.chip(t!("scim-unassigned"), ChipTone::Warning);
                        }
                        if owner {
                            let opened = group.clone();
                            row = row.on_press(move || {
                                store.go(Route::ScimGroup(Box::new(opened.clone())));
                            });
                        }
                        row.into_element()
                    })
                    .collect();
                vec![
                    rows(p, items).into_element(),
                    hint(t!("scim-groups-hint"), p).into_element(),
                ]
            },
        );
        body.extend(show_more(groups));
        page(
            StackHeader::new(t!("scim-groups"), store.back_action()),
            body,
            None,
        )
    }
}

/// S07: the acequia group a directory group is.
#[derive(Clone, PartialEq, Eq)]
pub struct ScimGroupScreen {
    pub group: ScimGroup,
}

impl Component for ScimGroupScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| false);
        let ours = use_pages(|b, shown: &[GroupSummary]| {
            b.groups(String::new(), shown.last().map(|g| g.id))
        });
        // Groups taken by another directory group; past the first page the
        // coordinator refuses them.
        let mapped = use_load(|b| b.scim_groups(0));
        let group = &self.group;
        let start = match &group.target {
            ScimTarget::Unassigned => ScimMapping::Nothing,
            ScimTarget::Ignored => ScimMapping::Ignore,
            ScimTarget::Group { id, .. } => ScimMapping::Existing(*id),
        };
        let initial = start.clone();
        let mut chosen = use_state(move || initial);
        let current = chosen.read().clone();
        let option = |to: ScimMapping, title: String, about: String| {
            PickerRow::new(PickMode::Single(current == to), PickKind::Group, title)
                .subtitle(about)
                .on_press(move || chosen.set(to.clone()))
        };
        let mut body = vec![
            hint(t!("scim-map-lead", name = group.name), p).into_element(),
            RadioGroup::new(t!("scim-no-sync"))
                .focus_only()
                .child(rows(
                    p,
                    vec![
                        option(
                            ScimMapping::New(group.name.clone()),
                            t!("scim-create-group", name = group.name),
                            t!("scim-create-group-about").to_owned(),
                        )
                        .into_element(),
                        option(
                            ScimMapping::Ignore,
                            t!("scim-ignored").to_owned(),
                            t!("scim-ignore-about").to_owned(),
                        )
                        .into_element(),
                        option(
                            ScimMapping::Nothing,
                            t!("scim-unassigned").to_owned(),
                            t!("scim-unassigned-about").to_owned(),
                        )
                        .into_element(),
                    ],
                ))
                .into_element(),
            section(t!("scim-existing-groups"), p).into_element(),
        ];
        body.extend(loaded(
            &ours.state.read(),
            p,
            move || ours.reload(),
            |page| {
                let mapped = mapped.state.read();
                let taken = mapped.ready().map_or(&[][..], |page| &page.items);
                let items = page
                    .items
                    .iter()
                    .map(|ours| {
                        let by = taken.iter().find(|other| {
                            other.id != group.id
                                && matches!(&other.target, ScimTarget::Group { id, .. } if *id == ours.id)
                        });
                        let row = option(
                            ScimMapping::Existing(ours.id),
                            ours.name.clone(),
                            t!("scim-n-people", n = ours.people),
                        );
                        match by {
                            Some(other) => row.locked(t!("scim-taken", name = other.name)),
                            None => row,
                        }
                        .into_element()
                    })
                    .collect();
                vec![rows(p, items).into_element()]
            },
        ));
        body.extend(show_more(ours));
        if matches!(current, ScimMapping::Existing(_)) && current != start {
            body.push(
                Banner::new(
                    Tone::Warning,
                    t!("scim-replaces-people"),
                    t!("scim-replaces-people-body"),
                )
                .into_element(),
            );
        }
        let id = group.id;
        let changed = current != start;
        let save = Btn::new(t!("scim-save"))
            .fill()
            .enabled(changed)
            .loading(*busy.read())
            .on_press(move || {
                let future = backend.map_scim_group(id, current.clone());
                run(busy, future, move |r| match r {
                    Ok(()) => {
                        store.bump();
                        store.back();
                        store.snack(Snack::success("scim", t!("scim-saved")));
                    }
                    Err(e) => store.snack(failed(t!("scim-to-save"), &e)),
                });
            });
        page(
            StackHeader::new(group.name.clone(), store.back_action()),
            body,
            Some(action_bar(None, vec![save.into_element()], p).into_element()),
        )
    }
}

fn event_row(event: &ScimEvent) -> ListRow {
    let (icon, what) = match event.kind {
        ScimEventKind::UserCreated => (IconName::User, t!("scim-event-created")),
        ScimEventKind::UserUpdated => (IconName::User, t!("scim-event-updated")),
        ScimEventKind::UserSuspended => (IconName::Ban, t!("scim-event-suspended")),
        ScimEventKind::UserReactivated => (IconName::CircleCheck, t!("scim-event-reactivated")),
        ScimEventKind::UserRevoked => (IconName::Ban, t!("scim-event-revoked")),
        ScimEventKind::UserLinked => (IconName::Link, t!("scim-event-linked")),
        ScimEventKind::UserUnlinked => (IconName::Alert, t!("scim-event-unlinked")),
        ScimEventKind::GroupMembers => (IconName::Users, t!("scim-event-members")),
        ScimEventKind::GroupUnassigned => (IconName::Users, t!("scim-event-unassigned")),
        ScimEventKind::Rejected => (IconName::Alert, t!("scim-event-rejected")),
    };
    let row = ListRow::new(
        ListLead::Icon {
            icon,
            accent: false,
        },
        event.subject.clone(),
    )
    .line(sentence(&[what.to_owned(), event.when.to_string()]));
    if event.devices == 0 {
        return row;
    }
    row.line(match event.kind {
        ScimEventKind::UserReactivated => t!("scim-devices-back", n = event.devices),
        ScimEventKind::UserRevoked => t!("scim-devices-revoked", n = event.devices),
        _ => t!("scim-devices-out", n = event.devices),
    })
}

/// S08 Eventos recientes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScimEventsScreen;

impl Component for ScimEventsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let events = use_pages(|b, shown: &[ScimEvent]| b.scim_events(shown.len()));
        let mut body = loaded(
            &events.state.read(),
            p,
            move || events.reload(),
            |page| {
                if page.items.is_empty() {
                    return vec![
                        StateScreen::new(
                            Art::Empty,
                            t!("scim-no-events"),
                            t!("scim-no-events-body"),
                        )
                        .into_element(),
                    ];
                }
                let items = page
                    .items
                    .iter()
                    .map(|event| {
                        let row = event_row(event);
                        match event.kind {
                            ScimEventKind::UserUnlinked => {
                                row.on_press(move || store.go(Route::ScimPeople))
                            }
                            ScimEventKind::GroupUnassigned => {
                                row.on_press(move || store.go(Route::ScimGroups))
                            }
                            _ => row,
                        }
                        .into_element()
                    })
                    .collect();
                vec![
                    rows(p, items).into_element(),
                    hint(t!("scim-events-kept"), p).into_element(),
                ]
            },
        );
        body.extend(show_more(events));
        page(
            StackHeader::new(t!("scim-recent"), store.back_action()),
            body,
            None,
        )
    }
}

/// S08's "vincular a una cuenta existente": people who share an address or
/// name with an account.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScimPeopleScreen;

impl Component for ScimPeopleScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let owner = roles(store).owner;
        let busy = use_state(|| false);
        let people = use_pages(|b, shown: &[ScimPerson]| b.scim_people(shown.len()));
        let mut body = loaded(
            &people.state.read(),
            p,
            move || people.reload(),
            |page| {
                if page.items.is_empty() {
                    return vec![
                        StateScreen::new(
                            Art::Done,
                            t!("scim-nobody-waits"),
                            t!("scim-nobody-waits-body"),
                        )
                        .into_element(),
                    ];
                }
                let mut out = vec![hint(t!("scim-link-lead"), p).into_element()];
                for person in &page.items {
                    let decide = |same: bool| {
                        let (backend, id) = (backend.clone(), person.id);
                        move || {
                            if *busy.peek() {
                                return;
                            }
                            run(busy, backend.link_scim_person(id, same), move |r| {
                                store.bump();
                                store.snack(match r {
                                    Ok(()) if same => Snack::success("scim", t!("scim-linked")),
                                    Ok(()) => Snack::success("scim", t!("scim-separated")),
                                    Err(e) => failed(t!("scim-to-save"), &e),
                                });
                            });
                        }
                    };
                    let account = person.candidate.as_ref().map_or_else(
                        || t!("scim-no-candidate").to_owned(),
                        |(_, name)| t!("scim-candidate", name = name),
                    );
                    let entry = card(p)
                        .padding(12.)
                        .spacing(10.)
                        .child(
                            rect()
                                .width(Size::fill())
                                .spacing(2.)
                                .child(line(
                                    person
                                        .name
                                        .clone()
                                        .unwrap_or_else(|| person.user_name.clone()),
                                    14.,
                                    600,
                                    p.ink,
                                ))
                                .child(line(person.user_name.clone(), 12., 400, p.ink_subtle)),
                        )
                        .child(text(account, 14., 400, p.ink).width(Size::fill()))
                        .maybe(owner, |c| {
                            c.child(pair(
                                Btn::new(t!("scim-somebody-else"))
                                    .secondary()
                                    .enabled(!*busy.read())
                                    .on_press(decide(false)),
                                Btn::new(t!("scim-same-person"))
                                    .enabled(!*busy.read() && person.candidate.is_some())
                                    .on_press(decide(true)),
                            ))
                        });
                    out.push(entry.into_element());
                }
                out
            },
        );
        body.extend(show_more(people));
        page(
            StackHeader::new(t!("scim-who-is-who"), store.back_action()),
            body,
            None,
        )
    }
}
