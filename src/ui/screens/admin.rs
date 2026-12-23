//! Admin tab: A02 to A12, A17 to A23.

use acequia_i18n::t;
use freya::prelude::*;

use super::network::root_header;
use super::{loaded, page, pair, show_more};
use crate::backend::{
    DeviceId, Feature, GroupId, GroupSummary, MyDevice, NewProvider, OrgSettings, UserId,
    UserState, UserSummary,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, AddLink, Banner, Btn, CardMode, ChipItem, ChipTone, ConfirmDialog, EmptyState, NavRow,
    ResultEnd, ResultRow, RuleCard, SearchField, Snack, StackHeader, TextField, TileTone, Tone,
    Trailing, action_bar, avatar, card, device_icon, hint, keyed, lead, line, meta, modal, rows,
    section, sentence, status_mark, text, tile,
};
use crate::ui::nav::Route;
use crate::ui::store::{Load, Store, run, use_backend, use_load, use_pages, use_store};
use crate::ui::theme::use_look;

/// A02 Admin inicio.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AdminHome;

impl Component for AdminHome {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let overview = use_load(|b| b.admin_overview());
        let backend = use_backend();
        let identity = backend.offers(Feature::IdentityProviders);
        let federation = backend.offers(Feature::Federation);
        let integrations = use_load(|b| b.integrations());
        let integrations_row = backend
            .offers(Feature::Integrations)
            .then(|| integrations.state.read().ready().cloned())
            .flatten()
            .and_then(|summary| {
                let roles = store.status.read().as_ref().and_then(|s| s.admin);
                let access = super::integrations::Access::of(
                    roles,
                    summary.people_admins_create_tokens,
                    backend.offers(Feature::Scim),
                );
                access
                    .sees()
                    .then(|| super::integrations::row_value(&summary, access))
            });
        let owner = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.admin)
            .is_some_and(|roles| roles.owner);
        let analytics = super::analytics::offered(&backend, store);
        let body = loaded(
            &overview.state.read(),
            p,
            move || overview.reload(),
            |o| {
                let go = move |route: Route| move || store.go(route.clone());
                vec![
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Check, t!("admin-approvals"))
                                .trailing(if o.approvals > 0 {
                                    Trailing::Badge(o.approvals)
                                } else {
                                    Trailing::Chevron
                                })
                                .on_press(go(Route::Approvals))
                                .into_element(),
                            NavRow::new(IconName::Ticket, t!("admin-invitations"))
                                .value(t!("count-active-f", count = o.active_invites))
                                .on_press(go(Route::Invites))
                                .into_element(),
                            NavRow::new(IconName::User, t!("admin-users"))
                                .trailing(Trailing::Count(o.users))
                                .on_press(go(Route::Users))
                                .into_element(),
                            NavRow::new(IconName::Users, t!("admin-groups"))
                                .trailing(Trailing::Count(o.groups))
                                .on_press(go(Route::Groups))
                                .into_element(),
                            NavRow::new(IconName::Rules, t!("admin-access-rules"))
                                .trailing(if o.requests > 0 {
                                    Trailing::Badge(o.requests)
                                } else {
                                    Trailing::Count(o.rules)
                                })
                                .on_press(go(Route::Rules))
                                .into_element(),
                        ]
                        .into_iter()
                        .chain(o.asks.map(|waiting| {
                            NavRow::new(IconName::Send, t!("asks-members"))
                                .trailing(if waiting > 0 {
                                    Trailing::Badge(waiting)
                                } else {
                                    Trailing::Chevron
                                })
                                .on_press(go(Route::Asks))
                                .into_element()
                        }))
                        .chain(analytics.then(|| {
                            NavRow::new(IconName::Activity, t!("admin-analytics"))
                                .on_press(go(Route::Analytics))
                                .into_element()
                        }))
                        .collect(),
                    )
                    .into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Filter, t!("admin-dns-filter"))
                                .value(t!("count-lists", count = o.dns_lists))
                                .on_press(go(Route::DnsAdmin))
                                .into_element(),
                            NavRow::new(IconName::Globe, t!("admin-exit-nodes"))
                                .value(t!("count-active-m", count = o.exit_nodes))
                                .on_press(go(Route::ExitNodes))
                                .into_element(),
                            counted(
                                NavRow::new(IconName::Server, t!("admin-infrastructure")),
                                o.infra_warnings,
                                |n| t!("admin-count-with-warnings", n = n),
                            )
                            .on_press(go(Route::Infrastructure))
                            .into_element(),
                        ]
                        .into_iter()
                        .chain(identity.then(|| {
                            counted(
                                NavRow::new(IconName::Key, t!("admin-identity")),
                                o.providers,
                                |n| t!("admin-count-providers", n = n),
                            )
                            .on_press(go(Route::Identity))
                            .into_element()
                        }))
                        .chain(integrations_row.clone().map(|value| {
                            NavRow::new(IconName::Plug, t!("admin-integrations"))
                                .value(value)
                                .on_press(go(Route::Integrations))
                                .into_element()
                        }))
                        .chain(federation.then(|| {
                            counted(
                                NavRow::new(IconName::Share, t!("admin-federation")),
                                o.federations,
                                |n| t!("admin-count-organizations", n = n),
                            )
                            .on_press(go(Route::Federations))
                            .into_element()
                        }))
                        // Shares reach another organization only through
                        // federation; without it there is nothing to see.
                        .chain((federation || o.shares > 0).then(|| {
                            NavRow::new(IconName::Building, t!("admin-shares"))
                                .trailing(Trailing::Count(o.shares))
                                .on_press(go(Route::Shares))
                                .into_element()
                        }))
                        .chain([
                            NavRow::new(IconName::Shield, t!("admin-roles"))
                                .on_press(go(Route::Roles))
                                .into_element(),
                            if owner {
                                NavRow::new(IconName::Sliders, t!("admin-organization-settings"))
                            } else {
                                NavRow::new(IconName::Sliders, t!("admin-organization-settings"))
                                    .value(t!("admin-read-only"))
                            }
                            .on_press(go(Route::OrgSettings))
                            .into_element(),
                            NavRow::new(IconName::Login, t!("reauth-title"))
                                .on_press(go(Route::ReauthSettings))
                                .into_element(),
                        ])
                        .collect(),
                    )
                    .into_element(),
                ]
            },
        );
        page(root_header(store), body, None)
    }
}

/// `row` with `count` in words as value, or a plain link when the
/// backend has no count.
fn counted(row: NavRow, count: Option<u32>, words: fn(u32) -> String) -> NavRow {
    match count {
        Some(n) => row.value(words(n)),
        None => row,
    }
}

/// A03 / A04 Aprobaciones.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ApprovalsScreen;

impl Component for ApprovalsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let approvals = use_load(|b| b.approvals());
        let mut members = use_state(|| true);
        let busy = use_state(|| None::<(u32, bool)>);
        let body = loaded(
            &approvals.state.read(),
            p,
            move || approvals.reload(),
            |list| {
                if list.is_empty() {
                    let backend = backend.clone();
                    let offers = backend.offers(Feature::ApproveMembers);
                    let state = crate::ui::kit::StateScreen::new(
                        crate::ui::kit::Art::Done,
                        t!("admin-no-devices-waiting"),
                        t!("admin-new-joins-that-need-approval-show"),
                    );
                    // Inline when the members' setting follows it.
                    let mut empty =
                        vec![if offers { state.inline() } else { state }.into_element()];
                    if backend.offers(Feature::ApproveMembers) {
                        empty.push(
                            card(p)
                                .child(
                                    NavRow::new(
                                        IconName::Shield,
                                        t!("admin-approve-members-with-account"),
                                    )
                                    .trailing(Trailing::Toggle {
                                        on: *members.read(),
                                        locked: false,
                                    })
                                    .on_press(move || {
                                        let next = !*members.read();
                                        members.set(next);
                                        let future = backend.set_approve_members(next);
                                        crate::ui::store::detach(async move {
                                            if let Err(e) = future.await {
                                                members.set(!next);
                                                store.snack(Snack::error(
                                                    "approve-members",
                                                    t!("admin-couldn-t-change-it", e = e),
                                                ));
                                            }
                                        });
                                    }),
                                )
                                .into_element(),
                        );
                        empty.push(
                            hint(t!("admin-with-this-on-only-devices-that"), p).into_element(),
                        );
                    }
                    return empty;
                }
                let mut items = Vec::new();
                for a in list {
                    let decide = |approve: bool| {
                        let backend = backend.clone();
                        let name = a.name.clone();
                        let device = a.device;
                        let mut busy = busy;
                        move || {
                            busy.set(Some((device.0, approve)));
                            let future = backend.decide_approval(device, approve);
                            let name = name.clone();
                            crate::ui::store::detach(async move {
                                let r = future.await;
                                busy.set(None);
                                match r {
                                    Ok(()) => {
                                        approvals.reload();
                                        store.snack(Snack::success(
                                            format!("approval:{}", device.0),
                                            if approve {
                                                t!("admin-approved", name = name)
                                            } else {
                                                t!("admin-rejected", name = name)
                                            },
                                        ));
                                    }
                                    Err(e) => store.snack(Snack::error(
                                        "approval",
                                        t!("admin-couldn-t-decide", e = e),
                                    )),
                                }
                            });
                        }
                    };
                    let working = *busy.read();
                    items.push(
                        rect()
                            .width(Size::fill())
                            .padding(12.)
                            .spacing(10.)
                            .child(
                                rect()
                                    .horizontal()
                                    .content(Content::flex())
                                    .spacing(10.)
                                    .cross_align(Alignment::center())
                                    .child(tile(device_icon(a.kind), TileTone::Neutral, p))
                                    .child(
                                        rect()
                                            .width(Size::flex(1.))
                                            .spacing(2.)
                                            .child(line(a.name.clone(), 14., 600, p.ink))
                                            .child(line(
                                                t!(
                                                    "admin-code",
                                                    via = a.via,
                                                    when = a.when,
                                                    code = a.code
                                                ),
                                                12.,
                                                400,
                                                p.ink_subtle,
                                            )),
                                    ),
                            )
                            .child(pair(
                                Btn::new(t!("admin-reject"))
                                    .secondary()
                                    .loading(working == Some((a.device.0, false)))
                                    .on_press(decide(false)),
                                Btn::new(t!("admin-approve"))
                                    .loading(working == Some((a.device.0, true)))
                                    .on_press(decide(true)),
                            ))
                            .into_element(),
                    );
                }
                vec![
                    lead(t!("admin-compare-code-with-one-person-sees"), p).into_element(),
                    rows(p, items).into_element(),
                ]
            },
        );
        page(
            StackHeader::new(t!("admin-approvals"), store.back_action()),
            body,
            None,
        )
    }
}

/// A08 Usuarios.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UsersScreen;

impl Component for UsersScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let query = use_state(String::new);
        let users = use_pages(move |b, shown: &[UserSummary]| {
            b.users(query.read().clone(), shown.last().map(|u| u.id))
        });
        let failed = matches!(&*users.state.read(), Load::Failed(_));
        let mut body = Vec::new();
        if !failed {
            body.push(SearchField::new(query, t!("admin-search-users")).into_element());
        }
        body.extend(loaded(
            &users.state.read(),
            p,
            move || users.reload(),
            |list| {
                if list.items.is_empty() {
                    return vec![
                        EmptyState::new(
                            IconName::Search,
                            t!("admin-nothing-matches", read = query.read()),
                            t!("admin-try-another-name-or-email"),
                        )
                        .into_element(),
                    ];
                }
                let items = list
                    .items
                    .iter()
                    .map(|u| {
                        let id = u.id;
                        let detail = match u.state {
                            UserState::Guest => sentence(&[
                                t!("admin-no-account").into(),
                                t!("count-devices", count = u.devices),
                            ]),
                            UserState::Suspended => sentence(&[
                                u.email.clone().unwrap_or_default(),
                                t!("admin-suspended-word").into(),
                            ]),
                            UserState::Active => sentence(&[
                                u.email.clone().unwrap_or_default(),
                                t!("count-devices", count = u.devices),
                            ]),
                        };
                        let mut chips = rect().horizontal().spacing(6.).padding((4., 0., 0., 0.));
                        if u.admin {
                            chips = chips.child(
                                ChipItem::new(t!("admin-admin"))
                                    .tone(ChipTone::Selected)
                                    .icon(IconName::Shield),
                            );
                        }
                        match u.state {
                            UserState::Guest => {
                                chips = chips
                                    .child(ChipItem::new(t!("admin-guest")).tone(ChipTone::Info));
                            }
                            UserState::Suspended => {
                                chips = chips.child(
                                    ChipItem::new(t!("admin-suspended"))
                                        .tone(ChipTone::Danger)
                                        .icon(IconName::Ban),
                                );
                            }
                            UserState::Active => {}
                        }
                        for g in u.groups.iter().take(2) {
                            chips = chips.child(ChipItem::new(g.clone()).tone(ChipTone::Filled));
                        }
                        keyed(
                            id.0,
                            ResultRow::new(IconName::User, u.name.clone(), detail)
                                .avatar(u.initials.clone())
                                .extra(chips)
                                .on_press(move || store.go(Route::User(id))),
                        )
                    })
                    .collect();
                let mut out = vec![rows(p, items).into_element()];
                out.extend(show_more(users));
                out
            },
        ));
        page(
            StackHeader::new(t!("admin-users"), store.back_action()).action(
                IconName::Plus,
                t!("admin-invite-user"),
                move || store.go(Route::NewInvite),
            ),
            body,
            None,
        )
    }
}

/// A09 Usuario, A10 invitado, A23 eliminar.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserScreen {
    pub id: UserId,
}

impl Component for UserScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.id;
        let user = use_load(move |b| b.user(id));
        let mut confirm = use_state(|| false);
        let busy = use_state(|| false);
        let name_edit = use_state(String::new);
        let title = user
            .state
            .read()
            .ready()
            .map_or_else(String::new, |u| u.summary.name.clone());
        let body = loaded(
            &user.state.read(),
            p,
            move || user.reload(),
            |u| {
                let s = &u.summary;
                let guest = s.state == UserState::Guest;
                let detail = if guest {
                    vec![t!(
                        "admin-joined-with-invitation",
                        invite = u.invite.clone().unwrap_or_default(),
                        joined = u.joined
                    )]
                } else {
                    vec![
                        s.email.clone().unwrap_or_default(),
                        u.provider.clone().unwrap_or_default(),
                        u.since.clone(),
                    ]
                };
                let mut out = vec![
                    rect()
                        .horizontal()
                        .content(Content::flex())
                        .cross_align(Alignment::center())
                        .spacing(12.)
                        .padding(12.)
                        .width(Size::fill())
                        .background(p.surface)
                        .child(avatar(&s.initials, 32., p))
                        .child(
                            rect()
                                .width(Size::flex(1.))
                                .spacing(2.)
                                .child(line(s.name.clone(), 14., 600, p.ink))
                                .maybe(!sentence(&detail).is_empty(), |r| {
                                    r.child(meta(&detail, 12., p.ink_subtle))
                                }),
                        )
                        .into_element(),
                ];
                let backend_admin = backend.clone();
                let backend_suspend = backend.clone();
                if guest {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("admin-hasn-t-linked-account-yet"),
                            t!("admin-when-they-do-this-user-moves"),
                        )
                        .into_element(),
                    );
                    let backend_rename = backend.clone();
                    let mut name_edit = name_edit;
                    if name_edit.read().is_empty() {
                        name_edit.set(s.name.clone());
                    }
                    out.push(
                        TextField::new(name_edit)
                            .label(t!("admin-display-name"))
                            .helper(t!("admin-you-and-other-members-of-their"))
                            .on_submit(move || {
                                let future =
                                    backend_rename.rename_user(id, name_edit.read().clone());
                                crate::ui::store::detach(async move {
                                    store.snack(match future.await {
                                        Ok(()) => Snack::success("rename", t!("admin-name-saved")),
                                        Err(e) => Snack::error(
                                            "rename",
                                            t!("admin-couldn-t-save-it", e = e),
                                        ),
                                    });
                                });
                            })
                            .into_element(),
                    );
                    out.push(
                        rows(
                            p,
                            vec![
                                NavRow::new(IconName::Users, t!("admin-groups"))
                                    .value(s.groups.join(", "))
                                    .on_press(move || store.go(Route::Groups))
                                    .into_element(),
                                NavRow::new(IconName::Phone, t!("admin-devices"))
                                    .trailing(Trailing::Count(s.devices))
                                    .on_press(move || store.go(Route::Users))
                                    .into_element(),
                                NavRow::new(IconName::Trash, t!("admin-delete-user"))
                                    .destructive()
                                    .on_press(move || confirm.set(true))
                                    .into_element(),
                            ],
                        )
                        .into_element(),
                    );
                    return out;
                }
                out.push(section(t!("admin-groups"), p).into_element());
                let mut chips = rect()
                    .horizontal()
                    .content(Content::wrap_spacing(6.))
                    .spacing(6.)
                    .width(Size::fill());
                for g in &s.groups {
                    chips = chips.child(ChipItem::new(g.clone()).tone(ChipTone::Filled));
                }
                chips = chips.child(AddLink {
                    label: t!("admin-add").into(),
                    on_press: Action::new(move || store.go(Route::Groups)),
                });
                out.push(chips.into_element());
                out.push(section(t!("admin-devices"), p).into_element());
                if u.devices.is_empty() {
                    out.push(hint(t!("admin-has-no-devices-on-network"), p).into_element());
                } else {
                    out.push(
                        rows(
                            p,
                            u.devices
                                .iter()
                                .map(|d| person_device_row(id, d, store))
                                .collect(),
                        )
                        .into_element(),
                    );
                }
                let admin = s.admin;
                let suspended = s.state == UserState::Suspended;
                let can_suspend = backend_suspend.offers(Feature::SuspendUser);
                out.push(
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Shield, t!("admin-is-admin"))
                                .trailing(Trailing::Toggle {
                                    on: admin,
                                    locked: false,
                                })
                                .on_press(move || {
                                    let future = backend_admin.set_user_admin(id, !admin);
                                    crate::ui::store::detach(async move {
                                        match future.await {
                                            Ok(()) => {
                                                user.reload();
                                                store.snack(Snack::success(
                                                    "admin",
                                                    if admin {
                                                        t!("admin-no-longer-admin")
                                                    } else {
                                                        t!("admin-now-admin")
                                                    },
                                                ));
                                            }
                                            Err(e) => store.snack(Snack::error(
                                                "admin",
                                                t!("admin-couldn-t-change-it", e = e),
                                            )),
                                        }
                                    });
                                })
                                .into_element(),
                        ]
                        .into_iter()
                        .chain(can_suspend.then(|| {
                            NavRow::new(
                                IconName::Ban,
                                if suspended {
                                    t!("admin-restore-access")
                                } else {
                                    t!("admin-suspend-access")
                                },
                            )
                            .on_press(move || {
                                let future = backend_suspend.suspend_user(id, !suspended);
                                crate::ui::store::detach(async move {
                                    match future.await {
                                        Ok(()) => {
                                            user.reload();
                                            store.snack(Snack::success(
                                                "suspend",
                                                if suspended {
                                                    t!("admin-access-restored")
                                                } else {
                                                    t!("admin-access-suspended")
                                                },
                                            ));
                                        }
                                        Err(e) => store.snack(Snack::error(
                                            "suspend",
                                            t!("admin-couldn-t-change-it", e = e),
                                        )),
                                    }
                                });
                            })
                            .into_element()
                        }))
                        .chain([NavRow::new(IconName::Trash, t!("admin-delete-user"))
                            .destructive()
                            .on_press(move || confirm.set(true))
                            .into_element()])
                        .collect(),
                    )
                    .into_element(),
                );
                out
            },
        );
        let who = user.state.read().ready().map(|u| {
            (
                u.summary
                    .email
                    .clone()
                    .unwrap_or_else(|| u.summary.name.clone()),
                u.summary.devices,
            )
        });
        page(StackHeader::new(title, store.back_action()), body, None).maybe_child(
            (*confirm.read())
                .then_some(())
                .zip(who)
                .map(|((), (who, devices))| {
                    let backend = backend.clone();
                    ConfirmDialog {
                        title: t!("admin-delete", who = who),
                        body: t!(
                            "admin-their-device-disconnects-and-loses-access",
                            devices = devices
                        ),
                        confirm: t!("admin-delete-2").into(),
                        danger: true,
                        busy: *busy.read(),
                        on_confirm: Action::new(move || {
                            let future = backend.delete_user(id);
                            run(busy, future, move |r| {
                                confirm.set(false);
                                match r {
                                    Ok(()) => {
                                        store.back();
                                        store.bump();
                                        store.snack(Snack::success(
                                            "delete",
                                            t!("admin-user-deleted"),
                                        ));
                                    }
                                    Err(e) => store.snack(Snack::error(
                                        "delete",
                                        t!("admin-couldn-t-delete-it", e = e),
                                    )),
                                }
                            });
                        }),
                        on_cancel: Action::new(move || confirm.set(false)),
                    }
                }),
        )
    }
}

/// A11 Grupos.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupsScreen;

impl Component for GroupsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let query = use_state(String::new);
        let groups = use_pages(move |b, shown: &[GroupSummary]| {
            b.groups(query.read().clone(), shown.last().map(|g| g.id))
        });
        let failed = matches!(&*groups.state.read(), Load::Failed(_));
        let mut body = Vec::new();
        if !failed {
            body.push(SearchField::new(query, t!("invites-search-groups")).into_element());
        }
        body.extend(loaded(
            &groups.state.read(),
            p,
            move || groups.reload(),
            |list| {
                if list.items.is_empty() && !query.read().is_empty() {
                    return vec![
                        EmptyState::new(
                            IconName::Search,
                            t!("admin-nothing-matches", read = query.read()),
                            t!("admin-try-another-name"),
                        )
                        .into_element(),
                    ];
                }
                let items = list
                    .items
                    .iter()
                    .map(|g| {
                        let id = g.id;
                        let mut parts = vec![if g.people > 0 {
                            t!("count-people", count = g.people)
                        } else {
                            t!("count-devices", count = g.devices)
                        }];
                        parts.push(match g.rules {
                            0 => t!("admin-no-rules").into(),
                            1 => t!("admin-1-rule").into(),
                            n => t!("admin-rules", n = n),
                        });
                        if let Some(dns) = &g.dns_profile {
                            parts.push(format!("DNS {}", dns.to_lowercase()));
                        }
                        keyed(
                            id.0,
                            ResultRow::new(IconName::Users, g.name.clone(), sentence(&parts))
                                .on_press(move || store.go(Route::Group(id))),
                        )
                    })
                    .collect();
                let mut out = vec![rows(p, items).into_element()];
                out.extend(show_more(groups));
                out.push(
                    hint(t!("admin-group-brings-people-or-devices-together"), p).into_element(),
                );
                out
            },
        ));
        let backend = use_backend();
        let look = use_look();
        let mut creating = use_state(|| false);
        let name = use_state(String::new);
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        page(
            StackHeader::new(t!("admin-groups"), store.back_action()).action(
                IconName::Plus,
                t!("admin-new-group"),
                move || {
                    let (mut name, mut error) = (name, error);
                    name.set(String::new());
                    error.set(None);
                    creating.set(true);
                },
            ),
            body,
            None,
        )
        .maybe(*creating.read(), |r| {
            let create = move || {
                let mut error = error;
                let wanted = name.read().trim().to_owned();
                if wanted.is_empty() {
                    error.set(Some(t!("admin-give-group-name").into()));
                    return;
                }
                let future = backend.create_group(wanted);
                run(busy, future, move |r| match r {
                    Ok(id) => {
                        creating.set(false);
                        groups.reload();
                        store.bump();
                        store.snack(Snack::success("group", t!("admin-group-created")));
                        store.go(Route::Group(id));
                    }
                    Err(e) => error.set(Some(e.to_string())),
                });
            };
            let submit = create.clone();
            let content = rect()
                .width(Size::fill())
                .spacing(16.)
                .child(line(t!("admin-new-group"), 16., 600, p.ink))
                .child(
                    TextField::new(name)
                        .label(t!("admin-name"))
                        .placeholder(t!("admin-for-example-devs"))
                        .helper(t!("admin-then-you-add-people-and-use"))
                        .error(error.read().clone())
                        .auto_focus()
                        .on_submit(submit),
                )
                .child(pair(
                    Btn::new(t!("admin-cancel"))
                        .secondary()
                        .on_press(move || creating.set(false)),
                    Btn::new(t!("admin-create-group"))
                        .loading(*busy.read())
                        .on_press(create),
                ));
            r.child(modal(
                p,
                look.form.is_phone(),
                Action::new(move || creating.set(false)),
                content.into_element(),
            ))
        })
    }
}

/// A12 Grupo.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupScreen {
    pub id: GroupId,
}

impl Component for GroupScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.id;
        let group = use_load(move |b| b.group(id));
        let name = use_state(String::new);
        let mut confirm = use_state(|| false);
        let busy = use_state(|| false);
        // Members past the first page, as they are asked for.
        let more_members = use_state(Vec::<String>::new);
        let reading = use_state(|| false);
        let title = group
            .state
            .read()
            .ready()
            .map_or_else(String::new, |g| g.summary.name.clone());
        let body = loaded(
            &group.state.read(),
            p,
            move || group.reload(),
            |g| {
                let mut name = name;
                if name.read().is_empty() {
                    name.set(g.summary.name.clone());
                }
                let mut members = rect()
                    .horizontal()
                    .content(Content::wrap_spacing(6.))
                    .spacing(6.)
                    .width(Size::fill());
                let extra_members = more_members.read();
                for m in g.members.iter().chain(extra_members.iter()) {
                    members = members.child(ChipItem::new(m.clone()).tone(ChipTone::Filled));
                }
                let shown = g.members.len() + extra_members.len();
                let extra = g
                    .members_total
                    .saturating_sub(u32::try_from(shown).unwrap_or(u32::MAX));
                if extra > 0 {
                    let backend = backend.clone();
                    members = members.child(
                        ChipItem::new(t!("admin-more", extra = extra))
                            .tone(ChipTone::Filled)
                            .on_press(move || {
                                if *reading.peek() {
                                    return;
                                }
                                let mut more_members = more_members;
                                let next = backend.group_members(id, shown);
                                run(reading, next, move |answer| match answer {
                                    Ok(page) => more_members.write().extend(page.items),
                                    Err(e) => store.snack(Snack::error("group", e.to_string())),
                                });
                            }),
                    );
                }
                // The directory decides who is in it (S12).
                if g.managed_by.is_none() {
                    members = members.child(AddLink {
                        label: t!("admin-add").into(),
                        on_press: Action::new(move || store.go(Route::Users)),
                    });
                }
                let rename = {
                    let backend = backend.clone();
                    let current = g.summary.name.clone();
                    move || {
                        let wanted = name.read().trim().to_owned();
                        if wanted.is_empty() || wanted == current {
                            return;
                        }
                        let future = backend.rename_group(id, wanted);
                        crate::ui::store::detach(async move {
                            match future.await {
                                Ok(()) => {
                                    group.reload();
                                    store.bump();
                                    store.snack(Snack::success("group", t!("admin-name-saved")));
                                }
                                Err(e) => store.snack(Snack::error(
                                    "group",
                                    t!("admin-couldn-t-rename-it", e = e),
                                )),
                            }
                        });
                    }
                };
                let field = TextField::new(name)
                    .label(t!("admin-name"))
                    .on_submit(rename);
                let field = if g.zone.is_empty() {
                    field.helper(t!("admin-enter-saves-name"))
                } else {
                    field.helper(t!("admin-it-s-also-its-dns-zone", zone = g.zone))
                };
                let mut out = vec![
                    field.into_element(),
                    section(t!("admin-members", value = g.members_total), p).into_element(),
                    members.into_element(),
                ];
                if let Some(provider) = &g.managed_by {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("scim-managed-by", provider = provider),
                            t!("scim-managed-by-body", provider = provider),
                        )
                        .into_element(),
                    );
                }
                out.push(section(t!("admin-rules-that-use-it"), p).into_element());
                if g.rules.is_empty() {
                    out.push(hint(t!("admin-no-rule-uses-this-group-its"), p).into_element());
                }
                for rule in &g.rules {
                    out.push(
                        RuleCard::new(rule.clone())
                            .mode(CardMode::Plain)
                            .into_element(),
                    );
                }
                out.push(
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Filter, t!("admin-dns-profile"))
                                .value(
                                    g.summary
                                        .dns_profile
                                        .clone()
                                        .unwrap_or_else(|| t!("admin-none").into()),
                                )
                                .on_press(move || store.go(Route::DnsGroup(id)))
                                .into_element(),
                            NavRow::new(IconName::Trash, t!("admin-delete-group"))
                                .destructive()
                                .on_press(move || confirm.set(true))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                );
                out
            },
        );
        let group_name = title.clone();
        page(StackHeader::new(title, store.back_action()), body, None).maybe(*confirm.read(), |r| {
            r.child(ConfirmDialog {
                title: t!("admin-delete-group-2", group_name = group_name),
                body: t!("admin-rules-that-use-it-stop-applying").into(),
                confirm: t!("admin-delete-2").into(),
                danger: true,
                busy: *busy.read(),
                on_confirm: Action::new(move || {
                    let future = backend.delete_group(id);
                    run(busy, future, move |r| {
                        confirm.set(false);
                        match r {
                            Ok(()) => {
                                store.back();
                                store.bump();
                                store.snack(Snack::success("group", t!("admin-group-deleted")));
                            }
                            Err(e) => store.snack(Snack::error(
                                "group",
                                t!("admin-couldn-t-delete-it", e = e),
                            )),
                        }
                    });
                }),
                on_cancel: Action::new(move || confirm.set(false)),
            })
        })
    }
}

/// One device of a person on A09: opens it to rename or revoke it.
fn person_device_row(user: UserId, device: &MyDevice, store: Store) -> Element {
    let id = device.id;
    let mut detail = Vec::new();
    if device.this_device {
        detail.push(t!("admin-this-device").to_owned());
    }
    if !device.os.is_empty() {
        detail.push(device.os.clone());
    }
    keyed(
        id.0,
        ResultRow::new(
            device_icon(device.kind),
            device.name.clone(),
            sentence(&detail),
        )
        .on_press(move || store.go(Route::PersonDevice { user, device: id })),
    )
}

/// Dispositivo de una persona (from A09): rename or revoke it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PersonDeviceScreen {
    pub user: UserId,
    pub device: DeviceId,
}

impl Component for PersonDeviceScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let (user_id, device_id) = (self.user, self.device);
        let user = use_load(move |b| b.user(user_id));
        let name = use_state(String::new);
        let mut confirm = use_state(|| false);
        let busy = use_state(|| false);
        let found = user.state.read().ready().map(|u| {
            (
                u.summary.name.clone(),
                u.devices.iter().find(|d| d.id == device_id).cloned(),
            )
        });
        let title = found
            .as_ref()
            .and_then(|(_, d)| d.as_ref().map(|d| d.name.clone()))
            .unwrap_or_default();
        let rename_backend = backend.clone();
        let body = loaded(
            &user.state.read(),
            p,
            move || user.reload(),
            |u| {
                let Some(device) = u.devices.iter().find(|d| d.id == device_id) else {
                    return vec![
                        EmptyState::new(
                            IconName::Laptop,
                            t!("admin-no-longer-on-network"),
                            t!("admin-this-device-was-revoked-or-deleted"),
                        )
                        .into_element(),
                    ];
                };
                let mut name = name;
                if name.read().is_empty() {
                    name.set(device.name.clone());
                }
                let current = device.name.clone();
                let backend = rename_backend.clone();
                let rename = move || {
                    let wanted = name.read().trim().to_owned();
                    if wanted.is_empty() || wanted == current {
                        return;
                    }
                    let future = backend.rename_device(device_id, wanted);
                    crate::ui::store::detach(async move {
                        match future.await {
                            Ok(()) => {
                                user.reload();
                                store.bump();
                                store.snack(Snack::success("device", t!("admin-name-saved")));
                            }
                            Err(e) => store.snack(Snack::error(
                                "device",
                                t!("admin-couldn-t-rename-it", e = e),
                            )),
                        }
                    });
                };
                let mut detail = vec![t!("admin-s", summary = u.summary.name)];
                if !device.os.is_empty() {
                    detail.push(device.os.clone());
                }
                vec![
                    rect()
                        .horizontal()
                        .content(Content::flex())
                        .cross_align(Alignment::center())
                        .spacing(12.)
                        .padding(12.)
                        .width(Size::fill())
                        .background(p.surface)
                        .child(tile(device_icon(device.kind), TileTone::Neutral, p))
                        .child(
                            rect()
                                .width(Size::flex(1.))
                                .spacing(2.)
                                .child(line(device.name.clone(), 14., 600, p.ink))
                                .child(meta(&detail, 12., p.ink_subtle)),
                        )
                        .into_element(),
                    TextField::new(name)
                        .label(t!("admin-device-name"))
                        .helper(t!("admin-lowercase-letters-numbers-and-hyphens-enter"))
                        .on_submit(rename)
                        .into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Trash, t!("admin-revoke-device"))
                                .destructive()
                                .on_press(move || confirm.set(true))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    hint(t!("admin-revoking-it-disconnects-it-right-away"), p).into_element(),
                ]
            },
        );
        let owner = found.map(|(owner, _)| owner).unwrap_or_default();
        let device_name = title.clone();
        page(StackHeader::new(title, store.back_action()), body, None).maybe(*confirm.read(), |r| {
            r.child(ConfirmDialog {
                title: t!("admin-revoke", device_name = device_name),
                body: t!("admin-s-device-disconnects-and-loses-access", owner = owner),
                confirm: t!("admin-revoke-2").into(),
                danger: true,
                busy: *busy.read(),
                on_confirm: Action::new(move || {
                    let future = backend.revoke_device(device_id);
                    run(busy, future, move |r| {
                        confirm.set(false);
                        match r {
                            Ok(()) => {
                                store.back();
                                store.bump();
                                store.snack(Snack::success("device", t!("admin-device-revoked")));
                            }
                            Err(e) => store.snack(Snack::error(
                                "device",
                                t!("admin-couldn-t-revoke-it", e = e),
                            )),
                        }
                    });
                }),
                on_cancel: Action::new(move || confirm.set(false)),
            })
        })
    }
}

/// Ajustes de la organización: owners change them, other roles read them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OrgSettingsScreen;

impl Component for OrgSettingsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let settings = use_load(|b| b.org_settings());
        let stale = use_state(String::new);
        let expiry = use_state(String::new);
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        let mut confirm_lock = use_state(|| false);
        let owner = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.admin)
            .is_some_and(|roles| roles.owner);
        let current = settings.state.read().ready().copied();
        // Saves one toggle of the settings and reloads them.
        let save = {
            let backend = backend.clone();
            move |next: OrgSettings| {
                let future = backend.set_org_settings(next);
                crate::ui::store::detach(async move {
                    match future.await {
                        Ok(_) => settings.reload(),
                        Err(e) => store.snack(Snack::error(
                            "settings",
                            t!("admin-couldn-t-change-it", e = e),
                        )),
                    }
                });
            }
        };
        let body = loaded(
            &settings.state.read(),
            p,
            move || settings.reload(),
            |s| {
                let (mut stale, mut expiry) = (stale, expiry);
                if stale.read().is_empty() {
                    stale.set(s.posture_stale_hours.to_string());
                }
                if expiry.read().is_empty() {
                    expiry.set(s.request_expiry_days.to_string());
                }
                let base = *s;
                let tokens = base.people_admins_create_tokens;
                let backend = backend.clone();
                let field = |value: State<String>, label: &str, helper: &str| {
                    let field = TextField::new(value).label(label).helper(helper);
                    if owner { field } else { field.read_only() }
                };
                let mut out = vec![
                    field(
                        stale,
                        t!("admin-posture-expires-after-hours"),
                        t!("admin-older-posture-report-counts-as-not"),
                    )
                    .error(error.read().clone())
                    .into_element(),
                    field(
                        expiry,
                        t!("admin-requests-expire-after-days"),
                        t!("admin-from-1-to-90-expired-request"),
                    )
                    .into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Key, t!("admin-people-admins-create-tokens"))
                                .trailing(Trailing::Toggle {
                                    on: tokens,
                                    locked: !owner,
                                })
                                .enabled(owner)
                                .on_press(move || {
                                    let future = backend.set_org_settings(OrgSettings {
                                        people_admins_create_tokens: !tokens,
                                        ..base
                                    });
                                    crate::ui::store::detach(async move {
                                        match future.await {
                                            Ok(_) => settings.reload(),
                                            Err(e) => store.snack(Snack::error(
                                                "settings",
                                                t!("admin-couldn-t-change-it", e = e),
                                            )),
                                        }
                                    });
                                })
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    hint(t!("admin-with-this-on-whoever-has-people"), p).into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Lock, t!("admin-connection-lock"))
                                .trailing(Trailing::Toggle {
                                    on: base.lock_connection,
                                    locked: !owner,
                                })
                                .enabled(owner)
                                .on_press({
                                    let save = save.clone();
                                    move || {
                                        if base.lock_connection {
                                            save(OrgSettings {
                                                lock_connection: false,
                                                ..base
                                            });
                                        } else {
                                            confirm_lock.set(true);
                                        }
                                    }
                                })
                                .into_element(),
                            NavRow::new(IconName::ShieldCheck, t!("admin-exempt-administrators"))
                                .trailing(Trailing::Toggle {
                                    on: base.lock_exempts_admins,
                                    locked: !owner || !base.lock_connection,
                                })
                                .enabled(owner && base.lock_connection)
                                .on_press({
                                    let save = save.clone();
                                    move || {
                                        save(OrgSettings {
                                            lock_exempts_admins: !base.lock_exempts_admins,
                                            ..base
                                        });
                                    }
                                })
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    hint(t!("admin-connection-lock-hint"), p).into_element(),
                ];
                if !owner {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("admin-read-only"),
                            t!("admin-only-owner-changes-organization-s-settings"),
                        )
                        .into_element(),
                    );
                }
                out
            },
        );
        let bar = current.filter(|_| owner).map(|base| {
            action_bar(
                None,
                vec![
                    Btn::new(t!("admin-save"))
                        .fill()
                        .loading(*busy.read())
                        .on_press(move || {
                            let mut error = error;
                            let (Ok(hours), Ok(days)) = (
                                stale.read().trim().parse::<u32>(),
                                expiry.read().trim().parse::<u32>(),
                            ) else {
                                error.set(Some(t!("admin-type-whole-numbers").into()));
                                return;
                            };
                            error.set(None);
                            let future = backend.set_org_settings(OrgSettings {
                                posture_stale_hours: hours,
                                request_expiry_days: days,
                                ..base
                            });
                            run(busy, future, move |r| match r {
                                Ok(_) => {
                                    settings.reload();
                                    store.snack(Snack::success(
                                        "settings",
                                        t!("admin-settings-saved"),
                                    ));
                                }
                                Err(e) => error.set(Some(e.to_string())),
                            });
                        })
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        let lock_now = current.filter(|_| *confirm_lock.read()).map(|base| {
            let save = save.clone();
            Action::new(move || {
                confirm_lock.set(false);
                save(OrgSettings {
                    lock_connection: true,
                    ..base
                });
            })
        });
        page(
            StackHeader::new(t!("admin-organization-settings"), store.back_action()),
            body,
            bar,
        )
        .maybe_child(lock_now.map(|on_confirm| ConfirmDialog {
            title: t!("admin-lock-members-connection").into(),
            body: t!("admin-lock-members-connection-body").into(),
            confirm: t!("admin-lock").into(),
            danger: false,
            busy: false,
            on_confirm,
            on_cancel: Action::new(move || confirm_lock.set(false)),
        }))
    }
}

/// A18 Infraestructura.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InfrastructureScreen;

impl Component for InfrastructureScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let infra = use_load(|b| b.infrastructure());
        let body = loaded(
            &infra.state.read(),
            p,
            move || infra.reload(),
            |i| {
                let node_row = |n: &crate::backend::InfraNode, icon: IconName| {
                    InfraRow {
                        name: n.name.clone(),
                        detail: n.detail.clone(),
                        path: n.path.clone(),
                        icon,
                    }
                    .into_element()
                };
                let mut out = vec![
                    section(t!("admin-coordinators"), p).into_element(),
                    rows(
                        p,
                        i.coordinators
                            .iter()
                            .map(|n| node_row(n, IconName::Server))
                            .collect(),
                    )
                    .into_element(),
                ];
                if !i.relays.is_empty() {
                    out.push(section(t!("admin-relays-and-exit-nodes"), p).into_element());
                    out.push(
                        rows(
                            p,
                            i.relays
                                .iter()
                                .map(|n| {
                                    node_row(
                                        n,
                                        if n.exit {
                                            IconName::Exit
                                        } else {
                                            IconName::Route
                                        },
                                    )
                                })
                                .collect(),
                        )
                        .into_element(),
                    );
                }
                if let Some(down) = &i.warning {
                    out.push(
                        Banner::new(
                            Tone::Warning,
                            t!("admin-isn-t-responding", down = down),
                            t!("admin-devices-that-used-it-as-exit"),
                        )
                        .action(t!("admin-see-details"), move || store.go(Route::ExitNodes))
                        .into_element(),
                    );
                }
                out
            },
        );
        page(
            StackHeader::new(t!("admin-infrastructure"), store.back_action()),
            body,
            None,
        )
    }
}

#[derive(Clone, PartialEq)]
struct InfraRow {
    name: String,
    detail: String,
    path: crate::backend::PeerPath,
    icon: IconName,
}

impl Component for InfraRow {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let parts: Vec<String> = self.detail.split(", ").map(str::to_owned).collect();
        rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .height(Size::px(
                60. + crate::ui::kit::grow(14.) + crate::ui::kit::grow(12.),
            ))
            .padding((0., 12.))
            .child(status_mark(&self.path, p))
            .child(tile(self.icon, TileTone::Neutral, p))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(meta(
                        &self.name.split(", ").map(str::to_owned).collect::<Vec<_>>(),
                        14.,
                        p.ink,
                    ))
                    .child(meta(&parts, 12., p.ink_subtle)),
            )
            .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle))
    }
}

/// A19 Identidad.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IdentityScreen;

impl Component for IdentityScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let editable = use_backend().offers(Feature::EditIdentityProviders);
        let identity = use_load(|b| b.identity());
        let mut invites = use_state(|| true);
        let body = loaded(
            &identity.state.read(),
            p,
            move || identity.reload(),
            |i| {
                let mut items: Vec<Element> = i
                    .providers
                    .iter()
                    .map(|pr| {
                        let row = ResultRow::new(IconName::Key, pr.name.clone(), pr.detail.clone());
                        if editable {
                            row.on_press(move || store.go(Route::NewProvider))
                        } else {
                            row.end(ResultEnd::Nothing)
                        }
                        .into_element()
                    })
                    .collect();
                if !editable {
                    if items.is_empty() {
                        return vec![lead(t!("admin-no-providers"), p).into_element()];
                    }
                    return vec![
                        rows(p, items).into_element(),
                        hint(t!("admin-providers-are-set-on-the-server"), p).into_element(),
                    ];
                }
                items.push(
                    NavRow::new(
                        IconName::Ticket,
                        t!("admin-allow-invitations-without-account"),
                    )
                    .trailing(Trailing::Toggle {
                        on: *invites.read(),
                        locked: false,
                    })
                    .on_press(move || {
                        let next = !*invites.read();
                        invites.set(next);
                    })
                    .into_element(),
                );
                vec![
                    rows(p, items).into_element(),
                    hint(t!("admin-no-provider-is-required-accounts-don"), p).into_element(),
                ]
            },
        );
        let header = StackHeader::new(t!("admin-identity"), store.back_action());
        let header = if editable {
            header.action(IconName::Plus, t!("admin-add-provider"), move || {
                store.go(Route::NewProvider);
            })
        } else {
            header
        };
        page(header, body, None)
    }
}

/// A20 Agregar proveedor OIDC.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewProviderScreen;

impl Component for NewProviderScreen {
    fn render(&self) -> impl IntoElement {
        let store = use_store();
        let backend = use_backend();
        let name = use_state(|| "Acme SSO".to_owned());
        let issuer = use_state(|| "https://sso.acme.example".to_owned());
        let client = use_state(|| "acequia-prod".to_owned());
        let secret = use_state(String::new);
        let busy = use_state(|| false);
        let mut error = use_state(|| None::<String>);
        let save = move || {
            let future = backend.save_provider(NewProvider {
                name: name.read().clone(),
                issuer: issuer.read().clone(),
                client_id: client.read().clone(),
                client_secret: secret.read().clone(),
            });
            run(busy, future, move |r| match r {
                Ok(()) => {
                    error.set(None);
                    store.back();
                    store.snack(Snack::success("provider", t!("admin-provider-saved")));
                }
                Err(e) => error.set(Some(e.to_string())),
            });
        };
        let body = vec![
            TextField::new(name)
                .label(t!("admin-display-name"))
                .helper(t!("admin-this-is-how-it-shows-on"))
                .into_element(),
            TextField::new(issuer)
                .label(t!("admin-issuer"))
                .helper(t!("admin-acequia-reads-configuration-from-well-known"))
                .error(error.read().clone())
                .into_element(),
            TextField::new(client)
                .label(t!("admin-client-id"))
                .into_element(),
            TextField::new(secret)
                .label(t!("admin-client-secret"))
                .password()
                .helper(t!("admin-it-s-stored-encrypted-on-coordinator"))
                .into_element(),
            pair(
                Btn::new(t!("admin-test")).secondary().on_press(move || {
                    store.snack(Snack::success("probe", t!("admin-issuer-answered")));
                }),
                Btn::new(t!("admin-save"))
                    .loading(*busy.read())
                    .on_press(save),
            )
            .into_element(),
        ];
        page(
            StackHeader::new(t!("admin-oidc-provider"), store.back_action()),
            body,
            None,
        )
    }
}

/// A21 Federación.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FederationsScreen;

impl Component for FederationsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let list = use_load(|b| b.federations());
        let body = loaded(
            &list.state.read(),
            p,
            move || list.reload(),
            |feds| {
                let mut out =
                    vec![lead(t!("admin-connect-parts-of-your-network-with"), p).into_element()];
                for f in feds {
                    let chip = if f.active {
                        ChipItem::new(t!("admin-federation-active")).tone(ChipTone::Filled)
                    } else {
                        ChipItem::new(t!("admin-pending")).tone(ChipTone::Warning)
                    };
                    out.push(
                        card(p)
                            .child(
                                ResultRow::new(IconName::Share, f.domain.clone(), f.detail.clone())
                                    .extra(rect().padding((4., 0., 0., 0.)).child(chip))
                                    .on_press(move || store.go(Route::Shares)),
                            )
                            .into_element(),
                    );
                }
                out
            },
        );
        page(
            StackHeader::new(t!("admin-federation"), store.back_action()).action(
                IconName::Plus,
                t!("admin-new-federation"),
                move || store.go(Route::NewFederation),
            ),
            body,
            None,
        )
    }
}

/// A22 Nueva federación.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewFederationScreen;

impl Component for NewFederationScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let code = use_state(|| "ACQF-cliente.example-8D2F".to_owned());
        let preview = use_state(|| None::<crate::backend::FederationPreview>);
        let mut shared = use_state(|| vec![GroupId(11)]);
        let mut error = use_state(|| None::<String>);
        let busy = use_state(|| false);
        let backend_preview = backend.clone();
        use_side_effect(move || {
            let value = code.read().clone();
            let future = backend_preview.preview_federation(value);
            let mut preview = preview;
            crate::ui::store::detach(async move {
                match future.await {
                    Ok(p) => {
                        preview.set(Some(p));
                        error.set(None);
                    }
                    Err(e) => {
                        preview.set(None);
                        error.set(Some(e.to_string()));
                    }
                }
            });
        });
        let mut body = vec![
            TextField::new(code)
                .label(t!("admin-other-organization-s-code"))
                .helper(t!("admin-their-admin-sends-it-to-you"))
                .error(error.read().clone())
                .into_element(),
        ];
        if let Some(pv) = preview.read().clone() {
            body.push(section(t!("admin-check-fingerprint-with-their-admin"), p).into_element());
            body.push(
                card(p)
                    .padding(14.)
                    .spacing(4.)
                    .cross_align(Alignment::center())
                    .child(text(pv.fingerprint.clone(), 18., 700, p.ink).letter_spacing(1.))
                    .child(meta(
                        &[t!("admin-organization-key-of", domain = pv.domain)],
                        12.,
                        p.ink_subtle,
                    ))
                    .into_element(),
            );
            body.push(section(t!("admin-what-you-share"), p).into_element());
            let mut chips = rect()
                .horizontal()
                .content(Content::wrap_spacing(6.))
                .spacing(6.)
                .width(Size::fill());
            for (gid, name) in &pv.shareable {
                let on = shared.read().contains(gid);
                let gid = *gid;
                chips = chips.child(
                    ChipItem::new(name.clone())
                        .tone(if on {
                            ChipTone::Selected
                        } else {
                            ChipTone::Outline
                        })
                        .on_press(move || {
                            let mut list = shared.write();
                            if on {
                                list.retain(|g| *g != gid);
                            } else {
                                list.push(gid);
                            }
                        }),
                );
            }
            body.push(chips.into_element());
            let backend = backend;
            body.push(
                pair(
                    Btn::new(t!("admin-cancel"))
                        .secondary()
                        .on_press(move || store.back()),
                    Btn::new(t!("admin-fingerprint-matches"))
                        .loading(*busy.read())
                        .on_press(move || {
                            let future = backend
                                .confirm_federation(code.read().clone(), shared.read().clone());
                            run(busy, future, move |r| {
                                if r.is_ok() {
                                    store.back();
                                    store.snack(Snack::success(
                                        "federation",
                                        t!("admin-federation-requested-other-side-still-has"),
                                    ));
                                }
                            });
                        }),
                )
                .into_element(),
            );
        }
        page(
            StackHeader::new(t!("admin-new-federation"), store.back_action()),
            body,
            None,
        )
    }
}

/// A17 Filtro DNS (admin): profiles, allowed domains, enforcement.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsAdminScreen;

impl Component for DnsAdminScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let dns = use_load(|b| b.dns_profiles());
        let mut enforced = use_state(|| None::<bool>);
        let body = loaded(
            &dns.state.read(),
            p,
            move || dns.reload(),
            |d| {
                let profiles: Vec<Element> = d
                    .profiles
                    .iter()
                    .map(|pr| {
                        let mut chips = rect().horizontal().spacing(6.).padding((4., 0., 0., 0.));
                        for (_, g) in &pr.groups {
                            chips = chips.child(ChipItem::new(g.clone()).tone(ChipTone::Filled));
                        }
                        let first = pr.groups.first().map(|(id, _)| *id);
                        ResultRow::new(IconName::Filter, pr.name.clone(), pr.summary.clone())
                            .extra(chips)
                            .on_press(move || {
                                if let Some(id) = first {
                                    store.go(Route::DnsGroup(id));
                                }
                            })
                            .into_element()
                    })
                    .collect();
                let groups: Vec<Element> = d
                    .groups
                    .iter()
                    .map(|g| {
                        let id = g.id;
                        let detail = if g.allowed > 0 {
                            t!(
                                "admin-allowed",
                                filter = g.filter,
                                value = t!("count-domains", count = g.allowed)
                            )
                        } else {
                            g.filter.clone()
                        };
                        ResultRow::new(IconName::Users, g.name.clone(), detail)
                            .on_press(move || store.go(Route::DnsGroup(id)))
                            .into_element()
                    })
                    .collect();
                let mut settings = Vec::new();
                if let Some(waiting) = d.unblock_requests {
                    settings.push(
                        NavRow::new(IconName::Bell, t!("admin-unblock-requests"))
                            .trailing(Trailing::Badge(waiting))
                            .into_element(),
                    );
                }
                if let Some(saved) = d.enforced {
                    let on = enforced.read().unwrap_or(saved);
                    settings.push(
                        NavRow::new(IconName::Lock, t!("admin-require-filter-can-t-be-paused"))
                            .trailing(Trailing::Toggle { on, locked: false })
                            .on_press(move || enforced.set(Some(!on)))
                            .into_element(),
                    );
                }
                let mut out = Vec::new();
                if !profiles.is_empty() {
                    out.push(section(t!("admin-profiles"), p).into_element());
                    out.push(rows(p, profiles).into_element());
                }
                out.push(section(t!("admin-by-group"), p).into_element());
                if groups.is_empty() {
                    out.push(hint(t!("admin-no-group-filters-yet"), p).into_element());
                } else {
                    out.push(rows(p, groups).into_element());
                    out.push(hint(t!("admin-other-groups-filter-nothing"), p).into_element());
                }
                if !settings.is_empty() {
                    out.push(rows(p, settings).into_element());
                }
                out
            },
        );
        page(
            StackHeader::new(t!("admin-dns-filter"), store.back_action()),
            body,
            None,
        )
    }
}
