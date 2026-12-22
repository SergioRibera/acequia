//! Invitations (admin): A05 list, A06 new invite with the I01 to I03
//! pickers, A07 created (Mo05 on phones) with the link and its QR code.

use acequia_i18n::t;
use std::cell::Cell;
use std::time::{Duration, SystemTime};

use freya::prelude::*;

use super::{loaded, page};
use crate::backend::{
    BackendError, GroupId, GroupSummary, Invite, InviteFor, InviteState, InviteUses, NewInvite,
    UserId, UserState, UserSummary,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Btn, ChipItem, ChipTone, ConfirmDialog, DetailRow, DetailValue, GoneTone, InviteLink,
    LinkState, Mark, NavRow, PickKind, PickMode, PickerField, PickerRow, QrCard, QrState,
    RadioOption, SearchField, Segmented, SelectCard, Snack, StackHeader, TextField, Trailing,
    keyed, line, mono, rows, stack_bar, text,
};
use crate::ui::nav::Route;
use crate::ui::shell::use_platform;
use crate::ui::store::{Store, run, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// Who an invite is for while it is being written.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Who {
    /// A new placeholder with a name (I01).
    #[default]
    NewPerson,
    /// Someone already in the network (I02).
    Existing,
    /// An anonymous guest per use.
    Guest,
}

/// The invite being written on A06 and its pickers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InviteDraft {
    pub who: Who,
    pub name: String,
    pub user: Option<(UserId, String)>,
    pub groups: Vec<(GroupId, String)>,
    /// 0: one device, 1: several, 2: no limit.
    pub uses: usize,
    pub days: u32,
    pub approval: bool,
}

impl Default for InviteDraft {
    fn default() -> Self {
        Self {
            name: guest_name(),
            ..Self::fixed()
        }
    }
}

impl InviteDraft {
    /// A draft with no generated name yet (the store's initial value).
    #[must_use]
    pub const fn blank() -> Self {
        Self::fixed()
    }

    const fn fixed() -> Self {
        Self {
            who: Who::NewPerson,
            name: String::new(),
            user: None,
            groups: Vec::new(),
            uses: 0,
            days: 7,
            approval: true,
        }
    }

    /// What the "Para quién" row shows.
    fn target_label(&self) -> String {
        match self.who {
            Who::NewPerson => self.name.trim().to_owned(),
            Who::Existing => self
                .user
                .as_ref()
                .map(|(_, n)| n.clone())
                .unwrap_or_default(),
            Who::Guest => t!("invites-anonymous-guest-per-use").into(),
        }
    }
}

/// Names offered for a new person: a word and a number, different on
/// each new invite of the session.
#[allow(
    clippy::missing_const_for_thread_local,
    reason = "the initializer is const; clippy for Android targets still flags the expansion"
)]
fn guest_name() -> String {
    const WORDS: [&str; 8] = [
        "ámbar",
        "ceibo",
        "jacarandá",
        "lapacho",
        "molle",
        "quebracho",
        "sauce",
        "tala",
    ];
    thread_local! {
        static NEXT: Cell<u32> = const { Cell::new(0) };
    }
    let n = NEXT.with(|next| {
        let n = next.get();
        next.set(n.wrapping_add(1));
        n
    });
    let word = WORDS
        .get(usize::try_from(n).unwrap_or(0) % WORDS.len())
        .copied()
        .unwrap_or("ámbar");
    t!("invites-guest", word = word, value = 42 + (n * 17) % 58)
}

/// The date `days` from now, as the boards write it ("22 de dic.",
/// "Dec 22").
#[must_use]
pub fn date_in(days: i64) -> String {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let day = i64::try_from(now / 86_400).unwrap_or(0) + days;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = day + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    t!(
        "date-day-month",
        day = d,
        month = t!("month-short", month = m)
    )
}

fn uses_phrase(invite: &Invite) -> String {
    match invite.uses {
        InviteUses::One => t!("invites-of-1-use", used = invite.used),
        InviteUses::Many(n) => t!("invites-of-uses", used = invite.used, n = n),
        InviteUses::Unlimited => t!("invites-uses-no-limit", used = invite.used),
    }
}

/// One invitation of A05: selector, phrase and a status chip.
#[derive(Clone, PartialEq)]
struct InviteRow {
    invite: Invite,
    on_press: Action,
}

impl Component for InviteRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = crate::ui::kit::use_interaction();
        let i = &self.invite;
        let mut phrase = t!("invites-for", target = i.target, value = uses_phrase(i));
        if i.state == InviteState::Active {
            let days = i.expires_days.max(0);
            phrase.push_str(&t!("invites-expires-in", days = days));
        }
        let chip: Option<Element> = match i.state {
            InviteState::Active => None,
            InviteState::Used => Some(
                ChipItem::new(t!("invites-used"))
                    .tone(ChipTone::Filled)
                    .into_element(),
            ),
            InviteState::Expired => Some(
                ChipItem::new(t!("invites-expired"))
                    .tone(ChipTone::Danger)
                    .icon(IconName::Ban)
                    .into_element(),
            ),
            InviteState::Revoked => Some(
                ChipItem::new(t!("invites-revoked"))
                    .tone(ChipTone::Danger)
                    .icon(IconName::Ban)
                    .into_element(),
            ),
        };
        let bg = if *state.hovered.read() {
            p.ground
        } else {
            p.surface
        };
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .padding((8., 12., 8., 12.))
            .background(bg)
            .a11y_alt(format!("{}, {phrase}", i.code))
            .child(
                rect()
                    .width(Size::px(36.))
                    .height(Size::px(36.))
                    .corner_radius(10.)
                    .background(p.sunken)
                    .center()
                    .child(Icon::new(IconName::Ticket, 18., p.ink_muted)),
            )
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(mono(i.code.clone(), 13., p.ink))
                    .child(text(phrase, 12., 400, p.ink_subtle).width(Size::fill()))
                    .maybe_child(chip.map(|c| rect().padding((2., 0., 0., 0.)).child(c))),
            )
            .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle));
        crate::ui::kit::interactive(
            el,
            state,
            true,
            AccessibilityRole::Link,
            Some(self.on_press.clone()),
        )
    }
}

/// A05 Invitaciones.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InvitesScreen;

impl Component for InvitesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let invites = use_load(|b| b.invites());
        let start = move || {
            let mut draft = store.invite;
            draft.set(InviteDraft::default());
            store.go(Route::NewInvite);
        };
        let start_header = start;
        let body = loaded(
            &invites.state.read(),
            p,
            move || invites.reload(),
            |list| {
                let items = list
                    .iter()
                    .map(|i| {
                        let invite = i.clone();
                        keyed(
                            i.id.0,
                            InviteRow {
                                invite: i.clone(),
                                on_press: Action::new(move || {
                                    store.go(Route::InviteCreated(invite.clone()));
                                }),
                            },
                        )
                    })
                    .collect();
                vec![
                    rows(p, items).into_element(),
                    Btn::new(t!("invites-new-invitation"))
                        .fill()
                        .on_press(start)
                        .into_element(),
                ]
            },
        );
        page(
            StackHeader::new(t!("invites-invitations"), store.back_action()).action(
                IconName::Plus,
                t!("invites-new-invitation"),
                start_header,
            ),
            body,
            None,
        )
    }
}

/// A06 Nueva invitación: who, groups, uses, expiry and approval, every
/// directory choice through a picker.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewInviteScreen;

impl Component for NewInviteScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| false);
        let mut error = use_state(|| None::<String>);
        let mut draft = store.invite;
        let d = draft.read().clone();
        let create = move || {
            let d = draft.peek().clone();
            let target = match d.who {
                Who::NewPerson => InviteFor::NewPerson(d.name.clone()),
                Who::Guest => InviteFor::Guest,
                Who::Existing => {
                    if let Some((id, _)) = d.user {
                        InviteFor::Existing(id)
                    } else {
                        error.set(Some(t!("invites-choose-who-device-is-added-for").into()));
                        return;
                    }
                }
            };
            let invite = NewInvite {
                target,
                groups: d.groups.iter().map(|(id, _)| *id).collect(),
                uses: match d.uses {
                    0 => InviteUses::One,
                    1 => InviteUses::Many(10),
                    _ => InviteUses::Unlimited,
                },
                expires_days: d.days,
                needs_approval: d.approval,
            };
            store.snack(Snack::loading("invite", t!("invites-creating-invitation")));
            let future = backend.create_invite(invite);
            run(busy, future, move |r| match r {
                Ok(invite) => {
                    let mut snacks = store.snacks;
                    snacks.write().dismiss_subject("invite");
                    let mut nav = store.nav;
                    nav.write().back();
                    nav.write().push(Route::InviteCreated(invite));
                    store.bump();
                }
                Err(BackendError::Invalid(errs)) => {
                    let mut snacks = store.snacks;
                    snacks.write().dismiss_subject("invite");
                    error.set(errs.first().map(|e| e.message.clone()));
                }
                Err(e) => store.snack(Snack::error(
                    "invite",
                    t!("invites-couldn-t-create-it", e = e),
                )),
            });
        };
        let mut field = PickerField::new(t!("invites-groups"), t!("invites-choose-groups"))
            .count(match d.groups.len() {
                0 => t!("invites-optional").to_owned(),
                1 => t!("invites-1-chosen").to_owned(),
                n => t!("invites-chosen", n = n),
            })
            .helper(t!("invites-sets-what-device-sees-and-reaches"))
            .on_press(move || store.go(Route::PickInviteGroups));
        for (id, name) in &d.groups {
            let id = *id;
            field = field.chosen(
                name.clone(),
                Some(Action::new(move || {
                    draft.write().groups.retain(|(g, _)| *g != id);
                })),
            );
        }
        let who = rows(
            p,
            vec![
                DetailRow::new(t!("invites-for-whom"), DetailValue::Link(d.target_label()))
                    .on_press(move || store.go(Route::PickInviteTarget))
                    .into_element(),
            ],
        );
        let options = rows(
            p,
            vec![
                NavRow::new(IconName::Clock, t!("invites-expires"))
                    .value(expiry_label(d.days))
                    .on_press(move || store.go(Route::PickInviteExpiry))
                    .into_element(),
                NavRow::new(IconName::ShieldCheck, t!("invites-requires-approval"))
                    .trailing(Trailing::Toggle {
                        on: d.approval,
                        locked: false,
                    })
                    .on_press(move || {
                        let next = !draft.peek().approval;
                        draft.write().approval = next;
                    })
                    .into_element(),
            ],
        );
        let mut body = vec![who.into_element()];
        if let Some(e) = error.read().clone() {
            body.push(crate::ui::kit::FieldMessage::error(e).into_element());
        }
        body.extend([
            field.into_element(),
            line(t!("invites-uses"), 13., 500, p.ink_muted).into_element(),
            Segmented::new(
                &[
                    t!("invites-1-device"),
                    t!("invites-several"),
                    t!("invites-no-limit"),
                ],
                d.uses,
            )
            .on_select(move |i| draft.write().uses = i)
            .into_element(),
            options.into_element(),
        ]);
        page(
            StackHeader::new(t!("invites-new-invitation"), store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("invites-create-invitation"))
                            .fill()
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

fn expiry_label(days: u32) -> String {
    match days {
        1 => t!("invites-in-1-day").into(),
        n => t!("invites-in-days", n = n),
    }
}

/// I01 / I02 Para quién: a new person with a name, someone in the
/// network (single choice with search) or an anonymous guest per use.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PickTargetScreen;

impl Component for PickTargetScreen {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let mut draft = store.invite;
        let d = draft.read().clone();
        let name = use_state(move || d.name);
        let query = use_state(String::new);
        let users = use_load(move |b| b.users(query.read().clone()));
        let mut chosen = use_state(move || d.user);
        let mut who = use_state(move || d.who);
        let current = *who.read();
        let card = |kind: Who, title: &str, body: &str| {
            SelectCard::new(current == kind, title, body)
                .on_press(move || who.set(kind))
                .into_element()
        };
        let mut body = Vec::new();
        match current {
            Who::Existing => {
                body.push(card(
                    Who::Existing,
                    t!("invites-someone-already-on-network"),
                    t!("invites-adds-device-to-existing-person"),
                ));
                body.push(
                    SearchField::new(query, t!("invites-search-people"))
                        .loading(matches!(
                            *users.state.read(),
                            crate::ui::store::Load::Loading
                        ))
                        .into_element(),
                );
                let pick = chosen.read().clone();
                let state = users.state.read().clone();
                body.extend(loaded(
                    &state,
                    p,
                    move || users.reload(),
                    |list| {
                        let total = list.len();
                        let shown: Vec<&UserSummary> = list.iter().take(50).collect();
                        let items = shown
                            .iter()
                            .map(|u| {
                                let id = u.id;
                                let name = u.name.clone();
                                let selected = pick.as_ref().is_some_and(|(c, _)| *c == id);
                                keyed(
                                    id.0,
                                    PickerRow::new(
                                        PickMode::Single(selected),
                                        if u.state == UserState::Guest {
                                            PickKind::Guest
                                        } else {
                                            PickKind::Person
                                        },
                                        u.name.clone(),
                                    )
                                    .subtitle(person_phrase(u))
                                    .on_press(move || chosen.set(Some((id, name.clone())))),
                                )
                            })
                            .collect();
                        vec![
                            crate::ui::kit::RadioGroup::new(t!("invites-search-people"))
                                .child(rows(p, items))
                                .into_element(),
                            line(
                                t!("invites-of-people", count = shown.len(), total = total),
                                12.,
                                400,
                                p.ink_subtle,
                            )
                            .into_element(),
                        ]
                    },
                ));
            }
            Who::NewPerson | Who::Guest => {
                body.push(card(
                    Who::NewPerson,
                    t!("invites-new-person-with-name"),
                    t!("invites-creates-provisional-user-if-they-sign"),
                ));
                if current == Who::NewPerson {
                    body.push(
                        TextField::new(name)
                            .label(t!("invites-name"))
                            .helper(t!("invites-randomly-generated-you-can-type-another"))
                            .into_element(),
                    );
                }
                body.push(card(
                    Who::Existing,
                    t!("invites-someone-already-on-network"),
                    t!("invites-adds-device-to-existing-person"),
                ));
                body.push(card(
                    Who::Guest,
                    t!("invites-anonymous-guest-per-use-2"),
                    t!("invites-each-device-that-uses-it-joins"),
                ));
            }
        }
        let label = match (current, chosen.read().as_ref()) {
            (Who::Existing, Some((_, n))) => t!("invites-done", n = n),
            _ => t!("invites-done-2").to_owned(),
        };
        let ready = current != Who::Existing || chosen.read().is_some();
        let done = move || {
            let mut d = draft.write();
            d.who = *who.peek();
            name.peek().trim().clone_into(&mut d.name);
            d.user.clone_from(&chosen.peek());
            drop(d);
            store.back();
        };
        page(
            StackHeader::new(t!("invites-for-whom"), store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(label)
                            .fill()
                            .enabled(ready)
                            .on_press(done)
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

fn person_phrase(u: &UserSummary) -> String {
    let devices = match u.devices {
        1 => t!("invites-1-device").to_owned(),
        n => t!("invites-devices", n = n),
    };
    match (&u.email, u.state) {
        (_, UserState::Guest) => t!("invites-guest-without-account", devices = devices),
        (Some(email), _) => format!("{email}, {devices}"),
        (None, _) => devices,
    }
}

fn group_phrase(g: &GroupSummary) -> String {
    let people = match g.people {
        0 => None,
        1 => Some(t!("invites-1-person").to_owned()),
        n => Some(t!("invites-people", n = n)),
    };
    let devices = match g.devices {
        0 => None,
        1 => Some(t!("invites-1-device").to_owned()),
        n => Some(t!("invites-devices", n = n)),
    };
    let parts: Vec<String> = people.into_iter().chain(devices).collect();
    if parts.is_empty() {
        t!("invites-empty-group").into()
    } else {
        t!("invites-group", value = parts.join(", "))
    }
}

/// I03 Grupos de la invitación: multi-select with search, the chosen
/// ones as chips, owner-only groups locked with the reason.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PickGroupsScreen;

impl Component for PickGroupsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.invite;
        let initial = draft.read().groups.clone();
        let mut chosen = use_state(move || initial);
        let query = use_state(String::new);
        let groups = use_load(|b| b.groups());
        let owner = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.admin)
            .is_some_and(|r| r.owner);
        let picked = chosen.read().clone();
        let mut chips = rect()
            .horizontal()
            .cross_align(Alignment::center())
            .spacing(6.)
            .width(Size::fill())
            .child(line(t!("invites-chosen-2"), 12., 500, p.ink_subtle));
        for (id, name) in &picked {
            let id = *id;
            chips = chips.child(
                ChipItem::new(name.clone())
                    .tone(ChipTone::Input)
                    .on_press(move || chosen.write().retain(|(g, _)| *g != id)),
            );
        }
        let q = query.read().to_lowercase();
        let state = groups.state.read().clone();
        let mut body = vec![SearchField::new(query, t!("invites-search-groups")).into_element()];
        if !picked.is_empty() {
            body.push(chips.into_element());
        }
        body.extend(loaded(
            &state,
            p,
            move || groups.reload(),
            |list| {
                let items: Vec<Element> = list
                    .iter()
                    .filter(|g| q.is_empty() || g.name.to_lowercase().contains(&q))
                    .map(|g| {
                        let id = g.id;
                        let name = g.name.clone();
                        let on = picked.iter().any(|(c, _)| *c == id);
                        let mut row = PickerRow::new(
                            PickMode::Multi(if on { Mark::On } else { Mark::Off }),
                            PickKind::Group,
                            g.name.clone(),
                        )
                        .subtitle(group_phrase(g));
                        if g.owner_only && !owner {
                            row = row.locked(t!("invites-only-owner-can-assign-it"));
                        } else {
                            row = row.on_press(move || {
                                let mut c = chosen.write();
                                if let Some(i) = c.iter().position(|(x, _)| *x == id) {
                                    c.remove(i);
                                } else {
                                    c.push((id, name.clone()));
                                }
                            });
                        }
                        keyed(id.0, row)
                    })
                    .collect();
                if items.is_empty() {
                    vec![
                        line(
                            t!("invites-no-group-matches-search"),
                            13.,
                            400,
                            p.ink_subtle,
                        )
                        .into_element(),
                    ]
                } else {
                    vec![
                        rows(p, items).into_element(),
                        text(
                            t!("invites-groups-decide-what-device-sees-and"),
                            12.,
                            400,
                            p.ink_subtle,
                        )
                        .width(Size::fill())
                        .into_element(),
                    ]
                }
            },
        ));
        let label = match picked.len() {
            0 => t!("invites-done-2").to_owned(),
            1 => t!("invites-done-1-chosen").to_owned(),
            n => t!("invites-done-chosen", n = n),
        };
        page(
            StackHeader::new(t!("invites-groups"), store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(label)
                            .fill()
                            .on_press(move || {
                                draft.write().groups.clone_from(&chosen.peek());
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

/// When the invite expires: one choice out of three.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PickExpiryScreen;

impl Component for PickExpiryScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.invite;
        let days = draft.read().days;
        let items = [1_u32, 7, 30]
            .into_iter()
            .map(|n| {
                rect()
                    .width(Size::fill())
                    .padding((0., 12.))
                    .child(
                        RadioOption::new(
                            n == days,
                            t!(
                                "invites-on",
                                value = expiry_label(n),
                                value2 = date_in(i64::from(n))
                            ),
                        )
                        .on_press(move || {
                            draft.write().days = n;
                            store.back();
                        }),
                    )
                    .into_element()
            })
            .collect();
        page(
            StackHeader::new(t!("invites-expires"), store.back_action()),
            vec![
                crate::ui::kit::RadioGroup::new(t!("invites-expires"))
                    .focus_only()
                    .child(rows(p, items))
                    .into_element(),
                text(
                    t!("invites-invitation-works-until-that-date-or"),
                    12.,
                    400,
                    p.ink_subtle,
                )
                .width(Size::fill())
                .into_element(),
            ],
            None,
        )
    }
}

/// A07 Invitación lista (Mo05 on phones): shown once, the link as a QR
/// code and a field to copy, and what the invite allows. Opened from the
/// list it shows what is left: the secret is never shown again.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteCreatedScreen {
    pub invite: Invite,
}

impl Component for InviteCreatedScreen {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let store = use_store();
        let platform = use_platform();
        let backend = use_backend();
        let mut confirm = use_state(|| false);
        let busy = use_state(|| false);
        let invite = &self.invite;
        let row_height = if phone { 44. } else { 40. };
        let uses = match invite.uses {
            InviteUses::One => t!("invites-of-1", used = invite.used),
            InviteUses::Many(n) => t!("invites-of", used = invite.used, n = n),
            InviteUses::Unlimited => t!("invites-no-limit-2", used = invite.used),
        };
        let expires = if invite.state == InviteState::Expired {
            t!("invites-expired").to_owned()
        } else if invite.state == InviteState::Revoked {
            t!("invites-revoked").to_owned()
        } else {
            let days = invite.expires_days.max(0);
            t!(
                "invites-on",
                value = expiry_label(u32::try_from(days).unwrap_or(0)),
                value2 = date_in(i64::from(days))
            )
        };
        let mut body: Vec<Element> = Vec::new();
        let live = invite.state == InviteState::Active;
        match (&invite.link, invite.state) {
            (Some(link), InviteState::Active) => {
                body.push(once_note(p, phone));
                body.push(
                    QrCard::new(QrState::Live(link.clone()))
                        .size(232.)
                        .into_element(),
                );
                let copy_link = link.clone();
                let copier = platform.clone();
                body.push(
                    InviteLink::new(link.clone())
                        .on_copy(move || copier.copy_secret(&copy_link))
                        .into_element(),
                );
            }
            (_, InviteState::Used) => body.push(
                QrCard::new(QrState::Gone {
                    icon: IconName::CircleCheck,
                    tone: GoneTone::Success,
                    title: t!("invites-uses-ran-out").into(),
                    caption: t!("invites-device-already-joined", uses = uses),
                })
                .into_element(),
            ),
            (_, InviteState::Expired) => body.push(
                QrCard::new(QrState::Gone {
                    icon: IconName::Clock,
                    tone: GoneTone::Danger,
                    title: t!("invites-invitation-expired").into(),
                    caption: t!("invites-create-new-one-to-share").into(),
                })
                .into_element(),
            ),
            (_, InviteState::Revoked) => body.push(
                QrCard::new(QrState::Gone {
                    icon: IconName::Ban,
                    tone: GoneTone::Danger,
                    title: t!("invites-invitation-revoked").into(),
                    caption: t!("invites-it-no-longer-works-to-join").into(),
                })
                .into_element(),
            ),
            // Right after creation on a coordinator without public
            // endpoints: no link, only the code, shown once like a link.
            (None, InviteState::Active) if invite.code.len() > 11 => {
                body.push(once_note(p, phone));
                let code = invite.code.clone();
                let copier = platform.clone();
                body.push(
                    InviteLink::new(invite.code.clone())
                        .on_copy(move || copier.copy_secret(&code))
                        .into_element(),
                );
                body.push(
                    crate::ui::kit::hint(t!("invites-no-link-coordinator-doesn-t-publish"), p)
                        .into_element(),
                );
            }
            (None, InviteState::Active) => body.push(
                crate::ui::kit::Banner::new(
                    crate::ui::kit::Tone::Info,
                    t!("invites-link-was-shown-only-once"),
                    t!("invites-for-security-it-isn-t-stored"),
                )
                .into_element(),
            ),
        }
        if !live && let Some(link) = &invite.link {
            body.push(
                InviteLink::new(link.clone())
                    .state(LinkState::Expired)
                    .into_element(),
            );
        }
        body.push(
            rows(
                p,
                vec![
                    DetailRow::text(t!("invites-for-2"), invite.target.clone())
                        .height(row_height)
                        .into_element(),
                    DetailRow::text(t!("invites-groups"), invite.groups.join(", "))
                        .height(row_height)
                        .into_element(),
                    DetailRow::text(t!("invites-uses"), uses)
                        .height(row_height)
                        .into_element(),
                    DetailRow::text(t!("invites-expires"), expires)
                        .height(row_height)
                        .into_element(),
                ],
            )
            .into_element(),
        );
        if live {
            body.push(
                rows(
                    p,
                    vec![
                        NavRow::new(IconName::Ban, t!("invites-revoke-invitation"))
                            .destructive()
                            .on_press(move || confirm.set(true))
                            .into_element(),
                    ],
                )
                .into_element(),
            );
        }
        let done = Btn::new(t!("invites-done-2"))
            .fill()
            .on_press(move || store.back())
            .into_element();
        let bar = match (&invite.link, phone && live) {
            (Some(link), true) => {
                let link = link.clone();
                let share = Btn::new(t!("invites-share"))
                    .fill()
                    .on_press(move || platform.share(&link))
                    .into_element();
                let done = Btn::new(t!("invites-done-2"))
                    .ghost()
                    .fill()
                    .on_press(move || store.back())
                    .into_element();
                vec![share, done]
            }
            _ => vec![done],
        };
        let mut centered = Vec::new();
        for el in body {
            centered.push(
                rect()
                    .width(Size::fill())
                    .cross_align(Alignment::center())
                    .child(el)
                    .into_element(),
            );
        }
        let id = invite.id;
        page(
            StackHeader::new(
                if invite.link.is_some() || invite.code.len() > 11 {
                    t!("invites-invitation-ready")
                } else {
                    t!("invites-invitation")
                },
                store.back_action(),
            ),
            centered,
            Some(stack_bar(bar, p).into_element()),
        )
        .maybe(*confirm.read(), |r| {
            r.child(ConfirmDialog {
                title: t!("invites-revoke-invitation-2").into(),
                body: t!("invites-it-stops-working-right-away-even").into(),
                confirm: t!("invites-revoke").into(),
                danger: true,
                busy: *busy.read(),
                on_confirm: Action::new(move || {
                    let future = backend.revoke_invite(id);
                    run(busy, future, move |r| {
                        confirm.set(false);
                        match r {
                            Ok(()) => {
                                store.back();
                                store.bump();
                                store.snack(Snack::success(
                                    "invite",
                                    t!("invites-invitation-revoked"),
                                ));
                            }
                            Err(e) => store.snack(Snack::error(
                                "invite",
                                t!("invites-couldn-t-revoke-it", e = e),
                            )),
                        }
                    });
                }),
                on_cancel: Action::new(move || confirm.set(false)),
            })
        })
    }
}

/// "Se muestra una sola vez" over the link of a new invite.
fn once_note(p: Palette, phone: bool) -> Element {
    rect()
        .horizontal()
        .content(Content::flex())
        .spacing(8.)
        .width(Size::fill())
        .padding(if phone {
            (12., 12., 12., 12.)
        } else {
            (10., 12., 10., 12.)
        })
        .corner_radius(10.)
        .background(p.warning_subtle)
        .child(Icon::new(IconName::Alert, 16., p.warning))
        .child(
            text(
                t!("invites-it-s-shown-only-once-share"),
                if phone { 13. } else { 12. },
                500,
                p.warning,
            )
            .width(Size::flex(1.)),
        )
        .into_element()
}

/// Used by tests and screenshots to start from a known draft.
pub fn set_draft(store: Store, draft: InviteDraft) {
    let mut state = store.invite;
    state.set(draft);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_read_like_the_boards() {
        acequia_i18n::set_thread_language(Some(acequia_i18n::Lang::Es));
        let today = date_in(0);
        assert!(today.contains(" de "), "{today}");
        assert!(today.ends_with('.'), "{today}");
    }

    #[test]
    fn guest_names_change() {
        assert_ne!(guest_name(), guest_name());
    }
}
