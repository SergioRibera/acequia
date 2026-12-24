//! Who is in a group, from both ends: the people of a group (from A12)
//! and the groups of a person (from A09). Both lists start from what is
//! true now; only what was changed is sent.

use acequia_i18n::t;
use freya::prelude::*;

use super::{loaded, page, show_more};
use crate::backend::{
    BackendError, BackendHandle, GroupId, GroupSummary, MembershipChange, Submitted, UserId,
    UserState, UserSummary,
};
use crate::ui::kit::{
    Btn, Mark, PickKind, PickMode, PickerRow, SearchField, Snack, StackHeader, hint, keyed, rows,
    stack_bar,
};
use crate::ui::nav::Route;
use crate::ui::store::{Load, Store, run, use_backend, use_load, use_pages, use_store};
use crate::ui::theme::use_look;

/// Rows whose state differs from the saved one, with the wanted state.
type Changed<Id> = Vec<(Id, bool)>;

/// The wanted state of a row, saved as `saved`.
fn wanted<Id: PartialEq>(changed: &Changed<Id>, id: &Id, saved: bool) -> bool {
    changed
        .iter()
        .find(|(other, _)| other == id)
        .map_or(saved, |(_, on)| *on)
}

/// Turns a row over; one back in its saved state is no change.
fn turn<Id: PartialEq>(changed: &mut Changed<Id>, id: Id, saved: bool) {
    if let Some(at) = changed.iter().position(|(other, _)| *other == id) {
        changed.remove(at);
    } else {
        changed.push((id, !saved));
    }
}

const fn mark(on: bool) -> PickMode {
    PickMode::Multi(if on { Mark::On } else { Mark::Off })
}

fn save(store: Store, backend: &BackendHandle, busy: State<bool>, changes: Vec<MembershipChange>) {
    if changes.is_empty() {
        store.back();
        return;
    }
    let future = backend.change_membership(changes);
    run(
        busy,
        future,
        move |answer: Result<Submitted, BackendError>| {
            // Some of several changes may have gone through before a refusal.
            store.bump();
            match answer {
                Ok(Submitted::Applied { .. } | Submitted::Updated { .. }) => {
                    store.back();
                    store.snack(Snack::success("membership", t!("membership-saved")));
                }
                Ok(Submitted::Requested { .. }) => {
                    store.back();
                    store.snack(
                        Snack::success("membership", t!("membership-waits-for-approval"))
                            .action(t!("rules-view"), move || store.go(Route::Requests)),
                    );
                }
                Err(e) => store.snack(Snack::error(
                    "membership",
                    t!("admin-couldn-t-change-it", e = e),
                )),
            }
        },
    );
}

fn save_bar(
    count: usize,
    busy: bool,
    on_press: impl FnMut() + 'static,
    p: crate::ui::theme::Palette,
) -> Element {
    stack_bar(
        vec![
            Btn::new(if count == 0 {
                t!("membership-done").to_owned()
            } else {
                t!("membership-save", n = count)
            })
            .fill()
            .loading(busy)
            .on_press(on_press)
            .into_element(),
        ],
        p,
    )
    .into_element()
}

/// The people of a group.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupPeopleScreen {
    pub group: GroupId,
}

impl Component for GroupPeopleScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.group;
        let group = use_load(move |b| b.group(id));
        let query = use_state(String::new);
        let mut changed = use_state(Changed::<UserId>::new);
        let busy = use_state(|| false);
        let users = use_pages(move |b, shown: &[UserSummary]| {
            b.users(query.read().clone(), shown.last().map(|u| u.id))
        });
        let name = group.state.read().ready().map(|g| g.summary.name.clone());
        let mut body = vec![
            SearchField::new(query, t!("invites-search-people"))
                .loading(matches!(*users.state.read(), Load::Loading))
                .into_element(),
        ];
        body.extend(loaded(
            &group.state.read(),
            p,
            move || group.reload(),
            |g| {
                let group_name = g.summary.name.clone();
                let state = users.state.read().clone();
                loaded(
                    &state,
                    p,
                    move || users.reload(),
                    |list| {
                        if list.items.is_empty() {
                            return vec![hint(t!("membership-no-people"), p).into_element()];
                        }
                        let items = list
                            .items
                            .iter()
                            .map(|u| {
                                let user = u.id;
                                let saved = u.groups.contains(&group_name);
                                let on = wanted(&changed.read(), &user, saved);
                                let kind = if u.state == UserState::Guest {
                                    PickKind::Guest
                                } else {
                                    PickKind::Person
                                };
                                keyed(
                                    user.0,
                                    PickerRow::new(mark(on), kind, u.name.clone())
                                        .subtitle(super::invites::person_phrase(u))
                                        .on_press(move || {
                                            turn(&mut changed.write(), user, saved);
                                        }),
                                )
                            })
                            .collect();
                        let mut out = vec![rows(p, items).into_element()];
                        out.extend(show_more(users));
                        out
                    },
                )
            },
        ));
        let count = changed.read().len();
        let done = move || {
            let moves = changed
                .peek()
                .iter()
                .map(|&(user, join)| MembershipChange {
                    group: id,
                    user,
                    join,
                })
                .collect();
            save(store, &backend, busy, moves);
        };
        let title = name.map_or_else(
            || t!("membership-people").to_owned(),
            |name| t!("membership-people-of", name = name),
        );
        page(
            StackHeader::new(title, store.back_action()),
            body,
            Some(save_bar(count, *busy.read(), done, p)),
        )
    }
}

/// The groups of a person.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PersonGroupsScreen {
    pub user: UserId,
}

impl Component for PersonGroupsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.user;
        let user = use_load(move |b| b.user(id));
        let query = use_state(String::new);
        let mut changed = use_state(Changed::<GroupId>::new);
        let busy = use_state(|| false);
        let groups = use_pages(move |b, shown: &[GroupSummary]| {
            b.groups(query.read().clone(), shown.last().map(|g| g.id))
        });
        let owner = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.admin)
            .is_some_and(|r| r.owner);
        let name = user.state.read().ready().map(|u| u.summary.name.clone());
        let mut body = vec![
            SearchField::new(query, t!("invites-search-groups"))
                .loading(matches!(*groups.state.read(), Load::Loading))
                .into_element(),
        ];
        body.extend(loaded(
            &user.state.read(),
            p,
            move || user.reload(),
            |u| {
                let held = u.summary.groups.clone();
                let state = groups.state.read().clone();
                loaded(
                    &state,
                    p,
                    move || groups.reload(),
                    |list| {
                        if list.items.is_empty() {
                            return vec![hint(t!("membership-no-groups"), p).into_element()];
                        }
                        let items = list
                            .items
                            .iter()
                            .map(|g| {
                                let group = g.id;
                                let saved = held.contains(&g.name);
                                let on = wanted(&changed.read(), &group, saved);
                                let row = PickerRow::new(mark(on), PickKind::Group, g.name.clone())
                                    .subtitle(super::invites::group_phrase(g));
                                keyed(
                                    group.0,
                                    if g.owner_only && !owner {
                                        row.locked(t!("invites-only-owner-can-assign-it"))
                                    } else {
                                        row.on_press(move || {
                                            turn(&mut changed.write(), group, saved);
                                        })
                                    },
                                )
                            })
                            .collect();
                        let mut out = vec![rows(p, items).into_element()];
                        out.extend(show_more(groups));
                        out
                    },
                )
            },
        ));
        let count = changed.read().len();
        let done = move || {
            let moves = changed
                .peek()
                .iter()
                .map(|&(group, join)| MembershipChange {
                    group,
                    user: id,
                    join,
                })
                .collect();
            save(store, &backend, busy, moves);
        };
        let title = name.map_or_else(
            || t!("admin-groups").to_owned(),
            |name| t!("membership-groups-of", name = name),
        );
        page(
            StackHeader::new(title, store.back_action()),
            body,
            Some(save_bar(count, *busy.read(), done, p)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_turned_twice_is_no_change() {
        let mut changed = Changed::<u8>::new();
        assert!(wanted(&changed, &1, true));
        turn(&mut changed, 1, true);
        assert!(!wanted(&changed, &1, true));
        turn(&mut changed, 2, false);
        assert_eq!(changed, [(1, false), (2, true)]);
        turn(&mut changed, 1, true);
        assert_eq!(changed, [(2, true)]);
    }
}
