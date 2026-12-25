//! "Nadie puede apagar el filtro": whose devices keep the DNS filter on.

use acequia_i18n::t;
use freya::prelude::*;

use super::{fact, reaches, who_field};
use crate::backend::{BackendError, DnsFilterLockForm, Field, Selector};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Banner, Btn, NavRow, OnSelect, Snack, StackHeader, Tone, Trailing, action_bar, hint, rows,
};
use crate::ui::nav::Route;
use crate::ui::screens::{loaded, page};
use crate::ui::store::{run, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// Whom the lock is for, to read: what everyone but the owners sees.
fn who_facts(who: &Selector, p: Palette) -> Option<Element> {
    let named = |targets: &[crate::backend::Target]| {
        targets
            .iter()
            .map(crate::backend::Target::label)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut items = Vec::new();
    if !who.any_of.is_empty() {
        items.push(fact(p, t!("dns-rules-who"), named(&who.any_of)));
    }
    if !who.except.is_empty() {
        items.push(fact(p, t!("rules-except"), named(&who.except)));
    }
    (!items.is_empty()).then(|| rows(p, items).into_element())
}

/// The lock: on or off, for whom, and what it does not cover.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsFilterLockScreen;

impl Component for DnsFilterLockScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let saved = use_load(|b| b.dns_filter_lock());
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        let mut draft = store.dns.lock;
        let owner = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.admin)
            .is_some_and(|roles| roles.owner);
        let body = loaded(
            &saved.state.read(),
            p,
            move || saved.reload(),
            |view| {
                let form = draft.read().clone().unwrap_or_else(|| view.form.clone());
                let on = form.enabled;
                let flipped = form.clone();
                let mut out = vec![
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Lock, t!("dns-lock-title"))
                                .trailing(Trailing::Toggle { on, locked: !owner })
                                .enabled(owner)
                                .on_press(move || {
                                    let mut error = error;
                                    error.set(None);
                                    draft.set(Some(DnsFilterLockForm {
                                        enabled: !on,
                                        ..flipped.clone()
                                    }));
                                })
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    hint(t!("dns-lock-what"), p).into_element(),
                ];
                if owner {
                    let edited = form.clone();
                    out.push(who_field(
                        &form.who,
                        error.read().clone(),
                        |except| Route::PickDnsLockWho { except },
                        OnSelect::new(move |i| {
                            let mut next = edited.clone();
                            next.who.remove(i);
                            draft.set(Some(next));
                        }),
                        store,
                        p,
                    ));
                    // Pickers change a draft: there is one from here on.
                    if draft.peek().is_none() {
                        draft.set(Some(form.clone()));
                    }
                } else {
                    out.extend(who_facts(&form.who, p));
                }
                if !form.who.any_of.is_empty() {
                    out.push(hint(reaches(&form.who.any_of), p).into_element());
                }
                out.push(
                    Banner::new(
                        Tone::Info,
                        t!("dns-lock-limits-title"),
                        t!("dns-lock-limits"),
                    )
                    .into_element(),
                );
                out.push(hint(t!("dns-lock-older"), p).into_element());
                if !owner {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("admin-read-only"),
                            t!("dns-lock-only-owners"),
                        )
                        .into_element(),
                    );
                }
                out
            },
        );
        let ready = owner && saved.state.read().ready().is_some();
        let bar =
            ready.then(|| {
                action_bar(
                    None,
                    vec![
                        Btn::new(t!("admin-save"))
                            .fill()
                            .loading(*busy.read())
                            .on_press(move || {
                                let mut error = error;
                                let Some(form) = draft.read().clone() else {
                                    return;
                                };
                                if form.enabled && form.who.any_of.is_empty() {
                                    error.set(Some(t!("dns-lock-choose-who").to_owned()));
                                    return;
                                }
                                error.set(None);
                                let on = form.enabled;
                                run(busy, backend.set_dns_filter_lock(form), move |result| {
                                    match result {
                                        Ok(_) => {
                                            store.bump();
                                            store.snack(Snack::success(
                                                "dns-lock",
                                                if on {
                                                    t!("dns-lock-saved-on")
                                                } else {
                                                    t!("dns-lock-saved-off")
                                                },
                                            ));
                                            store.back();
                                        }
                                        Err(BackendError::Invalid(errors)) => error.set(
                                            errors
                                                .into_iter()
                                                .find(|e| e.field == Field::Who)
                                                .map(|e| e.message),
                                        ),
                                        Err(e) => {
                                            store.snack(Snack::error("dns-lock", e.to_string()));
                                        }
                                    }
                                });
                            })
                            .into_element(),
                    ],
                    p,
                )
                .into_element()
            });
        page(
            StackHeader::new(t!("dns-lock-short"), store.back_action()),
            body,
            bar,
        )
    }
}
