//! DNS rules: who may not look up what, when and until when. The list, the
//! editor and its review; the pickers and "¿Por qué se bloquea?" live in
//! the submodules.

mod explain;
mod lock;
mod pickers;

pub use explain::*;
pub use lock::*;
pub use pickers::*;

use acequia_i18n::t;
use freya::prelude::*;

use super::dns_lists::{can_edit, told};
use super::rules::opening_text;
use super::{loaded, page};
use crate::backend::clock::{Clock, describe_schedule};
use crate::backend::{
    DNS_RULE_NAME_MAX, DnsExplained, DnsFilterLockForm, DnsList, DnsRule, DnsRuleForm, DnsRuleId,
    DnsRuleReach, Effect, Field, FieldError, Selector, Target,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, AddLink, Banner, Btn, ChipField, ConfirmDialog, EmptyState, FieldMessage, NavRow,
    OnSelect, Segmented, Snack, StackHeader, Tag, TextField, Toggle, Tone, Trailing, ValueField,
    action_bar, condition, effect_tag, hint, interactive, keyed, line, modal_labelled, rows,
    section, sentence, target_chip, text, use_interaction,
};
use crate::ui::nav::Route;
use crate::ui::store::{Store, detach, run, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// The rule being written.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DnsDraft {
    /// The rule it changes; `None` for a new one.
    pub id: Option<DnsRuleId>,
    pub original: Option<DnsRuleForm>,
    pub rule: DnsRuleForm,
    pub show_errors: bool,
}

/// What the rule screens keep while their pickers are open.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Drafts {
    pub rule: State<DnsDraft>,
    /// The filter lock being changed; `None` until its screen reads it.
    pub lock: State<Option<DnsFilterLockForm>>,
    pub name: State<String>,
    /// "¿Por qué se bloquea?": about whom, which name, and the answer.
    pub about: State<Option<Target>>,
    pub domain: State<String>,
    pub answer: State<Option<DnsExplained>>,
}

impl Drafts {
    #[must_use]
    pub fn create() -> Self {
        Self {
            rule: State::create(DnsDraft::default()),
            lock: State::create(None),
            name: State::create(String::new()),
            about: State::create(None),
            domain: State::create(String::new()),
            answer: State::create(None),
        }
    }

    /// Starts a new rule from `rule`.
    pub fn start(self, rule: DnsRuleForm) {
        let (mut draft, mut name) = (self.rule, self.name);
        name.set(rule.name.clone());
        draft.set(DnsDraft {
            rule,
            ..DnsDraft::default()
        });
    }

    /// Edits a rule there is. One that ended starts again without an end.
    pub fn edit(self, rule: &DnsRule) {
        let (mut draft, mut name) = (self.rule, self.name);
        let original = rule.form.clone();
        let mut form = original.clone();
        if rule.expired {
            form.enabled = true;
            form.until = None;
        }
        name.set(form.name.clone());
        draft.set(DnsDraft {
            id: Some(rule.id),
            original: Some(original),
            rule: form,
            show_errors: false,
        });
    }
}

impl DnsDraft {
    /// What is wrong before anything is sent.
    #[must_use]
    pub fn errors(&self, name: &str, clock: &Clock) -> Vec<FieldError> {
        let rule = &self.rule;
        let mut errors = Vec::new();
        let mut wrong = |field, message: String| errors.push(FieldError { field, message });
        let name = name.trim();
        if name.is_empty() {
            wrong(Field::Name, t!("dns-lists-name-missing").to_owned());
        } else if name.chars().count() > DNS_RULE_NAME_MAX {
            wrong(
                Field::Name,
                t!("dns-lists-name-long", max = DNS_RULE_NAME_MAX),
            );
        }
        if rule.who.any_of.is_empty() {
            wrong(Field::Who, t!("dns-rules-choose-who").to_owned());
        }
        let blocks_doh = rule.block_doh && rule.effect == Effect::Block;
        if rule.lists.is_empty() && rule.names.is_empty() && !blocks_doh {
            wrong(Field::Domains, t!("dns-rules-choose-what").to_owned());
        }
        if let Some(schedule) = &rule.schedule
            && clock.opening(schedule).is_none()
        {
            wrong(Field::Schedule, t!("dns-rules-check-hours").to_owned());
        }
        if rule.enabled && rule.until.is_some_and(|until| until <= clock.now()) {
            wrong(Field::Until, t!("dns-rules-already-over").to_owned());
        }
        errors
    }
}

fn error_for(errors: &[FieldError], field: Field) -> Option<String> {
    errors
        .iter()
        .find(|error| error.field == field)
        .map(|error| error.message.clone())
}

/// The names of `rule`'s lists, in the order the lists are shown.
fn list_names(rule: &DnsRuleForm, lists: &[DnsList]) -> Vec<String> {
    lists
        .iter()
        .filter(|list| rule.lists.contains(&list.id))
        .map(|list| list.spec.name.clone())
        .collect()
}

/// A few names, and how many more there are.
fn some_names(names: &[String]) -> String {
    const SHOWN: usize = 3;
    let shown = names.iter().take(SHOWN).cloned().collect::<Vec<_>>();
    let rest = names.len().saturating_sub(SHOWN);
    let shown = shown.join(", ");
    if rest == 0 {
        shown
    } else {
        t!("dns-rules-and-more", names = shown, count = rest)
    }
}

/// What a rule is about: its lists, its names and public encrypted DNS.
fn about(rule: &DnsRuleForm, lists: &[DnsList]) -> String {
    let mut parts = Vec::new();
    let named = list_names(rule, lists);
    if !named.is_empty() {
        parts.push(some_names(&named));
    }
    if !rule.names.is_empty() {
        parts.push(some_names(&rule.names));
    }
    if rule.block_doh && rule.effect == Effect::Block {
        parts.push(t!("dns-rules-public-dns").to_owned());
    }
    parts.join(", ")
}

/// The hours in words, with their zone when it is not this device's.
fn hours(rule: &DnsRuleForm, clock: &Clock) -> String {
    rule.schedule.as_ref().map_or_else(
        || t!("pickers-always").to_owned(),
        |schedule| {
            let words = describe_schedule(schedule);
            if schedule.zone == clock.zone() {
                words
            } else {
                t!("dns-rules-in-zone", hours = words, zone = schedule.zone)
            }
        },
    )
}

/// A17 Filtro DNS: the rules, and the ways to the lists and to "¿Por qué
/// se bloquea?".
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsAdminScreen;

impl Component for DnsAdminScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let rules = use_load(|b| b.dns_rules());
        let lists = use_load(|b| b.dns_lists());
        let lock = use_load(|b| b.dns_filter_lock());
        let editor = can_edit(store);
        let new_rule = move || {
            store.dns.start(DnsRuleForm::default());
            store.go(Route::DnsRule);
        };
        let mut body = loaded(
            &lists.state.read(),
            p,
            move || lists.reload(),
            |lists| {
                loaded(
                    &rules.state.read(),
                    p,
                    move || rules.reload(),
                    |rules| rule_section(rules, lists, editor, store, &backend, p),
                )
            },
        );
        if let Some(count) = lists.state.read().ready().map(Vec::len) {
            body.push(
                rows(
                    p,
                    vec![
                        {
                            let row = NavRow::new(IconName::Lock, t!("dns-lock-short")).on_press(
                                move || {
                                    let mut draft = store.dns.lock;
                                    draft.set(None);
                                    store.go(Route::DnsFilterLock);
                                },
                            );
                            match lock.state.read().ready() {
                                Some(lock) => row.trailing(Trailing::Value(
                                    if lock.form.enabled {
                                        t!("dns-lock-on")
                                    } else {
                                        t!("dns-lock-off")
                                    }
                                    .to_owned(),
                                )),
                                None => row,
                            }
                            .into_element()
                        },
                        NavRow::new(IconName::Filter, t!("dns-lists-title"))
                            .trailing(Trailing::Value(count.to_string()))
                            .on_press(move || store.go(Route::DnsLists))
                            .into_element(),
                        NavRow::new(IconName::Search, t!("dns-rules-why-blocked"))
                            .on_press(move || store.go(Route::DnsExplain))
                            .into_element(),
                    ],
                )
                .into_element(),
            );
        }
        let header = StackHeader::new(t!("admin-dns-filter"), store.back_action());
        page(
            if editor {
                header.action(IconName::Plus, t!("dns-rules-new"), new_rule)
            } else {
                header
            },
            body,
            None,
        )
    }
}

fn rule_section(
    rules: &[DnsRule],
    lists: &[DnsList],
    editor: bool,
    store: Store,
    backend: &crate::backend::BackendHandle,
    p: Palette,
) -> Vec<Element> {
    if rules.is_empty() {
        let empty = EmptyState::new(
            IconName::Filter,
            t!("dns-rules-none"),
            t!("dns-rules-none-body"),
        );
        return vec![
            if editor {
                empty.button(t!("dns-rules-new"), IconName::Plus, move || {
                    store.dns.start(DnsRuleForm::default());
                    store.go(Route::DnsRule);
                })
            } else {
                empty
            }
            .into_element(),
        ];
    }
    let clock = backend.clock();
    let mut out = vec![section(t!("dns-rules-title"), p).into_element()];
    // The ones that do nothing go last.
    let (on, off): (Vec<&DnsRule>, Vec<&DnsRule>) =
        rules.iter().partition(|rule| rule.form.enabled);
    for rule in on.into_iter().chain(off) {
        let opened = rule.clone();
        let turned = rule.clone();
        let backend = backend.clone();
        out.push(keyed(
            rule.id.to_string(),
            DnsRuleCard {
                rule: rule.clone(),
                about: about(&rule.form, lists),
                state: state_lines(rule, &clock),
                editable: editor,
                on_press: Action::new(move || {
                    store.dns.edit(&opened);
                    store.go(Route::DnsRule);
                }),
                on_toggle: Action::new(move || {
                    if turned.expired {
                        // It needs another end first.
                        store.dns.edit(&turned);
                        store.go(Route::DnsRule);
                        return;
                    }
                    let on = !turned.form.enabled;
                    let future = backend.turn_dns_rule(turned.id, on);
                    detach(async move {
                        told(
                            store,
                            future.await,
                            if on {
                                t!("dns-rules-turned-on")
                            } else {
                                t!("dns-rules-turned-off")
                            },
                        );
                    });
                }),
            },
        ));
    }
    out.push(hint(t!("dns-rules-who-wins"), p).into_element());
    out
}

/// When a rule applies, as its card says it, and whether it does now.
fn state_lines(rule: &DnsRule, clock: &Clock) -> Vec<(String, bool)> {
    let form = &rule.form;
    if rule.expired {
        return vec![(
            form.until.map_or_else(
                || t!("dns-rules-expired").to_owned(),
                |until| t!("dns-rules-expired-at", moment = clock.moment(until)),
            ),
            false,
        )];
    }
    let mut lines = vec![(hours(form, clock), false)];
    if !form.enabled {
        lines.push((t!("dns-rules-off").to_owned(), false));
        return lines;
    }
    if let Some((open, words)) = form
        .schedule
        .as_ref()
        .and_then(|schedule| opening_text(schedule, clock))
    {
        lines.push((words, open));
    }
    if let Some(until) = form.until {
        let words = t!("dns-rules-expires", moment = clock.moment(until));
        if form.schedule.is_none() {
            // "Siempre" and an end would contradict each other.
            lines.clear();
        }
        lines.push((words, false));
    }
    lines
}

/// One rule in the list: what it does, for whom, to what and when.
#[derive(Clone, PartialEq)]
struct DnsRuleCard {
    rule: DnsRule,
    about: String,
    state: Vec<(String, bool)>,
    editable: bool,
    on_press: Action,
    on_toggle: Action,
}

impl Component for DnsRuleCard {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let form = &self.rule.form;
        let hovered = *state.hovered.read();
        let blocks = form.effect == Effect::Block;
        let ink = if form.enabled { p.ink } else { p.ink_subtle };
        let toggle = self.on_toggle.clone();
        let top = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(8.)
            .width(Size::fill())
            .child(effect_tag(if blocks { Tag::Block } else { Tag::Allow }, p))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .child(line(form.name.clone(), 14., 600, ink).width(Size::fill())),
            )
            .maybe(self.editable, |r| {
                r.child(
                    Toggle::new(form.enabled, t!("kit-turn-on-rule", rule = form.name))
                        .on_change(move || toggle.call()),
                )
            });
        let mut who = rect()
            .horizontal()
            .content(Content::wrap_spacing(6.))
            .spacing(6.)
            .width(Size::fill());
        for target in &form.who.any_of {
            who = who.child(target_chip(target, false));
        }
        for target in &form.who.except {
            who = who.child(target_chip(target, true));
        }
        let mut body = rect()
            .width(Size::fill())
            .padding(12.)
            .spacing(8.)
            .corner_radius(10.)
            .background(if hovered { p.sunken } else { p.surface })
            .border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(p.border),
            )
            .a11y_alt(sentence(&[
                if blocks {
                    t!("kit-blocks").to_owned()
                } else {
                    t!("kit-allows").to_owned()
                },
                form.name.clone(),
                self.about.clone(),
            ]))
            .child(top)
            .child(who)
            .child(
                rect()
                    .width(Size::fill())
                    .child(text(self.about.clone(), 13., 500, ink).width(Size::fill())),
            );
        for (words, now) in &self.state {
            body = body.child(condition(
                IconName::Clock,
                words,
                if *now { p.success } else { p.ink_muted },
            ));
        }
        if self.rule.broken {
            body = body.child(FieldMessage::error(t!("dns-rules-names-nobody")));
        }
        if state.keyboard_focused() {
            body = body.shadow(p.focus_ring()).shadow(p.focus_gap());
        }
        interactive(
            body,
            state,
            true,
            AccessibilityRole::Button,
            Some(self.on_press.clone()),
        )
    }
}

/// One rule: written, changed or, for auditors, read.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsRuleScreen;

impl Component for DnsRuleScreen {
    #[expect(
        clippy::too_many_lines,
        reason = "one form: effect, name, who, what, when and until"
    )]
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let clock = backend.clock();
        let lists = use_load(|b| b.dns_lists());
        let mut draft = store.dns.rule;
        let name = store.dns.name;
        let d = draft.read().clone();
        let rule = &d.rule;
        let known: Vec<DnsList> = lists.state.read().ready().cloned().unwrap_or_default();
        let mut reviewing = use_state(|| None::<DnsRuleReach>);
        let mut deleting = use_state(|| false);
        let busy = use_state(|| false);
        let title = t!("dns-rules-one");
        if !can_edit(store) {
            let mut body = facts(rule, &known, &clock, p);
            body.push(hint(t!("dns-rules-read-only"), p).into_element());
            return page(StackHeader::new(title, store.back_action()), body, None);
        }
        let errors = if d.show_errors {
            d.errors(&name.read(), &clock)
        } else {
            Vec::new()
        };
        let mut body = vec![
            Segmented::new(
                &[t!("rules-block"), t!("rules-allow")],
                usize::from(rule.effect == Effect::Allow),
            )
            .on_select(move |i| {
                draft.write().rule.effect = if i == 1 { Effect::Allow } else { Effect::Block };
            })
            .into_element(),
            TextField::new(name)
                .label(t!("dns-lists-name"))
                .placeholder(t!("dns-rules-name-example"))
                .error(error_for(&errors, Field::Name))
                .into_element(),
            who_field(
                &rule.who,
                error_for(&errors, Field::Who),
                |except| Route::PickDnsWho { except },
                OnSelect::new(move |i| {
                    let mut draft = store.dns.rule;
                    draft.write().rule.who.remove(i);
                }),
                store,
                p,
            ),
        ];
        let what = error_for(&errors, Field::Domains);
        let named = list_names(rule, &known);
        let public_dns = rule.block_doh && rule.effect == Effect::Block;
        body.push(
            ValueField {
                label: t!("dns-rules-lists").into(),
                icon: IconName::Filter,
                value: match (named.is_empty(), public_dns) {
                    (true, false) => t!("dns-rules-no-lists").into(),
                    (true, true) => t!("dns-rules-public-dns").into(),
                    (false, false) => named.join(", "),
                    (false, true) => {
                        sentence(&[named.join(", "), t!("dns-rules-public-dns").to_owned()])
                    }
                },
                helper: what.clone(),
                helper_color: what.is_some().then_some(p.danger),
                on_press: Action::new(move || store.go(Route::PickDnsLists)),
            }
            .into_element(),
        );
        body.push(
            ValueField {
                label: t!("dns-rules-domains").into(),
                icon: IconName::Globe,
                value: if rule.names.is_empty() {
                    t!("dns-rules-no-domains").into()
                } else {
                    some_names(&rule.names)
                },
                helper: None,
                helper_color: None,
                on_press: Action::new(move || store.go(Route::PickDnsNames)),
            }
            .into_element(),
        );
        if rule.blocks_names() {
            let tells = rule.tell;
            body.push(
                rows(
                    p,
                    vec![
                        NavRow::new(IconName::Bell, t!("dns-rules-notify"))
                            .trailing(Trailing::Toggle {
                                on: tells,
                                locked: false,
                            })
                            .on_press(move || draft.write().rule.tell = !tells)
                            .into_element(),
                    ],
                )
                .into_element(),
            );
            body.push(
                hint(
                    if tells {
                        t!("dns-rules-tells")
                    } else {
                        t!("dns-rules-silent")
                    },
                    p,
                )
                .into_element(),
            );
        }
        let wrong_hours = error_for(&errors, Field::Schedule);
        let now = rule
            .schedule
            .as_ref()
            .and_then(|schedule| opening_text(schedule, &clock));
        body.push(
            ValueField {
                label: t!("rules-when").into(),
                icon: IconName::Clock,
                value: hours(rule, &clock),
                helper_color: match (&wrong_hours, &now) {
                    (Some(_), _) => Some(p.danger),
                    (None, Some((true, _))) => Some(p.success),
                    _ => None,
                },
                helper: wrong_hours.or_else(|| now.map(|(_, words)| words)),
                on_press: Action::new(move || store.go(Route::PickDnsSchedule)),
            }
            .into_element(),
        );
        let over = error_for(&errors, Field::Until);
        body.push(
            ValueField {
                label: t!("dns-rules-until").into(),
                icon: IconName::Clock,
                value: rule.until.map_or_else(
                    || t!("dns-rules-no-end").to_owned(),
                    |until| clock.moment(until),
                ),
                helper_color: over.is_some().then_some(p.danger),
                helper: over.or_else(|| {
                    rule.until
                        .is_some()
                        .then(|| t!("dns-rules-then-off").to_owned())
                }),
                on_press: Action::new(move || store.go(Route::PickDnsUntil)),
            }
            .into_element(),
        );
        if !rule.who.any_of.is_empty() {
            body.push(hint(reach(&rule.who.any_of), p).into_element());
        }
        if d.id.is_some() {
            body.push(
                rows(
                    p,
                    vec![
                        NavRow::new(IconName::Trash, t!("rules-delete-rule"))
                            .destructive()
                            .on_press(move || deleting.set(true))
                            .into_element(),
                    ],
                )
                .into_element(),
            );
        }
        let written = move || {
            let mut form = draft.peek().rule.clone();
            name.peek().trim().clone_into(&mut form.name);
            form
        };
        let unchanged = d.original.as_ref().is_some_and(|before| {
            *before
                == DnsRuleForm {
                    name: name.read().trim().to_owned(),
                    ..d.rule.clone()
                }
        });
        let id = d.id;
        let review = {
            let backend = backend.clone();
            move || {
                let clock = backend.clock();
                let wrong = !draft.peek().errors(&name.peek(), &clock).is_empty();
                draft.write().show_errors = wrong;
                if wrong {
                    return;
                }
                run(
                    busy,
                    backend.preview_dns_rule(id, written()),
                    move |result| match result {
                        Ok(reach) => reviewing.set(Some(reach)),
                        Err(error) => store.snack(Snack::error(
                            "dns-lists",
                            t!("dns-lists-couldn-t-save", e = error),
                        )),
                    },
                );
            }
        };
        let bar = action_bar(
            None,
            vec![
                Btn::new(t!("dns-rules-review-and-save"))
                    .fill()
                    .enabled(!unchanged)
                    .loading(*busy.read() && reviewing.read().is_none())
                    .on_press(review)
                    .into_element(),
            ],
            p,
        );
        let review_facts = (*reviewing.read()).map(|reach| {
            let mut out = vec![line(t!("dns-rules-review"), 16., 600, p.ink).into_element()];
            out.extend(facts(&written(), &known, &clock, p));
            out.push(hint(changes(reach), p).into_element());
            (out, reach)
        });
        let removed = backend.clone();
        page(
            StackHeader::new(title, store.back_action()),
            body,
            Some(bar.into_element()),
        )
        .map(review_facts, |r, (content, reach)| {
            let backend = backend.clone();
            r.child(modal_labelled(
                p,
                look.form.is_phone(),
                t!("dns-rules-review").to_owned(),
                Action::new(move || reviewing.set(None)),
                rect()
                    .width(Size::fill())
                    .spacing(12.)
                    .children(content)
                    .child(
                        Btn::new(if reach.needs_approval {
                            t!("rules-send-for-approval")
                        } else {
                            t!("dns-rules-save")
                        })
                        .loading(*busy.read())
                        .on_press(move || {
                            let future = backend.save_dns_rule(id, written(), String::new());
                            run(busy, future, move |result| {
                                reviewing.set(None);
                                if told(store, result, t!("dns-rules-saved")) {
                                    store.back();
                                }
                            });
                        })
                        .fill(),
                    )
                    .child(
                        Btn::new(t!("kit-cancel"))
                            .secondary()
                            .on_press(move || reviewing.set(None))
                            .fill(),
                    )
                    .into_element(),
            ))
        })
        .maybe(*deleting.read(), |r| {
            let name = d.original.as_ref().map_or("", |rule| &rule.name);
            r.child(ConfirmDialog {
                title: t!("dns-lists-delete-title", name = name),
                body: t!("dns-rules-delete-body").into(),
                confirm: t!("rules-delete-rule").into(),
                danger: true,
                busy: *busy.read(),
                on_confirm: Action::new(move || {
                    let Some(id) = id else { return };
                    run(busy, removed.delete_dns_rule(id), move |result| {
                        deleting.set(false);
                        if told(store, result, t!("dns-rules-deleted")) {
                            store.back();
                        }
                    });
                }),
                on_cancel: Action::new(move || deleting.set(false)),
            })
        })
    }
}

/// "A quién" with its exceptions.
fn who_field(
    who: &Selector,
    error: Option<String>,
    pick: fn(bool) -> Route,
    on_remove: OnSelect,
    store: Store,
    p: Palette,
) -> Element {
    let chips = who
        .any_of
        .iter()
        .map(|target| (target.clone(), false))
        .chain(who.except.iter().map(|target| (target.clone(), true)))
        .collect();
    rect()
        .width(Size::fill())
        .spacing(6.)
        .child(
            rect()
                .horizontal()
                .content(Content::flex())
                .width(Size::fill())
                .cross_align(Alignment::center())
                .child(line(t!("dns-rules-who"), 13., 500, p.ink_muted).width(Size::flex(1.)))
                .child(AddLink {
                    label: t!("rules-except").into(),
                    on_press: Action::new(move || store.go(pick(true))),
                }),
        )
        .child(ChipField {
            chips,
            error: error.is_some(),
            on_add: Action::new(move || store.go(pick(false))),
            on_remove: Some(on_remove),
        })
        .map(error, |r, error| r.child(FieldMessage::error(error)))
        .into_element()
}

/// Whom a rule is for, in numbers, and which rules it beats.
fn reach(who: &[Target]) -> String {
    let personal = who
        .iter()
        .all(|t| matches!(t, Target::User { .. } | Target::Device { .. }));
    let wins = if personal {
        t!("dns-rules-personal-wins")
    } else {
        t!("dns-rules-personal-beats-it")
    };
    format!("{} {wins}", reaches(who))
}

/// How many people and devices `who` names.
fn reaches(who: &[Target]) -> String {
    let everyone = who.iter().any(|t| matches!(t, Target::Org { .. }));
    let people: u32 = who
        .iter()
        .map(|t| match t {
            Target::Group { people, .. } => *people,
            Target::User { .. } => 1,
            _ => 0,
        })
        .sum();
    let devices: u32 = who
        .iter()
        .map(|t| match t {
            Target::Group { devices, .. } | Target::User { devices, .. } => *devices,
            Target::Device { .. } => 1,
            _ => 0,
        })
        .sum();
    let devices = t!("count-devices", count = devices);
    if everyone {
        t!("dns-rules-reaches-everyone").to_owned()
    } else if people == 0 {
        t!("dns-rules-reaches", what = devices)
    } else {
        t!(
            "dns-rules-reaches-people",
            people = t!("count-people", count = people),
            devices = devices
        )
    }
}

fn changes(reach: DnsRuleReach) -> String {
    let changed = if reach.devices == 0 {
        t!("dns-rules-changes-nothing").to_owned()
    } else {
        t!(
            "dns-rules-changes",
            devices = t!("count-devices", count = reach.devices)
        )
    };
    if reach.needs_approval {
        format!("{changed} {}", t!("dns-rules-another-approves"))
    } else {
        changed
    }
}

/// A rule, field by field.
fn facts(rule: &DnsRuleForm, lists: &[DnsList], clock: &Clock, p: Palette) -> Vec<Element> {
    let join = |targets: &[Target]| {
        targets
            .iter()
            .map(Target::label)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut items = vec![
        fact(p, t!("dns-lists-name"), rule.name.clone()),
        fact(p, t!("dns-rules-who"), join(&rule.who.any_of)),
    ];
    if !rule.who.except.is_empty() {
        items.push(fact(p, t!("rules-except"), join(&rule.who.except)));
    }
    items.push(fact(
        p,
        if rule.effect == Effect::Block {
            t!("kit-blocks")
        } else {
            t!("kit-allows")
        },
        about(rule, lists),
    ));
    items.push(fact(p, t!("rules-when"), hours(rule, clock)));
    items.push(fact(
        p,
        t!("dns-rules-until"),
        rule.until.map_or_else(
            || t!("dns-rules-no-end").to_owned(),
            |until| clock.moment(until),
        ),
    ));
    if rule.blocks_names() {
        items.push(fact(
            p,
            t!("dns-rules-notifies"),
            if rule.tell {
                t!("dns-rules-notifies-yes").to_owned()
            } else {
                t!("dns-rules-notifies-no").to_owned()
            },
        ));
    }
    vec![rows(p, items).into_element()]
}

/// One field: its name beside its value, which takes the lines it needs.
fn fact(p: Palette, label: &str, value: String) -> Element {
    rect()
        .horizontal()
        .content(Content::flex())
        .width(Size::fill())
        .padding((8., 12.))
        .spacing(8.)
        .child(text(label.to_owned(), 13., 400, p.ink_muted).width(Size::px(76.)))
        .child(text(value, 13., 600, p.ink).width(Size::flex(1.)))
        .into_element()
}

/// Lists the coordinator could not look into, if any.
fn unread_banner(unread: &[String]) -> Option<Element> {
    (!unread.is_empty()).then(|| {
        Banner::new(
            Tone::Warning,
            t!("dns-rules-unread"),
            t!("dns-rules-unread-body", lists = unread.join(", ")),
        )
        .into_element()
    })
}
