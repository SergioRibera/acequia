//! Access rules (page 07): list, editor, review and approval. Pickers,
//! requests and the governance screens live in the submodules.

mod governance;
mod pickers;
mod requests;

pub use governance::*;
pub use pickers::*;
pub use requests::*;

use acequia_i18n::t;
use freya::prelude::*;

use super::{loaded, page, pair};
use crate::backend::mock::{describe_ports, describe_rule, describe_schedule};
use crate::backend::{
    Change, Effect, Field, FieldError, Preview, RequestId, Rule, RuleId, RuleKind, Selector,
    Submitted, Target, Warning,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, AddLink, Banner, Btn, ButtonKind, CardMode, ChipField, ConfirmDialog, EmptyState,
    FieldMessage, NavRow, OnSelect, PillTone, ResultEnd, ResultRow, RuleCard, SearchField,
    Segmented, Snack, StackHeader, Tag, TextField, TileTone, Tone, ValueField, action_bar, avatar,
    caps, card, diff, effect_tag, hint, keyed, lead, line, modal_sized, note, requirements, rows,
    stat_row, text,
};
use crate::ui::nav::Route;
use crate::ui::store::{Store, run, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// The rule being edited and the change on its way to review.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Draft {
    pub original: Option<Rule>,
    pub rule: Rule,
    pub show_errors: bool,
    /// A change that is not an edit (switch, undo, restore, delete).
    pub change: Option<Change>,
    /// Invite code kept while the phone asks for the VPN permission.
    pub pending_invite: Option<String>,
    /// The author's pending request this edit replaces, keeping it.
    pub request: Option<RequestId>,
}

impl Default for Draft {
    fn default() -> Self {
        Self::new_rule()
    }
}

impl Draft {
    #[must_use]
    pub fn new_rule() -> Self {
        Self {
            original: None,
            rule: Rule {
                id: RuleId(0),
                name: String::new(),
                description: String::new(),
                effect: Effect::Allow,
                enabled: true,
                who: Selector::default(),
                reaches: Selector::default(),
                ports: vec![],
                schedule: None,
                requires: vec![],
                kind: RuleKind::Visual,
                source: None,
                version: 0,
                devices: 0,
                pending: None,
                error: None,
                dns_profile: None,
            },
            show_errors: false,
            change: None,
            pending_invite: None,
            request: None,
        }
    }

    #[must_use]
    pub fn edit(rule: Rule) -> Self {
        Self {
            original: Some(rule.clone()),
            rule,
            ..Self::new_rule()
        }
    }

    /// The change Review shows and submits.
    #[must_use]
    pub fn change(&self) -> Change {
        if let Some(change) = &self.change {
            return change.clone();
        }
        let mut rule = self.rule.clone();
        if rule.name.is_empty() {
            rule.name = describe_rule(&rule);
        }
        match &self.original {
            Some(before) => Change::RuleUpdate {
                before: Box::new(before.clone()),
                after: Box::new(rule),
            },
            None => Change::RuleCreate(Box::new(rule)),
        }
    }

    /// Client-side mirror of the coordinator validation (contract 9.4).
    #[must_use]
    pub fn errors(&self) -> Vec<FieldError> {
        let rule = &self.rule;
        let mut errors = Vec::new();
        if rule.who.any_of.is_empty() {
            errors.push(FieldError {
                field: Field::Who,
                message: t!("rules-choose-at-least-one-group-person").into(),
            });
        }
        if rule.reaches.any_of.is_empty() && rule.dns_profile.is_none() {
            errors.push(FieldError {
                field: Field::Reaches,
                message: t!("rules-choose-at-least-one-destination").into(),
            });
        }
        for target in &rule.reaches.any_of {
            if let Target::Missing { name } = target {
                errors.push(FieldError {
                    field: Field::Reaches,
                    message: t!("rules-group-no-longer-exists-remove-it", name = name),
                });
            }
        }
        for port in &rule.ports {
            if port.from == 0 || port.to > 65_535 {
                errors.push(FieldError {
                    field: Field::Ports,
                    message: t!(
                        "rules-isn-t-port-they-go-from",
                        value = port.to.max(port.from)
                    ),
                });
            } else if port.from > port.to {
                errors.push(FieldError {
                    field: Field::Ports,
                    message: t!("rules-range-goes-from-low-to-high").into(),
                });
            }
        }
        if rule
            .schedule
            .as_ref()
            .is_some_and(|s| !s.days.iter().any(|d| *d))
        {
            errors.push(FieldError {
                field: Field::Schedule,
                message: t!("rules-choose-at-least-one-day").into(),
            });
        }
        errors
    }
}

fn error_for(errors: &[FieldError], field: Field) -> Option<String> {
    errors
        .iter()
        .find(|e| e.field == field)
        .map(|e| e.message.clone())
}

/// P01 / P02 / P29 / MP01: the rules list.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RulesScreen;

impl Component for RulesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let query = use_state(String::new);
        let list = use_load(|b| b.rules_list(crate::backend::RuleFilter::All, String::new()));
        let mut approval = use_state(|| None::<(Change, Preview)>);
        let new_rule = move || {
            let mut draft = store.draft;
            draft.set(Draft::new_rule());
            store.go(Route::RuleEditor);
        };
        let q = query.read().to_lowercase();
        let read_only = list.state.read().ready().is_some_and(|l| l.read_only);
        let body = loaded(
            &list.state.read(),
            p,
            move || list.reload(),
            |l| {
                let mut out = Vec::new();
                if l.read_only {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("rules-read-only"),
                            t!("rules-with-auditor-role-you-can-view"),
                        )
                        .action(t!("rules-ask-for-role"), move || store.go(Route::Roles))
                        .into_element(),
                    );
                    out.push(
                        Btn::new(t!("rules-test-access"))
                            .secondary()
                            .fill()
                            .on_press(move || {
                                store.go(Route::CheckAccess {
                                    from: None,
                                    to: None,
                                });
                            })
                            .into_element(),
                    );
                } else {
                    let requests = l.requests_to_approve;
                    out.push(
                        pair(
                            Btn::new(t!("rules-test-access"))
                                .secondary()
                                .on_press(move || {
                                    store.go(Route::CheckAccess {
                                        from: None,
                                        to: None,
                                    });
                                }),
                            Btn::new(t!("rules-requests", requests = requests))
                                .secondary()
                                .on_press(move || store.go(Route::Requests)),
                        )
                        .into_element(),
                    );
                }
                if l.rules.is_empty() {
                    out.push(
                        EmptyState::new(
                            IconName::Filter,
                            t!("rules-no-rules-yet"),
                            t!("rules-everything-is-closed-no-device-reaches"),
                        )
                        .into_element(),
                    );
                    out.push(caps(t!("rules-start-from-template"), p).into_element());
                    out.push(templates(store, p).into_element());
                    out.push(
                        Btn::new(t!("rules-create-rule-from-scratch"))
                            .fill()
                            .on_press(new_rule)
                            .into_element(),
                    );
                    return out;
                }
                out.push(
                    SearchField::new(query, t!("rules-search-rules-groups-or-people"))
                        .into_element(),
                );
                let matches: Vec<&Rule> = l
                    .rules
                    .iter()
                    .filter(|r| {
                        q.is_empty()
                            || describe_rule(r).to_lowercase().contains(&q)
                            || r.description.to_lowercase().contains(&q)
                    })
                    .collect();
                if matches.is_empty() {
                    out.push(
                        EmptyState::new(
                            IconName::Search,
                            t!("rules-nothing-matches", read = query.read()),
                            t!("rules-try-group-person-or-device"),
                        )
                        .into_element(),
                    );
                    return out;
                }
                let blocks: Vec<&Rule> = matches
                    .iter()
                    .copied()
                    .filter(|r| r.effect == Effect::Block)
                    .collect();
                let allows: Vec<&Rule> = matches
                    .iter()
                    .copied()
                    .filter(|r| r.effect == Effect::Allow)
                    .collect();
                let card_for = |rule: &Rule| -> Element {
                    let key = rule.id.0;
                    let r = rule.clone();
                    let toggle_rule = rule.clone();
                    let backend = backend.clone();
                    let single = l.single_admin;
                    let mode = if l.read_only {
                        CardMode::ReadOnly
                    } else {
                        CardMode::Editable
                    };
                    let card = RuleCard::new(rule.clone())
                        .mode(mode)
                        .on_press(move || {
                            let mut draft = store.draft;
                            if r.kind == RuleKind::Advanced {
                                store.go(Route::AdvancedRule(r.id));
                            } else if r.dns_profile.is_some() {
                                store.go(Route::DnsGroup(crate::backend::GroupId(10)));
                            } else {
                                draft.set(Draft::edit(r.clone()));
                                store.go(Route::RuleEditor);
                            }
                        })
                        .on_toggle(move || {
                            let change = Change::RuleEnable {
                                rule: Box::new(toggle_rule.clone()),
                                enabled: !toggle_rule.enabled,
                            };
                            if single {
                                let mut draft = store.draft;
                                draft.write().change = Some(change);
                                store.go(Route::Review);
                            } else {
                                let future = backend.changes_preview(change.clone());
                                crate::ui::store::detach(async move {
                                    match future.await {
                                        Ok(preview) => approval.set(Some((change, preview))),
                                        Err(e) => store.snack(Snack::error(
                                            "preview",
                                            t!("rules-couldn-t-calculate-impact", e = e),
                                        )),
                                    }
                                });
                            }
                        });
                    keyed(key, card)
                };
                if !blocks.is_empty() {
                    out.push(caps(t!("rules-blocks-always-win"), p).into_element());
                    out.extend(blocks.into_iter().map(card_for));
                }
                if !allows.is_empty() {
                    out.push(caps(t!("rules-allows-order-doesn-t-matter"), p).into_element());
                    out.extend(allows.into_iter().take(80).map(card_for));
                }
                out.push(
                    Btn::new(t!("rules-rule-history"))
                        .ghost()
                        .fill()
                        .icon(IconName::Clock)
                        .on_press(move || store.go(Route::History))
                        .into_element(),
                );
                out
            },
        );
        let mut header = StackHeader::new(t!("rules-access-rules"), store.back_action());
        if !read_only {
            header = header.action(IconName::Plus, t!("rules-new-rule"), new_rule);
        }
        page(header, body, None).maybe_child(approval.read().clone().map(|(change, preview)| {
            ApprovalModal {
                change,
                preview,
                on_done: Action::new(move || {
                    approval.set(None);
                    list.reload();
                }),
                on_cancel: Action::new(move || approval.set(None)),
            }
        }))
    }
}

fn templates(store: Store, p: Palette) -> Rect {
    let pick = move |rule: Rule| {
        move || {
            let mut draft = store.draft;
            let mut d = Draft::new_rule();
            d.rule = rule.clone();
            draft.set(d);
            store.go(Route::RuleEditor);
        }
    };
    let base = Draft::new_rule().rule;
    let own = Rule {
        who: Selector {
            any_of: vec![Target::Org {
                name: "acme.example".into(),
                devices: 312,
            }],
            except: vec![],
        },
        reaches: Selector {
            any_of: vec![Target::OwnDevices],
            except: vec![],
        },
        ..base.clone()
    };
    let admins = Rule {
        who: Selector {
            any_of: vec![Target::Group {
                id: crate::backend::GroupId(22),
                name: "admins".into(),
                people: 2,
                devices: 4,
            }],
            except: vec![],
        },
        reaches: Selector {
            any_of: vec![Target::Org {
                name: "acme.example".into(),
                devices: 312,
            }],
            except: vec![],
        },
        ..base.clone()
    };
    let team = Rule {
        ports: vec![
            crate::backend::PortRange {
                protocol: crate::backend::Protocol::Tcp,
                from: 22,
                to: 22,
            },
            crate::backend::PortRange {
                protocol: crate::backend::Protocol::Tcp,
                from: 443,
                to: 443,
            },
        ],
        ..base
    };
    rows(
        p,
        vec![
            ResultRow::new(
                IconName::User,
                t!("rules-everyone-to-their-own-devices"),
                t!("rules-whole-organization-can-reach-their-own"),
            )
            .tone(TileTone::Info)
            .on_press(pick(own))
            .into_element(),
            ResultRow::new(
                IconName::Shield,
                t!("rules-admins-to-whole-network"),
                t!("rules-admins-can-reach-whole-organization"),
            )
            .tone(TileTone::Accent)
            .on_press(pick(admins))
            .into_element(),
            ResultRow::new(
                IconName::Server,
                t!("rules-team-to-its-servers"),
                t!("rules-you-choose-group-and-servers-ssh"),
            )
            .on_press(pick(team))
            .into_element(),
        ],
    )
}

/// P03 / P09 / MP03 / A14: the one-column rule editor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EditorScreen;

impl Component for EditorScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.draft;
        let d = draft.read().clone();
        let rule = &d.rule;
        let errors = if d.show_errors { d.errors() } else { vec![] };
        let blocked = !errors.is_empty();
        let mut confirm_delete = use_state(|| false);
        let editing = d.original.is_some();
        let unchanged = d.original.as_ref() == Some(&d.rule);
        let effect = usize::from(rule.effect == Effect::Block);
        let devices: u32 = rule.who.any_of.iter().map(target_devices).sum();
        let people: u32 = rule.who.any_of.iter().map(target_people).sum();
        let reach_devices: u32 = rule.reaches.any_of.iter().map(target_devices).sum();
        let chips_who: Vec<(Target, bool)> = rule
            .who
            .any_of
            .iter()
            .map(|t| (t.clone(), false))
            .chain(rule.who.except.iter().map(|t| (t.clone(), true)))
            .collect();
        let chips_reach: Vec<(Target, bool)> = rule
            .reaches
            .any_of
            .iter()
            .map(|t| (t.clone(), false))
            .collect();
        let who_count = rule.who.any_of.len();
        let mut body = vec![
            Segmented::new(&[t!("rules-allow"), t!("rules-block")], effect)
                .on_select(move |i| {
                    let mut d = draft.write();
                    d.rule.effect = if i == 1 { Effect::Block } else { Effect::Allow };
                    if i == 1 {
                        d.rule.ports.clear();
                        d.rule.requires.clear();
                    }
                })
                .into_element(),
        ];
        body.push(
            rect()
                .width(Size::fill())
                .spacing(6.)
                .child(
                    rect()
                        .horizontal()
                        .content(Content::flex())
                        .width(Size::fill())
                        .cross_align(Alignment::center())
                        .child(line(t!("rules-who"), 13., 500, p.ink_muted).width(Size::flex(1.)))
                        .child(AddLink {
                            label: t!("rules-except").into(),
                            on_press: Action::new(move || {
                                store.go(Route::PickWho { except: true });
                            }),
                        }),
                )
                .child(ChipField {
                    chips: chips_who,
                    error: error_for(&errors, Field::Who).is_some(),
                    on_add: Action::new(move || store.go(Route::PickWho { except: false })),
                    on_remove: Some(OnSelect::new(move |i| {
                        let mut d = draft.write();
                        if i < who_count {
                            d.rule.who.any_of.remove(i);
                        } else {
                            d.rule.who.except.remove(i - who_count);
                        }
                    })),
                })
                .map(error_for(&errors, Field::Who), |r, e| {
                    r.child(FieldMessage::error(e))
                })
                .maybe(
                    error_for(&errors, Field::Who).is_none() && devices > 0,
                    |r| {
                        r.child(hint(
                            t!(
                                "rules-from",
                                value = t!("count-devices", count = devices),
                                value2 = t!("count-people", count = people)
                            ),
                            p,
                        ))
                    },
                )
                .into_element(),
        );
        if rule.effect == Effect::Allow {
            body.push(
                ValueField {
                    label: t!("rules-device-requirements").into(),
                    icon: IconName::ShieldCheck,
                    value: if rule.requires.is_empty() {
                        t!("rules-none").into()
                    } else {
                        requirements(&rule.requires)
                    },
                    helper: (!rule.requires.is_empty())
                        .then(|| t!("rules-3-of-don-t-meet-them", value = devices.max(3))),
                    helper_color: None,
                    on_press: Action::new(move || store.go(Route::PickPosture)),
                }
                .into_element(),
            );
        }
        body.push(
            rect()
                .width(Size::fill())
                .spacing(6.)
                .child(line(t!("rules-can-reach"), 13., 500, p.ink_muted))
                .child(ChipField {
                    chips: chips_reach,
                    error: error_for(&errors, Field::Reaches).is_some(),
                    on_add: Action::new(move || store.go(Route::PickReaches)),
                    on_remove: Some(OnSelect::new(move |i| {
                        draft.write().rule.reaches.any_of.remove(i);
                    })),
                })
                .map(error_for(&errors, Field::Reaches), |r, e| {
                    r.child(FieldMessage::error(e))
                })
                .maybe(
                    error_for(&errors, Field::Reaches).is_none() && reach_devices > 0,
                    |r| {
                        r.child(hint(
                            if reach_devices == 1 {
                                t!("rules-1-device").to_owned()
                            } else {
                                t!("rules-devices", reach_devices = reach_devices)
                            },
                            p,
                        ))
                    },
                )
                .into_element(),
        );
        if rule.effect == Effect::Allow {
            let port_error = error_for(&errors, Field::Ports);
            body.push(
                ValueField {
                    label: t!("rules-ports").into(),
                    icon: IconName::Network,
                    value: describe_ports(&rule.ports),
                    helper: port_error.clone().or_else(|| {
                        rule.ports
                            .is_empty()
                            .then(|| t!("rules-if-you-leave-it-empty-all").to_owned())
                    }),
                    helper_color: port_error.map(|_| p.danger),
                    on_press: Action::new(move || store.go(Route::PickPorts)),
                }
                .into_element(),
            );
        }
        body.push(
            ValueField {
                label: t!("rules-when").into(),
                icon: IconName::Clock,
                value: rule
                    .schedule
                    .as_ref()
                    .map_or_else(|| t!("rules-always").into(), describe_schedule),
                helper: rule.schedule.as_ref().map(|s| {
                    t!(
                        "rules-active-now-until",
                        value = s.to.0,
                        value2 = format!("{:02}", s.to.1)
                    )
                }),
                helper_color: rule.schedule.as_ref().map(|_| p.success),
                on_press: Action::new(move || store.go(Route::PickSchedule)),
            }
            .into_element(),
        );
        let description = use_state(|| d.rule.description.clone());
        use_side_effect(move || {
            let text = description.read().clone();
            if draft.peek().rule.description != text {
                draft.write().rule.description = text;
            }
        });
        body.push(
            TextField::new(description)
                .label(t!("rules-description"))
                .helper(t!("rules-so-other-admins-understand-what-it"))
                .into_element(),
        );
        if !errors.is_empty() {
            body.push(
                Banner::new(
                    Tone::Warning,
                    t!("rules-check-marked-fields"),
                    t!("rules-nothing-was-applied-your-draft-is"),
                )
                .into_element(),
            );
        } else if !rule.who.any_of.is_empty() && !rule.reaches.any_of.is_empty() {
            body.push(
                card(p)
                    .padding(12.)
                    .spacing(4.)
                    .child(line(t!("rules-in-words"), 12., 600, p.ink_subtle))
                    .child(text(sentence_of(rule), 13., 400, p.ink).width(Size::fill()))
                    .into_element(),
            );
        }
        if editing {
            body.push(
                NavRow::new(IconName::Trash, t!("rules-delete-rule"))
                    .destructive()
                    .on_press(move || confirm_delete.set(true))
                    .into_element(),
            );
        }
        let review = move || {
            let mut d = draft.write();
            d.change = None;
            if d.errors().is_empty() {
                d.show_errors = false;
                drop(d);
                store.go(Route::Review);
            } else {
                d.show_errors = true;
            }
        };
        let bar = action_bar(
            None,
            vec![
                Btn::new(t!("rules-test"))
                    .secondary()
                    .fill()
                    .enabled(!blocked)
                    .on_press(move || {
                        store.go(Route::CheckAccess {
                            from: None,
                            to: None,
                        });
                    })
                    .into_element(),
                Btn::new(t!("rules-review-changes"))
                    .fill()
                    .enabled(!blocked && !unchanged)
                    .on_press(review)
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new(
                if editing {
                    t!("rules-edit-rule")
                } else {
                    t!("rules-new-rule")
                },
                store.back_action(),
            ),
            body,
            Some(bar.into_element()),
        )
        .maybe(*confirm_delete.read(), |r| {
            let original = d.original.clone();
            r.child(ConfirmDialog {
                title: t!("rules-delete-this-rule").into(),
                body: t!("rules-first-you-ll-see-who-loses").into(),
                confirm: t!("rules-review-deletion").into(),
                danger: true,
                busy: false,
                on_confirm: Action::new(move || {
                    confirm_delete.set(false);
                    if let Some(rule) = original.clone() {
                        draft.write().change = Some(Change::RuleDelete(Box::new(rule)));
                        store.go(Route::Review);
                    }
                }),
                on_cancel: Action::new(move || confirm_delete.set(false)),
            })
        })
    }
}

const fn target_devices(target: &Target) -> u32 {
    match target {
        Target::Org { devices, .. }
        | Target::Group { devices, .. }
        | Target::User { devices, .. } => *devices,
        Target::Device { .. } => 1,
        _ => 0,
    }
}

fn target_people(target: &Target) -> u32 {
    match target {
        Target::Group { people, .. } => *people,
        Target::User { .. } => 1,
        Target::Org { devices, .. } => devices * 13 / 100,
        _ => 0,
    }
}

/// "En palabras": the whole rule as one sentence.
#[must_use]
pub fn sentence_of(rule: &Rule) -> String {
    let mut parts = vec![describe_rule(rule)];
    if !rule.who.except.is_empty() {
        parts.push(t!(
            "rules-except-2",
            value = rule
                .who
                .except
                .iter()
                .map(Target::label)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if rule.effect == Effect::Allow {
        parts.push(describe_ports(&rule.ports).to_lowercase());
    }
    if let Some(schedule) = &rule.schedule {
        parts.push(describe_schedule(schedule).to_lowercase());
    }
    if !rule.requires.is_empty() {
        parts.push(t!(
            "rules-only-with",
            value = requirements(&rule.requires).to_lowercase()
        ));
    }
    let mut s = parts.join(", ");
    s.push('.');
    s
}

/// P10 / P11 / MP10: review before every change of access.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReviewScreen;

impl Component for ReviewScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let change = store.draft.read().change();
        let preview_change = change.clone();
        let preview = use_load(move |b| b.changes_preview(preview_change.clone()));
        let mut approval = use_state(|| false);
        let busy = use_state(|| false);
        let submit_change = change.clone();
        let updating = store.draft.read().request;
        let apply = {
            let backend = backend;
            move || {
                let future = match updating {
                    Some(id) => backend.update_request(id, submit_change.clone()),
                    None => backend.changes_submit(submit_change.clone(), String::new()),
                };
                run(busy, future, move |r| finish(store, r));
            }
        };
        let ready = preview.state.read().ready().cloned();
        let body = loaded(
            &preview.state.read(),
            p,
            move || preview.reload(),
            |pv| review_body(&change, pv, p, store),
        );
        let bar = ready.map(|pv| {
            let losing = pv.impact.lose > 0 && pv.impact.gain == 0;
            let info = (!pv.needs_approval).then(|| {
                note(&t!("rules-you-re-only-person-with-role", role = pv.role), p).into_element()
            });
            let primary = if updating.is_some() {
                Btn::new(t!("rules-update-request"))
                    .fill()
                    .loading(*busy.read())
                    .on_press(apply.clone())
            } else if pv.needs_approval {
                Btn::new(t!("rules-send-for-approval"))
                    .kind(if losing {
                        ButtonKind::Danger
                    } else {
                        ButtonKind::Primary
                    })
                    .fill()
                    .on_press(move || approval.set(true))
            } else {
                Btn::new(t!("rules-apply"))
                    .kind(if losing {
                        ButtonKind::Danger
                    } else {
                        ButtonKind::Primary
                    })
                    .fill()
                    .loading(*busy.read())
                    .on_press(apply.clone())
            };
            action_bar(
                info,
                vec![
                    Btn::new(t!("rules-back"))
                        .secondary()
                        .fill()
                        .on_press(move || store.back())
                        .into_element(),
                    primary.into_element(),
                ],
                p,
            )
            .into_element()
        });
        let modal_preview = preview.state.read().ready().cloned();
        let change = store.draft.read().change();
        page(
            StackHeader::new(t!("rules-review-changes"), store.back_action()),
            body,
            bar,
        )
        .maybe_child(
            modal_preview
                .filter(|_| *approval.read())
                .map(|pv| ApprovalModal {
                    change: change.clone(),
                    preview: pv,
                    on_done: Action::new(move || approval.set(false)),
                    on_cancel: Action::new(move || approval.set(false)),
                }),
        )
    }
}

/// What happens after a submit: snackbar, history and back to the list.
fn finish(store: Store, result: Result<Submitted, crate::backend::BackendError>) {
    match result {
        Ok(Submitted::Applied { version }) => {
            store.bump();
            let mut nav = store.nav;
            nav.write().back_to(|r| *r == Route::Rules);
            store.snack(
                Snack::success("rule", t!("rules-rule-applied-as-v", version = version))
                    .action(t!("rules-view"), move || store.go(Route::History)),
            );
        }
        Ok(Submitted::Updated { .. }) => {
            store.bump();
            let mut draft = store.draft;
            draft.write().request = None;
            let mut nav = store.nav;
            nav.write().back_to(|r| *r == Route::Requests);
            store.snack(
                Snack::success(
                    "rule",
                    t!("rules-request-updated-approver-reviews-it-again"),
                )
                .action(t!("rules-view"), move || store.go(Route::Requests)),
            );
        }
        Ok(Submitted::Requested { approver, .. }) => {
            store.bump();
            let mut nav = store.nav;
            nav.write().back_to(|r| *r == Route::Rules);
            store.snack(
                Snack::success("rule", t!("rules-request-sent-to", approver = approver))
                    .action(t!("rules-view"), move || store.go(Route::Requests)),
            );
        }
        Err(crate::backend::BackendError::Invalid(errors)) => {
            let mut draft = store.draft;
            draft.write().show_errors = true;
            store.snack(Snack::error(
                "rule",
                errors
                    .first()
                    .map_or_else(|| t!("rules-rule-has-errors").into(), |e| e.message.clone()),
            ));
        }
        Err(crate::backend::BackendError::CoordinatorUnreachable) => {
            store.snack(Snack::error(
                "rule",
                t!("rules-no-connection-to-coordinator-nothing-was"),
            ));
        }
        Err(e) => store.snack(Snack::error("rule", t!("rules-couldn-t-apply-rule", e = e))),
    }
}

fn review_body(change: &Change, pv: &Preview, p: Palette, store: Store) -> Vec<Element> {
    let mut out = Vec::new();
    let impact = &pv.impact;
    if let Some(rule) = change.rule() {
        let is_new = matches!(change, Change::RuleCreate(_));
        if rule.effect == Effect::Block || is_new {
            out.push(
                RuleCard::new(rule.clone())
                    .mode(CardMode::Plain)
                    .note(if is_new {
                        t!("rules-new-rule-2")
                    } else {
                        t!("rules-edited")
                    })
                    .into_element(),
            );
        } else {
            out.push(lead(t!("rules-nothing-was-applied-yet-this-is"), p).into_element());
            let summary = rect()
                .horizontal()
                .content(Content::flex())
                .spacing(8.)
                .width(Size::fill())
                .child(effect_tag(
                    if rule.effect == Effect::Block {
                        Tag::Block
                    } else {
                        Tag::Allow
                    },
                    p,
                ))
                .child(
                    text(
                        format!(
                            "{}, {}",
                            describe_rule(rule),
                            match change {
                                Change::RuleDelete(_) => t!("rules-change-deleted"),
                                Change::RuleEnable { enabled: true, .. } =>
                                    t!("rules-change-turned-on"),
                                Change::RuleEnable { enabled: false, .. } =>
                                    t!("rules-change-turned-off"),
                                _ => t!("rules-change-edited"),
                            }
                        ),
                        12.,
                        400,
                        p.ink_muted,
                    )
                    .width(Size::flex(1.)),
                );
            let mut c = card(p).padding(12.).spacing(10.).child(summary);
            for row in &pv.diff {
                c = c.child(diff(&row.field, &row.before, &row.after, p));
            }
            out.push(c.into_element());
        }
    }
    if impact.lose > 0 {
        out.push(
            Banner::new(
                Tone::Danger,
                t!(
                    "rules-1-device-loses-access-devices-lose",
                    lose = impact.lose
                ),
                t!(
                    "rules-their-connections-are-cut-as-soon",
                    connected_losing = impact.connected_losing
                ),
            )
            .action(t!("rules-see", lose = impact.lose), move || {
                store.go(Route::CheckAccess {
                    from: None,
                    to: None,
                });
            })
            .into_element(),
        );
    }
    for warning in &impact.warnings {
        let (title, body) = match warning {
            Warning::NoEffect { covered_by } => (
                t!("rules-this-rule-wouldn-t-change-anything").to_owned(),
                t!(
                    "rules-rule-already-allows-all-of-this",
                    covered_by = covered_by
                ),
            ),
            Warning::Overridden { by } => (
                t!("rules-block-already-covers-this").to_owned(),
                format!("{by}."),
            ),
            Warning::NoDeviceMeetsRequirements => (
                t!("rules-no-device-meets-these-requirements-today").to_owned(),
                String::new(),
            ),
            Warning::PeerBudget { device, peers, cap } => (
                t!("rules-would-have-peers", device = device, peers = peers),
                t!("rules-phone-gets-up-to-about", cap = cap),
            ),
            Warning::TooManyExceptions => (
                t!("rules-too-many-exceptions").to_owned(),
                t!("rules-use-group-for-exceptions").to_owned(),
            ),
        };
        out.push(Banner::new(Tone::Warning, title, body).into_element());
    }
    out.push(caps(t!("rules-what-changes"), p).into_element());
    let mut stats = card(p).padding(12.).spacing(8.);
    let count = |n: u32| {
        if n == 0 {
            t!("rules-nobody").to_owned()
        } else {
            t!("rules-1-device-devices", n = n)
        }
    };
    stats = stats.child(stat_row(
        t!("rules-gain-access"),
        count(impact.gain),
        if impact.gain > 0 { p.success } else { p.ink },
        p,
    ));
    stats = stats.child(stat_row(
        t!("rules-lose-access"),
        count(impact.lose),
        if impact.lose > 0 { p.danger } else { p.ink },
        p,
    ));
    stats = stats.child(stat_row(
        t!("rules-get-update"),
        count(impact.updated),
        p.ink,
        p,
    ));
    if let Some((device, peers, delta)) = &impact.max_outbound {
        stats = stats.child(stat_row(
            t!("rules-more-peers-on-one-device"),
            format!(
                "{device}, {peers} ({})",
                if *delta == 0 {
                    t!("rules-same").to_owned()
                } else {
                    format!("{delta:+}")
                }
            ),
            p.ink,
            p,
        ));
    }
    out.push(stats.into_element());
    if !impact.wins_over.is_empty() {
        out.push(caps(t!("rules-wins-over"), p).into_element());
        for rule in &impact.wins_over {
            out.push(
                RuleCard::new(rule.clone())
                    .mode(CardMode::Overridden)
                    .into_element(),
            );
        }
    }
    if !impact.examples.is_empty() {
        out.push(caps(t!("rules-examples"), p).into_element());
        let items = impact
            .examples
            .iter()
            .map(|(pair, detail, tag)| {
                ResultRow::new(IconName::Laptop, pair.clone(), detail.clone())
                    .end(ResultEnd::Pill(tag.clone(), PillTone::Gain))
                    .into_element()
            })
            .collect();
        out.push(rows(p, items).into_element());
    }
    out
}

/// P12 / MP12: send for approval, modal on desktop and sheet on phones.
#[derive(Clone, PartialEq)]
pub struct ApprovalModal {
    pub change: Change,
    pub preview: Preview,
    pub on_done: Action,
    pub on_cancel: Action,
}

impl Component for ApprovalModal {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let note_text = use_state(String::new);
        let busy = use_state(|| false);
        let pv = &self.preview;
        let approver = pv.approvers.first().cloned().unwrap_or_default();
        let others = pv.role_members.saturating_sub(1);
        let lead_text = if let Change::RuleEnable {
            rule,
            enabled: true,
        } = &self.change
        {
            t!(
                "rules-enable-needs-approval",
                rule = describe_rule(rule),
                gain = pv.impact.gain,
                members = pv.role_members,
                role = pv.role,
                others = others
            )
        } else {
            t!(
                "rules-change-needs-approval",
                members = pv.role_members,
                role = pv.role,
                others = others
            )
        };
        let change = self.change.clone();
        let done = self.on_done.clone();
        let cancel = self.on_cancel.clone();
        let send = move || {
            let future = backend.changes_submit(change.clone(), note_text.read().clone());
            let done = done.clone();
            run(busy, future, move |r| {
                done.call();
                finish(store, r);
            });
        };
        let body = rect()
            .width(Size::fill())
            .spacing(16.)
            .child(
                rect()
                    .horizontal()
                    .cross_align(Alignment::center())
                    .spacing(10.)
                    .child(
                        rect()
                            .width(Size::px(32.))
                            .height(Size::px(32.))
                            .corner_radius(8.)
                            .background(p.accent_subtle)
                            .center()
                            .child(Icon::new(IconName::Send, 16., p.accent_ink)),
                    )
                    .child(line(t!("rules-send-for-approval"), 16., 600, p.ink)),
            )
            .child(text(lead_text, 14., 400, p.ink).width(Size::fill()))
            .child(
                rect()
                    .horizontal()
                    .cross_align(Alignment::center())
                    .spacing(8.)
                    .child(avatar(&approver.1, 32., p))
                    .child(line(
                        t!("rules-can-approve", value = approver.0),
                        13.,
                        400,
                        p.ink_muted,
                    )),
            )
            .child(
                TextField::new(note_text)
                    .label(t!("rules-note-for-approver-optional"))
                    .placeholder(t!("rules-for-example-what-change-is-for"))
                    .helper(t!("rules-seen-by-approver-and-in-history")),
            )
            .child(pair(
                Btn::new(t!("rules-cancel"))
                    .secondary()
                    .on_press(move || cancel.call()),
                Btn::new(t!("rules-send-request"))
                    .loading(*busy.read())
                    .on_press(send),
            ));
        modal_sized(
            p,
            look.form.is_phone(),
            328.,
            self.on_cancel.clone(),
            body.into_element(),
        )
    }
}
