//! "¿Por qué se bloquea?": a person or a device, a name, the rule that
//! decided and the ones that lost.

use acequia_i18n::t;
use freya::prelude::*;

use super::super::dns_lists::can_edit;
use super::super::page;
use super::{For, unread_banner};
use crate::backend::clock::Clock;
use crate::backend::{
    DNS_RULE_NAME_MAX, DnsExplained, DnsExplainedRule, DnsOutcome, DnsRuleForm, DnsRuleRole,
    Effect, Selector, Target, domain_of,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Btn, PillTone, ResultEnd, ResultRow, Snack, StackHeader, TextField, TileTone, Tone,
    ValueField, hint, keyed, rows, section, verdict,
};
use crate::ui::nav::Route;
use crate::ui::store::{Store, run, use_backend, use_store};
use crate::ui::theme::{Palette, use_look};

/// A rule that lets `who` through to `name` until `until`.
#[must_use]
pub fn permission(who: &Target, name: &str, until: Option<i64>) -> DnsRuleForm {
    DnsRuleForm {
        name: format!("{}: {name}", who.label())
            .chars()
            .take(DNS_RULE_NAME_MAX)
            .collect(),
        effect: Effect::Allow,
        who: Selector {
            any_of: vec![who.clone()],
            except: Vec::new(),
        },
        names: vec![name.to_owned()],
        until,
        ..DnsRuleForm::default()
    }
}

/// "Redes en horario, por la lista Redes sociales".
#[must_use]
pub fn rule_and_list(found: &DnsExplainedRule) -> String {
    match &found.list {
        Some(list) => t!(
            "dns-rules-by-list",
            rule = found.rule.form.name,
            list = list
        ),
        None => found.rule.form.name.clone(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsExplainScreen;

impl Component for DnsExplainScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let clock = backend.clock();
        let (about, domain, mut answer) = (store.dns.about, store.dns.domain, store.dns.answer);
        let busy = use_state(|| false);
        let mut wrong = use_state(|| false);
        let who = about.read().clone();
        let ask = {
            let who = who.clone();
            move || {
                let Some(who) = who.clone() else { return };
                let Some(name) = domain_of(&domain.peek()) else {
                    wrong.set(true);
                    return;
                };
                wrong.set(false);
                run(
                    busy,
                    backend.explain_dns(who, name),
                    move |result| match result {
                        Ok(found) => answer.set(Some(found)),
                        Err(error) => store.snack(Snack::error(
                            "dns-lists",
                            t!("dns-rules-couldn-t-ask", e = error),
                        )),
                    },
                );
            }
        };
        let submit = ask.clone();
        let ready = who.is_some() && !domain.read().trim().is_empty();
        let mut body = vec![
            ValueField {
                label: t!("dns-rules-person-or-device").into(),
                icon: IconName::User,
                value: who
                    .as_ref()
                    .map_or_else(|| t!("dns-rules-choose").to_owned(), Target::label),
                helper: None,
                helper_color: None,
                on_press: Action::new(move || store.go(Route::PickDnsPerson)),
            }
            .into_element(),
            TextField::new(domain)
                .label(t!("dns-rules-domain"))
                .placeholder("www.instagram.com")
                .error(
                    (*wrong.read())
                        .then(|| t!("dns-rules-not-a-domain", name = domain.read().trim())),
                )
                .on_submit(submit)
                .into_element(),
            Btn::new(t!("dns-rules-ask"))
                .fill()
                .enabled(ready)
                .loading(*busy.read())
                .on_press(ask)
                .into_element(),
        ];
        // An answer about something else would mislead.
        let shown = answer.read().clone().filter(|found| {
            who.as_ref()
                .is_some_and(|who| who.label() == found.who.label())
                && domain_of(&domain.read()).as_deref() == Some(found.name.as_str())
        });
        if let Some(found) = shown {
            body.extend(result(&found, can_edit(store), store, &clock, p));
        }
        page(
            StackHeader::new(t!("dns-rules-why-blocked"), store.back_action()),
            body,
            None,
        )
    }
}

fn result(
    found: &DnsExplained,
    editor: bool,
    store: Store,
    clock: &Clock,
    p: Palette,
) -> Vec<Element> {
    let wins = found
        .rules
        .iter()
        .find(|rule| rule.role == DnsRuleRole::Wins);
    let (tone, icon, title) = match (found.outcome, found.until) {
        (DnsOutcome::Blocked, Some(until)) => (
            Tone::Danger,
            IconName::Ban,
            t!("dns-rules-blocked-until", until = clock.until(until)),
        ),
        (DnsOutcome::Blocked, None) => {
            (Tone::Danger, IconName::Ban, t!("dns-rules-blocked").into())
        }
        (DnsOutcome::Allowed, Some(until)) => (
            Tone::Success,
            IconName::Check,
            t!("dns-rules-allowed-until", until = clock.until(until)),
        ),
        (DnsOutcome::Allowed, None) => (
            Tone::Success,
            IconName::Check,
            t!("dns-rules-allowed").into(),
        ),
        (DnsOutcome::Open, _) => (
            Tone::Success,
            IconName::Check,
            t!("dns-rules-nothing-blocks").into(),
        ),
    };
    let body = wins.map_or_else(
        || t!("dns-rules-nothing-blocks-body").to_owned(),
        rule_and_list,
    );
    let mut out = vec![verdict(tone, icon, &title, &body, p).into_element()];
    out.extend(unread_banner(&found.unread));
    if !found.rules.is_empty() {
        out.push(section(t!("dns-rules-that-name-it"), p).into_element());
        let items = found
            .rules
            .iter()
            .map(|rule| {
                let opened = rule.rule.clone();
                let blocks = rule.rule.form.effect == Effect::Block;
                let whom = rule
                    .rule
                    .form
                    .who
                    .any_of
                    .iter()
                    .map(Target::label)
                    .collect::<Vec<_>>()
                    .join(", ");
                let (role, tone) = match rule.role {
                    DnsRuleRole::Wins => (t!("dns-rules-wins"), PillTone::Gain),
                    DnsRuleRole::Beaten => (t!("dns-rules-beaten"), PillTone::Neutral),
                    DnsRuleRole::Closed => (t!("dns-rules-closed"), PillTone::Neutral),
                    DnsRuleRole::NotForThem => (t!("dns-rules-not-for-them"), PillTone::Neutral),
                };
                keyed(
                    rule.rule.id.to_string(),
                    ResultRow::new(
                        if blocks {
                            IconName::Ban
                        } else {
                            IconName::Check
                        },
                        rule.rule.form.name.clone(),
                        if blocks {
                            t!("dns-rules-blocks-whom", whom = whom)
                        } else {
                            t!("dns-rules-allows-whom", whom = whom)
                        },
                    )
                    .tone(if blocks {
                        TileTone::Danger
                    } else {
                        TileTone::Success
                    })
                    .dimmed(rule.role != DnsRuleRole::Wins)
                    .end(ResultEnd::Pill(role.to_owned(), tone))
                    .on_press(move || {
                        store.dns.edit(&opened);
                        store.go(Route::DnsRule);
                    }),
                )
            })
            .collect();
        out.push(rows(p, items).into_element());
    }
    if editor && found.outcome == DnsOutcome::Blocked {
        let form = permission(&found.who, &found.name, Some(For::Week.end(clock)));
        out.push(
            Btn::new(t!("dns-rules-allow-for-a-while", who = found.who.label()))
                .secondary()
                .fill()
                .on_press(move || {
                    store.dns.start(form.clone());
                    store.go(Route::DnsRule);
                })
                .into_element(),
        );
        // Encrypted DNS stays closed whatever a rule allows.
        out.push(hint(t!("dns-rules-allow-hint"), p).into_element());
    }
    out
}
