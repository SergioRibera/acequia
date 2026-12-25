//! What this device meets of what the organization's rules can require.

use acequia_i18n::t;
use freya::prelude::*;

use super::{loaded, page};
use crate::backend::DeviceCheck;
use crate::ui::icons::IconName;
use crate::ui::kit::{Btn, PillTone, StackHeader, Tone, card, check_row, hint, section, verdict};
use crate::ui::store::{use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// Requisitos de este dispositivo (from M17): every check, looked at when
/// the screen opens.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceChecksScreen;

impl Component for DeviceChecksScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let checks = use_load(|b| b.device_checks());
        let body = loaded(
            &checks.state.read(),
            p,
            move || checks.reload(),
            |checks_now| {
                let (required, rest): (Vec<&DeviceCheck>, Vec<&DeviceCheck>) =
                    checks_now.iter().partition(|check| check.required);
                let mut out = vec![summary(&required, p)];
                for (title, group) in [
                    (t!("checks-required"), required),
                    (t!("checks-not-required"), rest),
                ] {
                    if group.is_empty() {
                        continue;
                    }
                    out.push(section(title, p).into_element());
                    out.push(
                        card(p)
                            .padding((4., 0.))
                            .children(group.into_iter().map(|check| row(check, p)))
                            .into_element(),
                    );
                }
                out.push(
                    Btn::new(t!("network-check-now"))
                        .secondary()
                        .fill()
                        .on_press(move || checks.reload())
                        .into_element(),
                );
                out.push(hint(t!("checks-privacy"), p).into_element());
                out
            },
        );
        page(
            StackHeader::new(t!("checks-title"), store.back_action()),
            body,
            None,
        )
    }
}

fn summary(required: &[&DeviceCheck], p: Palette) -> Element {
    let failing = required.iter().filter(|check| check.fails()).count();
    if failing > 0 {
        verdict(
            Tone::Warning,
            IconName::Shield,
            &t!("checks-failing", count = failing),
            t!("checks-failing-why"),
            p,
        )
    } else if required.is_empty() {
        verdict(
            Tone::Info,
            IconName::Shield,
            t!("checks-nothing-required"),
            t!("checks-nothing-required-why"),
            p,
        )
    } else {
        verdict(
            Tone::Success,
            IconName::ShieldCheck,
            t!("checks-all-met"),
            "",
            p,
        )
    }
    .into_element()
}

fn row(check: &DeviceCheck, p: Palette) -> Element {
    let mut lines: Vec<String> = check.detail.iter().cloned().collect();
    let state = match check.meets {
        Some(true) => (t!("governance-meets"), PillTone::Gain),
        Some(false) => {
            lines.push(check.check.how_to().to_owned());
            // Red only for what takes access away.
            let tone = if check.required {
                PillTone::Loss
            } else {
                PillTone::Neutral
            };
            (t!("governance-doesn-t-meet"), tone)
        }
        None => {
            lines.push(t!("checks-unknown-why").to_owned());
            let tone = if check.required {
                PillTone::Wait
            } else {
                PillTone::Neutral
            };
            (t!("checks-unknown"), tone)
        }
    };
    check_row(check.check, &lines, Some(state), p).into_element()
}
