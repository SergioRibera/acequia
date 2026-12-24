//! What an owner still has to do on a new organization, at the top of Admin.
//!
//! Link their account, let devices reach each other, add another device.
//! Every step is read from the organization itself, so it is done when it is
//! done, wherever that happened; the guide goes with the last.

use acequia_i18n::t;
use freya::prelude::*;

use crate::backend::{Account, AdminOverview};
use crate::ui::icons::IconName;
use crate::ui::kit::{Btn, ResultEnd, ResultRow, TileTone, rows, section};
use crate::ui::nav::Route;
use crate::ui::store::Store;
use crate::ui::theme::Palette;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    LinkAccount,
    FirstRule,
    AnotherDevice,
}

/// The steps with whether each is done; `None` when nothing is left.
fn steps(account: &Account, overview: &AdminOverview) -> Option<Vec<(Step, bool)>> {
    let mut steps = Vec::new();
    // Without a provider on the server there is nothing to link.
    if overview.providers.is_some_and(|count| count > 0) {
        steps.push((Step::LinkAccount, !account.unlinked()));
    }
    steps.push((Step::FirstRule, overview.rules > 0));
    steps.push((
        Step::AnotherDevice,
        account.devices > 1 || overview.users > 1,
    ));
    steps.iter().any(|(_, done)| !done).then_some(steps)
}

/// The guide, for an owner with something left to do.
#[must_use]
pub fn guide(
    store: Store,
    account: &Account,
    overview: &AdminOverview,
    p: Palette,
) -> Option<Element> {
    let steps = steps(account, overview)?;
    let items = steps
        .into_iter()
        .map(|(step, done)| {
            let (icon, title, detail, route) = match step {
                Step::LinkAccount => (
                    IconName::User,
                    t!("first-steps-link"),
                    t!("first-steps-link-body"),
                    Route::Account,
                ),
                Step::FirstRule => (
                    IconName::Rules,
                    t!("first-steps-rule"),
                    t!("first-steps-rule-body"),
                    Route::Rules,
                ),
                Step::AnotherDevice => (
                    IconName::Phone,
                    t!("first-steps-device"),
                    t!("first-steps-device-body"),
                    Route::NewInvite,
                ),
            };
            if done {
                ResultRow::new(IconName::Check, title, t!("first-steps-done"))
                    .tone(TileTone::Success)
                    .end(ResultEnd::Nothing)
                    .into_element()
            } else {
                ResultRow::new(icon, title, detail)
                    .tone(TileTone::Accent)
                    .on_press(move || store.go(route.clone()))
                    .into_element()
            }
        })
        .collect();
    let mut settings = store.settings;
    Some(
        rect()
            .width(Size::fill())
            .spacing(8.)
            .child(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .cross_align(Alignment::center())
                    .width(Size::fill())
                    .child(section(t!("first-steps-title"), p).width(Size::flex(1.)))
                    .child(
                        Btn::new(t!("first-steps-hide"))
                            .ghost()
                            .small()
                            .on_press(move || settings.write().first_steps_hidden = true),
                    ),
            )
            .child(rows(p, items))
            .into_element(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(linked: bool, devices: u32) -> Account {
        Account {
            name: "owner".into(),
            email: None,
            provider: linked.then(|| "Google".into()),
            initials: "O".into(),
            guest: false,
            devices,
            providers: Vec::new(),
        }
    }

    const fn overview(rules: u32, providers: Option<u32>) -> AdminOverview {
        AdminOverview {
            approvals: 0,
            active_invites: 0,
            users: 1,
            groups: 0,
            rules,
            requests: 0,
            dns_lists: 0,
            infra_warnings: None,
            providers,
            federations: None,
            asks: None,
            exit_nodes: 0,
            shares: 0,
        }
    }

    #[test]
    fn the_guide_ends_with_its_last_step() {
        assert_eq!(
            steps(&account(false, 1), &overview(0, Some(1))),
            Some(vec![
                (Step::LinkAccount, false),
                (Step::FirstRule, false),
                (Step::AnotherDevice, false),
            ])
        );
        assert_eq!(steps(&account(true, 2), &overview(1, Some(1))), None);
    }

    #[test]
    fn without_providers_there_is_no_account_to_link() {
        for providers in [None, Some(0)] {
            assert_eq!(steps(&account(false, 2), &overview(1, providers)), None);
        }
    }
}
