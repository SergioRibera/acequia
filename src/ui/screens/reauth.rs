//! Proving again who a device belongs to: the banner on Red, the screen
//! where its person signs in again, and the owners' setting with the
//! devices about to lose access.

use acequia_i18n::t;
use freya::prelude::*;

use super::{loaded, page, show_more};
use crate::backend::{
    BackendHandle, GroupId, GroupSummary, ReauthDevice, ReauthSettings, Reauthentication, Submitted,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Banner, Btn, NavRow, SearchField, Snack, StackHeader, TextField, Tone, Trailing, action_bar,
    hint, rows, section,
};
use crate::ui::nav::{Route, Tab};
use crate::ui::store::{Store, detach, run, use_backend, use_load, use_pages, use_store};
use crate::ui::theme::use_look;

const DAY: i64 = 86_400;

/// Whole days until `due`, today counting as none.
pub(crate) fn days_left(due: i64, now: i64) -> i64 {
    due.saturating_sub(now).max(0) / DAY
}

/// Title and body for where this device stands, and whether its person
/// can do something about it; nothing while no proof is due.
pub(crate) fn wording(state: Reauthentication, now: i64) -> Option<(Tone, String, &'static str)> {
    let (tone, title) = if state.expired {
        (Tone::Danger, t!("reauth-access-expired").to_owned())
    } else {
        let days = days_left(state.due?, now);
        (Tone::Warning, t!("reauth-access-expires-in", days = days))
    };
    let body = match (state.expired, state.sign_in) {
        (true, true) => t!("reauth-sign-in-to-return"),
        (true, false) => t!("reauth-admin-has-to-renew"),
        (false, true) => t!("reauth-sign-in-to-keep"),
        (false, false) => t!("reauth-ask-admin-before"),
    };
    Some((tone, title, body))
}

/// The banner of Red, while the organization asks for the person's proof.
#[must_use]
pub fn banner(store: Store, state: Reauthentication, now: i64) -> Option<Element> {
    let (tone, title, body) = wording(state, now)?;
    let banner = Banner::new(tone, title, body);
    Some(
        if state.sign_in {
            banner.action(t!("reauth-sign-in"), move || {
                store.open(Tab::Settings, Route::SignInAgain);
            })
        } else {
            banner
        }
        .into_element(),
    )
}

/// Signing in again on the network in use: the device comes back, or goes
/// on, with its name, address, groups and rules.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignInAgainScreen;

impl Component for SignInAgainScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let providers = use_load(|b| b.sign_in_providers());
        let mut busy = use_state(|| None::<String>);
        let state = store
            .status
            .read()
            .as_ref()
            .map(|status| status.reauthentication)
            .unwrap_or_default();
        let blocked = store
            .status
            .read()
            .as_ref()
            .is_some_and(|status| status.internet_blocked);
        let now = backend.analytics_now();
        let body = loaded(
            &providers.state.read(),
            p,
            move || providers.reload(),
            |list| {
                let mut out = vec![
                    match wording(state, now) {
                        Some((tone, title, body)) => Banner::new(tone, title, body),
                        None => Banner::new(
                            Tone::Success,
                            t!("reauth-nothing-due"),
                            t!("reauth-nothing-due-body"),
                        ),
                    }
                    .into_element(),
                ];
                if blocked && !list.is_empty() {
                    out.push(without_exit_node(store, backend.clone()));
                }
                for provider in list {
                    let backend = backend.clone();
                    let name = provider.clone();
                    out.push(
                        Btn::new(t!("settings-continue-with", provider = provider))
                            .fill()
                            .loading(busy.read().as_deref() == Some(provider.as_str()))
                            .on_press(move || {
                                busy.set(Some(name.clone()));
                                let signed_in = backend.link_account(name.clone());
                                let status = backend.clone();
                                detach(async move {
                                    let result = signed_in.await;
                                    busy.set(None);
                                    match result {
                                        Ok(()) => {
                                            let mut shown = store.status;
                                            if let Ok(now) = status.status().await {
                                                shown.set_if_modified(Some(now));
                                            }
                                            store.snack(Snack::success(
                                                "reauth",
                                                t!("reauth-signed-in"),
                                            ));
                                            store.back();
                                        }
                                        Err(e) => {
                                            store.snack(Snack::error("reauth", e.to_string()));
                                        }
                                    }
                                });
                            })
                            .into_element(),
                    );
                }
                if list.is_empty() {
                    out.push(hint(t!("reauth-no-providers"), p).into_element());
                } else {
                    out.push(hint(t!("reauth-same-account"), p).into_element());
                }
                out
            },
        );
        page(
            StackHeader::new(t!("reauth-sign-in-again"), store.back_action()),
            body,
            None,
        )
    }
}

/// The provider's page needs internet, which this device blocks while its
/// exit node is gone, and an exit node serves nobody whose access expired.
/// Its person decides to go without it.
fn without_exit_node(store: Store, backend: BackendHandle) -> Element {
    Banner::new(
        Tone::Warning,
        t!("reauth-internet-blocked"),
        t!("reauth-internet-blocked-body"),
    )
    .action(t!("reauth-stop-using-exit-node"), move || {
        let backend = backend.clone();
        detach(async move {
            if let Err(e) = backend.set_exit_node(None).await {
                store.snack(Snack::error("reauth", e.to_string()));
                return;
            }
            let mut shown = store.status;
            if let Ok(now) = backend.status().await {
                shown.set_if_modified(Some(now));
            }
        });
    })
    .into_element()
}

/// The owners' setting: how often, how long before people are told, who
/// never expires, and the devices about to lose access.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReauthSettingsScreen;

impl Component for ReauthSettingsScreen {
    #[expect(
        clippy::too_many_lines,
        reason = "one screen: its form, its exemptions and its device list"
    )]
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let settings = use_load(|b| b.reauthentication());
        let query = use_state(String::new);
        let groups = use_pages(move |b, shown: &[GroupSummary]| {
            b.groups(query.read().clone(), shown.last().map(|g| g.id))
        });
        let mut period = use_state(String::new);
        let mut warning = use_state(String::new);
        let mut admin_renews = use_state(|| None::<bool>);
        let mut exempt = use_state(|| None::<Vec<GroupId>>);
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        let roles = store.status.read().as_ref().and_then(|s| s.admin);
        let owner = roles.is_some_and(|roles| roles.owner);
        let renews = roles.is_some_and(|roles| roles.owner || roles.people);
        let now = backend.analytics_now();
        let current = settings.state.read().ready().cloned();
        let known = groups
            .state
            .read()
            .ready()
            .map(|page| page.items.clone())
            .unwrap_or_default();
        let body = loaded(
            &settings.state.read(),
            p,
            move || settings.reload(),
            |view| {
                if admin_renews.read().is_none() {
                    period.set(view.period_days.to_string());
                    warning.set(view.warning_days.to_string());
                    admin_renews.set(Some(view.admin_renews));
                    exempt.set(Some(view.exempt_groups.clone()));
                }
                let field = |value: State<String>, label: &str, helper: &str| {
                    let field = TextField::new(value).label(label).helper(helper);
                    if owner { field } else { field.read_only() }
                };
                let without = admin_renews.read().unwrap_or(view.admin_renews);
                let mut out = vec![
                    hint(t!("reauth-what-it-does"), p).into_element(),
                    field(
                        period,
                        t!("reauth-every-days"),
                        t!("reauth-every-days-hint"),
                    )
                    .error(error.read().clone())
                    .into_element(),
                    field(warning, t!("reauth-warn-days"), t!("reauth-warn-days-hint"))
                        .into_element(),
                ];
                if view.providers == 0 {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("reauth-no-providers-title"),
                            t!("reauth-no-providers-body"),
                        )
                        .into_element(),
                    );
                }
                out.push(section(t!("reauth-without-provider"), p).into_element());
                out.push(
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::User, t!("reauth-admin-renews"))
                                .trailing(Trailing::Toggle {
                                    on: without,
                                    locked: !owner,
                                })
                                .enabled(owner)
                                .on_press(move || admin_renews.set(Some(!without)))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                );
                out.push(hint(t!("reauth-admin-renews-hint"), p).into_element());
                out.push(section(t!("reauth-never-expire"), p).into_element());
                let chosen = exempt.read().clone().unwrap_or_default();
                if !known.is_empty() || !query.read().is_empty() {
                    out.push(SearchField::new(query, t!("invites-search-groups")).into_element());
                }
                if known.is_empty() && !query.read().is_empty() {
                    let nothing = t!("admin-nothing-matches", read = query.read().clone());
                    out.push(hint(nothing, p).into_element());
                }
                if !known.is_empty() {
                    let items = known
                        .iter()
                        .map(|group| {
                            let id = group.id;
                            let on = chosen.contains(&id);
                            NavRow::new(IconName::Users, group.name.clone())
                                .trailing(Trailing::Toggle { on, locked: !owner })
                                .enabled(owner)
                                .on_press(move || {
                                    let mut next = exempt.peek().clone().unwrap_or_default();
                                    if on {
                                        next.retain(|group| *group != id);
                                    } else {
                                        next.push(id);
                                    }
                                    exempt.set(Some(next));
                                })
                                .into_element()
                        })
                        .collect();
                    out.push(rows(p, items).into_element());
                    out.extend(show_more(groups));
                }
                // An exemption is never out of sight without saying so.
                let hidden = chosen
                    .iter()
                    .filter(|id| !known.iter().any(|group| group.id == **id))
                    .count();
                if hidden > 0 && groups.state.read().ready().is_some() {
                    out.push(hint(t!("reauth-more-exempt", count = hidden), p).into_element());
                }
                out.push(
                    hint(
                        t!("reauth-never-expire-hint", count = view.exempt_devices),
                        p,
                    )
                    .into_element(),
                );
                if !view.devices.is_empty() {
                    out.push(section(t!("reauth-devices-due"), p).into_element());
                    out.push(
                        rows(
                            p,
                            view.devices
                                .iter()
                                .map(|device| {
                                    device_row(
                                        store,
                                        backend.clone(),
                                        device,
                                        now,
                                        renews,
                                        move || {
                                            settings.reload();
                                        },
                                    )
                                })
                                .collect(),
                        )
                        .into_element(),
                    );
                    if renews {
                        out.push(hint(t!("reauth-renew-hint"), p).into_element());
                    }
                }
                if !owner {
                    out.push(
                        Banner::new(Tone::Info, t!("admin-read-only"), t!("reauth-only-owners"))
                            .into_element(),
                    );
                }
                out
            },
        );
        let bar = current.filter(|_| owner).map(|view| {
            let backend = backend.clone();
            action_bar(
                None,
                vec![
                    Btn::new(t!("admin-save"))
                        .fill()
                        .loading(*busy.read())
                        .on_press(move || {
                            let mut error = error;
                            let (Ok(period_days), Ok(warning_days)) = (
                                period.read().trim().parse::<u16>(),
                                warning.read().trim().parse::<u16>(),
                            ) else {
                                error.set(Some(t!("admin-type-whole-numbers").into()));
                                return;
                            };
                            error.set(None);
                            let next = ReauthSettings {
                                period_days,
                                warning_days,
                                admin_renews: admin_renews.read().unwrap_or(view.admin_renews),
                                exempt_groups: exempt
                                    .read()
                                    .clone()
                                    .unwrap_or_else(|| view.exempt_groups.clone()),
                                ..view.clone()
                            };
                            run(
                                busy,
                                backend.set_reauthentication(next),
                                move |result| match result {
                                    Ok(Submitted::Requested { approver, .. }) => {
                                        store.snack(Snack::success(
                                            "reauth",
                                            t!("reauth-requested", approver = approver),
                                        ));
                                    }
                                    Ok(Submitted::Applied { .. } | Submitted::Updated { .. }) => {
                                        settings.reload();
                                        store.snack(Snack::success(
                                            "reauth",
                                            t!("admin-settings-saved"),
                                        ));
                                    }
                                    Err(e) => error.set(Some(e.to_string())),
                                },
                            );
                        })
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        page(
            StackHeader::new(t!("reauth-title"), store.back_action()),
            body,
            bar,
        )
    }
}

/// A device past or near its date; a tap renews it.
fn device_row(
    store: Store,
    backend: BackendHandle,
    device: &ReauthDevice,
    now: i64,
    renews: bool,
    reload: impl Fn() + Clone + 'static,
) -> Element {
    let when = if device.expired {
        t!("reauth-expired").to_owned()
    } else {
        t!("reauth-in-days", days = days_left(device.due, now))
    };
    let id = device.id;
    let name = device.name.clone();
    let row = NavRow::new(
        IconName::Laptop,
        t!(
            "reauth-device-of",
            device = device.name,
            owner = device.owner
        ),
    )
    .value(when)
    .enabled(renews);
    if !renews {
        return row.into_element();
    }
    row.on_press(move || {
        let renewed = backend.renew_device(id);
        let reload = reload.clone();
        let name = name.clone();
        detach(async move {
            match renewed.await {
                Ok(()) => {
                    reload();
                    store.snack(Snack::success(
                        "reauth",
                        t!("reauth-renewed", device = name),
                    ));
                }
                Err(e) => store.snack(Snack::error("reauth", e.to_string())),
            }
        });
    })
    .into_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wording_follows_the_date_and_who_can_renew() {
        assert!(wording(Reauthentication::default(), 0).is_none());
        let mut state = Reauthentication {
            due: Some(3 * DAY + 10),
            expired: false,
            sign_in: true,
        };
        let (tone, soon, _) = wording(state, 0).unwrap();
        assert_eq!(tone, Tone::Warning);
        assert!(soon.contains('3'), "{soon}");
        state.expired = true;
        let (tone, _, person) = wording(state, 0).unwrap();
        assert_eq!(tone, Tone::Danger);
        state.sign_in = false;
        let (_, _, admin) = wording(state, 0).unwrap();
        assert_ne!(person, admin);
    }

    #[test]
    fn days_left_never_goes_below_none() {
        assert_eq!(days_left(DAY, 0), 1);
        assert_eq!(days_left(DAY - 1, 0), 0);
        assert_eq!(days_left(0, DAY), 0);
    }
}
