//! AC01 Actualizaciones: the version running, a newer one, the one the
//! organization's rules require, and how this installation gets it.

use acequia_core::ClientVersion;
use acequia_i18n::t;
use acequia_ipc::updates::{
    AvailableUpdate, UpdatePhase, UpdateProblem, UpdateStatus, UpdateSupport,
};
use freya::prelude::*;

use super::network::unix_now;
use super::{loaded, page};
use crate::backend::{Ago, Notice, NoticeChannel};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Banner, Btn, DetailRow, DetailValue, PillTone, Snack, StackHeader, Tone, Trailing, action_bar,
    hint, rows, section,
};
use crate::ui::nav::{Route, Tab};
use crate::ui::shell::use_platform;
use crate::ui::store::{Store, detach, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// Seconds before a version the organization requires is told again.
const REQUIRED_AGAIN_SECS: u64 = 24 * 60 * 60;

/// What an administrator runs to install an update.
const INSTALL_COMMAND: &str = if cfg!(windows) {
    "acequia update install"
} else {
    "sudo acequia update install"
};

/// The version a rule requires, when the newer one meets it.
fn requirement_met_by_update(updates: &UpdateStatus) -> Option<ClientVersion> {
    let offered = updates.available.as_ref()?.version.parse().ok()?;
    updates.required.filter(|required| *required <= offered)
}

/// The notice for `updates`, when it says something the person was not
/// told: a newer version once, one their organization requires every day
/// until it is installed. Remembers having told it.
#[must_use]
pub fn news(store: Store, updates: &UpdateStatus) -> Option<Notice> {
    let available = updates.available.as_ref()?;
    let required = requirement_met_by_update(updates);
    let now = unix_now();
    let mut settings = store.settings;
    {
        let told = settings.peek();
        let again =
            required.is_some() && now.saturating_sub(told.update_told_at) >= REQUIRED_AGAIN_SECS;
        if told.update_told == available.version && !again {
            return None;
        }
    }
    let mut told = settings.write();
    told.update_told.clone_from(&available.version);
    told.update_told_at = now;
    let (title, body, channel) = match required {
        Some(required) => (
            t!("updates-required-title").to_owned(),
            t!(
                "updates-required-notice",
                required = required,
                version = available.version
            ),
            NoticeChannel::Os,
        ),
        None => (
            t!("updates-notice-title", version = available.version),
            t!("updates-notice-body").to_owned(),
            NoticeChannel::Adaptive,
        ),
    };
    Some(Notice {
        id: format!("updates-{}", available.version),
        title,
        body,
        action: Some(t!("updates-see").to_owned()),
        link: "acequia://updates".to_owned(),
        channel,
    })
}

/// The Red tab's banner while a rule requires a newer version.
#[must_use]
pub fn home_banner(store: Store) -> Option<Element> {
    let updates = store.updates.read();
    let updates = updates.as_ref()?;
    updates.required.as_ref()?;
    Some(
        required_banner(updates)
            .action(t!("updates-see"), move || {
                store.open(Tab::Settings, Route::Updates);
            })
            .into_element(),
    )
}

fn required_banner(updates: &UpdateStatus) -> Banner {
    let required = updates
        .required
        .as_ref()
        .map_or_else(String::new, ToString::to_string);
    Banner::new(
        Tone::Warning,
        t!("updates-required-title"),
        if requirement_met_by_update(updates).is_some() {
            t!("updates-required-body", required = required)
        } else {
            t!("updates-required-unknown", required = required)
        },
    )
    .icon(IconName::ShieldAlert)
}

/// The Ajustes row's value.
#[must_use]
pub fn row_value(store: Store) -> Trailing {
    let updates = store.updates.read();
    let Some(updates) = updates.as_ref() else {
        return Trailing::Chevron;
    };
    if updates.required.is_some() {
        return Trailing::Pill {
            label: t!("updates-required-pill").into(),
            tone: PillTone::Wait,
            action: None,
        };
    }
    match &updates.available {
        Some(available) => Trailing::Pill {
            label: t!("updates-available-pill", version = available.version),
            tone: PillTone::Info,
            action: None,
        },
        None if updates.checked_at.is_some() => Trailing::Value(t!("updates-up-to-date").into()),
        None => Trailing::Chevron,
    }
}

fn problem_text(problem: UpdateProblem) -> &'static str {
    match problem {
        UpdateProblem::Unreachable => t!("updates-problem-unreachable"),
        UpdateProblem::Signature => t!("updates-problem-signature"),
        UpdateProblem::Malformed => t!("updates-problem-malformed"),
        UpdateProblem::Rollback => t!("updates-problem-rollback"),
        UpdateProblem::NoPackage => t!("updates-problem-no-package"),
        UpdateProblem::Download => t!("updates-problem-download"),
        UpdateProblem::Mismatch => t!("updates-problem-mismatch"),
        UpdateProblem::Busy => t!("updates-problem-busy"),
        UpdateProblem::Installer => t!("updates-problem-installer"),
        UpdateProblem::NotInstalled => t!("updates-problem-not-installed"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UpdatesScreen;

impl Component for UpdatesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let asking = use_state(|| false);
        let first = use_load(|b| b.updates());
        let told = store.updates.read().clone();
        let now = backend.analytics_now();
        let copy = platform.clone();
        let body = loaded(
            &first.state.read(),
            p,
            move || first.reload(),
            |loaded| {
                let updates = told.as_ref().unwrap_or(loaded);
                let copy = copy.clone();
                contents(updates, now, p, move || {
                    copy.copy(INSTALL_COMMAND);
                    store.snack(Snack::success("copy", t!("updates-command-copied")));
                })
            },
        );
        let known = told.or_else(|| first.state.read().ready().cloned());
        let bar = known.and_then(|updates| {
            let mut buttons = Vec::new();
            if updates.phase != UpdatePhase::Off {
                buttons.push(
                    Btn::new(t!("updates-check"))
                        .secondary()
                        .fill()
                        .enabled(!updates.phase.is_busy())
                        .loading(*asking.read() || updates.phase == UpdatePhase::Checking)
                        .on_press(move || {
                            let mut asking = asking;
                            asking.set(true);
                            let answer = backend.check_updates();
                            detach(async move {
                                let answer = answer.await;
                                asking.set(false);
                                match answer {
                                    Ok(updates) => {
                                        let mut known = store.updates;
                                        known.set(Some(updates));
                                    }
                                    Err(e) => store.snack(Snack::error(
                                        "updates",
                                        t!("updates-couldn-t-check", e = e),
                                    )),
                                }
                            });
                        })
                        .into_element(),
                );
            }
            if let Some(available) = updates.available {
                buttons.push(
                    Btn::new(t!("updates-open-page"))
                        .fill()
                        .on_press(move || platform.open(&available.page))
                        .into_element(),
                );
            }
            (!buttons.is_empty()).then(|| action_bar(None, buttons, p).into_element())
        });
        page(
            StackHeader::new(t!("updates-title"), store.back_action()),
            body,
            bar,
        )
    }
}

fn contents(
    updates: &UpdateStatus,
    now: i64,
    p: Palette,
    copy: impl FnMut() + 'static,
) -> Vec<Element> {
    let mut out = Vec::new();
    if updates.required.is_some() {
        out.push(required_banner(updates).into_element());
    }
    match &updates.phase {
        UpdatePhase::Failed(problem) => out.push(
            Banner::new(Tone::Danger, t!("updates-failed"), problem_text(*problem)).into_element(),
        ),
        UpdatePhase::Downloading | UpdatePhase::Installing => out.push(
            Banner::new(
                Tone::Info,
                if updates.phase == UpdatePhase::Downloading {
                    t!("updates-downloading")
                } else {
                    t!("updates-installing")
                },
                t!("updates-connection-returns"),
            )
            .into_element(),
        ),
        UpdatePhase::Off | UpdatePhase::Idle | UpdatePhase::Checking => {}
    }
    let mut facts = vec![
        DetailRow::text(t!("updates-installed-version"), updates.current.clone()).into_element(),
    ];
    if let Some(available) = &updates.available {
        facts.push(
            DetailRow::text(t!("updates-new-version"), available.version.clone()).into_element(),
        );
    }
    facts.push(
        DetailRow::text(
            t!("updates-last-check"),
            match (&updates.phase, updates.checked_at) {
                (UpdatePhase::Off, _) => t!("updates-checks-off").to_owned(),
                (_, Some(at)) => super::networks::capital(&super::networks::ago(Ago(
                    u64::try_from(now.saturating_sub(at)).unwrap_or(0),
                ))),
                (_, None) => t!("updates-not-checked").to_owned(),
            },
        )
        .into_element(),
    );
    out.push(rows(p, facts).into_element());
    match &updates.available {
        Some(available) => out.extend(how(updates, available, p, copy)),
        None if updates.checked_at.is_some() && updates.required.is_none() => {
            out.push(hint(t!("updates-nothing-newer"), p).into_element());
        }
        None => {}
    }
    out
}

/// How this installation gets the new version.
fn how(
    updates: &UpdateStatus,
    available: &AvailableUpdate,
    p: Palette,
    copy: impl FnMut() + 'static,
) -> Vec<Element> {
    let mut out = vec![section(t!("updates-how"), p).into_element()];
    let says = match &updates.support {
        UpdateSupport::Installs { automatic: true } => t!("updates-how-automatic").to_owned(),
        UpdateSupport::Installs { automatic: false } => t!("updates-how-admin").to_owned(),
        UpdateSupport::Managed { by } => t!("updates-how-managed", by = by),
        UpdateSupport::Unverifiable | UpdateSupport::Manual => t!("updates-how-manual").to_owned(),
    };
    out.push(hint(says, p).into_element());
    if matches!(updates.support, UpdateSupport::Installs { .. }) {
        out.push(
            rows(
                p,
                vec![
                    DetailRow::new(
                        t!("updates-command"),
                        DetailValue::Copy(INSTALL_COMMAND.to_owned()),
                    )
                    .on_press(copy)
                    .into_element(),
                ],
            )
            .into_element(),
        );
    }
    if !available.verified {
        out.push(hint(t!("updates-not-verified"), p).into_element());
    }
    out
}
