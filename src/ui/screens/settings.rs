//! Ajustes tab: M17 to M21 and D06.

use acequia_i18n::t;
use freya::prelude::*;

use super::network::root_header;
use super::{loaded, page};
use acequia_ipc::diagnostics::{CrashReport, Diagnostics, Redactor};

use crate::backend::{MyDevice, Peer, Status};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Banner, Btn, ChipItem, ChipTone, ConfirmDialog, NavRow, PeerRow, Segmented, Snack,
    StackHeader, Tone, Trailing, action_bar, avatar, card, hint, interactive, line, loading, meta,
    mono, path_parts, rows, section, sentence, use_interaction,
};
use crate::ui::language::LanguageChoice;
use crate::ui::nav::Route;
use crate::ui::shell::{Exported, use_platform};
use crate::ui::store::{detach, run, use_backend, use_live_load, use_load, use_store};
use crate::ui::theme::{ThemeMode, use_look};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SettingsScreen;

impl Component for SettingsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let account = use_load(|b| b.account());
        let mut confirm_logout = use_state(|| false);
        let busy = use_state(|| false);
        let status = store.status.read().clone();
        let settings = store.settings.read().clone();
        let mut theme = store.theme;
        let selected = match *theme.read() {
            ThemeMode::System => 0,
            ThemeMode::Light => 1,
            ThemeMode::Dark => 2,
        };
        let account_card: Element = match account.state.read().ready() {
            Some(a) => {
                let detail = if a.guest {
                    vec![t!("settings-you-joined-with-invitation").to_owned()]
                } else {
                    a.email.iter().chain(&a.provider).cloned().collect()
                };
                AccountCard {
                    name: a.name.clone(),
                    initials: a.initials.clone(),
                    detail,
                    guest: a.guest,
                    action: Action::new(move || store.go(Route::Account)),
                }
                .into_element()
            }
            None => loading(p).height(Size::px(64.)).into_element(),
        };
        let devices = account.state.read().ready().map_or(0, |a| a.devices);
        let org = store
            .networks
            .read()
            .as_ref()
            .and_then(|n| n.active().map(|a| a.label.clone()))
            .unwrap_or_else(|| status.as_ref().map_or_else(String::new, |s| s.org.clone()));
        let version = status
            .as_ref()
            .map_or_else(String::new, |s| s.version.clone());
        let mut settings_state = store.settings;
        let autostart_platform = platform.clone();
        let background = platform.background_controls();
        let platform_for_sheet = platform.clone();
        let mut always_on = use_state(|| false);
        let read_platform = platform.clone();
        use_hook(move || {
            if read_platform.background_controls() {
                super::background::refresh(store, &read_platform);
            }
            // The shown value is the OS's, not the saved one; except while
            // the organization keeps the app running, which says nothing
            // about the person's own choice.
            if store.status.peek().as_ref().is_some_and(|s| s.locked) {
                return;
            }
            let autostart = read_platform.autostart();
            detach(async move {
                if let Some(on) = autostart.await
                    && settings_state.peek().autostart != on
                {
                    settings_state.write().autostart = on;
                }
            });
        });
        let general = vec![
            NavRow::new(IconName::Laptop, t!("settings-my-devices"))
                .trailing(Trailing::Count(devices))
                .on_press(move || store.go(Route::MyDevices))
                .into_element(),
            NavRow::new(IconName::ShieldCheck, t!("checks-title"))
                .on_press(move || store.go(Route::DeviceChecks))
                .into_element(),
            NavRow::new(IconName::Send, t!("asks-mine"))
                .on_press(move || store.go(Route::MyAsks))
                .into_element(),
            NavRow::new(IconName::Network, t!("settings-networks"))
                .value(org)
                .on_press(move || store.go(Route::Networks))
                .into_element(),
            NavRow::new(IconName::Eye, t!("analytics-privacy"))
                .on_press(move || store.go(Route::AnalyticsPrivacy))
                .into_element(),
        ];
        let system: Vec<Element> = if background {
            vec![
                rows(p, general).into_element(),
                section(t!("settings-background"), p).into_element(),
                rows(
                    p,
                    super::background::settings_rows(
                        store,
                        &platform,
                        Action::new(move || always_on.set(true)),
                    ),
                )
                .into_element(),
            ]
        } else {
            let mut general = general;
            let locked = status.as_ref().is_some_and(|s| s.locked);
            general.extend(platform.autostart_available().then(|| {
                NavRow::new(IconName::Power, t!("settings-start-with-system"))
                    .trailing(Trailing::Toggle {
                        on: settings.autostart || locked,
                        locked,
                    })
                    .enabled(!locked)
                    .on_press(move || {
                        let next = !settings_state.read().autostart;
                        settings_state.write().autostart = next;
                        let changed = autostart_platform.set_autostart(next);
                        detach(async move {
                            if let Err(e) = changed.await {
                                settings_state.write().autostart = !next;
                                store.snack(Snack::error(
                                    "autostart",
                                    t!("settings-couldn-t-change-it", e = e),
                                ));
                            }
                        });
                    })
                    .into_element()
            }));
            general.extend([NavRow::new(IconName::Bell, t!("settings-notifications"))
                .trailing(Trailing::Toggle {
                    on: settings.notifications,
                    locked: false,
                })
                .on_press(move || {
                    let next = !settings_state.read().notifications;
                    settings_state.write().notifications = next;
                })
                .into_element()]);
            vec![rows(p, general).into_element()]
        };
        let mut more = vec![
            NavRow::new(IconName::Activity, t!("settings-diagnostics"))
                .on_press(move || store.go(Route::Diagnostics))
                .into_element(),
            NavRow::new(IconName::Download, t!("updates-title"))
                .trailing(super::updates::row_value(store))
                .on_press(move || store.go(Route::Updates))
                .into_element(),
            NavRow::new(IconName::Info, t!("settings-about"))
                .value(version)
                .on_press({
                    let platform = platform.clone();
                    move || platform.open("https://github.com/SergioRibera/acequia")
                })
                .into_element(),
            NavRow::new(IconName::Lock, t!("settings-privacy"))
                .on_press({
                    let platform = platform;
                    move || platform.open(super::disclosure::PRIVACY_POLICY_URL)
                })
                .into_element(),
        ];
        // The organization keeps the connection on: no logging out.
        if !status.as_ref().is_some_and(|s| s.locked) {
            more.push(
                NavRow::new(IconName::Logout, t!("settings-sign-out"))
                    .destructive()
                    .on_press(move || confirm_logout.set(true))
                    .into_element(),
            );
        }
        let mut body = vec![account_card];
        body.extend(system);
        body.extend([
            section(t!("settings-theme"), p).into_element(),
            Segmented::new(
                &[
                    t!("settings-system"),
                    t!("settings-light"),
                    t!("settings-dark"),
                ],
                selected,
            )
            .on_select(move |i| {
                theme.set(match i {
                    1 => ThemeMode::Light,
                    2 => ThemeMode::Dark,
                    _ => ThemeMode::System,
                });
            })
            .into_element(),
            section(t!("settings-language"), p).into_element(),
            Segmented::new(
                &[
                    t!("settings-language-system"),
                    t!("language-name-en"),
                    t!("language-name-es"),
                ],
                LanguageChoice::ALL
                    .iter()
                    .position(|c| *c == settings.language)
                    .unwrap_or(0),
            )
            .on_select(move |i| {
                if let Some(choice) = LanguageChoice::ALL.get(i) {
                    settings_state.write().language = *choice;
                }
            })
            .into_element(),
            rows(p, more).into_element(),
        ]);
        let logout = {
            let backend = backend;
            Action::new(move || {
                let future = backend.logout();
                let mut nav = store.nav;
                run(busy, future, move |r| {
                    confirm_logout.set(false);
                    match r {
                        Ok(()) => nav.write().reset_onboarding(),
                        Err(e) => store.snack(Snack::error(
                            "logout",
                            t!("settings-couldn-t-sign-out", e = e),
                        )),
                    }
                });
            })
        };
        let sheet_platform = platform_for_sheet;
        page(root_header(store), body, None)
            .maybe(*always_on.read(), |r| {
                r.child(super::background::always_on_sheet(
                    &sheet_platform,
                    Action::new(move || always_on.set(false)),
                    status.as_ref().is_some_and(|s| s.locked),
                    p,
                ))
            })
            .maybe(*confirm_logout.read(), |r| {
                r.child(ConfirmDialog {
                    title: t!("settings-sign-out-on-this-device").into(),
                    body: t!("settings-it-disconnects-from-network-and-you").into(),
                    confirm: t!("settings-sign-out").into(),
                    danger: true,
                    busy: *busy.read(),
                    on_confirm: logout,
                    on_cancel: Action::new(move || confirm_logout.set(false)),
                })
            })
    }
}

#[derive(Clone, PartialEq)]
struct AccountCard {
    name: String,
    initials: String,
    detail: Vec<String>,
    guest: bool,
    action: Action,
}

impl Component for AccountCard {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let el = card(p)
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(12.)
            .padding(12.)
            .background(if hovered { p.sunken } else { p.surface })
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(p.focus_ring()).shadow(p.focus_gap())
            })
            .a11y_alt(crate::ui::kit::sentence(
                &std::iter::once(self.name.clone())
                    .chain(self.detail.iter().cloned())
                    .collect::<Vec<_>>(),
            ))
            .child(avatar(&self.initials, 32., p))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(line(self.name.clone(), 15., 600, p.ink))
                    .maybe(!sentence(&self.detail).is_empty(), |r| {
                        r.child(meta(&self.detail, 12., p.ink_subtle))
                    }),
            )
            .maybe(self.guest, |r| {
                r.child(ChipItem::new(t!("settings-guest")).tone(ChipTone::Info))
            })
            .child(crate::ui::icons::Icon::new(
                IconName::ChevronRight,
                16.,
                p.ink_subtle,
            ));
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Link,
            Some(self.action.clone()),
        )
    }
}

/// M18 Cuenta (guest with providers to link) or the linked account.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AccountScreen;

impl Component for AccountScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let account = use_load(|b| b.account());
        let busy = use_state(|| None::<String>);
        let body = loaded(
            &account.state.read(),
            p,
            move || account.reload(),
            |a| {
                let detail = if a.guest {
                    vec![t!("settings-you-joined-with-invitation").to_owned()]
                } else {
                    a.email.iter().chain(&a.provider).cloned().collect()
                };
                let mut out = vec![
                    AccountCard {
                        name: a.name.clone(),
                        initials: a.initials.clone(),
                        detail,
                        guest: a.guest,
                        action: Action::new(|| {}),
                    }
                    .into_element(),
                ];
                if a.unlinked() && (a.guest || !a.providers.is_empty()) {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("settings-link-account"),
                            if a.guest {
                                t!(
                                    "settings-your-device-moves-to-your-real",
                                    devices = a.devices
                                )
                            } else {
                                t!("settings-link-to-sign-in-elsewhere").into()
                            },
                        )
                        .into_element(),
                    );
                    for provider in &a.providers {
                        let backend = backend.clone();
                        let name = provider.clone();
                        let mut busy = busy;
                        let loading = busy.read().as_deref() == Some(provider.as_str());
                        out.push(
                            Btn::new(t!("settings-continue-with", provider = provider))
                                .secondary()
                                .fill()
                                .loading(loading)
                                .on_press(move || {
                                    busy.set(Some(name.clone()));
                                    let future = backend.link_account(name.clone());
                                    crate::ui::store::detach(async move {
                                        let r = future.await;
                                        busy.set(None);
                                        match r {
                                            Ok(()) => {
                                                account.reload();
                                                store.snack(Snack::success(
                                                    "link",
                                                    t!("settings-account-linked"),
                                                ));
                                            }
                                            Err(e) => store.snack(Snack::error(
                                                "link",
                                                t!("settings-couldn-t-link-it", e = e),
                                            )),
                                        }
                                    });
                                })
                                .into_element(),
                        );
                    }
                    out.push(
                        hint(
                            t!("settings-your-organization-chose-these-providers-nothing"),
                            p,
                        )
                        .into_element(),
                    );
                } else {
                    out.push(account_banner(a).into_element());
                }
                out
            },
        );
        page(
            StackHeader::new(t!("settings-account"), store.back_action()),
            body,
            None,
        )
    }
}

/// What the account is tied to: the identity it signs in with, or the
/// organization that made it.
fn account_banner(a: &crate::backend::Account) -> Banner {
    let devices = t!("count-devices", count = a.devices);
    match (&a.email, &a.provider) {
        (Some(email), _) => Banner::new(
            Tone::Success,
            t!("settings-account-linked"),
            t!("settings-your-devices-belong-to", email = email),
        ),
        (None, Some(provider)) => Banner::new(
            Tone::Success,
            t!("settings-account-linked"),
            t!(
                "settings-you-sign-in-with-your-stay",
                provider = provider,
                devices = devices
            ),
        ),
        (None, None) => Banner::new(
            Tone::Info,
            t!("settings-organization-account"),
            t!(
                "settings-network-administrator-created-it-your-are",
                devices = devices
            ),
        ),
    }
}

/// M19 Mis dispositivos, with the key-expiry warning.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MyDevicesScreen;

impl Component for MyDevicesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let devices = use_live_load(|b| b.my_devices());
        let body = loaded(
            &devices.state.read(),
            p,
            move || devices.reload(),
            |list| {
                let mut out = vec![
                    rows(p, list.iter().map(|d| my_device_row(d, store)).collect()).into_element(),
                ];
                if let Some(expiring) = list
                    .iter()
                    .find(|d| d.key_expires_days.is_some_and(|n| n <= 7))
                {
                    let days = expiring.key_expires_days.unwrap_or(0);
                    out.push(
                        Banner::new(
                            Tone::Warning,
                            t!("settings-key-of-expires-soon", expiring = expiring.name),
                            t!(
                                "settings-open-acequia-on-to-renew-it",
                                expiring = expiring.name,
                                days = days
                            ),
                        )
                        .into_element(),
                    );
                }
                out
            },
        );
        page(
            StackHeader::new(t!("settings-my-devices"), store.back_action()),
            body,
            None,
        )
    }
}

/// Row of a device of the person (also used by the admin user screen).
#[must_use]
pub fn my_device_row(d: &MyDevice, store: crate::ui::store::Store) -> Element {
    let mut sub = vec![if d.this_device {
        t!("settings-this-device").to_owned()
    } else {
        d.os.clone()
    }];
    if d.this_device {
        sub.push(d.os.clone());
    }
    if let Some(days) = d.key_expires_days {
        sub.push(t!("settings-key-expires-in-1-day-days", days = days));
    }
    let path = path_parts(&d.path);
    let sub: Vec<String> = sub.into_iter().filter(|part| !part.is_empty()).collect();
    let id = d.id;
    PeerRow::new(Peer {
        id: d.id,
        name: d.name.clone(),
        kind: d.kind,
        owner: String::new(),
        groups: vec![],
        this_device: d.this_device,
        path: d.path.clone(),
    })
    .subtitle(sub)
    .path_text(path)
    .on_press(move || store.open(crate::ui::nav::Tab::Network, Route::Peer(id)))
    .into_element()
}

/// M21 Diagnóstico.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DiagnosticsScreen;

impl Component for DiagnosticsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let diagnostics = use_live_load(|b| b.diagnostics());
        let exporting = use_state(|| false);
        let body = loaded(
            &diagnostics.state.read(),
            p,
            move || diagnostics.reload(),
            |d| {
                let split = |s: &str| s.split(", ").map(str::to_owned).collect::<Vec<_>>();
                let backend_logs = backend.clone();
                let platform = platform.clone();
                vec![
                    rows(
                        p,
                        vec![
                            MetaField {
                                label: "acequia-service".into(),
                                parts: split(&d.service),
                                color: if d.service_ok {
                                    Some(p.success)
                                } else {
                                    Some(p.danger)
                                },
                            }
                            .into_element(),
                            MetaField {
                                label: t!("settings-coordinator").into(),
                                parts: split(&d.coordinator),
                                color: None,
                            }
                            .into_element(),
                            MetaField {
                                label: t!("settings-interface").into(),
                                parts: split(&d.interface),
                                color: None,
                            }
                            .into_element(),
                        ]
                        .into_iter()
                        .chain(d.nat.as_ref().map(|nat| {
                            MetaField {
                                label: t!("settings-nat").into(),
                                parts: split(nat),
                                color: None,
                            }
                            .into_element()
                        }))
                        .chain(d.last_error.as_ref().map(|error| {
                            MetaField {
                                label: t!("settings-last-error").into(),
                                parts: split(error),
                                color: Some(p.danger),
                            }
                            .into_element()
                        }))
                        .collect(),
                    )
                    .into_element(),
                    Btn::new(t!("settings-export-log"))
                        .secondary()
                        .fill()
                        .loading(*exporting.read())
                        .on_press({
                            move || {
                                let mut exporting = exporting;
                                exporting.set(true);
                                let logs = backend_logs.export_logs();
                                let platform = platform.clone();
                                crate::ui::store::detach(async move {
                                    let exported = match logs.await {
                                        Ok(text) => {
                                            platform.export_text("acequia-registro.txt", text).await
                                        }
                                        Err(e) => Err(e.to_string()),
                                    };
                                    exporting.set(false);
                                    match exported {
                                        Ok(Exported::Shared) => store.snack(Snack::success(
                                            "logs",
                                            t!("settings-log-shared"),
                                        )),
                                        Ok(Exported::Copied) => store.snack(Snack::success(
                                            "logs",
                                            t!("settings-log-copied-to-clipboard"),
                                        )),
                                        Ok(Exported::Dismissed) => {}
                                        Err(e) => store.snack(Snack::error(
                                            "logs",
                                            t!("settings-couldn-t-export-it", e = e),
                                        )),
                                    }
                                });
                            }
                        })
                        .into_element(),
                    Btn::new(t!("settings-share-diagnostics"))
                        .ghost()
                        .fill()
                        .on_press(move || store.go(Route::ShareDiagnostics))
                        .into_element(),
                    hint(t!("settings-service-keeps-its-last-1-000"), p).into_element(),
                ]
            },
        );
        page(
            StackHeader::new(t!("settings-diagnostics"), store.back_action()),
            body,
            None,
        )
    }
}

/// M21b Compartir diagnóstico: what the report holds, the names switch, a
/// preview, and the share sheet (the clipboard on desktops without one).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ShareDiagnosticsScreen;

/// Lines of the report shown in the preview.
const PREVIEW_LINES: usize = 40;

impl Component for ShareDiagnosticsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let platform = use_platform();
        let include_names = use_state(|| false);
        let report = use_load(move |b| b.diagnostics_report(*include_names.read()));
        let sharing = use_state(|| false);
        let names = *include_names.read();
        let status = store.status.read().clone();
        let app_crashes = platform.app_crashes();
        let app_logs = platform.app_logs();
        let toggle = rows(
            p,
            vec![
                NavRow::new(IconName::Users, t!("settings-diagnostics-include-names"))
                    .trailing(Trailing::Toggle {
                        on: names,
                        locked: false,
                    })
                    .on_press(move || {
                        let mut include_names = include_names;
                        let next = !*include_names.read();
                        include_names.set(next);
                    })
                    .into_element(),
            ],
        )
        .into_element();
        let mut body = vec![
            hint(t!("settings-diagnostics-intro"), p).into_element(),
            toggle,
            hint(t!("settings-diagnostics-include-names-hint"), p).into_element(),
        ];
        let bundle = report.state.read().ready().map(|report| {
            DiagnosticsBundle::new(report.clone(), &app_crashes, &app_logs, status.as_ref())
        });
        let text = bundle.as_ref().map(DiagnosticsBundle::text);
        body.extend(loaded(
            &report.state.read(),
            p,
            move || report.reload(),
            |_| {
                let (Some(bundle), Some(text)) = (&bundle, &text) else {
                    return Vec::new();
                };
                let preview: String = text
                    .lines()
                    .take(PREVIEW_LINES)
                    .collect::<Vec<_>>()
                    .join("\n");
                vec![
                    section(t!("settings-diagnostics-whats-included"), p).into_element(),
                    rows(p, bundle.summary()).into_element(),
                    hint(t!("settings-diagnostics-never-included"), p).into_element(),
                    section(t!("settings-diagnostics-preview"), p).into_element(),
                    card(p)
                        .padding(12.)
                        .child(mono(preview, 11., p.ink_subtle))
                        .into_element(),
                ]
            },
        ));
        let share = Btn::new(t!("settings-diagnostics-share-report"))
            .fill()
            .enabled(text.is_some())
            .loading(*sharing.read())
            .on_press(move || {
                let Some(text) = text.clone() else {
                    return;
                };
                let mut sharing = sharing;
                sharing.set(true);
                let exported = platform.export_text(DIAGNOSTICS_FILE, text);
                detach(async move {
                    let exported = exported.await;
                    sharing.set(false);
                    match exported {
                        Ok(Exported::Shared) => store.snack(Snack::success(
                            "diagnostics",
                            t!("settings-diagnostics-shared"),
                        )),
                        Ok(Exported::Copied) => store.snack(Snack::success(
                            "diagnostics",
                            t!("settings-diagnostics-copied"),
                        )),
                        Ok(Exported::Dismissed) => {}
                        Err(e) => store.snack(Snack::error(
                            "diagnostics",
                            t!("settings-couldn-t-export-it", e = e),
                        )),
                    }
                });
            })
            .into_element();
        page(
            StackHeader::new(t!("settings-share-diagnostics"), store.back_action()),
            body,
            Some(action_bar(None, vec![share], p).into_element()),
        )
    }
}

/// The file the report is shared as.
pub const DIAGNOSTICS_FILE: &str = "acequia-diagnostico.txt";

/// The service's report plus the app's own part: its version, crashes
/// and recent log lines.
struct DiagnosticsBundle {
    report: Diagnostics,
    app_crashes: Vec<CrashReport>,
    app_logs: Vec<String>,
}

impl DiagnosticsBundle {
    /// The bundle of `report` and the app's `crashes` and `logs`, scrubbed
    /// like the report (the app's names hidden unless the report includes
    /// names).
    fn new(
        report: Diagnostics,
        crashes: &[CrashReport],
        logs: &[String],
        status: Option<&Status>,
    ) -> Self {
        let redactor = if report.names_included {
            Redactor::default()
        } else {
            Redactor::hiding(
                status
                    .map(|s| vec![s.device.clone(), s.org.clone()])
                    .unwrap_or_default(),
            )
        };
        Self {
            app_crashes: crashes.iter().map(|c| c.redacted(&redactor)).collect(),
            app_logs: logs.iter().map(|line| redactor.scrub(line)).collect(),
            report,
        }
    }

    /// The text shared.
    fn text(&self) -> String {
        let mut text = format!(
            "acequia diagnostics\n\n== acequia-app ==\nversion: {}\nbuild: {}-{}\ncrashes: {}\n",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            self.app_crashes.len()
        );
        for crash in &self.app_crashes {
            // Writing to a `String` cannot fail.
            let _ = acequia_ipc::diagnostics::write_crash(&mut text, crash);
        }
        text.push('\n');
        text.push_str(&self.report.to_text());
        text.push_str("\n== acequia-app log (");
        text.push_str(&self.app_logs.len().to_string());
        text.push_str(" lines) ==\n");
        for line in &self.app_logs {
            text.push_str(line);
            text.push('\n');
        }
        text
    }

    /// What it holds, one row per part.
    fn summary(&self) -> Vec<Element> {
        let r = &self.report;
        let platform = format!(
            "{} {}",
            r.platform.os,
            r.platform.os_version.as_deref().unwrap_or_default()
        );
        let field = |label: String, value: String| {
            MetaField {
                label,
                parts: vec![value],
                color: None,
            }
            .into_element()
        };
        vec![
            field(
                t!("settings-diagnostics-versions").into(),
                t!(
                    "settings-diagnostics-versions-value",
                    version = r.build.version.clone(),
                    platform = platform.trim().to_owned()
                ),
            ),
            field(
                t!("settings-diagnostics-devices").into(),
                t!(
                    "settings-diagnostics-devices-value",
                    total = r.peers.total,
                    direct = r.peers.paths.direct,
                    relayed = r.peers.paths.relayed
                ),
            ),
            field(
                t!("settings-diagnostics-log").into(),
                t!(
                    "settings-diagnostics-log-value",
                    lines = u32::try_from(r.logs.len() + self.app_logs.len()).unwrap_or(u32::MAX),
                    errors = u32::try_from(r.errors.len()).unwrap_or(u32::MAX)
                ),
            ),
            field(
                t!("settings-diagnostics-crashes").into(),
                t!(
                    "settings-diagnostics-crashes-value",
                    count =
                        u32::try_from(r.crashes.len() + self.app_crashes.len()).unwrap_or(u32::MAX)
                ),
            ),
        ]
    }
}

/// Label above a value made of dot-separated parts.
#[derive(Clone, PartialEq, Eq)]
pub struct MetaField {
    pub label: String,
    pub parts: Vec<String>,
    pub color: Option<Color>,
}

impl Component for MetaField {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        rect()
            .width(Size::fill())
            .padding((8., 12.))
            .spacing(2.)
            .child(line(self.label.clone(), 12., 400, p.ink_subtle))
            .child(meta(&self.parts, 14., self.color.unwrap_or(p.ink)))
    }
}
