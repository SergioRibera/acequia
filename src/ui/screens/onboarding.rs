//! Onboarding: O1 to O7 and Mo03 (VPN permission), Mo06 on phones.

use acequia_i18n::t;
use freya::prelude::*;

use super::{disclosure, hero, page};
use crate::backend::{BackendError, CoordinatorInfo, Feature};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Btn, FieldRow, IconButton, Logo, Snack, Spinner, StackHeader, TextField, line, rows,
    stack_bar, text,
};
use crate::ui::nav::{Entry, Route};
use crate::ui::shell::use_platform;
use crate::ui::store::{Store, run, use_backend, use_store};
use crate::ui::theme::{Palette, use_look};

/// The onboarding stack.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Onboarding;

impl Component for Onboarding {
    fn render(&self) -> impl IntoElement {
        let store = use_store();
        let route = store.nav.read().onboarding().clone();
        step(&route)
    }
}

/// The component of an onboarding route.
#[must_use]
pub fn step(route: &Route) -> Element {
    match route.clone() {
        Route::JoinAddress => JoinAddress { on_back: None }.into_element(),
        Route::ChooseAccess(info) => ChooseAccess { info }.into_element(),
        Route::InviteCode => InviteCode.into_element(),
        Route::VpnPermission(entry) => VpnPermission {
            entry: entry.clone(),
        }
        .into_element(),
        _ => Welcome.into_element(),
    }
}

/// Whether these screens run inside the tabs: adding another network
/// (N11) reuses O2 to O4 on the Ajustes stack.
fn in_tabs(store: Store) -> bool {
    store
        .status
        .peek()
        .as_ref()
        .is_some_and(|s| s.enrollment == crate::backend::Enrollment::Enrolled)
}

fn push(store: Store, route: Route) {
    let mut nav = store.nav;
    if in_tabs(store) {
        nav.write().push(route);
    } else {
        nav.write().push_onboarding(route);
    }
}

fn back(store: Store) -> Action {
    let mut nav = store.nav;
    Action::new(move || {
        if in_tabs(store) {
            nav.write().back();
        } else {
            nav.write().back_onboarding();
        }
    })
}

/// Full-screen column with generous side margins.
fn column(p: Palette, children: Vec<Element>) -> Rect {
    let mut inner = rect()
        .width(Size::fill())
        .padding((24., 24., 24., 24.))
        .spacing(16.)
        .cross_align(Alignment::center());
    for c in children {
        inner = inner.child(c);
    }
    rect()
        .expanded()
        .background(p.ground)
        .child(crate::ui::kit::KeyboardScroll::new().child(inner))
}

fn circle(icon: IconName, bg: Color, ink: Color) -> Element {
    rect()
        .width(Size::px(64.))
        .height(Size::px(64.))
        .corner_radius(32.)
        .background(bg)
        .center()
        .child(Icon::new(icon, 26., ink))
        .into_element()
}

/// O1 Bienvenida (Mo06 on phones).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Welcome;

impl Component for Welcome {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        column(
            p,
            vec![
                rect().height(Size::px(16.)).into_element(),
                Logo { size: 48. }.into_element(),
                hero(
                    None,
                    t!("onboarding-your-private-network-your-way"),
                    t!("onboarding-connect-your-devices-to-each-other"),
                    p,
                )
                .into_element(),
                Btn::new(t!("onboarding-join-network"))
                    .fill()
                    .on_press(move || push(store, Route::JoinAddress))
                    .into_element(),
                Btn::new(t!("onboarding-i-have-invitation-link-or-code"))
                    .secondary()
                    .fill()
                    .on_press(move || super::join::paste(store))
                    .into_element(),
                text(
                    t!("onboarding-want-to-run-your-own-network"),
                    12.,
                    400,
                    p.ink_subtle,
                )
                .text_align(TextAlign::Center)
                .width(Size::fill())
                .into_element(),
            ],
        )
    }
}

/// O2 / O3: coordinator address, with the unreachable error.
#[derive(Clone, PartialEq)]
pub struct JoinAddress {
    pub on_back: Option<Action>,
}

impl Component for JoinAddress {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let address = use_state(String::new);
        let mut error = use_state(|| false);
        let busy = use_state(|| false);
        let submit = {
            let backend = backend;
            move || {
                let future = backend.probe_coordinator(address.read().clone());
                run(busy, future, move |r| match r {
                    Ok(info) => {
                        error.set(false);
                        push(store, Route::ChooseAccess(info));
                    }
                    Err(_) => error.set(true),
                });
            }
        };
        let failed = *error.read();
        let submit_button = submit.clone();
        let on_back = self.on_back.clone().unwrap_or_else(|| back(store));
        let body = vec![
            rect()
                .width(Size::fill())
                .spacing(8.)
                .padding((8., 8., 0., 8.))
                .child(hero(
                    None,
                    t!("onboarding-where-does-your-network-live"),
                    t!("onboarding-type-coordinator-s-address-or-paste"),
                    p,
                ))
                .into_element(),
            rect()
                .width(Size::fill())
                .padding((0., 8.))
                .child(
                    TextField::new(address)
                        .label(t!("onboarding-coordinator-address"))
                        .placeholder(t!("onboarding-coordinator-placeholder"))
                        .helper(t!("onboarding-whoever-runs-network-gives-it-to"))
                        .error(
                            failed.then(|| t!("onboarding-couldn-t-reach-coordinator").to_owned()),
                        )
                        .auto_focus()
                        .on_submit(submit),
                )
                .into_element(),
            rect()
                .width(Size::fill())
                .padding((0., 8.))
                .child(
                    Btn::new(if failed {
                        t!("onboarding-retry")
                    } else {
                        t!("onboarding-continue")
                    })
                    .fill()
                    .loading(*busy.read())
                    .enabled(!address.read().trim().is_empty())
                    .on_press(submit_button),
                )
                .into_element(),
        ];
        let mut body = body;
        if failed {
            body.push(
                text(
                    t!("onboarding-check-address-or-ask-whoever-runs"),
                    12.,
                    400,
                    p.ink_subtle,
                )
                .text_align(TextAlign::Center)
                .width(Size::fill())
                .into_element(),
            );
        }
        page(
            StackHeader::new(t!("onboarding-join-network"), on_back),
            body,
            None,
        )
    }
}

/// O4 Elegir acceso: identity providers or an invite code.
#[derive(Clone, PartialEq, Eq)]
pub struct ChooseAccess {
    pub info: CoordinatorInfo,
}

impl Component for ChooseAccess {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        // Phones explain the VPN and what the server receives first.
        let phone = look.form.is_phone();
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| None::<String>);
        let mut body = vec![
            rect()
                .width(Size::fill())
                .padding((8., 8., 0., 8.))
                .child(hero(
                    Some(circle(IconName::Shield, p.accent_subtle, p.accent_ink)),
                    &t!("onboarding-sign-in-to", domain = self.info.domain),
                    t!("onboarding-choose-how-to-identify-yourself-this"),
                    p,
                ))
                .into_element(),
        ];
        for provider in &self.info.providers {
            let backend = backend.clone();
            let name = provider.clone();
            let mut busy = busy;
            let loading = busy.read().as_deref() == Some(provider.as_str());
            body.push(
                rect()
                    .width(Size::fill())
                    .padding((0., 8.))
                    .child(
                        Btn::new(t!("onboarding-continue-with", provider = provider))
                            .secondary()
                            .fill()
                            .loading(loading)
                            .on_press(move || {
                                if phone {
                                    let entry = Entry::Provider(name.clone());
                                    push(store, Route::VpnPermission(entry));
                                    return;
                                }
                                busy.set(Some(name.clone()));
                                let future = backend.sign_in(name.clone());
                                crate::ui::store::detach(async move {
                                    let r = future.await;
                                    busy.set(None);
                                    if let Err(e) = r {
                                        store.snack(Snack::error(
                                            "signin",
                                            t!("onboarding-couldn-t-sign-in", e = e),
                                        ));
                                    }
                                });
                            }),
                    )
                    .into_element(),
            );
        }
        if self.info.open {
            let backend = backend.clone();
            let mut busy = busy;
            body.push(
                rect()
                    .width(Size::fill())
                    .padding((0., 8.))
                    .child(
                        Btn::new(t!("onboarding-join-as-guest"))
                            .secondary()
                            .fill()
                            .loading(busy.read().as_deref() == Some("guest"))
                            .on_press(move || {
                                if phone {
                                    push(store, Route::VpnPermission(Entry::Guest));
                                    return;
                                }
                                busy.set(Some("guest".into()));
                                let future = backend.join_open(String::new());
                                crate::ui::store::detach(async move {
                                    let r = future.await;
                                    busy.set(None);
                                    if let Err(e) = r {
                                        store.snack(Snack::error(
                                            "guest",
                                            t!("onboarding-couldn-t-join-network", e = e),
                                        ));
                                    }
                                });
                            }),
                    )
                    .into_element(),
            );
        }
        let pending = store.draft.read().pending_invite.clone();
        if self.info.invites_allowed {
            let redeem = backend;
            let mut busy = busy;
            let label = if pending.is_some() {
                t!("onboarding-use-invitation")
            } else {
                t!("onboarding-use-invitation-link-or-code")
            };
            body.push(
                rect()
                    .width(Size::fill())
                    .padding((0., 8.))
                    .child(
                        Btn::new(label)
                            .ghost()
                            .fill()
                            .loading(busy.read().as_deref() == Some("invite"))
                            .on_press(move || match pending.clone() {
                                Some(code) if phone => {
                                    push(store, Route::VpnPermission(Entry::Code(code)));
                                }
                                Some(code) => {
                                    busy.set(Some("invite".into()));
                                    let future = redeem.redeem_invite(code);
                                    crate::ui::store::detach(async move {
                                        let r = future.await;
                                        busy.set(None);
                                        if let Err(e) = r {
                                            store.snack(Snack::error(
                                                "invite",
                                                t!("onboarding-couldn-t-use-invitation", e = e),
                                            ));
                                        }
                                    });
                                }
                                None => push(store, Route::InviteCode),
                            }),
                    )
                    .into_element(),
            );
        }
        page(
            StackHeader::new(self.info.domain.clone(), back(store)),
            body,
            None,
        )
    }
}

/// O5 Código de invitación.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InviteCode;

impl Component for InviteCode {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let code = use_state(String::new);
        let mut error = use_state(|| None::<String>);
        let busy = use_state(|| false);
        let phone = look.form.is_phone();
        let submit = {
            let backend = backend;
            move || {
                let entered = code.read().trim().to_owned();
                if !entered.to_ascii_lowercase().starts_with("aq-") {
                    super::join::open(store, entered);
                    return;
                }
                if phone {
                    push(store, Route::VpnPermission(Entry::Code(entered)));
                    return;
                }
                let future = backend.redeem_invite(code.read().clone());
                run(busy, future, move |r| match r {
                    Ok(_) => error.set(None),
                    Err(BackendError::Refused(msg)) => error.set(Some(msg)),
                    Err(e) => error.set(Some(e.to_string())),
                });
            }
        };
        let s2 = submit.clone();
        let body = vec![
            rect()
                .width(Size::fill())
                .padding((8., 8., 0., 8.))
                .child(hero(
                    None,
                    t!("onboarding-paste-link-or-code"),
                    t!("onboarding-person-who-invited-you-sends-it"),
                    p,
                ))
                .into_element(),
            rect()
                .width(Size::fill())
                .padding((0., 8.))
                .child(
                    TextField::new(code)
                        .label(t!("onboarding-invitation-link-or-code"))
                        .placeholder("aq-rs3bbeap-ty2h7lui-nxdfa54v")
                        .helper(t!("onboarding-full-link-works-or-8-group"))
                        .mono()
                        .error(error.read().clone())
                        .auto_focus()
                        .on_submit(submit),
                )
                .into_element(),
            rect()
                .width(Size::fill())
                .padding((0., 8.))
                .child(
                    Btn::new(t!("onboarding-continue"))
                        .fill()
                        .loading(*busy.read())
                        .enabled(code.read().trim().len() >= 6)
                        .on_press(s2),
                )
                .into_element(),
        ];
        page(
            StackHeader::new(t!("onboarding-invitation"), back(store)),
            body,
            None,
        )
    }
}

/// Mo03: the OS VPN permission and what the server receives, explained and
/// accepted before the system dialog.
#[derive(Clone, PartialEq, Eq)]
pub struct VpnPermission {
    pub entry: Entry,
}

impl Component for VpnPermission {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let mut busy = use_state(|| false);
        let entry = self.entry.clone();
        let accept = move || {
            let future = match &entry {
                Entry::Code(code) => backend.redeem_invite(code.clone()),
                Entry::Provider(name) => backend.sign_in(name.clone()),
                Entry::Guest => backend.join_open(String::new()),
            };
            busy.set(true);
            crate::ui::store::detach(async move {
                let r = future.await;
                busy.set(false);
                if let Err(e) = r {
                    store.snack(Snack::error("vpn", t!("onboarding-couldn-t-join", e = e)));
                }
            });
        };
        let mut body = vec![
            rect()
                .width(Size::fill())
                .padding((16., 8., 0., 8.))
                .child(hero(
                    Some(circle(IconName::Lock, p.accent_subtle, p.accent_ink)),
                    t!("onboarding-allow-vpn-connection"),
                    &t!(
                        "onboarding-will-ask-you-to-let-acequia",
                        os = disclosure::os()
                    ),
                    p,
                ))
                .into_element(),
        ];
        body.extend(disclosure::received(
            t!("disclosure-your-organization"),
            platform,
            p,
        ));
        page(
            StackHeader::new(t!("onboarding-join-network"), back(store)),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("disclosure-accept"))
                            .fill()
                            .loading(*busy.read())
                            .on_press(accept)
                            .into_element(),
                        Btn::new(t!("onboarding-not-now"))
                            .ghost()
                            .fill()
                            .on_press(move || back(store).call())
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// O6 Esperando aprobación.
#[derive(Clone, PartialEq, Eq)]
pub struct Waiting {
    pub device: String,
    pub code: String,
}

impl Component for Waiting {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let busy = use_state(|| false);
        let org = store
            .status
            .read()
            .as_ref()
            .map_or_else(String::new, |s| s.org.clone());
        let parts: Vec<String> = self.code.split_whitespace().map(str::to_owned).collect();
        let code = self.code.clone();
        column(
            p,
            vec![
                rect().height(Size::px(16.)).into_element(),
                rect()
                    .width(Size::px(64.))
                    .height(Size::px(64.))
                    .corner_radius(32.)
                    .background(p.warning_subtle)
                    .center()
                    .child(Spinner::new(26., p.status_connecting))
                    .into_element(),
                hero(
                    None,
                    t!("onboarding-waiting-for-approval"),
                    &t!("onboarding-admin-of-has-to-approve-this", org = org),
                    p,
                )
                .into_element(),
                rows(
                    p,
                    vec![
                        FieldRow::new(t!("onboarding-device"), self.device.clone()).into_element(),
                        rect()
                            .horizontal()
                            .content(Content::flex())
                            .cross_align(Alignment::center())
                            .width(Size::fill())
                            .padding((8., 4., 8., 12.))
                            .child(
                                rect()
                                    .width(Size::flex(1.))
                                    .spacing(2.)
                                    .child(line(
                                        t!("onboarding-code-for-admin"),
                                        12.,
                                        400,
                                        p.ink_subtle,
                                    ))
                                    .child(crate::ui::kit::mono(parts.join(" "), 14., p.ink)),
                            )
                            .child(
                                IconButton::new(IconName::Copy, t!("onboarding-copy-code"))
                                    .icon_size(16.)
                                    .on_press(move || {
                                        platform.copy(&code);
                                        store.snack(Snack::success(
                                            "copy",
                                            t!("onboarding-code-copied"),
                                        ));
                                    }),
                            )
                            .into_element(),
                    ],
                )
                .into_element(),
                Btn::new(t!("onboarding-cancel-request"))
                    .ghost()
                    .loading(*busy.read())
                    .on_press(move || {
                        let future = backend.cancel_enrollment();
                        let mut nav = store.nav;
                        run(busy, future, move |r| {
                            if r.is_ok() {
                                nav.write().reset_onboarding();
                            }
                        });
                    })
                    .into_element(),
            ],
        )
    }
}

/// O7 Servicio no instalado.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServiceMissing;

impl Component for ServiceMissing {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let busy = use_state(|| false);
        let guide = move || platform.open("https://github.com/SergioRibera/acequia#install");
        let mut items = vec![
            rect().height(Size::px(16.)).into_element(),
            circle(IconName::Alert, p.danger_subtle, p.danger),
        ];
        if backend.offers(Feature::InstallService) {
            items.push(
                hero(
                    None,
                    t!("onboarding-acequia-s-service-is-missing"),
                    t!("onboarding-app-needs-acequia-service-to-create"),
                    p,
                )
                .into_element(),
            );
            items.push(
                Btn::new(t!("onboarding-install-service"))
                    .fill()
                    .loading(*busy.read())
                    .on_press(move || {
                        let future = backend.install_service();
                        run(busy, future, move |r| {
                            if let Err(e) = r {
                                store.snack(Snack::error(
                                    "install",
                                    t!("onboarding-couldn-t-install-it", e = e),
                                ));
                            }
                        });
                    })
                    .into_element(),
            );
            items.push(
                Btn::new(t!("onboarding-see-how-to-install-it-by"))
                    .ghost()
                    .on_press(guide)
                    .into_element(),
            );
        } else {
            // The installer registers the service; the app cannot do it.
            items.push(
                hero(
                    None,
                    t!("onboarding-acequia-s-service-is-missing"),
                    t!("onboarding-app-needs-acequia-service-to-create-2"),
                    p,
                )
                .into_element(),
            );
            items.push(
                Btn::new(t!("onboarding-see-how-to-install-it"))
                    .fill()
                    .on_press(guide)
                    .into_element(),
            );
        }
        column(p, items)
    }
}
