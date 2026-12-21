//! Onboarding: O1 to O7 and Mo03 (VPN permission), Mo06 on phones.

use freya::prelude::*;

use super::{hero, page};
use crate::backend::{BackendError, CoordinatorInfo, Feature};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Btn, FieldRow, IconButton, Logo, Snack, Spinner, StackHeader, TextField, line, rows,
    text,
};
use crate::ui::nav::Route;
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
        Route::VpnPermission => VpnPermission.into_element(),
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
    rect().expanded().background(p.ground).child(
        ScrollView::new()
            .width(Size::fill())
            .height(Size::fill())
            .child(inner),
    )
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
                hero(None, "Tu red privada, a tu manera", "Conectá tus dispositivos entre sí sin abrir puertos. Tu organización decide quién llega a qué.", p).into_element(),
                Btn::new("Unirme a una red").fill().on_press(move || push(store, Route::JoinAddress)).into_element(),
                Btn::new("Tengo un enlace o código de invitación").secondary().fill().on_press(move || super::join::paste(store)).into_element(),
                text("¿Querés montar tu propia red? Instalá acequia-coordinator en un servidor.", 12., 400, p.ink_subtle).text_align(TextAlign::Center).width(Size::fill()).into_element(),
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
                    "¿Dónde vive tu red?",
                    "Escribí la dirección del coordinador o pegá un enlace de invitación.",
                    p,
                ))
                .into_element(),
            rect()
                .width(Size::fill())
                .padding((0., 8.))
                .child(
                    TextField::new(address)
                        .label("Dirección del coordinador")
                        .placeholder("acequia.tu-dominio.com")
                        .helper("Te lo da quien administra la red")
                        .error(failed.then(|| "No se pudo contactar al coordinador".to_owned()))
                        .auto_focus()
                        .on_submit(submit),
                )
                .into_element(),
            rect()
                .width(Size::fill())
                .padding((0., 8.))
                .child(
                    Btn::new(if failed { "Reintentar" } else { "Continuar" })
                        .fill()
                        .loading(*busy.read())
                        .enabled(!address.read().trim().is_empty())
                        .on_press(submit_button),
                )
                .into_element(),
        ];
        let mut body = body;
        if failed {
            body.push(text("Revisá la dirección o preguntale a quien administra la red. ¿Estás detrás de un proxy?", 12., 400, p.ink_subtle).text_align(TextAlign::Center).width(Size::fill()).into_element());
        }
        page(StackHeader::new("Unirme a una red", on_back), body, None)
    }
}

/// O4 Elegir acceso: identity providers or an invite code.
#[derive(Clone, PartialEq, Eq)]
pub struct ChooseAccess {
    pub info: CoordinatorInfo,
}

impl Component for ChooseAccess {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| None::<String>);
        let mut body = vec![
            rect()
                .width(Size::fill())
                .padding((8., 8., 0., 8.))
                .child(hero(
                    Some(circle(IconName::Shield, p.accent_subtle, p.accent_ink)),
                    &format!("Entrá a {}", self.info.domain),
                    "Elegí cómo identificarte. Este dispositivo queda a tu nombre.",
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
                        Btn::new(format!("Continuar con {provider}"))
                            .secondary()
                            .fill()
                            .loading(loading)
                            .on_press(move || {
                                busy.set(Some(name.clone()));
                                let future = backend.sign_in(name.clone());
                                crate::ui::store::detach(async move {
                                    let r = future.await;
                                    busy.set(None);
                                    if let Err(e) = r {
                                        store.snack(Snack::error(
                                            "signin",
                                            format!("No se pudo iniciar sesión: {e}"),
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
                        Btn::new("Entrar como invitado")
                            .secondary()
                            .fill()
                            .loading(busy.read().as_deref() == Some("guest"))
                            .on_press(move || {
                                busy.set(Some("guest".into()));
                                let future = backend.join_open(String::new());
                                crate::ui::store::detach(async move {
                                    let r = future.await;
                                    busy.set(None);
                                    if let Err(e) = r {
                                        store.snack(Snack::error(
                                            "guest",
                                            format!("No se pudo entrar a la red: {e}"),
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
                "Usar la invitación"
            } else {
                "Usar un enlace o código de invitación"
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
                                Some(code) => {
                                    busy.set(Some("invite".into()));
                                    let future = redeem.redeem_invite(code);
                                    crate::ui::store::detach(async move {
                                        let r = future.await;
                                        busy.set(None);
                                        if let Err(e) = r {
                                            store.snack(Snack::error(
                                                "invite",
                                                format!("No se pudo usar la invitación: {e}"),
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
                if phone && !matches!(store.nav.peek().onboarding(), Route::VpnPermission) {
                    let mut draft = store.draft;
                    draft.write().pending_invite = Some(code.read().clone());
                    push(store, Route::VpnPermission);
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
            rect().width(Size::fill()).padding((8., 8., 0., 8.)).child(hero(None, "Pegá el enlace o el código", "Te lo pasa quien te invitó. Si lo abrís desde el enlace, acequia lo completa solo.", p)).into_element(),
            rect()
                .width(Size::fill())
                .padding((0., 8.))
                .child(
                    TextField::new(code)
                        .label("Enlace o código de invitación")
                        .placeholder("aq-rs3bbeap-ty2h7lui-nxdfa54v")
                        .helper("Sirve el enlace completo o el código aq- de 8 grupos")
                        .mono()
                        .error(error.read().clone())
                        .auto_focus()
                        .on_submit(submit),
                )
                .into_element(),
            rect()
                .width(Size::fill())
                .padding((0., 8.))
                .child(Btn::new("Continuar").fill().loading(*busy.read()).enabled(code.read().trim().len() >= 6).on_press(s2))
                .into_element(),
        ];
        page(StackHeader::new("Invitación", back(store)), body, None)
    }
}

/// Mo03: the OS VPN permission, explained before the system dialog.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VpnPermission;

impl Component for VpnPermission {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| false);
        let os = if cfg!(target_os = "ios") {
            "iOS"
        } else {
            "Android"
        };
        let go = move || {
            let code = store
                .draft
                .peek()
                .pending_invite
                .clone()
                .unwrap_or_default();
            let future = backend.redeem_invite(code);
            run(busy, future, move |r| {
                if let Err(e) = r {
                    store.snack(Snack::error("vpn", format!("No se pudo entrar: {e}")));
                }
            });
        };
        rect()
            .expanded()
            .background(p.ground)
            .content(Content::flex())
            .child(
                rect()
                    .width(Size::fill())
                    .height(Size::flex(1.))
                    .padding((48., 24., 0., 24.))
                    .child(hero(Some(circle(IconName::Lock, p.accent_subtle, p.accent_ink)), "Permití la conexión VPN", &format!("{os} va a pedirte permiso para que acequia cree la conexión. Solo pasa por acequia el tráfico de tu red y, si lo elegís, el del exit node."), p)),
            )
            .child(
                rect()
                    .width(Size::fill())
                    .padding((0., 24., 24., 24.))
                    .spacing(8.)
                    .child(Btn::new("Continuar").fill().loading(*busy.read()).on_press(go))
                    .child(Btn::new("Ahora no").ghost().fill().on_press(move || back(store).call())),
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
                rect().width(Size::px(64.)).height(Size::px(64.)).corner_radius(32.).background(p.warning_subtle).center().child(Spinner::new(26., p.status_connecting)).into_element(),
                hero(None, "Esperando aprobación", &format!("Un admin de {org} tiene que aprobar este dispositivo. Te avisamos cuando pase."), p).into_element(),
                rows(
                    p,
                    vec![
                        FieldRow::new("Dispositivo", self.device.clone()).into_element(),
                        rect()
                            .horizontal()
                            .content(Content::flex())
                            .cross_align(Alignment::center())
                            .width(Size::fill())
                            .padding((8., 4., 8., 12.))
                            .child(rect().width(Size::flex(1.)).spacing(2.).child(line("Código para el admin", 12., 400, p.ink_subtle)).child(crate::ui::kit::mono(parts.join(" "), 14., p.ink)))
                            .child(IconButton::new(IconName::Copy, "Copiar código").icon_size(16.).on_press(move || {
                                platform.copy(&code);
                                store.snack(Snack::success("copy", "Código copiado"));
                            }))
                            .into_element(),
                    ],
                )
                .into_element(),
                Btn::new("Cancelar solicitud")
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
            items.push(hero(None, "Falta el servicio de acequia", "La app necesita acequia-service para crear la interfaz de red. Se instala una vez, con permisos de administrador.", p).into_element());
            items.push(
                Btn::new("Instalar servicio")
                    .fill()
                    .loading(*busy.read())
                    .on_press(move || {
                        let future = backend.install_service();
                        run(busy, future, move |r| {
                            if let Err(e) = r {
                                store.snack(Snack::error(
                                    "install",
                                    format!("No se pudo instalar: {e}"),
                                ));
                            }
                        });
                    })
                    .into_element(),
            );
            items.push(
                Btn::new("Ver cómo instalarlo a mano")
                    .ghost()
                    .on_press(guide)
                    .into_element(),
            );
        } else {
            // The installer registers the service; the app cannot do it.
            items.push(hero(None, "Falta el servicio de acequia", "La app necesita acequia-service para crear la interfaz de red. Lo instala el instalador de acequia de tu sistema, con permisos de administrador.", p).into_element());
            items.push(
                Btn::new("Ver cómo instalarlo")
                    .fill()
                    .on_press(guide)
                    .into_element(),
            );
        }
        column(p, items)
    }
}
