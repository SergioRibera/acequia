//! Joining with an invite link (design/invites.md, page 08): J01 to J06,
//! E01 to E08 and the phone boards MJ01 to MJ05.
//!
//! The flow sits above everything else (onboarding or the tabs): a link
//! can arrive at any time, from the OS, a QR code or the clipboard.
//! Nothing is sent before the person taps "Unirme" on J01; reading a link
//! never contacts its coordinator.

use freya::prelude::*;

use super::page;
use crate::backend::{
    BackendError, Enrollment, InviteInfo, InviteMembership, JoinProblem, PinnedKey,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Btn, DetailRow, DetailValue, NavRow, Snack, Spinner, StackHeader, TextField, line,
    rows, stack_bar, text,
};
use crate::ui::nav::{Route, Tab};
use crate::ui::shell::use_platform;
use crate::ui::store::{Store, detach, use_backend, use_store};
use crate::ui::theme::{Palette, use_look};

/// Length of an invite code without `aq-` and dashes: 8 groups of 8.
const CODE_DIGITS: usize = 64;

/// A link the person is looking at, with what it joins.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Invitation {
    /// The link as received (a secret: never shown whole or logged).
    pub link: String,
    pub info: InviteInfo,
    /// The network active when the link was opened (label, domain): the
    /// new one is added next to it (E05, N15, N16).
    pub previous: Option<(String, String)>,
    /// Switch to the new network once it is saved ("Agregar y cambiar").
    pub activate: bool,
}

impl Invitation {
    /// The organization as the link names it, or its domain.
    #[must_use]
    pub fn org(&self) -> String {
        self.info
            .name
            .clone()
            .unwrap_or_else(|| self.info.domain.clone())
    }

    /// The first coordinator's host, as J01 shows it.
    fn coordinator(&self) -> String {
        self.info
            .coordinators
            .first()
            .map(|c| c.trim_end_matches(":7447").to_owned())
            .unwrap_or_default()
    }
}

/// One screen of the join flow.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum JoinStep {
    /// J05 / J06 (MJ05 on phones): paste a link or a code, or scan.
    Paste,
    /// Reading the link (nothing is sent anywhere).
    Opening(String),
    /// J01 (MJ01, D11 in dark).
    Confirm(Invitation),
    /// J02: the device name.
    Name(Invitation),
    /// MJ03: why the VPN permission comes next.
    Permission(Invitation, String),
    /// J03; `true` once the coordinator registered the device and the
    /// network is being set up.
    Connecting(Invitation, String, bool),
    /// J04 (MJ04).
    Done(Invitation),
    /// N15 / MN06 (switched to the new network) or N16 (saved, the
    /// active one stays).
    Added(Invitation),
    /// E01 to E08; the invitation when it was read.
    Failed(Option<Invitation>, JoinProblem),
}

/// Starts the flow on `link` (a deep link, a scan or a paste).
pub fn open(store: Store, link: String) {
    let mut join = store.join;
    join.set(vec![JoinStep::Opening(link)]);
}

/// Starts the flow on the paste screen (J05).
pub fn paste(store: Store) {
    let mut join = store.join;
    join.set(vec![JoinStep::Paste]);
}

fn push(store: Store, step: JoinStep) {
    let mut join = store.join;
    join.write().push(step);
}

/// Replaces the current screen (results of reading or joining).
fn replace(store: Store, step: JoinStep) {
    let mut join = store.join;
    let mut steps = join.write();
    steps.pop();
    steps.push(step);
}

fn back(store: Store) -> Action {
    let mut join = store.join;
    Action::new(move || {
        join.write().pop();
    })
}

fn close(store: Store) -> Action {
    let mut join = store.join;
    Action::new(move || join.set(Vec::new()))
}

/// The flow's current screen.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct JoinFlow;

impl Component for JoinFlow {
    fn render(&self) -> impl IntoElement {
        let store = use_store();
        let step = store.join.read().last().cloned();
        match step {
            None | Some(JoinStep::Paste) => PasteInvite.into_element(),
            Some(JoinStep::Opening(link)) => Opening { link }.into_element(),
            Some(JoinStep::Confirm(invite)) => Confirm { invite }.into_element(),
            Some(JoinStep::Name(invite)) => DeviceName { invite }.into_element(),
            Some(JoinStep::Permission(invite, name)) => Permission { invite, name }.into_element(),
            Some(JoinStep::Connecting(invite, name, registered)) => Connecting {
                invite,
                name,
                registered,
            }
            .into_element(),
            Some(JoinStep::Done(invite)) => Done { invite }.into_element(),
            Some(JoinStep::Added(invite)) => Added { invite }.into_element(),
            Some(JoinStep::Failed(invite, problem)) => Failed { invite, problem }.into_element(),
        }
    }
}

/// Reads the link without contacting anyone, then shows J01 or the
/// error it already tells (damaged, newer, this or another network).
#[derive(Clone, PartialEq, Eq)]
struct Opening {
    link: String,
}

impl Component for Opening {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let link = self.link.clone();
        use_hook(move || {
            let future = backend.inspect_invite(link.clone());
            spawn(async move {
                let step = match future.await {
                    Ok(info) => {
                        let previous =
                            store.networks.peek().as_ref().and_then(|n| {
                                n.active().map(|a| (a.label.clone(), a.domain.clone()))
                            });
                        let invite = Invitation {
                            link,
                            info,
                            previous,
                            activate: true,
                        };
                        match invite.info.membership.clone() {
                            InviteMembership::None => JoinStep::Confirm(invite),
                            InviteMembership::Registering => {
                                store.snack(Snack::info(
                                    "join",
                                    "Este equipo ya se está registrando en una red",
                                ));
                                close(store).call();
                                return;
                            }
                            InviteMembership::Member { device } => JoinStep::Failed(
                                Some(invite),
                                JoinProblem::AlreadyMember { device },
                            ),
                            InviteMembership::Other { domain } => {
                                JoinStep::Failed(Some(invite), JoinProblem::OtherNetwork { domain })
                            }
                            InviteMembership::TooMany { .. } => {
                                close(store).call();
                                super::networks::hold_for_limit(
                                    store,
                                    invite.link.clone(),
                                    invite.org(),
                                );
                                return;
                            }
                        }
                    }
                    Err(BackendError::Join(problem)) => JoinStep::Failed(None, problem),
                    Err(e) => {
                        store.snack(Snack::error(
                            "join",
                            format!("No se pudo leer el enlace: {e}"),
                        ));
                        JoinStep::Paste
                    }
                };
                replace(store, step);
            });
        });
        page(
            StackHeader::closing("Unirse con invitación", close(store)),
            vec![
                rect()
                    .width(Size::fill())
                    .padding((48., 0., 0., 0.))
                    .center()
                    .spacing(12.)
                    .child(Spinner::new(24., p.focus))
                    .child(line("Leyendo la invitación", 14., 500, p.ink_muted))
                    .into_element(),
            ],
            None,
        )
    }
}

/// J05 / J06 / MJ05: paste a link or an `aq-` code, or scan a QR code.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PasteInvite;

/// What the paste field holds.
enum Pasted {
    Empty,
    /// An `aq-` code with groups missing (J06).
    Incomplete,
    /// An `aq-` code that fails its checksum.
    Mistyped,
    /// A whole `aq-` code: joining goes through the coordinator address.
    Code(String),
    /// Anything else is read as a link.
    Link(String),
}

fn classify(input: &str) -> Pasted {
    let text = input.trim();
    if text.is_empty() {
        return Pasted::Empty;
    }
    let is_code = text
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("aq-"));
    if !is_code {
        return Pasted::Link(text.to_owned());
    }
    let digits = text
        .chars()
        .skip(3)
        .filter(char::is_ascii_alphanumeric)
        .count();
    if digits < CODE_DIGITS {
        return Pasted::Incomplete;
    }
    match text.parse::<acequia_core::InviteCode>() {
        Ok(code) => Pasted::Code(code.to_string()),
        Err(_) => Pasted::Mistyped,
    }
}

impl Component for PasteInvite {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let store = use_store();
        let platform = use_platform();
        let value = use_state(String::new);
        let mut error = use_state(|| None::<String>);
        let mut scanning = use_state(|| false);
        let submit = move || match classify(&value.read()) {
            Pasted::Empty => {}
            Pasted::Incomplete => error.set(Some(
                "Le faltan partes al código: copialo completo, son 8 grupos".into(),
            )),
            Pasted::Mistyped => error.set(Some(
                "El código tiene un error: copialo de nuevo, sin cambiar letras".into(),
            )),
            Pasted::Code(code) => {
                // A bare code pins nothing: the coordinator address comes
                // first (O2), then the code is redeemed (design 5).
                let mut draft = store.draft;
                draft.write().pending_invite = Some(code);
                close(store).call();
                let mut nav = store.nav;
                nav.write().push_onboarding(Route::JoinAddress);
            }
            Pasted::Link(link) => {
                error.set(None);
                push(store, JoinStep::Opening(link));
            }
        };
        let submit_button = submit;
        let paste_platform = platform.clone();
        let mut value_paste = value;
        let on_paste = move || {
            let pasted = paste_platform.paste();
            spawn(async move {
                if let Some(text) = pasted.await {
                    value_paste.set(text.trim().to_owned());
                    error.set(None);
                }
            });
        };
        let on_scan = move || {
            let future = platform.scan_invite();
            scanning.set(true);
            spawn(async move {
                let result = future.await;
                scanning.set(false);
                match result {
                    Ok(Some(invite)) => push(store, JoinStep::Opening(invite.link)),
                    Ok(None) => {}
                    Err(problem) => store.snack(Snack::error(
                        "scan",
                        format!("No se pudo escanear: {problem}"),
                    )),
                }
            });
        };
        let actions = rect()
            .horizontal()
            .spacing(8.)
            .child(
                Btn::new("Pegar")
                    .secondary()
                    .small()
                    .icon(IconName::Paste)
                    .on_press(on_paste),
            )
            .maybe(phone, |r| {
                r.child(
                    Btn::new("Escanear QR")
                        .secondary()
                        .small()
                        .icon(IconName::Scan)
                        .loading(*scanning.read())
                        .on_press(on_scan),
                )
            });
        let address = NavRow::new(IconName::Globe, "Conectarme por dirección del coordinador")
            .on_press(move || {
                close(store).call();
                let mut nav = store.nav;
                nav.write().push_onboarding(Route::JoinAddress);
            });
        let body = vec![
            text(
                "Pegá el enlace o el código",
                if phone { 20. } else { 16. },
                600,
                p.ink,
            )
            .into_element(),
            TextField::new(value)
                .label("Enlace o código de invitación")
                .placeholder("https://join.acequia.dev/invite#v=1&n=")
                .helper("Sirve el enlace completo o el código aq- que te pasaron")
                .error(error.read().clone())
                .mono()
                .auto_focus()
                .on_submit(submit)
                .into_element(),
            actions.into_element(),
            rect()
                .width(Size::fill())
                .spacing(8.)
                .padding((2., 0., 0., 0.))
                .child(caps("SIN INVITACIÓN", p))
                .child(rows(p, vec![address.into_element()]))
                .into_element(),
        ];
        page(
            StackHeader::new("Unirse con invitación", close(store)),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new("Continuar")
                            .fill()
                            .enabled(!value.read().trim().is_empty())
                            .on_press(submit_button)
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// Section label of the flow ("QUÉ SIGNIFICA UNIRTE").
fn caps(title: &str, p: Palette) -> Label {
    line(title.to_owned(), 11., 600, p.ink_subtle)
}

/// One line of "what joining means": an icon and a sentence.
fn meaning(icon: IconName, body: String, size: f32, p: Palette) -> Element {
    rect()
        .horizontal()
        .content(Content::flex())
        .spacing(10.)
        .width(Size::fill())
        .child(Icon::new(icon, 16., p.accent))
        .child(text(body, size, 400, p.ink_muted).width(Size::flex(1.)))
        .into_element()
}

/// A tinted note with an icon (trust note, approval notice).
fn note(icon: IconName, body: &str, fill: Color, ink: Color) -> Element {
    rect()
        .horizontal()
        .content(Content::flex())
        .spacing(8.)
        .width(Size::fill())
        .padding((10., 12., 10., 12.))
        .corner_radius(10.)
        .background(fill)
        .child(Icon::new(icon, 16., ink))
        .child(text(body.to_owned(), 12., 400, ink).width(Size::flex(1.)))
        .into_element()
}

/// J01 / MJ01 / D11: what the link joins, confirmed before anything is
/// sent. The domain and coordinator lead; the name is only the link's
/// claim.
#[derive(Clone, PartialEq, Eq)]
struct Confirm {
    invite: Invitation,
}

impl Component for Confirm {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let store = use_store();
        let invite = self.invite.clone();
        let org = invite.org();
        let row_height = if phone { 52. } else { 42. };
        let body_size = if phone { 15. } else { 13. };
        let identity = rect()
            .horizontal()
            .cross_align(Alignment::center())
            .spacing(12.)
            .child(
                rect()
                    .width(Size::px(48.))
                    .height(Size::px(48.))
                    .corner_radius(12.)
                    .background(p.accent_subtle)
                    .center()
                    .child(Icon::new(IconName::Building, 24., p.accent_ink)),
            )
            .child(
                rect()
                    .spacing(2.)
                    .child(line(org.clone(), if phone { 22. } else { 20. }, 600, p.ink))
                    .child(line(invite.info.domain.clone(), 13., 400, p.ink_muted)),
            );
        let details = rows(
            p,
            vec![
                DetailRow::text("Coordinador", invite.coordinator())
                    .height(row_height)
                    .into_element(),
                DetailRow::mono(
                    "Huella del coordinador",
                    invite.info.coordinator_fingerprint.clone(),
                )
                .height(row_height)
                .into_element(),
                DetailRow::mono("Invitación", invite.info.invite.clone())
                    .height(row_height)
                    .into_element(),
            ],
        );
        let what = rect()
            .width(Size::fill())
            .spacing(10.)
            .child(caps("QUÉ SIGNIFICA UNIRTE", p))
            .child(meaning(
                IconName::Network,
                format!("Este equipo recibe una dirección en la red de {org} y llega solo a lo que sus reglas permitan."),
                body_size,
                p,
            ))
            .child(meaning(
                IconName::Eye,
                format!("Quien administra {org} ve el nombre de este equipo, su sistema y cuándo se conecta."),
                body_size,
                p,
            ))
            .child(meaning(
                IconName::Globe,
                "Tu tráfico de internet no cambia salvo que elijas un exit node.".into(),
                body_size,
                p,
            ));
        let next = invite;
        page(
            StackHeader::closing("Unirse a una red", close(store)),
            vec![
                identity.into_element(),
                details.into_element(),
                what.into_element(),
                note(
                    IconName::ShieldAlert,
                    "Unite solo si esperabas esta invitación. El nombre lo escribió quien creó el enlace; acequia comprueba la clave del coordinador al conectar.",
                    p.warning_subtle,
                    p.warning,
                ),
            ],
            Some(
                stack_bar(
                    vec![
                        Btn::new(format!("Unirme a {org}"))
                            .fill()
                            .on_press(move || push(store, JoinStep::Name(next.clone())))
                            .into_element(),
                        Btn::new("No unirme")
                            .ghost()
                            .fill()
                            .on_press(move || close(store).call())
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// Registers the device and follows the result.
fn start_join(
    store: Store,
    backend: &crate::backend::BackendHandle,
    invite: Invitation,
    name: String,
) {
    push(
        store,
        JoinStep::Connecting(invite.clone(), name.clone(), false),
    );
    let future = backend.join(invite.link.clone(), name.clone(), invite.activate);
    // J02 (whose button started this) is replaced by J03 right away.
    detach(async move {
        match future.await {
            // Another network stays active or a switch follows: N15, N16.
            Ok(Enrollment::Enrolled) if invite.previous.is_some() => {
                replace(store, JoinStep::Added(invite));
            }
            Ok(Enrollment::Enrolled) => replace(store, JoinStep::Connecting(invite, name, true)),
            // Waiting for approval (O6) and the rest are the root's screens.
            Ok(_) => close(store).call(),
            Err(BackendError::Join(JoinProblem::TooManyNetworks { .. })) => {
                close(store).call();
                super::networks::hold_for_limit(store, invite.link.clone(), invite.org());
            }
            Err(BackendError::Join(problem)) => {
                replace(store, JoinStep::Failed(Some(invite), problem));
            }
            Err(e) => {
                back(store).call();
                store.snack(Snack::error("join", format!("No se pudo unir: {e}")));
            }
        }
    });
}

/// J02: the name this device gets in the network.
#[derive(Clone, PartialEq, Eq)]
struct DeviceName {
    invite: Invitation,
}

impl Component for DeviceName {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let name = use_state(move || {
            store
                .status
                .peek()
                .as_ref()
                .map(|s| s.device.clone())
                .filter(|device| !device.is_empty())
                .or_else(|| platform.device_name())
                .unwrap_or_default()
        });
        let invite = self.invite.clone();
        let org = invite.org();
        let submit = move || {
            let chosen = name.read().trim().to_owned();
            if phone {
                push(store, JoinStep::Permission(invite.clone(), chosen));
            } else {
                start_join(store, &backend, invite.clone(), chosen);
            }
        };
        let submit_button = submit.clone();
        page(
            StackHeader::new(format!("Unirse a {org}"), back(store)),
            vec![
                rect().height(Size::px(4.)).into_element(),
                text("Cómo se llama este equipo", 16., 600, p.ink).into_element(),
                TextField::new(name)
                    .label("Nombre del dispositivo")
                    .placeholder("El nombre del sistema")
                    .helper(format!(
                        "Así lo ven los demás en {org}. Podés cambiarlo después."
                    ))
                    .auto_focus()
                    .on_submit(submit)
                    .into_element(),
            ],
            Some(
                stack_bar(
                    vec![
                        Btn::new(if phone { "Continuar" } else { "Unirme" })
                            .fill()
                            .on_press(submit_button)
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// MJ03: what the VPN permission is for, before the system asks.
#[derive(Clone, PartialEq, Eq)]
struct Permission {
    invite: Invitation,
    name: String,
}

impl Component for Permission {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let org = self.invite.org();
        let os = if cfg!(target_os = "ios") {
            "iOS"
        } else {
            "Android"
        };
        let fact = |icon: IconName, title: String, body: &str| -> Element {
            rect()
                .horizontal()
                .content(Content::flex())
                .spacing(12.)
                .width(Size::fill())
                .padding(14.)
                .child(Icon::new(icon, 20., p.accent))
                .child(
                    rect()
                        .width(Size::flex(1.))
                        .spacing(2.)
                        .child(text(title, 15., 600, p.ink).width(Size::fill()))
                        .child(text(body.to_owned(), 13., 400, p.ink_muted).width(Size::fill())),
                )
                .into_element()
        };
        let invite = self.invite.clone();
        let name = self.name.clone();
        page(
            StackHeader::new(format!("Unirse a {org}"), back(store)),
            vec![
                rect().height(Size::px(16.)).into_element(),
                rect()
                    .width(Size::px(64.))
                    .height(Size::px(64.))
                    .corner_radius(16.)
                    .background(p.accent_subtle)
                    .center()
                    .child(Icon::new(IconName::Lock, 30., p.accent_ink))
                    .into_element(),
                text("Falta un permiso del sistema", 22., 600, p.ink).into_element(),
                text(
                    format!("Para llegar a los equipos de {org}, acequia crea una conexión VPN en este teléfono. {os} te va a pedir confirmarlo."),
                    16.,
                    400,
                    p.ink_muted,
                )
                .width(Size::fill())
                .into_element(),
                rows(
                    p,
                    vec![
                        fact(
                            IconName::ShieldCheck,
                            format!("Solo el tráfico hacia {org} pasa por acequia"),
                            "El resto de internet sale como siempre, salvo que elijas un exit node.",
                        ),
                        fact(
                            IconName::Eye,
                            "acequia no lee lo que mandás".into(),
                            "El tráfico va cifrado de punta a punta entre equipos.",
                        ),
                        fact(
                            IconName::X,
                            "Podés desconectarte cuando quieras".into(),
                            "Desde la app o desde los ajustes de VPN del sistema.",
                        ),
                    ],
                )
                .into_element(),
            ],
            Some(
                stack_bar(
                    vec![Btn::new("Continuar")
                        .fill()
                        .on_press(move || start_join(store, &backend, invite.clone(), name.clone()))
                        .into_element()],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// One step of J03: done (check), in progress (spinner) or pending.
fn progress(state: Progress, title: &str, subtitle: String, p: Palette) -> Element {
    let mark: Element = match state {
        Progress::Done => Icon::new(IconName::CircleCheck, 20., p.success).into_element(),
        Progress::Running => Spinner::new(20., p.focus).into_element(),
        Progress::Pending => rect()
            .width(Size::px(20.))
            .height(Size::px(20.))
            .center()
            .child(
                rect()
                    .width(Size::px(18.))
                    .height(Size::px(18.))
                    .corner_radius(9.)
                    .border(
                        Border::new()
                            .width(1.5)
                            .alignment(BorderAlignment::Inner)
                            .fill(p.border_strong),
                    ),
            )
            .into_element(),
    };
    let title_color = if state == Progress::Pending {
        p.ink_subtle
    } else {
        p.ink
    };
    rect()
        .horizontal()
        .content(Content::flex())
        .spacing(12.)
        .width(Size::fill())
        .padding(12.)
        .child(mark)
        .child(
            rect()
                .width(Size::flex(1.))
                .spacing(2.)
                .child(line(title.to_owned(), 14., 600, title_color))
                .child(line(subtitle, 12., 400, p.ink_subtle)),
        )
        .into_element()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Progress {
    Done,
    Running,
    Pending,
}

/// J03: the registration in progress. The coordinator is verified and the
/// invite redeemed inside one call; the network is set up once it answers.
#[derive(Clone, PartialEq, Eq)]
struct Connecting {
    invite: Invitation,
    name: String,
    registered: bool,
}

impl Component for Connecting {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let registered = self.registered;
        let joined = self.invite.clone();
        use_side_effect(move || {
            let connected = store
                .status
                .read()
                .as_ref()
                .is_some_and(|s| s.connection == crate::backend::Connection::Connected);
            if registered && connected {
                replace(store, JoinStep::Done(joined.clone()));
            }
            // The invitation requires approval: the root shows O6.
            let waiting = store.status.read().as_ref().is_some_and(|s| {
                matches!(s.enrollment, crate::backend::Enrollment::Pending { .. })
            });
            if registered && waiting {
                close(store).call();
            }
        });
        let (first, second, third) = if registered {
            (Progress::Done, Progress::Done, Progress::Running)
        } else {
            (Progress::Running, Progress::Pending, Progress::Pending)
        };
        let org = self.invite.org();
        let device = if self.name.is_empty() {
            "este equipo".to_owned()
        } else {
            self.name.clone()
        };
        // The node keeps retrying the coordinator meanwhile; say why it has
        // not answered yet.
        let problem = (!registered)
            .then(|| {
                store
                    .status
                    .read()
                    .as_ref()
                    .and_then(|s| s.registration_problem.clone())
            })
            .flatten()
            .map(|reason| {
                note(
                    IconName::Alert,
                    &format!(
                        "El coordinador todavía no respondió: {reason}. acequia sigue intentando."
                    ),
                    p.warning_subtle,
                    p.warning,
                )
            });
        let cancel = move || {
            let future = backend.cancel_enrollment();
            detach(async move {
                let _ = future.await;
            });
            close(store).call();
        };
        page(
            StackHeader::closing(format!("Unirse a {org}"), close(store)),
            vec![
                rect().height(Size::px(4.)).into_element(),
                text(format!("Uniéndote a {org}"), 16., 600, p.ink).into_element(),
                rows(
                    p,
                    vec![
                        progress(
                            first,
                            if registered {
                                "Coordinador verificado"
                            } else {
                                "Verificando el coordinador"
                            },
                            if registered {
                                "Su clave coincide con la del enlace".into()
                            } else {
                                "Su clave tiene que coincidir con la del enlace".into()
                            },
                            p,
                        ),
                        progress(
                            second,
                            if registered {
                                "Invitación canjeada"
                            } else {
                                "Canjeando la invitación"
                            },
                            format!("Registrando {device} en {}", self.invite.info.domain),
                            p,
                        ),
                        progress(
                            third,
                            "Configurando la red",
                            "Dirección, rutas y DNS de este equipo".into(),
                            p,
                        ),
                    ],
                )
                .into_element(),
                text(
                    "Tarda unos segundos. Si cerrás ahora, la invitación no se usa.",
                    12.,
                    400,
                    p.ink_subtle,
                )
                .width(Size::fill())
                .into_element(),
            ]
            .into_iter()
            .chain(problem)
            .collect(),
            Some(
                stack_bar(
                    vec![
                        Btn::new("Cancelar")
                            .ghost()
                            .fill()
                            .on_press(cancel)
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// J04 / MJ04: joined.
#[derive(Clone, PartialEq, Eq)]
struct Done {
    invite: Invitation,
}

impl Component for Done {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let store = use_store();
        let platform = use_platform();
        let org = self.invite.org();
        let status = store.status.read().clone();
        let peers = store.peers.read().clone().unwrap_or_default();
        let device = status
            .as_ref()
            .map(|s| s.device.clone())
            .unwrap_or_default();
        let address = status.as_ref().map(|s| s.ipv6.clone()).unwrap_or_default();
        let groups = peers
            .iter()
            .find(|peer| peer.this_device)
            .map(|peer| peer.groups.clone())
            .unwrap_or_default();
        let reachable = peers
            .iter()
            .filter(|peer| !peer.this_device && peer.path.reachable())
            .count();
        let access = match groups.as_slice() {
            [] => String::new(),
            [one] => format!(" con acceso de {one}"),
            [rest @ .., last] => format!(" con acceso de {} y {last}", rest.join(", ")),
        };
        let row_height = if phone { 52. } else { 44. };
        let copy_address = address.clone();
        page(
            rect().height(Size::px(if phone { 40. } else { 24. })),
            vec![
                rect()
                    .width(Size::fill())
                    .spacing(16.)
                    .cross_align(Alignment::center())
                    .child(
                        rect()
                            .width(Size::px(64.))
                            .height(Size::px(64.))
                            .corner_radius(32.)
                            .background(p.accent_subtle)
                            .center()
                            .child(Icon::new(IconName::ShieldCheck, 32., p.accent_ink)),
                    )
                    .child(
                        text(format!("Ya estás en {org}"), 20., 600, p.ink)
                            .text_align(TextAlign::Center)
                            .width(Size::fill()),
                    )
                    .child(
                        text(
                            format!("{device} se conectó a {}{access}.", self.invite.info.domain),
                            13.,
                            400,
                            p.ink_muted,
                        )
                        .text_align(TextAlign::Center)
                        .width(Size::fill())
                        .padding((0., 14.)),
                    )
                    .into_element(),
                rows(
                    p,
                    vec![
                        DetailRow::new("Tu dirección", DetailValue::Copy(address))
                            .height(row_height)
                            .on_press(move || {
                                platform.copy(&copy_address);
                                store.snack(Snack::success("copy", "Dirección copiada"));
                            })
                            .into_element(),
                        DetailRow::text("Grupos", groups.join(", "))
                            .height(row_height)
                            .into_element(),
                        DetailRow::text("Dispositivos a tu alcance", reachable.to_string())
                            .height(row_height)
                            .into_element(),
                    ],
                )
                .into_element(),
            ],
            Some(
                stack_bar(
                    vec![
                        Btn::new("Ver la red")
                            .fill()
                            .on_press(move || {
                                close(store).call();
                                store.open(Tab::Network, Route::Network);
                            })
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// N15 / MN06 (the new network is active) and N16 (saved; the active one
/// stays, also when the new one waits for approval).
#[derive(Clone, PartialEq, Eq)]
struct Added {
    invite: Invitation,
}

impl Component for Added {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let org = self.invite.org();
        let domain = self.invite.info.domain.clone();
        let (previous, previous_domain) = self
            .invite
            .previous
            .clone()
            .unwrap_or_else(|| (String::new(), String::new()));
        let networks = store.networks.read().clone().unwrap_or_default();
        let saved = networks.list.iter().find(|n| n.domain == domain).cloned();
        let pending = saved
            .as_ref()
            .is_some_and(|n| n.state == crate::backend::NetworkState::Pending);
        let switched = self.invite.activate && !pending;
        let status = store.status.read().clone();
        let device = saved.as_ref().map_or_else(
            || {
                status
                    .as_ref()
                    .map(|s| s.device.clone())
                    .unwrap_or_default()
            },
            |n| n.device.clone(),
        );
        let row_height = if look.form.is_phone() { 52. } else { 48. };
        let (title, body, details) = if switched {
            let address = status.as_ref().map(|s| s.ipv6.clone()).unwrap_or_default();
            (
                format!("Ya estás en {org}"),
                format!(
                    "{org} es tu red activa. {previous} quedó guardada: volvé a ella desde el selector de redes, arriba de todo."
                ),
                vec![
                    DetailRow::text("Red activa", format!("{org}, {domain}")),
                    DetailRow::text("Guardada", format!("{previous}, {previous_domain}")),
                    DetailRow::text("Este equipo", device),
                    DetailRow::text("Dirección", address),
                ],
            )
        } else {
            (
                format!("{org} quedó guardada"),
                if pending {
                    format!(
                        "Seguís en {previous}. Cuando un admin de {domain} apruebe este equipo aparece un aviso en el selector de redes."
                    )
                } else {
                    format!(
                        "Seguís en {previous}. Cambiá a {org} cuando la necesites, desde el selector de redes."
                    )
                },
                vec![
                    DetailRow::text("Red activa", format!("{previous}, {previous_domain}")),
                    DetailRow::text("Guardada", format!("{org}, {domain}")),
                    DetailRow::text(format!("Este equipo en {org}"), device),
                ],
            )
        };
        let details = details
            .into_iter()
            .map(|row| row.height(row_height).into_element())
            .collect();
        let done = close(store);
        let buttons = if switched {
            vec![
                Btn::new("Ver la red")
                    .fill()
                    .on_press(move || {
                        done.call();
                        store.open(Tab::Network, Route::Network);
                    })
                    .into_element(),
            ]
        } else {
            let target = saved.as_ref().map(|n| n.id.clone());
            let mut out = vec![
                Btn::new("Listo")
                    .fill()
                    .on_press({
                        let done = done.clone();
                        move || done.call()
                    })
                    .into_element(),
            ];
            if let Some(id) = target.filter(|_| !pending) {
                out.push(
                    Btn::new(format!("Cambiar a {org} ahora"))
                        .secondary()
                        .fill()
                        .on_press(move || {
                            done.call();
                            super::networks::request_switch(store, &backend, id.clone(), false);
                        })
                        .into_element(),
                );
            }
            out
        };
        page(
            StackHeader::closing("Unirse con invitación", close(store)),
            vec![
                super::hero(
                    Some(
                        rect()
                            .width(Size::px(56.))
                            .height(Size::px(56.))
                            .corner_radius(28.)
                            .background(p.success_subtle)
                            .center()
                            .child(Icon::new(IconName::CircleCheck, 26., p.accent_ink))
                            .into_element(),
                    ),
                    &title,
                    &body,
                    p,
                )
                .padding((24., 8., 0., 8.))
                .into_element(),
                rows(p, details).into_element(),
            ],
            Some(stack_bar(buttons, p).into_element()),
        )
    }
}

/// Look of an error board: the mark's icon and its two colours.
const fn mark(problem: &JoinProblem, p: Palette) -> (IconName, Color, Color) {
    match problem {
        JoinProblem::Expired => (IconName::Clock, p.warning_subtle, p.warning),
        JoinProblem::UsedUp => (IconName::Ticket, p.sunken, p.ink_muted),
        JoinProblem::Revoked => (IconName::Ban, p.danger_subtle, p.danger),
        JoinProblem::KeyMismatch { .. } => (IconName::ShieldAlert, p.danger_subtle, p.danger),
        JoinProblem::OtherNetwork { .. } => (IconName::Network, p.info_subtle, p.info),
        JoinProblem::AlreadyMember { .. } => (IconName::CircleCheck, p.info_subtle, p.info),
        JoinProblem::Damaged => (IconName::Link, p.warning_subtle, p.warning),
        JoinProblem::NewerVersion => (IconName::Download, p.info_subtle, p.info),
        JoinProblem::TooManyNetworks { .. } | JoinProblem::NoAnswer { .. } => {
            (IconName::Alert, p.warning_subtle, p.warning)
        }
    }
}

/// A sentence with one name set in semibold (the boards quote names that
/// way, never with quotation marks).
fn emphasis(before: &str, name: &str, after: &str, p: Palette) -> Element {
    paragraph()
        .width(Size::fill())
        .text_align(TextAlign::Center)
        .font_size(13.)
        .line_height(1.35)
        .color(p.ink_muted)
        .span(Span::new(before.to_owned()).font_weight(400))
        .span(Span::new(name.to_owned()).font_weight(600))
        .span(Span::new(after.to_owned()).font_weight(400))
        .into_element()
}

/// E01 to E08: one board per [`JoinProblem`].
#[derive(Clone, PartialEq, Eq)]
struct Failed {
    invite: Option<Invitation>,
    problem: JoinProblem,
}

impl Component for Failed {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let platform = use_platform();
        let backend = use_backend();
        let org = self
            .invite
            .as_ref()
            .map_or_else(|| "la red".to_owned(), Invitation::org);
        let domain = self
            .invite
            .as_ref()
            .map(|i| i.info.domain.clone())
            .unwrap_or_default();
        let network_row = || {
            DetailRow::text("Red", domain.clone())
                .height(40.)
                .into_element()
        };
        let selector_row = self.invite.as_ref().map(|i| {
            DetailRow::mono("Invitación", i.info.invite.clone())
                .height(40.)
                .into_element()
        });
        let to_paste = move || {
            let mut join = store.join;
            join.set(vec![JoinStep::Paste]);
        };
        let closer = close(store);
        let close_btn = move || {
            let closer = closer.clone();
            Btn::new("Cerrar")
                .ghost()
                .fill()
                .on_press(move || closer.call())
                .into_element()
        };
        let (title, body, details, buttons): (String, Element, Vec<Element>, Vec<Element>) =
            match &self.problem {
                JoinProblem::Expired => (
                    "Esta invitación venció".into(),
                    plain(&format!("Pedile una nueva a quien te invitó a {org}."), p),
                    std::iter::once(network_row()).chain(selector_row).collect(),
                    vec![
                        Btn::new("Pegar otra invitación")
                            .fill()
                            .on_press(to_paste)
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::UsedUp => (
                    "Esta invitación ya se usó".into(),
                    plain(
                        "Se aceptó en todos los dispositivos que permitía. Cada invitación sirve para los usos que eligió quien la creó.",
                        p,
                    ),
                    std::iter::once(network_row()).chain(selector_row).collect(),
                    vec![
                        Btn::new("Pegar otra invitación")
                            .fill()
                            .on_press(to_paste)
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::Revoked => (
                    "La invitación fue revocada".into(),
                    plain(
                        &format!(
                            "Quien administra {org} la anuló. Si todavía necesitás entrar, pedile una nueva."
                        ),
                        p,
                    ),
                    vec![network_row()],
                    vec![
                        Btn::new("Pegar otra invitación")
                            .fill()
                            .on_press(to_paste)
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::KeyMismatch {
                    key,
                    expected,
                    received,
                } => {
                    let host = self
                        .invite
                        .as_ref()
                        .map(Invitation::coordinator)
                        .unwrap_or_default();
                    let received = received.clone().unwrap_or_else(|| "No la informó".into());
                    let which = match key {
                        PinnedKey::Coordinator => "clave del coordinador",
                        PinnedKey::Organization => "clave de la organización",
                    };
                    let report = format!(
                        "acequia: el coordinador {host} no coincide con el enlace ({which}). Huella esperada: {expected}. Huella recibida: {received}."
                    );
                    (
                        "El coordinador no es el del enlace".into(),
                        emphasis(
                            &format!(
                                "{host} respondió con otra clave. Puede ser un error de configuración o alguien haciéndose pasar por {org}. "
                            ),
                            "No te uniste",
                            " y no se envió nada.",
                            p,
                        ),
                        vec![
                            DetailRow::mono("Huella esperada", expected.clone())
                                .height(40.)
                                .into_element(),
                            DetailRow::mono("Huella recibida", received)
                                .height(40.)
                                .into_element(),
                        ],
                        vec![
                            Btn::new("Copiar detalles")
                                .secondary()
                                .fill()
                                .on_press(move || {
                                    platform.copy(&report);
                                    store.snack(Snack::success("copy", "Detalles copiados"));
                                })
                                .into_element(),
                            close_btn(),
                        ],
                    )
                }
                JoinProblem::OtherNetwork {
                    domain: active_domain,
                } => {
                    let (active, active_domain) = self
                        .invite
                        .as_ref()
                        .and_then(|i| i.previous.clone())
                        .unwrap_or_else(|| (active_domain.clone(), active_domain.clone()));
                    let next = |activate: bool| {
                        let invite = self.invite.clone();
                        move || {
                            if let Some(mut invite) = invite.clone() {
                                invite.activate = activate;
                                push(store, JoinStep::Confirm(invite));
                            }
                        }
                    };
                    (
                        format!("Este equipo ya está en {active}"),
                        emphasis(
                            "El enlace es para ",
                            &org,
                            &format!(
                                " ({domain}). acequia guarda varias redes y usa una a la vez."
                            ),
                            p,
                        ),
                        vec![
                            DetailRow::text("Red activa", format!("{active}, {active_domain}"))
                                .height(40.)
                                .into_element(),
                            DetailRow::text("Red del enlace", format!("{org}, {domain}"))
                                .height(40.)
                                .into_element(),
                        ],
                        vec![
                            Btn::new("Agregar y cambiar")
                                .fill()
                                .on_press(next(true))
                                .into_element(),
                            Btn::new("Agregar sin cambiar")
                                .secondary()
                                .fill()
                                .on_press(next(false))
                                .into_element(),
                            Btn::new("Cancelar")
                                .ghost()
                                .fill()
                                .on_press(move || close(store).call())
                                .into_element(),
                        ],
                    )
                }
                JoinProblem::AlreadyMember { device } => (
                    format!("Ya estás en {org}"),
                    plain(
                        &format!(
                            "{device} ya es parte de {domain}; no hace falta usar la invitación. Sigue disponible para otro equipo."
                        ),
                        p,
                    ),
                    vec![],
                    vec![
                        Btn::new(format!("Abrir {org}"))
                            .fill()
                            .on_press(move || {
                                close(store).call();
                                store.open(Tab::Network, Route::Network);
                            })
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::Damaged => (
                    "El enlace está incompleto".into(),
                    plain(
                        "Falta parte del enlace o se copió con espacios de más. Copialo de nuevo completo o escaneá el QR.",
                        p,
                    ),
                    vec![],
                    vec![
                        Btn::new("Pegar de nuevo")
                            .fill()
                            .on_press(to_paste)
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::TooManyNetworks { limit, .. } => (
                    format!("Ya guardaste {limit} redes"),
                    plain(
                        "Quitá una red que ya no uses desde Ajustes, Redes, y abrí el enlace de nuevo.",
                        p,
                    ),
                    vec![],
                    vec![
                        Btn::new("Ver las redes")
                            .fill()
                            .on_press(move || {
                                close(store).call();
                                store.open(Tab::Settings, Route::Networks);
                            })
                            .into_element(),
                        close_btn(),
                    ],
                ),
                JoinProblem::NoAnswer { reason } => {
                    let host = self
                        .invite
                        .as_ref()
                        .map(Invitation::coordinator)
                        .filter(|host| !host.is_empty())
                        .unwrap_or_else(|| "El coordinador".to_owned());
                    // Only a first network registers on the active
                    // session: giving up there stops its retries.
                    let first = self.invite.as_ref().is_some_and(|i| i.previous.is_none());
                    let give_up = move || {
                        if first {
                            let future = backend.cancel_enrollment();
                            detach(async move {
                                let _ = future.await;
                            });
                        }
                    };
                    let retry_invite = self.invite.clone();
                    let retry = {
                        let give_up = give_up.clone();
                        move || {
                            give_up();
                            match retry_invite.clone() {
                                Some(invite) => replace(store, JoinStep::Name(invite)),
                                None => to_paste(),
                            }
                        }
                    };
                    let details = std::iter::once(network_row())
                        .chain(reason.clone().map(|reason| {
                            DetailRow::text("Último error", reason)
                                .height(40.)
                                .into_element()
                        }))
                        .collect();
                    (
                        "No hay contacto con el coordinador".into(),
                        plain(
                            &format!(
                                "{host} no registró este equipo a tiempo. Revisá la conexión y volvé a intentar."
                            ),
                            p,
                        ),
                        details,
                        vec![
                            Btn::new("Volver a intentar")
                                .fill()
                                .on_press(retry)
                                .into_element(),
                            Btn::new("Cancelar")
                                .ghost()
                                .fill()
                                .on_press(move || {
                                    give_up();
                                    close(store).call();
                                })
                                .into_element(),
                        ],
                    )
                }
                JoinProblem::NewerVersion => (
                    "Actualizá acequia para usar este enlace".into(),
                    plain(
                        "El enlace usa un formato más nuevo que esta versión de la app. Actualizá y volvé a abrirlo; la invitación sigue sirviendo.",
                        p,
                    ),
                    vec![],
                    vec![
                        Btn::new("Buscar actualización")
                            .fill()
                            .on_press(move || {
                                platform.open("https://github.com/SergioRibera/acequia/releases");
                            })
                            .into_element(),
                        close_btn(),
                    ],
                ),
            };
        let (icon, fill, ink) = mark(&self.problem, p);
        let mut body_els = vec![
            rect()
                .width(Size::fill())
                .padding((24., 8., 0., 8.))
                .spacing(14.)
                .cross_align(Alignment::center())
                .child(
                    rect()
                        .width(Size::px(56.))
                        .height(Size::px(56.))
                        .corner_radius(28.)
                        .background(fill)
                        .center()
                        .child(Icon::new(icon, 28., ink)),
                )
                .child(
                    text(title, 18., 600, p.ink)
                        .text_align(TextAlign::Center)
                        .width(Size::fill()),
                )
                .child(body)
                .into_element(),
        ];
        if !details.is_empty() {
            body_els.push(rows(p, details).into_element());
        }
        if let (JoinProblem::OtherNetwork { domain }, previous) = (
            &self.problem,
            self.invite.as_ref().and_then(|i| i.previous.clone()),
        ) {
            let active = previous.map_or_else(|| domain.clone(), |(label, _)| label);
            body_els.push(
                text(
                    format!("Si cambiás, este equipo sale de {active} hasta que vuelvas desde el selector de redes. El siguiente paso muestra la red nueva antes de unirte."),
                    12.,
                    400,
                    p.ink_subtle,
                )
                .width(Size::fill())
                .into_element(),
            );
        }
        page(
            StackHeader::closing("Unirse con invitación", close(store)),
            body_els,
            Some(stack_bar(buttons, p).into_element()),
        )
    }
}

fn plain(body: &str, p: Palette) -> Element {
    text(body.to_owned(), 13., 400, p.ink_muted)
        .text_align(TextAlign::Center)
        .width(Size::fill())
        .into_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_text_is_told_apart() {
        assert!(matches!(classify("  "), Pasted::Empty));
        assert!(matches!(
            classify("aq-rs3bbeap-ty2h7lui"),
            Pasted::Incomplete
        ));
        assert!(matches!(
            classify("https://join.acequia.dev/invite#v=1&d=acme.example"),
            Pasted::Link(_)
        ));
        let code =
            acequia_core::InviteCode::from_parts(acequia_core::LocalId::from([1; 16]), [2; 20])
                .to_string();
        assert!(matches!(classify(&code), Pasted::Code(_)));
        let mut typo = code.clone();
        typo.replace_range(5..6, if &code[5..6] == "a" { "b" } else { "a" });
        assert!(matches!(classify(&typo), Pasted::Mistyped));
    }
}
