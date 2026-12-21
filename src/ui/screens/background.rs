//! Running in the background on Android (design/android-background.md).
//!
//! The first-connection permission flow AP01 to AP06, the "Segundo plano"
//! section of Ajustes with AS03 and AS04, and the home banner AH01/AH02.
//!
//! What the OS allows ([`BackgroundState`]) is read again whenever the
//! app comes to the front and when Ajustes or the Red tab open, because
//! every fix happens in system settings outside the app.

use freya::prelude::*;

use super::page;
use crate::backend::{Connection, Enrollment};
use crate::ui::background::{BackgroundState, BatteryState, NotificationAccess, SystemPage};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Banner, Btn, NavRow, PillTone, Snack, StackHeader, Tone, Trailing, modal, note, rows,
    stack_bar, text,
};
use crate::ui::nav::{Route, Tab};
use crate::ui::shell::{PlatformHandle, use_platform};
use crate::ui::store::{Store, detach, use_store};
use crate::ui::theme::{Palette, use_look};

/// How long "Más tarde" hides the home banner.
const SNOOZE_SECS: u64 = 7 * 24 * 60 * 60;

/// One screen of the permission flow.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// AP01: the notification permission (Android 13+).
    Notifications,
    /// AP05: notifications came back blocked.
    NotificationsDenied,
    /// AP02: battery optimization.
    Battery,
    /// AP06: the battery is still optimized or restricted.
    BatteryLimited,
    /// AP03: Xiaomi's autostart permission.
    Xiaomi,
    /// AP04: what was allowed and what was not.
    Done,
}

/// The permission flow over the tabs.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Flow {
    /// The screen shown; `None` when closed.
    current: Option<Step>,
    /// The steps still to show.
    queue: Vec<Step>,
    /// Steps of the first run, for "Paso 1 de 3" (0: no progress line).
    total: usize,
    position: usize,
    /// Opened from Ajustes, AP04 or the banner to fix one thing: it closes
    /// after that step instead of ending on AP04.
    single: bool,
    /// The steps the first run showed, for AP04.
    shown: Vec<Step>,
    /// Xiaomi's settings were opened: "Ya lo hice" shows.
    vendor_opened: bool,
}

impl Flow {
    /// Whether the flow is on screen.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.current.is_some()
    }

    /// The first run over `steps`.
    fn first_run(steps: Vec<Step>) -> Self {
        let mut queue = steps;
        queue.reverse();
        let total = queue.len();
        let current = queue.pop();
        Self {
            current,
            queue,
            total,
            position: 1,
            single: false,
            shown: current.into_iter().collect(),
            vendor_opened: false,
        }
    }

    /// One step from Ajustes, AP04 or the banner.
    fn fix(step: Step) -> Self {
        Self {
            current: Some(step),
            single: true,
            ..Self::default()
        }
    }
}

/// The steps the first run asks, skipping what has nothing to ask.
#[must_use]
pub fn first_steps(state: &BackgroundState, xiaomi_confirmed: bool) -> Vec<Step> {
    let mut steps = Vec::new();
    if state.notifications == NotificationAccess::NotDetermined {
        steps.push(Step::Notifications);
    }
    if state.battery.limits() {
        steps.push(Step::Battery);
    }
    if state.vendor_autostart && !xiaomi_confirmed {
        steps.push(Step::Xiaomi);
    }
    steps
}

/// Reads what the OS allows and keeps the background state current; opens
/// the permission flow after the first successful connection. Called once
/// by the root.
pub fn use_background(store: Store, platform: PlatformHandle) {
    let enabled = platform.background_controls();
    let focused = freya::prelude::Platform::get()
        .current_window()
        .is_app_focused;
    let refresh_platform = platform.clone();
    use_side_effect(move || {
        // Coming back to the front: every fix happens in system settings.
        if enabled && *focused.read() {
            refresh(store, &refresh_platform);
        }
    });
    use_hook(move || {
        if enabled {
            refresh(store, &platform);
        }
    });
    use_side_effect(move || {
        if !enabled {
            return;
        }
        let connected = store.status.read().as_ref().is_some_and(|s| {
            s.enrollment == Enrollment::Enrolled && s.connection == Connection::Connected
        });
        let joining = !store.join.read().is_empty();
        let state = *store.background.read();
        let settings = store.settings.read().clone();
        if !connected || joining || settings.background_flow_done {
            return;
        }
        let Some(state) = state else {
            return;
        };
        let mut local = store.settings;
        local.write().background_flow_done = true;
        let steps = first_steps(&state, settings.xiaomi_autostart_confirmed);
        if !steps.is_empty() {
            let mut flow = store.background_flow;
            flow.set(Flow::first_run(steps));
        }
    });
}

/// Reads what the OS allows now. When a restriction the home banner was
/// showing is gone, says so (AH02).
pub fn refresh(store: Store, platform: &PlatformHandle) {
    let later = platform.background();
    detach(async move {
        let state = later.await;
        let mut background = store.background;
        let before = *background.peek();
        background.set(Some(state));
        let settings = store.settings.peek().clone();
        let confirmed = settings.xiaomi_autostart_confirmed;
        if before.is_some_and(|before| before.restricted(confirmed))
            && !state.restricted(confirmed)
            && settings.background_flow_done
            && !store.background_flow.peek().is_open()
            && connected(store)
        {
            store.snack(Snack::success(
                "background",
                "Listo: acequia puede seguir activa en segundo plano",
            ));
        }
    });
}

fn connected(store: Store) -> bool {
    store
        .status
        .peek()
        .as_ref()
        .is_some_and(|s| s.connection == Connection::Connected)
}

/// Opens the flow on one step (Corregir, Ajustes).
pub fn fix(store: Store, step: Step) {
    let mut flow = store.background_flow;
    flow.set(Flow::fix(step));
}

/// The step on screen was answered: shows the next one, AP04, or closes.
fn next(store: Store) {
    let mut flow_state = store.background_flow;
    let mut flow = flow_state.peek().clone();
    flow.vendor_opened = false;
    if let Some(step) = flow.queue.pop() {
        flow.position += 1;
        flow.current = Some(step);
        flow.shown.push(step);
        flow_state.set(flow);
        return;
    }
    if flow.single || flow.current == Some(Step::Done) {
        flow_state.set(Flow::default());
        return;
    }
    let state = store.background.peek().unwrap_or_default();
    let confirmed = store.settings.peek().xiaomi_autostart_confirmed;
    let pending = flow.shown.iter().any(|step| match step {
        Step::Notifications | Step::NotificationsDenied => !state.notifications.allowed(),
        Step::Battery | Step::BatteryLimited => state.battery.limits(),
        Step::Xiaomi => !confirmed,
        Step::Done => false,
    });
    if pending {
        flow.current = Some(Step::Done);
        flow.total = 0;
        flow_state.set(flow);
    } else {
        flow_state.set(Flow::default());
        store.open(Tab::Network, Route::Network);
        store.snack(Snack::success(
            "background",
            "Todo listo para funcionar en segundo plano",
        ));
    }
}

/// Replaces the step on screen (a denied answer).
fn replace(store: Store, step: Step) {
    let mut flow = store.background_flow;
    flow.write().current = Some(step);
}

/// Closes the flow; what was not answered stays as it is.
fn close(store: Store) {
    let mut flow = store.background_flow;
    flow.set(Flow::default());
}

/// "Ahora no" and Android's back: the step on screen stays as it is.
pub fn skip(store: Store) {
    next(store);
}

/// Records `state` as what the OS allows now.
fn record(store: Store, update: impl FnOnce(&mut BackgroundState)) {
    let mut background = store.background;
    let mut state = background.peek().unwrap_or_default();
    update(&mut state);
    background.set(Some(state));
}

/// The flow's current screen.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BackgroundFlow;

impl Component for BackgroundFlow {
    fn render(&self) -> impl IntoElement {
        let store = use_store();
        let platform = use_platform();
        let flow = store.background_flow.read().clone();
        let p = use_look().palette;
        let progress =
            (flow.total > 1).then(|| format!("Paso {} de {}", flow.position, flow.total));
        match flow.current {
            None => rect().into_element(),
            Some(Step::Notifications) => notifications(store, &platform, progress, p),
            Some(Step::NotificationsDenied) => notifications_denied(store, &platform, progress, p),
            Some(Step::Battery) => battery(store, &platform, progress, p),
            Some(Step::BatteryLimited) => battery_limited(store, &platform, progress, p),
            Some(Step::Xiaomi) => xiaomi(store, &platform, progress, flow.vendor_opened, p),
            Some(Step::Done) => done(store, &flow.shown, p),
        }
    }
}

/// Layout of one step: the icon tile, title, body and the buttons.
fn step_page(
    store: Store,
    progress: Option<String>,
    icon: IconName,
    title: &str,
    mut body: Vec<Element>,
    buttons: Vec<Element>,
    p: Palette,
) -> Element {
    let mut content = vec![rect().height(Size::px(8.)).into_element()];
    if let Some(progress) = progress {
        content.push(text(progress, 13., 600, p.ink_subtle).into_element());
    }
    content.push(
        rect()
            .width(Size::px(64.))
            .height(Size::px(64.))
            .corner_radius(16.)
            .background(p.accent_subtle)
            .center()
            .child(Icon::new(icon, 30., p.accent_ink))
            .into_element(),
    );
    content.push(text(title.to_owned(), 22., 600, p.ink).into_element());
    content.append(&mut body);
    page(
        StackHeader::closing("Segundo plano", Action::new(move || close(store))),
        content,
        Some(stack_bar(buttons, p).into_element()),
    )
    .into_element()
}

fn paragraph(body: &str, p: Palette) -> Element {
    text(body.to_owned(), 16., 400, p.ink_muted)
        .width(Size::fill())
        .into_element()
}

fn muted(body: &str, p: Palette) -> Element {
    text(body.to_owned(), 13., 400, p.ink_subtle)
        .width(Size::fill())
        .into_element()
}

fn later_button(label: &str, store: Store) -> Element {
    Btn::new(label)
        .ghost()
        .fill()
        .on_press(move || skip(store))
        .into_element()
}

/// AP01.
fn notifications(
    store: Store,
    platform: &PlatformHandle,
    progress: Option<String>,
    p: Palette,
) -> Element {
    let platform = platform.clone();
    step_page(
        store,
        progress,
        IconName::Bell,
        "Avisos de acequia",
        vec![
            paragraph(
                "acequia te avisa cuando hay algo que hacer: un dispositivo esperando tu \
                 aprobación, una regla que te quitó acceso o una revisión de seguridad que \
                 falla. Además, Android muestra la VPN activa en la barra de notificaciones, \
                 con un botón para desconectarla.",
                p,
            ),
            muted(
                "No usamos avisos para publicidad. Podés elegir cuáles recibir en Ajustes.",
                p,
            ),
        ],
        vec![
            Btn::new("Permitir")
                .fill()
                .on_press(move || {
                    let asked = platform.request_notifications();
                    detach(async move {
                        let access = asked.await;
                        record(store, |state| state.notifications = access);
                        if access == NotificationAccess::Denied {
                            replace(store, Step::NotificationsDenied);
                        } else {
                            next(store);
                        }
                    });
                })
                .into_element(),
            later_button("Ahora no", store),
        ],
        p,
    )
}

/// AP05.
fn notifications_denied(
    store: Store,
    platform: &PlatformHandle,
    progress: Option<String>,
    p: Palette,
) -> Element {
    let platform = platform.clone();
    step_page(
        store,
        progress,
        IconName::Bell,
        "Avisos de acequia",
        vec![
            Banner::new(
                Tone::Warning,
                "Los avisos están bloqueados",
                "La VPN sigue funcionando, pero no vas a ver aprobaciones pendientes ni \
                 cambios de acceso hasta que abras la app, y Android puede esconder el aviso \
                 de VPN activa.",
            )
            .into_element(),
        ],
        vec![
            Btn::new("Abrir ajustes de notificaciones")
                .fill()
                .on_press(move || {
                    platform.open_settings(SystemPage::AppNotifications);
                    next(store);
                })
                .into_element(),
            later_button("Seguir sin avisos", store),
        ],
        p,
    )
}

/// AP02.
fn battery(
    store: Store,
    platform: &PlatformHandle,
    progress: Option<String>,
    p: Palette,
) -> Element {
    let platform = platform.clone();
    step_page(
        store,
        progress,
        IconName::Battery,
        "Mantener la VPN activa",
        vec![
            paragraph(
                "Para que tus dispositivos te sigan encontrando con la app cerrada, acequia \
                 tiene que seguir funcionando en segundo plano. Android te va a preguntar si \
                 la dejás sin restricciones de batería.",
                p,
            ),
            muted("Uso de batería: casi nada mientras no hay tráfico.", p),
        ],
        vec![
            Btn::new("Permitir")
                .fill()
                .on_press(move || {
                    let asked = platform.request_battery_exemption();
                    detach(async move {
                        let battery = asked.await;
                        record(store, |state| state.battery = battery);
                        if battery.limits() {
                            replace(store, Step::BatteryLimited);
                        } else {
                            next(store);
                        }
                    });
                })
                .into_element(),
            later_button("Ahora no", store),
        ],
        p,
    )
}

/// The battery page that lifts `battery`: a restricted app only on its
/// own page.
const fn battery_page(battery: BatteryState) -> SystemPage {
    match battery {
        BatteryState::Restricted => SystemPage::App,
        BatteryState::Optimized | BatteryState::Unrestricted | BatteryState::NotApplicable => {
            SystemPage::BatteryOptimization
        }
    }
}

/// AP06.
fn battery_limited(
    store: Store,
    platform: &PlatformHandle,
    progress: Option<String>,
    p: Palette,
) -> Element {
    let platform = platform.clone();
    let battery = store.background.read().unwrap_or_default().battery;
    step_page(
        store,
        progress,
        IconName::Battery,
        "Mantener la VPN activa",
        vec![
            Banner::new(
                Tone::Warning,
                "Android puede cerrar la VPN en segundo plano",
                format!(
                    "Con la batería {}, Android detiene acequia al rato de cerrar la app. Vas \
                     a ver que tus dispositivos no te encuentran.",
                    battery.word().to_lowercase()
                ),
            )
            .into_element(),
        ],
        vec![
            Btn::new("Abrir ajustes de batería")
                .fill()
                .on_press(move || {
                    platform.open_settings(battery_page(battery));
                    next(store);
                })
                .into_element(),
            later_button("Seguir así", store),
        ],
        p,
    )
}

/// A numbered step drawn as a circle with its number.
fn numbered(n: u8, body: &str, p: Palette) -> Element {
    rect()
        .horizontal()
        .content(Content::flex())
        .width(Size::fill())
        .spacing(12.)
        .cross_align(Alignment::center())
        .child(
            rect()
                .width(Size::px(24.))
                .height(Size::px(24.))
                .corner_radius(12.)
                .background(p.accent_subtle)
                .center()
                .child(text(n.to_string(), 13., 600, p.accent_ink)),
        )
        .child(text(body.to_owned(), 15., 400, p.ink).width(Size::flex(1.)))
        .into_element()
}

/// AP03.
fn xiaomi(
    store: Store,
    platform: &PlatformHandle,
    progress: Option<String>,
    opened: bool,
    p: Palette,
) -> Element {
    let platform = platform.clone();
    let mut flow = store.background_flow;
    let mut buttons = vec![
        Btn::new("Abrir ajustes de Xiaomi")
            .fill()
            .on_press(move || {
                platform.open_settings(SystemPage::VendorAutostart);
                flow.write().vendor_opened = true;
            })
            .into_element(),
    ];
    if opened {
        let mut settings = store.settings;
        buttons.push(
            Btn::new("Ya lo hice")
                .secondary()
                .fill()
                .on_press(move || {
                    settings.write().xiaomi_autostart_confirmed = true;
                    next(store);
                })
                .into_element(),
        );
    }
    buttons.push(later_button("Ahora no", store));
    step_page(
        store,
        progress,
        IconName::Power,
        "Un paso más en Xiaomi",
        vec![
            paragraph(
                "MIUI y HyperOS cierran las apps que no tienen permiso de inicio automático, \
                 aunque la VPN esté activa. Sin este permiso, acequia se desconecta cuando \
                 cerrás la app o reiniciás el teléfono.",
                p,
            ),
            rect()
                .width(Size::fill())
                .spacing(12.)
                .padding((4., 0.))
                .child(numbered(1, "Activá Inicio automático para acequia.", p))
                .child(numbered(
                    2,
                    "En Ahorro de batería, elegí Sin restricciones.",
                    p,
                ))
                .into_element(),
        ],
        buttons,
        p,
    )
}

/// The value word and tone of the notification permission.
const fn notifications_word(access: NotificationAccess) -> (&'static str, PillTone) {
    if access.allowed() {
        ("Permitidas", PillTone::Gain)
    } else {
        ("Bloqueadas", PillTone::Loss)
    }
}

/// The value word and tone of the battery state.
const fn battery_tone(battery: BatteryState) -> PillTone {
    match battery {
        BatteryState::Unrestricted | BatteryState::NotApplicable => PillTone::Gain,
        BatteryState::Optimized => PillTone::Wait,
        BatteryState::Restricted => PillTone::Loss,
    }
}

const fn xiaomi_word(confirmed: bool) -> (&'static str, PillTone) {
    if confirmed {
        ("Confirmado", PillTone::Gain)
    } else {
        ("Sin confirmar", PillTone::Wait)
    }
}

/// AP04.
fn done(store: Store, shown: &[Step], p: Palette) -> Element {
    let state = store.background.read().unwrap_or_default();
    let confirmed = store.settings.read().xiaomi_autostart_confirmed;
    let mut items = Vec::new();
    let either = |a: Step, b: Step| shown.contains(&a) || shown.contains(&b);
    if either(Step::Notifications, Step::NotificationsDenied) {
        let (word, tone) = notifications_word(state.notifications);
        let allowed = state.notifications.allowed();
        items.push(result_row(
            IconName::Bell,
            "Notificaciones",
            word,
            tone,
            (!allowed).then_some(Step::NotificationsDenied),
            store,
        ));
    }
    if either(Step::Battery, Step::BatteryLimited) {
        items.push(result_row(
            IconName::Battery,
            "Segundo plano",
            state.battery.word(),
            battery_tone(state.battery),
            state.battery.limits().then_some(Step::BatteryLimited),
            store,
        ));
    }
    if shown.contains(&Step::Xiaomi) {
        let (word, tone) = xiaomi_word(confirmed);
        items.push(result_row(
            IconName::Power,
            "Inicio automático",
            word,
            tone,
            (!confirmed).then_some(Step::Xiaomi),
            store,
        ));
    }
    page(
        StackHeader::closing("Segundo plano", Action::new(move || close(store))),
        vec![
            rect().height(Size::px(8.)).into_element(),
            text("acequia está conectada", 22., 600, p.ink).into_element(),
            paragraph(
                "Algunas cosas quedaron sin permitir. Podés cambiarlas cuando quieras desde \
                 Ajustes.",
                p,
            ),
            rows(p, items).into_element(),
        ],
        Some(
            stack_bar(
                vec![
                    Btn::new("Ir a la red")
                        .fill()
                        .on_press(move || {
                            let mut flow = store.background_flow;
                            flow.set(Flow::default());
                            store.open(Tab::Network, Route::Network);
                        })
                        .into_element(),
                ],
                p,
            )
            .into_element(),
        ),
    )
    .into_element()
}

/// A row of AP04: the result as a value word, "Corregir" when not allowed.
fn result_row(
    icon: IconName,
    label: &str,
    word: &str,
    tone: PillTone,
    fix_with: Option<Step>,
    store: Store,
) -> Element {
    let row = NavRow::new(icon, label).trailing(Trailing::Pill {
        label: word.to_owned(),
        tone,
        action: fix_with.map(|_| "Corregir".to_owned()),
    });
    match fix_with {
        Some(step) => row.on_press(move || fix(store, step)).into_element(),
        None => row.into_element(),
    }
}

/// The rows of the "Segundo plano" section of Ajustes (AS01, AS02);
/// `always_on` opens AS03.
#[must_use]
pub fn settings_rows(store: Store, platform: &PlatformHandle, always_on: Action) -> Vec<Element> {
    let state = store.background.read().unwrap_or_default();
    let settings = store.settings.read().clone();
    let mut items = vec![
        NavRow::new(IconName::Shield, "VPN siempre activa")
            .value(if state.always_on == Some(true) {
                "Activada"
            } else {
                "Desactivada"
            })
            .on_press(move || always_on.call())
            .into_element(),
        NavRow::new(IconName::Battery, "Ejecución en segundo plano")
            .trailing(Trailing::Pill {
                label: state.battery.word().to_owned(),
                tone: battery_tone(state.battery),
                action: None,
            })
            .on_press(move || store.go(Route::BackgroundRun))
            .into_element(),
    ];
    if state.vendor_autostart {
        let (word, tone) = xiaomi_word(settings.xiaomi_autostart_confirmed);
        items.push(
            NavRow::new(IconName::Power, "Inicio automático de Xiaomi")
                .trailing(Trailing::Pill {
                    label: word.to_owned(),
                    tone,
                    action: None,
                })
                .on_press(move || fix(store, Step::Xiaomi))
                .into_element(),
        );
    }
    let (word, _) = notifications_word(state.notifications);
    let notifications = state.notifications;
    let platform = platform.clone();
    items.push(
        NavRow::new(IconName::Bell, "Notificaciones del sistema")
            .value(word)
            .on_press(move || match notifications {
                NotificationAccess::Denied => fix(store, Step::NotificationsDenied),
                NotificationAccess::NotDetermined => fix(store, Step::Notifications),
                NotificationAccess::Granted | NotificationAccess::NotRequired => {
                    platform.open_settings(SystemPage::AppNotifications);
                }
            })
            .into_element(),
    );
    let mut local = store.settings;
    items.push(
        NavRow::new(IconName::Bell, "Avisos de acequia")
            .trailing(Trailing::Toggle {
                on: settings.notifications,
                locked: false,
            })
            .on_press(move || {
                let next = !local.peek().notifications;
                local.write().notifications = next;
            })
            .into_element(),
    );
    items
}

/// AS03: what "VPN siempre activa" does and where to turn it on.
///
/// While the organization keeps the connection on (`locked`), "Bloquear
/// conexiones sin VPN" is asked for too: Android then lets no traffic out
/// without acequia, as far as an app without device management can ask.
#[must_use]
pub fn always_on_sheet(
    platform: &PlatformHandle,
    close: Action,
    locked: bool,
    p: Palette,
) -> Element {
    let platform = platform.clone();
    let lockdown = if locked {
        Banner::new(
            Tone::Info,
            "Tu organización mantiene esta conexión activa",
            "Activá también Bloquear conexiones sin VPN: así Android no deja salir tráfico \
             sin acequia.",
        )
    } else {
        Banner::new(
            Tone::Info,
            "No hace falta activar Bloquear conexiones sin VPN",
            "acequia solo lleva el tráfico de tu red, y con esa opción te quedarías sin \
             internet si acequia se detiene.",
        )
    };
    modal(
        p,
        true,
        close,
        rect()
            .width(Size::fill())
            .spacing(14.)
            .child(text("VPN siempre activa", 18., 600, p.ink))
            .child(paragraph(
                "Con VPN siempre activa, Android vuelve a conectar acequia cuando reiniciás el \
                 teléfono o si el sistema la detiene.",
                p,
            ))
            .child(
                rect()
                    .width(Size::fill())
                    .spacing(10.)
                    .child(numbered(1, "Tocá Abrir ajustes de VPN.", p))
                    .child(numbered(2, "Tocá el engranaje junto a acequia.", p))
                    .child(numbered(3, "Activá VPN siempre activa.", p))
                    .maybe_child(
                        locked.then(|| numbered(4, "Activá Bloquear conexiones sin VPN.", p)),
                    ),
            )
            .child(lockdown)
            .child(
                Btn::new("Abrir ajustes de VPN")
                    .fill()
                    .on_press(move || platform.open_settings(SystemPage::Vpn)),
            )
            .into_element(),
    )
}

/// AS04: the battery state, why it matters, and where to change it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BackgroundRunScreen;

impl Component for BackgroundRunScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let platform = use_platform();
        let refresh_platform = platform.clone();
        use_hook(move || refresh(store, &refresh_platform));
        let state = store.background.read().unwrap_or_default();
        let banner = match state.battery {
            BatteryState::Unrestricted | BatteryState::NotApplicable => Banner::new(
                Tone::Success,
                "Sin restricciones",
                "Android deja a acequia funcionar en segundo plano.",
            ),
            BatteryState::Optimized => Banner::new(
                Tone::Warning,
                "Optimizada",
                "Android puede cerrar la VPN al rato de cerrar la app.",
            ),
            BatteryState::Restricted => Banner::new(
                Tone::Danger,
                "Restringida",
                "Android detiene acequia en segundo plano. Solo la página de batería de la app \
                 lo cambia.",
            ),
        };
        let battery = state.battery;
        let mut body = vec![
            banner.into_element(),
            paragraph(
                "Para que tus dispositivos te sigan encontrando con la app cerrada, acequia \
                 tiene que seguir funcionando en segundo plano.",
                p,
            ),
            note("Uso de batería: casi nada mientras no hay tráfico.", p).into_element(),
        ];
        if state.vendor_autostart {
            body.push(
                rows(
                    p,
                    vec![
                        NavRow::new(IconName::Power, "Inicio automático de Xiaomi")
                            .on_press(move || fix(store, Step::Xiaomi))
                            .into_element(),
                    ],
                )
                .into_element(),
            );
        }
        page(
            StackHeader::new("Ejecución en segundo plano", store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new("Abrir ajustes de batería")
                            .fill()
                            .on_press(move || platform.open_settings(battery_page(battery)))
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// AH01: the home banner while the tunnel is on and the OS may stop it.
/// `None` before the first-connection flow ran, while disconnected,
/// snoozed, or with nothing to fix.
#[must_use]
pub fn home_banner(store: Store, now: u64) -> Option<Element> {
    let settings = store.settings.read().clone();
    let state = (*store.background.read())?;
    let connected = store
        .status
        .read()
        .as_ref()
        .is_some_and(|s| s.connection == Connection::Connected);
    let confirmed = settings.xiaomi_autostart_confirmed;
    if !settings.background_flow_done
        || !connected
        || now < settings.background_banner_snoozed_until
        || !state.restricted(confirmed)
    {
        return None;
    }
    let (body, step) = if state.battery.limits() {
        (
            "Con la batería optimizada, acequia se detiene al cerrar la app.",
            Step::Battery,
        )
    } else {
        (
            "Falta el permiso de inicio automático de Xiaomi.",
            Step::Xiaomi,
        )
    };
    let mut local = store.settings;
    Some(
        Banner::new(
            Tone::Warning,
            "Android puede cerrar la VPN en segundo plano",
            body,
        )
        .icon(IconName::Alert)
        .action("Corregir", move || fix(store, step))
        .action("Más tarde", move || {
            local.write().background_banner_snoozed_until = now.saturating_add(SNOOZE_SECS);
        })
        .into_element(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_run_skips_what_has_nothing_to_ask() {
        let state = BackgroundState {
            notifications: NotificationAccess::NotDetermined,
            battery: BatteryState::Optimized,
            always_on: None,
            vendor_autostart: true,
        };
        assert_eq!(
            first_steps(&state, false),
            vec![Step::Notifications, Step::Battery, Step::Xiaomi]
        );
        assert_eq!(
            first_steps(&state, true),
            vec![Step::Notifications, Step::Battery]
        );
        let allowed = BackgroundState {
            notifications: NotificationAccess::Granted,
            battery: BatteryState::Unrestricted,
            always_on: Some(true),
            vendor_autostart: false,
        };
        assert_eq!(first_steps(&allowed, false), Vec::new());
    }
}
