//! Desktop shell: the istmo runtime with its Rust hosts, the tray icon
//! (istmo-tray) and the 360 by 600 popover window it opens.

#[cfg(target_os = "linux")]
mod service;

use acequia_i18n::t;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use acequia_ipc::{
    Client, ClientError, Event, IpcError, LoginState, Reply, Request, SessionState, Topics,
    TunnelState,
};
use freya::prelude::*;
use futures_channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};
use futures_channel::oneshot;
use futures_util::StreamExt;
use istmo::plugins::{DocumentsPublisher, Startup};
use istmo::{Envelope, Frame, IstmoError, Runtime, RuntimeConfig, RuntimeInit};
use istmo_opener::{ActivationSource, ActivationToken, DesktopOpener, OpenerHost};
use istmo_tray::{HostState, Icon, Menu, PrimaryAction, Tray};

use crate::app::{App, root};
use crate::platform::IstmoPlatform;
use crate::ui::shell::{Feed, PlatformHandle, Unattended};
use crate::ui::theme::{FONTS, FormFactor, Insets, SystemTheme};

/// D-Bus starts the app for an action another program asked for
/// (`linux/rs.sergioribera.acequia.service`), and not the person: a service
/// they stopped by quitting stays stopped.
pub const BACKGROUND: &str = "--background";

/// Popover size: the tray boards are 360 by 600.
const POPOVER: (f64, f64) = (360., 600.);

/// How often a supervised launch checks whether the running instance quit.
const SUPERVISED_POLL: Duration = Duration::from_millis(500);

/// The running desktop shell's runtime, and what brings later launches to
/// it.
#[derive(Debug)]
pub struct Desktop {
    /// The process-wide runtime.
    pub runtime: Arc<Runtime>,
    /// Serves later launches of the app (an `acequia://` link opened
    /// while it runs); dropping it stops forwarding.
    _launches: Option<DocumentsPublisher>,
}

/// Runs the desktop app: logs to stderr (`RUST_LOG`), starts the runtime
/// and opens the tray and popover until the app quits. The launch
/// arguments (`acequia://` links) are read by [`start`].
pub fn main() -> std::process::ExitCode {
    // Windows keeps a locked connection's app alive through a watchdog
    // started from the login entry: that process supervises, never shows.
    if let Some(code) =
        istmo_autostart::supervise_if_requested(&istmo_autostart::autostart_config!())
    {
        return code;
    }
    let logger = env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info,freya_core=warn,zbus=warn,tracing=warn"),
    )
    .build();
    let max = logger.filter();
    // Only fails when another logger is already in place.
    let _ = crate::app_log::install(logger, max);
    App::record_crashes();
    match start() {
        Ok(Some(desktop)) => {
            // `istmo::app_icon!()` holds the `[app.icon]` PNG for the window icon.
            App::new(Arc::clone(&desktop.runtime)).run_desktop();
            drop(desktop);
            std::process::ExitCode::SUCCESS
        }
        // A running instance took this launch's links.
        Ok(None) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            log::error!("cannot start the app: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Start the desktop runtime: register the Rust hosts and answer every
/// other outbound call on a background thread.
///
/// `None` when another instance already runs: the links on this command
/// line went to it, and this process exits.
///
/// The runtime is installed process-wide, as on mobile, so
/// `Runtime::global()` and the clients' `acquire()` constructors work the
/// same in every shell.
pub fn start() -> Result<Option<Desktop>, IstmoError> {
    let RuntimeInit { runtime, outbound } = Runtime::init(RuntimeConfig::inline())?;

    // Invite links arrive as arguments (`acequia://join?…` from the
    // desktop entry, the URL protocol key or `CFBundleURLTypes`); istmo
    // publishes them on its deep-link queue (`backend::links`) and
    // forwards those of a second launch to this instance.
    let key = istmo::single_instance!();
    let arguments = std::env::args_os()
        .skip(1)
        .filter(|argument| argument != BACKGROUND);
    let startup = if istmo_autostart::is_supervised() {
        // Kept alive for a locked connection: a forward-and-exit would
        // be started again at once. Wait for a running instance to quit
        // (or be killed) and take its place.
        DocumentsPublisher::take_over(&runtime, arguments, key.as_ref(), SUPERVISED_POLL)
            .map(Startup::Primary)
    } else {
        DocumentsPublisher::start(&runtime, arguments, key.as_ref())
    };
    let launches = match startup {
        Ok(Startup::Forwarded) => return Ok(None),
        Ok(Startup::Primary(publisher)) => Some(publisher),
        Err(err) => {
            log::warn!("launch arguments and later launches are not handled: {err}");
            None
        }
    };

    // Local hosts answer in-process; their calls never reach `outbound`.
    runtime.register_host(OpenerHost::new(
        DesktopOpener::default().with_activation(ActivationSource::new(activation_token)),
    ));
    let notifications = notifications(&runtime);
    runtime.register_host(istmo_notifications::NotificationsHost::new(
        notifications.clone(),
    ));
    // Takes the app id on the bus now, not at the first notification: D-Bus
    // may have started the app for an action.
    #[cfg(target_os = "linux")]
    notifications.attach(&runtime);
    runtime.register_host(istmo_autostart::AutostartHost::new(
        istmo_autostart::DesktopAutostart::new(istmo_autostart::autostart_config!()),
    ));
    // No camera scanner UI on desktop: scans answer "unavailable" and the
    // link is pasted instead.
    runtime.register_host(istmo_barcode_scanner::BarcodeScannerHost::new(
        istmo_barcode_scanner::DesktopBarcodeScanner,
    ));
    // The system clipboard: sensitive copies (invite links) and their
    // timed clear.
    runtime.register_host(istmo_clipboard::ClipboardHost::new(
        istmo_clipboard::DesktopClipboard::default(),
    ));
    // Provider sign-in: the default browser and a loopback callback.
    runtime.register_host(istmo_web_auth::WebAuthHost::new(
        istmo_web_auth::desktop::DesktopWebAuth::new(&runtime)
            .with_activation(ActivationSource::new(activation_token)),
    ));
    let files = istmo_file_picker::DesktopFilePicker::new();
    runtime.register_host(istmo_file_picker::FilePickerHost::new(files.clone()));
    files.install_release_hook(&runtime);
    match istmo_share::DesktopShare::with_global_registry() {
        Ok(share) => runtime.register_host(istmo_share::ShareHost::new(share)),
        Err(err) => log::warn!("no desktop share sheet: {err}"),
    }

    let emulator = Arc::clone(&runtime);
    let spawned = std::thread::Builder::new()
        .name("desktop-emulator".into())
        .spawn(move || {
            while let Ok(envelope) = outbound.recv() {
                emulate(&emulator, envelope);
            }
        });
    if let Err(err) = spawned {
        log::error!("cannot start the desktop emulator: {err}");
    }
    Ok(Some(Desktop {
        runtime,
        _launches: launches,
    }))
}

/// The notification host. The app id has one owner on the session bus, so it
/// shares its connection with the actions other programs ask for, which must
/// be served before the name is taken.
#[cfg(target_os = "linux")]
fn notifications(runtime: &Arc<Runtime>) -> istmo_notifications::DesktopNotifications {
    let options = istmo_notifications::desktop::linux::LinuxOptions::new()
        .with_app_id(env!("ISTMO_APP_BUNDLE_ID"))
        .with_app_name("acequia");
    let runtime = Arc::clone(runtime);
    let start = move || (App::backend(), Rc::new(ActionDesk(runtime)) as Rc<_>);
    let options = match crate::actions::offer(start) {
        Some(connection) => options.with_connection(connection),
        None => options,
    };
    istmo_notifications::DesktopNotifications::builder(options.start()).build()
}

#[cfg(not(target_os = "linux"))]
fn notifications(_runtime: &Arc<Runtime>) -> istmo_notifications::DesktopNotifications {
    istmo_notifications::DesktopNotifications::default()
}

/// The clipboard and the window, for the actions.
#[cfg(target_os = "linux")]
struct ActionDesk(Arc<Runtime>);

#[cfg(target_os = "linux")]
impl crate::actions::Desk for ActionDesk {
    fn copy_secret(
        &self,
        text: String,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool>>> {
        let runtime = Arc::clone(&self.0);
        Box::pin(async move { crate::platform::copy_secret(&runtime, text).await })
    }

    fn show(&self, link: String) -> bool {
        // Before the look at the popover, for `run` to see one or the other.
        SHOW_AT_START.store(true, Ordering::SeqCst);
        LINKS.sender.unbounded_send(link).is_ok()
            && POPOVER_COMMANDS
                .get()
                .is_none_or(|popover| popover.unbounded_send(PopoverCommand::Show).is_ok())
    }
}

/// Answer a frame meant for a native backend that does not exist on
/// desktop. Match on `plugin_id` / `method` to emulate one, encoding the
/// return value with `istmo::codec::encode`.
fn emulate(runtime: &Arc<Runtime>, envelope: Envelope) {
    let (call_id, what) = match envelope.frame {
        Frame::Call {
            call_id,
            plugin_id,
            method,
            ..
        } => (call_id, format!("{plugin_id}::{method}")),
        Frame::CreateInstance {
            call_id, plugin_id, ..
        } => (call_id, format!("{plugin_id} instance")),
        other => {
            log::debug!("desktop emulator ignores {other:?}");
            return;
        }
    };
    log::warn!("{what} has no desktop backend; failing the call");
    // An empty error payload reaches the caller as
    // `IstmoError::PluginError` instead of leaving it waiting forever.
    let reply = Envelope::new(Frame::Respond {
        call_id,
        result: Err(Vec::new()),
    });
    if let Err(err) = runtime.dispatch_inbound(reply) {
        log::debug!("desktop emulator reply for {what} dropped: {err}");
    }
}

/// The five tray states of board T1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TrayState {
    Connected,
    Connecting,
    Disconnected,
    Attention,
    Error,
}

const SYMBOL: &str = "<path d='M36 24 H128 A12 12 0 0 1 140 36 V66 A30 30 0 0 1 110 96 H36 A12 12 0 0 1 24 84 V36 A12 12 0 0 1 36 24 Z'/><path d='M172 24 H220 A12 12 0 0 1 232 36 V128 A12 12 0 0 1 220 140 H190 A30 30 0 0 1 160 110 V36 A12 12 0 0 1 172 24 Z'/><path d='M146 160 H220 A12 12 0 0 1 232 172 V220 A12 12 0 0 1 220 232 H128 A12 12 0 0 1 116 220 V190 A30 30 0 0 1 146 160 Z'/><path d='M36 116 H66 A30 30 0 0 1 96 146 V220 A12 12 0 0 1 84 232 H36 A12 12 0 0 1 24 220 V128 A12 12 0 0 1 36 116 Z'/>";

/// Monochrome template icon for a state (black; the OS tints templates).
fn tray_svg(state: TrayState) -> String {
    let (opacity, dot, extra) = match state {
        TrayState::Connected => (1.0, true, ""),
        TrayState::Connecting => (0.5, true, ""),
        TrayState::Disconnected => (0.35, false, ""),
        TrayState::Attention => (1.0, true, "<circle cx='212' cy='44' r='44' fill='#000'/>"),
        TrayState::Error => (
            0.35,
            false,
            "<rect x='-12' y='116' width='280' height='24' transform='rotate(45 128 128)' fill='#000'/>",
        ),
    };
    let dot = if dot {
        "<circle cx='128' cy='128' r='18'/>"
    } else {
        ""
    };
    format!(
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'><g fill='#000' opacity='{opacity}'>{SYMBOL}{dot}</g>{extra}</svg>"
    )
}

/// Native menu items (board T1).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum TrayAction {
    Toggle,
    ExitNode,
    Dns,
    /// Switch to the saved network of this organization (its id text).
    Network(String),
    Settings,
    Quit,
}

/// A saved network as the "Red" submenu lists it.
#[derive(Clone, Debug)]
struct TrayNetwork {
    id: String,
    label: String,
    active: bool,
}

/// The saved networks, for the "Red" submenu.
fn tray_networks(client: &Client) -> Vec<TrayNetwork> {
    match client.request(&Request::Networks) {
        Ok(Reply::Networks(list)) => list
            .networks
            .iter()
            .map(|n| TrayNetwork {
                id: n.id.to_string(),
                label: n.label.to_string(),
                active: list.active == Some(n.id),
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// What the tray asks the popover to do.
#[derive(Debug)]
enum PopoverCommand {
    Toggle(Option<istmo_tray::Anchor>),
    Show,
    Hide,
    /// Escape at a root screen, or the focus went elsewhere.
    Dismiss,
    Quit,
    /// Ask the compositor, for the popover, for the permission that lets
    /// the browser come to the front.
    Token(oneshot::Sender<Option<ActivationToken>>),
}

/// Where the browser openers reach the popover; empty until it runs.
static POPOVER_COMMANDS: OnceLock<UnboundedSender<PopoverCommand>> = OnceLock::new();

/// The links to open. They wait here for the interface: D-Bus may start the
/// app for an action that opens a screen.
struct Links {
    sender: UnboundedSender<String>,
    /// Until the interface takes it.
    receiver: Mutex<Option<UnboundedReceiver<String>>>,
}

static LINKS: LazyLock<Links> = LazyLock::new(|| {
    let (sender, receiver) = unbounded();
    Links {
        sender,
        receiver: Mutex::new(Some(receiver)),
    }
});

/// An action asked for the window, perhaps before the popover was there.
static SHOW_AT_START: AtomicBool = AtomicBool::new(false);

/// A token for the link just clicked in the popover.
async fn activation_token() -> Option<ActivationToken> {
    let (answer, token) = oneshot::channel();
    POPOVER_COMMANDS
        .get()?
        .unbounded_send(PopoverCommand::Token(answer))
        .ok()?;
    token.await.ok().flatten()
}

/// The menu of the secondary click; the primary one opens the popover
/// ([`tray`]). Networks go by the name the person sees in the app.
fn menu(
    shown: &TrayView,
    networks: &[TrayNetwork],
) -> impl istmo_tray::MenuSource<Action = TrayAction> {
    let TrayView {
        state,
        ref domain,
        dns,
        locked,
        dns_locked,
    } = *shown;
    let header = match state {
        TrayState::Connected => {
            let name = networks
                .iter()
                .find(|network| network.active)
                .map_or(domain, |network| &network.label);
            t!("app-connected-to", org = name)
        }
        TrayState::Connecting => t!("app-connecting").to_owned(),
        TrayState::Attention => t!("app-needs-attention").to_owned(),
        TrayState::Error => t!("app-service-unavailable").to_owned(),
        TrayState::Disconnected => t!("app-disconnected").to_owned(),
    };
    let connected = matches!(
        state,
        TrayState::Connected | TrayState::Connecting | TrayState::Attention
    );
    // The organization keeps the connection on: nothing here turns it
    // off, and quitting closes the window only (the tray stays).
    let toggle = match (locked && connected, connected) {
        (true, _) => t!("app-connection-locked-by-organization"),
        (false, true) => t!("app-disconnect"),
        (false, false) => t!("app-connect"),
    };
    Menu::new()
        .header(header)
        .separator()
        .item(TrayAction::Toggle, toggle)
        .enabled(!(locked && connected))
        .shortcut("CmdOrCtrl+D")
        .item(TrayAction::ExitNode, t!("app-exit-node"))
        .check(TrayAction::Dns, t!("app-dns-filter-on"), dns)
        .enabled(!((locked || dns_locked) && dns))
        .submenu(t!("app-network"), |m| {
            m.each(networks.iter().cloned(), |m, network| {
                m.check(
                    TrayAction::Network(network.id),
                    network.label,
                    network.active,
                )
                .enabled(!locked)
                .manual()
            })
        })
        .separator()
        .item(TrayAction::Settings, t!("app-settings"))
        .shortcut("CmdOrCtrl+,")
        .separator()
        .item(
            TrayAction::Quit,
            if locked {
                t!("app-close-window")
            } else {
                t!("app-quit-acequia")
            },
        )
        .shortcut("CmdOrCtrl+Q")
}

/// What the tray shows of the service.
struct TrayView {
    state: TrayState,
    domain: String,
    dns: bool,
    /// The organization keeps the connection on.
    locked: bool,
    /// The organization keeps the DNS filter on.
    dns_locked: bool,
}

/// State of the service as the tray shows it.
fn tray_state(client: &Client) -> TrayView {
    match client.request(&Request::Status) {
        Ok(Reply::Status(s)) => {
            let domain = match &s.login {
                LoginState::LoggedIn(me) => me.domain.to_string(),
                _ => String::new(),
            };
            let state = match (&s.session, &s.tunnel, s.want_up) {
                (_, TunnelState::Failed { .. }, _) => TrayState::Error,
                (_, _, false) => TrayState::Disconnected,
                (SessionState::Connected, TunnelState::Up { .. }, true) => TrayState::Connected,
                (SessionState::Disconnected { .. } | SessionState::Stopped { .. }, _, true) => {
                    TrayState::Attention
                }
                _ => TrayState::Connecting,
            };
            TrayView {
                state,
                domain,
                dns: s.preferences.accept_dns,
                locked: s.locked,
                // An older service knows no such lock.
                dns_locked: matches!(
                    client.request(&Request::DnsFilterLock),
                    Ok(Reply::DnsFilterLock(state)) if state.locked
                ),
            }
        }
        _ => TrayView {
            state: TrayState::Error,
            domain: String::new(),
            dns: false,
            locked: false,
            dns_locked: false,
        },
    }
}

/// Builds the tray; menu actions that change the service go straight to
/// the IPC client, the rest to the popover.
fn tray(
    popover: UnboundedSender<PopoverCommand>,
    links: UnboundedSender<String>,
) -> Option<Tray<TrayAction>> {
    let client = Client::default();
    let shown = tray_state(&client);
    let state = shown.state;
    let icon = Icon::svg(tray_svg(state).into_bytes())
        .inspect_err(|e| log::warn!("tray icon: {e}"))
        .ok()?
        .template();
    let click = popover.clone();
    let menu_client = client;
    let tray = Tray::builder()
        .id("acequia")
        .icon(icon)
        .tooltip("acequia")
        .primary(PrimaryAction::Activate)
        .menu(menu(&shown, &tray_networks(&menu_client)))
        .on_click(move |pointer, _| {
            let _ = click.unbounded_send(PopoverCommand::Toggle(pointer.anchor));
        })
        .on_menu(move |action, _| match action {
            TrayAction::Toggle => {
                let up = !matches!(
                    tray_state(&menu_client).state,
                    TrayState::Connected | TrayState::Connecting | TrayState::Attention
                );
                if let Err(e) = menu_client.request(if up { &Request::Up } else { &Request::Down })
                {
                    log::warn!("tray could not change the connection: {e}");
                }
            }
            TrayAction::Dns => {
                let dns = tray_state(&menu_client).dns;
                let update = acequia_ipc::PreferencesUpdate {
                    accept_dns: Some(!dns),
                    exit_node: None,
                };
                if let Err(e) = menu_client.request(&Request::SetPreferences(update)) {
                    log::warn!("tray could not change DNS: {e}");
                }
            }
            TrayAction::Network(id) => {
                let Ok(org) = id.parse() else {
                    return;
                };
                match menu_client.request(&Request::SwitchNetwork {
                    id: org,
                    confirmed: false,
                }) {
                    Ok(Reply::NeedsConfirmation(_)) => {
                        // The popover asks first (N05), from the network's screen.
                        let _ = links.unbounded_send(format!("acequia://network/{id}"));
                        let _ = popover.unbounded_send(PopoverCommand::Show);
                    }
                    Ok(_) => {}
                    Err(e) => log::warn!("tray could not switch networks: {e}"),
                }
            }
            TrayAction::ExitNode => {
                let _ = links.unbounded_send("acequia://exit-node".into());
                let _ = popover.unbounded_send(PopoverCommand::Show);
            }
            TrayAction::Settings => {
                let _ = links.unbounded_send("acequia://settings".into());
                let _ = popover.unbounded_send(PopoverCommand::Show);
            }
            TrayAction::Quit => {
                let command = if tray_state(&menu_client).locked {
                    PopoverCommand::Hide
                } else {
                    quit(&menu_client)
                };
                let _ = popover.unbounded_send(command);
            }
        })
        .build()
        .inspect_err(|e| log::warn!("no tray icon: {e}"))
        .ok()?;
    watch_service(tray.handle());
    Some(tray)
}

/// Quitting takes the service along, which refuses while the organization
/// keeps the connection on. Without leave to stop it, or where the app could
/// not start it again, only the app quits.
fn quit(client: &Client) -> PopoverCommand {
    // Sample data has nothing to do with this computer's service.
    if cfg!(debug_assertions) && std::env::var("ACEQUIA_BACKEND").is_ok_and(|v| v == "mock") {
        return PopoverCommand::Quit;
    }
    match client.request(&Request::StopService) {
        Err(ClientError::Service(IpcError::Locked(_))) => return PopoverCommand::Hide,
        Err(error) => log::warn!("the service keeps running: {error}"),
        Ok(_) => {}
    }
    PopoverCommand::Quit
}

/// How long the desktop has to bring up what shows tray icons: at login the
/// app may start before the panel.
const TRAY_HOST_WAIT: Duration = Duration::from_secs(3);

/// Opens the window when nothing shows the tray icon (GNOME without its
/// extension), since there is no other way in.
fn show_without_tray_host(popover: UnboundedSender<PopoverCommand>) {
    let spawned = std::thread::Builder::new()
        .name("acequia-tray-host".into())
        .spawn(move || {
            std::thread::sleep(TRAY_HOST_WAIT);
            if istmo_tray::capabilities().host == HostState::Missing {
                log::info!("nothing shows tray icons; opening the window");
                let _ = popover.unbounded_send(PopoverCommand::Show);
            }
        });
    if let Err(error) = spawned {
        log::warn!("cannot look for a tray: {error}");
    }
}

/// Builds the tray menu again, in the language the interface now shows.
fn rebuild_menu(handle: istmo_tray::TrayHandle<TrayAction>) {
    let lang = acequia_i18n::language();
    let spawned = std::thread::Builder::new()
        .name("acequia-tray-menu".into())
        .spawn(move || {
            acequia_i18n::set_thread_language(Some(lang));
            let client = Client::default();
            let shown = tray_state(&client);
            let networks = tray_networks(&client);
            let _ = handle.set_menu(menu(&shown, &networks));
        });
    if let Err(e) = spawned {
        log::warn!("the tray menu keeps its language: {e}");
    }
}

/// Keeps the tray icon and menu in step with the service's state events.
fn watch_service(handle: istmo_tray::TrayHandle<TrayAction>) {
    let spawned = std::thread::Builder::new()
        .name("acequia-tray".into())
        .spawn(move || {
            let client = Client::default();
            loop {
                match client.subscribe(Topics {
                    state: true,
                    peers: false,
                    ..Topics::default()
                }) {
                    Ok(stream) => loop {
                        match stream.recv_timeout(Duration::from_secs(30)) {
                            Ok(
                                Some(
                                    Event::State(_)
                                    | Event::DnsFilterLock(_)
                                    | Event::NetworksChanged(_)
                                    | Event::NetworkSwitched { .. },
                                )
                                | None,
                            ) => {
                                let shown = tray_state(&client);
                                if let Ok(icon) = Icon::svg(tray_svg(shown.state).into_bytes()) {
                                    let _ = handle.set_icon(icon.template());
                                }
                                let networks = tray_networks(&client);
                                let _ = handle.set_menu(menu(&shown, &networks));
                            }
                            Ok(Some(_)) => {}
                            Err(_) => break,
                        }
                    },
                    Err(_) => {
                        if let Ok(icon) = Icon::svg(tray_svg(TrayState::Error).into_bytes()) {
                            let _ = handle.set_icon(icon.template());
                        }
                    }
                }
                std::thread::sleep(Duration::from_secs(5));
            }
        });
    if let Err(e) = spawned {
        log::error!("cannot watch the service for the tray: {e}");
    }
}

/// Where the popover goes: under the icon for a top panel, above it for a
/// bottom one, inside the monitor.
fn popover_position(
    anchor: Option<istmo_tray::Anchor>,
    window: &winit::window::Window,
) -> Option<winit::dpi::PhysicalPosition<i32>> {
    let anchor = anchor?;
    if matches!(anchor.precision, istmo_tray::AnchorPrecision::Unreliable) {
        return None;
    }
    let size = window.outer_size();
    let (width, height) = (
        i32::try_from(size.width).ok()?,
        i32::try_from(size.height).ok()?,
    );
    let monitor = window.current_monitor()?;
    let origin = monitor.position();
    let (screen_width, screen_height) = (
        i32::try_from(monitor.size().width).ok()?,
        i32::try_from(monitor.size().height).ok()?,
    );
    let icon = anchor.rect;
    let (icon_width, icon_height) = (
        i32::try_from(icon.width).ok()?,
        i32::try_from(icon.height).ok()?,
    );
    let top_panel = icon.y < origin.y + screen_height / 2;
    let left = (icon.x + icon_width / 2 - width / 2).clamp(
        origin.x + 8,
        (origin.x + screen_width - width - 8).max(origin.x + 8),
    );
    let top = if top_panel {
        icon.y + icon_height + 8
    } else {
        icon.y - height - 8
    };
    Some(winit::dpi::PhysicalPosition::new(left, top))
}

thread_local! {
    static POPOVER_ID: Cell<Option<winit::window::WindowId>> = const { Cell::new(None) };
    /// The window was asked for and had no focus yet, which it reports as
    /// if the focus had gone elsewhere.
    static POPOVER_ASKED: Cell<bool> = const { Cell::new(false) };
}

/// Whether the popover window exists (closing it destroys it).
fn popover_open(ctx: &RendererContext) -> bool {
    POPOVER_ID
        .with(Cell::get)
        .is_some_and(|id| ctx.windows().contains_key(&id))
}

/// Whether the popover is in front of the person. Where windows cannot be
/// hidden (Wayland, which answers no visibility) an open one always is.
fn popover_shown(ctx: &RendererContext) -> bool {
    POPOVER_ID
        .with(Cell::get)
        .and_then(|id| ctx.windows().get(&id))
        .is_some_and(|app| app.window().is_visible().unwrap_or(true))
}

/// Takes the popover off the screen: hidden, or closed where windows
/// cannot be hidden.
fn hide_popover(ctx: &RendererContext) {
    let Some((id, app)) = POPOVER_ID
        .with(Cell::get)
        .and_then(|id| ctx.windows().get_key_value(&id))
    else {
        return;
    };
    if app.window().is_visible().is_some() {
        app.window().set_visible(false);
    } else {
        Platform::get().close_window(*id);
    }
}

/// Hides the popover as asked from inside it. Where hiding closes it, only
/// Escape does: losing the focus would throw away what was being typed.
fn dismiss_popover(ctx: &RendererContext) {
    let asked = POPOVER_ASKED.replace(false);
    let keeps = POPOVER_ID
        .with(Cell::get)
        .and_then(|id| ctx.windows().get(&id))
        .is_some_and(|app| {
            (asked || app.window().is_visible().is_none()) && !app.window().has_focus()
        });
    if !keeps {
        hide_popover(ctx);
    }
}

/// Runs a callback on the popover window, on the renderer thread.
fn with_popover(ctx: &mut RendererContext, f: impl FnOnce(&winit::window::Window)) {
    let Some(id) = POPOVER_ID.with(Cell::get) else {
        return;
    };
    if let Some(app) = ctx.windows().get(&id) {
        f(app.window());
    }
}

/// Starts the tray, the popover and the event loop; returns when the
/// person quits.
pub fn run(app: &App) {
    let runtime = Arc::clone(app.runtime());
    let platform = Rc::new(IstmoPlatform::new(&runtime));
    #[cfg(target_os = "linux")]
    if !std::env::args_os().any(|argument| argument == BACKGROUND) {
        service::start_if_stopped();
    }
    let (popover_tx, mut popover_rx) = unbounded::<PopoverCommand>();
    let _ = POPOVER_COMMANDS.set(popover_tx.clone());
    let link_tx = LINKS.sender.clone();
    let link_rx = LINKS
        .receiver
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .unwrap_or_else(|| unbounded().1);
    let (theme_tx, theme_rx) = unbounded::<SystemTheme>();

    // OS theme through istmo: the desktop publisher samples the system
    // setting; the client stream feeds the interface.
    let theme = istmo::plugins::ThemePreferenceClient::from_runtime(&runtime).ok();
    if let Ok(mut publisher) = istmo::plugins::ThemePreferencePublisher::install(&runtime) {
        // Sample once before reading, so the first window opens in the
        // system's theme instead of waiting for the feed.
        publisher.tick();
        let _ = std::thread::Builder::new()
            .name("acequia-theme".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    publisher.tick();
                }
            });
    }
    let system_now = App::system_theme(
        theme
            .as_ref()
            .and_then(|t| t.current().ok().flatten())
            .as_ref(),
    );
    // The latest system theme, for windows opened again later.
    let latest = Arc::new(Mutex::new(system_now));
    if let Some(theme) = theme {
        let stream = theme.stream();
        let _ = std::thread::Builder::new()
            .name("acequia-theme-feed".into())
            .spawn({
                let latest = Arc::clone(&latest);
                move || {
                    while let Ok(pref) = stream.recv() {
                        let system = App::system_theme(Some(&pref));
                        if let Ok(mut latest) = latest.lock() {
                            *latest = system;
                        }
                        if theme_tx.unbounded_send(system).is_err() {
                            return;
                        }
                    }
                }
            });
    }
    // The system's interface languages through istmo: the desktop
    // publisher samples them (environment, Foundation, Win32), the client
    // streams feed the interface. The tray is built in the language the
    // window will open in.
    if let Ok(mut publisher) = istmo::plugins::SystemInfoPublisher::install(&runtime) {
        publisher.tick();
        let _ = std::thread::Builder::new()
            .name("acequia-system-info".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    publisher.tick();
                }
            });
    }
    let (language_tx, language_rx) = unbounded::<Vec<String>>();
    let languages =
        app.system_languages(move |languages| language_tx.unbounded_send(languages).is_ok());
    crate::ui::language::apply(App::settings().load().local.language.resolve(&languages));
    // Notification taps and OS links arrive as istmo deep links.
    if let Ok(deep_links) = istmo::plugins::DeepLinks::from_runtime(&runtime) {
        let stream = deep_links.stream();
        let links = link_tx.clone();
        let show = popover_tx.clone();
        let _ = std::thread::Builder::new()
            .name("acequia-links".into())
            .spawn(move || {
                while let Ok(link) = stream.recv() {
                    let _ = links.unbounded_send(link.uri);
                    let _ = show.unbounded_send(PopoverCommand::Show);
                }
            });
    }

    // Opened again while it runs, from the menu of applications.
    if let Ok(documents) = istmo::plugins::Documents::from_runtime(&runtime) {
        let stream = documents.activations();
        let show = popover_tx.clone();
        let _ = std::thread::Builder::new()
            .name("acequia-activations".into())
            .spawn(move || {
                while stream.recv().is_ok() {
                    let _ = show.unbounded_send(PopoverCommand::Show);
                }
            });
    }

    let hide = popover_tx.clone();
    platform.on_dismiss(move || {
        let _ = hide.unbounded_send(PopoverCommand::Dismiss);
    });
    let without_host = popover_tx.clone();
    let tray = tray(popover_tx, link_tx);
    if tray.is_some() && !std::env::args_os().any(|argument| argument == BACKGROUND) {
        show_without_tray_host(without_host);
    }
    if let Some(tray) = &tray {
        let handle = tray.handle();
        platform.on_language(move |_| rebuild_menu(handle.clone()));
    }
    // Without a tray the popover is the only way in: show it. Debug
    // builds also open it with `ACEQUIA_POPOVER=open`.
    let open =
        cfg!(debug_assertions) && std::env::var("ACEQUIA_POPOVER").is_ok_and(|v| v == "open");
    let start_visible = tray.is_none() || open || SHOW_AT_START.load(Ordering::SeqCst);

    let mut unattended = Unattended::new(PlatformHandle(platform.clone()), App::settings());
    let config = app.config(
        platform,
        FormFactor::Tray,
        Insets::default(),
        Feed::none(),
        system_now,
        Feed::new(theme_rx),
        Feed::new(link_rx),
        languages,
        Feed::new(language_rx),
    );
    // The popover window, built again when the tray reopens it after it was
    // closed: Wayland cannot hide a window, so closing destroys it.
    let make_window = Rc::new(move || {
        let mut config = config.clone();
        if let Ok(latest) = latest.lock() {
            config.system = *latest;
        }
        let mut window = WindowConfig::new(root(config))
            .with_title("acequia")
            .with_size(POPOVER.0, POPOVER.1)
            .with_decorations(false)
            .with_resizable(false)
            .with_app_id(env!("ISTMO_APP_BUNDLE_ID"))
            // Visibility stays Freya's: it creates the window hidden and shows
            // it once the accessibility adapter exists, which panics on
            // Windows if the window is already visible.
            .with_window_attributes(|attributes, _| {
                attributes.with_window_level(winit::window::WindowLevel::AlwaysOnTop)
            })
            .with_window_handle(|window| POPOVER_ID.with(|id| id.set(Some(window.id()))));
        if let Some(icon) = istmo::app_icon!() {
            window = window.with_icon(LaunchConfig::window_icon(icon));
        }
        window
    });
    let mut launch_config = LaunchConfig::new().with_exit_on_close(false);
    if start_visible {
        POPOVER_ASKED.set(true);
    }
    // Otherwise there is none until somebody asks for it: Freya shows every
    // window it creates.
    if start_visible {
        launch_config = launch_config.with_window(make_window());
    }
    for (name, bytes) in FONTS {
        launch_config = launch_config.with_font(name, bytes);
    }
    let launch_config = launch_config
        .with_default_font(crate::ui::theme::FONT_FAMILY)
        .with_task(move |proxy| async move {
            let mut events = App::backend().events();
            while let Some(event) = events.next().await {
                // An open interface follows the same events.
                let open = proxy.post_callback(|ctx| popover_open(ctx)).await;
                if open == Ok(false) {
                    unattended.handle(event).await;
                } else {
                    unattended.yielded();
                }
            }
        })
        .with_task(move |proxy| async move {
            while let Some(command) = popover_rx.next().await {
                let make_window = Rc::clone(&make_window);
                let _ = proxy
                    .post_callback(move |ctx| match command {
                        PopoverCommand::Quit => ctx.exit(),
                        PopoverCommand::Token(answer) => {
                            let mut token = None;
                            with_popover(ctx, |w| token = ActivationToken::for_window(w));
                            let _ = answer.send(token);
                        }
                        PopoverCommand::Hide => hide_popover(ctx),
                        PopoverCommand::Dismiss => dismiss_popover(ctx),
                        PopoverCommand::Toggle(anchor) if !popover_open(ctx) => {
                            #[cfg(target_os = "linux")]
                            service::start_if_stopped();
                            POPOVER_ASKED.set(true);
                            ctx.launch_window(make_window());
                            with_popover(ctx, |w| {
                                if let Some(position) = popover_position(anchor, w) {
                                    w.set_outer_position(position);
                                }
                            });
                        }
                        PopoverCommand::Show if !popover_open(ctx) => {
                            #[cfg(target_os = "linux")]
                            service::start_if_stopped();
                            POPOVER_ASKED.set(true);
                            ctx.launch_window(make_window());
                        }
                        PopoverCommand::Toggle(_) if popover_shown(ctx) => hide_popover(ctx),
                        PopoverCommand::Toggle(anchor) => {
                            with_popover(ctx, |w| {
                                if let Some(position) = popover_position(anchor, w) {
                                    w.set_outer_position(position);
                                }
                                w.set_visible(true);
                                w.focus_window();
                            });
                        }
                        PopoverCommand::Show => {
                            with_popover(ctx, |w| {
                                w.set_visible(true);
                                w.focus_window();
                            });
                        }
                    })
                    .await;
            }
        });
    launch(launch_config);
    drop(tray);
}
