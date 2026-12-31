//! Platform services of the interface, all through istmo plugins:
//! notifications, opener, share sheet, clipboard, the device's name and
//! (desktop) autostart.
//!
//! The clipboard is istmo's (`istmo-clipboard`), for plain copies too, so
//! one backend serves the whole app and phones get the system clipboard
//! (Freya's is the desktop window's). Invite links are copied as sensitive
//! (kept out of clipboard history, cross-device sync and previews where
//! the OS allows it) and cleared after [`SECRET_CLEAR_AFTER`] if the
//! clipboard still holds them. Freya's clipboard is the fallback when no
//! clipboard host is registered.
//!
//! Plugin calls run on worker threads ([`crate::backend::offload`]): on
//! Android they wait on the Java side, which the UI thread must never
//! block.

use acequia_i18n::t;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use freya::prelude::Clipboard;
use istmo::Runtime;
use istmo_clipboard::{ClipboardClient, CopyText};
use istmo_file_picker::{FileFilter, FilePickerClient, PickConfig};
use istmo_notifications::{Action as NotificationAction, Notification, NotificationsClient};
use istmo_opener::OpenerClient;
use istmo_share::{ShareClient, ShareFile, ShareOutcome, ShareRequest};

use crate::backend::offload::{detach, offload};
use crate::backend::{Notice, PickProblem, PickedText};
use crate::ui::background::{BackgroundState, BatteryState, Later, NotificationAccess, SystemPage};
use crate::ui::language::Lang;
use crate::ui::shell::{Exported, PasteFuture, Platform, PlatformFuture};

/// How long a copied secret stays on the clipboard: long enough to paste
/// it into a message, short enough that it does not linger. The clear
/// leaves anything copied since alone.
pub const SECRET_CLEAR_AFTER: Duration = Duration::from_secs(120);

/// What follows the interface's language outside the window.
type LanguageHook = Rc<dyn Fn(Lang)>;

/// The istmo-backed [`Platform`].
pub struct IstmoPlatform {
    notifications: Option<Arc<NotificationsClient>>,
    opener: Option<Arc<OpenerClient>>,
    share: Option<Arc<ShareClient>>,
    clipboard: Option<Arc<ClipboardClient>>,
    files: Option<Arc<FilePickerClient>>,
    #[cfg(any(target_os = "android", target_os = "ios"))]
    device_info: Option<istmo::plugins::DeviceInfoClient>,
    /// The VPN as the app sees it: battery optimization and always-on.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    vpn: Option<Arc<istmo_vpn::VpnClient>>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    autostart: Option<Arc<istmo_autostart::AutostartClient>>,
    dismiss: RefCell<Option<Rc<dyn Fn()>>>,
    focus_lost: RefCell<Option<Rc<dyn Fn()>>>,
    language: RefCell<Option<LanguageHook>>,
}

impl std::fmt::Debug for IstmoPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IstmoPlatform").finish_non_exhaustive()
    }
}

/// Copies a secret so that clipboard histories leave it out and it is cleared
/// later; `false` when no clipboard can.
#[cfg(target_os = "linux")]
pub(crate) async fn copy_secret(runtime: &Arc<Runtime>, text: String) -> bool {
    let item = CopyText::sensitive(text).clear_after(SECRET_CLEAR_AFTER);
    match ClipboardClient::from_runtime(runtime) {
        Ok(client) => client
            .copy_text(item)
            .await
            .inspect_err(|e| log::warn!("clipboard unavailable: {e}"))
            .is_ok(),
        Err(e) => {
            log::warn!("clipboard unavailable: {e}");
            false
        }
    }
}

impl IstmoPlatform {
    /// Acquires every client from `runtime`; a missing plugin only
    /// disables its feature (and is logged).
    #[must_use]
    pub fn new(runtime: &Arc<Runtime>) -> Self {
        let notifications = NotificationsClient::from_runtime(runtime)
            .inspect_err(|e| log::warn!("notifications unavailable: {e}"))
            .ok();
        let opener = OpenerClient::from_runtime(runtime)
            .inspect_err(|e| log::warn!("opener unavailable: {e}"))
            .ok();
        let share = ShareClient::from_runtime(runtime)
            .inspect_err(|e| log::warn!("share sheet unavailable: {e}"))
            .ok();
        let clipboard = ClipboardClient::from_runtime(runtime)
            .inspect_err(|e| log::warn!("istmo clipboard unavailable: {e}"))
            .ok();
        Self {
            notifications: notifications.map(Arc::new),
            opener: opener.map(Arc::new),
            share: share.map(Arc::new),
            clipboard: clipboard.map(Arc::new),
            files: FilePickerClient::from_runtime(runtime)
                .inspect_err(|e| log::warn!("file picker unavailable: {e}"))
                .ok()
                .map(Arc::new),
            #[cfg(any(target_os = "android", target_os = "ios"))]
            device_info: istmo::plugins::DeviceInfoClient::from_runtime(runtime)
                .inspect_err(|e| log::warn!("device info unavailable: {e}"))
                .ok(),
            #[cfg(any(target_os = "android", target_os = "ios"))]
            vpn: istmo_vpn::VpnClient::from_runtime(runtime)
                .inspect_err(|e| log::warn!("VPN plugin unavailable: {e}"))
                .ok()
                .map(Arc::new),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            autostart: istmo_autostart::AutostartClient::from_runtime(runtime)
                .inspect_err(|e| log::warn!("autostart unavailable: {e}"))
                .ok()
                .map(Arc::new),
            dismiss: RefCell::new(None),
            focus_lost: RefCell::new(None),
            language: RefCell::new(None),
        }
    }

    /// What hides the tray popover (desktop only).
    pub fn on_dismiss(&self, dismiss: impl Fn() + 'static) {
        self.dismiss.replace(Some(Rc::new(dismiss)));
    }

    /// What follows the tray popover losing the focus (desktop only).
    pub fn on_focus_lost(&self, lost: impl Fn() + 'static) {
        self.focus_lost.replace(Some(Rc::new(lost)));
    }

    /// What follows the interface's language outside the window (the
    /// desktop tray menu).
    pub fn on_language(&self, changed: impl Fn(Lang) + 'static) {
        self.language.replace(Some(Rc::new(changed)));
    }
}

/// The OS notification for a [`Notice`] (design/policy-editor.md 3.4).
fn notification(notice: &Notice) -> Option<Notification> {
    let mut n = Notification::new(&notice.id, notice.title.clone())
        .inspect_err(|e| log::warn!("invalid notification {}: {e}", notice.id))
        .ok()?
        .with_body(notice.body.clone())
        .with_url(notice.link.clone());
    if let Some(label) = &notice.action
        && let Ok(button) = NotificationAction::button("open", label.clone())
    {
        n = n.with_action(button.with_url(notice.link.clone()));
    }
    Some(n)
}

/// Tells the person about a blocked name from the tunnel's process, unless
/// they turned the app's notifications off.
#[cfg(target_os = "android")]
pub(crate) fn tell_blocked(
    blocked: &acequia_ipc::dns_history::BlockedByList,
    rules: &[acequia_ipc::dns_history::DnsRuleInfo],
) {
    let saved = crate::ui::store::SettingsFile::in_dir(istmo::path::data_dir()).load();
    if !saved.local.notifications {
        return;
    }
    let Some(n) = notification(&crate::backend::ipc::blocked_notice(blocked, rules)) else {
        return;
    };
    let client = match NotificationsClient::acquire() {
        Ok(client) => client,
        Err(e) => {
            log::warn!("notifications unavailable in the tunnel: {e}");
            return;
        }
    };
    detach("acequia-notify", move || async move {
        if let Err(e) = client.show_checked(n).await {
            log::warn!("notification not shown: {e}");
        }
    });
}

/// Asks for a text file and reads it, up to `max` bytes.
async fn pick_text(
    client: Arc<FilePickerClient>,
    max: u64,
) -> Result<Option<PickedText>, PickProblem> {
    use std::io::Read as _;

    let unreadable = |e: &dyn std::fmt::Display| {
        log::warn!("the file could not be read: {e}");
        PickProblem::Unreadable
    };
    let picked = client
        .pick_file_owned(PickConfig {
            filter: FileFilter {
                mime_types: vec!["text/plain".into(), "application/octet-stream".into()],
                extensions: ["txt", "list", "hosts", "conf"].map(str::to_owned).to_vec(),
                uti_types: vec!["public.plain-text".into(), "public.data".into()],
            },
            ..PickConfig::default()
        })
        .await
        .map_err(|e| {
            log::warn!("the file picker failed: {e}");
            PickProblem::Unavailable
        })?;
    let Some(file) = picked else {
        return Ok(None);
    };
    let file = Arc::new(file);
    let name = file.display_name.clone();
    let reader = file
        .open_reader(&client)
        .await
        .map_err(|e| unreadable(&e))?;
    let mut content = Vec::new();
    reader
        .take(max.saturating_add(1))
        .read_to_end(&mut content)
        .map_err(|e| unreadable(&e))?;
    if content.len() as u64 > max {
        return Err(PickProblem::TooLarge);
    }
    Ok(Some(PickedText {
        name,
        content: content.into(),
    }))
}

impl Platform for IstmoPlatform {
    fn notify(&self, notice: &Notice) {
        let (Some(client), Some(n)) = (self.notifications.clone(), notification(notice)) else {
            return;
        };
        detach("acequia-notify", move || async move {
            if let Err(e) = client.show_checked(n).await {
                log::warn!("notification not shown: {e}");
            }
        });
    }

    fn copy(&self, text: &str) {
        let Some(client) = self.clipboard.clone() else {
            freya_copy(text);
            return;
        };
        let item = CopyText::plain(text);
        detach("acequia-copy", move || async move {
            if let Err(e) = client.copy_text(item).await {
                log::warn!("clipboard unavailable: {e}");
            }
        });
    }

    fn copy_secret(&self, text: &str) {
        let Some(client) = self.clipboard.clone() else {
            log::warn!("no sensitive clipboard: the secret is copied as plain text");
            freya_copy(text);
            return;
        };
        let item = CopyText::sensitive(text).clear_after(SECRET_CLEAR_AFTER);
        detach("acequia-copy", move || async move {
            if let Err(e) = client.copy_text(item).await {
                log::warn!("clipboard unavailable: {e}");
            }
        });
    }

    fn paste(&self) -> PasteFuture {
        let Some(client) = self.clipboard.clone() else {
            let text = Clipboard::get()
                .inspect_err(|e| log::warn!("clipboard unavailable: {e:?}"))
                .ok();
            return Box::pin(async move { text });
        };
        let text = offload("acequia-paste", move || async move {
            client
                .read_text()
                .await
                .inspect_err(|e| log::warn!("clipboard unavailable: {e}"))
                .ok()
                .flatten()
        });
        Box::pin(async move { text.await.ok().flatten() })
    }

    fn device_name(&self) -> Option<String> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let shown = self
            .device_info
            .as_ref()?
            .current()
            .inspect_err(|e| log::warn!("device info unreadable: {e}"))
            .ok()
            .flatten()?
            .name?;
        // Desktop: the source the service uses when a join names no device.
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        let shown = istmo::plugins::device_name()?;
        acequia_core::DeviceName::from_host_name(&shown).map(String::from)
    }

    fn open(&self, url: &str) {
        let Some(client) = self.opener.clone() else {
            return;
        };
        let url = url.to_owned();
        detach("acequia-open", move || async move {
            if let Err(e) = client.open(url).await {
                log::warn!("could not open the link: {e}");
            }
        });
    }

    fn share(&self, text: &str) {
        let Some(client) = self.share.clone() else {
            self.copy(text);
            return;
        };
        let request = ShareRequest::url(text.to_owned());
        detach("acequia-share", move || async move {
            if let Err(e) = client.share(request).await {
                log::warn!("share sheet failed: {e}");
            }
        });
    }

    fn autostart_available(&self) -> bool {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        return self.autostart.is_some();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        false
    }

    fn set_autostart(&self, on: bool) -> PlatformFuture<Result<(), String>> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let Some(client) = self.autostart.clone() else {
                return Box::pin(async { Err(t!("app-not-available-on-this-system").to_owned()) });
            };
            let changed = offload("acequia-autostart", move || async move {
                let result = if on {
                    client
                        .enable(istmo_autostart::AutostartOptions::default())
                        .await
                        .map(|_| ())
                } else {
                    client.disable().await.map(|_| ())
                };
                result.map_err(|e| {
                    log::warn!("autostart not changed: {e}");
                    e.to_string()
                })
            });
            Box::pin(async move {
                changed
                    .await
                    .unwrap_or_else(|_| Err(t!("app-system-didn-t-answer").to_owned()))
            })
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            log::debug!("autostart is a desktop setting; asked for {on}");
            Box::pin(async { Err(t!("app-desktop-only").to_owned()) })
        }
    }

    fn keep_running(
        &self,
        on: bool,
        start_with_system: bool,
    ) -> PlatformFuture<Result<(), String>> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            use istmo_autostart::{AutostartOptions, KeepAlive};
            let Some(client) = self.autostart.clone() else {
                return Box::pin(async { Err(t!("app-not-available-on-this-system").to_owned()) });
            };
            let changed = offload("acequia-autostart", move || async move {
                let result = if on {
                    client
                        .enable(AutostartOptions {
                            keep_alive: KeepAlive::Always,
                            ..AutostartOptions::default()
                        })
                        .await
                        .map(drop)
                } else {
                    match client.keep_alive().await {
                        // Nothing kept the app running: the person's own
                        // choice stands as it is.
                        Ok(KeepAlive::Off) => Ok(()),
                        Ok(_) if start_with_system => {
                            client.enable(AutostartOptions::default()).await.map(drop)
                        }
                        Ok(_) => client.disable().await.map(drop),
                        Err(e) => Err(e),
                    }
                };
                result.map_err(|e| {
                    log::warn!("keep-alive not changed: {e}");
                    e.to_string()
                })
            });
            Box::pin(async move {
                changed
                    .await
                    .unwrap_or_else(|_| Err(t!("app-system-didn-t-answer").to_owned()))
            })
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            log::debug!(
                "keeping the app running is a desktop setting; asked for {on} \
                 (start with the system: {start_with_system})"
            );
            Box::pin(async { Ok(()) })
        }
    }

    fn app_crashes(&self) -> Vec<acequia_ipc::diagnostics::CrashReport> {
        acequia_ipc::diagnostics::crash::read(&crate::app::App::crash_dir())
    }

    fn app_logs(&self) -> Vec<String> {
        crate::app_log::app_log().tail(crate::app_log::CAPACITY)
    }

    fn export_text(&self, name: &str, text: String) -> PlatformFuture<Result<Exported, String>> {
        let share = self.share.clone();
        let clipboard = self.clipboard.clone();
        let name = name.to_owned();
        let fallback = text.clone();
        let work = offload("acequia-export", move || async move {
            if let Some(share) = share {
                let file =
                    ShareFile::bytes(name, text.clone().into_bytes()).with_mime_type("text/plain");
                match share.share(ShareRequest::files([file])).await {
                    Ok(ShareOutcome::Dismissed) => return Some(Ok(Exported::Dismissed)),
                    Ok(_) => return Some(Ok(Exported::Shared)),
                    // Linux has no share sheet: the clipboard takes it.
                    Err(e) => log::info!("share sheet cannot take the file: {e}"),
                }
            }
            let clipboard = clipboard?;
            Some(
                clipboard
                    .copy_text(CopyText::plain(text))
                    .await
                    .map(|()| Exported::Copied)
                    .map_err(|e| e.to_string()),
            )
        });
        Box::pin(async move {
            match work.await {
                Ok(Some(result)) => result,
                // No clipboard plugin: Freya's, on this thread.
                Ok(None) => Clipboard::set(fallback)
                    .map(|()| Exported::Copied)
                    .map_err(|e| format!("{e:?}")),
                Err(_) => Err(t!("app-system-didn-t-answer").to_owned()),
            }
        })
    }

    fn pick_text(&self, max: u64) -> PlatformFuture<Result<Option<PickedText>, PickProblem>> {
        let Some(client) = self.files.clone() else {
            return Box::pin(async { Err(PickProblem::Unavailable) });
        };
        let picked = offload("acequia-pick", move || pick_text(client, max));
        Box::pin(async move { picked.await.unwrap_or(Err(PickProblem::Unavailable)) })
    }

    fn foreground(&self) -> bool {
        *freya::prelude::Platform::get()
            .current_window()
            .is_app_focused
            .peek()
    }

    fn dismiss(&self) {
        let dismiss = self.dismiss.borrow().clone();
        if let Some(dismiss) = dismiss {
            dismiss();
        }
    }

    fn focus_lost(&self) {
        let lost = self.focus_lost.borrow().clone();
        if let Some(lost) = lost {
            lost();
        }
    }

    fn language_changed(&self, lang: Lang) {
        // The phone's tunnel runs in a process of its own and reads the
        // language of its notification from the state both share.
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if let Err(error) = acequia_tunnel::mobile::save_language(lang) {
            log::warn!("the tunnel's language was not saved: {error}");
        }
        let changed = self.language.borrow().clone();
        if let Some(changed) = changed {
            changed(lang);
        }
    }

    fn autostart(&self) -> Later<Option<bool>> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(client) = self.autostart.clone() {
            let status = offload("acequia-autostart", move || async move {
                client
                    .status()
                    .await
                    .inspect_err(|e| log::warn!("autostart unreadable: {e}"))
                    .ok()
                    .map(|state| state == istmo_autostart::AutostartState::Enabled)
            });
            return Box::pin(async move { status.await.ok().flatten() });
        }
        Box::pin(async { None })
    }

    fn background_controls(&self) -> bool {
        #[cfg(target_os = "android")]
        return self.vpn.is_some();
        #[cfg(not(target_os = "android"))]
        false
    }

    fn background(&self) -> Later<BackgroundState> {
        let notifications = self.notifications.clone();
        let opener = self.opener.clone();
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let vpn = self.vpn.clone();
        let state = offload("acequia-background", move || async move {
            let notifications = notification_permission(notifications, false).await;
            let vendor_autostart = match opener {
                Some(opener) => opener
                    .has_settings(istmo_opener::SettingsPage::VendorAutostart)
                    .await
                    .unwrap_or(false),
                None => false,
            };
            #[cfg(any(target_os = "android", target_os = "ios"))]
            let (battery, always_on) = match vpn {
                Some(vpn) => (
                    vpn.battery_optimization()
                        .await
                        .map_or(BatteryState::NotApplicable, battery_state),
                    vpn.always_on().await.ok().map(|state| state.enabled),
                ),
                None => (BatteryState::NotApplicable, None),
            };
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            let (battery, always_on) = (BatteryState::NotApplicable, None);
            BackgroundState {
                notifications,
                battery,
                always_on,
                vendor_autostart,
            }
        });
        Box::pin(async move { state.await.unwrap_or_default() })
    }

    fn request_notifications(&self) -> Later<NotificationAccess> {
        let client = self.notifications.clone();
        let access = offload("acequia-notification-permission", move || {
            notification_permission(client, true)
        });
        Box::pin(async move { access.await.unwrap_or_default() })
    }

    fn request_battery_exemption(&self) -> Later<BatteryState> {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        if let Some(vpn) = self.vpn.clone() {
            let battery = offload("acequia-battery", move || async move {
                vpn.request_battery_exemption()
                    .await
                    .inspect_err(|e| log::warn!("battery exemption not asked: {e}"))
                    .map_or(BatteryState::NotApplicable, battery_state)
            });
            return Box::pin(async move { battery.await.unwrap_or_default() });
        }
        Box::pin(async { BatteryState::NotApplicable })
    }

    fn open_settings(&self, page: SystemPage) {
        let Some(client) = self.opener.clone() else {
            return;
        };
        detach("acequia-open-settings", move || async move {
            if let Err(e) = client.open_settings(settings_page(page)).await {
                log::warn!("could not open the settings page {page:?}: {e}");
            }
        });
    }
}

/// The notification permission as the interface tells it apart.
const fn notification_access(state: istmo_notifications::PermissionState) -> NotificationAccess {
    use istmo_notifications::PermissionState;
    match state {
        PermissionState::Granted | PermissionState::Provisional | PermissionState::Ephemeral => {
            NotificationAccess::Granted
        }
        PermissionState::Denied => NotificationAccess::Denied,
        PermissionState::NotDetermined => NotificationAccess::NotDetermined,
        // Later states: nothing the interface can ask for.
        PermissionState::NotRequired | PermissionState::Unavailable | _ => {
            NotificationAccess::NotRequired
        }
    }
}

/// The battery state as the interface tells it apart.
#[cfg(any(target_os = "android", target_os = "ios"))]
const fn battery_state(battery: istmo_vpn::BatteryOptimization) -> BatteryState {
    use istmo_vpn::BatteryOptimization;
    match battery {
        BatteryOptimization::Unrestricted => BatteryState::Unrestricted,
        BatteryOptimization::Optimized => BatteryState::Optimized,
        BatteryOptimization::Restricted => BatteryState::Restricted,
        BatteryOptimization::NotApplicable => BatteryState::NotApplicable,
    }
}

const fn settings_page(page: SystemPage) -> istmo_opener::SettingsPage {
    use istmo_opener::SettingsPage;
    match page {
        SystemPage::App => SettingsPage::App,
        SystemPage::AppNotifications => SettingsPage::AppNotifications,
        SystemPage::Vpn => SettingsPage::Vpn,
        SystemPage::BatteryOptimization => SettingsPage::BatteryOptimization,
        SystemPage::VendorAutostart => SettingsPage::VendorAutostart,
    }
}

/// The notification permission now, asking first when `ask` and it was
/// never asked.
async fn notification_permission(
    client: Option<Arc<NotificationsClient>>,
    ask: bool,
) -> NotificationAccess {
    let Some(client) = client else {
        return NotificationAccess::NotRequired;
    };
    let status = if ask {
        client
            .ensure_permission(istmo_notifications::PermissionRequest::default())
            .await
            .map_err(|e| e.to_string())
    } else {
        client.permission().await.map_err(|e| e.to_string())
    };
    match status {
        Ok(status) => notification_access(status.state),
        Err(e) => {
            log::warn!("notification permission unreadable: {e}");
            NotificationAccess::NotRequired
        }
    }
}

/// Plain copy through Freya's clipboard, when istmo's is missing.
fn freya_copy(text: &str) {
    if let Err(e) = Clipboard::set(text.to_owned()) {
        log::warn!("clipboard unavailable: {e:?}");
    }
}
