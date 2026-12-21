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

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use freya::prelude::Clipboard;
use istmo::Runtime;
use istmo_clipboard::{ClipboardClient, CopyText};
use istmo_notifications::{Action as NotificationAction, Notification, NotificationsClient};
use istmo_opener::OpenerClient;
use istmo_share::{ShareClient, ShareFile, ShareOutcome, ShareRequest};

use crate::backend::Notice;
use crate::backend::offload::{detach, offload};
use crate::ui::shell::{Exported, PasteFuture, Platform, PlatformFuture};

/// How long a copied secret stays on the clipboard: long enough to paste
/// it into a message, short enough that it does not linger. The clear
/// leaves anything copied since alone.
pub const SECRET_CLEAR_AFTER: Duration = Duration::from_secs(120);

/// The istmo-backed [`Platform`].
pub struct IstmoPlatform {
    notifications: Option<Arc<NotificationsClient>>,
    opener: Option<Arc<OpenerClient>>,
    share: Option<Arc<ShareClient>>,
    clipboard: Option<Arc<ClipboardClient>>,
    #[cfg(any(target_os = "android", target_os = "ios"))]
    device_info: Option<istmo::plugins::DeviceInfoClient>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    autostart: Option<Arc<istmo_autostart::AutostartClient>>,
    dismiss: RefCell<Option<Rc<dyn Fn()>>>,
}

impl std::fmt::Debug for IstmoPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IstmoPlatform").finish_non_exhaustive()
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
            #[cfg(any(target_os = "android", target_os = "ios"))]
            device_info: istmo::plugins::DeviceInfoClient::from_runtime(runtime)
                .inspect_err(|e| log::warn!("device info unavailable: {e}"))
                .ok(),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            autostart: istmo_autostart::AutostartClient::from_runtime(runtime)
                .inspect_err(|e| log::warn!("autostart unavailable: {e}"))
                .ok()
                .map(Arc::new),
            dismiss: RefCell::new(None),
        }
    }

    /// What hides the tray popover (desktop only).
    pub fn on_dismiss(&self, dismiss: impl Fn() + 'static) {
        self.dismiss.replace(Some(Rc::new(dismiss)));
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
                return Box::pin(async { Err("no disponible en este sistema".to_owned()) });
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
                    .unwrap_or_else(|_| Err("el sistema no respondió".to_owned()))
            })
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            log::debug!("autostart is a desktop setting; asked for {on}");
            Box::pin(async { Err("solo en escritorio".to_owned()) })
        }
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
                Err(_) => Err("el sistema no respondió".to_owned()),
            }
        })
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
}

/// Plain copy through Freya's clipboard, when istmo's is missing.
fn freya_copy(text: &str) {
    if let Err(e) = Clipboard::set(text.to_owned()) {
        log::warn!("clipboard unavailable: {e:?}");
    }
}
