//! Platform services of the interface, all through istmo plugins:
//! notifications, opener, share sheet and (desktop) autostart.
//!
//! The clipboard is the one service istmo does not cover yet; it goes
//! through Freya's own clipboard, which is the UI toolkit's and not a
//! per-OS shim. Neither can mark an entry as sensitive (Android 13
//! `EXTRA_IS_SENSITIVE`, a local-only iOS pasteboard item with expiry), so
//! copied invite links are plain clipboard text until istmo offers it.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use freya::prelude::{Clipboard, spawn};
use istmo::Runtime;
use istmo_notifications::{Action as NotificationAction, Notification, NotificationsClient};
use istmo_opener::OpenerClient;
use istmo_share::{ShareClient, ShareRequest};

use crate::backend::Notice;
use crate::ui::shell::Platform;

/// The istmo-backed [`Platform`].
pub struct IstmoPlatform {
    notifications: Option<Rc<NotificationsClient>>,
    opener: Option<Rc<OpenerClient>>,
    share: Option<Rc<ShareClient>>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    autostart: Option<Rc<istmo_autostart::AutostartClient>>,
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
        Self {
            notifications: notifications.map(Rc::new),
            opener: opener.map(Rc::new),
            share: share.map(Rc::new),
            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            autostart: istmo_autostart::AutostartClient::from_runtime(runtime)
                .inspect_err(|e| log::warn!("autostart unavailable: {e}"))
                .ok()
                .map(Rc::new),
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
        spawn(async move {
            if let Err(e) = client.show_checked(n).await {
                log::warn!("notification not shown: {e}");
            }
        });
    }

    fn copy(&self, text: &str) {
        if let Err(e) = Clipboard::set(text.to_owned()) {
            log::warn!("clipboard unavailable: {e:?}");
        }
    }

    fn paste(&self) -> Option<String> {
        Clipboard::get()
            .inspect_err(|e| log::warn!("clipboard unavailable: {e:?}"))
            .ok()
    }

    fn open(&self, url: &str) {
        let Some(client) = self.opener.clone() else {
            return;
        };
        let url = url.to_owned();
        spawn(async move {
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
        spawn(async move {
            if let Err(e) = client.share(request).await {
                log::warn!("share sheet failed: {e}");
            }
        });
    }

    fn set_autostart(&self, on: bool) {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(client) = self.autostart.clone() {
            spawn(async move {
                let result = if on {
                    client
                        .enable(istmo_autostart::AutostartOptions::default())
                        .await
                        .map(|_| ())
                } else {
                    client.disable().await.map(|_| ())
                };
                if let Err(e) = result {
                    log::warn!("autostart not changed: {e}");
                }
            });
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        log::debug!("autostart is a desktop setting; asked for {on}");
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
