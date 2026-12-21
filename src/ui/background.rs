//! Running in the background on a phone (design/android-background.md):
//! what the OS allows the app, as the platform reports it, and the system
//! pages that change it.

use acequia_i18n::t;
use std::future::Future;
use std::pin::Pin;

/// Whether the OS shows the app's notifications.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum NotificationAccess {
    /// Allowed.
    Granted,
    /// Refused; only the system settings change it now.
    Denied,
    /// Never asked (Android 13+).
    NotDetermined,
    /// Nothing to ask for (Android before 13, desktop).
    #[default]
    NotRequired,
}

impl NotificationAccess {
    /// Whether notifications reach the person.
    #[must_use]
    pub const fn allowed(self) -> bool {
        matches!(self, Self::Granted | Self::NotRequired)
    }
}

/// What the battery settings let the app do in the background.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum BatteryState {
    /// Exempt from battery optimization.
    Unrestricted,
    /// Optimized, the default: the OS may stop the app soon after it
    /// leaves the screen.
    Optimized,
    /// Background use restricted: only the app's battery page lifts it.
    Restricted,
    /// The platform has no such setting.
    #[default]
    NotApplicable,
}

impl BatteryState {
    /// Whether the OS may stop the tunnel in the background.
    #[must_use]
    pub const fn limits(self) -> bool {
        matches!(self, Self::Optimized | Self::Restricted)
    }

    /// The value word the boards show ("Sin restricciones").
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Unrestricted | Self::NotApplicable => t!("app-unrestricted"),
            Self::Optimized => t!("app-optimized"),
            Self::Restricted => t!("app-restricted"),
        }
    }
}

/// A system settings page the app can open.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SystemPage {
    /// The app's own page (battery, permissions, notifications).
    App,
    /// The app's notification settings.
    AppNotifications,
    /// The system VPN settings (always-on).
    Vpn,
    /// The battery optimization list.
    BatteryOptimization,
    /// The vendor's autostart page (Xiaomi, Redmi, POCO).
    VendorAutostart,
}

/// What the OS allows the app now.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct BackgroundState {
    /// Notifications.
    pub notifications: NotificationAccess,
    /// Battery.
    pub battery: BatteryState,
    /// Android's always-on VPN for this app, when the running tunnel can
    /// tell (Android 10+).
    pub always_on: Option<bool>,
    /// The phone has a vendor autostart page (Xiaomi, Redmi, POCO).
    pub vendor_autostart: bool,
}

impl BackgroundState {
    /// Whether the OS may stop the tunnel in the background: the battery
    /// is optimized or restricted, or a Xiaomi autostart permission was
    /// never confirmed.
    #[must_use]
    pub const fn restricted(&self, autostart_confirmed: bool) -> bool {
        self.battery.limits() || (self.vendor_autostart && !autostart_confirmed)
    }
}

/// A platform answer that arrives later.
pub type Later<T> = Pin<Box<dyn Future<Output = T>>>;
