//! Colours, type scale and form-factor metrics.
//!
//! Every colour comes from the semantic roles of `design/palette/tokens.json`
//! (light and dark). Components never hold literal colours: they read the
//! active [`Palette`] through [`use_palette`].

use freya::prelude::*;

/// Builds a colour from a `0xRRGGBB` literal.
const fn hex(value: u32) -> Color {
    Color::from_rgb(
        ((value >> 16) & 0xFF) as u8,
        ((value >> 8) & 0xFF) as u8,
        (value & 0xFF) as u8,
    )
}

/// Semantic colour roles of one theme.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Palette {
    pub dark: bool,
    pub ground: Color,
    pub surface: Color,
    pub raised: Color,
    pub sunken: Color,
    pub border: Color,
    pub border_strong: Color,
    pub ink: Color,
    pub ink_muted: Color,
    pub ink_subtle: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub on_accent: Color,
    pub accent_subtle: Color,
    pub accent_ink: Color,
    pub focus: Color,
    pub selection: Color,
    /// Removable chip under the pointer and pressed (green 200 and 300).
    pub chip_hover: Color,
    pub chip_pressed: Color,
    pub status_connected: Color,
    pub status_connecting: Color,
    pub status_disconnected: Color,
    pub status_relay: Color,
    pub status_blocked: Color,
    pub success: Color,
    pub warning: Color,
    pub danger: Color,
    pub on_danger: Color,
    pub info: Color,
    pub success_subtle: Color,
    pub warning_subtle: Color,
    pub danger_subtle: Color,
    pub info_subtle: Color,
    /// Fill of the floating snackbar (inverse surface).
    pub toast: Color,
    /// Text on the snackbar.
    pub toast_ink: Color,
    /// Action and success icon on the snackbar: the dark-theme accent.
    pub toast_accent: Color,
    /// Error icon on the snackbar: the dark-theme danger.
    pub toast_danger: Color,
    /// Shadow tint of popovers, dialogs and snackbars.
    pub shadow: Color,
    /// Scrim behind dialogs and sheets.
    pub scrim: Color,
    /// Fill and letter of a saved network's initial tile, by hue: green,
    /// blue, ambar, arcilla and teal (`NetworkHue`).
    pub tiles: [(Color, Color); 5],
}

#[expect(
    clippy::unreadable_literal,
    reason = "colours read as the #RRGGBB codes of tokens.json"
)]
impl Palette {
    pub const LIGHT: Self = Self {
        dark: false,
        ground: hex(0xF4F7F6),
        surface: hex(0xFFFFFF),
        raised: hex(0xFFFFFF),
        sunken: hex(0xEAEEEC),
        border: hex(0xD5DBD8),
        border_strong: hex(0x7E8985),
        ink: hex(0x0F1F1B),
        ink_muted: hex(0x4E5854),
        ink_subtle: hex(0x5E6965),
        accent: hex(0x0B5D4B),
        accent_hover: hex(0x074B3C),
        on_accent: hex(0xFFFFFF),
        accent_subtle: hex(0xDDEFE9),
        accent_ink: hex(0x074B3C),
        focus: hex(0x007D6F),
        selection: hex(0xDDEFE9),
        chip_hover: hex(0xB5E6D5),
        chip_pressed: hex(0x84CFB8),
        status_connected: hex(0x007D6F),
        status_connecting: hex(0xB77614),
        status_disconnected: hex(0x7E8985),
        status_relay: hex(0x376DAF),
        status_blocked: hex(0xBA3728),
        success: hex(0x076358),
        warning: hex(0x774A02),
        danger: hex(0xBA3728),
        on_danger: hex(0xFFFFFF),
        info: hex(0x255691),
        success_subtle: hex(0xE7FCF7),
        warning_subtle: hex(0xFFF5EA),
        danger_subtle: hex(0xFFF4F2),
        info_subtle: hex(0xF2F7FF),
        toast: hex(0x0F1F1B),
        toast_ink: hex(0xF4F7F6),
        toast_accent: hex(0x2DD4BF),
        toast_danger: hex(0xF37765),
        shadow: hex(0x0F1F1B),
        scrim: Color::from_argb(0x66, 0x0F, 0x1F, 0x1B),
        tiles: [
            (hex(0xDDEFE9), hex(0x074B3C)),
            (hex(0xE1EEFF), hex(0x174071)),
            (hex(0xFEE9D2), hex(0x5A3701)),
            (hex(0xFFE7E2), hex(0x77130A)),
            (hex(0xD2F6EE), hex(0x034B42)),
        ],
    };

    pub const DARK: Self = Self {
        dark: true,
        ground: hex(0x0F1F1B),
        surface: hex(0x18201D),
        raised: hex(0x232B28),
        sunken: hex(0x0B110F),
        border: hex(0x2E3835),
        border_strong: hex(0x6A7873),
        ink: hex(0xF4F7F6),
        ink_muted: hex(0xB7C0BD),
        ink_subtle: hex(0x9FABA7),
        accent: hex(0x2DD4BF),
        accent_hover: hex(0xAAE8DB),
        on_accent: hex(0x0F1F1B),
        accent_subtle: hex(0x0B362B),
        accent_ink: hex(0xAAE8DB),
        focus: hex(0x2DD4BF),
        selection: hex(0x0A4235),
        chip_hover: hex(0x0A4235),
        chip_pressed: hex(0x074B3C),
        status_connected: hex(0x2DD4BF),
        status_connecting: hex(0xD8902D),
        status_disconnected: hex(0x7E8985),
        status_relay: hex(0x71A4E5),
        status_blocked: hex(0xF37765),
        success: hex(0xAAE8DB),
        warning: hex(0xECB16A),
        danger: hex(0xF37765),
        on_danger: hex(0x0F1F1B),
        info: hex(0x97C1F7),
        success_subtle: hex(0x08302A),
        warning_subtle: hex(0x382409),
        danger_subtle: hex(0x421C16),
        info_subtle: hex(0x192A3F),
        toast: hex(0x232B28),
        toast_ink: hex(0xF4F7F6),
        toast_accent: hex(0x2DD4BF),
        toast_danger: hex(0xF37765),
        shadow: hex(0x000000),
        scrim: Color::from_argb(0x99, 0x00, 0x00, 0x00),
        tiles: [
            (hex(0x0B362B), hex(0xAAE8DB)),
            (hex(0x192A3F), hex(0xC0DCFF)),
            (hex(0x3B2302), hex(0xFAD1A3)),
            (hex(0x421C16), hex(0xFECBC2)),
            (hex(0x03302A), hex(0xAAE8DB)),
        ],
    };

    /// Shadow used by popovers, dialogs and the snackbar.
    #[must_use]
    pub fn elevation(&self, y: f32, blur: f32, alpha: f32) -> Shadow {
        Shadow::new()
            .y(y)
            .blur(blur)
            .color(self.shadow.with_af32(alpha))
    }

    /// Keyboard focus ring: 2 px of `focus` outside a 2 px gap of the
    /// surface ([`focus_gap`](Self::focus_gap), drawn after it), so the
    /// ring keeps 3:1 against the control it surrounds (an accent button
    /// is the focus colour in dark) as well as against the background.
    #[must_use]
    pub fn focus_ring(&self) -> Shadow {
        Shadow::new().spread(4.).color(self.focus)
    }

    /// The gap between a control and its [`focus_ring`](Self::focus_ring).
    #[must_use]
    pub fn focus_gap(&self) -> Shadow {
        Shadow::new().spread(2.).color(self.surface)
    }
}

/// What the OS says about how the interface should look: its dark mode
/// and its text size (istmo's theme preference).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct SystemTheme {
    pub dark: bool,
    /// The system's text scale: `1.0` by default, Android's font scale,
    /// GNOME's text scaling or Windows' text size otherwise.
    pub text_scale: f32,
}

impl Default for SystemTheme {
    fn default() -> Self {
        Self {
            dark: false,
            text_scale: 1.,
        }
    }
}

/// Theme the person picked in Ajustes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    /// Resolves the palette, with `system_dark` coming from the OS.
    #[must_use]
    pub const fn palette(self, system_dark: bool) -> Palette {
        if matches!(self, Self::Dark) || (matches!(self, Self::System) && system_dark) {
            Palette::DARK
        } else {
            Palette::LIGHT
        }
    }
}

/// Where the UI runs: the desktop tray popover or a phone screen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FormFactor {
    /// 360 by 600 popover anchored to the tray icon.
    Tray,
    /// Full screen on a phone (390 by 844 in the boards).
    Phone,
}

impl FormFactor {
    /// Minimum hit area of interactive elements.
    #[must_use]
    pub const fn target(self) -> f32 {
        match self {
            Self::Tray => 32.,
            Self::Phone => 48.,
        }
    }

    /// Width of a screen's content between its side margins.
    #[must_use]
    pub const fn content(self) -> f32 {
        match self {
            Self::Tray => 328.,
            Self::Phone => 358.,
        }
    }

    /// Body text size.
    #[must_use]
    pub const fn body(self) -> f32 {
        match self {
            Self::Tray => 14.,
            Self::Phone => 15.,
        }
    }

    #[must_use]
    pub const fn is_phone(self) -> bool {
        matches!(self, Self::Phone)
    }
}

/// Safe-area insets on phones, in logical pixels: what covers the window
/// at the top (status bar, cutout) and the bottom (navigation bar or
/// gesture handle, home indicator), and the on-screen keyboard.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct Insets {
    pub top: f32,
    pub bottom: f32,
    /// Height of the keyboard above the window's bottom edge (0 when
    /// hidden); it covers [`bottom`](Self::bottom) too.
    pub keyboard: f32,
}

impl Insets {
    /// What content must stay above at the bottom: the keyboard while it
    /// shows, the system bar otherwise.
    #[must_use]
    pub const fn bottom_clear(self) -> f32 {
        self.bottom.max(self.keyboard)
    }

    /// Whether the on-screen keyboard covers part of the window.
    #[must_use]
    pub fn keyboard_up(self) -> bool {
        self.keyboard > self.bottom
    }
}

/// Values every component reads: palette, form factor and insets.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Look {
    pub palette: Palette,
    pub form: FormFactor,
    pub insets: Insets,
    /// The system's text scale in effect (see `kit::scaled`).
    pub text_scale: f32,
}

impl Default for Look {
    fn default() -> Self {
        Self {
            palette: Palette::LIGHT,
            form: FormFactor::Tray,
            insets: Insets::default(),
            text_scale: 1.,
        }
    }
}

/// The reactive look provided at the root.
#[must_use]
pub fn use_look() -> Look {
    let look = use_consume::<State<Look>>();
    *look.read()
}

/// The active palette.
#[must_use]
pub fn use_palette() -> Palette {
    use_look().palette
}

/// Typeface bundled with the app.
pub const FONT_FAMILY: &str = "Inter";

/// Monospaced face for keys, fingerprints, codes, links and addresses
/// (the boards' `JetBrains` Mono, in the cut without ligatures so `&&` or
/// `==` in a link stay two characters).
pub const MONO_FAMILY: &str = "JetBrains Mono";

/// The four weights of Inter Display, the cut the Penpot file renders,
/// and the monospaced face.
pub const FONTS: [(&str, &[u8]); 5] = [
    (
        MONO_FAMILY,
        include_bytes!("../../assets/fonts/JetBrainsMonoNL-Regular.ttf"),
    ),
    (
        "Inter",
        include_bytes!("../../assets/fonts/InterDisplay-Regular.ttf"),
    ),
    (
        "Inter",
        include_bytes!("../../assets/fonts/InterDisplay-Medium.ttf"),
    ),
    (
        "Inter",
        include_bytes!("../../assets/fonts/InterDisplay-SemiBold.ttf"),
    ),
    (
        "Inter",
        include_bytes!("../../assets/fonts/InterDisplay-Bold.ttf"),
    ),
];

#[cfg(test)]
mod contrast;
