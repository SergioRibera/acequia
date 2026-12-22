//! What joining a network tells the organization's server, shown on phones
//! before the system asks for the VPN: apart from the privacy policy, in
//! the app, and accepted with a button of its own.

use acequia_i18n::t;
use freya::prelude::*;

use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{NavRow, hint, rows, section, text};
use crate::ui::shell::PlatformHandle;
use crate::ui::theme::Palette;

/// The privacy policy (`PRIVACY.md`), published with the source.
pub const PRIVACY_POLICY_URL: &str = "https://github.com/SergioRibera/acequia/blob/main/PRIVACY.md";

/// The system about to ask.
#[must_use]
pub const fn os() -> &'static str {
    if cfg!(target_os = "ios") {
        "iOS"
    } else {
        "Android"
    }
}

/// An icon, a claim and the sentence behind it.
#[must_use]
pub fn fact(icon: IconName, title: String, body: &str, p: Palette) -> Element {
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
}

/// What the server of `org` receives, and the policy that says the rest.
#[must_use]
pub fn received(org: &str, platform: PlatformHandle, p: Palette) -> Vec<Element> {
    vec![
        section(t!("disclosure-title", org = org), p).into_element(),
        rows(
            p,
            vec![
                fact(
                    IconName::Phone,
                    t!("disclosure-device").into(),
                    t!("disclosure-device-body"),
                    p,
                ),
                fact(
                    IconName::Globe,
                    t!("disclosure-addresses").into(),
                    t!("disclosure-addresses-body"),
                    p,
                ),
                fact(
                    IconName::Filter,
                    t!("disclosure-statistics").into(),
                    t!("disclosure-statistics-body"),
                    p,
                ),
                NavRow::new(IconName::Lock, t!("disclosure-policy"))
                    .on_press(move || platform.open(PRIVACY_POLICY_URL))
                    .into_element(),
            ],
        )
        .into_element(),
        hint(t!("disclosure-whose-server"), p).into_element(),
    ]
}
