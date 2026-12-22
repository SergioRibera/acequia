//! Outline icon set exported from the Penpot file (Lucide geometry with an
//! absolute two-pixel stroke).

use freya::prelude::*;

macro_rules! icons {
    ($($variant:ident => $file:literal @ $master:literal),* $(,)?) => {
        /// Every icon the design uses.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
        pub enum IconName {
            $($variant),*
        }

        impl IconName {
            /// SVG source with `currentColor` strokes on a 24 unit grid.
            #[must_use]
            pub const fn svg(self) -> &'static [u8] {
                match self {
                    $(Self::$variant => include_bytes!(concat!("../../assets/icons/", $file, ".svg"))),*
                }
            }

            /// Size of the board instance the geometry was exported from.
            #[must_use]
            pub const fn master(self) -> f32 {
                match self {
                    $(Self::$variant => $master),*
                }
            }
        }
    };
}

icons! {
    Activity => "activity" @ 18.,
    Alert => "alert" @ 22.,
    Ban => "ban" @ 12.,
    Battery => "battery" @ 24.,
    Bell => "bell" @ 18.,
    Building => "building" @ 16.,
    Check => "check" @ 14.,
    ChevronDown => "chevron-down" @ 16.,
    ChevronLeft => "chevron-left" @ 18.,
    ChevronRight => "chevron-right" @ 16.,
    ChevronUp => "chevron-up" @ 24.,
    CircleCheck => "circle-check" @ 24.,
    Clock => "clock" @ 14.,
    Copy => "copy" @ 16.,
    Disk => "disk" @ 16.,
    Download => "download" @ 18.,
    Exit => "exit" @ 18.,
    Eye => "eye" @ 16.,
    Filter => "filter" @ 20.,
    Globe => "globe" @ 12.,
    Home => "home" @ 18.,
    Info => "info" @ 16.,
    Key => "key" @ 18.,
    Laptop => "laptop" @ 18.,
    Link => "link" @ 16.,
    Loader => "loader" @ 16.,
    Lock => "lock" @ 16.,
    Login => "login" @ 24.,
    Logout => "logout" @ 18.,
    Minus => "minus" @ 14.,
    More => "more" @ 18.,
    Network => "network" @ 20.,
    Paste => "paste" @ 16.,
    Pencil => "pencil" @ 24.,
    Phone => "phone" @ 18.,
    Plug => "plug" @ 24.,
    Plus => "plus" @ 18.,
    Power => "power" @ 22.,
    Refresh => "refresh" @ 16.,
    Route => "route" @ 18.,
    Rules => "rules" @ 18.,
    Scan => "scan" @ 16.,
    Search => "search" @ 16.,
    Send => "send" @ 16.,
    Server => "server" @ 18.,
    Share => "share" @ 18.,
    Shield => "shield" @ 14.,
    ShieldAlert => "shield-alert" @ 16.,
    ShieldCheck => "shield-check" @ 14.,
    Sliders => "sliders" @ 20.,
    Ticket => "ticket" @ 16.,
    Trash => "trash" @ 18.,
    User => "user" @ 16.,
    Users => "users" @ 18.,
    Webhook => "webhook" @ 24.,
    X => "x" @ 16.,
}

/// An icon drawn at `size` pixels with a two-pixel stroke, like the boards.
#[derive(PartialEq, Clone, Copy, Debug)]
pub struct Icon {
    name: IconName,
    size: f32,
    color: Color,
    stroke: f32,
}

impl Icon {
    #[must_use]
    pub const fn new(name: IconName, size: f32, color: Color) -> Self {
        Self {
            name,
            size,
            color,
            stroke: 2.,
        }
    }

    /// Stroke width in pixels at the rendered size.
    #[must_use]
    pub const fn stroke(mut self, stroke: f32) -> Self {
        self.stroke = stroke;
        self
    }
}

impl Component for Icon {
    fn render(&self) -> impl IntoElement {
        // Icons are drawing: what they mean is the label of the control or
        // row around them, so assistive technology skips them.
        rect().a11y_builder(crate::ui::kit::hidden).child(
            SvgViewer::new(self.name.svg())
                .width(Size::px(self.size))
                .height(Size::px(self.size))
                .color(self.color)
                .stroke_width(self.stroke * self.name.master() / self.size),
        )
    }
}
