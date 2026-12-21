//! The acequia interface: one component tree for the tray popover and the
//! phone screen.

// Components hold elements, states and callbacks that have no Debug.
#![expect(
    missing_debug_implementations,
    reason = "Freya components hold elements and callbacks without Debug"
)]

pub mod background;
pub mod icons;
pub mod kit;
pub mod language;
pub mod measure;
pub mod nav;
pub mod screens;
pub mod shell;
pub mod store;
pub mod theme;
