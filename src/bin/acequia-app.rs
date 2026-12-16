//! `acequia-app`: the app without the command line, for Windows.
//!
//! Windows ties the console to the executable: a console program (the
//! `acequia` command line) opens a console window when started from the
//! Start menu or a link, and a Windows-subsystem program has no standard
//! output for commands. The installer therefore ships both, and this one
//! is what shortcuts and the `acequia://` URL protocol start. Elsewhere it
//! builds too but is not shipped: `acequia` does both.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
)))]
fn main() -> std::process::ExitCode {
    acequia::desktop::main()
}

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
))]
#[allow(
    clippy::missing_const_for_fn,
    reason = "fires only for the test harness build; `main` cannot be `const`"
)]
fn main() {}
