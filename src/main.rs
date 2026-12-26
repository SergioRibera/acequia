//! The `acequia` executable.
//!
//! - Linux, macOS and other desktops: one binary for both. With a command
//!   or a flag (`acequia status`, `acequia --help`) it runs the command
//!   line (`cli`); without arguments, or with a link to open
//!   (`acequia acequia://join?…`), it opens the app (`gui`); with
//!   `--background`, as D-Bus starts it, without its window. A build
//!   without `gui` runs the command line only (no arguments prints the
//!   help); a build without `cli` only opens the app.
//! - Windows: a console program, so it is the command line whenever `cli`
//!   is enabled; the app is `acequia-app.exe` (`src/bin/acequia-app.rs`,
//!   Windows subsystem, no console window).
//! - Phones: an empty `main` so the same manifest builds the `cdylib`, the
//!   `staticlib` and this binary; the app starts from `mobile_main`.

#[cfg(all(
    not(any(feature = "gui", feature = "cli")),
    not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
    ))
))]
compile_error!("the `acequia` binary needs the `gui` feature, the `cli` feature or both");

#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
)))]
fn main() -> std::process::ExitCode {
    #[cfg(all(feature = "gui", feature = "cli", not(windows)))]
    {
        let first = std::env::args_os().nth(1);
        if first.is_some_and(|first| {
            first != acequia::desktop::BACKGROUND && acequia::cli::is_command_line(&first)
        }) {
            acequia::cli::main()
        } else {
            acequia::desktop::main()
        }
    }
    #[cfg(all(feature = "cli", any(windows, not(feature = "gui"))))]
    {
        acequia::cli::main()
    }
    #[cfg(all(feature = "gui", not(feature = "cli")))]
    {
        acequia::desktop::main()
    }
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
