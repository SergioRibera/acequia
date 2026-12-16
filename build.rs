fn main() {
    // The app's native glue; a command-line-only build has none and must
    // not rewrite the Android and Xcode projects without the plugins.
    #[cfg(feature = "gui")]
    istmo_build::emit();
}
