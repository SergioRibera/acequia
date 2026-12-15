# Upstream changes

Changes acequia needs in projects it depends on but does not own. Gaps in
istmo are listed in [design.md](design.md) ("Gaps in the platform layer").

## Freya: no rfd on iOS

**Blocks:** building the app (`acequia`) for iOS (`aarch64-apple-ios`,
`aarch64-apple-ios-sim`); `just clippy-mobile` skips the app there.

`freya-winit` 0.5 declares

```toml
[target.'cfg(not(target_os = "android"))'.dependencies]
rfd = "0.17"
```

and rfd has no iOS backend, so the crate fails to compile for iOS. Freya uses
rfd once: in `launch` (`crates/freya-winit/src/lib.rs`), release builds catch
a panic of the event loop and show it in a native `rfd::MessageDialog` before
exiting.

Change: gate the dependency and the dialog on desktop only.

```toml
[target.'cfg(not(any(target_os = "android", target_os = "ios")))'.dependencies]
rfd = "0.17"
```

```rust
#[cfg(all(not(debug_assertions), not(any(target_os = "android", target_os = "ios"))))]
{ /* catch_unwind + rfd::MessageDialog, as today */ }

#[cfg(any(debug_assertions, target_os = "android", target_os = "ios"))]
launch_inner(launch_config);
```

Alternative: an optional `panic-dialog` feature (on by default) owning the
rfd dependency, so mobile apps and apps with their own panic reporting turn
it off. Either way nothing changes on desktop.

Once released, acequia bumps Freya and `just clippy-mobile` checks the app
for the iOS targets again.
