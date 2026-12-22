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

## Freya: a public way to wake the window from other threads

**Works around:** results of worker threads not resuming on Android
(`src/backend/offload.rs`, `mobile::install_ui_wake`).

A Freya task woken from another thread goes through three hand-offs: its
`TaskWaker` sends `Message::PollTask` on the runner's channel
(`freya-core` `lifecycle/task.rs`), that channel's receiver wakes the
window's `TreeHandle`, which sends `NativeWindowEventAction::PollRunner`
through the `EventLoopProxy` (`freya-winit` `window.rs`), and winit wakes
the Android looper (`ALooper_wake`). Every step is thread-safe as written,
yet on a device results sent from other threads (a timer thread, the
tunnel's tokio runtime) were seen not to resume until the next input.
Two facts of the Android stack make the path fragile:

- winit 0.30 drops looper wake-ups while the activity is paused
  (`running == false` in `poll_events_with_timeout`), so anything that
  completes while another activity is in front (the VPN consent dialog)
  waits for the next main event;
- `GameActivity`'s `onPause`/`onResume` block the Java main thread until
  the native thread acknowledges them (`android_app_set_activity_state`,
  2 s timeout), so the app must never block the native thread on work that
  needs the Java side (the consent dialog).

acequia now runs that work on worker threads and, besides the normal wake,
sends `PollRunner` itself through a clone of the `EventLoopProxy` it builds
for Android. That needs `freya-winit` as a direct dependency because
`NativeWindowEvent`/`NativeWindowEventAction` are not re-exported by
`freya`.

Change: expose a `Send + Sync` handle that asks a window (or every window)
to poll its runner, e.g. `Platform::waker() -> Arc<dyn Fn() + Send + Sync>`
or a public `RunnerWaker` built from the proxy, and document that results
of other threads should use it. Once it exists, acequia drops the
`freya-winit` dependency and builds its `UiWake` from it.

## Freya: accessibility of inputs, names and the Android adapter

**Blocks:** nothing; each item is worked around in acequia's kit
(`src/ui/kit/a11y.rs`, `controls.rs`).

- `Input` (freya-components 0.5) sets its node's label to its value or
  placeholder and takes no `a11y_*` builder, so a field cannot be
  `labelled_by` its visible label. acequia names the group around the
  field instead. Change: let `Input` take a label (or forward
  `a11y_builder`), keeping the value as the node's value.
- `AccessibilityTree::create_node` overwrites a node's label with the text
  of its first child that has one, even when the element set `a11y_alt`
  (a tab with a pending count, a row named "label, value"). acequia wraps
  such texts in a plain `rect`. Change: keep an explicit label and expose
  the child text as the description.
- freya-winit's `accessibility` feature takes `accesskit_winit` with its
  default features, which do not include `accesskit_android`, so Android
  apps get no accessibility tree. acequia enables the feature itself
  (`accesskit_winit` as an Android dependency). Change: enable it in
  freya-winit for Android.
- Focus traps for modal layers: Freya moves the focus with Tab over the
  whole tree. acequia keeps it inside dialogs and sheets with a scope of
  its own (`FocusScope`). Change: a focus group that Tab cycles within.

