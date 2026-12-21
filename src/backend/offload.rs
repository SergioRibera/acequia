//! Work kept off the UI thread, and the way its results get back to it.
//!
//! Freya polls its tasks on the thread that runs the window: on Android the
//! activity's native thread, which must also answer the activity's
//! lifecycle (`GameActivity`'s `onPause`/`onResume` wait on it). Anything
//! that waits for the tunnel, the coordinator, the VPN consent or a
//! plugin's Java side therefore runs on a worker thread ([`offload`],
//! [`detach`]) and hands its result back through a channel.
//!
//! A value sent from another thread wakes the Freya task awaiting it, and
//! that wake reaches the window's event loop as a user event. The shell may
//! also install a [`UiWake`] ([`set_ui_wake`]): every result and every
//! [`UiSender`] message then also asks the event loop to poll its tasks
//! directly, so a result is picked up even when the task's own waker was
//! not registered with the loop.

use std::future::Future;
use std::sync::OnceLock;
use std::time::Duration;

use futures_channel::mpsc::{TrySendError, UnboundedReceiver, UnboundedSender, unbounded};
use futures_channel::oneshot;

/// Asks the UI's event loop to poll its tasks. Called from any thread.
pub type UiWake = Box<dyn Fn() + Send + Sync>;

static UI_WAKE: OnceLock<UiWake> = OnceLock::new();

/// Installs the shell's [`UiWake`] (once per process; later calls are
/// ignored).
pub fn set_ui_wake(wake: impl Fn() + Send + Sync + 'static) {
    if UI_WAKE.set(Box::new(wake)).is_err() {
        log::debug!("the UI wake was already installed");
    }
}

/// Asks the UI's event loop to poll its tasks, when the shell installed a
/// [`UiWake`].
pub fn wake_ui() {
    if let Some(wake) = UI_WAKE.get() {
        wake();
    }
}

/// The worker thread stopped before it produced a result (it could not
/// start, or its future panicked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the worker thread stopped")]
pub struct WorkerGone;

/// Runs the future `work` makes on a thread of its own.
///
/// The future is made and polled there, so it need not be `Send`; the
/// returned one resolves to its output on the awaiting executor. The work
/// starts at once, whether or not the returned future is polled.
pub fn offload<T, F>(
    name: &str,
    work: impl FnOnce() -> F + Send + 'static,
) -> impl Future<Output = Result<T, WorkerGone>> + Send + 'static
where
    T: Send + 'static,
    F: Future<Output = T>,
{
    let (done, result) = oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            // The receiver may be gone (the screen closed): nothing to hand.
            let _ = done.send(pollster::block_on(work()));
            wake_ui();
        });
    if let Err(error) = &spawned {
        log::error!("cannot start the {name} thread: {error}");
    }
    async move {
        if spawned.is_err() {
            return Err(WorkerGone);
        }
        result.await.map_err(|_| WorkerGone)
    }
}

/// Runs the future `work` makes on a thread of its own; nothing comes
/// back.
pub fn detach<F: Future<Output = ()>>(name: &str, work: impl FnOnce() -> F + Send + 'static) {
    let spawned = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || pollster::block_on(work()));
    if let Err(error) = spawned {
        log::error!("cannot start the {name} thread: {error}");
    }
}

/// Waits `duration` on a thread of its own and wakes the awaiting task
/// through a channel, so no timer reactor is involved.
pub async fn sleep(duration: Duration) {
    let _ = offload("acequia-sleep", move || async move {
        std::thread::sleep(duration);
    })
    .await;
}

/// The sending half of a channel whose receiver a UI task awaits: every
/// message also [`wake_ui`]s.
#[derive(Debug)]
pub struct UiSender<T>(UnboundedSender<T>);

impl<T> Clone for UiSender<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> UiSender<T> {
    /// Sends `value` and wakes the UI.
    ///
    /// # Errors
    ///
    /// When the receiver is gone.
    pub fn send(&self, value: T) -> Result<(), TrySendError<T>> {
        self.0.unbounded_send(value)?;
        wake_ui();
        Ok(())
    }

    /// Whether the receiver is gone.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

/// A channel from worker threads to a UI task.
#[must_use]
pub fn ui_channel<T>() -> (UiSender<T>, UnboundedReceiver<T>) {
    let (tx, rx) = unbounded();
    (UiSender(tx), rx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offloaded_work_runs_elsewhere_and_comes_back() {
        let caller = std::thread::current().id();
        let worker = pollster::block_on(offload("acequia-test", || async {
            std::thread::current().id()
        }))
        .unwrap();
        assert_ne!(worker, caller);
    }

    #[test]
    fn a_panicking_worker_is_reported() {
        let result = pollster::block_on(offload("acequia-test", || async {
            panic!("worker panics");
        }));
        assert_eq!(result, Err::<(), _>(WorkerGone));
    }

    #[test]
    fn sleep_waits() {
        let start = std::time::Instant::now();
        pollster::block_on(sleep(Duration::from_millis(30)));
        assert!(start.elapsed() >= Duration::from_millis(30));
    }

    #[test]
    fn ui_senders_deliver_in_order() {
        let (tx, mut rx) = ui_channel();
        std::thread::Builder::new()
            .name("acequia-test".into())
            .spawn(move || {
                for n in 0..3 {
                    tx.send(n).unwrap();
                }
            })
            .unwrap()
            .join()
            .unwrap();
        let got: Vec<i32> = (0..3).map(|_| rx.try_recv().unwrap()).collect();
        assert_eq!(got, [0, 1, 2]);
    }
}
