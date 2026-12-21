//! Shared state of the interface and the async loading helper.

use std::collections::VecDeque;
use std::future::Future;

use freya::prelude::*;

use crate::backend::{
    BackendError, BackendHandle, NetworkId, Networks, Peer, Pending, Status, SwitchConfirm,
    SwitchProgress,
};
use crate::ui::kit::{Action, Snack};
use crate::ui::nav::{Nav, Route, Tab};
use crate::ui::screens::rules::Draft;
use crate::ui::theme::ThemeMode;

mod local;

pub use local::{LocalSettings, Saved, SettingsFile};

/// Snackbar queue: one visible, at most three waiting (design 6).
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Snacks {
    pub visible: Option<(u64, Snack)>,
    queue: VecDeque<Snack>,
    next: u64,
}

impl Snacks {
    pub fn push(&mut self, snack: Snack) {
        let replaces = self
            .visible
            .as_ref()
            .is_some_and(|(_, v)| v.subject == snack.subject);
        if self.visible.is_none() || replaces {
            self.next += 1;
            self.visible = Some((self.next, snack));
        } else {
            self.queue.retain(|q| q.subject != snack.subject);
            self.queue.push_back(snack);
            while self.queue.len() > 3 {
                self.queue.pop_front();
            }
        }
    }

    /// Hides the visible snack `id` and shows the next one.
    pub fn dismiss(&mut self, id: u64) {
        if self.visible.as_ref().is_some_and(|(v, _)| *v == id) {
            self.visible = self.queue.pop_front().map(|s| {
                self.next += 1;
                (self.next, s)
            });
        }
    }

    /// Hides whatever snack talks about `subject` (a finished "Creando").
    pub fn dismiss_subject(&mut self, subject: &str) {
        self.queue.retain(|q| q.subject != subject);
        if let Some(id) = self
            .visible
            .as_ref()
            .filter(|(_, v)| v.subject == subject)
            .map(|(id, _)| *id)
        {
            self.dismiss(id);
        }
    }
}

/// Everything shared between screens.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Store {
    pub status: State<Option<Status>>,
    pub peers: State<Option<Vec<Peer>>>,
    pub nav: State<Nav>,
    pub snacks: State<Snacks>,
    pub draft: State<Draft>,
    pub theme: State<ThemeMode>,
    pub settings: State<LocalSettings>,
    /// Bumped when an admin change lands, so lists reload.
    pub revision: State<u64>,
    /// Bumped whenever the service reports something new and on every
    /// refresh tick, so what screens show of the device follows it
    /// ([`use_live_load`]).
    pub live: State<u64>,
    /// The connection the person just asked for, shown until the service
    /// answered: `Some(true)` connecting, `Some(false)` disconnecting.
    pub asked_up: State<Option<bool>>,
    /// The invite-link flow over everything else; empty when closed.
    pub join: State<Vec<crate::ui::screens::join::JoinStep>>,
    /// The invitation being written (A06 and its pickers).
    pub invite: State<crate::ui::screens::invites::InviteDraft>,
    /// Saved networks (page 09), as the backend listed them last.
    pub networks: State<Option<Networks>>,
    /// The switch under way.
    pub switch: State<Option<SwitchProgress>>,
    /// The switcher panel (N02) is open.
    pub switcher: State<bool>,
    /// N05: a switch that waits for the person to confirm it.
    pub confirm_switch: State<Option<(NetworkId, SwitchConfirm)>>,
    /// N20: the invite link (and the network it names) that waits until a
    /// network is removed. Kept in memory only.
    pub held_invite: State<Option<(String, String)>>,
    /// What the OS allows the app in the background (phones), re-read
    /// whenever the app comes to the front.
    pub background: State<Option<crate::ui::background::BackgroundState>>,
    /// The background permission flow (AP01 to AP06) over the tabs;
    /// empty when closed.
    pub background_flow: State<crate::ui::screens::background::Flow>,
    /// The token or webhook being written (K03, W03) and their pickers.
    pub integrations: crate::ui::screens::integrations::Drafts,
}

impl Store {
    pub fn snack(&self, snack: Snack) {
        let mut snacks = self.snacks;
        snacks.write().push(snack);
    }

    pub fn go(&self, route: Route) {
        let mut nav = self.nav;
        nav.write().push(route);
    }

    pub fn back(&self) {
        let mut nav = self.nav;
        nav.write().back();
    }

    pub fn open(&self, tab: Tab, route: Route) {
        let mut nav = self.nav;
        nav.write().open(tab, route);
    }

    pub fn bump(&self) {
        let mut revision = self.revision;
        *revision.write() += 1;
    }

    /// Back action for headers.
    #[must_use]
    pub fn back_action(&self) -> Action {
        let store = *self;
        Action::new(move || store.back())
    }
}

#[must_use]
pub fn use_store() -> Store {
    use_consume::<Store>()
}

#[must_use]
pub fn use_backend() -> BackendHandle {
    use_consume::<BackendHandle>()
}

/// State of an async fetch.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Load<T> {
    Loading,
    Ready(T),
    Failed(BackendError),
}

impl<T> Load<T> {
    pub const fn ready(&self) -> Option<&T> {
        match self {
            Self::Ready(v) => Some(v),
            _ => None,
        }
    }
}

/// A fetch tied to a component: loads on mount and on `reload`, and again
/// when the store revision changes.
#[derive(PartialEq, Eq)]
pub struct Loader<T: 'static> {
    pub state: State<Load<T>>,
    trigger: State<u64>,
}

impl<T: 'static> Clone for Loader<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: 'static> Copy for Loader<T> {}

impl<T: 'static> Loader<T> {
    pub fn reload(&self) {
        let mut trigger = self.trigger;
        *trigger.write() += 1;
    }
}

/// Loads `fetch` and keeps the result in component state.
pub fn use_load<T: Clone + PartialEq + 'static>(
    fetch: impl Fn(&BackendHandle) -> Pending<T> + 'static,
) -> Loader<T> {
    let backend = use_backend();
    let store = use_store();
    let mut state = use_state(|| Load::<T>::Loading);
    let trigger = use_state(|| 0_u64);
    use_side_effect(move || {
        let _ = (*trigger.read(), *store.revision.read());
        let future = fetch(&backend);
        spawn(async move {
            let result = future.await;
            state.set(match result {
                Ok(v) => Load::Ready(v),
                Err(e) => Load::Failed(e),
            });
        });
    });
    Loader { state, trigger }
}

/// Least time between two refreshes of a [`use_live_load`].
const LIVE_SPACING: std::time::Duration = std::time::Duration::from_secs(3);

/// Like [`use_load`], and loads again when the service reports something
/// new or the refresh tick comes ([`Store::live`]), at most every few
/// seconds; a result never goes back to loading, so nothing flickers.
pub fn use_live_load<T: Clone + PartialEq + 'static>(
    fetch: impl Fn(&BackendHandle) -> Pending<T> + 'static,
) -> Loader<T> {
    let backend = use_backend();
    let store = use_store();
    let mut state = use_state(|| Load::<T>::Loading);
    let trigger = use_state(|| 0_u64);
    let mut last = use_state(|| None::<(std::time::Instant, u64, u64)>);
    use_side_effect(move || {
        let asked = (*trigger.read(), *store.revision.read());
        let _ = *store.live.read();
        let now = std::time::Instant::now();
        // A reload or an admin change loads at once; the service's own
        // news at most every `LIVE_SPACING`.
        let previous = *last.peek();
        let recent = previous.is_some_and(|(at, was_trigger, was_revision)| {
            (was_trigger, was_revision) == asked && now.duration_since(at) < LIVE_SPACING
        });
        if recent {
            return;
        }
        last.set(Some((now, asked.0, asked.1)));
        let future = fetch(&backend);
        spawn(async move {
            let result = future.await;
            let next = match result {
                Ok(v) => Load::Ready(v),
                // A refresh that fails keeps what was shown.
                Err(e) if state.peek().ready().is_none() => Load::Failed(e),
                Err(_) => return,
            };
            state.set_if_modified(next);
        });
    });
    Loader { state, trigger }
}

/// Runs an async change and reports the outcome; `busy` is set meanwhile.
pub fn run<T: 'static>(
    mut busy: State<bool>,
    future: Pending<T>,
    done: impl FnOnce(Result<T, BackendError>) + 'static,
) {
    busy.set(true);
    spawn(async move {
        let result = future.await;
        busy.set(false);
        done(result);
    });
}

/// Spawns a fire-and-forget future on the UI executor.
///
/// It belongs to the root, not to the component that spawned it: a task of a screen ends
/// when the screen goes, so work whose screen is replaced at once (a join,
/// a cancel) would otherwise never finish.
pub fn detach(future: impl Future<Output = ()> + 'static) {
    spawn_in_scope(future, ScopeId::ROOT);
}
