//! Shared state of the interface and the async loading helper.

use std::collections::VecDeque;
use std::future::Future;

use acequia_ipc::updates::UpdateStatus;
use freya::prelude::*;

use crate::backend::{
    BackendError, BackendHandle, NetworkId, Networks, Page, Peer, Pending, Status, SwitchConfirm,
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
    /// The network being switched to so its person signs in there again.
    pub sign_in_after: State<Option<NetworkId>>,
    /// N20: the invite link (and the network it names) that waits until a
    /// network is removed. Kept in memory only.
    pub held_invite: State<Option<(String, String)>>,
    /// What the OS allows the app in the background (phones), re-read
    /// whenever the app comes to the front.
    pub background: State<Option<crate::ui::background::BackgroundState>>,
    /// The background permission flow (AP01 to AP06) over the tabs;
    /// empty when closed.
    pub background_flow: State<crate::ui::screens::background::Flow>,
    /// Newer versions of acequia, as the service told last.
    pub updates: State<Option<UpdateStatus>>,
    /// A blocked name to ask an administrator for, from its notification.
    pub unblock: State<Option<String>>,
    /// The token or webhook being written (K03, W03) and their pickers.
    pub integrations: crate::ui::screens::integrations::Drafts,
    /// The DNS rule being written and what "¿Por qué se bloquea?" asks.
    pub dns: crate::ui::screens::dns_rules::Drafts,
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

/// How long a screen's body waits for its first loads before it is shown
/// anyway (the loads still in flight then show their own placeholders).
pub const FIRST_PAINT_GRACE: std::time::Duration = std::time::Duration::from_millis(400);

/// Gives the executor one turn.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.0 {
            return std::task::Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

/// A screen's first paint.
///
/// Its body stays invisible (laid out, not drawn) until the loads it
/// started while mounting have answered, so it appears whole in its final
/// place instead of growing as each part arrives.
#[derive(Clone, Copy)]
pub struct PageGate {
    pending: State<u32>,
    shown: State<bool>,
}

impl PageGate {
    /// Provides the gate of a screen mounting now; shown once nothing is
    /// pending after the first frame, or after [`FIRST_PAINT_GRACE`].
    pub fn provide() {
        let gate = use_provide_context(|| Self {
            pending: State::create(0),
            shown: State::create(false),
        });
        use_hook(move || {
            spawn(async move {
                // One turn of the executor: the loads of this first frame
                // have registered by then.
                YieldOnce(false).await;
                gate.show_if_idle();
                crate::backend::sleep(FIRST_PAINT_GRACE).await;
                let mut shown = gate.shown;
                shown.set_if_modified(true);
            });
        });
    }

    /// Keeps the screen's first paint waiting until `ready` (data the
    /// screen reads from the store rather than through [`use_load`]).
    pub fn use_until(ready: bool) {
        let gate = use_try_consume::<Self>();
        let mut counted = use_state(|| gate.is_some_and(|gate| !ready && gate.begin()));
        use_side_effect_with_deps(&ready, move |&ready| {
            if ready && *counted.peek() {
                counted.set(false);
                if let Some(gate) = gate {
                    gate.end();
                }
            }
        });
    }

    /// Whether the body may be drawn (subscribes the caller).
    #[must_use]
    pub fn shown(self) -> bool {
        *self.shown.read()
    }

    /// A load started while the screen is still hidden.
    fn begin(self) -> bool {
        if *self.shown.peek() {
            return false;
        }
        let mut pending = self.pending;
        *pending.write() += 1;
        true
    }

    /// A load counted by [`begin`](Self::begin) answered.
    fn end(self) {
        let mut pending = self.pending;
        let left = pending.peek().saturating_sub(1);
        pending.set(left);
        self.show_if_idle();
    }

    fn show_if_idle(self) {
        if *self.pending.peek() == 0 {
            let mut shown = self.shown;
            shown.set_if_modified(true);
        }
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
    let gate = use_try_consume::<PageGate>();
    use_side_effect(move || {
        let _ = (*trigger.read(), *store.revision.read());
        let future = fetch(&backend);
        let counted = gate.filter(|gate| gate.begin());
        spawn(async move {
            let result = future.await;
            state.set(match result {
                Ok(v) => Load::Ready(v),
                Err(e) => Load::Failed(e),
            });
            if let Some(gate) = counted {
                gate.end();
            }
        });
    });
    Loader { state, trigger }
}

/// How long a changed search waits for the next keystroke before it asks.
const SEARCH_PAUSE: std::time::Duration = std::time::Duration::from_millis(150);

/// A list read a page at a time: `state` holds every page read so far.
pub struct Pager<T: 'static> {
    pub state: State<Load<Page<T>>>,
    /// The next page is on its way.
    pub busy: State<bool>,
    trigger: State<u64>,
    wanted: State<u64>,
}

impl<T: 'static> Clone for Pager<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: 'static> Copy for Pager<T> {}

impl<T: 'static> Pager<T> {
    /// Reads the list again from its first page.
    pub fn reload(&self) {
        let mut trigger = self.trigger;
        *trigger.write() += 1;
    }

    /// Reads the page after what is shown.
    pub fn more(&self) {
        if !*self.busy.peek() {
            let mut wanted = self.wanted;
            *wanted.write() += 1;
        }
    }
}

/// Loads a list a page at a time.
///
/// `fetch` gets what is shown already
/// (nothing for the first page) and answers what comes next; whatever it
/// reads while called (a search, a filter) starts the list over when it
/// changes.
pub fn use_pages<T: Clone + PartialEq + 'static>(
    fetch: impl Fn(&BackendHandle, &[T]) -> Pending<Page<T>> + Clone + 'static,
) -> Pager<T> {
    let backend = use_backend();
    let store = use_store();
    let mut state = use_state(|| Load::<Page<T>>::Loading);
    let mut busy = use_state(|| false);
    let trigger = use_state(|| 0_u64);
    let wanted = use_state(|| 0_u64);
    // Counts first pages: an answer of an earlier one is dropped.
    let mut round = use_state(|| 0_u64);
    let gate = use_try_consume::<PageGate>();
    use_side_effect({
        let (backend, fetch) = (backend.clone(), fetch.clone());
        move || {
            let _ = (*trigger.read(), *store.revision.read());
            let future = fetch(&backend, &[]);
            let this = *round.peek() + 1;
            round.set(this);
            busy.set_if_modified(false);
            let counted = gate.filter(|gate| gate.begin());
            spawn(async move {
                if this > 1 {
                    crate::backend::sleep(SEARCH_PAUSE).await;
                }
                if *round.peek() == this {
                    let result = future.await;
                    if *round.peek() == this {
                        state.set(match result {
                            Ok(page) => Load::Ready(page),
                            Err(e) => Load::Failed(e),
                        });
                    }
                }
                if let Some(gate) = counted {
                    gate.end();
                }
            });
        }
    });
    let mut answered = use_state(|| 0_u64);
    use_side_effect(move || {
        // `fetch` subscribes this effect to the search too: only a press
        // asks for the next page.
        let asked = *wanted.read();
        if *answered.peek() == asked {
            return;
        }
        answered.set(asked);
        let future = {
            let shown = state.peek();
            let Some(page) = shown.ready().filter(|page| page.more) else {
                return;
            };
            fetch(&backend, &page.items)
        };
        let this = *round.peek();
        busy.set(true);
        spawn(async move {
            let result = future.await;
            if *round.peek() != this {
                return;
            }
            busy.set(false);
            match result {
                Ok(next) => {
                    if let Load::Ready(page) = &mut *state.write() {
                        page.items.extend(next.items);
                        page.more = next.more;
                    }
                }
                Err(e) => store.snack(Snack::error("more", e.to_string())),
            }
        });
    });
    Pager {
        state,
        busy,
        trigger,
        wanted,
    }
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
    let gate = use_try_consume::<PageGate>();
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
        let counted = gate.filter(|gate| gate.begin());
        spawn(async move {
            let result = future.await;
            let next = match result {
                Ok(v) => Some(Load::Ready(v)),
                // A refresh that fails keeps what was shown.
                Err(e) if state.peek().ready().is_none() => Some(Load::Failed(e)),
                Err(_) => None,
            };
            if let Some(next) = next {
                state.set_if_modified(next);
            }
            if let Some(gate) = counted {
                gate.end();
            }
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
