//! What the filter blocked, for the person using the device.
//!
//! Every blocked lookup becomes one [`BlockEvent`] handed to the
//! resolver's [`BlockSink`]. [`BlockHistory`] is the sink the node keeps
//! locally: one entry per name asked (lowercase, without the trailing dot),
//! with when it was first and last blocked, how many times and what blocked
//! it, bounded in entries and age. Other consumers (an hourly aggregate per
//! list, say) implement [`BlockSink`] too and sit next to it in a
//! [`BlockSinks`], so the resolver keeps one hook.
//!
//! Nothing here leaves the device: the history is read by the device's own
//! app and command line, and persisting it is the embedder's job.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::blocklist::BlockSource;

/// One lookup the filter blocked.
#[derive(Clone, Copy, Debug)]
pub struct BlockEvent<'a> {
    /// The name asked, lowercase, without the trailing dot.
    pub name: &'a str,
    /// What blocked it.
    pub source: &'a BlockSource,
    /// The pinned hash of the list that blocked it; `None` for local rules
    /// and lists loaded without a pin.
    pub pin: Option<&'a [u8; 32]>,
    /// A rule holds the name itself and asks to tell the person.
    pub tell: bool,
    /// When.
    pub at: SystemTime,
}

/// Receives every [`BlockEvent`] of a resolver
/// ([`Resolver::set_block_sink`](crate::Resolver::set_block_sink)). Called
/// on the query path: implementations return quickly and never block on
/// I/O.
pub trait BlockSink: Send + Sync + fmt::Debug {
    /// The filter blocked a lookup.
    fn blocked(&self, event: &BlockEvent<'_>);

    /// The allowed domain `entry` (as configured, never the name asked)
    /// let a lookup through although a list would have blocked it.
    fn overridden(&self, entry: &str) {
        let _ = entry;
    }
}

/// Several sinks fed with the same events, in order.
#[derive(Debug, Default, Clone)]
pub struct BlockSinks(pub Vec<Arc<dyn BlockSink>>);

impl BlockSink for BlockSinks {
    fn blocked(&self, event: &BlockEvent<'_>) {
        for sink in &self.0 {
            sink.blocked(event);
        }
    }

    fn overridden(&self, entry: &str) {
        for sink in &self.0 {
            sink.overridden(entry);
        }
    }
}

/// How much a [`BlockHistory`] keeps.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HistoryLimits {
    /// Distinct names; when full, the one blocked longest ago leaves.
    pub max_entries: usize,
    /// Names not blocked for this long leave.
    pub max_age: Duration,
}

impl Default for HistoryLimits {
    /// The last 500 names of the last 7 days.
    fn default() -> Self {
        Self {
            max_entries: 500,
            max_age: Duration::from_hours(7 * 24),
        }
    }
}

/// Longest name kept: what DNS allows.
const MAX_NAME: usize = 253;

/// One name in a [`BlockHistory`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlockedName {
    /// The name asked, lowercase, without the trailing dot.
    pub name: String,
    /// First blocked, Unix seconds.
    pub first: u64,
    /// Last blocked, Unix seconds.
    pub last: u64,
    /// Times blocked.
    pub count: u64,
    /// What blocked it the last time.
    pub source: BlockSource,
}

/// The names the filter blocked on this device.
#[derive(Debug)]
pub struct BlockHistory {
    limits: HistoryLimits,
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    recording: bool,
    entries: HashMap<Box<str>, Seen>,
    /// Moves with every change, so the embedder saves only when needed.
    generation: u64,
}

#[derive(Debug)]
struct Seen {
    first: u64,
    last: u64,
    count: u64,
    source: BlockSource,
}

impl Default for BlockHistory {
    fn default() -> Self {
        Self::new(HistoryLimits::default())
    }
}

impl BlockHistory {
    /// An empty history that records.
    #[must_use]
    pub fn new(limits: HistoryLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(Inner {
                recording: true,
                entries: HashMap::new(),
                generation: 0,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether blocked names are recorded.
    #[must_use]
    pub fn recording(&self) -> bool {
        self.lock().recording
    }

    /// Starts or stops recording; stopping also forgets what was recorded.
    pub fn set_recording(&self, recording: bool) {
        let mut inner = self.lock();
        if inner.recording == recording {
            return;
        }
        inner.recording = recording;
        if !recording {
            inner.entries = HashMap::new();
        }
        inner.generation = inner.generation.wrapping_add(1);
    }

    /// Forgets every name.
    pub fn clear(&self) {
        let mut inner = self.lock();
        inner.entries = HashMap::new();
        inner.generation = inner.generation.wrapping_add(1);
    }

    /// Counter of changes: equal values mean nothing changed in between.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// Replaces the history with what was saved: recording or not, and the
    /// names (those past the limits at `now` are left out).
    pub fn restore(&self, recording: bool, names: Vec<BlockedName>, now: SystemTime) {
        let mut entries = HashMap::new();
        if recording {
            for name in names {
                if name.name.is_empty() || name.name.len() > MAX_NAME {
                    continue;
                }
                let seen = Seen {
                    first: name.first.min(name.last),
                    last: name.last,
                    count: name.count.max(1),
                    source: name.source,
                };
                entries.insert(name.name.into_boxed_str(), seen);
            }
        }
        let mut inner = self.lock();
        inner.recording = recording;
        inner.entries = entries;
        self.prune(&mut inner, unix(now));
        inner.generation = inner.generation.wrapping_add(1);
    }

    /// The names, last blocked first (ties by name), without those past
    /// the limits at `now`.
    #[must_use]
    pub fn names(&self, now: SystemTime) -> Vec<BlockedName> {
        let mut inner = self.lock();
        self.prune(&mut inner, unix(now));
        let mut names: Vec<BlockedName> = inner
            .entries
            .iter()
            .map(|(name, seen)| BlockedName {
                name: name.to_string(),
                first: seen.first,
                last: seen.last,
                count: seen.count,
                source: seen.source.clone(),
            })
            .collect();
        names.sort_unstable_by(|a, b| b.last.cmp(&a.last).then_with(|| a.name.cmp(&b.name)));
        names
    }

    /// Drops what is older than the age limit and, past the entry limit,
    /// the names blocked longest ago.
    fn prune(&self, inner: &mut Inner, now: u64) {
        let oldest = now.saturating_sub(self.limits.max_age.as_secs());
        let before = inner.entries.len();
        inner.entries.retain(|_, seen| seen.last >= oldest);
        while inner.entries.len() > self.limits.max_entries {
            let Some(stale) = inner
                .entries
                .iter()
                .min_by_key(|(_, seen)| seen.last)
                .map(|(name, _)| name.clone())
            else {
                break;
            };
            inner.entries.remove(&stale);
        }
        if inner.entries.len() != before {
            inner.generation = inner.generation.wrapping_add(1);
        }
    }
}

impl BlockSink for BlockHistory {
    fn blocked(&self, event: &BlockEvent<'_>) {
        if event.name.is_empty() || event.name.len() > MAX_NAME {
            return;
        }
        let at = unix(event.at);
        let mut inner = self.lock();
        if !inner.recording {
            return;
        }
        inner.generation = inner.generation.wrapping_add(1);
        if let Some(seen) = inner.entries.get_mut(event.name) {
            seen.last = seen.last.max(at);
            seen.count = seen.count.saturating_add(1);
            if seen.source != *event.source {
                seen.source = event.source.clone();
            }
            return;
        }
        if self.limits.max_entries == 0 {
            return;
        }
        inner.entries.insert(
            event.name.into(),
            Seen {
                first: at,
                last: at,
                count: 1,
                source: event.source.clone(),
            },
        );
        self.prune(&mut inner, at);
    }
}

fn unix(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: u64 = 1_800_000_000;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(START + secs)
    }

    fn block(history: &BlockHistory, name: &str, source: &BlockSource, secs: u64) {
        history.blocked(&BlockEvent {
            name,
            source,
            pin: None,
            tell: false,
            at: at(secs),
        });
    }

    fn list(origin: &str) -> BlockSource {
        BlockSource::List(origin.into())
    }

    #[test]
    fn repeats_coalesce_into_one_name() {
        let history = BlockHistory::default();
        let ads = list("https://lists.example");
        block(&history, "ads.example", &ads, 0);
        block(&history, "ads.example", &ads, 30);
        block(&history, "ads.example", &BlockSource::Local, 90);
        block(&history, "tracker.example", &ads, 60);
        let names = history.names(at(100));
        assert_eq!(names.len(), 2);
        let first = names.first().unwrap();
        assert_eq!(first.name, "ads.example");
        assert_eq!(
            (first.first, first.last, first.count),
            (START, START + 90, 3)
        );
        assert_eq!(first.source, BlockSource::Local);
        assert_eq!(names.get(1).unwrap().name, "tracker.example");
    }

    #[test]
    fn the_oldest_names_leave_past_the_entry_limit() {
        let history = BlockHistory::new(HistoryLimits {
            max_entries: 3,
            ..HistoryLimits::default()
        });
        let source = BlockSource::Local;
        for (i, name) in ["a.example", "b.example", "c.example"].iter().enumerate() {
            block(&history, name, &source, i as u64);
        }
        // Blocking `a` again keeps it; `b` is now the oldest.
        block(&history, "a.example", &source, 10);
        block(&history, "d.example", &source, 11);
        let names: Vec<String> = history.names(at(12)).into_iter().map(|n| n.name).collect();
        assert_eq!(names, ["d.example", "a.example", "c.example"]);
    }

    #[test]
    fn names_older_than_the_age_limit_leave() {
        let history = BlockHistory::default();
        let source = BlockSource::Local;
        block(&history, "old.example", &source, 0);
        block(&history, "new.example", &source, 3 * 24 * 3_600);
        let week = 7 * 24 * 3_600;
        assert_eq!(history.names(at(week)).len(), 2);
        let names = history.names(at(week + 1));
        assert_eq!(names.len(), 1);
        assert_eq!(names.first().unwrap().name, "new.example");
    }

    #[test]
    fn restoring_prunes_and_caps() {
        let history = BlockHistory::new(HistoryLimits {
            max_entries: 2,
            max_age: Duration::from_secs(100),
        });
        let saved = |name: &str, last: u64| BlockedName {
            name: name.to_owned(),
            first: START,
            last: START + last,
            count: 2,
            source: BlockSource::Local,
        };
        history.restore(
            true,
            vec![
                saved("stale.example", 0),
                saved("a.example", 150),
                saved("b.example", 160),
                saved("c.example", 170),
                saved(&"x".repeat(300), 170),
            ],
            at(200),
        );
        let names: Vec<String> = history.names(at(200)).into_iter().map(|n| n.name).collect();
        assert_eq!(names, ["c.example", "b.example"]);
    }

    #[test]
    fn stopping_forgets_and_records_nothing() {
        let history = BlockHistory::default();
        let source = BlockSource::Local;
        block(&history, "ads.example", &source, 0);
        let generation = history.generation();
        history.set_recording(false);
        assert_ne!(history.generation(), generation);
        assert_eq!(history.names(at(1)).len(), 0);
        block(&history, "ads.example", &source, 2);
        assert_eq!(history.names(at(3)).len(), 0);
        history.set_recording(true);
        block(&history, "ads.example", &source, 4);
        assert_eq!(history.names(at(5)).len(), 1);
        history.clear();
        assert_eq!(history.names(at(6)).len(), 0);
        assert!(history.recording());
    }

    #[test]
    fn sinks_fan_out() {
        let one = Arc::new(BlockHistory::default());
        let two = Arc::new(BlockHistory::default());
        let sinks = BlockSinks(vec![
            Arc::clone(&one) as Arc<dyn BlockSink>,
            Arc::clone(&two) as Arc<dyn BlockSink>,
        ]);
        sinks.blocked(&BlockEvent {
            name: "ads.example",
            source: &BlockSource::Local,
            pin: None,
            tell: false,
            at: at(0),
        });
        assert_eq!(one.names(at(1)).len(), 1);
        assert_eq!(two.names(at(1)).len(), 1);
    }
}
