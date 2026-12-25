//! What the node collects for its organization's analytics
//! (docs/analytics.md §5.2, §5.3), for the desktop service and the phone
//! tunnel alike.
//!
//! [`Analytics`] sits next to the DNS history behind the resolver's
//! [`BlockSinks`](acequia_dns::BlockSinks): every blocked lookup counts
//! once for the pinned list that blocked it and, only while the
//! organization collects blocked names, enters a bounded top-names sketch.
//! The other DNS counters come from the resolver's [`Stats`] on the host's
//! save tick. The open hour closes at the UTC hour boundary (on the first
//! tick after it; a clock that jumps closes it early and never reopens a
//! closed hour) into a [`HourReport`] holding only what the level in force
//! for that hour allows.
//!
//! Closed hours wait in a buffer bounded in hours and bytes
//! ([`AnalyticsLimits`]; past either the oldest leaves and is counted in
//! the next report's `dropped_hours`) and in the network's `analytics`
//! state file, until the coordinator acknowledges them
//! ([`report_analytics`]). A lowered level applies at once: what is above
//! it leaves the open hour and the buffer. Nothing is collected or sent
//! before the coordinator pushes a policy, so a coordinator without
//! analytics never receives a report.

use std::borrow::Borrow;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

mod net;

use acequia_core::control::analytics::{
    AnalyticsPolicy, AnalyticsReport, ComponentCrashes, DOMAIN_CONNECTIVITY, DOMAIN_DNS,
    DOMAIN_EXIT, DOMAIN_INVENTORY, DOMAIN_POLICY, DOMAIN_TRAFFIC, DOMAINS_MAX, DnsDomainsHour,
    DnsHour, DnsLevel, DomainCount, HourReport, HourStamp, InventoryFacts, LISTS_MAX, ListCount,
    OVERRIDES_MAX, OverrideCount, REPORT_HOURS_MAX, RuleTags, Section, StabilityHour, TrafficLevel,
};

mod inventory;

pub use self::inventory::inventory_facts;
pub use self::net::{ExitSample, NetSample};
use self::net::{Levels, NetHour, NetState};
use crate::engine::Collecting;
use acequia_dns::{BlockEvent, BlockSink, BlockSource, Stats};
use acequia_ipc::analytics::{AnalyticsChange, AnalyticsPreview};
use acequia_session::{RequestError, Session};

use crate::state::{AnalyticsFile, StateDir, StateError};
use crate::status::Shared;

/// Entries of the top blocked names sketch; the top [`DOMAINS_MAX`] are
/// reported.
const SKETCH_ENTRIES: usize = 128;
/// Hours older than this are not sent: the coordinator refuses them.
const MAX_AGE_HOURS: u32 = 7 * 24;
/// Longest wait between two looks at the buffer.
const RECHECK: Duration = Duration::from_secs(30);
/// Longest a change waits before it is written.
const SAVE_EVERY: Duration = Duration::from_secs(60);
/// Longest wait for a report's acknowledgement (the coordinator flushes
/// every minute by default).
const ACK_WAIT: Duration = Duration::from_secs(180);

/// How much a node buffers and how it spreads its reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnalyticsLimits {
    /// Closed hours kept at most.
    pub max_hours: usize,
    /// Bytes of closed hours kept at most (their encoded size).
    pub max_bytes: usize,
    /// A closed hour is sent after a delay drawn up to this, so an
    /// organization's reports spread over the first minutes of the hour.
    pub send_delay_max: Duration,
}

impl AnalyticsLimits {
    /// Desktop: 7 days and 512 KiB.
    #[must_use]
    pub const fn desktop() -> Self {
        Self {
            max_hours: 168,
            max_bytes: 512 << 10,
            send_delay_max: Duration::from_secs(600),
        }
    }

    /// Phones: 3 days and 128 KiB.
    #[must_use]
    pub const fn phone() -> Self {
        Self {
            max_hours: 72,
            max_bytes: 128 << 10,
            send_delay_max: Duration::from_secs(600),
        }
    }
}

impl Default for AnalyticsLimits {
    fn default() -> Self {
        Self::desktop()
    }
}

/// The node's analytics: open hour, buffer and where they are saved.
#[derive(Debug, Default)]
pub struct Analytics {
    inner: Mutex<Inner>,
    /// Woken when an hour closes, so the reporter looks again.
    closed: tokio::sync::Notify,
}

#[derive(Debug, Default)]
struct Inner {
    limits: AnalyticsLimits,
    policy: Option<AnalyticsPolicy>,
    previous: Option<AnalyticsPolicy>,
    open: Option<Open>,
    closed: VecDeque<Closed>,
    dropped: u16,
    /// `dropped` as carried by the report waiting for its ack.
    in_flight_dropped: u16,
    baseline: Option<Stats>,
    bound: Option<Bound>,
    dirty: bool,
    /// Connectivity, traffic and policy carried between ticks.
    net: NetState,
    /// Reports wait at most this after their hour closed (tests: zero).
    delay_seed: u64,
    /// What the device is, for the inventory domain (kept across
    /// networks).
    facts: Option<InventoryFacts>,
    /// Starts and crashes not folded into an hour yet (kept across
    /// networks).
    stability: StabilityHour,
    /// Crash times (Unix seconds) of the previous run, counted when the
    /// first network's buffer shows when that run last saved.
    crashes: Vec<(u8, u64)>,
}

#[derive(Debug)]
struct Bound {
    dir: StateDir,
    saved_at: Instant,
    /// A newer acequia wrote the file: it is not ours to replace.
    read_only: bool,
}

#[derive(Debug)]
struct Closed {
    report: HourReport,
    bytes: usize,
    ready_at: Instant,
}

/// The hour being collected.
#[derive(Debug, Default)]
struct Open {
    hour: HourStamp,
    counters: DnsHour,
    lists: HashMap<[u8; 32], u32>,
    overrides: HashMap<String, u32>,
    sketch: Sketch,
    net: NetHour,
}

/// Everything, for the state file: the open hour is saved whole.
const ALL_LEVELS: Levels = Levels {
    dns: DnsLevel::CountsAndDomains,
    connectivity: true,
    traffic: TrafficLevel::CountsAndGroupPairs,
    policy: true,
    exit: true,
    inventory: true,
};

/// Space-saving top-k of blocked names: a name not held replaces the
/// least counted one, inheriting its count (an overestimate bounded by
/// that count). No allocation for a name already held.
#[derive(Debug, Default)]
struct Sketch {
    entries: Vec<(String, [u8; 32], u32)>,
}

impl Sketch {
    fn add(&mut self, name: &str, pin: [u8; 32]) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.0 == name) {
            entry.2 = entry.2.saturating_add(1);
            return;
        }
        if self.entries.len() < SKETCH_ENTRIES {
            self.entries.push((name.to_owned(), pin, 1));
            return;
        }
        if let Some(least) = self.entries.iter_mut().min_by_key(|entry| entry.2) {
            least.0.clear();
            least.0.push_str(name);
            least.1 = pin;
            least.2 = least.2.saturating_add(1);
        }
    }

    fn top(&self) -> Vec<DomainCount> {
        let mut entries: Vec<_> = self.entries.iter().collect();
        entries.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        entries
            .into_iter()
            .take(DOMAINS_MAX)
            .map(|(name, pin, hits)| DomainCount {
                name: name.clone(),
                pin: *pin,
                hits: *hits,
            })
            .collect()
    }
}

impl Open {
    fn new(hour: HourStamp) -> Self {
        Self {
            hour,
            ..Self::default()
        }
    }

    /// Everything collected, filtered by `levels`; no sections when off.
    fn report(&self, levels: Levels, version: u32) -> HourReport {
        let level = levels.dns;
        let mut sections = Vec::new();
        if level.counts() {
            let mut lists: Vec<ListCount> = self
                .lists
                .iter()
                .map(|(pin, blocked)| ListCount {
                    pin: *pin,
                    blocked: *blocked,
                })
                .collect();
            lists.sort_by(|a, b| b.blocked.cmp(&a.blocked).then(a.pin.cmp(&b.pin)));
            lists.truncate(LISTS_MAX);
            let mut overrides: Vec<OverrideCount> = self
                .overrides
                .iter()
                .map(|(domain, hits)| OverrideCount {
                    domain: domain.clone(),
                    hits: *hits,
                })
                .collect();
            overrides.sort_by(|a, b| b.hits.cmp(&a.hits).then_with(|| a.domain.cmp(&b.domain)));
            overrides.truncate(OVERRIDES_MAX);
            sections.push(Section::Dns(DnsHour {
                lists,
                overrides,
                ..self.counters.clone()
            }));
        }
        if level.domains() {
            sections.push(Section::DnsDomains(DnsDomainsHour {
                domains: self.sketch.top(),
            }));
        }
        sections.extend(self.net.sections(levels));
        HourReport {
            hour: self.hour,
            policy_version: version,
            dropped_hours: 0,
            sections,
        }
    }

    fn restore(report: &HourReport) -> Self {
        let mut open = Self::new(report.hour);
        if let Some(dns) = report.dns() {
            open.counters = DnsHour {
                lists: Vec::new(),
                overrides: Vec::new(),
                ..dns.clone()
            };
            open.lists = dns
                .lists
                .iter()
                .map(|list| (list.pin, list.blocked))
                .collect();
            open.overrides = dns
                .overrides
                .iter()
                .map(|entry| (entry.domain.clone(), entry.hits))
                .collect();
        }
        if let Some(domains) = report.dns_domains() {
            open.sketch.entries = domains
                .domains
                .iter()
                .map(|domain| (domain.name.clone(), domain.pin, domain.hits))
                .collect();
        }
        open.net = NetHour::restore(report);
        open
    }

    fn add_stats(&mut self, delta: &Stats) {
        let add = |counter: &mut u32, value: u64| {
            *counter = counter.saturating_add(u32::try_from(value).unwrap_or(u32::MAX));
        };
        add(&mut self.counters.queries, delta.queries);
        add(&mut self.counters.mesh, delta.mesh);
        add(&mut self.counters.forwarded, delta.forwarded);
        add(&mut self.counters.cache_hits, delta.cache_hits);
        add(&mut self.counters.blocked, delta.blocked);
        add(&mut self.counters.canary, delta.canary);
        add(
            &mut self.counters.upstream_failures,
            delta.upstream_failures,
        );
        add(&mut self.counters.rate_limited, delta.rate_limited);
    }
}

/// Counters since `baseline`; a resolver that restarted counts from zero.
fn stats_delta(now: &Stats, baseline: Option<&Stats>) -> Stats {
    let Some(base) = baseline else {
        return *now;
    };
    if now.queries < base.queries || now.blocked < base.blocked {
        return *now;
    }
    Stats {
        queries: now.queries - base.queries,
        mesh: now.mesh.saturating_sub(base.mesh),
        blocked: now.blocked - base.blocked,
        blocked_last_day: 0,
        canary: now.canary.saturating_sub(base.canary),
        cache_hits: now.cache_hits.saturating_sub(base.cache_hits),
        forwarded: now.forwarded.saturating_sub(base.forwarded),
        upstream_failures: now.upstream_failures.saturating_sub(base.upstream_failures),
        tcp_fallbacks: 0,
        rejected_responses: 0,
        rate_limited: now.rate_limited.saturating_sub(base.rate_limited),
        dropped: 0,
    }
}

fn unix_secs(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The levels a policy names, whenever they apply.
fn target_levels(policy: Option<&AnalyticsPolicy>) -> Levels {
    let level = |code| {
        policy
            .and_then(|policy| policy.domain(code))
            .map_or(0, |domain| domain.level)
    };
    Levels {
        dns: DnsLevel::from_code(level(DOMAIN_DNS)),
        connectivity: level(DOMAIN_CONNECTIVITY) > 0,
        traffic: TrafficLevel::from_code(level(DOMAIN_TRAFFIC)),
        policy: level(DOMAIN_POLICY) > 0,
        exit: level(DOMAIN_EXIT) > 0,
        inventory: level(DOMAIN_INVENTORY) > 0,
    }
}

impl Inner {
    /// The level of domain `code` in force for `hour` and the policy
    /// version it came from: the policy's once its `from` passed at the
    /// hour's start; before that, the lower of it and the previous
    /// policy's (a rise waits, a lowering applies at once).
    fn domain_for(&self, code: u16, hour: HourStamp) -> (u8, u32) {
        let Some(policy) = &self.policy else {
            return (0, 0);
        };
        let start = hour.start_secs();
        let target = policy.domain(code).map_or(0, |domain| domain.level);
        let from = policy.domain(code).map_or(i64::MIN, |domain| domain.from);
        if from <= start {
            return (target, policy.version);
        }
        let before = self
            .previous
            .as_ref()
            .map_or(0, |previous| previous.level_at(code, start));
        if target <= before {
            (target, policy.version)
        } else {
            (
                before,
                self.previous
                    .as_ref()
                    .map_or(0, |previous| previous.version),
            )
        }
    }

    /// Every domain's level for `hour`, and the policy version the hour is
    /// collected under (the newest any domain applies from).
    fn levels_for(&self, hour: HourStamp) -> (Levels, u32) {
        let (dns, v1) = self.domain_for(DOMAIN_DNS, hour);
        let (connectivity, v2) = self.domain_for(DOMAIN_CONNECTIVITY, hour);
        let (traffic, v3) = self.domain_for(DOMAIN_TRAFFIC, hour);
        let (policy, v4) = self.domain_for(DOMAIN_POLICY, hour);
        let (exit, v5) = self.domain_for(DOMAIN_EXIT, hour);
        let (inventory, v6) = self.domain_for(DOMAIN_INVENTORY, hour);
        (
            Levels {
                dns: DnsLevel::from_code(dns),
                connectivity: connectivity > 0,
                traffic: TrafficLevel::from_code(traffic),
                policy: policy > 0,
                exit: exit > 0,
                inventory: inventory > 0,
            },
            [
                (dns, v1),
                (connectivity, v2),
                (traffic, v3),
                (policy, v4),
                (exit, v5),
                (inventory, v6),
            ]
            .into_iter()
            .filter(|(level, _)| *level > 0)
            .map(|(_, version)| version)
            .max()
            .unwrap_or(v1),
        )
    }

    /// The DNS level in force for `hour` and its policy version.
    fn level_for(&self, hour: HourStamp) -> (DnsLevel, u32) {
        let (levels, version) = self.levels_for(hour);
        (levels.dns, version)
    }

    fn open_at(&mut self, hour: HourStamp, now: Instant) -> &mut Open {
        if self.open.as_ref().is_some_and(|open| open.hour < hour) {
            self.close(now);
        }
        self.open.get_or_insert_with(|| Open::new(hour))
    }

    /// Closes the open hour into the buffer, within the bounds.
    fn close(&mut self, now: Instant) {
        let Some(open) = self.open.take() else {
            return;
        };
        let (levels, version) = self.levels_for(open.hour);
        if !levels.any() {
            return;
        }
        let report = open.report(levels, version);
        let bytes = postcard::to_allocvec(&report).map_or(0, |encoded| encoded.len());
        let delay = self.next_delay();
        self.closed.push_back(Closed {
            report,
            bytes,
            ready_at: now + delay,
        });
        self.dirty = true;
        self.bound_buffer();
    }

    fn next_delay(&mut self) -> Duration {
        let max = self.limits.send_delay_max.as_millis();
        if max == 0 {
            return Duration::ZERO;
        }
        // xorshift over a seed from the OS: spread, not secrecy.
        if self.delay_seed == 0 {
            let mut seed = [0u8; 8];
            if getrandom::fill(&mut seed).is_err() {
                seed = [7; 8];
            }
            self.delay_seed = u64::from_le_bytes(seed) | 1;
        }
        let mut x = self.delay_seed;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.delay_seed = x;
        let millis = u128::from(x) % max;
        Duration::from_millis(u64::try_from(millis).unwrap_or(0))
    }

    fn bound_buffer(&mut self) {
        let newest = self.closed.back().map(|hour| hour.report.hour);
        loop {
            let bytes: usize = self.closed.iter().map(|hour| hour.bytes).sum();
            let too_old = match (self.closed.front(), newest) {
                (Some(oldest), Some(newest)) => {
                    newest.0.saturating_sub(oldest.report.hour.0) >= MAX_AGE_HOURS
                }
                _ => false,
            };
            if self.closed.len() <= self.limits.max_hours
                && bytes <= self.limits.max_bytes
                && !too_old
            {
                return;
            }
            if self.closed.pop_front().is_none() {
                return;
            }
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// Drops from the open hour and the buffer what `levels` do not
    /// collect.
    fn purge_above(&mut self, levels: Levels) {
        if let Some(open) = &mut self.open {
            if !levels.dns.domains() {
                open.sketch = Sketch::default();
            }
            if !levels.dns.counts() {
                open.counters = DnsHour::default();
                open.lists.clear();
                open.overrides.clear();
            }
            open.net.purge(levels);
        }
        for hour in &mut self.closed {
            hour.report
                .sections
                .retain(|section| net::allowed(section, levels));
        }
        self.closed.retain(|hour| !hour.report.sections.is_empty());
        if !levels.any() {
            self.open = None;
            self.closed.clear();
            self.dropped = 0;
        }
        self.dirty = true;
    }

    fn file(&self) -> AnalyticsFile {
        AnalyticsFile {
            policy: self.policy.clone(),
            previous: self.previous.clone(),
            open: self.open.as_ref().map(|open| open.report(ALL_LEVELS, 0)),
            closed: self.closed.iter().map(|hour| hour.report.clone()).collect(),
            dropped: self.dropped,
        }
    }

    fn restore(&mut self, file: AnalyticsFile, now: Instant) {
        self.policy = file.policy;
        self.previous = file.previous;
        self.open = file.open.as_ref().map(Open::restore);
        self.closed = file
            .closed
            .into_iter()
            .map(|report| Closed {
                bytes: postcard::to_allocvec(&report).map_or(0, |encoded| encoded.len()),
                report,
                ready_at: now,
            })
            .collect();
        self.dropped = file.dropped;
        self.in_flight_dropped = 0;
        self.baseline = None;
        self.bound_buffer();
    }

    fn write(&mut self) {
        let file = self.file();
        let Some(bound) = &mut self.bound else {
            return;
        };
        bound.saved_at = Instant::now();
        if bound.read_only {
            return;
        }
        match bound.dir.save_analytics(&file) {
            Ok(()) => self.dirty = false,
            Err(error) => {
                tracing::warn!(error = %crate::error_chain(&error), "analytics buffer not saved");
            }
        }
    }
}

impl Analytics {
    /// A collector buffering within `limits`.
    #[must_use]
    pub fn with_limits(limits: AnalyticsLimits) -> Self {
        Self {
            inner: Mutex::new(Inner {
                limits,
                ..Inner::default()
            }),
            closed: tokio::sync::Notify::new(),
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the bounds (phones use [`AnalyticsLimits::phone`]).
    pub fn set_limits(&self, limits: AnalyticsLimits) {
        let mut inner = self.inner();
        inner.limits = limits;
        inner.bound_buffer();
    }

    /// What the resolver feeds next to the DNS history.
    #[must_use]
    pub fn sink(self: &Arc<Self>) -> Arc<dyn BlockSink> {
        Arc::new(Sink(Arc::clone(self)))
    }

    /// Binds the analytics to the active network's directory (`None`
    /// when none is active): the previous network's is written there, if
    /// it is still saved, and the new one's loaded. Nothing happens when
    /// `dir` is already bound.
    pub fn follow(&self, dir: Option<StateDir>) {
        let mut inner = self.inner();
        if inner.bound.as_ref().map(|bound| &bound.dir) == dir.as_ref() {
            return;
        }
        if inner
            .bound
            .as_ref()
            .is_some_and(|bound| bound.dir.path().exists())
        {
            inner.write();
        }
        let limits = inner.limits;
        let now = Instant::now();
        let switching = inner.bound.is_some() && dir.is_some();
        if switching {
            let hour = HourStamp::now();
            if inner.levels_for(hour).0.connectivity
                && let Some(open) = &mut inner.open
            {
                open.net.switched(false);
                inner.dirty = true;
            }
            if inner
                .bound
                .as_ref()
                .is_some_and(|bound| bound.dir.path().exists())
            {
                inner.write();
            }
        }
        let facts = inner.facts.take();
        let stability = std::mem::take(&mut inner.stability);
        let mut crashes = std::mem::take(&mut inner.crashes);
        *inner = Inner {
            limits,
            facts,
            stability,
            ..Inner::default()
        };
        let Some(dir) = dir else {
            inner.crashes = crashes;
            return;
        };
        count_crashes(&mut inner.stability, &mut crashes, &dir);
        let (file, read_only) = match dir.analytics() {
            Ok(file) => (file.unwrap_or_default(), false),
            Err(error) => {
                tracing::warn!(error = %crate::error_chain(&error), "analytics buffer not loaded");
                (
                    AnalyticsFile::default(),
                    matches!(error, StateError::NewerVersion { .. }),
                )
            }
        };
        inner.restore(file, now);
        inner.bound = Some(Bound {
            dir,
            saved_at: now,
            read_only,
        });
        if switching {
            let hour = HourStamp::now();
            if inner.levels_for(hour).0.connectivity {
                inner.open_at(hour, now).net.switched(true);
                inner.dirty = true;
            }
        }
        drop(inner);
        // The reporter gives the newly bound network the policy its
        // session holds.
        self.closed.notify_one();
    }

    /// The host's save tick: moves the resolver's counters into the open
    /// hour, closes it when its hour passed, and writes what changed when
    /// the last write is at least a minute old.
    pub fn tick(&self, stats: &Stats, now: SystemTime) {
        let mut inner = self.inner();
        let hour = HourStamp::of(now);
        let delta = stats_delta(stats, inner.baseline.as_ref());
        inner.baseline = Some(*stats);
        let instant = Instant::now();
        if inner.policy.is_some() {
            // What the resolver counted since the last tick belongs to the
            // hour that was open meanwhile; then the hour may close.
            let open_hour = inner.open.as_ref().map(|open| open.hour);
            let counted = open_hour.unwrap_or(hour);
            let (level, _) = inner.level_for(counted);
            let open = inner.open_at(counted, instant);
            if level.counts() {
                open.add_stats(&delta);
            }
            if delta.queries > 0 {
                inner.dirty = true;
            }
            let before = inner.closed.len();
            inner.open_at(hour, instant);
            if inner.closed.len() != before {
                self.closed.notify_one();
            }
        } else {
            inner.close(instant);
        }
        let due = inner
            .bound
            .as_ref()
            .is_some_and(|bound| bound.saved_at.elapsed() >= SAVE_EVERY);
        if inner.dirty && due {
            inner.write();
        }
    }

    /// Closes the open hour now, with the resolver's counters so far, and
    /// makes it due at once: what the hour boundary does, for tests that
    /// cannot wait for it. The rest of the hour opens it again and is sent
    /// again, which the coordinator counts as a duplicate.
    #[doc(hidden)]
    pub fn close_hour_now(&self, stats: &Stats) {
        let mut inner = self.inner();
        let delta = stats_delta(stats, inner.baseline.as_ref());
        inner.baseline = Some(*stats);
        if let Some(open) = &mut inner.open {
            open.add_stats(&delta);
        }
        let limits = inner.limits;
        inner.limits.send_delay_max = Duration::ZERO;
        inner.close(Instant::now());
        inner.limits = limits;
        drop(inner);
        self.closed.notify_one();
    }

    /// Writes what changed now (the node stops).
    pub fn save(&self) {
        let mut inner = self.inner();
        if inner.dirty {
            inner.write();
        }
    }

    /// Takes the policy the coordinator pushed. Returns the change to tell
    /// the person about when it differs from the one held.
    pub fn set_policy(&self, policy: AnalyticsPolicy, now: SystemTime) -> Option<AnalyticsChange> {
        let mut inner = self.inner();
        if inner.policy.as_ref() == Some(&policy) {
            return None;
        }
        let secs = unix_secs(now);
        let hour = HourStamp::of(now);
        let (in_force, _) = inner.levels_for(hour);
        let before = inner.policy.clone();
        let old_target = target_levels(before.as_ref());
        let new_target = target_levels(Some(&policy));
        let rose = old_target.below(new_target)
            || (policy.per_device && !before.as_ref().is_some_and(|before| before.per_device))
            || (policy.shows_few() && !before.as_ref().is_some_and(AnalyticsPolicy::shows_few));
        // What applies until a rise takes effect: the policy in force now.
        let pending = inner
            .policy
            .as_ref()
            .is_some_and(|held| held.domains.iter().any(|domain| domain.from > secs));
        if !pending {
            inner.previous = before;
        }
        inner.policy = Some(policy.clone());
        inner.dirty = true;
        if new_target.below(in_force) {
            inner.purge_above(new_target.min(in_force));
        }
        Some(AnalyticsChange { policy, rose })
    }

    /// The next report: up to [`REPORT_HOURS_MAX`] closed hours whose
    /// spreading delay passed, oldest first; `None` when nothing is due or
    /// no policy arrived.
    #[must_use]
    pub fn next_report(&self, now: Instant) -> Option<AnalyticsReport> {
        let mut inner = self.inner();
        inner.policy.as_ref()?;
        let mut hours: Vec<HourReport> = inner
            .closed
            .iter()
            .take_while(|hour| hour.ready_at <= now)
            .take(REPORT_HOURS_MAX)
            .map(|hour| hour.report.clone())
            .collect();
        let first = hours.first_mut()?;
        first.dropped_hours = inner.dropped;
        inner.in_flight_dropped = inner.dropped;
        Some(AnalyticsReport { hours })
    }

    /// Folds what the host sampled on its tick into the open hour, at the
    /// levels in force; returns what the engine should count until the
    /// next tick.
    pub fn tick_net(&self, sample: &NetSample, now: SystemTime) -> Collecting {
        let mut inner = self.inner();
        if inner.policy.is_none() {
            return Collecting::default();
        }
        let hour = HourStamp::of(now);
        let secs = unix_secs(now);
        let (levels, _) = inner.levels_for(hour);
        let elapsed = inner.net.tick(secs).map_or(0, |elapsed| elapsed.min(120));
        let instant = Instant::now();
        // What happened since the last tick belongs to the hour that was
        // open meanwhile; then the hour may close.
        let inner = &mut *inner;
        let open = inner.open.get_or_insert_with(|| Open::new(hour));
        open.net.add(&mut inner.net, sample, levels, secs, elapsed);
        if levels.inventory {
            open.net.inventory(inner.facts.as_ref(), &inner.stability);
        }
        inner.stability = StabilityHour::default();
        if levels.connectivity
            || levels.traffic.counts()
            || levels.policy
            || levels.exit
            || levels.inventory
        {
            inner.dirty = true;
        }
        let before = inner.closed.len();
        inner.open_at(hour, instant);
        if inner.closed.len() != before {
            self.closed.notify_one();
        }
        Collecting {
            // Exit-node volumes come from the engine's traffic counters.
            traffic: levels.traffic.counts() || levels.exit,
            pairs: levels.traffic.group_pairs(),
            policy: levels.policy,
        }
    }

    /// What the device is, for the inventory domain.
    pub fn set_inventory(&self, facts: InventoryFacts) {
        self.inner().facts = Some(facts);
    }

    /// The reporting process started (`component`); `crashes` are the
    /// times (Unix seconds) of the crash files of each component found at
    /// start. Crashes of the previous run are counted once, into the
    /// first network bound.
    pub fn record_start(&self, component: u8, crashes: &[(u8, u64)]) {
        let mut inner = self.inner();
        inner.stability.starts = inner.stability.starts.saturating_add(1);
        if !inner
            .stability
            .crashes
            .iter()
            .any(|known| known.component == component)
        {
            inner.stability.crashes.push(ComponentCrashes {
                component,
                crashes: 0,
            });
        }
        inner.crashes.extend_from_slice(crashes);
        let inner = &mut *inner;
        if let Some(bound) = &inner.bound {
            count_crashes(&mut inner.stability, &mut inner.crashes, &bound.dir);
        }
    }

    /// Takes the coordinator's rule tags: admissions count for the rules
    /// they name.
    pub fn set_rule_tags(&self, tags: &RuleTags) {
        self.inner().net.set_tags(tags);
    }

    /// When the oldest closed hour may be sent.
    fn next_ready(&self) -> Option<Instant> {
        self.inner().closed.front().map(|hour| hour.ready_at)
    }

    /// The coordinator stored the hours up to `through`.
    pub fn acked(&self, through: HourStamp) {
        let mut inner = self.inner();
        let before = inner.closed.len();
        while inner
            .closed
            .front()
            .is_some_and(|hour| hour.report.hour <= through)
        {
            inner.closed.pop_front();
        }
        if inner.closed.len() != before {
            let reported = inner.in_flight_dropped;
            inner.dropped = inner.dropped.saturating_sub(reported);
            inner.in_flight_dropped = 0;
            inner.write();
        }
    }

    /// What this device holds and will send.
    #[must_use]
    pub fn preview(&self) -> AnalyticsPreview {
        let inner = self.inner();
        let open = inner.open.as_ref().and_then(|open| {
            let (levels, version) = inner.levels_for(open.hour);
            levels.any().then(|| open.report(levels, version))
        });
        AnalyticsPreview {
            policy: inner.policy.clone(),
            open,
            buffered: inner
                .closed
                .iter()
                .map(|hour| hour.report.clone())
                .collect(),
            dropped_hours: inner.dropped,
        }
    }

    fn blocked(&self, event: &BlockEvent<'_>) {
        let mut inner = self.inner();
        if inner.policy.is_none() {
            return;
        }
        let hour = HourStamp::of(event.at);
        let (level, _) = inner.level_for(hour);
        if !level.counts() {
            return;
        }
        let open = inner.open_at(hour, Instant::now());
        match event.pin {
            Some(pin) => {
                let count = open.lists.entry(*pin).or_default();
                *count = count.saturating_add(1);
                if level.domains() {
                    open.sketch.add(event.name, *pin);
                }
            }
            None if *event.source == BlockSource::Local => {
                open.counters.doh_blocked = open.counters.doh_blocked.saturating_add(1);
            }
            // A name of a rule: it is in no list to count it under.
            None => {}
        }
    }

    fn overridden(&self, entry: &str) {
        let mut inner = self.inner();
        if inner.policy.is_none() {
            return;
        }
        let hour = HourStamp::now();
        if !inner.level_for(hour).0.counts() {
            return;
        }
        let open = inner.open_at(hour, Instant::now());
        if let Some(count) = open.overrides.get_mut(entry) {
            *count = count.saturating_add(1);
        } else if open.overrides.len() < OVERRIDES_MAX {
            open.overrides.insert(entry.to_owned(), 1);
        }
    }
}

/// Counts the previous run's crashes into `stability`: those after its
/// last save of `dir`'s buffer (a minute at most before them); older ones
/// were counted by the run before. Without a buffer nothing was collected
/// then, and nothing is counted.
fn count_crashes(stability: &mut StabilityHour, crashes: &mut Vec<(u8, u64)>, dir: &StateDir) {
    if crashes.is_empty() {
        return;
    }
    let saved = std::fs::metadata(dir.path().join("analytics"))
        .and_then(|meta| meta.modified())
        .ok()
        .map(|at| unix_secs(at).saturating_sub(60));
    for (component, at) in crashes.drain(..) {
        if saved.is_some_and(|saved| i64::try_from(at).unwrap_or(i64::MAX) >= saved) {
            add_crash(stability, component);
        }
    }
}

/// The crash files in `dir`, as `(component, Unix seconds)`.
#[must_use]
pub fn crash_times(dir: &std::path::Path) -> Vec<(u8, u64)> {
    use acequia_core::control::analytics::{COMPONENT_APP, COMPONENT_SERVICE, COMPONENT_TUNNEL};
    acequia_ipc::diagnostics::crash::read(dir)
        .into_iter()
        .map(|report| {
            let component = if report.component.ends_with("tunnel") {
                COMPONENT_TUNNEL
            } else if report.component.ends_with("app") {
                COMPONENT_APP
            } else {
                COMPONENT_SERVICE
            };
            (component, report.time)
        })
        .collect()
}

fn add_crash(stability: &mut StabilityHour, component: u8) {
    match stability
        .crashes
        .iter_mut()
        .find(|known| known.component == component)
    {
        Some(known) => known.crashes = known.crashes.saturating_add(1),
        None => stability.crashes.push(ComponentCrashes {
            component,
            crashes: 1,
        }),
    }
}

/// The resolver's hook into [`Analytics`].
#[derive(Debug)]
struct Sink(Arc<Analytics>);

impl BlockSink for Sink {
    fn blocked(&self, event: &BlockEvent<'_>) {
        self.0.blocked(event);
    }

    fn overridden(&self, entry: &str) {
        self.0.overridden(entry);
    }
}

/// Follows the coordinator's analytics policy and sends closed hours as
/// they become due, one report at a time, each after the previous was
/// acknowledged. Ends with the session.
pub async fn report_analytics<S>(session: Arc<Session>, shared: Arc<S>)
where
    S: Borrow<Shared> + Send + Sync + ?Sized + 'static,
{
    let shared: &Shared = (*shared).borrow();
    let analytics = shared.analytics();
    let mut policy = session.analytics_policy();
    let mut tags = session.rule_tags();
    let mut coordinator = session.connected_coordinator();
    loop {
        if let Some(held) = tags.borrow_and_update().clone() {
            analytics.set_rule_tags(&held);
        }
        shared.set_coordinator(*coordinator.borrow_and_update());
        // Every round: a network bound since (its buffer loaded) gets the
        // policy the session holds; an unchanged one is left alone.
        let pushed = policy.borrow_and_update().clone();
        if let Some(pushed) = pushed
            && let Some(change) = analytics.set_policy(pushed, SystemTime::now())
        {
            shared.publish_analytics(change);
        }
        if let Some(report) = analytics.next_report(Instant::now()) {
            // The coordinator answers once its next flush stored the hours;
            // one that never does (over its rate, restarted) is asked again.
            match tokio::time::timeout(ACK_WAIT, session.report_analytics(report)).await {
                Ok(Ok(through)) => {
                    tracing::debug!(%through, "analytics hours acknowledged");
                    analytics.acked(through);
                    continue;
                }
                Ok(Err(RequestError::Ended)) => return,
                Ok(Err(error)) => tracing::debug!(%error, "analytics report not acknowledged"),
                Err(_elapsed) => {
                    tracing::debug!("analytics report unanswered; sending again later");
                }
            }
        }
        let wait = analytics
            .next_ready()
            .map_or(RECHECK, |ready| {
                ready.saturating_duration_since(Instant::now())
            })
            .clamp(Duration::from_millis(100), RECHECK);
        tokio::select! {
            changed = policy.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = analytics.closed.notified() => {}
            changed = tags.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            changed = coordinator.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = tokio::time::sleep(wait) => {}
        }
    }
}

#[cfg(test)]
mod tests;
