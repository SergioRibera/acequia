//! What the coordinator itself sees for analytics: control sessions
//! (presence, CON-2, and the first session of each day, CON-1), the
//! answers to connects and lookups (CON-7) and explanations asked for
//! (POL-5). Kept per replica in memory and written by the next flush;
//! what a domain that was off for the hour does not allow is dropped then.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use acequia_core::control::admin::{Dataset, DatasetDomain};
use acequia_core::control::analytics::{DOMAIN_CONNECTIVITY, HourStamp};

use crate::analytics::metric::{Activity, Metrics, Values};
use crate::analytics::{ORG_TOTAL, SettingsHistory};

/// Why a control session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEnd {
    /// The node closed it, or the replica stopped.
    Closed,
    /// Nothing was heard for the session timeout.
    Silent,
    /// The device was revoked.
    Revoked,
    /// A newer session of the device took over.
    Superseded,
}

/// A live control session, as presence counts it.
#[derive(Clone, Debug)]
struct Live {
    device: [u8; 16],
    /// The organization total and the device's groups.
    cells: Vec<[u8; 16]>,
    bucket: u8,
    /// Seconds up to here are counted.
    accounted: i64,
}

/// One identified session, for the session task to end.
#[derive(Debug)]
pub struct Presence {
    id: u64,
    cells: Vec<[u8; 16]>,
    bucket: u8,
}

/// The replica's events waiting for the flush.
#[derive(Debug, Default)]
pub(crate) struct Events {
    metrics: Mutex<Metrics>,
    live: Mutex<HashMap<u64, Live>>,
    next: AtomicU64,
}

/// Adds the seconds of `[from, to)` to presence, split by hour.
fn accrue(metrics: &mut Metrics, live: &Live, from: i64, to: i64) {
    let mut at = from;
    while at < to {
        let hour = HourStamp::of_secs(at);
        let end = hour.next().start_secs().min(to);
        let secs = end - at;
        metrics.add(
            hour,
            &live.cells,
            Dataset::ConnectivityPresence,
            ("", ""),
            Values::of(&[secs]),
            Some(live.bucket),
        );
        metrics.add_sensitive(
            hour.day(),
            live.device,
            Dataset::ConnectivityPresenceDevice,
            ("", ""),
            Values::of(&[secs]),
            None,
        );
        at = end;
    }
}

impl Events {
    fn metrics(&self) -> std::sync::MutexGuard<'_, Metrics> {
        self.metrics.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn live(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Live>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A session of `device` was identified at `now`.
    pub(crate) fn start(
        &self,
        device: [u8; 16],
        groups: Vec<[u8; 16]>,
        bucket: u8,
        new: bool,
        now: i64,
    ) -> Presence {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let cells: Vec<[u8; 16]> = std::iter::once(ORG_TOTAL).chain(groups.clone()).collect();
        let hour = HourStamp::of_secs(now);
        let mut metrics = self.metrics();
        metrics.activity.push(Activity {
            device,
            hour,
            groups,
            bucket,
            new,
        });
        metrics.add(
            hour,
            &cells,
            Dataset::ConnectivityPresence,
            ("", ""),
            Values::of(&[0, 1]),
            Some(bucket),
        );
        metrics.add_sensitive(
            hour.day(),
            device,
            Dataset::ConnectivityPresenceDevice,
            ("", ""),
            Values::of(&[0, 1]),
            None,
        );
        drop(metrics);
        self.live().insert(
            id,
            Live {
                device,
                cells: cells.clone(),
                bucket,
                accounted: now,
            },
        );
        Presence { id, cells, bucket }
    }

    /// The session ended at `now`, for `why`.
    pub(crate) fn end(&self, presence: &Presence, why: SessionEnd, now: i64) {
        let Some(live) = self.live().remove(&presence.id) else {
            return;
        };
        let mut metrics = self.metrics();
        accrue(&mut metrics, &live, live.accounted, now);
        let ended = match why {
            SessionEnd::Closed | SessionEnd::Silent => [0, 0, 1, 0, 0],
            SessionEnd::Superseded => [0, 0, 1, 1, 0],
            SessionEnd::Revoked => [0, 0, 1, 0, 1],
        };
        metrics.add(
            HourStamp::of_secs(now),
            &live.cells,
            Dataset::ConnectivityPresence,
            ("", ""),
            Values::of(&ended),
            Some(live.bucket),
        );
    }

    /// A connect or lookup of a session was answered `outcome`.
    pub(crate) fn outcome(&self, presence: &Presence, outcome: &'static str, now: i64) {
        self.metrics().add(
            HourStamp::of_secs(now),
            &presence.cells,
            Dataset::ConnectOutcomes,
            (outcome, ""),
            Values::of(&[1]),
            Some(presence.bucket),
        );
    }

    /// An explanation was asked for: `verdict`, by an admin or a member
    /// about their own device (`view`).
    pub(crate) fn explained(&self, verdict: &'static str, view: &'static str, now: i64) {
        self.metrics().add(
            HourStamp::of_secs(now),
            &[ORG_TOTAL],
            Dataset::ExplainUsage,
            (verdict, view),
            Values::of(&[1]),
            None,
        );
    }

    /// Adds `values` to the organization's cell of `dataset` with `keys`
    /// in the hour of `now`: what the coordinator counts as it happens
    /// (admin calls, notices, sign-ins, previews, list refreshes, relays).
    pub(crate) fn count(
        &self,
        dataset: Dataset,
        keys: (&str, &str),
        values: Values,
        now: i64,
    ) {
        self.metrics().add(
            HourStamp::of_secs(now),
            &[ORG_TOTAL],
            dataset,
            keys,
            values,
            None,
        );
    }

    /// Adds `values` to `device`'s row of `dataset` for the day of `now`
    /// (per-device data: dropped at the flush unless the organization
    /// keeps it).
    pub(crate) fn count_device(
        &self,
        dataset: Dataset,
        device: [u8; 16],
        keys: (&str, &str),
        values: Values,
        now: i64,
    ) {
        self.metrics().add_sensitive(
            HourStamp::of_secs(now).day(),
            device,
            dataset,
            keys,
            values,
            None,
        );
    }

    /// Everything held, live sessions counted up to `now`, without what
    /// the settings did not allow for its hour.
    pub(crate) fn take(&self, settings: &SettingsHistory, now: i64) -> Metrics {
        let lives: Vec<Live> = {
            let mut live = self.live();
            live.values_mut()
                .map(|session| {
                    let copy = session.clone();
                    session.accounted = now.max(session.accounted);
                    copy
                })
                .collect()
        };
        let mut metrics = std::mem::take(&mut *self.metrics());
        for live in &lives {
            accrue(&mut metrics, live, live.accounted, now);
        }
        let connectivity =
            |hour: u32| settings.level_for_hour(DOMAIN_CONNECTIVITY, HourStamp(hour)) > 0;
        let allowed = |dataset: &str, hour: u32| match Dataset::ALL
            .iter()
            .find(|known| known.as_str() == dataset)
            .map(|known| known.domain())
        {
            Some(DatasetDomain::Connectivity) => connectivity(hour),
            Some(DatasetDomain::Always) => true,
            _ => false,
        };
        metrics.hourly.retain(|key, _| allowed(key.2, key.0));
        let always = |dataset: &str| {
            Dataset::ALL
                .iter()
                .any(|known| known.as_str() == dataset && known.domain() == DatasetDomain::Always)
        };
        metrics.sensitive.retain(|key, _| {
            let first = key.0.saturating_mul(24);
            if always(key.2) {
                // What the coordinator sees itself is kept per device
                // while the organization keeps per-device data now.
                settings.per_device_at(now)
            } else {
                connectivity(first) && settings.per_device_at(HourStamp(first).start_secs())
            }
        });
        metrics.owners.retain(|owner| {
            let hour = owner.0.saturating_mul(24);
            allowed(owner.2, hour) || connectivity(hour)
        });
        metrics
    }

    /// Sessions live now.
    pub(crate) fn live_sessions(&self) -> usize {
        self.live().len()
    }
}
