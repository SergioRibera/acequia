//! Each replica's day for analytics (CON-6, `control.health`): peak
//! sessions, netmap updates and bytes, sync p50 and p95, the worst
//! revision lag, the p95 of transactions held, admin calls. Read from the
//! replica's own metrics as differences from the start of the UTC day, and
//! written as the replica's row of the day after each flush.

use crate::metrics::{HistogramData, Metrics, SessionState};

/// The day's starting point and what has been seen since.
#[derive(Debug, Default)]
pub(crate) struct ControlSample {
    day: Option<u32>,
    updates: u64,
    bytes: f64,
    sync: Vec<u64>,
    held: Vec<u64>,
    admin: u64,
    peak_sessions: i64,
    lag_max: i64,
}

fn merged(series: &[([&'static str; 1], HistogramData)], slots: usize) -> (Vec<u64>, f64) {
    let mut buckets = vec![0u64; slots];
    let mut sum = 0.0;
    for (_, data) in series {
        for (total, bucket) in buckets.iter_mut().zip(&data.buckets) {
            *total += bucket;
        }
        sum += data.sum;
    }
    (buckets, sum)
}

/// The value under which a share `q` of the observations fall, in
/// milliseconds, from non-cumulative buckets over `bounds` (seconds).
fn quantile_ms(buckets: &[u64], bounds: &[f64], q: f64) -> i64 {
    let total: u64 = buckets.iter().sum();
    if total == 0 {
        return 0;
    }
    #[expect(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "observation counts and bucket bounds well inside f64's range"
    )]
    let wanted = (total as f64 * q).ceil() as u64;
    let mut seen = 0;
    for (index, count) in buckets.iter().enumerate() {
        seen += count;
        if seen >= wanted {
            let bound = bounds
                .get(index)
                .or_else(|| bounds.last())
                .copied()
                .unwrap_or(0.0);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "bucket bounds are at most minutes"
            )]
            return (bound * 1_000.0).round() as i64;
        }
    }
    0
}

impl ControlSample {
    /// The replica's row of `day`, in [`acequia_core::control::admin::Dataset::ControlHealth`]'s
    /// metric order, from `metrics` and the transactions held (`held`,
    /// over `held_bounds`).
    pub(crate) fn sample(
        &mut self,
        day: u32,
        metrics: &Metrics,
        held_bounds: &[f64],
        held: &HistogramData,
    ) -> [i64; 8] {
        let updates: u64 = metrics
            .netmap_updates
            .snapshot()
            .iter()
            .map(|(_, n)| *n)
            .sum();
        let bytes = metrics
            .netmap_bytes
            .snapshot()
            .iter()
            .map(|(_, data)| data.sum)
            .sum::<f64>();
        let sync_bounds = metrics.sync_seconds.bounds();
        let (sync, _) = merged(&metrics.sync_seconds.snapshot(), sync_bounds.len() + 1);
        let admin: u64 = metrics.admin_calls.snapshot().iter().map(|(_, n)| *n).sum();
        if self.day != Some(day) {
            *self = Self {
                day: Some(day),
                updates,
                bytes,
                sync: sync.clone(),
                held: held.buckets.clone(),
                admin,
                peak_sessions: 0,
                lag_max: 0,
            };
        }
        let sessions =
            metrics.sessions(SessionState::Streaming) + metrics.sessions(SessionState::Waiting);
        self.peak_sessions = self.peak_sessions.max(sessions);
        let lag = metrics
            .revision_database
            .get()
            .saturating_sub(metrics.revision_applied.get())
            .max(0);
        self.lag_max = self.lag_max.max(lag);
        let since = |now: &[u64], base: &[u64]| -> Vec<u64> {
            now.iter()
                .enumerate()
                .map(|(index, n)| n.saturating_sub(base.get(index).copied().unwrap_or(0)))
                .collect()
        };
        let sync_day = since(&sync, &self.sync);
        let held_day = since(&held.buckets, &self.held);
        let count = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "bytes of one day's netmaps fit an i64"
        )]
        let day_bytes = (bytes - self.bytes).max(0.0).round() as i64;
        [
            self.peak_sessions,
            count(updates.saturating_sub(self.updates)),
            day_bytes,
            quantile_ms(&sync_day, sync_bounds, 0.5),
            quantile_ms(&sync_day, sync_bounds, 0.95),
            self.lag_max,
            quantile_ms(&held_day, held_bounds, 0.95),
            count(admin.saturating_sub(self.admin)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::quantile_ms;

    #[test]
    fn quantiles_read_bucket_bounds() {
        let bounds = [0.001, 0.01, 0.1];
        assert_eq!(quantile_ms(&[0, 0, 0, 0], &bounds, 0.5), 0);
        assert_eq!(quantile_ms(&[5, 4, 1, 0], &bounds, 0.5), 1);
        assert_eq!(quantile_ms(&[5, 4, 1, 0], &bounds, 0.95), 100);
        assert_eq!(quantile_ms(&[0, 0, 0, 3], &bounds, 0.5), 100);
    }
}
