//! Metric primitives: counters, gauges and histograms whose labels are
//! `&'static str` values from closed sets, so a series can never carry an
//! address, a name or an id and the number of series is bounded by the
//! code.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// A monotonic counter.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    /// Adds one.
    pub fn inc(&self) {
        self.add(1);
    }

    /// Adds `n`.
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    /// The current value.
    #[must_use]
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// A value that goes up and down.
#[derive(Debug, Default)]
pub struct Gauge(AtomicI64);

impl Gauge {
    /// Sets the value.
    pub fn set(&self, value: i64) {
        self.0.store(value, Ordering::Relaxed);
    }

    /// Sets the value from a count.
    pub fn set_count(&self, value: usize) {
        self.set(i64::try_from(value).unwrap_or(i64::MAX));
    }

    /// Adds `delta` (negative to subtract).
    pub fn add(&self, delta: i64) {
        self.0.fetch_add(delta, Ordering::Relaxed);
    }

    /// The current value.
    #[must_use]
    pub fn get(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Counters keyed by `N` label values.
#[derive(Debug)]
pub struct CounterVec<const N: usize> {
    values: Mutex<BTreeMap<[&'static str; N], u64>>,
}

impl<const N: usize> Default for CounterVec<N> {
    fn default() -> Self {
        Self {
            values: Mutex::new(BTreeMap::new()),
        }
    }
}

impl<const N: usize> CounterVec<N> {
    /// Adds one to the series `labels`.
    pub fn inc(&self, labels: [&'static str; N]) {
        self.add(labels, 1);
    }

    /// Adds `n` to the series `labels`.
    pub fn add(&self, labels: [&'static str; N], n: u64) {
        let mut values = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        let value = values.entry(labels).or_default();
        *value = value.saturating_add(n);
    }

    /// The value of one series (0 when it never moved).
    #[must_use]
    pub fn get(&self, labels: [&'static str; N]) -> u64 {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&labels)
            .copied()
            .unwrap_or(0)
    }

    /// Every series, ordered by labels.
    #[must_use]
    pub fn snapshot(&self) -> Vec<([&'static str; N], u64)> {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(labels, value)| (*labels, *value))
            .collect()
    }
}

/// Bucket bounds in seconds for operations from a millisecond to a minute.
pub const SECONDS: &[f64] = &[
    0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];

/// Bucket bounds in bytes for control frames and netmaps, 1 KiB to 64 MiB.
pub const BYTES: &[f64] = &[
    1024.0,
    4096.0,
    16_384.0,
    65_536.0,
    131_072.0,
    524_288.0,
    1_048_576.0,
    4_194_304.0,
    16_777_216.0,
    67_108_864.0,
];

/// One histogram's observations.
#[derive(Clone, Debug, PartialEq)]
pub struct HistogramData {
    /// Observations at or below each bound (not cumulative; one extra
    /// slot for those above the last bound).
    pub buckets: Vec<u64>,
    /// Observations.
    pub count: u64,
    /// Their sum.
    pub sum: f64,
}

impl HistogramData {
    fn new(bounds: &[f64]) -> Self {
        Self {
            buckets: vec![0; bounds.len() + 1],
            count: 0,
            sum: 0.0,
        }
    }

    fn observe(&mut self, bounds: &[f64], value: f64) {
        let slot = bounds
            .iter()
            .position(|&bound| value <= bound)
            .unwrap_or(bounds.len());
        if let Some(bucket) = self.buckets.get_mut(slot) {
            *bucket += 1;
        }
        self.count += 1;
        self.sum += value;
    }
}

/// Histograms keyed by `N` label values, with fixed bucket bounds.
#[derive(Debug)]
pub struct HistogramVec<const N: usize> {
    bounds: &'static [f64],
    values: Mutex<BTreeMap<[&'static str; N], HistogramData>>,
}

impl<const N: usize> HistogramVec<N> {
    /// Histograms with these bucket bounds (increasing).
    #[must_use]
    pub const fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            values: Mutex::new(BTreeMap::new()),
        }
    }

    /// The bucket bounds.
    #[must_use]
    pub const fn bounds(&self) -> &'static [f64] {
        self.bounds
    }

    /// Records `value` in the series `labels`.
    pub fn observe(&self, labels: [&'static str; N], value: f64) {
        let mut values = self.values.lock().unwrap_or_else(PoisonError::into_inner);
        values
            .entry(labels)
            .or_insert_with(|| HistogramData::new(self.bounds))
            .observe(self.bounds, value);
    }

    /// Records a duration in seconds.
    pub fn observe_duration(&self, labels: [&'static str; N], elapsed: Duration) {
        self.observe(labels, elapsed.as_secs_f64());
    }

    /// Every series, ordered by labels.
    #[must_use]
    pub fn snapshot(&self) -> Vec<([&'static str; N], HistogramData)> {
        self.values
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(labels, data)| (*labels, data.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histograms_count_each_observation_once() {
        let histogram = HistogramVec::<0>::new(&[1.0, 2.0]);
        for value in [0.5, 1.0, 1.5, 3.0] {
            histogram.observe([], value);
        }
        let snapshot = histogram.snapshot();
        let [(_, data)] = snapshot.as_slice() else {
            panic!("one series");
        };
        assert_eq!(data.buckets, [2, 1, 1]);
        assert_eq!(data.count, 4);
        assert!((data.sum - 6.0).abs() < f64::EPSILON);
    }

    #[test]
    fn counters_keep_series_apart() {
        let counter = CounterVec::<1>::default();
        counter.inc(["a"]);
        counter.add(["b"], 3);
        counter.inc(["a"]);
        assert_eq!(counter.snapshot(), [(["a"], 2), (["b"], 3)]);
    }
}
