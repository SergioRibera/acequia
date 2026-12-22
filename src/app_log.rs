//! The app's own recent log lines, kept in memory for the diagnostics
//! report next to its crashes.
//!
//! The app logs through `log` (`env_logger` on desktop, logcat on Android);
//! [`install`] puts a [`RingLogger`] in front of that logger, which keeps
//! `INFO` and above of the app's own crates and `WARN` and above of
//! everything else (Freya, winit and istmo are chatty at `INFO`), each
//! line cut to [`MAX_LINE`] bytes, at most [`CAPACITY`] lines. Lines are
//! kept as logged: the report scrubs them with the same
//! `diagnostics::Redactor` as the rest of the app's part, which knows the
//! names to hide only when the report is made.

use std::collections::VecDeque;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use log::{Level, LevelFilter, Log, Metadata, Record, SetLoggerError};

/// Longest line kept, in bytes.
pub const MAX_LINE: usize = 512;
/// Lines kept.
pub const CAPACITY: usize = 500;

/// Bounded ring of log lines.
#[derive(Debug)]
pub struct AppLog {
    lines: Mutex<VecDeque<String>>,
    capacity: usize,
}

impl Default for AppLog {
    fn default() -> Self {
        Self::with_capacity(CAPACITY)
    }
}

impl AppLog {
    /// A ring keeping `capacity` lines (at least one).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            lines: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        }
    }

    /// Appends `line`, cut to [`MAX_LINE`] bytes, dropping the oldest
    /// line when full.
    pub fn push(&self, mut line: String) {
        if line.len() > MAX_LINE {
            let mut end = MAX_LINE;
            while !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
        }
        let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        if lines.len() == self.capacity {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    /// Keeps `record` when [`AppLog::keeps`] says so, as
    /// `<unix seconds> <LEVEL> <target>: <message>`.
    pub fn record(&self, record: &Record<'_>) {
        if !Self::keeps(record.metadata()) {
            return;
        }
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        self.push(format!(
            "{seconds} {} {}: {}",
            record.level(),
            record.target(),
            record.args()
        ));
    }

    /// Whether a line of `metadata` is kept: `INFO` and above of the
    /// app's crates, `WARN` and above of the rest.
    #[must_use]
    pub fn keeps(metadata: &Metadata<'_>) -> bool {
        let level = metadata.level();
        level <= Level::Warn || (level <= Level::Info && metadata.target().starts_with("acequia"))
    }

    /// The last `count` lines, oldest first.
    #[must_use]
    pub fn tail(&self, count: usize) -> Vec<String> {
        let lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        let skip = lines.len().saturating_sub(count);
        lines.iter().skip(skip).cloned().collect()
    }
}

/// The process's ring, filled once [`install`] ran.
static APP_LOG: LazyLock<AppLog> = LazyLock::new(AppLog::default);

/// The process's ring.
#[must_use]
pub fn app_log() -> &'static AppLog {
    &APP_LOG
}

/// A `log` logger keeping lines in the process's ring and handing every
/// record to `inner` as before.
#[derive(Debug)]
pub struct RingLogger<L> {
    inner: L,
}

impl<L: Log> Log for RingLogger<L> {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        AppLog::keeps(metadata) || self.inner.enabled(metadata)
    }

    fn log(&self, record: &Record<'_>) {
        APP_LOG.record(record);
        if self.inner.enabled(record.metadata()) {
            self.inner.log(record);
        }
    }

    fn flush(&self) {
        self.inner.flush();
    }
}

/// Installs `inner` (which logs up to `inner_max`) as the process's
/// logger behind the ring.
///
/// # Errors
///
/// When a logger was installed already.
pub fn install<L: Log + 'static>(inner: L, inner_max: LevelFilter) -> Result<(), SetLoggerError> {
    log::set_boxed_logger(Box::new(RingLogger { inner }))?;
    log::set_max_level(inner_max.max(LevelFilter::Info));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(ring: &AppLog, level: Level, target: &str, message: &str) {
        ring.record(
            &Record::builder()
                .level(level)
                .target(target)
                .args(format_args!("{message}"))
                .build(),
        );
    }

    #[test]
    fn keeps_the_apps_info_and_everyones_warnings() {
        let ring = AppLog::default();
        record(&ring, Level::Info, "acequia::backend", "connected");
        record(&ring, Level::Debug, "acequia::backend", "detail");
        record(&ring, Level::Info, "freya_core", "frame");
        record(&ring, Level::Warn, "winit", "surface lost");
        let lines = ring.tail(10);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].ends_with(" INFO acequia::backend: connected"));
        assert!(lines[1].ends_with(" WARN winit: surface lost"));
    }

    #[test]
    fn is_bounded_in_lines_and_bytes() {
        let ring = AppLog::with_capacity(3);
        for n in 0..5 {
            ring.push(format!("line {n}"));
        }
        assert_eq!(ring.tail(10), ["line 2", "line 3", "line 4"]);
        assert_eq!(ring.tail(1), ["line 4"]);
        ring.push("ñ".repeat(MAX_LINE));
        let long = ring.tail(1).remove(0);
        assert!(long.len() <= MAX_LINE && long.chars().all(|c| c == 'ñ'));
    }
}
