//! The latest service log lines in memory, for `Request::Logs`.
//!
//! Only `INFO` and above are kept (query names, addresses of DNS clients and
//! other details are logged at `DEBUG` and never land here), each line cut
//! to [`MAX_LINE`] bytes, at most [`LogRing::capacity`] lines.

use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

/// Longest line kept, in bytes.
pub const MAX_LINE: usize = 512;
/// Lines kept by default.
pub const DEFAULT_LINES: usize = 1000;

/// Ring of recent log lines.
#[derive(Debug)]
pub struct LogRing {
    lines: Mutex<VecDeque<String>>,
    capacity: usize,
}

impl Default for LogRing {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_LINES)
    }
}

impl LogRing {
    /// A ring keeping `capacity` lines (at least one).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            lines: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        }
    }

    /// Lines kept at most.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Appends a line, cut to [`MAX_LINE`] bytes, dropping the oldest when
    /// full.
    pub fn push(&self, mut line: String) {
        truncate(&mut line, MAX_LINE);
        let mut lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        if lines.len() == self.capacity {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    /// The last `count` lines, oldest first.
    #[must_use]
    pub fn tail(&self, count: usize) -> Vec<String> {
        let lines = self.lines.lock().unwrap_or_else(PoisonError::into_inner);
        let skip = lines.len().saturating_sub(count);
        lines.iter().skip(skip).cloned().collect()
    }

    /// A `tracing` layer feeding this ring with `INFO` and above.
    #[must_use]
    pub fn layer(self: &Arc<Self>) -> RingLayer {
        RingLayer {
            ring: Arc::clone(self),
            forward: None,
        }
    }
}

/// Where a [`RingLayer`] also hands each line it keeps, with its level
/// (the system log of a process without a console: logcat).
pub type Forward = Arc<dyn Fn(Level, &str) + Send + Sync>;

/// `tracing` layer writing into a [`LogRing`].
pub struct RingLayer {
    ring: Arc<LogRing>,
    forward: Option<Forward>,
}

impl fmt::Debug for RingLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RingLayer")
            .field("ring", &self.ring)
            .field("forward", &self.forward.is_some())
            .finish()
    }
}

impl RingLayer {
    /// Also hands every line kept to `forward`: where `tracing` events
    /// went before a subscriber was installed (logcat through `log`).
    #[must_use]
    pub fn forwarding(mut self, forward: Forward) -> Self {
        self.forward = Some(forward);
        self
    }
}

impl<S: Subscriber> Layer<S> for RingLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let metadata = event.metadata();
        // Greater means more verbose.
        if *metadata.level() > Level::INFO {
            return;
        }
        let seconds = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let mut fields = String::new();
        let mut visitor = LineVisitor {
            fields: &mut fields,
            message: None,
        };
        event.record(&mut visitor);
        let message = visitor.message.take().unwrap_or_default();
        if let Some(forward) = &self.forward {
            forward(
                *metadata.level(),
                &format!("{}: {message}{fields}", metadata.target()),
            );
        }
        let line = format!(
            "{seconds} {} {}: {message}{fields}",
            metadata.level(),
            metadata.target()
        );
        self.ring.push(line);
    }
}

struct LineVisitor<'a> {
    fields: &'a mut String,
    message: Option<String>,
}

impl Visit for LineVisitor<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            let _ = write!(self.fields, " {}={value}", field.name());
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }
}

fn truncate(line: &mut String, max: usize) {
    if line.len() <= max {
        return;
    }
    let mut end = max;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    line.truncate(end);
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;

    #[test]
    fn keeps_the_latest_lines_cut_to_size() {
        let ring = LogRing::with_capacity(3);
        for n in 0..5 {
            ring.push(format!("line {n}"));
        }
        assert_eq!(ring.tail(10), ["line 2", "line 3", "line 4"]);
        assert_eq!(ring.tail(1), ["line 4"]);
        ring.push("é".repeat(MAX_LINE));
        assert!(ring.tail(1)[0].len() <= MAX_LINE);
    }

    #[test]
    fn records_info_and_above_only() {
        let ring = Arc::new(LogRing::with_capacity(10));
        let subscriber = tracing_subscriber::registry().with(ring.layer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(peers = 3, "netmap applied");
            tracing::debug!(name = "secret.example", "query");
            tracing::warn!("careful");
        });
        let lines = ring.tail(10);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].ends_with("INFO acequia_tunnel::logs::tests: netmap applied peers=3"));
        assert!(lines[1].ends_with("WARN acequia_tunnel::logs::tests: careful"));
    }
}
