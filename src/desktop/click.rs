//! What a click on the tray icon means for the popover.

use std::time::{Duration, Instant};

/// Clicks this soon after the popover appeared belong to the one that opened
/// it: the second of a double click, or those made while it was being built.
const SAME_REQUEST: Duration = Duration::from_millis(500);

/// Pressing the button on the icon takes the focus from the popover, which
/// hides it before the click arrives with the release.
const SAME_PRESS: Duration = Duration::from_millis(300);

/// When the popover last appeared and last hid by itself.
#[derive(Clone, Copy, Default, Debug)]
pub(super) struct Clicks {
    shown: Option<Instant>,
    unfocused: Option<Instant>,
}

impl Clicks {
    /// The popover was put in front of the person.
    #[must_use]
    pub(super) const fn shown(now: Instant) -> Self {
        Self {
            shown: Some(now),
            unfocused: None,
        }
    }

    /// The popover hid because the focus went elsewhere.
    #[must_use]
    pub(super) const fn unfocused(self, now: Instant) -> Self {
        Self {
            unfocused: Some(now),
            ..self
        }
    }

    /// Whether a click at `now` leaves the popover shown.
    #[must_use]
    pub(super) fn shows(self, now: Instant, visible: bool) -> bool {
        let within = |since: Option<Instant>, limit| {
            since.is_some_and(|since| now.saturating_duration_since(since) < limit)
        };
        within(self.shown, SAME_REQUEST) || !(visible || within(self.unfocused, SAME_PRESS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    #[test]
    fn a_click_shows_a_hidden_popover_and_hides_a_shown_one() {
        let start = Instant::now();
        assert!(Clicks::default().shows(start, false));
        let clicks = Clicks::shown(start);
        assert!(!clicks.shows(start + ms(2_000), true));
    }

    #[test]
    fn repeated_clicks_while_it_opens_leave_it_shown() {
        let start = Instant::now();
        let clicks = Clicks::shown(start);
        assert!(clicks.shows(start + ms(1), true));
        assert!(clicks.shows(start + ms(200), true));
        // The second press took the focus and hid it.
        let clicks = clicks.unfocused(start + ms(150));
        assert!(clicks.shows(start + ms(250), false));
    }

    #[test]
    fn the_click_that_took_the_focus_closes_it() {
        let start = Instant::now();
        let hidden = start + ms(5_000);
        let clicks = Clicks::shown(start).unfocused(hidden);
        assert!(!clicks.shows(hidden + ms(100), false));
    }

    #[test]
    fn a_click_long_after_the_focus_left_shows_it() {
        let start = Instant::now();
        let hidden = start + ms(5_000);
        let clicks = Clicks::shown(start).unfocused(hidden);
        assert!(clicks.shows(hidden + ms(1_000), false));
    }
}
