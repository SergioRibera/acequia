//! Instants as people say them ("mañana a las 9:00"), on this device's
//! wall clock. The zone comes from the system through istmo.

use std::sync::{PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use acequia_core::schedule::{Schedule as Window, Timestamp};
use acequia_i18n::t;
use jiff::civil::Weekday;
use jiff::tz::TimeZone;
use jiff::{ToSpan, ZonedDateTime};

use super::types::Schedule;

/// The zone of this device, once the system told it.
static DEVICE: RwLock<Option<TimeZone>> = RwLock::new(None);

/// Follows the system's zone; a name the database lacks is ignored.
pub fn set_device_zone(name: &str) {
    match TimeZone::get(name) {
        Ok(zone) => *DEVICE.write().unwrap_or_else(PoisonError::into_inner) = Some(zone),
        Err(error) => log::warn!("time zone {name}: {error}"),
    }
}

/// Every zone a schedule can be in, sorted.
#[must_use]
pub fn zones() -> Vec<String> {
    jiff::tz::db()
        .available()
        .map(|name| name.to_string())
        .filter(|name| name.contains('/') || name == "UTC")
        .collect()
}

/// "9:00".
#[must_use]
pub fn time((hour, minute): (u8, u8)) -> String {
    format!("{hour}:{minute:02}")
}

/// An instant and the zone it is read in.
#[derive(Clone, Debug)]
pub struct Clock {
    now: i64,
    zone: TimeZone,
}

/// Whether a schedule is open, and when that changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opening {
    pub open: bool,
    pub changes_at: i64,
}

impl Clock {
    /// Now, where this device is.
    #[must_use]
    pub fn device() -> Self {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|since| i64::try_from(since.as_secs()).ok())
            .unwrap_or_default();
        let zone = DEVICE
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .unwrap_or(TimeZone::UTC);
        Self { now, zone }
    }

    /// `now` (Unix seconds) in `zone`, or in UTC when there is no such zone.
    #[must_use]
    pub fn at(now: i64, zone: &str) -> Self {
        Self {
            now,
            zone: TimeZone::get(zone).unwrap_or(TimeZone::UTC),
        }
    }

    /// The same instant on the wall clock of `zone`.
    #[must_use]
    pub fn in_zone(&self, zone: &str) -> Self {
        Self::at(self.now, zone)
    }

    /// Unix seconds.
    #[must_use]
    pub const fn now(&self) -> i64 {
        self.now
    }

    /// The zone's name.
    #[must_use]
    pub fn zone(&self) -> &str {
        self.zone.iana_name().unwrap_or("UTC")
    }

    fn read(&self, at: i64) -> Option<ZonedDateTime> {
        let at = jiff::Timestamp::from_second(at).ok()?;
        Some(at.to_zoned_datetime(self.zone.clone()))
    }

    /// "hoy a las 18:00", "el viernes a las 9:00", "el 30 de diciembre a
    /// las 9:00".
    #[must_use]
    pub fn moment(&self, at: i64) -> String {
        let (Some(at), Some(now)) = (self.read(at), self.read(self.now)) else {
            return String::new();
        };
        let time = format!("{}:{:02}", at.hour(), at.minute());
        let hour = i64::from(at.hour());
        let days = now
            .date()
            .until(at.date())
            .map_or(i32::MAX, |span| span.get_days());
        match days {
            -1 => t!("moment-yesterday", hour = hour, time = time),
            0 => t!("moment-today", hour = hour, time = time),
            1 => t!("moment-tomorrow", hour = hour, time = time),
            2..=6 => t!(
                "moment-weekday",
                day = weekday(at.weekday()),
                hour = hour,
                time = time
            ),
            _ => t!(
                "moment-date",
                day = i64::from(at.day()),
                month = month(at.month()),
                hour = hour,
                time = time
            ),
        }
    }

    /// "hasta las 18:00", "hasta mañana a las 9:00".
    #[must_use]
    pub fn until(&self, at: i64) -> String {
        if let Some((hour, time)) = self.today(at) {
            t!("moment-until-today", hour = hour, time = time)
        } else {
            t!("moment-until", moment = self.moment(at))
        }
    }

    /// "Vuelve a las 18:00".
    #[must_use]
    pub fn back(&self, at: i64) -> String {
        if let Some((hour, time)) = self.today(at) {
            t!("moment-back-today", hour = hour, time = time)
        } else {
            t!("moment-back", moment = self.moment(at))
        }
    }

    fn today(&self, at: i64) -> Option<(i64, String)> {
        let (at, now) = (self.read(at)?, self.read(self.now)?);
        (at.date() == now.date()).then(|| {
            (
                i64::from(at.hour()),
                format!("{}:{:02}", at.hour(), at.minute()),
            )
        })
    }

    /// The first instant of tomorrow.
    #[must_use]
    pub fn end_of_today(&self) -> i64 {
        self.read(self.now)
            .and_then(|now| now.checked_add(1.day()).ok())
            .and_then(|tomorrow| tomorrow.start_of_day().ok())
            .map_or(self.now + 86_400, |start| start.timestamp().as_second())
    }

    /// `at` as a form writes it: `2026-12-30` and `18:00`.
    #[must_use]
    pub fn written(&self, at: i64) -> (String, String) {
        self.read(at).map_or_else(Default::default, |at| {
            (
                at.date().to_string(),
                format!("{:02}:{:02}", at.hour(), at.minute()),
            )
        })
    }

    /// What [`Clock::written`] wrote, back.
    #[must_use]
    pub fn parse(&self, date: &str, time: (u8, u8)) -> Option<i64> {
        let date: jiff::civil::Date = date.trim().parse().ok()?;
        let hour = i8::try_from(time.0).ok()?;
        let minute = i8::try_from(time.1).ok()?;
        date.at(hour, minute, 0, 0)
            .to_zoned_datetime(self.zone.clone())
            .ok()
            .map(|at| at.timestamp().as_second())
    }

    /// Whether `schedule` is open now; `None` when it is not complete.
    #[must_use]
    pub fn opening(&self, schedule: &Schedule) -> Option<Opening> {
        let window = Window::try_from(&schedule.to_spec()).ok()?;
        let now = Timestamp::from_unix_seconds(self.now);
        Some(Opening {
            open: window.is_active(now),
            changes_at: window.next_change(now)?.as_unix_seconds(),
        })
    }
}

fn weekday(day: Weekday) -> &'static str {
    let names = weekday_names();
    let index = usize::try_from(day.to_monday_zero_offset()).unwrap_or_default();
    names.get(index).copied().unwrap_or_default()
}

/// Monday first, as they go inside a sentence.
fn weekday_names() -> [&'static str; 7] {
    [
        t!("moment-monday"),
        t!("moment-tuesday"),
        t!("moment-wednesday"),
        t!("moment-thursday"),
        t!("moment-friday"),
        t!("moment-saturday"),
        t!("moment-sunday"),
    ]
}

fn month(month: i8) -> &'static str {
    match month {
        1 => t!("moment-january"),
        2 => t!("moment-february"),
        3 => t!("moment-march"),
        4 => t!("moment-april"),
        5 => t!("moment-may"),
        6 => t!("moment-june"),
        7 => t!("moment-july"),
        8 => t!("moment-august"),
        9 => t!("moment-september"),
        10 => t!("moment-october"),
        11 => t!("moment-november"),
        _ => t!("moment-december"),
    }
}

/// "Lunes a viernes, 8:00 a 20:00".
#[must_use]
pub fn describe_schedule(schedule: &Schedule) -> String {
    let days = if schedule.days == [true, true, true, true, true, false, false] {
        t!("moment-weekdays").to_owned()
    } else if schedule.days.iter().all(|on| *on) {
        t!("moment-every-day").to_owned()
    } else {
        let picked: Vec<&str> = weekday_names()
            .into_iter()
            .zip(schedule.days)
            .filter_map(|(name, on)| on.then_some(name))
            .collect();
        capitalized(&picked.join(", "))
    };
    t!(
        "moment-window",
        days = days,
        from = time(schedule.from),
        to = time(schedule.to)
    )
}

/// `text` with its first letter in upper case.
#[must_use]
pub fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wednesday 23 December 2026, 15:00 in La Paz.
    const NOW: i64 = 1_798_052_400;

    fn clock() -> Clock {
        acequia_i18n::set_thread_language(Some(acequia_i18n::Lang::Es));
        Clock::at(NOW, "America/La_Paz")
    }

    #[test]
    fn moments_are_said_from_today() {
        let clock = clock();
        let hour = 3_600;
        assert_eq!(clock.moment(NOW + 3 * hour), "hoy a las 18:00");
        assert_eq!(clock.until(NOW + 3 * hour), "hasta las 18:00");
        assert_eq!(clock.back(NOW + 3 * hour), "Vuelve a las 18:00");
        assert_eq!(clock.moment(NOW + 10 * hour), "mañana a la 1:00");
        assert_eq!(clock.moment(NOW - 24 * hour), "ayer a las 15:00");
        assert_eq!(clock.until(NOW + 51 * hour), "hasta el viernes a las 18:00");
        assert_eq!(
            clock.back(NOW + 7 * 24 * hour),
            "Vuelve el 30 de diciembre a las 15:00"
        );
        assert_eq!(clock.end_of_today(), NOW + 9 * hour);
    }

    #[test]
    fn a_written_date_reads_back() {
        let clock = clock();
        let (date, time) = clock.written(NOW);
        assert_eq!((date.as_str(), time.as_str()), ("2026-12-23", "15:00"));
        assert_eq!(clock.parse(&date, (15, 0)), Some(NOW));
        assert_eq!(clock.parse("30/12", (15, 0)), None);
    }

    #[test]
    fn a_schedule_says_when_it_changes() {
        let clock = clock();
        let mut hours = Schedule {
            days: [true, true, true, true, true, false, false],
            from: (9, 0),
            to: (18, 0),
            zone: "America/La_Paz".to_owned(),
        };
        assert_eq!(describe_schedule(&hours), "Lunes a viernes, 9:00 a 18:00");
        let opening = clock.opening(&hours).unwrap();
        assert!(opening.open);
        assert_eq!(opening.changes_at, NOW + 3 * 3_600);
        hours.days = [false, false, true, false, false, true, false];
        assert_eq!(describe_schedule(&hours), "Miércoles, sábado, 9:00 a 18:00");
        hours.zone = "La Paz (UTC-4)".to_owned();
        assert_eq!(clock.opening(&hours), None);
    }

    #[test]
    fn zones_are_the_ones_the_coordinator_takes() {
        let zones = zones();
        assert!(zones.iter().any(|zone| zone == "America/La_Paz"));
        assert!(
            zones
                .iter()
                .all(|zone| zone.parse::<acequia_core::schedule::Zone>().is_ok())
        );
    }
}
