//! Time windows of rules (`@schedule`) and the instants they are evaluated
//! at: access rules by the coordinator, DNS rules by each device.
//!
//! A schedule is a weekly window in a time zone: `mon-fri 08:00-20:00
//! America/Argentina/Buenos_Aires`. Windows follow the wall clock of their
//! zone (daylight saving included); a window whose end is before its start
//! ends the next day. Zones come from the time zone database bundled with
//! the crate, so every coordinator replica computes the same boundaries.

use std::fmt;
use std::str::FromStr;

use jiff::civil::Date;
use jiff::tz::TimeZone;

use crate::control::admin::ScheduleSpec;

/// An instant, in whole seconds since the Unix epoch. Netmaps are a
/// function of the revision and its instant (`orgs.schedule_epoch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

impl Timestamp {
    /// The instant `seconds` after the Unix epoch.
    #[must_use]
    pub const fn from_unix_seconds(seconds: i64) -> Self {
        Self(seconds)
    }

    /// Seconds since the Unix epoch.
    #[must_use]
    pub const fn as_unix_seconds(self) -> i64 {
        self.0
    }

    fn jiff(self) -> Option<jiff::Timestamp> {
        jiff::Timestamp::from_second(self.0).ok()
    }
}

/// A day of the week.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    /// Monday.
    Mon,
    /// Tuesday.
    Tue,
    /// Wednesday.
    Wed,
    /// Thursday.
    Thu,
    /// Friday.
    Fri,
    /// Saturday.
    Sat,
    /// Sunday.
    Sun,
}

impl Weekday {
    /// Monday first.
    pub const ALL: [Self; 7] = [
        Self::Mon,
        Self::Tue,
        Self::Wed,
        Self::Thu,
        Self::Fri,
        Self::Sat,
        Self::Sun,
    ];

    const fn bit(self) -> u8 {
        1 << self as u8
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }

    fn of(date: Date) -> Self {
        let offset = usize::try_from(date.weekday().to_monday_zero_offset())
            .expect("invariant: weekday offsets are 0 to 6");
        Self::ALL[offset % 7]
    }
}

impl FromStr for Weekday {
    type Err = ScheduleError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|day| day.name() == text)
            .ok_or(ScheduleError::Malformed)
    }
}

/// A set of weekdays.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WeekdaySet(u8);

impl WeekdaySet {
    /// No day.
    pub const EMPTY: Self = Self(0);
    /// Every day.
    pub const ALL: Self = Self(0x7f);

    /// Whether `day` is in the set.
    #[must_use]
    pub const fn contains(self, day: Weekday) -> bool {
        self.0 & day.bit() != 0
    }

    /// The set with `day` added.
    #[must_use]
    pub const fn with(self, day: Weekday) -> Self {
        Self(self.0 | day.bit())
    }

    /// Whether the set holds no day.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The days of the set, Monday first.
    pub fn iter(self) -> impl Iterator<Item = Weekday> {
        Weekday::ALL
            .into_iter()
            .filter(move |&day| self.contains(day))
    }
}

impl FromIterator<Weekday> for WeekdaySet {
    fn from_iter<I: IntoIterator<Item = Weekday>>(days: I) -> Self {
        days.into_iter().fold(Self::EMPTY, Self::with)
    }
}

/// Days as `@schedule` writes them: runs of three or more days as a range
/// (`mon-fri`), other days one by one, comma separated, Monday first.
impl fmt::Display for WeekdaySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        let mut at = 0;
        while at < Weekday::ALL.len() {
            if !self.contains(Weekday::ALL[at]) {
                at += 1;
                continue;
            }
            let mut end = at;
            while end + 1 < Weekday::ALL.len() && self.contains(Weekday::ALL[end + 1]) {
                end += 1;
            }
            if !first {
                f.write_str(",")?;
            }
            first = false;
            if end - at >= 2 {
                write!(
                    f,
                    "{}-{}",
                    Weekday::ALL[at].name(),
                    Weekday::ALL[end].name()
                )?;
                at = end + 1;
            } else {
                f.write_str(Weekday::ALL[at].name())?;
                at += 1;
            }
        }
        Ok(())
    }
}

impl FromStr for WeekdaySet {
    type Err = ScheduleError;

    /// Parses `mon-fri`, `mon,wed,fri` or a mix; ranges go forward within
    /// one week.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut days = Self::EMPTY;
        for item in text.split(',') {
            match item.split_once('-') {
                Some((first, last)) => {
                    let (first, last): (Weekday, Weekday) = (first.parse()?, last.parse()?);
                    if first > last {
                        return Err(ScheduleError::Malformed);
                    }
                    days = Weekday::ALL
                        .into_iter()
                        .filter(|&day| first <= day && day <= last)
                        .fold(days, Self::with);
                }
                None => days = days.with(item.parse()?),
            }
        }
        Ok(days)
    }
}

/// A wall-clock time with minute precision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TimeOfDay(u16);

impl TimeOfDay {
    /// Midnight.
    pub const MIDNIGHT: Self = Self(0);

    /// Minutes since midnight.
    #[must_use]
    pub const fn minutes(self) -> u16 {
        self.0
    }

    /// The hour, 0 to 23.
    #[must_use]
    pub const fn hour(self) -> u8 {
        // At most 23: the value is below 1440.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "minutes below 1440 give hours below 24"
        )]
        let hour = (self.0 / 60) as u8;
        hour
    }

    /// The minute within the hour, 0 to 59.
    #[must_use]
    pub const fn minute(self) -> u8 {
        (self.0 % 60) as u8
    }
}

impl TryFrom<(u8, u8)> for TimeOfDay {
    type Error = ScheduleError;

    /// `(hour, minute)`, hours 0 to 23 and minutes 0 to 59.
    fn try_from((hour, minute): (u8, u8)) -> Result<Self, Self::Error> {
        if hour > 23 || minute > 59 {
            return Err(ScheduleError::Malformed);
        }
        Ok(Self(u16::from(hour) * 60 + u16::from(minute)))
    }
}

impl fmt::Display for TimeOfDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.hour(), self.minute())
    }
}

impl FromStr for TimeOfDay {
    type Err = ScheduleError;

    /// Parses `HH:MM`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (hour, minute) = text.split_once(':').ok_or(ScheduleError::Malformed)?;
        if hour.len() != 2 || minute.len() != 2 {
            return Err(ScheduleError::Malformed);
        }
        let hour = hour.parse().map_err(|_| ScheduleError::Malformed)?;
        let minute = minute.parse().map_err(|_| ScheduleError::Malformed)?;
        Self::try_from((hour, minute))
    }
}

/// An IANA time zone of the bundled database.
#[derive(Clone)]
pub struct Zone {
    name: String,
    tz: TimeZone,
}

impl Zone {
    /// The IANA name, as given.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl fmt::Debug for Zone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Zone").field(&self.name).finish()
    }
}

impl PartialEq for Zone {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Zone {}

impl std::hash::Hash for Zone {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}

impl FromStr for Zone {
    type Err = ScheduleError;

    /// Looks `name` up in the bundled time zone database. Names are case
    /// sensitive, as IANA writes them.
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        // The database also answers fixed offsets and `UTC` aliases in any
        // case; keep only names it lists exactly, so the stored text is
        // canonical.
        let tz = TimeZone::get(name).map_err(|_| ScheduleError::UnknownZone(name.to_owned()))?;
        if tz.iana_name() != Some(name) {
            return Err(ScheduleError::UnknownZone(name.to_owned()));
        }
        Ok(Self {
            name: name.to_owned(),
            tz,
        })
    }
}

/// A weekly time window: active on `days` from `from` to `to` in `zone`.
/// `to` before `from` means the window ends the next day.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Schedule {
    days: WeekdaySet,
    from: TimeOfDay,
    to: TimeOfDay,
    zone: Zone,
}

/// Why a schedule was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScheduleError {
    /// No day was chosen.
    #[error("a schedule needs at least one day")]
    NoDays,
    /// Start and end are the same time.
    #[error("a schedule cannot start and end at the same time")]
    EmptyWindow,
    /// The time zone is not in the database.
    #[error("unknown time zone {0}")]
    UnknownZone(String),
    /// The text is not `<days> <HH:MM>-<HH:MM> <zone>`.
    #[error("expected a schedule like `mon-fri 08:00-20:00 Europe/Madrid`")]
    Malformed,
}

impl ScheduleError {
    /// A fixed description, for errors that carry only static text.
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::NoDays => "a schedule needs at least one day",
            Self::EmptyWindow => "a schedule cannot start and end at the same time",
            Self::UnknownZone(_) => "unknown time zone",
            Self::Malformed => "expected a schedule like `mon-fri 08:00-20:00 Europe/Madrid`",
        }
    }
}

impl Schedule {
    /// A window on `days` from `from` to `to` in `zone`.
    ///
    /// # Errors
    ///
    /// [`ScheduleError::NoDays`] for an empty day set and
    /// [`ScheduleError::EmptyWindow`] when `from` equals `to`.
    pub fn new(
        days: WeekdaySet,
        from: TimeOfDay,
        to: TimeOfDay,
        zone: Zone,
    ) -> Result<Self, ScheduleError> {
        if days.is_empty() {
            return Err(ScheduleError::NoDays);
        }
        if from == to {
            return Err(ScheduleError::EmptyWindow);
        }
        Ok(Self {
            days,
            from,
            to,
            zone,
        })
    }

    /// Days the window starts on.
    #[must_use]
    pub const fn days(&self) -> WeekdaySet {
        self.days
    }

    /// Start time.
    #[must_use]
    pub const fn from(&self) -> TimeOfDay {
        self.from
    }

    /// End time; before [`Schedule::from`] when the window ends the next
    /// day.
    #[must_use]
    pub const fn to(&self) -> TimeOfDay {
        self.to
    }

    /// Time zone of the wall clock.
    #[must_use]
    pub const fn zone(&self) -> &Zone {
        &self.zone
    }

    /// The window in the form it travels in.
    #[must_use]
    pub fn to_spec(&self) -> ScheduleSpec {
        ScheduleSpec {
            days: self.days.0,
            from: self.from.0,
            to: self.to.0,
            zone: self.zone.name.clone(),
        }
    }

    const fn overnight(&self) -> bool {
        self.to.0 < self.from.0
    }

    /// Whether the window is open at `at`.
    #[must_use]
    pub fn is_active(&self, at: Timestamp) -> bool {
        let Some(at) = at.jiff() else {
            return false;
        };
        let local = self.zone.tz.to_datetime(at);
        // Hours and minutes of a civil time are never negative.
        let minute = u16::try_from(local.hour()).unwrap_or_default() * 60
            + u16::try_from(local.minute()).unwrap_or_default();
        let today = Weekday::of(local.date());
        if self.overnight() {
            let yesterday = local.date().yesterday().map(Weekday::of);
            (self.days.contains(today) && minute >= self.from.0)
                || (yesterday.is_ok_and(|day| self.days.contains(day)) && minute < self.to.0)
        } else {
            self.days.contains(today) && self.from.0 <= minute && minute < self.to.0
        }
    }

    /// The first instant after `after` at which [`Schedule::is_active`]
    /// changes; `None` only outside the representable range.
    #[must_use]
    pub fn next_change(&self, after: Timestamp) -> Option<Timestamp> {
        let state = self.is_active(after);
        let local = self.zone.tz.to_datetime(after.jiff()?).date();
        let mut candidates = Vec::with_capacity(32);
        let mut day = local.yesterday().ok()?;
        for _ in 0..10 {
            if self.days.contains(Weekday::of(day)) {
                let end_day = if self.overnight() {
                    day.tomorrow().ok()?
                } else {
                    day
                };
                for (date, time) in [(day, self.from), (end_day, self.to)] {
                    if let Some(instant) = self.instant(date, time)
                        && instant > after
                    {
                        candidates.push(instant);
                    }
                }
            }
            day = day.tomorrow().ok()?;
        }
        candidates.sort_unstable();
        candidates.dedup();
        let mut low = after;
        for candidate in candidates {
            if self.is_active(candidate) != state {
                return Some(self.first_change(low, candidate, state));
            }
            low = candidate;
        }
        None
    }

    /// The instant the wall clock of the zone reads `time` on `date`; in a
    /// daylight-saving gap, the instant the clock passes it.
    fn instant(&self, date: Date, time: TimeOfDay) -> Option<Timestamp> {
        let hour = i8::try_from(time.hour()).ok()?;
        let minute = i8::try_from(time.minute()).ok()?;
        let civil = date.at(hour, minute, 0, 0);
        let instant = self
            .zone
            .tz
            .to_ambiguous_timestamp(civil)
            .compatible()
            .ok()?;
        Some(Timestamp(instant.as_second()))
    }

    /// The first second in `(low, high]` whose activity differs from
    /// `state`, given that `low` has `state` and `high` does not. A gap in
    /// the wall clock can move the change before the candidate instant.
    fn first_change(&self, low: Timestamp, high: Timestamp, state: bool) -> Timestamp {
        let (mut low, mut high) = (low.0, high.0);
        while high - low > 1 {
            let mid = low + (high - low) / 2;
            if self.is_active(Timestamp(mid)) == state {
                low = mid;
            } else {
                high = mid;
            }
        }
        Timestamp(high)
    }
}

impl TryFrom<&ScheduleSpec> for Schedule {
    type Error = ScheduleError;

    /// Days beyond Sunday are ignored.
    fn try_from(spec: &ScheduleSpec) -> Result<Self, Self::Error> {
        let time = |minutes: u16| {
            if minutes < 24 * 60 {
                Ok(TimeOfDay(minutes))
            } else {
                Err(ScheduleError::Malformed)
            }
        };
        Self::new(
            WeekdaySet(spec.days & WeekdaySet::ALL.0),
            time(spec.from)?,
            time(spec.to)?,
            spec.zone.parse()?,
        )
    }
}

/// `<days> <HH:MM>-<HH:MM> <zone>`, as `@schedule` stores it.
impl fmt::Display for Schedule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {}-{} {}",
            self.days, self.from, self.to, self.zone.name
        )
    }
}

impl FromStr for Schedule {
    type Err = ScheduleError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut parts = text.split(' ').filter(|part| !part.is_empty());
        let (Some(days), Some(window), Some(zone), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(ScheduleError::Malformed);
        };
        let (from, to) = window.split_once('-').ok_or(ScheduleError::Malformed)?;
        Self::new(days.parse()?, from.parse()?, to.parse()?, zone.parse()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> Timestamp {
        Timestamp(text.parse::<jiff::Timestamp>().unwrap().as_second())
    }

    #[test]
    fn text_round_trips() {
        for text in [
            "mon-fri 08:00-20:00 America/Argentina/Buenos_Aires",
            "mon,wed 22:00-06:30 Europe/Madrid",
            "mon-wed,fri,sun 00:00-23:59 UTC",
            "sat,sun 10:00-12:00 Asia/Kolkata",
        ] {
            let schedule: Schedule = text.parse().unwrap();
            assert_eq!(schedule.to_string(), text);
        }
        assert_eq!(
            "mon,tue,wed,thu,fri 08:00-20:00 UTC"
                .parse::<Schedule>()
                .unwrap()
                .to_string(),
            "mon-fri 08:00-20:00 UTC"
        );
        for bad in [
            "",
            "mon 08:00-08:00 UTC",
            "fri-mon 08:00-20:00 UTC",
            "mon 8:00-20:00 UTC",
            "mon 08:00-24:00 UTC",
            "mon 08:00-20:00 Mars/Olympus",
            "mon 08:00-20:00 utc",
            "mon 08:00-20:00 UTC extra",
        ] {
            assert!(bad.parse::<Schedule>().is_err(), "{bad}");
        }
    }

    #[test]
    fn activity_follows_the_wall_clock() {
        // Buenos Aires is UTC-3 all year.
        let office: Schedule = "mon-fri 08:00-20:00 America/Argentina/Buenos_Aires"
            .parse()
            .unwrap();
        // Monday 2026-12-14.
        assert!(!office.is_active(at("2026-12-14T10:59:59Z")));
        assert!(office.is_active(at("2026-12-14T11:00:00Z")));
        assert!(office.is_active(at("2026-12-14T22:59:59Z")));
        assert!(!office.is_active(at("2026-12-14T23:00:00Z")));
        // Saturday.
        assert!(!office.is_active(at("2026-12-19T15:00:00Z")));
        assert_eq!(
            office.next_change(at("2026-12-14T12:00:00Z")),
            Some(at("2026-12-14T23:00:00Z"))
        );
        // Friday evening to Monday morning.
        assert_eq!(
            office.next_change(at("2026-12-18T23:00:00Z")),
            Some(at("2026-12-21T11:00:00Z"))
        );

        let night: Schedule = "fri 22:00-06:00 UTC".parse().unwrap();
        assert!(night.is_active(at("2026-12-18T23:00:00Z")));
        assert!(night.is_active(at("2026-12-19T05:59:00Z")));
        assert!(!night.is_active(at("2026-12-19T06:00:00Z")));
        assert!(!night.is_active(at("2026-12-17T23:00:00Z")));
        assert_eq!(
            night.next_change(at("2026-12-18T23:00:00Z")),
            Some(at("2026-12-19T06:00:00Z"))
        );
    }

    #[test]
    fn daylight_saving_moves_boundaries() {
        // Madrid moves from UTC+1 to UTC+2 on 2027-03-28 at 02:00 local.
        let early: Schedule = "sun 02:30-04:00 Europe/Madrid".parse().unwrap();
        // 02:30 does not exist that day: the window opens when the clock
        // jumps to 03:00 (01:00 UTC).
        assert_eq!(
            early.next_change(at("2027-03-27T12:00:00Z")),
            Some(at("2027-03-28T01:00:00Z"))
        );
        assert_eq!(
            early.next_change(at("2027-03-28T01:30:00Z")),
            Some(at("2027-03-28T02:00:00Z"))
        );
    }
}
