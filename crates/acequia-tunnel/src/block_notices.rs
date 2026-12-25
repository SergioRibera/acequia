//! What the organization says about the lists the DNS filter applies: the
//! list a blocked name is shown under, and the notice a person gets when a
//! list that asks for it, or a rule that holds the name and asks for it,
//! blocks one.
//!
//! A page asks for dozens of names and programs retry in the background, so
//! notices are few: one per site every [`SITE_GAP`], one per list every
//! [`LIST_GAP`] and [`LIST_PER_HOUR`] an hour. The names stay on the
//! device: they reach only its administrators and operator
//! ([`acequia_ipc::Access::Account`]).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime};

use acequia_core::control::{DnsLevel, DnsListNote, DnsLists, DnsRule, DnsRules};
use acequia_core::schedule::{Schedule, Timestamp};
use acequia_dns::{BlockEvent, BlockSink, BlockSource};
use acequia_ipc::Event;
use acequia_ipc::dns_history::{BlockedByList, DnsListInfo, DnsRuleInfo};

use crate::status::{Audience, EventSink};

/// Between two notices of one site, whichever of its names is blocked.
const SITE_GAP: Duration = Duration::from_mins(15);
/// Between two notices of one list: what a page loads from other sites
/// comes with it.
const LIST_GAP: Duration = Duration::from_secs(10);
/// Notices of one list in an hour.
const LIST_PER_HOUR: usize = 20;
const HOUR: Duration = Duration::from_hours(1);
/// Sites remembered so as not to repeat them.
const SITES_KEPT: usize = 256;

/// The lists in words, and what was said of them.
#[derive(Debug, Default)]
struct Words {
    notes: HashMap<[u8; 32], (Arc<DnsListNote>, Arc<str>)>,
    /// When each list last spoke, within the hour.
    spoke: HashMap<String, VecDeque<SystemTime>>,
    sites: VecDeque<(String, SystemTime)>,
    rules: Arc<DnsRules>,
    clock_ahead: i64,
}

/// `at` in Unix seconds; 0 before 1970.
pub(crate) fn unix_seconds(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or_default()
}

/// The site `name` belongs to: its last two labels, or three under a short
/// one such as `co.uk`. A guess, enough to keep a page from telling of each
/// of its hosts.
fn site_of(name: &str) -> &str {
    let mut dots = name.rmatch_indices('.').map(|(at, _)| at);
    let (Some(last), Some(second)) = (dots.next(), dots.next()) else {
        return name;
    };
    let short = last - second - 1 <= 3;
    let cut = if short { dots.next() } else { Some(second) };
    cut.and_then(|at| name.get(at + 1..)).unwrap_or(name)
}

/// A rule in force.
struct InForce {
    /// When it stops, in the coordinator's time.
    until: Option<i64>,
}

/// `None` when `rule` is not in force at `now`, in the coordinator's time.
fn in_force(rule: &DnsRule, now: i64) -> Option<InForce> {
    if rule.until.is_some_and(|until| until <= now) {
        return None;
    }
    let Some(spec) = &rule.schedule else {
        return Some(InForce { until: rule.until });
    };
    let schedule = Schedule::try_from(spec).ok()?;
    let at = Timestamp::from_unix_seconds(now);
    schedule.is_active(at).then(|| {
        let closes = schedule.next_change(at).map(Timestamp::as_unix_seconds);
        InForce {
            until: closes.into_iter().chain(rule.until).min(),
        }
    })
}

impl Words {
    /// Whether to tell that `list` blocked `name` at `at`.
    fn may_tell(&mut self, list: &str, name: &str, at: SystemTime) -> bool {
        // A clock moved back counts as time passed.
        let recent = |then: SystemTime, within: Duration| {
            at.duration_since(then).is_ok_and(|ago| ago < within)
        };
        let site = site_of(name);
        self.sites.retain(|(_, then)| recent(*then, SITE_GAP));
        if self.sites.iter().any(|(seen, _)| seen == site) {
            return false;
        }
        let spoke = self.spoke.entry(list.to_owned()).or_default();
        spoke.retain(|then| recent(*then, HOUR));
        if spoke.len() >= LIST_PER_HOUR || spoke.back().is_some_and(|last| recent(*last, LIST_GAP))
        {
            return false;
        }
        spoke.push_back(at);
        if self.sites.len() == SITES_KEPT {
            self.sites.pop_front();
        }
        self.sites.push_back((site.to_owned(), at));
        true
    }
}

/// Names the lists for the history and tells the person.
#[derive(Debug)]
pub(crate) struct BlockNotices {
    words: Mutex<Words>,
    history: Arc<dyn BlockSink>,
    sink: Arc<OnceLock<Arc<dyn EventSink>>>,
}

impl BlockNotices {
    /// Hands blocked names to `history` under the name of their list, and
    /// notices to `sink`.
    pub(crate) fn new(
        history: Arc<dyn BlockSink>,
        sink: Arc<OnceLock<Arc<dyn EventSink>>>,
    ) -> Self {
        Self {
            words: Mutex::default(),
            history,
            sink,
        }
    }

    fn words(&self) -> std::sync::MutexGuard<'_, Words> {
        self.words.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tells the person that `list`, or the rule of that name, blocked
    /// `name`.
    fn tell(&self, name: &str, list: DnsListInfo) {
        if let Some(sink) = self.sink.get() {
            sink.publish(
                &Event::NameBlocked(Box::new(BlockedByList {
                    name: name.to_owned(),
                    list,
                })),
                |topics| topics.notices,
                Audience::Account,
            );
        }
    }

    /// The lists as the coordinator describes them now.
    pub(crate) fn set(&self, lists: &DnsLists) {
        self.words().notes = lists
            .lists
            .iter()
            .take(DnsLists::MAX)
            .map(|note| {
                let shown: Arc<str> = note.name.as_str().into();
                (note.blake3, (Arc::new(note.clone()), shown))
            })
            .collect();
    }

    /// The rules for this device, whose clock is `clock_ahead` seconds
    /// behind the coordinator's.
    pub(crate) fn set_rules(&self, rules: &Arc<DnsRules>, clock_ahead: i64) {
        let mut words = self.words();
        words.rules = Arc::clone(rules);
        words.clock_ahead = clock_ahead;
    }

    /// The rules in force at `now` (Unix seconds of this device).
    pub(crate) fn rules(&self, now: i64) -> Vec<DnsRuleInfo> {
        let words = self.words();
        let list_name = |at: &u16| {
            let list = words.rules.lists.get(usize::from(*at))?;
            Some(words.notes.get(&list.blake3)?.0.name.clone())
        };
        words
            .rules
            .rules
            .iter()
            .take(DnsRules::MAX)
            .filter_map(|rule| {
                let InForce { until } = in_force(rule, now.saturating_add(words.clock_ahead))?;
                Some(DnsRuleInfo {
                    label: rule.label.clone(),
                    allows: rule.allows,
                    personal: rule.level == DnsLevel::Person,
                    lists: rule.lists.iter().filter_map(list_name).collect(),
                    names: rule.names.clone(),
                    until: until.map(|at| at.saturating_sub(words.clock_ahead)),
                })
            })
            .collect()
    }

    /// The lists for the app, by name.
    pub(crate) fn lists(&self) -> Vec<DnsListInfo> {
        let mut lists: Vec<DnsListInfo> = self
            .words()
            .notes
            .values()
            .map(|(note, _)| DnsListInfo {
                name: note.name.clone(),
                reason: note.reason.clone(),
                requests: note.requests,
            })
            .collect();
        lists.sort_by(|a, b| a.name.cmp(&b.name));
        lists
    }
}

impl BlockSink for BlockNotices {
    fn blocked(&self, event: &BlockEvent<'_>) {
        let mut words = self.words();
        let Some((note, shown)) = event.pin.and_then(|pin| words.notes.get(pin)).cloned() else {
            let by = match event.source {
                BlockSource::List(label) if event.tell => Some(label),
                BlockSource::List(_) | BlockSource::Local => None,
            }
            .filter(|label| words.may_tell(label, event.name, event.at));
            drop(words);
            self.history.blocked(event);
            if let Some(label) = by {
                self.tell(
                    event.name,
                    DnsListInfo {
                        name: label.to_string(),
                        reason: String::new(),
                        requests: false,
                    },
                );
            }
            return;
        };
        let tell = note.notify && words.may_tell(&note.name, event.name, event.at);
        drop(words);
        self.history.blocked(&BlockEvent {
            source: &BlockSource::List(shown),
            ..*event
        });
        if tell {
            self.tell(
                event.name,
                DnsListInfo {
                    name: note.name.clone(),
                    reason: note.reason.clone(),
                    requests: note.requests,
                },
            );
        }
    }

    fn overridden(&self, entry: &str) {
        self.history.overridden(entry);
    }
}

#[cfg(test)]
mod tests {
    use acequia_dns::BlockHistory;
    use acequia_ipc::Topics;

    use super::*;

    #[derive(Debug, Default)]
    struct Heard(Mutex<Vec<String>>);

    impl EventSink for Heard {
        fn publish(&self, event: &Event, wants: fn(Topics) -> bool, audience: Audience) {
            assert!(matches!(audience, Audience::Account));
            assert!(!wants(Topics {
                state: true,
                peers: true,
                ..Topics::default()
            }));
            if let Event::NameBlocked(blocked) = event {
                self.0.lock().unwrap().push(blocked.name.clone());
            }
        }
    }

    fn note(pin: u8, name: &str, notify: bool) -> DnsListNote {
        DnsListNote {
            blake3: [pin; 32],
            name: name.to_owned(),
            reason: "Not at work".to_owned(),
            notify,
            requests: true,
        }
    }

    fn world() -> (Arc<BlockHistory>, Arc<Heard>, BlockNotices) {
        let history = Arc::new(BlockHistory::default());
        let heard = Arc::new(Heard::default());
        let sink = Arc::new(OnceLock::new());
        sink.set(Arc::clone(&heard) as Arc<dyn EventSink>).unwrap();
        let notices = BlockNotices::new(Arc::clone(&history) as Arc<dyn BlockSink>, sink);
        notices.set(&DnsLists {
            lists: vec![note(1, "Social", true), note(2, "Ads", false)],
            block_doh: false,
        });
        (history, heard, notices)
    }

    fn block(notices: &BlockNotices, pin: u8, name: &str, at: SystemTime) {
        notices.blocked(&BlockEvent {
            name,
            source: &BlockSource::List("https://lists.example".into()),
            pin: Some(&[pin; 32]),
            tell: false,
            at,
        });
    }

    #[test]
    fn only_lists_that_ask_for_it_tell_and_seldom() {
        let (_, heard, notices) = world();
        let start = SystemTime::now();
        let at = |secs| start + Duration::from_secs(secs);
        block(&notices, 1, "facebook.com", at(0));
        block(&notices, 1, "static.fbcdn.net", at(1));
        block(&notices, 2, "ads.example", at(2));
        block(&notices, 9, "unknown.example", at(3));
        block(&notices, 1, "www.facebook.com", at(120));
        block(&notices, 1, "tiktok.com", at(121));
        assert_eq!(*heard.0.lock().unwrap(), ["facebook.com", "tiktok.com"]);
        for n in 0..40 {
            block(&notices, 1, &format!("site{n}.example"), at(200 + n * 40));
        }
        assert_eq!(heard.0.lock().unwrap().len(), LIST_PER_HOUR);
        block(&notices, 1, "facebook.com", at(3 * 3600));
        assert_eq!(heard.0.lock().unwrap().len(), LIST_PER_HOUR + 1);
    }

    #[test]
    fn hosts_of_a_page_are_one_site() {
        for (name, site) in [
            ("example.com", "example.com"),
            ("www.example.com", "example.com"),
            ("a.b.example.com", "example.com"),
            ("shop.example.co.uk", "example.co.uk"),
            ("example.co.uk", "example.co.uk"),
            ("localhost", "localhost"),
        ] {
            assert_eq!(site_of(name), site, "{name}");
        }
    }

    #[test]
    fn a_rule_tells_of_its_own_names_only_when_asked_to() {
        let (history, heard, notices) = world();
        let now = SystemTime::now();
        for (name, tell) in [("games.example", true), ("quiet.example", false)] {
            notices.blocked(&BlockEvent {
                name,
                source: &BlockSource::List("No games".into()),
                pin: None,
                tell,
                at: now,
            });
        }
        assert_eq!(*heard.0.lock().unwrap(), ["games.example"]);
        assert_eq!(history.names(now).len(), 2);
    }

    #[test]
    fn blocked_names_are_kept_under_their_list() {
        let (history, _, notices) = world();
        let now = SystemTime::now();
        block(&notices, 1, "facebook.com", now);
        block(&notices, 9, "unknown.example", now);
        let sources: Vec<String> = ["facebook.com", "unknown.example"]
            .iter()
            .map(|name| {
                history
                    .names(now)
                    .into_iter()
                    .find(|held| held.name == *name)
                    .map(|held| format!("{:?}", held.source))
                    .unwrap()
            })
            .collect();
        assert!(sources[0].contains("Social"), "{sources:?}");
        assert!(sources[1].contains("lists.example"), "{sources:?}");
        assert_eq!(notices.lists().len(), 2);
    }
}
