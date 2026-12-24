//! Name filtering: blocklists, allowlist overrides and browser DoH bypass
//! handling. A [`Filter`] is immutable; the resolver swaps whole filters.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use acequia_core::control::DnsLevel;
use acequia_core::schedule::{Schedule, Timestamp};

use crate::blocklist::set::{NameHashes, RuleSet, hash_name, normalize};
use crate::blocklist::{BlockSource, Blocklist};

/// Name Firefox resolves to decide whether to enable its own DNS over HTTPS
/// ("canary domain"). Answering NXDOMAIN keeps Firefox on the system
/// resolver, and so on this stub, unless the user forced DoH on.
pub const FIREFOX_CANARY: &str = "use-application-dns.net";

/// Well-known public DNS over HTTPS / TLS endpoints browsers and apps use to
/// bypass the system resolver, plus Apple's iCloud Private Relay names
/// (blocking them makes Safari fall back to the network's resolver). Each
/// entry also covers its subdomains.
pub const DOH_ENDPOINTS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "dns64.dns.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "dns-family.adguard.com",
    "dns.mullvad.net",
    "doh.mullvad.net",
    "adblock.dns.mullvad.net",
    "dns.controld.com",
    "freedns.controld.com",
    "doh.dns.sb",
    "dns.alidns.com",
    "doh.pub",
    "dns.twnic.tw",
    "doh.xfinity.com",
    "dns.brahma.world",
    "doh.libredns.gr",
    "mask.icloud.com",
    "mask-h2.icloud.com",
];

/// How blocked names are answered.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum BlockResponse {
    /// `0.0.0.0` for A, `::` for AAAA, no data for other types. Clients
    /// treat the name as existing but unreachable and do not retry other
    /// resolvers.
    #[default]
    NullAddress,
    /// NXDOMAIN: the name does not exist.
    NxDomain,
}

/// What the DoH endpoints are attributed to.
static LOCAL: BlockSource = BlockSource::Local;

/// What blocks a name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Blocked<'a> {
    pub(crate) source: &'a BlockSource,
    /// The pinned hash of the list that holds the name, when one does.
    pub(crate) pin: Option<&'a [u8; 32]>,
    /// The rule itself holds the name and asks to tell of it.
    pub(crate) tell: bool,
}

/// What the filter decided for a name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Verdict<'a> {
    /// Resolve normally.
    Pass,
    /// Answer with the configured [`BlockResponse`]; the rule came from
    /// this source.
    Block(Blocked<'a>),
    /// Resolve normally: an allowed domain overrode a list that would
    /// have blocked the name; the entry, when one of this filter's
    /// allowed domains (not a list's own exception) did.
    Overridden(Option<&'a str>),
    /// The Firefox canary: always NXDOMAIN.
    Canary,
}

/// A verdict and whether it depends on the time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Decision<'a> {
    pub(crate) verdict: Verdict<'a>,
    /// A rule with hours or an end names it: an answer is not to be kept
    /// for longer than [`TIMED_TTL`].
    pub(crate) timed: bool,
}

/// Longest TTL, in seconds, of an answer a rule with hours or an end may
/// change.
pub const TIMED_TTL: u32 = 60;

/// The set of names the stub refuses to resolve.
///
/// Rules ([`FilterRule`]) say which lists and names apply, to block or to
/// allow, and when. The one closest to the device wins; between two as
/// close, allowing does. Public DNS-over-HTTPS endpoints stay blocked
/// whatever a rule allows.
#[derive(Clone, Debug)]
pub struct Filter {
    lists: Vec<Attributed>,
    rules: Vec<Compiled>,
    doh: RuleSet,
    response: BlockResponse,
    ttl: u32,
    /// What to add to this device's clock to have the coordinator's.
    clock_ahead: i64,
    /// Which rules apply, until when.
    moment: Arc<Mutex<Arc<Moment>>>,
}

/// A list's rules with what they are attributed to.
#[derive(Clone, Debug)]
struct Attributed {
    source: BlockSource,
    pin: Option<[u8; 32]>,
    rules: RuleSet,
    /// The list's own exceptions: allowed by a rule that blocks with it.
    exceptions: RuleSet,
}

/// A rule of a [`Filter`].
#[derive(Clone, Debug)]
pub struct FilterRule {
    /// What a name of `names` is attributed to when it blocks.
    pub label: String,
    /// Allows instead of blocking.
    pub allow: bool,
    /// How close to the device it was written.
    pub level: DnsLevel,
    /// Positions of the lists given to [`FilterBuilder::blocklist`].
    pub lists: Vec<usize>,
    /// Names, with their subdomains; what cannot be a name is skipped.
    pub names: Vec<String>,
    /// Also blocks the [`DOH_ENDPOINTS`].
    pub block_doh: bool,
    /// Hours it applies in; always when `None`.
    pub schedule: Option<Schedule>,
    /// When it ends (Unix seconds).
    pub until: Option<i64>,
    /// Asks to tell the person when it blocks a name of `names`.
    pub tell: bool,
}

#[derive(Clone, Debug)]
struct Compiled {
    source: BlockSource,
    allow: bool,
    level: DnsLevel,
    lists: Vec<usize>,
    names: Vec<(u64, Arc<str>)>,
    block_doh: bool,
    schedule: Option<Schedule>,
    until: Option<i64>,
    tell: bool,
}

impl Compiled {
    const fn timed(&self) -> bool {
        self.schedule.is_some() || self.until.is_some()
    }

    /// Whether it applies at `now`, and when that changes.
    fn state(&self, now: i64) -> (bool, Option<i64>) {
        if self.until.is_some_and(|until| until <= now) {
            return (false, None);
        }
        let Some(schedule) = &self.schedule else {
            return (true, self.until);
        };
        let at = Timestamp::from_unix_seconds(now);
        let next = schedule.next_change(at).map(Timestamp::as_unix_seconds);
        let active = schedule.is_active(at);
        // Closed until after its end is closed for good.
        let changes = match (next, self.until) {
            (Some(next), Some(until)) if active => Some(next.min(until)),
            (Some(next), Some(until)) => (next < until).then_some(next),
            (next, _) => next,
        };
        (active, changes)
    }
}

/// Which rules apply in `[from, to)`.
#[derive(Debug)]
struct Moment {
    from: i64,
    to: i64,
    active: Vec<bool>,
}

/// A rule that names a looked up name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Considered {
    /// Position of the rule in the order given.
    pub rule: usize,
    /// The list that holds the name; `None` when the rule itself does.
    pub list: Option<usize>,
    /// Lets the name through: the rule allows, or the list it blocks with
    /// makes an exception.
    pub allows: bool,
    /// The rule applies now.
    pub active: bool,
    /// It blocks a public DNS-over-HTTPS endpoint.
    pub doh: bool,
    level: DnsLevel,
}

impl Considered {
    /// Greater decides over smaller.
    const fn strength(&self) -> (bool, bool, DnsLevel, bool) {
        (self.active, self.doh, self.level, self.allows)
    }
}

/// Default TTL of blocked answers, seconds.
pub const DEFAULT_BLOCKED_TTL: u32 = 60;

impl Default for Filter {
    /// Blocks nothing but still answers the Firefox canary.
    fn default() -> Self {
        FilterBuilder::default().build()
    }
}

impl Filter {
    /// Starts a filter.
    #[must_use]
    pub fn builder() -> FilterBuilder {
        FilterBuilder::default()
    }

    /// How blocked names are answered.
    #[must_use]
    pub const fn response(&self) -> BlockResponse {
        self.response
    }

    /// TTL of blocked answers, seconds.
    #[must_use]
    pub const fn ttl(&self) -> u32 {
        self.ttl
    }

    /// Number of blocking rules, DoH endpoints included.
    #[must_use]
    pub fn block_rules(&self) -> usize {
        let doh = self.rules.iter().any(|rule| rule.block_doh);
        self.lists
            .iter()
            .map(|list| list.rules.len())
            .sum::<usize>()
            + if doh { self.doh.len() } else { 0 }
    }

    /// Whether each rule applies at `now` (Unix seconds of this device)
    /// and when that changes by itself, in the coordinator's time.
    #[must_use]
    pub fn states(&self, now: i64) -> Vec<(bool, Option<i64>)> {
        let now = now.saturating_add(self.clock_ahead);
        self.rules.iter().map(|rule| rule.state(now)).collect()
    }

    /// The rules in force at `now`, worked out again only when one starts
    /// or ends (or the clock went back).
    fn moment(&self, now: i64) -> Arc<Moment> {
        let mut held = self.moment.lock().unwrap_or_else(PoisonError::into_inner);
        if !(held.from..held.to).contains(&now) {
            let states: Vec<_> = self.rules.iter().map(|rule| rule.state(now)).collect();
            *held = Arc::new(Moment {
                from: now,
                to: states
                    .iter()
                    .filter_map(|(_, changes)| *changes)
                    .min()
                    .unwrap_or(i64::MAX),
                active: states.into_iter().map(|(active, _)| active).collect(),
            });
        }
        Arc::clone(&held)
    }

    /// The rules that name `name` at `now` (Unix seconds of this device),
    /// the one that decides first.
    #[must_use]
    pub fn consider(&self, name: &str, now: i64) -> Vec<Considered> {
        let Some(name) = normalize(name) else {
            return Vec::new();
        };
        let mut found = self.considered(&NameHashes::new(&name), now);
        // Stable: among equals the first rule stays first.
        found.sort_by_key(|one| std::cmp::Reverse(one.strength()));
        found
    }

    fn considered(&self, hashes: &NameHashes, now: i64) -> Vec<Considered> {
        let moment = self.moment(now.saturating_add(self.clock_ahead));
        // Each list is looked at once, whatever the rules that name it.
        let mut held: Vec<Option<(bool, bool)>> = vec![None; self.lists.len()];
        let mut found = Vec::new();
        for (index, rule) in self.rules.iter().enumerate() {
            let one = |list, allows, doh| Considered {
                rule: index,
                list,
                allows,
                active: moment.active.get(index).copied().unwrap_or_default(),
                doh,
                level: rule.level,
            };
            for &at in &rule.lists {
                let (Some(list), Some(held)) = (self.lists.get(at), held.get_mut(at)) else {
                    continue;
                };
                let (blocks, excepts) = *held.get_or_insert_with(|| {
                    (list.rules.matches(hashes), list.exceptions.matches(hashes))
                });
                if blocks {
                    found.push(one(Some(at), rule.allow, false));
                }
                if excepts && !rule.allow {
                    found.push(one(Some(at), true, false));
                }
            }
            if rule.entry(hashes).is_some() {
                found.push(one(None, rule.allow, false));
            }
            if rule.block_doh && self.doh.matches(hashes) {
                found.push(one(None, false, true));
            }
        }
        found
    }

    /// Decision for `name` (normalized: lowercase, no trailing dot) at
    /// `now` (Unix seconds of this device).
    pub(crate) fn check(&self, name: &str, now: i64) -> Decision<'_> {
        if name == FIREFOX_CANARY {
            return Decision {
                verdict: Verdict::Canary,
                timed: false,
            };
        }
        let hashes = NameHashes::new(name);
        let found = self.considered(&hashes, now);
        let rule_of = |one: &Considered| self.rules.get(one.rule);
        let timed = found
            .iter()
            .any(|one| rule_of(one).is_some_and(Compiled::timed));
        // Between two as strong, the one that asks to tell of the name.
        let rank = |one: &Considered| {
            let tells = one.list.is_none() && !one.doh && rule_of(one).is_some_and(|by| by.tell);
            (one.strength(), tells)
        };
        let mut winner: Option<&Considered> = None;
        for one in found.iter().filter(|one| one.active) {
            if winner.is_none_or(|best| rank(one) > rank(best)) {
                winner = Some(one);
            }
        }
        let verdict = match winner {
            None => Verdict::Pass,
            Some(one) if one.allows => {
                if found.iter().any(|other| other.active && !other.allows) {
                    let entry = match one.list {
                        None => rule_of(one).and_then(|rule| rule.entry(&hashes)),
                        Some(_) => None,
                    };
                    Verdict::Overridden(entry)
                } else {
                    Verdict::Pass
                }
            }
            Some(one) if one.doh => Verdict::Block(Blocked {
                source: &LOCAL,
                pin: None,
                tell: false,
            }),
            Some(one) => match (one.list.and_then(|at| self.lists.get(at)), rule_of(one)) {
                (Some(list), _) => Verdict::Block(Blocked {
                    source: &list.source,
                    pin: list.pin.as_ref(),
                    tell: false,
                }),
                (None, Some(rule)) => Verdict::Block(Blocked {
                    source: &rule.source,
                    pin: None,
                    tell: rule.tell,
                }),
                (None, None) => Verdict::Pass,
            },
        };
        Decision { verdict, timed }
    }
}

impl Compiled {
    /// The name of the rule that covers the one behind `hashes`.
    fn entry(&self, hashes: &NameHashes) -> Option<&str> {
        self.names
            .iter()
            .find(|(hash, _)| hashes.all().contains(hash))
            .map(|(_, name)| &**name)
    }
}

/// Builds a [`Filter`].
#[derive(Debug)]
pub struct FilterBuilder {
    lists: Vec<Blocklist>,
    rules: Vec<FilterRule>,
    allow: Vec<String>,
    block_doh: bool,
    response: BlockResponse,
    ttl: u32,
    clock_ahead: i64,
}

impl Default for FilterBuilder {
    fn default() -> Self {
        Self {
            lists: Vec::new(),
            rules: Vec::new(),
            allow: Vec::new(),
            block_doh: false,
            response: BlockResponse::default(),
            ttl: DEFAULT_BLOCKED_TTL,
            clock_ahead: 0,
        }
    }
}

/// A name that cannot be a filter rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{name}` is not a domain name with at least two labels")]
pub struct InvalidRuleName {
    /// The rejected name.
    pub name: String,
}

impl FilterBuilder {
    /// Applies `list`: to every name when no rule is given
    /// ([`FilterBuilder::rule`]), as the rules say otherwise.
    #[must_use]
    pub fn blocklist(mut self, list: Blocklist) -> Self {
        self.lists.push(list);
        self
    }

    /// Adds a rule. Lists no rule names do nothing.
    #[must_use]
    pub fn rule(mut self, rule: FilterRule) -> Self {
        self.rules.push(rule);
        self
    }

    /// Adds `seconds` to this device's clock when a rule asks the time.
    #[must_use]
    pub const fn clock_ahead(mut self, seconds: i64) -> Self {
        self.clock_ahead = seconds;
        self
    }

    /// Never blocks `domain` or its subdomains, whatever the lists say.
    ///
    /// # Errors
    ///
    /// [`InvalidRuleName`] when `domain` is not a valid name with at least
    /// two labels.
    pub fn allow(mut self, domain: &str) -> Result<Self, InvalidRuleName> {
        let name = normalize(domain).ok_or_else(|| InvalidRuleName {
            name: domain.to_owned(),
        })?;
        self.allow.push(name);
        Ok(self)
    }

    /// [`FilterBuilder::allow`] for each of `domains`, skipping names that
    /// cannot be rules (the coordinator validated them; one bad entry does
    /// not drop the rest).
    #[must_use]
    pub fn allow_domains<'a>(mut self, domains: impl IntoIterator<Item = &'a str>) -> Self {
        for domain in domains {
            if let Some(name) = normalize(domain) {
                self.allow.push(name);
            } else {
                tracing::debug!("allowed domain skipped: not a rule name");
            }
        }
        self
    }

    /// Blocks the [`DOH_ENDPOINTS`] so browsers cannot bypass the stub.
    #[must_use]
    pub const fn block_doh_endpoints(mut self, block: bool) -> Self {
        self.block_doh = block;
        self
    }

    /// How blocked names are answered.
    #[must_use]
    pub const fn response(mut self, response: BlockResponse) -> Self {
        self.response = response;
        self
    }

    /// TTL of blocked answers, seconds.
    #[must_use]
    pub const fn ttl(mut self, ttl: u32) -> Self {
        self.ttl = ttl;
        self
    }

    /// Makes the filter. Without rules, the lists and the endpoints are
    /// one that blocks and the allowed domains one that allows.
    #[must_use]
    pub fn build(self) -> Filter {
        let Self {
            lists,
            mut rules,
            allow,
            block_doh,
            response,
            ttl,
            clock_ahead,
        } = self;
        let always = |allow, lists, names, block_doh| FilterRule {
            label: String::new(),
            allow,
            level: DnsLevel::Group,
            lists,
            names,
            block_doh,
            schedule: None,
            until: None,
            tell: false,
        };
        if rules.is_empty() && (!lists.is_empty() || block_doh) {
            rules.push(always(
                false,
                (0..lists.len()).collect(),
                Vec::new(),
                block_doh,
            ));
        }
        if !allow.is_empty() {
            rules.push(always(true, Vec::new(), allow, false));
        }
        let sets = Self::sets(&lists, &rules);
        let lists = lists
            .into_iter()
            .zip(sets)
            .map(|(list, rules)| Attributed {
                source: list.source(),
                pin: list.pin().copied(),
                rules,
                exceptions: list.allow,
            })
            .collect();
        let rules = rules
            .into_iter()
            .map(|rule| Compiled {
                source: if rule.label.is_empty() {
                    BlockSource::Local
                } else {
                    BlockSource::List(rule.label.into())
                },
                allow: rule.allow,
                level: rule.level,
                lists: rule.lists,
                names: rule
                    .names
                    .iter()
                    .filter_map(|name| normalize(name))
                    .map(|name| (hash_name(&name), name.into()))
                    .collect(),
                block_doh: rule.block_doh && !rule.allow,
                schedule: rule.schedule,
                until: rule.until,
                tell: rule.tell && !rule.allow,
            })
            .collect();
        Filter {
            lists,
            rules,
            doh: RuleSet {
                exact: std::iter::empty().collect(),
                subtree: DOH_ENDPOINTS.iter().map(|name| hash_name(name)).collect(),
            },
            response,
            ttl,
            clock_ahead,
            moment: Arc::new(Mutex::new(Arc::new(Moment {
                from: 0,
                to: 0,
                active: Vec::new(),
            }))),
        }
    }

    /// The names each list blocks. Lists the same rules name share what
    /// repeats: it stays in the first of them only, which is the one a
    /// name is attributed to.
    fn sets(lists: &[Blocklist], rules: &[FilterRule]) -> Vec<RuleSet> {
        let mut alike: BTreeMap<Vec<usize>, Vec<usize>> = BTreeMap::new();
        for at in 0..lists.len() {
            let named_by = (0..rules.len())
                .filter(|&rule| rules[rule].lists.contains(&at))
                .collect();
            alike.entry(named_by).or_default().push(at);
        }
        let mut sets = vec![RuleSet::default(); lists.len()];
        for (named_by, members) in alike {
            if named_by.is_empty() {
                continue;
            }
            let held: Vec<&RuleSet> = members.iter().map(|&at| &lists[at].block).collect();
            for (at, set) in members.into_iter().zip(RuleSet::disjoint(&held)) {
                sets[at] = set;
            }
        }
        sets
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::BlocklistFormat;

    use super::*;

    fn list(content: &str) -> Blocklist {
        Blocklist::parse(BlocklistFormat::Domains, content.as_bytes())
    }

    #[test]
    fn canary_always_answers() {
        assert_eq!(
            Filter::default().check(FIREFOX_CANARY, 0).verdict,
            Verdict::Canary
        );
        assert_eq!(
            Filter::default().check("example.com", 0).verdict,
            Verdict::Pass
        );
    }

    /// Blocked by `source`, with nothing to tell.
    const fn by(source: &BlockSource) -> Verdict<'_> {
        Verdict::Block(Blocked {
            source,
            pin: None,
            tell: false,
        })
    }

    #[test]
    fn lists_merge_and_allowlist_overrides() {
        let filter = Filter::builder()
            .blocklist(list("ads.example\n"))
            .blocklist(list("tracker.example\nads.example\n"))
            .allow("ok.ads.example")
            .unwrap()
            .build();
        assert_eq!(filter.check("ads.example", 0).verdict, by(&LOCAL));
        assert_eq!(filter.check("x.tracker.example", 0).verdict, by(&LOCAL));
        assert_eq!(
            filter.check("ok.ads.example", 0).verdict,
            Verdict::Overridden(Some("ok.ads.example"))
        );
        assert_eq!(
            filter.check("deep.ok.ads.example", 0).verdict,
            Verdict::Overridden(Some("ok.ads.example"))
        );
        assert_eq!(filter.check("example", 0).verdict, Verdict::Pass);
        assert_eq!(filter.block_rules(), 2);
    }

    #[test]
    fn adblock_exceptions_override_other_lists() {
        let filter = Filter::builder()
            .blocklist(list("ads.example\n"))
            .blocklist(Blocklist::parse(
                BlocklistFormat::Adblock,
                b"@@||cdn.ads.example^\n",
            ))
            .build();
        assert_eq!(
            filter.check("cdn.ads.example", 0).verdict,
            Verdict::Overridden(None)
        );
        assert_eq!(filter.check("ads.example", 0).verdict, by(&LOCAL));
    }

    #[test]
    fn a_blocked_name_is_attributed_to_the_first_list_holding_it() {
        let first = BlockSource::List("https://one.example".into());
        let second = BlockSource::List("https://two.example".into());
        let filter = Filter::builder()
            .blocklist(list("ads.example\n").with_origin("https://one.example"))
            .blocklist(list("ads.example\ntracker.example\n").with_origin("https://two.example"))
            .block_doh_endpoints(true)
            .build();
        assert_eq!(filter.check("ads.example", 0).verdict, by(&first));
        assert_eq!(filter.check("x.tracker.example", 0).verdict, by(&second));
        assert_eq!(filter.check("dns.google", 0).verdict, by(&LOCAL));
        assert_eq!(filter.block_rules(), 2 + DOH_ENDPOINTS.len());
    }

    #[test]
    fn doh_endpoints_only_when_enabled() {
        assert_eq!(
            Filter::default().check("dns.google", 0).verdict,
            Verdict::Pass
        );
        let filter = Filter::builder().block_doh_endpoints(true).build();
        assert_eq!(filter.check("dns.google", 0).verdict, by(&LOCAL));
        assert_eq!(
            filter.check("mozilla.cloudflare-dns.com", 0).verdict,
            by(&LOCAL)
        );
        assert_eq!(filter.check("mask.icloud.com", 0).verdict, by(&LOCAL));
        let allowed = Filter::builder()
            .block_doh_endpoints(true)
            .allow("dns.google")
            .unwrap()
            .build();
        assert_eq!(
            allowed.check("dns.google", 0).verdict,
            by(&LOCAL),
            "allowing a name opens no way around the filter"
        );
    }

    #[test]
    fn invalid_allow_rule() {
        assert!(Filter::builder().allow("localhost").is_err());
    }

    fn rule(allow: bool, level: DnsLevel) -> FilterRule {
        FilterRule {
            label: "the rule".to_owned(),
            allow,
            level,
            lists: Vec::new(),
            names: Vec::new(),
            block_doh: false,
            schedule: None,
            until: None,
            tell: false,
        }
    }

    #[test]
    fn a_name_is_told_only_by_the_rule_that_asks_for_it() {
        let named = |tell, lists, level| FilterRule {
            names: vec!["games.example".to_owned()],
            lists,
            tell,
            ..rule(false, level)
        };
        let tells = |rules: Vec<FilterRule>, name: &str| {
            let filter = rules
                .into_iter()
                .fold(Filter::builder(), FilterBuilder::rule)
                .blocklist(list("games.example\nads.example\n"))
                .build();
            match filter.check(name, 0).verdict {
                Verdict::Block(by) => by.tell,
                Verdict::Pass | Verdict::Overridden(_) | Verdict::Canary => false,
            }
        };
        let quiet = || named(false, vec![0], DnsLevel::Group);
        let telling = || named(true, vec![0], DnsLevel::Group);
        assert!(!tells(vec![quiet()], "games.example"));
        assert!(tells(vec![telling()], "www.games.example"));
        assert!(tells(vec![quiet(), telling()], "games.example"));
        assert!(!tells(vec![telling()], "ads.example"), "its lists say it");
        assert!(
            !tells(
                vec![telling(), named(false, Vec::new(), DnsLevel::Person)],
                "games.example"
            ),
            "the closer rule decides, and it is quiet"
        );
    }

    fn blocked(filter: &Filter, name: &str, now: i64) -> bool {
        matches!(filter.check(name, now).verdict, Verdict::Block(..))
    }

    #[test]
    fn the_closest_rule_wins_and_allowing_breaks_ties() {
        use DnsLevel::{Everyone, Group, Person};
        let levels = [Everyone, Group, Person];
        for block in levels {
            for allow in levels {
                let filter = Filter::builder()
                    .blocklist(list("social.example\n"))
                    .rule(FilterRule {
                        lists: vec![0],
                        ..rule(false, block)
                    })
                    .rule(FilterRule {
                        names: vec!["social.example".to_owned()],
                        ..rule(true, allow)
                    })
                    .build();
                assert_eq!(
                    blocked(&filter, "www.social.example", 0),
                    block > allow,
                    "block for {block:?}, allow for {allow:?}"
                );
            }
        }
    }

    #[test]
    fn an_allow_with_a_list_lets_its_names_through() {
        let filter = Filter::builder()
            .blocklist(list("social.example\n"))
            .blocklist(list("social.example\nads.example\n"))
            .rule(FilterRule {
                lists: vec![0, 1],
                ..rule(false, DnsLevel::Group)
            })
            .rule(FilterRule {
                lists: vec![0],
                ..rule(true, DnsLevel::Person)
            })
            .build();
        assert!(!blocked(&filter, "social.example", 0));
        assert!(blocked(&filter, "ads.example", 0));
    }

    #[test]
    fn a_list_shared_with_a_closed_rule_still_blocks() {
        let filter = Filter::builder()
            .blocklist(list("a.example\n"))
            .blocklist(list("a.example\nb.example\n"))
            .rule(FilterRule {
                lists: vec![0],
                until: Some(100),
                ..rule(false, DnsLevel::Group)
            })
            .rule(FilterRule {
                lists: vec![1],
                ..rule(false, DnsLevel::Group)
            })
            .build();
        assert!(blocked(&filter, "a.example", 50));
        assert!(blocked(&filter, "a.example", 150));
    }

    #[test]
    fn hours_and_ends_open_and_close_by_themselves() {
        // Thursday 1970-01-01.
        let hours: Schedule = "thu 09:00-18:00 UTC".parse().unwrap();
        let hour = 3600;
        let filter = Filter::builder()
            .rule(FilterRule {
                names: vec!["social.example".to_owned()],
                schedule: Some(hours),
                until: Some(12 * hour),
                ..rule(false, DnsLevel::Group)
            })
            .build();
        for (now, expected) in [
            (0, false),
            (9 * hour - 1, false),
            (9 * hour, true),
            (12 * hour - 1, true),
            (12 * hour, false),
            (24 * 7 * hour + 10 * hour, false),
            // The clock goes back.
            (10 * hour, true),
        ] {
            assert_eq!(blocked(&filter, "social.example", now), expected, "{now}");
            assert!(filter.check("social.example", now).timed);
            assert!(!filter.check("other.example", now).timed);
        }
        assert_eq!(filter.states(0), [(false, Some(9 * hour))]);
        assert_eq!(filter.states(10 * hour), [(true, Some(12 * hour))]);
        assert_eq!(filter.states(13 * hour), [(false, None)]);
    }

    #[test]
    fn the_coordinator_s_clock_moves_the_hours() {
        let filter = Filter::builder()
            .clock_ahead(1000)
            .rule(FilterRule {
                names: vec!["social.example".to_owned()],
                until: Some(1500),
                ..rule(false, DnsLevel::Group)
            })
            .build();
        assert!(blocked(&filter, "social.example", 499));
        assert!(!blocked(&filter, "social.example", 500));
    }

    #[test]
    fn considered_rules_say_which_decides() {
        let filter = Filter::builder()
            .blocklist(list("social.example\n"))
            .rule(FilterRule {
                lists: vec![0],
                ..rule(false, DnsLevel::Group)
            })
            .rule(FilterRule {
                names: vec!["social.example".to_owned()],
                until: Some(10),
                ..rule(true, DnsLevel::Person)
            })
            .build();
        let order = |now| -> Vec<(usize, bool)> {
            filter
                .consider("WWW.social.example.", now)
                .iter()
                .map(|one| (one.rule, one.active))
                .collect()
        };
        assert_eq!(order(0), [(1, true), (0, true)]);
        assert_eq!(order(20), [(0, true), (1, false)]);
        assert_eq!(filter.consider("other.example", 0), []);
    }
}
