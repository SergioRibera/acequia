//! Loads the blocklists the netmap pins into the stub's filter, for the
//! desktop service and the phone tunnel alike.
//!
//! Lists come from the on-disk cache when their pinned hash is there and are
//! downloaded and verified otherwise (`acequia_dns::Fetcher`). The lists that
//! load are applied at once; the others are retried with exponential backoff
//! (1 minute up to 1 hour) until they load or the pinned set changes. A list
//! its URL no longer serves as pinned, or imported from a file, comes
//! from the coordinator's copy instead. The
//! previous filter stays active until its replacement is built; where there
//! is none, the names the rules write apply at once and the lists as they
//! load. Cached lists no longer pinned are pruned after each pass, once the
//! coordinator has said which ones are.
//!
//! A device whose memory is tight bounds the rules it holds
//! ([`BlocklistLimits::max_rules`], 8 bytes each in the filter): lists are
//! taken in the pinned order while they fit, and a list that does not fit
//! is reported as refused and not retried until the pins change.
//!
//! A coordinator with DNS rules sends them over the session
//! ([`DnsRules`]); they replace the netmap's lists and allowed names, and
//! the filter follows their hours by itself, by the coordinator's clock.

use std::borrow::Borrow;
use std::collections::BTreeSet;
use std::sync::{Arc, Weak};
use std::time::Duration;

use acequia_core::BlocklistRef;
use acequia_core::control::DnsRules;
use acequia_core::control::admin::{AdminCall, AdminError, AdminReply};
use acequia_core::schedule::Schedule;
use acequia_dns::{Blocklist, Fetcher, Filter, FilterBuilder, FilterRule, Resolver, UrlOrigin};
use acequia_ipc::BlocklistStatus;
use acequia_session::{AdminCallError, Session};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::status::Shared;

/// First retry delay of a list that failed to load.
const RETRY_MIN: Duration = Duration::from_secs(60);
/// Longest retry delay.
const RETRY_MAX: Duration = Duration::from_secs(3600);
/// Longest wait for one part of the coordinator's copy.
const PART_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause when the coordinator says the calls come too fast, and how many
/// in a row are taken.
const PART_PAUSE: Duration = Duration::from_secs(1);
const PART_WAITS: u32 = 30;
/// How often lists that loaded join the filter while others still download.
const PROGRESS: Duration = Duration::from_secs(2);
/// How far the clocks may drift apart before the filter is made again.
const CLOCK_SLACK_SECS: i64 = 5;

/// How much of the pinned lists a device takes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlocklistLimits {
    /// Most rules (blocking and exceptions together) the filter holds;
    /// `None` takes every list.
    pub max_rules: Option<usize>,
}

/// Where the loader reports the state of each pinned list.
pub type Report = Box<dyn Fn(Vec<BlocklistStatus>) + Send + Sync>;

/// The loader task.
#[derive(Debug)]
pub struct Blocklists {
    pins: watch::Sender<Pinned>,
    copies: watch::Sender<Option<Weak<Session>>>,
    task: JoinHandle<()>,
}

impl Blocklists {
    /// Starts the loader on the current tokio runtime; without a fetcher
    /// every pinned list is reported as unavailable.
    #[must_use]
    pub fn start(
        fetcher: Option<Fetcher>,
        limits: BlocklistLimits,
        resolver: Arc<Resolver>,
        report: Report,
    ) -> Self {
        let (pins, receiver) = watch::channel(Pinned::default());
        let (copies, copies_held) = watch::channel(None);
        let loader = Loader {
            fetcher,
            limits,
            resolver,
            report,
            told: false,
            blocking: false,
        };
        let task = tokio::spawn(loader.run(receiver, copies_held));
        Self { pins, copies, task }
    }

    /// What follows the coordinator's description of the lists.
    #[must_use]
    pub fn told(&self) -> Told {
        Told {
            pins: self.pins.clone(),
            copies: self.copies.clone(),
        }
    }

    /// Follows whether anything is blocked on this device.
    #[must_use]
    pub fn blocking(&self) -> Blocking {
        Blocking(self.pins.subscribe())
    }

    /// Forgets the lists: the device left its network.
    pub fn clear(&self) {
        self.copies.send_replace(None);
        self.pins.send_if_modified(|current| {
            let changed = *current != Pinned::default();
            *current = Pinned::default();
            changed
        });
    }

    /// Sets the pinned lists and the organization's allowed domains
    /// (never blocked, with their subdomains); nothing happens when they
    /// did not change.
    pub fn pin(&self, lists: &BTreeSet<BlocklistRef>, allowed: &BTreeSet<String>) {
        self.pins.send_if_modified(|current| {
            let changed = &current.lists != lists || &current.allowed != allowed;
            if changed {
                current.lists.clone_from(lists);
                current.allowed.clone_from(allowed);
            }
            changed && current.rules.is_none()
        });
    }
}

/// Whether the network blocks names on this device: a filter only works on
/// the names the system asks the stub for.
#[derive(Debug, Clone)]
pub struct Blocking(watch::Receiver<Pinned>);

impl Blocking {
    /// Whether some rule or list blocks, at any hour: which names go to the
    /// stub does not change with the hours of a rule.
    #[must_use]
    pub fn now(&self) -> bool {
        self.0.borrow().blocks()
    }

    /// Waits until the rules or lists change; `None` once the loader is
    /// gone.
    ///
    /// Cancel safe: a change missed by a dropped call is seen by the next.
    pub async fn changed(&mut self) -> Option<()> {
        self.0.changed().await.ok()
    }
}

impl Drop for Blocklists {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// What the coordinator pinned for the node's filter.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Pinned {
    lists: BTreeSet<BlocklistRef>,
    allowed: BTreeSet<String>,
    /// Also block public DNS-over-HTTPS.
    block_doh: bool,
    /// What replaces all of the above.
    rules: Option<Governed>,
}

/// The coordinator's rules and how far ahead its clock is, in seconds.
#[derive(Debug, Clone)]
struct Governed {
    rules: Arc<DnsRules>,
    /// Positions of the rules that tell.
    telling: BTreeSet<usize>,
    clock_ahead: i64,
}

/// Equal when the filter they make is.
impl PartialEq for Governed {
    fn eq(&self, other: &Self) -> bool {
        self.rules.lists == other.rules.lists
            && self.rules.rules == other.rules.rules
            && self.telling == other.telling
            && self.clock_ahead.abs_diff(other.clock_ahead) <= CLOCK_SLACK_SECS.unsigned_abs()
    }
}

impl Eq for Governed {}

impl Pinned {
    /// The lists to load.
    fn wanted(&self) -> BTreeSet<BlocklistRef> {
        self.rules.as_ref().map_or_else(
            || self.lists.clone(),
            |by| by.rules.lists.iter().cloned().collect(),
        )
    }

    /// Whether anything here blocks a name, whatever the time.
    fn blocks(&self) -> bool {
        self.rules.as_ref().map_or_else(
            || !self.lists.is_empty() || self.block_doh,
            |by| {
                by.rules.rules.iter().any(|rule| {
                    !rule.allows
                        && (!rule.lists.is_empty() || !rule.names.is_empty() || rule.block_doh)
                })
            },
        )
    }

    /// The filter over the lists that loaded.
    fn filter(&self, lists: Vec<Blocklist>) -> Filter {
        let Some(by) = &self.rules else {
            return lists
                .into_iter()
                .fold(Filter::builder(), FilterBuilder::blocklist)
                .allow_domains(self.allowed.iter().map(String::as_str))
                .block_doh_endpoints(self.block_doh)
                .build();
        };
        let at = |position: &u16| {
            let pin = &by.rules.lists.get(usize::from(*position))?.blake3;
            lists.iter().position(|list| list.pin() == Some(pin))
        };
        let rules: Vec<FilterRule> = by
            .rules
            .rules
            .iter()
            .take(DnsRules::MAX)
            .enumerate()
            .filter_map(|(position, rule)| {
                let schedule = match &rule.schedule {
                    None => None,
                    Some(spec) => match Schedule::try_from(spec) {
                        Ok(schedule) => Some(schedule),
                        // A zone this build does not know: blocking at all
                        // hours is the safe side, allowing is not.
                        Err(error) if !rule.allows => {
                            tracing::warn!(%error, "DNS rule with unreadable hours applies always");
                            None
                        }
                        Err(error) => {
                            tracing::warn!(%error, "DNS rule with unreadable hours left out");
                            return None;
                        }
                    },
                };
                Some(FilterRule {
                    label: rule.label.clone(),
                    allow: rule.allows,
                    level: rule.level,
                    lists: rule.lists.iter().filter_map(at).collect(),
                    names: rule.names.clone(),
                    block_doh: rule.block_doh,
                    schedule,
                    until: rule.until,
                    tell: by.telling.contains(&position),
                })
            })
            .collect();
        let builder = rules
            .into_iter()
            .fold(Filter::builder(), FilterBuilder::rule);
        lists
            .into_iter()
            .fold(builder, FilterBuilder::blocklist)
            .clock_ahead(by.clock_ahead)
            .build()
    }
}

/// Follows the coordinator's description of the lists.
#[derive(Debug, Clone)]
pub struct Told {
    pins: watch::Sender<Pinned>,
    copies: watch::Sender<Option<Weak<Session>>>,
}

impl Told {
    /// Hands what `session` says about the lists to `shared` and the
    /// loader, until the session ends.
    pub async fn follow<S>(self, session: Arc<Session>, shared: Arc<S>)
    where
        S: Borrow<Shared> + Send + Sync + ?Sized + 'static,
    {
        let mut lists = session.dns_lists();
        let mut rules = session.dns_rules();
        loop {
            let held = rules
                .has_changed()
                .unwrap_or_default()
                .then(|| rules.borrow_and_update().clone())
                .flatten();
            if let Some(held) = held {
                let rules = Arc::clone(&held.rules);
                let clock_ahead = rules.now.saturating_sub(crate::block_notices::unix_seconds(
                    std::time::SystemTime::now(),
                ));
                (*shared).borrow().set_dns_rules(&rules, clock_ahead);
                let governed = Some(Governed {
                    rules,
                    telling: held.telling.clone(),
                    clock_ahead,
                });
                self.pins.send_if_modified(|current| {
                    let changed = current.rules != governed;
                    if changed {
                        current.rules = governed;
                    }
                    changed
                });
            }
            let held = lists.borrow_and_update().clone();
            if let Some(held) = held {
                (*shared).borrow().set_dns_lists(&held);
                self.copies.send_if_modified(|current| {
                    let same = current
                        .as_ref()
                        .is_some_and(|current| current.ptr_eq(&Arc::downgrade(&session)));
                    *current = Some(Arc::downgrade(&session));
                    !same
                });
                self.pins.send_if_modified(|current| {
                    let changed = current.block_doh != held.block_doh;
                    current.block_doh = held.block_doh;
                    changed && current.rules.is_none()
                });
            }
            let changed = tokio::select! {
                changed = lists.changed() => changed,
                changed = rules.changed() => {
                    rules.mark_changed();
                    changed
                }
            };
            if changed.is_err() {
                return;
            }
        }
    }
}

/// Why the coordinator's copy of a list could not be had.
#[derive(Debug, thiserror::Error)]
enum CopyError {
    #[error(transparent)]
    Call(#[from] AdminCallError),
    #[error("the coordinator took too long to answer")]
    Timeout,
    #[error("the coordinator's answer is not the list")]
    Malformed,
}

/// The coordinator's copy of the list pinned as `blake3`, of `max` bytes
/// at most.
async fn copy_of(session: &Session, blake3: [u8; 32], max: u64) -> Result<Vec<u8>, CopyError> {
    let mut content = Vec::new();
    let mut index = 0;
    let mut waits = 0;
    loop {
        let call = AdminCall::DnsListPart { blake3, index };
        let answer = tokio::time::timeout(PART_TIMEOUT, session.admin(call))
            .await
            .map_err(|_elapsed| CopyError::Timeout)?;
        let part = match answer {
            Ok(AdminReply::DnsListPart(part)) => part,
            Ok(_) => return Err(CopyError::Malformed),
            Err(AdminCallError::Refused(AdminError::Limited)) if waits < PART_WAITS => {
                waits += 1;
                tokio::time::sleep(PART_PAUSE).await;
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        waits = 0;
        content.extend_from_slice(&part.data);
        if part.data.is_empty() || content.len() as u64 > max {
            return Err(CopyError::Malformed);
        }
        index += 1;
        if index >= part.count {
            return Ok(content);
        }
    }
}

struct Loader {
    fetcher: Option<Fetcher>,
    limits: BlocklistLimits,
    resolver: Arc<Resolver>,
    report: Report,
    /// The coordinator has said which lists the device wants. Until then
    /// the cached ones are not known to be old.
    told: bool,
    /// The last filter applied blocks something.
    blocking: bool,
}

/// How one list of a pass ended.
enum Outcome {
    Loaded {
        rules: u64,
    },
    /// Worth retrying (download, cache).
    Failed(String),
    /// Retrying brings the same answer until the pins change.
    Refused(String),
}

impl Loader {
    async fn run(
        mut self,
        mut pins: watch::Receiver<Pinned>,
        mut copies: watch::Receiver<Option<Weak<Session>>>,
    ) {
        let mut retry = RETRY_MIN;
        loop {
            let pinned = pins.borrow_and_update().clone();
            let copies_held = copies.borrow_and_update().clone();
            let failed = if let Some(fetcher) = self.fetcher.clone() {
                self.load(&fetcher, &pinned, copies_held).await
            } else {
                // Names of rules need no download.
                self.resolver.set_filter(pinned.filter(Vec::new()));
                (self.report)(statuses(&pinned.wanted(), |_| {
                    Outcome::Refused("blocklist downloads are unavailable".to_owned())
                }));
                false
            };
            if !failed {
                retry = RETRY_MIN;
                if pins.changed().await.is_err() {
                    return;
                }
                continue;
            }
            tracing::info!(
                retry_secs = retry.as_secs(),
                "retrying blocklists that failed to load"
            );
            tokio::select! {
                changed = pins.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    retry = RETRY_MIN;
                }
                // A session that can hand the coordinator's copies.
                changed = copies.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                () = tokio::time::sleep(retry) => {
                    retry = (retry * 2).min(RETRY_MAX);
                }
            }
        }
    }

    /// One pass: loads `wanted`, applies what loaded within the limits;
    /// `true` when a list failed and is worth retrying.
    async fn load(
        &mut self,
        fetcher: &Fetcher,
        pinned: &Pinned,
        copies: Option<Weak<Session>>,
    ) -> bool {
        let wanted = &pinned.wanted();
        let mut lists = Vec::new();
        let mut outcomes = Vec::new();
        let mut held = 0usize;
        // Nothing blocks yet: what is known applies without waiting for
        // downloads that may take minutes.
        let first = !self.blocking && pinned.blocks();
        if first {
            self.resolver.set_filter(pinned.filter(Vec::new()));
        }
        let mut applied = tokio::time::Instant::now();
        for reference in wanted {
            let loaded = match fetcher.load(reference).await {
                Ok(list) => Ok(list),
                Err(error) => {
                    self.load_copy(fetcher, reference, copies.as_ref(), error)
                        .await
                }
            };
            let outcome = match loaded {
                Ok(list) => {
                    let rules = list.block_rules().saturating_add(list.allow_rules());
                    match self.limits.max_rules {
                        Some(max) if held.saturating_add(rules) > max => {
                            tracing::warn!(
                                url = %UrlOrigin(&reference.url),
                                rules,
                                max,
                                "blocklist left out: over this device's rule budget"
                            );
                            Outcome::Refused(format!(
                                "{rules} rules do not fit this device's budget of {max}"
                            ))
                        }
                        _ => {
                            held = held.saturating_add(rules);
                            let blocking = list.block_rules() as u64;
                            // Blocked names are shown with the list's origin.
                            lists.push(list.with_origin(UrlOrigin(&reference.url).to_string()));
                            Outcome::Loaded { rules: blocking }
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(url = %UrlOrigin(&reference.url), %error, "blocklist not loaded");
                    Outcome::Failed(crate::error_chain(&error))
                }
            };
            outcomes.push((reference.url.clone(), outcome));
            // Held twice for a moment, which a tight memory cannot take.
            if first && self.limits.max_rules.is_none() && applied.elapsed() >= PROGRESS {
                self.resolver.set_filter(pinned.filter(lists.clone()));
                applied = tokio::time::Instant::now();
            }
        }
        self.resolver.set_filter(pinned.filter(lists));
        self.blocking = pinned.blocks();
        let failed = outcomes
            .iter()
            .any(|(_, outcome)| matches!(outcome, Outcome::Failed(_)));
        (self.report)(statuses(wanted, |url| {
            outcomes
                .iter()
                .position(|(seen, _)| seen == url)
                .map_or_else(
                    || Outcome::Failed("not loaded".to_owned()),
                    |at| outcomes.swap_remove(at).1,
                )
        }));
        self.told |= pinned.rules.is_some() || !wanted.is_empty();
        if self.told
            && let Err(error) = fetcher.prune(wanted).await
        {
            tracing::warn!(%error, "cannot prune the blocklist cache");
        }
        failed
    }
}

impl Loader {
    /// The coordinator's copy of a list that did not load, or why it did
    /// not.
    async fn load_copy(
        &self,
        fetcher: &Fetcher,
        reference: &BlocklistRef,
        copies: Option<&Weak<Session>>,
        error: acequia_dns::FetchError,
    ) -> Result<Blocklist, acequia_dns::FetchError> {
        let Some(session) = copies.and_then(Weak::upgrade) else {
            return Err(error);
        };
        let content = match copy_of(&session, reference.blake3, fetcher.max_bytes()).await {
            Ok(content) => content,
            Err(copy) => {
                tracing::debug!(url = %UrlOrigin(&reference.url), error = %copy, "no copy of the list");
                return Err(error);
            }
        };
        tracing::info!(url = %UrlOrigin(&reference.url), "blocklist taken from the coordinator");
        fetcher.load_content(reference, content).await
    }
}

/// What the status tells every local user about the pinned lists: each by
/// its origin only, since list URLs may carry access tokens.
fn statuses(
    wanted: &BTreeSet<BlocklistRef>,
    mut outcome: impl FnMut(&str) -> Outcome,
) -> Vec<BlocklistStatus> {
    wanted
        .iter()
        .map(|reference| {
            let origin = UrlOrigin(&reference.url).to_string();
            match outcome(&reference.url) {
                Outcome::Loaded { rules } => BlocklistStatus {
                    origin,
                    loaded: true,
                    rules,
                    error: None,
                },
                Outcome::Failed(error) | Outcome::Refused(error) => BlocklistStatus {
                    origin,
                    loaded: false,
                    rules: 0,
                    error: Some(error),
                },
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use acequia_core::BlocklistFormat;
    use acequia_core::control::{DnsLevel, DnsRule};

    use super::*;

    fn rule(allows: bool, names: &[&str]) -> DnsRule {
        DnsRule {
            label: "Rule".to_owned(),
            allows,
            level: DnsLevel::Everyone,
            lists: Vec::new(),
            names: names.iter().map(|&name| name.to_owned()).collect(),
            block_doh: false,
            schedule: None,
            until: None,
        }
    }

    fn governed(rules: Vec<DnsRule>) -> Pinned {
        Pinned {
            rules: Some(Governed {
                telling: BTreeSet::new(),
                rules: Arc::new(DnsRules {
                    now: 0,
                    lists: Vec::new(),
                    rules,
                }),
                clock_ahead: 0,
            }),
            ..Pinned::default()
        }
    }

    #[test]
    fn only_what_blocks_asks_for_every_name() {
        assert!(!Pinned::default().blocks());
        assert!(!governed(Vec::new()).blocks());
        assert!(!governed(vec![rule(true, &["example.com"])]).blocks());
        assert!(!governed(vec![rule(false, &[])]).blocks());
        assert!(governed(vec![rule(true, &[]), rule(false, &["example.com"])]).blocks());
        let doh = DnsRule {
            block_doh: true,
            ..rule(false, &[])
        };
        assert!(governed(vec![doh]).blocks());

        let lists = BTreeSet::from([BlocklistRef {
            url: "https://lists.example/ads".to_owned(),
            blake3: [1; 32],
            format: BlocklistFormat::Hosts,
        }]);
        let pinned = Pinned {
            lists: lists.clone(),
            ..Pinned::default()
        };
        assert!(pinned.blocks());
        // The rules replace the netmap's lists.
        let replaced = Pinned {
            lists,
            ..governed(Vec::new())
        };
        assert!(!replaced.blocks());
    }

    #[test]
    fn statuses_name_lists_by_origin_only() {
        let url = "https://reader:hunter2@lists.example:8443/feeds/ads.txt?token=s3cret";
        let wanted = BTreeSet::from([BlocklistRef {
            url: url.to_owned(),
            blake3: [1; 32],
            format: BlocklistFormat::Hosts,
        }]);
        let statuses = statuses(&wanted, |_| Outcome::Loaded { rules: 7 });
        let shown = format!("{statuses:?}");
        for secret in ["hunter2", "reader", "s3cret", "feeds"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(shown.contains("https://lists.example:8443"), "{shown}");
        assert_eq!(statuses.first().map(|status| status.rules), Some(7));
    }

    /// A restart hears of its rules after it starts: the lists it cached
    /// are still there then, and go once no rule wants them.
    #[tokio::test]
    async fn cached_lists_outlive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let content = b"ads.example\n".to_vec();
        let list = BlocklistRef {
            // Nothing answers there: only the cache has it.
            url: "https://127.0.0.1:1/ads.txt".to_owned(),
            blake3: *blake3::hash(&content).as_bytes(),
            format: BlocklistFormat::Domains,
        };
        let fetcher = Fetcher::new(acequia_dns::FetchConfig::new(dir.path())).unwrap();
        fetcher.load_content(&list, content).await.unwrap();
        let cached = || std::fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(cached(), 1);

        let mut loader = Loader {
            fetcher: Some(fetcher.clone()),
            limits: BlocklistLimits::default(),
            resolver: Arc::new(Resolver::new(
                acequia_dns::ResolverConfig::default(),
                acequia_dns::Upstreams::from(Vec::new()),
            )),
            report: Box::new(|_| ()),
            told: false,
            blocking: false,
        };
        assert!(!loader.load(&fetcher, &Pinned::default(), None).await);
        assert_eq!(cached(), 1);

        let mut pinned = governed(vec![DnsRule {
            lists: vec![0],
            ..rule(false, &["example.com"])
        }]);
        let by = pinned.rules.as_mut().unwrap();
        by.rules = Arc::new(DnsRules {
            lists: vec![list],
            ..DnsRules::clone(&by.rules)
        });
        assert!(!loader.load(&fetcher, &pinned, None).await);
        assert!(loader.blocking);
        assert_eq!(cached(), 1);

        assert!(!loader.load(&fetcher, &Pinned::default(), None).await);
        assert!(!loader.blocking);
        assert_eq!(cached(), 0);
    }
}
