//! Loads the blocklists the netmap pins into the stub's filter, for the
//! desktop service and the phone tunnel alike.
//!
//! Lists come from the on-disk cache when their pinned hash is there and are
//! downloaded and verified otherwise (`acequia_dns::Fetcher`). The lists that
//! load are applied at once; the others are retried with exponential backoff
//! (1 minute up to 1 hour) until they load or the pinned set changes. The
//! previous filter stays active until its replacement is built, and cached
//! lists no longer pinned are pruned after each pass.
//!
//! A device whose memory is tight bounds the rules it holds
//! ([`BlocklistLimits::max_rules`], 8 bytes each in the filter): lists are
//! taken in the pinned order while they fit, and a list that does not fit
//! is reported as refused and not retried until the pins change.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::BlocklistRef;
use acequia_dns::{Fetcher, Filter, Resolver, UrlOrigin};
use acequia_ipc::BlocklistStatus;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// First retry delay of a list that failed to load.
const RETRY_MIN: Duration = Duration::from_secs(60);
/// Longest retry delay.
const RETRY_MAX: Duration = Duration::from_secs(3600);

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
        let loader = Loader {
            fetcher,
            limits,
            resolver,
            report,
        };
        let task = tokio::spawn(loader.run(receiver));
        Self { pins, task }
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
            changed
        });
    }
}

impl Drop for Blocklists {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// What the coordinator pinned for the node's filter.
#[derive(Debug, Default, Clone)]
struct Pinned {
    lists: BTreeSet<BlocklistRef>,
    allowed: BTreeSet<String>,
}

struct Loader {
    fetcher: Option<Fetcher>,
    limits: BlocklistLimits,
    resolver: Arc<Resolver>,
    report: Report,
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
    async fn run(self, mut pins: watch::Receiver<Pinned>) {
        let mut retry = RETRY_MIN;
        loop {
            let Pinned {
                lists: wanted,
                allowed,
            } = pins.borrow_and_update().clone();
            let failed = if let Some(fetcher) = &self.fetcher {
                self.load(fetcher, &wanted, &allowed).await
            } else {
                (self.report)(statuses(&wanted, |_| {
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
                () = tokio::time::sleep(retry) => {
                    retry = (retry * 2).min(RETRY_MAX);
                }
            }
        }
    }

    /// One pass: loads `wanted`, applies what loaded within the limits;
    /// `true` when a list failed and is worth retrying.
    async fn load(
        &self,
        fetcher: &Fetcher,
        wanted: &BTreeSet<BlocklistRef>,
        allowed: &BTreeSet<String>,
    ) -> bool {
        let mut lists = Vec::new();
        let mut outcomes = Vec::new();
        let mut held = 0usize;
        for reference in wanted {
            let outcome = match fetcher.load(reference).await {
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
        }
        let builder = lists
            .into_iter()
            .fold(Filter::builder(), acequia_dns::FilterBuilder::blocklist);
        let filter = builder
            .allow_domains(allowed.iter().map(String::as_str))
            .build();
        self.resolver.set_filter(filter);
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
        if let Err(error) = fetcher.prune(wanted).await {
            tracing::warn!(%error, "cannot prune the blocklist cache");
        }
        failed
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

    use super::*;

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
}
