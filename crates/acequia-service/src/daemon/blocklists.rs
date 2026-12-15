//! Loads the blocklists the netmap pins into the stub's filter.
//!
//! Lists come from the on-disk cache when their pinned hash is there and are
//! downloaded and verified otherwise (`acequia_dns::Fetcher`). The lists that
//! load are applied at once; the others are retried with exponential backoff
//! (1 minute up to 1 hour) until they load or the pinned set changes. The
//! previous filter stays active until its replacement is built, and cached
//! lists no longer pinned are pruned after each pass.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::BlocklistRef;
use acequia_dns::{Fetcher, Filter, Resolver, UrlOrigin};
use acequia_ipc::BlocklistStatus;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::Shared;

/// First retry delay of a list that failed to load.
const RETRY_MIN: Duration = Duration::from_secs(60);
/// Longest retry delay.
const RETRY_MAX: Duration = Duration::from_secs(3600);

/// The loader task.
#[derive(Debug)]
pub(crate) struct Blocklists {
    pins: watch::Sender<BTreeSet<BlocklistRef>>,
    task: JoinHandle<()>,
}

impl Blocklists {
    /// Starts the loader; without a fetcher every pinned list is reported
    /// as unavailable.
    pub(crate) fn start(
        fetcher: Option<Fetcher>,
        resolver: Arc<Resolver>,
        shared: Arc<Shared>,
    ) -> Self {
        let (pins, receiver) = watch::channel(BTreeSet::new());
        let task = tokio::spawn(run(fetcher, resolver, shared, receiver));
        Self { pins, task }
    }

    /// Sets the pinned lists; nothing happens when they did not change.
    pub(crate) fn pin(&self, lists: &BTreeSet<BlocklistRef>) {
        self.pins.send_if_modified(|current| {
            let changed = current != lists;
            if changed {
                current.clone_from(lists);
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

async fn run(
    fetcher: Option<Fetcher>,
    resolver: Arc<Resolver>,
    shared: Arc<Shared>,
    mut pins: watch::Receiver<BTreeSet<BlocklistRef>>,
) {
    let mut retry = RETRY_MIN;
    loop {
        let wanted = pins.borrow_and_update().clone();
        let failed = if let Some(fetcher) = &fetcher {
            load(fetcher, &resolver, &shared, &wanted).await
        } else {
            report(&shared, &wanted, &[], |_| {
                Some("blocklist downloads are unavailable".to_owned())
            });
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

/// One pass: loads `wanted`, applies what loaded; `true` when a list failed.
async fn load(
    fetcher: &Fetcher,
    resolver: &Resolver,
    shared: &Shared,
    wanted: &BTreeSet<BlocklistRef>,
) -> bool {
    let mut lists = Vec::new();
    let mut loaded = Vec::new();
    let mut failures = Vec::new();
    for reference in wanted {
        match fetcher.load(reference).await {
            Ok(list) => {
                loaded.push((reference.url.clone(), list.block_rules() as u64));
                lists.push(list);
            }
            Err(error) => {
                tracing::warn!(url = %UrlOrigin(&reference.url), %error, "blocklist not loaded");
                failures.push((reference.url.clone(), error_chain(&error)));
            }
        }
    }
    let filter = lists
        .into_iter()
        .fold(Filter::builder(), acequia_dns::FilterBuilder::blocklist)
        .build();
    resolver.set_filter(filter);
    report(shared, wanted, &loaded, |url| {
        failures
            .iter()
            .find(|(failed, _)| failed == url)
            .map(|(_, error)| error.clone())
    });
    if let Err(error) = fetcher.prune(wanted).await {
        tracing::warn!(%error, "cannot prune the blocklist cache");
    }
    !failures.is_empty()
}

fn report(
    shared: &Shared,
    wanted: &BTreeSet<BlocklistRef>,
    loaded: &[(String, u64)],
    error: impl Fn(&str) -> Option<String>,
) {
    let statuses = statuses(wanted, loaded, error);
    shared.update(|core| core.dns.blocklists = statuses);
    shared.publish_state();
}

/// What the status tells every local user about the pinned lists: each by
/// its origin only, since list URLs may carry access tokens.
fn statuses(
    wanted: &BTreeSet<BlocklistRef>,
    loaded: &[(String, u64)],
    error: impl Fn(&str) -> Option<String>,
) -> Vec<BlocklistStatus> {
    wanted
        .iter()
        .map(|reference| {
            let rules = loaded
                .iter()
                .find(|(url, _)| *url == reference.url)
                .map(|(_, rules)| *rules);
            BlocklistStatus {
                origin: UrlOrigin(&reference.url).to_string(),
                loaded: rules.is_some(),
                rules: rules.unwrap_or(0),
                error: error(&reference.url),
            }
        })
        .collect()
}

pub(crate) use acequia_tunnel::error_chain;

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
        let statuses = statuses(&wanted, &[(url.to_owned(), 7)], |_| None);
        let shown = format!("{statuses:?}");
        for secret in ["hunter2", "reader", "s3cret", "feeds"] {
            assert!(!shown.contains(secret), "{shown}");
        }
        assert!(shown.contains("https://lists.example:8443"), "{shown}");
        assert_eq!(statuses.first().map(|status| status.rules), Some(7));
    }
}
