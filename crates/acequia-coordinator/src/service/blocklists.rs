//! Blocklist sources assigned to groups. The coordinator downloads each
//! source, pins the BLAKE3 of its content and re-pins only when the content
//! changes; nodes apply the pinned lists of their groups.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use acequia_core::control::admin::DnsListProblem;
use acequia_core::{BlocklistFormat, GroupId};
use acequia_dns::{FetchError, Fetcher, UrlOrigin};

use super::Coordinator;
use super::dns_lists::count_rules;
use crate::error::Error;
use crate::model::{Clock, GroupBlocklist, Timestamp};

/// How often sources are re-fetched.
pub const BLOCKLIST_REFRESH_INTERVAL: Duration = Duration::from_hours(24);

/// Which sources [`Coordinator::refresh_blocklists`] fetches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefreshScope {
    /// Every source.
    All,
    /// Sources never fetched or last fetched at least this long ago.
    Due(Duration),
    /// The source at this URL.
    Url(String),
}

/// What happened to one source in a refresh.
#[derive(Debug)]
pub enum RefreshOutcome {
    /// The content did not change.
    Unchanged,
    /// New content was pinned on this many group assignments.
    Pinned {
        /// BLAKE3 of the new content.
        blake3: [u8; 32],
        /// Assignments updated.
        assignments: u64,
    },
    /// The content has no blocking rule in its format (an error page, the
    /// wrong format); the previous pin stays.
    Empty,
    /// The download failed; the previous pin stays.
    Failed(FetchError),
}

/// One fetched source and what happened to it.
#[derive(Debug)]
pub struct SourceRefresh {
    /// Source URL.
    pub url: String,
    /// Line format.
    pub format: BlocklistFormat,
    /// Outcome.
    pub outcome: RefreshOutcome,
}

/// Result of a refresh, per source.
#[derive(Debug, Default)]
pub struct RefreshReport {
    /// Each fetched source.
    pub sources: Vec<SourceRefresh>,
}

impl RefreshReport {
    /// Whether any source got a new pin (so netmaps changed).
    #[must_use]
    pub fn changed(&self) -> bool {
        self.sources
            .iter()
            .any(|source| matches!(source.outcome, RefreshOutcome::Pinned { .. }))
    }
}

impl<C: Clock> Coordinator<C> {
    /// Assigns the source at `url` to `group`. With `blake3` the content is
    /// pinned as given; otherwise nodes get the list once a refresh fetched
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidBlocklist`] for a URL that is not `http(s)://`,
    /// [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn assign_blocklist(
        &self,
        group: GroupId,
        url: &str,
        format: BlocklistFormat,
        blake3: Option<[u8; 32]>,
    ) -> Result<GroupBlocklist, Error> {
        let url = url.trim();
        let valid = ["https://", "http://"]
            .iter()
            .any(|scheme| url.len() > scheme.len() && url.starts_with(scheme));
        if !valid || url.chars().any(char::is_whitespace) {
            return Err(Error::InvalidBlocklist(
                "the URL must be http(s):// without spaces",
            ));
        }
        let mut tx = self.directory_write().await?;
        self.load_group(&mut tx, group).await?;
        self.ensure_list(&mut tx, url, format).await?;
        tx.upsert_group_blocklist(group, url, format).await?;
        if let Some(hash) = &blake3 {
            tx.pin_group_blocklist(group, url, hash, self.now()).await?;
        }
        let assignment = tx
            .group_blocklists(self.org)
            .await?
            .into_iter()
            .find(|a| a.group == group && a.url == url)
            .ok_or_else(|| Error::UnknownGroup(group.to_string()))?;
        tx.commit().await?;
        tracing::info!(%group, url = %UrlOrigin(url), pinned = assignment.pin.is_some(), "blocklist assigned");
        Ok(assignment)
    }

    /// Removes the source at `url` from `group`; `false` when it was not
    /// assigned.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn unassign_blocklist(&self, group: GroupId, url: &str) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        self.load_group(&mut tx, group).await?;
        let removed = tx.delete_group_blocklist(group, url.trim()).await?;
        tx.commit().await?;
        Ok(removed)
    }

    /// Every assignment.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn blocklists(&self) -> Result<Vec<GroupBlocklist>, Error> {
        let mut tx = self.store.read().await?;
        let lists = tx.group_blocklists(self.org).await?;
        tx.commit().await?;
        Ok(lists)
    }

    /// Downloads the sources in `scope` (each URL and format once, however
    /// many groups use it) and pins new content where it changed, which
    /// gives the affected nodes a DNS delta. Failed or empty downloads keep
    /// the previous pin. The serve loop calls this with
    /// `RefreshScope::Due(BLOCKLIST_REFRESH_INTERVAL)`.
    ///
    /// # Errors
    ///
    /// [`Error::Store`]; download failures are reported per source.
    pub async fn refresh_blocklists(
        &self,
        fetcher: &Fetcher,
        scope: RefreshScope,
    ) -> Result<RefreshReport, Error> {
        let now = self.now();
        let due = |url: &str, checked_at: Option<Timestamp>| match &scope {
            RefreshScope::All => true,
            RefreshScope::Url(wanted) => url == wanted.trim(),
            RefreshScope::Due(interval) => {
                checked_at.is_none_or(|checked| checked.saturating_add(*interval) <= now)
            }
        };
        let mut tx = self.store.read().await?;
        let lists = tx.dns_lists(self.org).await?;
        let assigned = tx.group_blocklists(self.org).await?;
        tx.commit().await?;
        let mut sources: BTreeMap<(String, BlocklistFormat), Option<Timestamp>> = BTreeMap::new();
        for assignment in assigned {
            sources.insert((assignment.url, assignment.format), assignment.checked_at);
        }
        for list in &lists {
            sources.insert((list.url.clone(), list.format), list.checked_at);
        }
        let files: BTreeSet<&str> = lists
            .iter()
            .filter(|list| list.file_name.is_some())
            .map(|list| list.url.as_str())
            .collect();
        let sources = sources
            .into_iter()
            .filter(|((url, _), checked_at)| !files.contains(url.as_str()) && due(url, *checked_at))
            .map(|(source, _)| source);

        let mut report = RefreshReport::default();
        for (url, format) in sources {
            let outcome = self.refresh_source(fetcher, &url, format).await?;
            match &outcome {
                RefreshOutcome::Failed(error) => {
                    tracing::warn!(url = %UrlOrigin(&url), %error, "blocklist source not refreshed");
                }
                RefreshOutcome::Empty => {
                    tracing::warn!(url = %UrlOrigin(&url), ?format, "blocklist source has no rules; pin kept");
                }
                RefreshOutcome::Pinned { assignments, .. } => {
                    tracing::info!(url = %UrlOrigin(&url), assignments, "blocklist content changed; pinned");
                }
                RefreshOutcome::Unchanged => {
                    tracing::debug!(url = %UrlOrigin(&url), "blocklist unchanged");
                }
            }
            let outcome_name = match &outcome {
                RefreshOutcome::Unchanged => "unchanged",
                RefreshOutcome::Pinned { .. } => "pinned",
                RefreshOutcome::Empty => "empty",
                RefreshOutcome::Failed(_) => "failed",
            };
            self.count_fact(
                acequia_core::control::admin::Dataset::DnsListHealth,
                (&crate::analytics::source_id(&url, format), outcome_name),
                &[1],
            );
            report.sources.push(SourceRefresh {
                url,
                format,
                outcome,
            });
        }
        self.prune_contents().await?;
        Ok(report)
    }

    async fn refresh_source(
        &self,
        fetcher: &Fetcher,
        url: &str,
        format: BlocklistFormat,
    ) -> Result<RefreshOutcome, Error> {
        let content = match fetcher.download(url).await {
            Ok(content) => content,
            Err(error) => {
                let problem = if matches!(error, FetchError::TooLarge { .. }) {
                    DnsListProblem::TooLarge
                } else {
                    DnsListProblem::Unreachable
                };
                let mut tx = self.store.write().await?;
                tx.fail_dns_list(self.org, (url, format), problem, self.now())
                    .await?;
                tx.commit().await?;
                return Ok(RefreshOutcome::Failed(error));
            }
        };
        let hash = *blake3::hash(&content).as_bytes();
        let rules = count_rules(format, content.clone()).await;
        let now = self.now();
        let mut tx = self.store.write().await?;
        if rules == 0 {
            tx.mark_blocklist_checked(self.org, url, format, now)
                .await?;
            tx.fail_dns_list(self.org, (url, format), DnsListProblem::Empty, now)
                .await?;
            tx.commit().await?;
            return Ok(RefreshOutcome::Empty);
        }
        self.keep_download(&mut tx, &hash, &content, rules).await?;
        let changed = tx
            .pin_dns_list(self.org, (url, format), &hash, rules, now)
            .await?;
        let assignments = tx
            .pin_blocklist_source(self.org, url, format, &hash, now)
            .await?;
        // Only a new pin changes netmaps, so only then is the revision
        // bumped; the bump still precedes the commit, keeping revision order
        // equal to commit order.
        if assignments > 0 {
            tx.bump_revision(self.org).await?;
        }
        tx.commit().await?;
        Ok(if assignments == 0 && !changed {
            RefreshOutcome::Unchanged
        } else {
            RefreshOutcome::Pinned {
                blake3: hash,
                assignments,
            }
        })
    }
}
