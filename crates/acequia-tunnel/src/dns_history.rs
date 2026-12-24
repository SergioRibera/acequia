//! The names the DNS filter blocked, kept on this device for the person
//! using it, for the desktop service and the phone tunnel alike.
//!
//! The resolver hands every blocked lookup to an
//! [`acequia_dns::BlockHistory`] (500 names of the last 7 days at most).
//! [`DnsHistory`] binds it to the active network's state directory: the
//! file `dns-history` of that network is loaded when the network becomes
//! active, written at most every [`SAVE_EVERY`] while names change, at
//! once when the person clears it or turns recording off, and when the
//! node stops. Each network keeps its own history (its organization pins
//! its own lists), which goes with the network when it is removed.
//!
//! Nothing of it leaves the device: no request to the coordinator carries
//! it, and the service answers it only to the device's administrators and
//! operator ([`acequia_ipc::Access::Account`]).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use acequia_dns::{BlockHistory, BlockSink, BlockSource, BlockedName};
use acequia_ipc::IpcError;
use acequia_ipc::dns_history::{
    DnsBlock, DnsBlockSource, DnsHistoryPage, DnsHistoryQuery, MAX_DNS_HISTORY_PAGE,
    MAX_DNS_HISTORY_SEARCH,
};

use crate::state::{DnsHistoryFile, StateDir, StateError};

/// Longest a change waits before it is written.
pub const SAVE_EVERY: Duration = Duration::from_secs(30);

/// The history and where it is saved.
#[derive(Debug, Default)]
pub struct DnsHistory {
    book: Arc<BlockHistory>,
    bound: Mutex<Option<Bound>>,
}

/// The network directory the history belongs to.
#[derive(Debug)]
struct Bound {
    dir: StateDir,
    /// The book's generation last written (or loaded).
    saved: u64,
    saved_at: Instant,
    /// A newer acequia wrote the file: it is not ours to replace.
    read_only: bool,
}

impl DnsHistory {
    /// What the resolver feeds ([`acequia_dns::Resolver::set_block_sink`]).
    #[must_use]
    pub fn sink(&self) -> Arc<dyn BlockSink> {
        Arc::clone(&self.book) as Arc<dyn BlockSink>
    }

    fn bound(&self) -> std::sync::MutexGuard<'_, Option<Bound>> {
        self.bound.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Binds the history to the active network's directory (`None` when
    /// no network is active): what the previous network recorded is
    /// written to its directory, if that network is still saved, and the
    /// new one's is loaded. Nothing happens when `dir` is already bound.
    pub fn follow(&self, dir: Option<StateDir>) {
        let mut bound = self.bound();
        if bound.as_ref().map(|bound| &bound.dir) == dir.as_ref() {
            return;
        }
        if let Some(previous) = bound.as_mut()
            && previous.dir.path().exists()
        {
            self.write(previous);
        }
        let now = SystemTime::now();
        *bound = dir.map(|dir| {
            let (file, read_only) = match dir.dns_history() {
                Ok(file) => (file.unwrap_or_else(fresh), false),
                Err(error) => {
                    tracing::warn!(error = %crate::error_chain(&error), "DNS history not loaded");
                    (fresh(), matches!(error, StateError::NewerVersion { .. }))
                }
            };
            let names = file.names.into_iter().map(from_wire).collect();
            self.book.restore(file.recording, names, now);
            Bound {
                dir,
                saved: self.book.generation(),
                saved_at: Instant::now(),
                read_only,
            }
        });
        if bound.is_none() {
            self.book.restore(true, Vec::new(), now);
        }
    }

    /// Writes what changed when the last write is at least [`SAVE_EVERY`]
    /// old; for the host's periodic timer.
    pub fn save_if_due(&self) {
        let mut bound = self.bound();
        if let Some(bound) = bound.as_mut()
            && bound.saved != self.book.generation()
            && bound.saved_at.elapsed() >= SAVE_EVERY
        {
            self.write(bound);
        }
    }

    /// Writes what changed now (the node stops).
    pub fn save(&self) {
        let mut bound = self.bound();
        if let Some(bound) = bound.as_mut()
            && bound.saved != self.book.generation()
        {
            self.write(bound);
        }
    }

    /// Forgets every name, in memory and on disk.
    pub fn clear(&self) {
        self.book.clear();
        self.save();
    }

    /// Starts or stops recording; stopping forgets what was recorded, in
    /// memory and on disk.
    pub fn set_recording(&self, recording: bool) {
        self.book.set_recording(recording);
        self.save();
    }

    /// A page of the history.
    ///
    /// # Errors
    ///
    /// [`IpcError::Invalid`] for a limit outside 1 to
    /// [`MAX_DNS_HISTORY_PAGE`] or a search longer than
    /// [`MAX_DNS_HISTORY_SEARCH`].
    pub fn page(&self, query: &DnsHistoryQuery) -> Result<DnsHistoryPage, IpcError> {
        if !(1..=MAX_DNS_HISTORY_PAGE).contains(&query.limit) {
            return Err(IpcError::Invalid(format!(
                "limit must be between 1 and {MAX_DNS_HISTORY_PAGE}"
            )));
        }
        if query
            .search
            .as_ref()
            .is_some_and(|search| search.len() > MAX_DNS_HISTORY_SEARCH)
        {
            return Err(IpcError::Invalid(format!(
                "search must be at most {MAX_DNS_HISTORY_SEARCH} bytes"
            )));
        }
        let matching: Vec<BlockedName> = self
            .book
            .names(SystemTime::now())
            .into_iter()
            .filter(|name| query.matches(&name.name))
            .collect();
        let total = u32::try_from(matching.len()).unwrap_or(u32::MAX);
        let offset = usize::try_from(query.offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(query.limit).unwrap_or(usize::MAX);
        Ok(DnsHistoryPage {
            recording: self.book.recording(),
            total,
            names: matching
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(to_wire)
                .collect(),
        })
    }

    fn write(&self, bound: &mut Bound) {
        let generation = self.book.generation();
        bound.saved_at = Instant::now();
        if bound.read_only {
            bound.saved = generation;
            return;
        }
        let file = DnsHistoryFile {
            recording: self.book.recording(),
            names: self
                .book
                .names(SystemTime::now())
                .into_iter()
                .map(to_wire)
                .collect(),
        };
        match bound.dir.save_dns_history(&file) {
            Ok(()) => bound.saved = generation,
            Err(error) => {
                tracing::warn!(error = %crate::error_chain(&error), "cannot save the DNS history");
                bound.read_only = matches!(error, StateError::NewerVersion { .. });
            }
        }
    }
}

/// A network without a saved history records from scratch.
fn fresh() -> DnsHistoryFile {
    DnsHistoryFile {
        recording: true,
        names: Vec::new(),
    }
}

fn to_wire(name: BlockedName) -> DnsBlock {
    DnsBlock {
        name: name.name,
        first_at: name.first,
        last_at: name.last,
        count: name.count,
        blocked_by: match name.source {
            BlockSource::List(origin) => DnsBlockSource::List {
                origin: origin.to_string(),
            },
            BlockSource::Local => DnsBlockSource::Local,
        },
    }
}

fn from_wire(block: DnsBlock) -> BlockedName {
    BlockedName {
        name: block.name,
        first: block.first_at,
        last: block.last_at,
        count: block.count,
        source: match block.blocked_by {
            DnsBlockSource::List { origin } => BlockSource::List(origin.into()),
            DnsBlockSource::Local => BlockSource::Local,
        },
    }
}

#[cfg(test)]
mod tests {
    use acequia_dns::BlockEvent;

    use super::*;

    fn block(history: &DnsHistory, name: &str) {
        history.sink().blocked(&BlockEvent {
            name,
            source: &BlockSource::List("https://lists.example".into()),
            pin: None,
            tell: false,
            at: SystemTime::now(),
        });
    }

    fn query(search: Option<&str>) -> DnsHistoryQuery {
        DnsHistoryQuery {
            offset: 0,
            limit: MAX_DNS_HISTORY_PAGE,
            search: search.map(str::to_owned),
        }
    }

    #[test]
    fn each_network_keeps_its_own_history() {
        let root = tempfile::tempdir().unwrap();
        let one = StateDir::from(root.path().join("one"));
        let two = StateDir::from(root.path().join("two"));
        one.create().unwrap();
        two.create().unwrap();
        let history = DnsHistory::default();

        history.follow(Some(one.clone()));
        block(&history, "ads.example");
        block(&history, "ads.example");
        history.follow(Some(two.clone()));
        assert_eq!(history.page(&query(None)).unwrap().total, 0);
        block(&history, "tracker.example");
        history.save();

        history.follow(Some(one.clone()));
        let page = history.page(&query(None)).unwrap();
        assert!(page.recording);
        assert_eq!(page.names.len(), 1);
        let name = page.names.first().unwrap();
        assert_eq!((name.name.as_str(), name.count), ("ads.example", 2));
        assert_eq!(
            name.blocked_by,
            DnsBlockSource::List {
                origin: "https://lists.example".to_owned()
            }
        );
        assert_eq!(
            two.dns_history()
                .unwrap()
                .unwrap()
                .names
                .first()
                .unwrap()
                .name,
            "tracker.example"
        );
    }

    #[test]
    fn search_and_paging() {
        let history = DnsHistory::default();
        for name in ["ads.example", "cdn.ads.example", "tracker.example"] {
            block(&history, name);
        }
        assert_eq!(history.page(&query(Some(" ADS "))).unwrap().total, 2);
        let page = history
            .page(&DnsHistoryQuery {
                offset: 1,
                limit: 1,
                search: None,
            })
            .unwrap();
        assert_eq!((page.total, page.names.len()), (3, 1));
        assert!(matches!(
            history.page(&DnsHistoryQuery {
                offset: 0,
                limit: 0,
                search: None
            }),
            Err(IpcError::Invalid(_))
        ));
    }

    #[test]
    fn clearing_and_turning_off_reach_the_file_at_once() {
        let root = tempfile::tempdir().unwrap();
        let dir = StateDir::from(root.path().to_owned());
        let history = DnsHistory::default();
        history.follow(Some(dir.clone()));
        block(&history, "ads.example");
        history.save();
        assert_eq!(dir.dns_history().unwrap().unwrap().names.len(), 1);
        history.clear();
        assert_eq!(dir.dns_history().unwrap().unwrap().names.len(), 0);
        block(&history, "ads.example");
        history.set_recording(false);
        let file = dir.dns_history().unwrap().unwrap();
        assert!(!file.recording);
        assert_eq!(file.names.len(), 0);
        block(&history, "ads.example");
        assert_eq!(history.page(&query(None)).unwrap().total, 0);

        // A restart keeps it off.
        let restarted = DnsHistory::default();
        restarted.follow(Some(dir));
        assert!(!restarted.page(&query(None)).unwrap().recording);
    }

    #[test]
    fn a_removed_network_is_not_written_again() {
        let root = tempfile::tempdir().unwrap();
        let gone = StateDir::from(root.path().join("gone"));
        gone.create().unwrap();
        let history = DnsHistory::default();
        history.follow(Some(gone.clone()));
        block(&history, "ads.example");
        std::fs::remove_dir_all(gone.path()).unwrap();
        history.follow(None);
        assert!(!gone.path().exists());
        assert_eq!(history.page(&query(None)).unwrap().total, 0);
    }
}
