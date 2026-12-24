//! The names the DNS filter blocked on this device ([`Request::DnsHistory`]).
//!
//! The history is kept on the device only, per saved network: never sent to
//! the coordinator or anyone else. It reveals what the person browses, so
//! reading, clearing and turning it off are [`Access::Account`]: the
//! device's administrators and its operator.
//!
//! [`Request::DnsHistory`]: crate::Request::DnsHistory
//! [`Access::Account`]: crate::Access::Account

use serde::{Deserialize, Serialize};

/// Most names one [`Request::DnsHistory`](crate::Request::DnsHistory) page
/// returns: the whole history fits one page.
pub const MAX_DNS_HISTORY_PAGE: u32 = 500;

/// Longest search text: a whole DNS name.
pub const MAX_DNS_HISTORY_SEARCH: usize = 253;

/// A page of the history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsHistoryQuery {
    /// Names to skip.
    pub offset: u32,
    /// Names to return, 1 to [`MAX_DNS_HISTORY_PAGE`].
    pub limit: u32,
    /// Only names containing this text (case ignored), at most
    /// [`MAX_DNS_HISTORY_SEARCH`] bytes; `None` for every name.
    pub search: Option<String>,
}

/// The answer to a [`DnsHistoryQuery`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsHistoryPage {
    /// Whether blocked names are being recorded.
    pub recording: bool,
    /// Names matching the query, before paging.
    pub total: u32,
    /// The page, last blocked first.
    pub names: Vec<DnsBlock>,
}

/// One name the filter blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsBlock {
    /// The name asked, lowercase, without the trailing dot.
    pub name: String,
    /// First blocked, Unix seconds.
    pub first_at: u64,
    /// Last blocked, Unix seconds.
    pub last_at: u64,
    /// Times blocked.
    pub count: u64,
    /// What blocked it the last time.
    pub blocked_by: DnsBlockSource,
}

/// What blocked a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsBlockSource {
    /// A list the organization pinned, by the origin of its URL
    /// (`scheme://host[:port]`).
    List {
        /// The list's origin.
        origin: String,
    },
    /// A rule of this device (the public DNS-over-HTTPS endpoints).
    Local,
}

/// A list the organization's filter applies, as it describes it
/// ([`Request::DnsLists`](crate::Request::DnsLists)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsListInfo {
    /// Its name; blocked names carry it as [`DnsBlockSource::List`]'s
    /// `origin` once known.
    pub name: String,
    /// Why it blocks; may be empty.
    pub reason: String,
    /// The person may ask an administrator for a name it blocks.
    pub requests: bool,
}

/// A DNS rule in force on the device
/// ([`Request::DnsRules`](crate::Request::DnsRules)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRuleInfo {
    /// What blocked names carry as [`DnsBlockSource::List`]'s `origin` when
    /// a name of the rule blocks; may be empty.
    pub label: String,
    /// Lets names through instead of blocking them.
    pub allows: bool,
    /// For this person or device, not for a group or everyone.
    pub personal: bool,
    /// The lists it names, by name ([`DnsListInfo::name`]).
    pub lists: Vec<String>,
    /// Its own names.
    pub names: Vec<String>,
    /// When it stops, for the day or for good (Unix seconds of this
    /// device's clock).
    pub until: Option<i64>,
}

/// A name blocked by a list that tells people when it does
/// ([`Event::NameBlocked`](crate::Event::NameBlocked)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedByList {
    /// The name asked, lowercase, without the trailing dot.
    pub name: String,
    /// The list.
    pub list: DnsListInfo,
}

impl DnsHistoryQuery {
    /// Whether `name` matches the search.
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        self.search.as_deref().is_none_or(|search| {
            let search = search.trim().to_ascii_lowercase();
            name.contains(search.as_str())
        })
    }
}
