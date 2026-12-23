//! The organization's DNS block lists: named, explained, taken from a URL
//! or a file, and applied by the groups that name them.
//!
//! The coordinator keeps a copy of what it approved of each list, so nodes
//! get exactly that content whatever its URL serves meanwhile.

use serde::{Deserialize, Serialize};

use crate::{BlocklistFormat, DnsListId, GroupId, bytes};

/// Lists of an organization.
pub const DNS_LISTS_MAX: usize = 100;
/// Characters of a list's name.
pub const DNS_LIST_NAME_MAX: usize = 60;
/// Characters of a list's URL.
pub const DNS_LIST_URL_MAX: usize = 2048;
/// Lists one group applies.
pub const DNS_GROUP_LISTS_MAX: usize = 32;
/// Bytes of a list imported from a file.
pub const DNS_LIST_FILE_MAX: u32 = 16 * 1024 * 1024;
/// Bytes of every part of a list's content but the last.
pub const DNS_LIST_PART_SIZE: u32 = 128 * 1024;

/// Where a list comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsListSource {
    /// Downloaded from here, and again every day.
    Url(String),
    /// Imported from a file; its content was uploaded with
    /// [`super::AdminCall::DnsListUpload`].
    File {
        /// BLAKE3 of the content.
        #[serde(with = "bytes")]
        blake3: [u8; 32],
        /// The file's name, to recognise it.
        name: String,
    },
}

/// A list as it is edited.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsListSpec {
    /// 1 to [`DNS_LIST_NAME_MAX`] characters, unique ignoring case.
    pub name: String,
    /// Why it blocks, shown to whoever it blocks; up to
    /// [`super::NOTE_MAX`] characters.
    pub reason: String,
    /// Where it comes from.
    pub source: DnsListSource,
    /// Line format.
    pub format: BlocklistFormat,
    /// Tell the person with a system notification when it blocks a name.
    pub notify: bool,
    /// Let people ask for a name it blocks.
    pub requests: bool,
}

/// What a group's members filter DNS with.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsGroupFilter {
    /// Its lists, at most [`DNS_GROUP_LISTS_MAX`].
    pub lists: Vec<DnsListId>,
    /// Also block the public DNS-over-HTTPS endpoints.
    pub block_doh: bool,
}

/// Why the last download of a list was not used; what was approved before
/// stays in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsListProblem {
    /// It could not be downloaded.
    Unreachable,
    /// It holds no name to block in its format.
    Empty,
    /// It is larger than the coordinator accepts.
    TooLarge,
}

/// A list with its state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsListView {
    /// Its id.
    pub id: DnsListId,
    /// The list.
    pub list: DnsListSpec,
    /// Names it blocks; `None` until its content was read once.
    pub rules: Option<u64>,
    /// When its content last changed (Unix seconds).
    pub pinned_at: Option<i64>,
    /// When it was last downloaded.
    pub checked_at: Option<i64>,
    /// Why the last download was not used.
    pub problem: Option<DnsListProblem>,
    /// The groups that apply it.
    pub groups: Vec<GroupId>,
}

/// A group's DNS filter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsGroupFilterView {
    /// The group.
    pub group: GroupId,
    /// What it applies.
    pub filter: DnsGroupFilter,
    /// Domains never blocked for its members.
    pub allowed_domains: Vec<String>,
}

/// Part of a list's content.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsListPart {
    /// Parts of the whole.
    pub count: u32,
    /// This part.
    pub data: Vec<u8>,
}

impl std::fmt::Debug for DnsListPart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsListPart")
            .field("count", &self.count)
            .field("data", &self.data.len())
            .finish()
    }
}
