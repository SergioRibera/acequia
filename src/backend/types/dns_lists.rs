//! The organization's DNS block lists: what an administrator edits and
//! what a file they pick holds.

use std::sync::Arc;

use acequia_core::BlocklistFormat;
pub use acequia_core::DnsListId;
pub use acequia_core::control::admin::{
    DNS_LIST_FILE_MAX, DNS_LIST_NAME_MAX, DNS_LIST_PRESETS, DNS_LIST_URL_MAX, DnsGroupFilter,
    DnsListCategory, DnsListPreset, DnsListProblem, DnsListSource, DnsListSpec,
};

use super::{Ago, GroupId};

/// A block list with its state.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsList {
    pub id: DnsListId,
    pub spec: DnsListSpec,
    /// Names it blocks; `None` until its content was read once.
    pub rules: Option<u64>,
    /// Since its content last changed.
    pub changed: Option<Ago>,
    /// Why the last download was not used.
    pub problem: Option<DnsListProblem>,
    /// The groups that apply it.
    pub groups: Vec<(GroupId, String)>,
}

impl DnsList {
    /// What it is about, for the public lists the app offers.
    #[must_use]
    pub fn category(&self) -> Option<DnsListCategory> {
        match &self.spec.source {
            DnsListSource::Url(url) => DnsListPreset::of_url(url).map(|preset| preset.category),
            DnsListSource::File { .. } => None,
        }
    }
}

/// A text file the person picked.
#[derive(Clone, PartialEq, Eq)]
pub struct PickedText {
    pub name: String,
    pub content: Arc<[u8]>,
}

impl std::fmt::Debug for PickedText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PickedText")
            .field("name", &self.name)
            .field("bytes", &self.content.len())
            .finish()
    }
}

impl PickedText {
    /// How its lines are written, from the first one that says something.
    #[must_use]
    pub fn format(&self) -> BlocklistFormat {
        /// Lines read before settling for the plainest format.
        const LINES: usize = 200;
        let text = String::from_utf8_lossy(&self.content[..self.content.len().min(64 * 1024)]);
        text.lines()
            .take(LINES)
            .map(str::trim)
            .find_map(|line| {
                if line.starts_with("||") || line.starts_with("[Adblock") {
                    return Some(BlocklistFormat::Adblock);
                }
                if line.is_empty() || line.starts_with(['#', '!']) {
                    return None;
                }
                let first = line.split_whitespace().next()?;
                Some(if first.parse::<std::net::IpAddr>().is_ok() {
                    BlocklistFormat::Hosts
                } else {
                    BlocklistFormat::Domains
                })
            })
            .unwrap_or(BlocklistFormat::Domains)
    }

    /// A list name made of the file's.
    #[must_use]
    pub fn list_name(&self) -> String {
        let stem = self
            .name
            .rsplit_once('.')
            .map_or(self.name.as_str(), |(stem, _)| stem);
        stem.chars()
            .filter(|c| !c.is_control())
            .take(DNS_LIST_NAME_MAX)
            .collect()
    }
}

/// Why no file came from the picker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PickProblem {
    /// This system has no file picker.
    Unavailable,
    /// Larger than the caller takes.
    TooLarge,
    /// It could not be read.
    Unreadable,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_format_comes_from_the_first_rule() {
        let format = |text: &str| {
            PickedText {
                name: "l.txt".to_owned(),
                content: text.as_bytes().into(),
            }
            .format()
        };
        assert_eq!(format("# hi\n0.0.0.0 a.example\n"), BlocklistFormat::Hosts);
        assert_eq!(format("::1 a.example\n"), BlocklistFormat::Hosts);
        assert_eq!(format("! t\n||a.example^\n"), BlocklistFormat::Adblock);
        assert_eq!(format("\n# hi\na.example\n"), BlocklistFormat::Domains);
        assert_eq!(format(""), BlocklistFormat::Domains);
    }
}
