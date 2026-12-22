//! Blocklists pinned by the coordinator ([`BlocklistRef`]): content is used
//! only when its BLAKE3 hash matches the pin, then parsed into compact
//! hashed domain sets (8 bytes per rule).

mod parse;
pub(crate) mod set;

use std::sync::Arc;

use acequia_core::{BlocklistFormat, BlocklistRef};

use self::set::RuleSet;

/// A verified, parsed blocklist. Combine lists into a
/// [`Filter`](crate::Filter) to apply them.
#[derive(Clone, Debug)]
pub struct Blocklist {
    pub(crate) block: RuleSet,
    pub(crate) allow: RuleSet,
    skipped: usize,
    origin: Option<Arc<str>>,
    pin: Option<[u8; 32]>,
}

/// What blocked a name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum BlockSource {
    /// A pinned list, by the origin of its URL (`scheme://host[:port]`).
    List(Arc<str>),
    /// A rule of this device: the public DNS-over-HTTPS endpoints, or a
    /// list configured locally.
    Local,
}

/// Why list content was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlocklistError {
    /// The content is not what the coordinator pinned.
    #[error("blocklist {url} has BLAKE3 {actual}, expected {expected}")]
    HashMismatch {
        /// Where the list came from.
        url: String,
        /// Pinned hash, hex.
        expected: String,
        /// Hash of the content received, hex.
        actual: String,
    },
}

impl Blocklist {
    /// Verifies `content` against `reference.blake3` and parses it in
    /// `reference.format`. Parsing a large list takes a while; async callers
    /// run it on a blocking thread.
    ///
    /// # Errors
    ///
    /// [`BlocklistError::HashMismatch`] when the content is not the pinned
    /// one; nothing is parsed then.
    pub fn load(reference: &BlocklistRef, content: &[u8]) -> Result<Self, BlocklistError> {
        verify(reference, content)?;
        let mut list = Self::parse(reference.format, content);
        list.pin = Some(reference.blake3);
        Ok(list)
    }

    /// Parses content whose origin the caller already trusts (e.g. a
    /// list configured locally on the node).
    #[must_use]
    pub fn parse(format: BlocklistFormat, content: &[u8]) -> Self {
        let parsed = parse::parse(format, content);
        Self {
            block: parsed.block,
            allow: parsed.allow,
            skipped: parsed.skipped,
            origin: None,
            pin: None,
        }
    }

    /// Names where the list comes from, as shown to the person whose
    /// lookups it blocks: the origin of its URL (`scheme://host[:port]`,
    /// never its path, which may carry a token). A list without one is a
    /// local rule ([`BlockSource::Local`]).
    #[must_use]
    pub fn with_origin(mut self, origin: impl Into<Arc<str>>) -> Self {
        self.origin = Some(origin.into());
        self
    }

    /// The BLAKE3 pin the list was loaded and verified against; `None`
    /// for a list parsed from content the caller trusted.
    #[must_use]
    pub const fn pin(&self) -> Option<&[u8; 32]> {
        self.pin.as_ref()
    }

    /// What blocking a name with this list is attributed to.
    #[must_use]
    pub fn source(&self) -> BlockSource {
        self.origin.as_ref().map_or(BlockSource::Local, |origin| {
            BlockSource::List(Arc::clone(origin))
        })
    }

    /// Number of blocking rules.
    #[must_use]
    pub fn block_rules(&self) -> usize {
        self.block.len()
    }

    /// Number of exception rules (`@@||domain^` in adblock lists).
    #[must_use]
    pub fn allow_rules(&self) -> usize {
        self.allow.len()
    }

    /// Lines that were neither rules nor comments.
    #[must_use]
    pub fn skipped_lines(&self) -> usize {
        self.skipped
    }
}

/// Checks `content` against the pinned hash.
pub(crate) fn verify(reference: &BlocklistRef, content: &[u8]) -> Result<(), BlocklistError> {
    let actual = blake3::hash(content);
    if actual == blake3::Hash::from_bytes(reference.blake3) {
        Ok(())
    } else {
        Err(BlocklistError::HashMismatch {
            url: reference.url.clone(),
            expected: blake3::Hash::from_bytes(reference.blake3)
                .to_hex()
                .to_string(),
            actual: actual.to_hex().to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(content: &[u8]) -> BlocklistRef {
        BlocklistRef {
            url: "https://lists.example/ads.txt".to_owned(),
            blake3: *blake3::hash(content).as_bytes(),
            format: BlocklistFormat::Domains,
        }
    }

    #[test]
    fn load_verifies_the_pinned_hash() {
        let content = b"ads.example\n";
        let list = Blocklist::load(&reference(content), content).unwrap();
        assert_eq!(list.block_rules(), 1);
        assert_eq!(list.allow_rules(), 0);
        assert_eq!(list.skipped_lines(), 0);

        let err = Blocklist::load(&reference(content), b"other.example\n").unwrap_err();
        assert!(matches!(err, BlocklistError::HashMismatch { .. }));
    }
}
