//! Compact domain sets. Each name is stored as a 64-bit keyed BLAKE3 hash in
//! a sorted vector: 8 bytes per entry whatever the name length, lookups by
//! binary search. With `n` entries the chance that a given name collides
//! with one of them is about `n / 2^64` (≈ 5e-14 for a million entries).

use std::sync::LazyLock;

const HASH_CONTEXT: &str = "acequia-dns 2026-12-14 blocklist name";

static HASH_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| blake3::derive_key(HASH_CONTEXT, &[]));

/// Hash of one normalized name (lowercase, no trailing dot).
pub(crate) fn hash_name(name: &str) -> u64 {
    let hash = blake3::keyed_hash(&HASH_KEY, name.as_bytes());
    let mut word = [0u8; 8];
    word.copy_from_slice(&hash.as_bytes()[..8]);
    u64::from_le_bytes(word)
}

/// Hashes of a queried name and each of its parent domains, full name first
/// (`a.b.example` → `a.b.example`, `b.example`, `example`).
#[derive(Debug)]
pub(crate) struct NameHashes(Vec<u64>);

impl NameHashes {
    /// Hashes of `name`, which must be normalized.
    pub(crate) fn new(name: &str) -> Self {
        let suffixes = std::iter::once(name).chain(
            name.match_indices('.')
                .filter_map(|(dot, _)| name.get(dot + 1..)),
        );
        Self(suffixes.filter(|s| !s.is_empty()).map(hash_name).collect())
    }

    /// Hash of the full name.
    fn exact(&self) -> Option<u64> {
        self.0.first().copied()
    }

    pub(crate) fn all(&self) -> &[u64] {
        &self.0
    }
}

/// Sorted, deduplicated set of name hashes.
#[derive(Clone, Debug, Default)]
pub(crate) struct DomainSet(Vec<u64>);

impl DomainSet {
    pub(crate) fn contains(&self, hash: u64) -> bool {
        self.0.binary_search(&hash).is_ok()
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Union of several sets.
    pub(crate) fn merge<'a>(sets: impl IntoIterator<Item = &'a Self>) -> Self {
        let mut hashes: Vec<u64> = sets
            .into_iter()
            .flat_map(|set| set.0.iter().copied())
            .collect();
        hashes.sort_unstable();
        hashes.dedup();
        hashes.shrink_to_fit();
        Self(hashes)
    }
}

impl FromIterator<u64> for DomainSet {
    fn from_iter<I: IntoIterator<Item = u64>>(iter: I) -> Self {
        let mut hashes: Vec<u64> = iter.into_iter().collect();
        hashes.sort_unstable();
        hashes.dedup();
        hashes.shrink_to_fit();
        Self(hashes)
    }
}

/// Names matched exactly plus domains matched with all their subdomains.
#[derive(Clone, Debug, Default)]
pub(crate) struct RuleSet {
    pub(crate) exact: DomainSet,
    pub(crate) subtree: DomainSet,
}

impl RuleSet {
    /// Whether the name behind `hashes` matches a rule.
    pub(crate) fn matches(&self, hashes: &NameHashes) -> bool {
        hashes.exact().is_some_and(|hash| self.exact.contains(hash))
            || hashes.all().iter().any(|&hash| self.subtree.contains(hash))
    }

    /// Number of rules.
    pub(crate) fn len(&self) -> usize {
        self.exact.len() + self.subtree.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn merge<'a>(sets: impl IntoIterator<Item = &'a Self> + Clone) -> Self {
        Self {
            exact: DomainSet::merge(sets.clone().into_iter().map(|set| &set.exact)),
            subtree: DomainSet::merge(sets.into_iter().map(|set| &set.subtree)),
        }
    }

    /// The sets split so no rule repeats: each rule stays only in the
    /// first set holding it. Together they match exactly what
    /// [`RuleSet::merge`] of them matches, with the same number of rules.
    pub(crate) fn disjoint(sets: &[&Self]) -> Vec<Self> {
        let exact = DomainSet::disjoint(sets.iter().map(|set| &set.exact));
        let subtree = DomainSet::disjoint(sets.iter().map(|set| &set.subtree));
        exact
            .into_iter()
            .zip(subtree)
            .map(|(exact, subtree)| Self { exact, subtree })
            .collect()
    }
}

impl DomainSet {
    /// One set per input, each without the hashes an earlier input holds.
    fn disjoint<'a>(sets: impl ExactSizeIterator<Item = &'a Self>) -> Vec<Self> {
        let count = sets.len();
        let mut tagged: Vec<(u64, usize)> = sets
            .enumerate()
            .flat_map(|(index, set)| set.0.iter().map(move |&hash| (hash, index)))
            .collect();
        tagged.sort_unstable();
        tagged.dedup_by_key(|(hash, _)| *hash);
        let mut out = vec![Vec::new(); count];
        for (hash, index) in tagged {
            if let Some(hashes) = out.get_mut(index) {
                hashes.push(hash);
            }
        }
        out.into_iter()
            .map(|mut hashes| {
                hashes.shrink_to_fit();
                Self(hashes)
            })
            .collect()
    }
}

/// Normalizes a rule or query name: lowercase, no trailing dot, at least two
/// labels of 1 to 63 letters, digits, `-` or `_`, at most 253 characters.
/// Single-label names are rejected: blocking a TLD or `localhost` from a list
/// is never intended.
pub(crate) fn normalize(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253 || !name.contains('.') {
        return None;
    }
    let valid = name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    valid.then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_hashes_cover_every_parent() {
        let hashes = NameHashes::new("a.b.example");
        assert_eq!(
            hashes.all(),
            &[
                hash_name("a.b.example"),
                hash_name("b.example"),
                hash_name("example")
            ]
        );
    }

    #[test]
    fn exact_and_subtree_rules() {
        let rules = RuleSet {
            exact: [hash_name("ads.example")].into_iter().collect(),
            subtree: [hash_name("tracker.example")].into_iter().collect(),
        };
        assert!(rules.matches(&NameHashes::new("ads.example")));
        assert!(!rules.matches(&NameHashes::new("x.ads.example")));
        assert!(rules.matches(&NameHashes::new("tracker.example")));
        assert!(rules.matches(&NameHashes::new("a.b.tracker.example")));
        assert!(!rules.matches(&NameHashes::new("nottracker.example")));
        assert_eq!(rules.len(), 2);
    }

    #[test]
    fn merge_deduplicates() {
        let a: DomainSet = [1, 2, 3].into_iter().collect();
        let b: DomainSet = [3, 4].into_iter().collect();
        let merged = DomainSet::merge([&a, &b]);
        assert_eq!(merged.0, vec![1, 2, 3, 4]);
    }

    #[test]
    fn disjoint_keeps_each_rule_in_its_first_set() {
        let a: DomainSet = [1, 2, 3].into_iter().collect();
        let b: DomainSet = [3, 4, 2].into_iter().collect();
        let c: DomainSet = [1].into_iter().collect();
        let split = DomainSet::disjoint([&a, &b, &c].into_iter());
        let hashes: Vec<&[u64]> = split.iter().map(|set| set.0.as_slice()).collect();
        assert_eq!(hashes, vec![&[1, 2, 3][..], &[4][..], &[][..]]);
    }

    #[test]
    fn normalization() {
        assert_eq!(normalize("Ads.Example."), Some("ads.example".to_owned()));
        assert_eq!(
            normalize("_dmarc.example"),
            Some("_dmarc.example".to_owned())
        );
        assert_eq!(normalize("localhost"), None);
        assert_eq!(normalize("a..example"), None);
        assert_eq!(normalize("a*.example"), None);
        assert_eq!(normalize(&format!("{}.example", "a".repeat(64))), None);
    }
}
