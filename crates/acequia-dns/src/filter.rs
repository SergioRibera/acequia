//! Name filtering: blocklists, allowlist overrides and browser DoH bypass
//! handling. A [`Filter`] is immutable; the resolver swaps whole filters.

use crate::blocklist::set::{NameHashes, RuleSet, hash_name, normalize};
use crate::blocklist::{BlockSource, Blocklist};

/// Name Firefox resolves to decide whether to enable its own DNS over HTTPS
/// ("canary domain"). Answering NXDOMAIN keeps Firefox on the system
/// resolver, and so on this stub, unless the user forced DoH on.
pub const FIREFOX_CANARY: &str = "use-application-dns.net";

/// Well-known public DNS over HTTPS / TLS endpoints browsers and apps use to
/// bypass the system resolver, plus Apple's iCloud Private Relay names
/// (blocking them makes Safari fall back to the network's resolver). Each
/// entry also covers its subdomains.
pub const DOH_ENDPOINTS: &[&str] = &[
    "dns.google",
    "dns.google.com",
    "dns64.dns.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "dns-family.adguard.com",
    "dns.mullvad.net",
    "doh.mullvad.net",
    "adblock.dns.mullvad.net",
    "dns.controld.com",
    "freedns.controld.com",
    "doh.dns.sb",
    "dns.alidns.com",
    "doh.pub",
    "dns.twnic.tw",
    "doh.xfinity.com",
    "dns.brahma.world",
    "doh.libredns.gr",
    "mask.icloud.com",
    "mask-h2.icloud.com",
];

/// How blocked names are answered.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum BlockResponse {
    /// `0.0.0.0` for A, `::` for AAAA, no data for other types. Clients
    /// treat the name as existing but unreachable and do not retry other
    /// resolvers.
    #[default]
    NullAddress,
    /// NXDOMAIN: the name does not exist.
    NxDomain,
}

/// What the DoH endpoints are attributed to.
static LOCAL: BlockSource = BlockSource::Local;

/// What the filter decided for a name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Verdict<'a> {
    /// Resolve normally.
    Pass,
    /// Answer with the configured [`BlockResponse`]; the rule came from
    /// this source, a pinned list's hash when it is one.
    Block(&'a BlockSource, Option<&'a [u8; 32]>),
    /// Resolve normally: an allowed domain overrode a list that would
    /// have blocked the name; the entry, when one of this filter's
    /// allowed domains (not a list's own exception) did.
    Overridden(Option<&'a str>),
    /// The Firefox canary: always NXDOMAIN.
    Canary,
}

/// The set of names the stub refuses to resolve.
#[derive(Clone, Debug)]
pub struct Filter {
    /// Blocking rules per source, in the order the lists were added, each
    /// rule only in the first list holding it (a name is attributed to
    /// that list).
    block: Vec<Attributed>,
    allow: RuleSet,
    /// The allowed domains given to [`FilterBuilder::allow`], by hash, to
    /// say which one let a name through.
    allow_entries: Vec<(u64, std::sync::Arc<str>)>,
    doh: RuleSet,
    response: BlockResponse,
    ttl: u32,
}

/// A list's rules with what they are attributed to.
#[derive(Clone, Debug)]
struct Attributed {
    source: BlockSource,
    pin: Option<[u8; 32]>,
    rules: RuleSet,
}

/// Default TTL of blocked answers, seconds.
pub const DEFAULT_BLOCKED_TTL: u32 = 60;

impl Default for Filter {
    /// Blocks nothing but still answers the Firefox canary.
    fn default() -> Self {
        FilterBuilder::default().build()
    }
}

impl Filter {
    /// Starts a filter.
    #[must_use]
    pub fn builder() -> FilterBuilder {
        FilterBuilder::default()
    }

    /// How blocked names are answered.
    #[must_use]
    pub const fn response(&self) -> BlockResponse {
        self.response
    }

    /// TTL of blocked answers, seconds.
    #[must_use]
    pub const fn ttl(&self) -> u32 {
        self.ttl
    }

    /// Number of blocking rules, DoH endpoints included.
    #[must_use]
    pub fn block_rules(&self) -> usize {
        self.block
            .iter()
            .map(|list| list.rules.len())
            .sum::<usize>()
            + self.doh.len()
    }

    /// Decision for `name` (normalized: lowercase, no trailing dot).
    pub(crate) fn check(&self, name: &str) -> Verdict<'_> {
        if name == FIREFOX_CANARY {
            return Verdict::Canary;
        }
        let hashes = NameHashes::new(name);
        let listed = self.block.iter().find(|list| list.rules.matches(&hashes));
        if self.allow.matches(&hashes) {
            return if listed.is_some() || self.doh.matches(&hashes) {
                let entry = self
                    .allow_entries
                    .iter()
                    .find(|(hash, _)| hashes.all().contains(hash))
                    .map(|(_, entry)| &**entry);
                Verdict::Overridden(entry)
            } else {
                Verdict::Pass
            };
        }
        if let Some(list) = listed {
            Verdict::Block(&list.source, list.pin.as_ref())
        } else if self.doh.matches(&hashes) {
            Verdict::Block(&LOCAL, None)
        } else {
            Verdict::Pass
        }
    }
}

/// Builds a [`Filter`].
#[derive(Debug)]
pub struct FilterBuilder {
    lists: Vec<Blocklist>,
    allow: Vec<(u64, std::sync::Arc<str>)>,
    block_doh: bool,
    response: BlockResponse,
    ttl: u32,
}

impl Default for FilterBuilder {
    fn default() -> Self {
        Self {
            lists: Vec::new(),
            allow: Vec::new(),
            block_doh: false,
            response: BlockResponse::default(),
            ttl: DEFAULT_BLOCKED_TTL,
        }
    }
}

/// A name that cannot be a filter rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{name}` is not a domain name with at least two labels")]
pub struct InvalidRuleName {
    /// The rejected name.
    pub name: String,
}

impl FilterBuilder {
    /// Applies `list`.
    #[must_use]
    pub fn blocklist(mut self, list: Blocklist) -> Self {
        self.lists.push(list);
        self
    }

    /// Never blocks `domain` or its subdomains, whatever the lists say.
    ///
    /// # Errors
    ///
    /// [`InvalidRuleName`] when `domain` is not a valid name with at least
    /// two labels.
    pub fn allow(mut self, domain: &str) -> Result<Self, InvalidRuleName> {
        let name = normalize(domain).ok_or_else(|| InvalidRuleName {
            name: domain.to_owned(),
        })?;
        self.allow.push((hash_name(&name), name.into()));
        Ok(self)
    }

    /// [`FilterBuilder::allow`] for each of `domains`, skipping names that
    /// cannot be rules (the coordinator validated them; one bad entry does
    /// not drop the rest).
    #[must_use]
    pub fn allow_domains<'a>(mut self, domains: impl IntoIterator<Item = &'a str>) -> Self {
        for domain in domains {
            if let Some(name) = normalize(domain) {
                self.allow.push((hash_name(&name), name.into()));
            } else {
                tracing::debug!("allowed domain skipped: not a rule name");
            }
        }
        self
    }

    /// Blocks the [`DOH_ENDPOINTS`] so browsers cannot bypass the stub.
    #[must_use]
    pub const fn block_doh_endpoints(mut self, block: bool) -> Self {
        self.block_doh = block;
        self
    }

    /// How blocked names are answered.
    #[must_use]
    pub const fn response(mut self, response: BlockResponse) -> Self {
        self.response = response;
        self
    }

    /// TTL of blocked answers, seconds.
    #[must_use]
    pub const fn ttl(mut self, ttl: u32) -> Self {
        self.ttl = ttl;
        self
    }

    /// Merges the lists into one filter.
    #[must_use]
    pub fn build(self) -> Filter {
        let sets: Vec<&RuleSet> = self.lists.iter().map(|list| &list.block).collect();
        let block = self
            .lists
            .iter()
            .zip(RuleSet::disjoint(&sets))
            .filter(|(_, rules)| !rules.is_empty())
            .map(|(list, rules)| Attributed {
                source: list.source(),
                pin: list.pin().copied(),
                rules,
            })
            .collect();
        let list_allow = RuleSet::merge(self.lists.iter().map(|list| &list.allow));
        let local_allow = RuleSet {
            exact: std::iter::empty().collect(),
            subtree: self.allow.iter().map(|(hash, _)| *hash).collect(),
        };
        let allow = RuleSet::merge([&list_allow, &local_allow]);
        let doh = if self.block_doh {
            RuleSet {
                exact: std::iter::empty().collect(),
                subtree: DOH_ENDPOINTS.iter().map(|name| hash_name(name)).collect(),
            }
        } else {
            RuleSet::default()
        };
        Filter {
            block,
            allow,
            allow_entries: self.allow,
            doh,
            response: self.response,
            ttl: self.ttl,
        }
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::BlocklistFormat;

    use super::*;

    fn list(content: &str) -> Blocklist {
        Blocklist::parse(BlocklistFormat::Domains, content.as_bytes())
    }

    #[test]
    fn canary_always_answers() {
        assert_eq!(Filter::default().check(FIREFOX_CANARY), Verdict::Canary);
        assert_eq!(Filter::default().check("example.com"), Verdict::Pass);
    }

    #[test]
    fn lists_merge_and_allowlist_overrides() {
        let filter = Filter::builder()
            .blocklist(list("ads.example\n"))
            .blocklist(list("tracker.example\nads.example\n"))
            .allow("ok.ads.example")
            .unwrap()
            .build();
        assert_eq!(filter.check("ads.example"), Verdict::Block(&LOCAL, None));
        assert_eq!(
            filter.check("x.tracker.example"),
            Verdict::Block(&LOCAL, None)
        );
        assert_eq!(
            filter.check("ok.ads.example"),
            Verdict::Overridden(Some("ok.ads.example"))
        );
        assert_eq!(
            filter.check("deep.ok.ads.example"),
            Verdict::Overridden(Some("ok.ads.example"))
        );
        assert_eq!(filter.check("example"), Verdict::Pass);
        assert_eq!(filter.block_rules(), 2);
    }

    #[test]
    fn adblock_exceptions_override_other_lists() {
        let filter = Filter::builder()
            .blocklist(list("ads.example\n"))
            .blocklist(Blocklist::parse(
                BlocklistFormat::Adblock,
                b"@@||cdn.ads.example^\n",
            ))
            .build();
        assert_eq!(filter.check("cdn.ads.example"), Verdict::Overridden(None));
        assert_eq!(filter.check("ads.example"), Verdict::Block(&LOCAL, None));
    }

    #[test]
    fn a_blocked_name_is_attributed_to_the_first_list_holding_it() {
        let first = BlockSource::List("https://one.example".into());
        let second = BlockSource::List("https://two.example".into());
        let filter = Filter::builder()
            .blocklist(list("ads.example\n").with_origin("https://one.example"))
            .blocklist(list("ads.example\ntracker.example\n").with_origin("https://two.example"))
            .block_doh_endpoints(true)
            .build();
        assert_eq!(filter.check("ads.example"), Verdict::Block(&first, None));
        assert_eq!(
            filter.check("x.tracker.example"),
            Verdict::Block(&second, None)
        );
        assert_eq!(filter.check("dns.google"), Verdict::Block(&LOCAL, None));
        assert_eq!(filter.block_rules(), 2 + DOH_ENDPOINTS.len());
    }

    #[test]
    fn doh_endpoints_only_when_enabled() {
        assert_eq!(Filter::default().check("dns.google"), Verdict::Pass);
        let filter = Filter::builder().block_doh_endpoints(true).build();
        assert_eq!(filter.check("dns.google"), Verdict::Block(&LOCAL, None));
        assert_eq!(
            filter.check("mozilla.cloudflare-dns.com"),
            Verdict::Block(&LOCAL, None)
        );
        assert_eq!(
            filter.check("mask.icloud.com"),
            Verdict::Block(&LOCAL, None)
        );
        let allowed = Filter::builder()
            .block_doh_endpoints(true)
            .allow("dns.google")
            .unwrap()
            .build();
        assert_eq!(
            allowed.check("dns.google"),
            Verdict::Overridden(Some("dns.google"))
        );
    }

    #[test]
    fn invalid_allow_rule() {
        assert!(Filter::builder().allow("localhost").is_err());
    }
}
