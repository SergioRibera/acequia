//! DNS rules: what an administrator edits, why a name is blocked, and what
//! a device's own rules say.

pub use acequia_core::DnsRuleId;
pub use acequia_core::control::admin::{
    DNS_RULE_LISTS_MAX, DNS_RULE_NAME_MAX, DNS_RULE_NAMES_MAX, DnsOutcome, DnsRuleRole,
};

use super::{DnsListId, Effect, Schedule, Selector, Target};

/// A rule as it is edited.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsRuleForm {
    pub name: String,
    pub effect: Effect,
    pub enabled: bool,
    pub who: Selector,
    pub lists: Vec<DnsListId>,
    /// Names, with their subdomains.
    pub names: Vec<String>,
    /// Also blocks public encrypted DNS.
    pub block_doh: bool,
    pub schedule: Option<Schedule>,
    /// When it ends, in Unix seconds.
    pub until: Option<i64>,
    /// Tells the person when one of `names` is what blocks.
    pub tell: bool,
}

impl DnsRuleForm {
    /// Whether it blocks names of its own, which is what it can tell of.
    #[must_use]
    pub fn blocks_names(&self) -> bool {
        self.effect == Effect::Block && !self.names.is_empty()
    }
}

impl Default for DnsRuleForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            effect: Effect::Block,
            enabled: true,
            who: Selector::default(),
            lists: Vec::new(),
            names: Vec::new(),
            block_doh: false,
            schedule: None,
            until: None,
            tell: false,
        }
    }
}

/// A rule with its state.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsRule {
    pub id: DnsRuleId,
    pub form: DnsRuleForm,
    /// It ended and was turned off.
    pub expired: bool,
    /// It applies now.
    pub active: bool,
    /// When `active` changes by itself, in Unix seconds.
    pub changes_at: Option<i64>,
    pub people: u32,
    pub devices: u32,
    /// It names somebody who no longer exists.
    pub broken: bool,
}

/// "Nadie puede apagar el filtro" as it is edited.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DnsFilterLockForm {
    pub enabled: bool,
    pub who: Selector,
}

/// The lock as saved, and how many it is for.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DnsFilterLockInfo {
    pub form: DnsFilterLockForm,
    pub people: u32,
    pub devices: u32,
}

/// What saving a rule would do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DnsRuleReach {
    /// Devices whose filter changes.
    pub devices: u32,
    pub needs_approval: bool,
}

/// One rule that names the name asked about.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsExplainedRule {
    pub rule: DnsRule,
    pub role: DnsRuleRole,
    /// The list that holds the name; `None` when the rule itself does.
    pub list: Option<String>,
}

/// Why a name is blocked for somebody, or is not.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsExplained {
    pub who: Target,
    pub name: String,
    pub outcome: DnsOutcome,
    /// When that changes by itself, in Unix seconds.
    pub until: Option<i64>,
    /// The one that decides first.
    pub rules: Vec<DnsExplainedRule>,
    /// Lists that could not be looked at yet.
    pub unread: Vec<String>,
}

/// Something a rule lets this person or device through to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AllowedName {
    /// A domain, or a list's name.
    pub name: String,
    pub is_list: bool,
    /// Until when, in Unix seconds; `None` for always.
    pub until: Option<i64>,
}

/// A name as people paste it (`https://www.Example.com/a`), as a domain;
/// `None` when it is not one.
#[must_use]
pub fn domain_of(text: &str) -> Option<String> {
    let text = text.trim();
    let rest = text.split_once("://").map_or(text, |(_, rest)| rest);
    let host = rest
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or(rest)
        .trim_start_matches("*.")
        .trim_matches('.')
        .to_lowercase();
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    (host.len() <= 253 && host.contains('.') && host.split('.').all(label_ok)).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasted_addresses_are_read_as_domains() {
        let read = |text: &str| domain_of(text);
        assert_eq!(read(" YouTube.com ").as_deref(), Some("youtube.com"));
        assert_eq!(
            read("https://www.example.com:8443/a?b").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(read("*.ads.example.").as_deref(), Some("ads.example"));
        for bad in ["", "localhost", "no es un dominio", "a..b", "-a.example"] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }
}
