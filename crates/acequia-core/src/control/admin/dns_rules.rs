//! DNS rules: who may not look up what, when and until when.
//!
//! Which rule wins for a device takes no numbers: a rule for a person or a
//! device beats one for a group, which beats one for everyone; between two
//! of the same level, allowing beats blocking.

use serde::{Deserialize, Serialize};

use super::{Effect, ScheduleSpec, Selector, Target};
use crate::{DnsListId, DnsRuleId, UserId};

/// Rules of an organization.
pub const DNS_RULES_MAX: usize = 300;
/// Characters of a rule's name.
pub const DNS_RULE_NAME_MAX: usize = 60;
/// Lists one rule names.
pub const DNS_RULE_LISTS_MAX: usize = 32;
/// Names one rule holds.
pub const DNS_RULE_NAMES_MAX: usize = 200;
/// Names the rules of an organization hold together: a node gets all of
/// its rules in one message.
pub const DNS_RULES_NAMES_MAX: usize = 2_000;
/// People, groups and devices one rule names, exceptions included.
pub const DNS_RULE_WHO_MAX: usize = 32;

/// A rule as it is edited. It names at least one list or name, or blocks
/// public encrypted DNS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRuleSpec {
    /// 1 to [`DNS_RULE_NAME_MAX`] characters. Whoever it blocks sees it
    /// when a name of `names` is what blocks.
    pub name: String,
    /// Block or allow.
    pub effect: Effect,
    /// On or off.
    pub enabled: bool,
    /// The organization, groups, people and devices it is for.
    pub who: Selector,
    /// Block lists, at most [`DNS_RULE_LISTS_MAX`]. An allow lets through
    /// every name they block.
    pub lists: Vec<DnsListId>,
    /// Names, with their subdomains; at most [`DNS_RULE_NAMES_MAX`].
    pub names: Vec<String>,
    /// Also block the public DNS-over-HTTPS endpoints; blocks only. No
    /// rule allows them where one blocks them.
    pub block_doh: bool,
    /// When it applies; always when `None`.
    pub schedule: Option<ScheduleSpec>,
    /// When it ends (Unix seconds): it stays, turned off.
    pub until: Option<i64>,
}

/// A rule with its state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRuleView {
    /// Its id.
    pub id: DnsRuleId,
    /// The rule.
    pub rule: DnsRuleSpec,
    /// It ended and was turned off.
    pub expired: bool,
    /// It applies now: on, not over, and inside its hours.
    pub active: bool,
    /// When `active` changes by itself (Unix seconds).
    pub changes_at: Option<i64>,
    /// People it is for.
    pub people: u32,
    /// Devices it is for.
    pub devices: u32,
    /// It names somebody or something that no longer exists.
    pub broken: bool,
    /// Who made it, when a person did.
    pub created_by: Option<UserId>,
    /// When it was made (Unix seconds); 0 when not known.
    pub created_at: i64,
}

/// What happens to a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsOutcome {
    /// No rule concerns it: it resolves.
    Open,
    /// A rule lets it through.
    Allowed,
    /// A rule blocks it.
    Blocked,
}

/// What a rule that names the looked up name does in the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsRuleRole {
    /// It decides.
    Wins,
    /// It applies, and another one beats it.
    Beaten,
    /// It is outside its hours.
    Closed,
    /// It is not for them.
    NotForThem,
}

/// One rule that names the name asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsExplainedRule {
    /// The rule.
    pub id: DnsRuleId,
    /// What it does.
    pub role: DnsRuleRole,
    /// The list that holds the name; `None` when the rule itself does.
    pub list: Option<DnsListId>,
}

/// Why a name is blocked, or is not
/// ([`super::AdminCall::DnsExplain`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsExplanation {
    /// Whom it is about: a person or a device.
    pub who: Target,
    /// The name, as it was understood.
    pub name: String,
    /// What happens.
    pub outcome: DnsOutcome,
    /// When that changes by itself (Unix seconds), as far as the rules
    /// that name it say.
    pub until: Option<i64>,
    /// The rules that name it, the one that decides first.
    pub rules: Vec<DnsExplainedRule>,
    /// Lists whose content the coordinator does not have yet, which could
    /// not be looked at.
    pub unread: Vec<DnsListId>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::admin::{DNS_LIST_URL_MAX, DNS_LISTS_MAX};
    use crate::control::{DnsLevel, DnsRule, DnsRules, encode_value};
    use crate::{BlocklistFormat, BlocklistRef, Id, LocalId, OrgId};

    /// Largest message a session takes.
    const FRAME: usize = 1_000_000;
    /// Longest name of a domain.
    const DOMAIN: usize = 253;

    fn schedule() -> ScheduleSpec {
        ScheduleSpec {
            days: 127,
            from: 1_439,
            to: 1_438,
            zone: "America/Argentina/ComodRivadavia".to_owned(),
        }
    }

    /// Names of the rule at `index` when the first ones hold all they may.
    fn names(index: usize) -> Vec<String> {
        let left = DNS_RULES_NAMES_MAX.saturating_sub(index * DNS_RULE_NAMES_MAX);
        vec!["a".repeat(DOMAIN); left.min(DNS_RULE_NAMES_MAX)]
    }

    #[test]
    fn the_most_rules_fit_a_message() {
        let to_node = DnsRules {
            now: i64::MAX,
            lists: vec![
                BlocklistRef {
                    url: "u".repeat(DNS_LIST_URL_MAX),
                    blake3: [255; 32],
                    format: BlocklistFormat::Domains,
                };
                DNS_LISTS_MAX
            ],
            rules: (0..DNS_RULES_MAX)
                .map(|index| {
                    let names = names(index);
                    DnsRule {
                        label: if names.is_empty() {
                            String::new()
                        } else {
                            "\u{1F512}".repeat(DNS_RULE_NAME_MAX)
                        },
                        allows: true,
                        level: DnsLevel::Person,
                        lists: vec![99; DNS_RULE_LISTS_MAX],
                        names,
                        block_doh: true,
                        schedule: Some(schedule()),
                        until: Some(i64::MAX),
                    }
                })
                .collect(),
        };
        let org = OrgId::from([1; 32]);
        let bytes = encode_value(&to_node, Some(org)).unwrap().len();
        assert!(bytes < FRAME, "to a node: {bytes} bytes");

        let user: UserId = Id::new(org, LocalId::from([255; 16]));
        let list: DnsListId = Id::new(org, LocalId::from([255; 16]));
        let to_admin: Vec<DnsRuleView> = (0..DNS_RULES_MAX)
            .map(|index| DnsRuleView {
                id: Id::new(org, LocalId::from([255; 16])),
                rule: DnsRuleSpec {
                    name: "\u{1F512}".repeat(DNS_RULE_NAME_MAX),
                    effect: Effect::Allow,
                    enabled: true,
                    who: Selector {
                        any_of: vec![Target::User(user); DNS_RULE_WHO_MAX],
                        except: Vec::new(),
                    },
                    lists: vec![list; DNS_RULE_LISTS_MAX],
                    names: names(index),
                    block_doh: false,
                    schedule: Some(schedule()),
                    until: Some(i64::MAX),
                },
                expired: false,
                active: true,
                changes_at: Some(i64::MAX),
                people: u32::MAX,
                devices: u32::MAX,
                broken: false,
                created_by: Some(user),
                created_at: i64::MAX,
            })
            .collect();
        let bytes = encode_value(&to_admin, Some(org)).unwrap().len();
        assert!(bytes < FRAME, "to an administrator: {bytes} bytes");
    }
}
