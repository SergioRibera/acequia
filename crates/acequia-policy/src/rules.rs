//! Access rules: what admins see and edit. A rule compiles to one or more
//! Cedar policies sharing its `@rule("<id>")` annotation, one per subject,
//! target and protocol, all on the compiler's fast path; canonical Cedar is
//! recognised back into rules, and anything else is an advanced rule that
//! carries its text.

mod emit;
mod model;
mod recognise;
mod validate;

use std::fmt;
use std::str::FromStr;

use acequia_core::{DeviceId, GroupId, LocalId, OrgId, ParseIdError};

pub use model::{
    AdvancedRule, Effect, PortRule, Rule, RuleEntry, RuleMeta, Selector, Target, summarize_change,
};
pub use recognise::RuleSet;
pub use validate::{
    Catalog, DESCRIPTION_MAX, EXCEPTIONS_MAX, Field, InvalidRule, NAME_MAX, PORTS_MAX, RuleError,
    TARGETS_MAX, parse_ports,
};

use crate::policy::Shape;

/// Identifier of a rule: `(OrgId, LocalId)` like every acequia id, written
/// `<org hex>/<local hex>`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleId {
    org: OrgId,
    local: LocalId,
}

impl RuleId {
    /// Rule `local` of organization `org`.
    #[must_use]
    pub const fn new(org: OrgId, local: LocalId) -> Self {
        Self { org, local }
    }

    /// The organization the rule belongs to.
    #[must_use]
    pub const fn org(&self) -> OrgId {
        self.org
    }

    /// The id within the organization.
    #[must_use]
    pub const fn local(&self) -> LocalId {
        self.local
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.org, self.local)
    }
}

impl fmt::Debug for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RuleId({self})")
    }
}

impl FromStr for RuleId {
    type Err = ParseIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        // Same text form as every acequia id.
        let id: GroupId = text.parse()?;
        Ok(Self::new(id.org(), id.local()))
    }
}

/// An imported share: a partner organization's group offered to this one.
/// Opaque until federation lands; it compiles to the partner group as
/// resource, marked `@target("shared")`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShareId(GroupId);

impl ShareId {
    /// The share of the partner's `group`.
    #[must_use]
    pub const fn new(group: GroupId) -> Self {
        Self(group)
    }

    /// The partner's group.
    #[must_use]
    pub const fn group(&self) -> GroupId {
        self.0
    }
}

/// What a compiled policy belongs to: its rule, or the policy itself when
/// it carries no `@rule` (hand-written text not yet given an id).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuleKey {
    /// A rule's policies.
    Rule(RuleId),
    /// A policy without a rule, by Cedar policy id.
    Policy(String),
}

impl RuleKey {
    pub(crate) fn of(shape: &Shape) -> Self {
        shape
            .meta
            .rule
            .map_or_else(|| Self::Policy(shape.id.to_string()), Self::Rule)
    }
}

/// Something worth telling the admin about a rule or a change, that does
/// not stop it from being applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// The change grants nothing that is not already granted.
    NoEffect {
        /// Rules that already allow everything the changed rule allows.
        covered_by: Vec<RuleKey>,
    },
    /// A block already covers everything the rule allows.
    Overridden {
        /// The overridden rule.
        rule: RuleKey,
        /// The blocks that cover it.
        by: Vec<RuleKey>,
    },
    /// No device the rule applies to meets its posture requirements today.
    NoDeviceMeetsRequirements {
        /// The rule.
        rule: RuleKey,
    },
    /// A device would get more peers than its netmap budget.
    PeerBudget {
        /// The device with the most peers.
        device: DeviceId,
        /// How many it would have.
        peers: usize,
        /// The budget.
        cap: usize,
    },
    /// More exceptions than a rule should carry.
    TooManyExceptions {
        /// How many it has.
        len: usize,
        /// The recommended maximum.
        max: usize,
    },
}
