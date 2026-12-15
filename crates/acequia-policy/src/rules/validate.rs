//! Validation of rules, with errors the editor can show next to the field
//! they concern. The coordinator is authoritative; the app mirrors it.

use std::collections::HashSet;

use acequia_core::{DeviceId, PortRange, Protocol};

use super::model::{Effect, PortRule, Rule, Target};
use super::{RuleId, Warning};
use crate::posture::Requirements;

/// Names are 1 to this many characters.
pub const NAME_MAX: usize = 80;
/// Descriptions are at most this many characters.
pub const DESCRIPTION_MAX: usize = 280;
/// Targets per selector side.
pub const TARGETS_MAX: usize = 50;
/// Exceptions beyond this give [`Warning::TooManyExceptions`].
pub const EXCEPTIONS_MAX: usize = 20;
/// Port entries per rule.
pub const PORTS_MAX: usize = 32;

/// What validation needs from the directory and the exit-node table.
pub trait Catalog {
    /// Whether `target` names an entity that exists and is not revoked
    /// (asked for groups, users, devices, organizations, exit nodes and
    /// shares; never for [`Target::OwnDevices`]).
    fn contains(&self, target: &Target) -> bool;
    /// Whether `device` is an approved exit node.
    fn is_exit_node(&self, device: DeviceId) -> bool;
}

/// The part of a rule an error concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Field {
    /// The name.
    Name,
    /// The description.
    Description,
    /// "Who".
    Who,
    /// "Except" of "who".
    Except,
    /// "Can access".
    Reaches,
    /// Ports.
    Ports,
    /// Device requirements.
    Requires,
}

/// One reason a rule cannot be saved.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    /// The name is empty.
    #[error("the rule needs a name")]
    NameEmpty,
    /// The name is too long.
    #[error("the name has {len} characters; at most {max}")]
    NameTooLong {
        /// Characters given.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// Another rule has the same name (ignoring case).
    #[error("another rule is already called {name}")]
    NameTaken {
        /// The name.
        name: String,
    },
    /// Control characters other than line breaks in a text field.
    #[error("the {field:?} contains control characters")]
    ControlCharacter {
        /// The field.
        field: Field,
    },
    /// The description is too long.
    #[error("the description has {len} characters; at most {max}")]
    DescriptionTooLong {
        /// Characters given.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// Nobody chosen in "who".
    #[error("choose at least one group, person or device")]
    WhoEmpty,
    /// Nothing chosen in "can access".
    #[error("choose at least one target")]
    ReachesEmpty,
    /// Too many chips on one side.
    #[error("{len} targets in {field:?}; at most {max}")]
    TooManyTargets {
        /// The side.
        field: Field,
        /// Targets given.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The same chip twice on one side.
    #[error("{target:?} appears twice in {field:?}")]
    DuplicateTarget {
        /// The side.
        field: Field,
        /// The repeated target.
        target: Target,
    },
    /// A target that no longer exists (deleted or revoked).
    #[error("{target:?} no longer exists")]
    UnknownTarget {
        /// The side.
        field: Field,
        /// The missing target.
        target: Target,
    },
    /// "Own devices", internet or a share outside "can access".
    #[error("{target:?} can only be chosen in \"can access\"")]
    TargetNotAllowed {
        /// The side.
        field: Field,
        /// The target.
        target: Target,
    },
    /// Exceptions are only for "who".
    #[error("exceptions only apply to who")]
    ExceptOnReaches,
    /// Internet through an exit node can only be allowed.
    #[error("internet through an exit node can only be allowed, not blocked")]
    InternetOnBlock,
    /// Internet targets take no ports.
    #[error("internet through an exit node takes no ports")]
    PortsWithInternet,
    /// The device is not an approved exit node.
    #[error("{device} is not an approved exit node")]
    NotAnExitNode {
        /// The device.
        device: DeviceId,
    },
    /// A block blocks all traffic.
    #[error("a block takes no ports")]
    PortsOnBlock,
    /// A block applies to every device.
    #[error("a block takes no device requirements")]
    RequirementsOnBlock,
    /// Too many port entries.
    #[error("{len} port entries; at most {max}")]
    TooManyPorts {
        /// Entries given.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// A port outside 1 to 65535.
    #[error("{port} is not a port: they go from 1 to 65535")]
    PortOutOfRange {
        /// The number given.
        port: u64,
    },
    /// A range written high to low.
    #[error("the range goes from low to high, for example 8000-8100")]
    PortRangeReversed {
        /// First number given.
        first: u16,
        /// Last number given.
        last: u16,
    },
    /// Ping takes no ports.
    #[error("ping takes no ports")]
    IcmpWithPorts,
    /// Port text that is not numbers and ranges.
    #[error("expected ports like 8080, 8000-8100 or 22, 443")]
    MalformedPorts,
    /// The same requirement twice.
    #[error("the requirement {check} appears twice")]
    DuplicateRequirement {
        /// The repeated check.
        check: String,
    },
    /// Advanced rules are only turned on or off, or deleted.
    #[error("rule {id} uses conditions the editor does not show; edit its text instead")]
    AdvancedReadOnly {
        /// The rule.
        id: RuleId,
    },
}

/// Every reason a rule cannot be saved.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid rule: {}", errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
pub struct InvalidRule {
    /// The errors, in field order.
    pub errors: Vec<RuleError>,
}

impl Rule {
    /// Checks the rule against the contract's limits and `catalog`. Name
    /// uniqueness needs the other rules:
    /// [`RuleSet::validate`](super::RuleSet::validate) checks it too.
    ///
    /// # Errors
    ///
    /// [`InvalidRule`] with every problem found.
    pub fn validate(&self, catalog: &impl Catalog) -> Result<Vec<Warning>, InvalidRule> {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        let name_len = self.name.chars().count();
        if self.name.trim().is_empty() {
            errors.push(RuleError::NameEmpty);
        } else if name_len > NAME_MAX {
            errors.push(RuleError::NameTooLong {
                len: name_len,
                max: NAME_MAX,
            });
        }
        if self.name.chars().any(char::is_control) {
            errors.push(RuleError::ControlCharacter { field: Field::Name });
        }
        let description_len = self.description.chars().count();
        if description_len > DESCRIPTION_MAX {
            errors.push(RuleError::DescriptionTooLong {
                len: description_len,
                max: DESCRIPTION_MAX,
            });
        }
        if self
            .description
            .chars()
            .any(|c| c.is_control() && c != '\n')
        {
            errors.push(RuleError::ControlCharacter {
                field: Field::Description,
            });
        }

        self.check_targets(catalog, &mut errors);
        if self.who.except.len() > EXCEPTIONS_MAX {
            warnings.push(Warning::TooManyExceptions {
                len: self.who.except.len(),
                max: EXCEPTIONS_MAX,
            });
        }

        if self.effect == Effect::Block && !self.ports.is_empty() {
            errors.push(RuleError::PortsOnBlock);
        }
        if self.effect == Effect::Block && !self.requires.is_empty() {
            errors.push(RuleError::RequirementsOnBlock);
        }
        if self.ports.len() > PORTS_MAX {
            errors.push(RuleError::TooManyPorts {
                len: self.ports.len(),
                max: PORTS_MAX,
            });
        }
        for port in &self.ports {
            if let PortRule::Tcp(range) | PortRule::Udp(range) = port {
                let (first, _): (u16, u16) = (*range).into();
                if first == 0 {
                    errors.push(RuleError::PortOutOfRange { port: 0 });
                }
            }
        }
        if let Err(error) = Requirements::try_from_checks(self.requires.iter().copied()) {
            errors.push(RuleError::DuplicateRequirement {
                check: match error {
                    crate::posture::PostureError::Duplicate(check)
                    | crate::posture::PostureError::UnknownCheck(check)
                    | crate::posture::PostureError::Malformed(check) => check,
                },
            });
        }
        if errors.is_empty() {
            Ok(warnings)
        } else {
            Err(InvalidRule { errors })
        }
    }

    /// The "who" and "can access" checks.
    fn check_targets(&self, catalog: &impl Catalog, errors: &mut Vec<RuleError>) {
        if self.who.any_of.is_empty() {
            errors.push(RuleError::WhoEmpty);
        }
        if self.reaches.any_of.is_empty() {
            errors.push(RuleError::ReachesEmpty);
        }
        if !self.reaches.except.is_empty() {
            errors.push(RuleError::ExceptOnReaches);
        }
        for (field, targets, max) in [
            (Field::Who, &self.who.any_of, TARGETS_MAX),
            (Field::Except, &self.who.except, usize::MAX),
            (Field::Reaches, &self.reaches.any_of, TARGETS_MAX),
        ] {
            if targets.len() > max {
                errors.push(RuleError::TooManyTargets {
                    field,
                    len: targets.len(),
                    max,
                });
            }
            let mut seen = HashSet::new();
            for &target in targets {
                if !seen.insert(target) {
                    errors.push(RuleError::DuplicateTarget { field, target });
                }
                let special = matches!(
                    target,
                    Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. }
                );
                if special && field != Field::Reaches {
                    errors.push(RuleError::TargetNotAllowed { field, target });
                    continue;
                }
                if target != Target::OwnDevices && !catalog.contains(&target) {
                    errors.push(RuleError::UnknownTarget { field, target });
                }
                if let Target::Internet { exit } = target {
                    if self.effect == Effect::Block {
                        errors.push(RuleError::InternetOnBlock);
                    }
                    if !self.ports.is_empty() {
                        errors.push(RuleError::PortsWithInternet);
                    }
                    if !catalog.is_exit_node(exit) {
                        errors.push(RuleError::NotAnExitNode { device: exit });
                    }
                }
            }
        }
    }
}

/// Parses what an admin types in the custom ports field for `protocol`:
/// `8080`, `8000-8100` or several separated by commas.
///
/// # Errors
///
/// [`RuleError::PortOutOfRange`] for 0 or numbers above 65535,
/// [`RuleError::PortRangeReversed`] for a range written high to low,
/// [`RuleError::IcmpWithPorts`] for ICMP with any port, and
/// [`RuleError::MalformedPorts`] for anything else that is not ports.
pub fn parse_ports(protocol: Protocol, text: &str) -> Result<Vec<PortRule>, RuleError> {
    let text = text.trim();
    match protocol {
        Protocol::Icmp => {
            return if text.is_empty() {
                Ok(vec![PortRule::Icmp])
            } else {
                Err(RuleError::IcmpWithPorts)
            };
        }
        Protocol::Any => return Err(RuleError::MalformedPorts),
        Protocol::Tcp | Protocol::Udp => {}
    }
    let port = |item: &str| -> Result<u16, RuleError> {
        let item = item.trim();
        if item.is_empty() || !item.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(RuleError::MalformedPorts);
        }
        let value: u64 = item
            .parse()
            .map_err(|_| RuleError::PortOutOfRange { port: u64::MAX })?;
        match u16::try_from(value) {
            Ok(port) if port > 0 => Ok(port),
            Ok(_) | Err(_) => Err(RuleError::PortOutOfRange { port: value }),
        }
    };
    text.split(',')
        .map(|item| {
            let range = match item.split_once('-') {
                Some((first, last)) => {
                    let (first, last) = (port(first)?, port(last)?);
                    PortRange::try_from((first, last))
                        .map_err(|_| RuleError::PortRangeReversed { first, last })?
                }
                None => PortRange::single(port(item)?),
            };
            Ok(match protocol {
                Protocol::Udp => PortRule::Udp(range),
                Protocol::Tcp | Protocol::Any | Protocol::Icmp => PortRule::Tcp(range),
            })
        })
        .collect()
}
