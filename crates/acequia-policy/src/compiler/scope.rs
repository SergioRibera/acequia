//! Policy scopes resolved to device sets of the indexed directory.

use super::Direction;
use crate::directory::{Index, Types};
use crate::policy::{ScopeConstraint, Shape};
use crate::posture::Requirements;

/// The devices a principal or resource scope admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Scope {
    /// Every device.
    All,
    /// Devices transitively `in` the entity at this position.
    Members(u32),
    /// No device.
    Empty,
}

impl Scope {
    /// Resolves `constraint` exactly as Cedar evaluates it on device
    /// principals and resources: `==` only matches devices, `in` matches the
    /// entity and its descendants, `is` matches the device type, and entities
    /// the directory does not hold match nothing.
    pub(super) fn resolve(constraint: &ScopeConstraint, index: &Index, types: &Types) -> Self {
        let members = |uid| index.resolve(types, uid).map_or(Self::Empty, Self::Members);
        match constraint {
            ScopeConstraint::Any => Self::All,
            ScopeConstraint::Eq(uid) => match index.resolve(types, uid) {
                Some(device) if index.is_device(device) => Self::Members(device),
                Some(_) | None => Self::Empty,
            },
            ScopeConstraint::In(uid) => members(uid),
            ScopeConstraint::Is(kind) if types.is_device(kind) => Self::All,
            ScopeConstraint::IsIn(kind, uid) if types.is_device(kind) => members(uid),
            ScopeConstraint::Is(_) | ScopeConstraint::IsIn(..) => Self::Empty,
        }
    }

    pub(super) fn contains(self, index: &Index, device: u32) -> bool {
        match self {
            Self::All => true,
            Self::Members(entity) => index.is_in(device, entity),
            Self::Empty => false,
        }
    }

    /// The devices of this scope, sorted.
    pub(super) fn members(self, index: &Index) -> &[u32] {
        match self {
            Self::All => index.devices(),
            Self::Members(entity) => index.members(entity),
            Self::Empty => &[],
        }
    }

    /// Whether every device of `other` is in this scope.
    pub(super) fn covers(self, other: Self, index: &Index) -> bool {
        match (self, other) {
            (Self::All, _) | (_, Self::Empty) => true,
            (Self::Members(entity), Self::Members(inner)) => {
                index.ancestors(inner).binary_search(&entity).is_ok()
            }
            (Self::Members(_) | Self::Empty, Self::All) | (Self::Empty, Self::Members(_)) => false,
        }
    }
}

/// A policy resolved against the directory: its scopes, plus the clauses
/// the compiler evaluates itself.
#[derive(Clone, Debug)]
pub(super) struct Scoped {
    /// Position in the policy's shapes.
    pub(super) shape: usize,
    /// Cedar decides its clauses.
    pub(super) conditional: bool,
    pub(super) principal: Scope,
    pub(super) resource: Scope,
    /// The principal must be in none of these (positions; exceptions the
    /// directory lacks match nothing, as in Cedar).
    pub(super) exceptions: Vec<u32>,
    /// Both devices must have the same owner.
    pub(super) same_owner: bool,
    /// Posture the principal must meet.
    pub(super) requires: Requirements,
}

impl Scoped {
    pub(super) fn resolve(position: usize, shape: &Shape, index: &Index, types: &Types) -> Self {
        let mut exceptions: Vec<u32> = shape
            .exceptions
            .iter()
            .filter_map(|uid| index.resolve(types, uid))
            .collect();
        exceptions.sort_unstable();
        exceptions.dedup();
        Self {
            shape: position,
            conditional: shape.conditional,
            principal: Scope::resolve(&shape.principal, index, types),
            resource: Scope::resolve(&shape.resource, index, types),
            exceptions,
            same_owner: shape.same_owner,
            requires: shape.meta.requires,
        }
    }

    /// Scopes alone decide which pairs it matches: no exceptions, owner
    /// relation or posture.
    pub(super) fn is_plain(&self) -> bool {
        self.exceptions.is_empty() && !self.same_owner && self.requires.is_empty()
    }

    /// Every device of the principal scope is admitted as principal of every
    /// pair the scopes form: no owner relation or posture, and no exception
    /// holding a device of the principal scope.
    ///
    /// Unlike [`Scoped::is_plain`], an exception that excepts no device does
    /// not count, so the answer depends only on device memberships, never on
    /// whether an empty group, user or organization exists: changes
    /// [`Compiler::collect_affected`] tracks through the changed devices.
    ///
    /// [`Compiler::collect_affected`]: super::Compiler::collect_affected
    pub(super) fn admits_whole_principal(&self, index: &Index) -> bool {
        !self.same_owner && self.requires.is_empty() && !self.excepts_any(index)
    }

    /// Some device of the principal scope lies in an exception.
    fn excepts_any(&self, index: &Index) -> bool {
        self.exceptions.iter().any(|&exception| {
            index
                .members(exception)
                .iter()
                .any(|&device| self.principal.contains(index, device))
        })
    }

    /// Whether `device` may be the principal: in the scope, not excepted
    /// and meeting the posture requirements.
    pub(super) fn admits_principal(&self, index: &Index, device: u32) -> bool {
        self.principal.contains(index, device)
            && !self.excepted(index, device)
            && self.requires.satisfied_by(index.compliance(device))
    }

    pub(super) fn excepted(&self, index: &Index, device: u32) -> bool {
        self.exceptions
            .iter()
            .any(|&exception| index.is_in(device, exception))
    }

    /// Whether `node` can be on its side of a pair at all: in its scope
    /// (and admitted as principal on the outbound side), and owned when
    /// pairs need an owner.
    pub(super) fn holds(&self, index: &Index, node: u32, direction: Direction) -> bool {
        let side = match direction {
            Direction::Inbound => self.resource.contains(index, node),
            Direction::Outbound => self.admits_principal(index, node),
        };
        side && (!self.same_owner || index.owner(node).is_some())
    }

    /// Whether the other device of a pair with `node`, whose side
    /// [`Scoped::holds`] has checked, is admitted too.
    pub(super) fn admits_other(
        &self,
        index: &Index,
        from: u32,
        to: u32,
        direction: Direction,
    ) -> bool {
        let side = match direction {
            Direction::Inbound => self.admits_principal(index, from),
            Direction::Outbound => self.resource.contains(index, to),
        };
        side && (!self.same_owner || index.same_owner(from, to))
    }

    /// The devices that may be on the other side of a pair with `node`,
    /// where `direction` tells `node`'s side: a superset the decision
    /// narrows. For "own devices", the other devices of `node`'s owner.
    pub(super) fn others<'a>(
        &self,
        index: &'a Index,
        node: u32,
        direction: Direction,
    ) -> &'a [u32] {
        if self.same_owner {
            return index.owner(node).map_or(&[], |owner| index.members(owner));
        }
        match direction {
            Direction::Inbound => self.principal.members(index),
            Direction::Outbound => self.resource.members(index),
        }
    }
}
