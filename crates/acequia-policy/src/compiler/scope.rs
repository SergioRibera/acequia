//! Policy scopes resolved to device sets of the indexed directory.

use crate::directory::{Index, Types};
use crate::policy::ScopeConstraint;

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
}
