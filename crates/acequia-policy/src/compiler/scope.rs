//! Policy scopes resolved to device sets of one directory snapshot.

use std::iter::Copied;
use std::ops::Range;
use std::slice;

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
                Some(device) if device < index.device_count() => Self::Members(device),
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

    pub(super) fn members(self, index: &Index) -> Members<'_> {
        match self {
            Self::All => Members::All(0..index.device_count()),
            Self::Members(entity) => Members::Some(index.members(entity).iter().copied()),
            Self::Empty => Members::Some([].iter().copied()),
        }
    }
}

/// Iterator over the devices of a [`Scope`].
#[derive(Clone, Debug)]
pub(super) enum Members<'a> {
    All(Range<u32>),
    Some(Copied<slice::Iter<'a, u32>>),
}

impl Iterator for Members<'_> {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        match self {
            Self::All(range) => range.next(),
            Self::Some(devices) => devices.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::All(range) => range.size_hint(),
            Self::Some(devices) => devices.size_hint(),
        }
    }
}
