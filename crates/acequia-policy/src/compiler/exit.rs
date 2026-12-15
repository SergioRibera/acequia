//! Exit-node grants: which exit nodes a device may send its internet
//! traffic through (`use_exit`), decided like `connect` over the policies
//! whose action admits `use_exit`.

use std::collections::{BTreeSet, HashMap};

use acequia_core::DeviceId;

use super::{Action, Answer, Compiler, Direction, PairKey};
use crate::policy::CompileError;

impl Compiler {
    /// Whether `from` may use `exit` as exit node. Whether `exit` is an
    /// approved exit node is the coordinator's to check.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks either device.
    pub fn may_use_exit(&self, from: DeviceId, exit: DeviceId) -> Result<bool, CompileError> {
        let (source, target) = (self.position(from)?, self.position(exit)?);
        if source == target {
            return Ok(false);
        }
        let (permits, forbids) = self.principal_policies(Action::UseExit, source);
        let mut matched = Vec::new();
        // `use_exit` answers are not shared with `connect` ones.
        let mut answers: HashMap<PairKey, Answer> = HashMap::new();
        self.decide_with(
            Action::UseExit,
            source,
            target,
            Direction::Outbound,
            &permits,
            &forbids,
            &mut matched,
            &mut answers,
        );
        Ok(!matched.is_empty())
    }

    /// The exit nodes `node` may use: what its netmap carries
    /// ([`NetmapView::exits`](crate::NetmapView::exits)).
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn exit_nodes(&self, node: DeviceId) -> Result<BTreeSet<DeviceId>, CompileError> {
        let at = self.position(node)?;
        Ok(self.exits_at(at, &mut HashMap::new()))
    }

    /// The devices that may use `exit` as exit node.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `exit`.
    pub fn exit_users(&self, exit: DeviceId) -> Result<BTreeSet<DeviceId>, CompileError> {
        let at = self.position(exit)?;
        Ok(self.exit_users_at(at, &mut HashMap::new()))
    }

    pub(super) fn exits_at(
        &self,
        node: u32,
        answers: &mut HashMap<PairKey, Answer>,
    ) -> BTreeSet<DeviceId> {
        self.exit_pairs(node, Direction::Outbound, answers)
    }

    pub(super) fn exit_users_at(
        &self,
        node: u32,
        answers: &mut HashMap<PairKey, Answer>,
    ) -> BTreeSet<DeviceId> {
        self.exit_pairs(node, Direction::Inbound, answers)
    }

    /// The devices on the other side of a granted `use_exit` pair with
    /// `node` on `direction`'s side.
    fn exit_pairs(
        &self,
        node: u32,
        direction: Direction,
        answers: &mut HashMap<PairKey, Answer>,
    ) -> BTreeSet<DeviceId> {
        let index = &*self.index;
        let layer = &self.exit;
        if layer.permits.is_empty() {
            return BTreeSet::new();
        }
        let permits: Vec<usize> = (0..)
            .zip(&layer.permits)
            .filter(|(_, permit)| permit.scoped.holds(index, node, direction))
            .map(|(position, _)| position)
            .collect();
        let forbids: Vec<usize> = (0..)
            .zip(&layer.forbids)
            .filter(|(_, forbid)| forbid.holds(index, node, direction))
            .map(|(position, _)| position)
            .collect();
        let mut candidates: Vec<u32> = permits
            .iter()
            .flat_map(|&permit| layer.permits[permit].scoped.others(index, node, direction))
            .copied()
            .filter(|&other| other != node)
            .collect();
        candidates.sort_unstable();
        candidates.dedup();
        let mut matched = Vec::new();
        candidates
            .into_iter()
            .filter(|&other| {
                let (from, to) = match direction {
                    Direction::Outbound => (node, other),
                    Direction::Inbound => (other, node),
                };
                self.decide_with(
                    Action::UseExit,
                    from,
                    to,
                    direction,
                    &permits,
                    &forbids,
                    &mut matched,
                    answers,
                );
                !matched.is_empty()
            })
            .map(|device| index.device(device))
            .collect()
    }
}
