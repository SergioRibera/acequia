//! The exhaustive evaluation: Cedar asked about every pair of devices over
//! the whole directory as one entity store, with real `owner` attributes.
//! Quadratic, so it never serves netmaps; it is the oracle the
//! [`Compiler`](crate::Compiler) is tested against, and shares none of its
//! index.
//!
//! Activity and posture are applied the way their definition reads: each
//! request is evaluated over the policies active at the instant, minus the
//! permits whose `@requires` the principal fails.

use std::collections::{BTreeSet, HashMap};

use acequia_core::{DeviceId, InboundRule, Subject};
use cedar_policy::{Authorizer, Context, Decision, Effect, Entities, PolicyId, PolicySet, Request};

use crate::compiler::Action;
use crate::directory::Directory;
use crate::policy::{CompileError, NodeView, Policy};
use crate::posture::Compliance;
use crate::schedule::Timestamp;

/// A policy and a directory prepared for exhaustive evaluation. Build it
/// with [`Policy::reference`] or [`Policy::reference_at`].
pub struct Reference {
    policy: Policy,
    entities: Entities,
    devices: Vec<DeviceId>,
    compliance: HashMap<DeviceId, Compliance>,
    authorizer: Authorizer,
    /// Shape position of every policy.
    positions: HashMap<PolicyId, usize>,
    /// Per shape: active at the instant.
    active: Vec<bool>,
}

impl std::fmt::Debug for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reference")
            .field("devices", &self.devices.len())
            .finish_non_exhaustive()
    }
}

impl Reference {
    pub(crate) fn new(
        policy: Policy,
        directory: &Directory,
        at: Option<Timestamp>,
    ) -> Result<Self, CompileError> {
        let rules = policy.rules();
        let entities = directory.entities(&rules.types)?;
        let positions = (0..)
            .zip(&rules.shapes)
            .map(|(position, shape)| (shape.id.clone(), position))
            .collect();
        let active = rules
            .shapes
            .iter()
            .map(|shape| shape.meta.active_at(at))
            .collect();
        let devices: Vec<DeviceId> = directory.devices().collect();
        Ok(Self {
            compliance: devices
                .iter()
                .map(|&device| (device, directory.compliance(device)))
                .collect(),
            devices,
            policy,
            entities,
            authorizer: Authorizer::new(),
            positions,
            active,
        })
    }

    fn check(&self, device: DeviceId) -> Result<(), CompileError> {
        if self.devices.binary_search(&device).is_err() {
            return Err(CompileError::UnknownNode(device));
        }
        Ok(())
    }

    /// The view of `node`, by asking Cedar about it and every other device
    /// in both directions, with one inbound rule per peer device.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn view(&self, node: DeviceId) -> Result<NodeView, CompileError> {
        self.check(node)?;
        let mut view = NodeView::default();
        for &peer in self.devices.iter().filter(|&&peer| peer != node) {
            let inbound = self.permits(Action::Connect, peer, node);
            let outbound = self.permits(Action::Connect, node, peer);
            if inbound.is_empty() && outbound.is_empty() {
                continue;
            }
            view.peers.insert(peer);
            for shape in inbound {
                let grant = &self.policy.rules().shapes[shape].grant;
                view.rules
                    .extend(grant.iter().map(|&(protocol, ports)| InboundRule {
                        from: Subject::Device(peer),
                        protocol,
                        ports,
                    }));
            }
        }
        Ok(view)
    }

    /// Whether Cedar lets `from` connect to `to`, and if so one rule naming
    /// `from` per grant of every satisfied permit; `None` for a denied pair
    /// or the same device twice.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks either device.
    pub fn allows(
        &self,
        from: DeviceId,
        to: DeviceId,
    ) -> Result<Option<BTreeSet<InboundRule>>, CompileError> {
        self.check(from)?;
        self.check(to)?;
        if from == to {
            return Ok(None);
        }
        let permits = self.permits(Action::Connect, from, to);
        if permits.is_empty() {
            return Ok(None);
        }
        let rules = self.policy.rules();
        Ok(Some(
            permits
                .into_iter()
                .flat_map(|shape| &rules.shapes[shape].grant)
                .map(|&(protocol, ports)| InboundRule {
                    from: Subject::Device(from),
                    protocol,
                    ports,
                })
                .collect(),
        ))
    }

    /// Whether Cedar lets `from` use `exit` as exit node.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks either device.
    pub fn allows_exit(&self, from: DeviceId, exit: DeviceId) -> Result<bool, CompileError> {
        self.check(from)?;
        self.check(exit)?;
        Ok(from != exit && !self.permits(Action::UseExit, from, exit).is_empty())
    }

    /// Cedar's decision for `from` doing `action` to `to` and its
    /// determining policies (Cedar ids): the satisfied permits when it
    /// allows, the satisfied forbids when one denies, nothing otherwise.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks either device.
    pub fn determining(
        &self,
        action: Action,
        from: DeviceId,
        to: DeviceId,
    ) -> Result<(bool, BTreeSet<String>), CompileError> {
        self.check(from)?;
        self.check(to)?;
        let Some((decision, reasons)) = self.authorize(action, from, to) else {
            return Ok((false, BTreeSet::new()));
        };
        let rules = self.policy.rules();
        Ok((
            decision == Decision::Allow,
            reasons
                .into_iter()
                .map(|shape| rules.shapes[shape].id.to_string())
                .collect(),
        ))
    }

    /// Shapes of the permits Cedar finds satisfied; empty when Cedar denies.
    fn permits(&self, action: Action, from: DeviceId, to: DeviceId) -> Vec<usize> {
        match self.authorize(action, from, to) {
            Some((Decision::Allow, permits)) => permits,
            Some((Decision::Deny, _)) | None => Vec::new(),
        }
    }

    /// Cedar's decision and determining policies (shape positions), over
    /// the active policies minus the permits whose posture `from` fails.
    fn authorize(
        &self,
        action: Action,
        from: DeviceId,
        to: DeviceId,
    ) -> Option<(Decision, Vec<usize>)> {
        let rules = self.policy.rules();
        let compliance = self.compliance.get(&from).copied().unwrap_or_default();
        let set = PolicySet::from_policies(
            rules
                .set
                .policies()
                .zip(&rules.shapes)
                .zip(&self.active)
                .filter(|((_, shape), active)| {
                    **active
                        && (shape.effect == Effect::Forbid
                            || shape.meta.requires.satisfied_by(&compliance))
                })
                .map(|((policy, _), _)| policy.clone()),
        )
        .expect("invariant: policies of one set have distinct ids");
        let action = match action {
            Action::Connect => &rules.connect,
            Action::UseExit => &rules.use_exit,
        };
        let request = Request::new(
            rules.types.device(from),
            action.clone(),
            rules.types.device(to),
            Context::empty(),
            Some(&rules.schema),
        );
        let request = match request {
            Ok(request) => request,
            Err(error) => {
                tracing::error!(%from, %to, %error, "policy request rejected by the schema");
                return None;
            }
        };
        let response = self
            .authorizer
            .is_authorized(&request, &set, &self.entities);
        let reasons = response
            .diagnostics()
            .reason()
            .filter_map(|id| self.positions.get(id).copied())
            .collect();
        Some((response.decision(), reasons))
    }
}
