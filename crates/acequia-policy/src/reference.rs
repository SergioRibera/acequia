//! The exhaustive evaluation: Cedar asked about every pair of devices over
//! the whole directory as one entity store. Quadratic, so it never serves
//! netmaps; it is the oracle the [`Compiler`](crate::Compiler) is tested
//! against, and shares none of its index.

use std::collections::{BTreeSet, HashMap};

use acequia_core::{DeviceId, InboundRule, Subject};
use cedar_policy::{Authorizer, Context, Decision, Effect, Entities, PolicyId, Request};

use crate::directory::Directory;
use crate::policy::{CompileError, NodeView, Policy};

/// A policy and a directory prepared for exhaustive evaluation. Build it
/// with [`Policy::reference`].
pub struct Reference {
    policy: Policy,
    entities: Entities,
    devices: Vec<DeviceId>,
    authorizer: Authorizer,
    /// Shape position of every permit.
    permits: HashMap<PolicyId, usize>,
}

impl std::fmt::Debug for Reference {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reference")
            .field("devices", &self.devices.len())
            .finish_non_exhaustive()
    }
}

impl Reference {
    pub(crate) fn new(policy: Policy, directory: &Directory) -> Result<Self, CompileError> {
        let rules = policy.rules();
        let entities = directory.entities(&rules.types)?;
        let permits = (0..)
            .zip(&rules.shapes)
            .filter(|(_, shape)| shape.effect == Effect::Permit)
            .map(|(position, shape)| (shape.id.clone(), position))
            .collect();
        Ok(Self {
            devices: directory.devices().collect(),
            policy,
            entities,
            authorizer: Authorizer::new(),
            permits,
        })
    }

    /// The view of `node`, by asking Cedar about it and every other device
    /// in both directions, with one inbound rule per peer device.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn view(&self, node: DeviceId) -> Result<NodeView, CompileError> {
        if self.devices.binary_search(&node).is_err() {
            return Err(CompileError::UnknownNode(node));
        }
        let mut view = NodeView::default();
        for &peer in self.devices.iter().filter(|&&peer| peer != node) {
            let inbound = self.authorize(peer, node);
            let outbound = self.authorize(node, peer);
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
        for device in [from, to] {
            if self.devices.binary_search(&device).is_err() {
                return Err(CompileError::UnknownNode(device));
            }
        }
        if from == to {
            return Ok(None);
        }
        let permits = self.authorize(from, to);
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

    /// Shapes of the permits Cedar finds satisfied for `from` connecting to
    /// `to`; empty when Cedar denies.
    fn authorize(&self, from: DeviceId, to: DeviceId) -> Vec<usize> {
        let rules = self.policy.rules();
        let request = Request::new(
            rules.types.device(from),
            rules.connect.clone(),
            rules.types.device(to),
            Context::empty(),
            Some(&rules.schema),
        );
        let request = match request {
            Ok(request) => request,
            Err(error) => {
                tracing::error!(%from, %to, %error, "policy request rejected by the schema");
                return Vec::new();
            }
        };
        let response = self
            .authorizer
            .is_authorized(&request, &rules.set, &self.entities);
        if response.decision() == Decision::Deny {
            return Vec::new();
        }
        response
            .diagnostics()
            .reason()
            .filter_map(|id| self.permits.get(id).copied())
            .collect()
    }
}
