//! Parsing, validation and per-node compilation of the Cedar policy set.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;

use acequia_core::{DeviceId, InboundRule, PortRange, Protocol, Subject};
use cedar_policy::{
    Authorizer, Context, Decision, Effect, EntityUid, ParseErrors, PolicyId, PolicySet, Request,
    Schema, ValidationMode, Validator,
};

use crate::directory::{Directory, DirectoryError, Types};

const SCHEMA: &str = include_str!("schema.cedarschema");

/// What one policy grants on a connection.
type Grant = Vec<(Protocol, PortRange)>;

/// A validated policy set and what each `permit` grants.
pub struct Policy {
    set: PolicySet,
    schema: Schema,
    grants: BTreeMap<PolicyId, Grant>,
    types: Types,
    connect: EntityUid,
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("grants", &self.grants)
            .finish_non_exhaustive()
    }
}

/// Why a policy set was rejected.
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    /// The text is not valid Cedar.
    #[error("cannot parse policy")]
    Parse(#[source] Box<ParseErrors>),
    /// The policies do not type-check against the acequia schema.
    #[error("policy does not match the schema: {}", .errors.join("; "))]
    Validation {
        /// Rendered validation errors.
        errors: Vec<String>,
    },
    /// Templates are not supported; policies must be static.
    #[error("policy templates are not supported")]
    Template,
    /// An annotation is malformed.
    #[error("policy {policy}: invalid @{key}(\"{value}\"): {reason}")]
    Annotation {
        /// Offending policy.
        policy: PolicyId,
        /// Annotation key.
        key: &'static str,
        /// Annotation value.
        value: String,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// `forbid` policies block a pair entirely and take no protocol or ports.
    #[error("policy {policy}: forbid policies take no @protocol or @ports")]
    ScopedForbid {
        /// Offending policy.
        policy: PolicyId,
    },
}

/// Why a node's view could not be computed.
#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    /// The directory is inconsistent.
    #[error(transparent)]
    Directory(#[from] DirectoryError),
    /// The node is not in the directory.
    #[error("device {0} is not in the directory")]
    UnknownNode(DeviceId),
}

/// What policy gives one node: every peer it may talk to (either direction,
/// since both ends need each other's key) and its inbound rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeView {
    /// Devices the node may reach or that may reach it.
    pub peers: BTreeSet<DeviceId>,
    /// Inbound rules the node enforces.
    pub rules: BTreeSet<InboundRule>,
}

impl Policy {
    /// Parses and validates `src` against the acequia schema.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] when the text does not parse, does not type-check, uses
    /// templates or carries malformed annotations.
    ///
    /// # Panics
    ///
    /// Only if the bundled schema or action id were invalid, which tests rule out.
    pub fn parse(src: &str) -> Result<Self, PolicyError> {
        let set = PolicySet::from_str(src).map_err(|error| PolicyError::Parse(Box::new(error)))?;
        if set.templates().next().is_some() {
            return Err(PolicyError::Template);
        }
        let schema = schema();
        let result = Validator::new(schema.clone()).validate(&set, ValidationMode::Strict);
        if !result.validation_passed() {
            let errors = result
                .validation_errors()
                .map(ToString::to_string)
                .collect();
            return Err(PolicyError::Validation { errors });
        }

        let mut grants = BTreeMap::new();
        for policy in set.policies() {
            let grant = grant(policy)?;
            match policy.effect() {
                Effect::Permit => {
                    grants.insert(policy.id().clone(), grant);
                }
                Effect::Forbid if is_unannotated(policy) => {}
                Effect::Forbid => {
                    return Err(PolicyError::ScopedForbid {
                        policy: policy.id().clone(),
                    });
                }
            }
        }

        let types = Types::default();
        let connect = EntityUid::from_str(r#"Acequia::Action::"connect""#)
            .expect("invariant: the connect action uid is valid");
        Ok(Self {
            set,
            schema,
            grants,
            types,
            connect,
        })
    }

    /// Computes the view of every device in `directory` at once.
    ///
    /// # Errors
    ///
    /// [`CompileError`] when the directory is inconsistent.
    pub fn compile_all(
        &self,
        directory: &Directory,
    ) -> Result<BTreeMap<DeviceId, NodeView>, CompileError> {
        let evaluator = self.evaluator(directory)?;
        Ok(directory
            .devices()
            .map(|node| (node, evaluator.view(node)))
            .collect())
    }

    /// Computes the view of `node`.
    ///
    /// # Errors
    ///
    /// [`CompileError`] when the directory is inconsistent or lacks `node`.
    pub fn compile(&self, directory: &Directory, node: DeviceId) -> Result<NodeView, CompileError> {
        if !directory.contains_device(node) {
            return Err(CompileError::UnknownNode(node));
        }
        Ok(self.evaluator(directory)?.view(node))
    }

    fn evaluator<'a>(&'a self, directory: &'a Directory) -> Result<Evaluator<'a>, CompileError> {
        let entities = directory.entities(&self.types, &self.schema)?;
        Ok(Evaluator {
            policy: self,
            directory,
            entities,
            authorizer: Authorizer::new(),
        })
    }
}

struct Evaluator<'a> {
    policy: &'a Policy,
    directory: &'a Directory,
    entities: cedar_policy::Entities,
    authorizer: Authorizer,
}

impl Evaluator<'_> {
    // O(devices) Cedar requests per node. Fine for one organization's first
    // deployments; indexing candidates by policy scope comes before scale.
    fn view(&self, node: DeviceId) -> NodeView {
        let mut view = NodeView::default();
        for peer in self.directory.devices().filter(|&peer| peer != node) {
            let inbound = self.grants(peer, node);
            let outbound_allowed = !self.grants(node, peer).is_empty();
            if outbound_allowed || !inbound.is_empty() {
                view.peers.insert(peer);
            }
            view.rules
                .extend(inbound.into_iter().map(|(protocol, ports)| InboundRule {
                    from: Subject::Device(peer),
                    protocol,
                    ports,
                }));
        }
        view
    }

    /// Protocol/port pairs `from` may open to `to`; empty when denied.
    fn grants(&self, from: DeviceId, to: DeviceId) -> Vec<(Protocol, PortRange)> {
        let types = &self.policy.types;
        let request = Request::new(
            types.device(from),
            self.policy.connect.clone(),
            types.device(to),
            Context::empty(),
            Some(&self.policy.schema),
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
            .is_authorized(&request, &self.policy.set, &self.entities);
        for error in response.diagnostics().errors() {
            tracing::warn!(%from, %to, %error, "policy evaluation error; policy skipped");
        }
        if response.decision() == Decision::Deny {
            return Vec::new();
        }
        response
            .diagnostics()
            .reason()
            .filter_map(|id| self.policy.grants.get(id))
            .flatten()
            .copied()
            .collect()
    }
}

fn schema() -> Schema {
    let (schema, _warnings) = Schema::from_cedarschema_str(SCHEMA)
        .expect("invariant: the bundled schema is valid (checked by tests)");
    schema
}

fn is_unannotated(policy: &cedar_policy::Policy) -> bool {
    policy.annotation("protocol").is_none() && policy.annotation("ports").is_none()
}

/// What a policy's annotations grant. No annotation: any protocol and port.
fn grant(policy: &cedar_policy::Policy) -> Result<Grant, PolicyError> {
    let invalid = |key, value: &str, reason| PolicyError::Annotation {
        policy: policy.id().clone(),
        key,
        value: value.to_owned(),
        reason,
    };

    let protocol = match policy.annotation("protocol") {
        None | Some("any") => Protocol::Any,
        Some("tcp") => Protocol::Tcp,
        Some("udp") => Protocol::Udp,
        Some("icmp") => Protocol::Icmp,
        Some(other) => return Err(invalid("protocol", other, "expected tcp, udp, icmp or any")),
    };
    let Some(ports) = policy.annotation("ports") else {
        return Ok(vec![(protocol, PortRange::ALL)]);
    };
    if !matches!(protocol, Protocol::Tcp | Protocol::Udp) {
        return Err(invalid(
            "ports",
            ports,
            "ports need @protocol(\"tcp\") or @protocol(\"udp\")",
        ));
    }
    ports
        .split(',')
        .map(|item| {
            let range = parse_range(item.trim()).ok_or_else(|| {
                invalid(
                    "ports",
                    ports,
                    "expected ports or ranges like 22, 8000-8100",
                )
            })?;
            Ok((protocol, range))
        })
        .collect()
}

fn parse_range(item: &str) -> Option<PortRange> {
    match item.split_once('-') {
        Some((first, last)) => {
            PortRange::try_from((first.trim().parse().ok()?, last.trim().parse().ok()?)).ok()
        }
        None => item.parse().ok().map(PortRange::single),
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::{GroupId, LocalId, OrgId, UserId};

    use super::*;

    struct Org {
        org: OrgId,
        directory: Directory,
    }

    impl Org {
        fn new() -> Self {
            Self {
                org: OrgId::from([1; 32]),
                directory: Directory::default(),
            }
        }

        fn id<K: acequia_core::IdKind>(&self, n: u8) -> acequia_core::Id<K> {
            acequia_core::Id::new(self.org, LocalId::from([n; 16]))
        }

        fn group(&mut self, n: u8) -> GroupId {
            let id = self.id(n);
            self.directory.add_group(id, []);
            id
        }

        fn user(&mut self, n: u8, groups: &[GroupId]) -> UserId {
            let id = self.id(n);
            self.directory.add_user(id, groups.iter().copied());
            id
        }

        fn device(&mut self, n: u8, owner: UserId) -> DeviceId {
            let id = self.id(n);
            self.directory.add_device(id, Some(owner), []);
            id
        }
    }

    fn connect(principal: &str, resource: &str) -> String {
        format!(
            "permit (principal in Acequia::Group::\"{principal}\", \
             action == Acequia::Action::\"connect\", \
             resource in Acequia::Group::\"{resource}\");"
        )
    }

    #[test]
    fn bundled_schema_parses() {
        let _ = schema();
    }

    #[test]
    fn group_permit_compiles_to_peers_and_rules() {
        let mut org = Org::new();
        let devs = org.group(10);
        let servers = org.group(11);
        let alice = org.user(20, &[devs]);
        let ops = org.user(21, &[servers]);
        let laptop = org.device(30, alice);
        let server = org.device(31, ops);
        let src = format!(
            "@protocol(\"tcp\")\n@ports(\"22, 8000-8100\")\n{}",
            connect(&devs.to_string(), &servers.to_string())
        );
        let policy = Policy::parse(&src).unwrap();

        let server_view = policy.compile(&org.directory, server).unwrap();
        assert_eq!(server_view.peers, BTreeSet::from([laptop]));
        assert_eq!(server_view.rules.len(), 2);
        assert!(server_view.rules.contains(&InboundRule {
            from: Subject::Device(laptop),
            protocol: Protocol::Tcp,
            ports: PortRange::single(22),
        }));

        // The laptop reaches the server but accepts nothing from it.
        let laptop_view = policy.compile(&org.directory, laptop).unwrap();
        assert_eq!(laptop_view.peers, BTreeSet::from([server]));
        assert!(laptop_view.rules.is_empty());
    }

    #[test]
    fn forbid_overrides_permit() {
        let mut org = Org::new();
        let all = org.group(10);
        let alice = org.user(20, &[all]);
        let bob = org.user(21, &[all]);
        let a = org.device(30, alice);
        let b = org.device(31, bob);
        let src = format!(
            "{}\nforbid (principal == Acequia::Device::\"{a}\", action, resource);",
            connect(&all.to_string(), &all.to_string())
        );
        let policy = Policy::parse(&src).unwrap();
        let view = policy.compile(&org.directory, b).unwrap();
        // b may still reach a, so a stays a peer, but a may not connect to b.
        assert_eq!(view.peers, BTreeSet::from([a]));
        assert!(view.rules.is_empty());
    }

    #[test]
    fn unknown_entity_types_fail_validation() {
        let err = Policy::parse("permit (principal == Acequia::Nope::\"x\", action, resource);")
            .unwrap_err();
        assert!(matches!(err, PolicyError::Validation { .. }), "{err}");
    }

    #[test]
    fn malformed_annotations_are_rejected() {
        let base = "permit (principal, action == Acequia::Action::\"connect\", resource);";
        for annotations in [
            "@protocol(\"sctp\")",
            "@ports(\"22\")",
            "@protocol(\"tcp\") @ports(\"80-20\")",
            "@protocol(\"tcp\") @ports(\"http\")",
        ] {
            let err = Policy::parse(&format!("{annotations}\n{base}")).unwrap_err();
            assert!(
                matches!(err, PolicyError::Annotation { .. }),
                "{annotations}: {err}"
            );
        }
        let err =
            Policy::parse("@protocol(\"tcp\")\nforbid (principal, action, resource);").unwrap_err();
        assert!(matches!(err, PolicyError::ScopedForbid { .. }));
    }

    #[test]
    fn membership_through_nested_groups() {
        let mut org = Org::new();
        let everyone = org.group(10);
        let devs = org.id(11);
        org.directory.add_group(devs, [everyone]);
        let alice = org.user(20, &[devs]);
        let a = org.device(30, alice);
        let b = org.device(31, alice);
        let policy = Policy::parse(&connect(&everyone.to_string(), &everyone.to_string())).unwrap();
        let views = policy.compile_all(&org.directory).unwrap();
        assert_eq!(views[&a].peers, BTreeSet::from([b]));
        assert_eq!(org.directory.groups_of(a), BTreeSet::from([everyone, devs]));
    }
}
