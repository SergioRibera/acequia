//! Parsing, validation and the directory-independent analysis of the Cedar
//! policy set.

mod form;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::str::FromStr as _;
use std::sync::Arc;

use acequia_core::{DeviceId, InboundRule, PortRange, Protocol};
use cedar_policy::{
    ActionConstraint, Effect, EntityTypeName, EntityUid, ParseErrors, PolicyId, PolicySet,
    PrincipalConstraint, ResourceConstraint, Schema, ValidationMode, Validator,
};

use crate::compiler::Compiler;
use crate::directory::{Directory, DirectoryError, Types};
use crate::posture::Requirements;
use crate::reference::Reference;
use crate::rules::RuleId;
use crate::schedule::{Schedule, Timestamp};
use form::Form;

const SCHEMA: &str = include_str!("schema.cedarschema");

/// What one policy grants on a connection.
pub(crate) type Grant = Vec<(Protocol, PortRange)>;

/// A validated policy set and what each `permit` grants. Clones share the
/// parsed policies.
#[derive(Clone)]
pub struct Policy {
    rules: Arc<Rules>,
}

/// The parsed policies behind a [`Policy`].
pub(crate) struct Rules {
    pub(crate) set: PolicySet,
    pub(crate) schema: Schema,
    /// One per policy of `set`, in the same order.
    pub(crate) shapes: Vec<Shape>,
    pub(crate) types: Types,
    pub(crate) connect: EntityUid,
    pub(crate) use_exit: EntityUid,
}

impl std::fmt::Debug for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Policy")
            .field("shapes", &self.rules.shapes)
            .finish_non_exhaustive()
    }
}

/// A principal or resource scope constraint; Cedar has one type per side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScopeConstraint {
    Any,
    Eq(EntityUid),
    In(EntityUid),
    Is(EntityTypeName),
    IsIn(EntityTypeName, EntityUid),
}

impl From<PrincipalConstraint> for ScopeConstraint {
    fn from(constraint: PrincipalConstraint) -> Self {
        match constraint {
            PrincipalConstraint::Any => Self::Any,
            PrincipalConstraint::Eq(uid) => Self::Eq(uid),
            PrincipalConstraint::In(uid) => Self::In(uid),
            PrincipalConstraint::Is(kind) => Self::Is(kind),
            PrincipalConstraint::IsIn(kind, uid) => Self::IsIn(kind, uid),
        }
    }
}

impl From<ResourceConstraint> for ScopeConstraint {
    fn from(constraint: ResourceConstraint) -> Self {
        match constraint {
            ResourceConstraint::Any => Self::Any,
            ResourceConstraint::Eq(uid) => Self::Eq(uid),
            ResourceConstraint::In(uid) => Self::In(uid),
            ResourceConstraint::Is(kind) => Self::Is(kind),
            ResourceConstraint::IsIn(kind, uid) => Self::IsIn(kind, uid),
        }
    }
}

/// The actions a policy's action scope admits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Actions {
    pub(crate) connect: bool,
    pub(crate) use_exit: bool,
}

/// A per-policy marker of the rule editor's special targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetMark {
    /// `@target("own-devices")`.
    OwnDevices,
    /// `@target("shared")`: the resource is a partner's shared group.
    Shared,
}

/// The acequia annotations of a policy, besides protocol and ports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Meta {
    /// `@rule`: the rule the policy belongs to.
    pub(crate) rule: Option<RuleId>,
    pub(crate) name: Option<String>,
    pub(crate) description: Option<String>,
    /// `@enabled("false")` turns the policy off.
    pub(crate) enabled: bool,
    /// `@schedule`: the policy applies only inside the window.
    pub(crate) schedule: Option<Schedule>,
    /// `@requires`: posture the principal must meet.
    pub(crate) requires: Requirements,
    pub(crate) target: Option<TargetMark>,
}

impl Meta {
    /// Whether the policy applies at `at`: enabled, and inside its schedule
    /// if it has one. Without an instant, scheduled policies are inactive.
    pub(crate) fn active_at(&self, at: Option<Timestamp>) -> bool {
        self.enabled
            && self
                .schedule
                .as_ref()
                .is_none_or(|schedule| at.is_some_and(|at| schedule.is_active(at)))
    }
}

/// One policy as the compiler sees it, independent of any directory.
#[derive(Debug)]
pub(crate) struct Shape {
    pub(crate) id: PolicyId,
    pub(crate) effect: Effect,
    /// Has `when` / `unless` clauses the compiler does not evaluate itself,
    /// so only Cedar can decide it.
    pub(crate) conditional: bool,
    pub(crate) actions: Actions,
    pub(crate) principal: ScopeConstraint,
    pub(crate) resource: ScopeConstraint,
    /// Native `unless { principal in E || ... }`.
    pub(crate) exceptions: Vec<EntityUid>,
    /// Native "own devices" clause.
    pub(crate) same_owner: bool,
    /// A Cedar-evaluated clause reads the `owner` attribute.
    pub(crate) reads_owner: bool,
    /// Entity literals of a conditional policy: its decisions may depend on
    /// their memberships too.
    pub(crate) literals: Vec<EntityUid>,
    /// Empty for `forbid`.
    pub(crate) grant: Grant,
    pub(crate) meta: Meta,
    /// Annotations and source, to tell changed policies apart.
    pub(crate) text: String,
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
    /// `forbid` policies apply to every device and take no posture
    /// requirements.
    #[error("policy {policy}: forbid policies take no @requires")]
    ForbidRequirements {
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

        let action = |name: &str| {
            EntityUid::from_str(&format!("Acequia::Action::\"{name}\""))
                .expect("invariant: the action uids of the schema are valid")
        };
        let (connect, use_exit) = (action("connect"), action("use_exit"));
        let shapes = set
            .policies()
            .map(|policy| shape(policy, &connect, &use_exit))
            .collect::<Result<_, _>>()?;
        let rules = Rules {
            set,
            schema,
            shapes,
            types: Types::default(),
            connect,
            use_exit,
        };
        Ok(Self {
            rules: Arc::new(rules),
        })
    }

    pub(crate) fn rules(&self) -> &Rules {
        &self.rules
    }

    /// The policies as Cedar text, in order.
    #[must_use]
    pub fn source(&self) -> String {
        self.rules
            .set
            .policies()
            .fold(String::new(), |mut out, policy| {
                let _ = writeln!(out, "{policy}");
                out
            })
    }

    /// Indexes `directory` for this policy, with no instant: policies with a
    /// `@schedule` are inactive. Reuse the [`Compiler`] for every node of
    /// the same directory, and [`Compiler::update`] it as the directory
    /// changes.
    ///
    /// # Errors
    ///
    /// [`CompileError`] when the directory is inconsistent.
    pub fn compiler(&self, directory: &Directory) -> Result<Compiler, CompileError> {
        Compiler::new(self.clone(), directory, None)
    }

    /// [`Policy::compiler`] evaluating schedules at `at`: the instant of the
    /// revision the views are computed for.
    ///
    /// # Errors
    ///
    /// [`CompileError`] when the directory is inconsistent.
    pub fn compiler_at(
        &self,
        directory: &Directory,
        at: Timestamp,
    ) -> Result<Compiler, CompileError> {
        Compiler::new(self.clone(), directory, Some(at))
    }

    /// Prepares the exhaustive evaluation of this policy over `directory`,
    /// with no instant (scheduled policies inactive): the reference
    /// compiled views are checked against.
    ///
    /// # Errors
    ///
    /// [`CompileError`] when the directory is inconsistent.
    pub fn reference(&self, directory: &Directory) -> Result<Reference, CompileError> {
        Reference::new(self.clone(), directory, None)
    }

    /// [`Policy::reference`] evaluating schedules at `at`.
    ///
    /// # Errors
    ///
    /// [`CompileError`] when the directory is inconsistent.
    pub fn reference_at(
        &self,
        directory: &Directory,
        at: Timestamp,
    ) -> Result<Reference, CompileError> {
        Reference::new(self.clone(), directory, Some(at))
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
        Ok(self.compiler(directory)?.views())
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
        self.compiler(directory)?.view(node)
    }

    /// The first instant after `after` at which an enabled policy's
    /// schedule opens or closes: when the coordinator must bump the
    /// revision so netmaps follow the windows. `None` without schedules.
    #[must_use]
    pub fn next_boundary(&self, after: Timestamp) -> Option<Timestamp> {
        self.rules
            .shapes
            .iter()
            .filter(|shape| shape.meta.enabled)
            .filter_map(|shape| shape.meta.schedule.as_ref())
            .filter_map(|schedule| schedule.next_change(after))
            .min()
    }
}

fn shape(
    policy: &cedar_policy::Policy,
    connect: &EntityUid,
    use_exit: &EntityUid,
) -> Result<Shape, PolicyError> {
    let grant = grant(policy)?;
    let meta = meta(policy)?;
    let effect = policy.effect();
    if effect == Effect::Forbid && !is_unannotated(policy) {
        return Err(PolicyError::ScopedForbid {
            policy: policy.id().clone(),
        });
    }
    if effect == Effect::Forbid && !meta.requires.is_empty() {
        return Err(PolicyError::ForbidRequirements {
            policy: policy.id().clone(),
        });
    }
    let admits = |action: &EntityUid| match policy.action_constraint() {
        ActionConstraint::Any => true,
        ActionConstraint::Eq(uid) => uid == *action,
        ActionConstraint::In(actions) => actions.contains(action),
    };
    let form = Form::of(policy);
    let annotations: Vec<(&str, &str)> = policy.annotations().collect();
    Ok(Shape {
        id: policy.id().clone(),
        effect,
        conditional: form.conditional,
        actions: Actions {
            connect: admits(connect),
            use_exit: admits(use_exit),
        },
        principal: policy.principal_constraint().into(),
        resource: policy.resource_constraint().into(),
        exceptions: form.exceptions,
        same_owner: form.same_owner,
        reads_owner: form.reads_owner,
        literals: if form.conditional {
            policy.entity_literals()
        } else {
            Vec::new()
        },
        grant: match effect {
            Effect::Permit => grant,
            Effect::Forbid => Vec::new(),
        },
        meta,
        text: format!("{annotations:?}\n{policy}"),
    })
}

fn schema() -> Schema {
    let (schema, _warnings) = Schema::from_cedarschema_str(SCHEMA)
        .expect("invariant: the bundled schema is valid (checked by tests)");
    schema
}

fn is_unannotated(policy: &cedar_policy::Policy) -> bool {
    policy.annotation("protocol").is_none() && policy.annotation("ports").is_none()
}

/// The rule-editor annotations of a policy.
fn meta(policy: &cedar_policy::Policy) -> Result<Meta, PolicyError> {
    let invalid = |key, value: &str, reason| PolicyError::Annotation {
        policy: policy.id().clone(),
        key,
        value: value.to_owned(),
        reason,
    };
    let rule = policy
        .annotation("rule")
        .map(|value| {
            value
                .parse::<RuleId>()
                .map_err(|_| invalid("rule", value, "expected a rule id `<org hex>/<local hex>`"))
        })
        .transpose()?;
    let enabled = match policy.annotation("enabled") {
        None | Some("true") => true,
        Some("false") => false,
        Some(other) => return Err(invalid("enabled", other, "expected true or false")),
    };
    let schedule = policy
        .annotation("schedule")
        .map(|value| {
            value
                .parse::<Schedule>()
                .map_err(|error| invalid("schedule", value, error.reason()))
        })
        .transpose()?;
    let requires = policy
        .annotation("requires")
        .map(|value| {
            value.parse::<Requirements>().map_err(|_| {
                invalid(
                    "requires",
                    value,
                    "expected checks like os-current, disk-encrypted, client-version(1.4.0)",
                )
            })
        })
        .transpose()?
        .unwrap_or_default();
    let target = match policy.annotation("target") {
        None => None,
        Some("own-devices") => Some(TargetMark::OwnDevices),
        Some("shared") => Some(TargetMark::Shared),
        Some(other) => return Err(invalid("target", other, "expected own-devices or shared")),
    };
    Ok(Meta {
        rule,
        name: policy.annotation("name").map(str::to_owned),
        description: policy.annotation("description").map(str::to_owned),
        enabled,
        schedule,
        requires,
        target,
    })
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

pub(crate) fn parse_range(item: &str) -> Option<PortRange> {
    match item.split_once('-') {
        Some((first, last)) => {
            PortRange::try_from((first.trim().parse().ok()?, last.trim().parse().ok()?)).ok()
        }
        None => item.parse().ok().map(PortRange::single),
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::{GroupId, LocalId, OrgId, Subject, UserId};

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
        // One rule per grant naming the group, not one per member device.
        assert_eq!(server_view.rules.len(), 2);
        assert!(server_view.rules.contains(&InboundRule {
            from: Subject::Group(devs),
            protocol: Protocol::Tcp,
            ports: PortRange::single(22),
        }));
        let per_device = policy
            .compiler(&org.directory)
            .unwrap()
            .view_per_device(server)
            .unwrap();
        assert!(per_device.rules.contains(&InboundRule {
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
    fn forbid_inside_a_group_keeps_rules_per_device() {
        let mut org = Org::new();
        let all = org.group(10);
        let alice = org.user(20, &[all]);
        let bob = org.user(21, &[all]);
        let carol = org.user(22, &[all]);
        let a = org.device(30, alice);
        let b = org.device(31, bob);
        let c = org.device(32, carol);
        let src = format!(
            "{}\nforbid (principal == Acequia::Device::\"{a}\", action, resource == Acequia::Device::\"{c}\");",
            connect(&all.to_string(), &all.to_string())
        );
        let policy = Policy::parse(&src).unwrap();
        let views = policy.compile_all(&org.directory).unwrap();
        // The forbid carves `a` out of the group for `c` only.
        assert!(
            views[&c]
                .rules
                .iter()
                .all(|rule| rule.from == Subject::Device(b))
        );
        assert_eq!(views[&c].peers, BTreeSet::from([a, b]));
        assert!(
            views[&b]
                .rules
                .iter()
                .all(|rule| rule.from == Subject::Group(all))
        );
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
