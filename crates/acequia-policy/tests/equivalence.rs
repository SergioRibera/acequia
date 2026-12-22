//! The indexed compiler against the exhaustive Cedar evaluation, over random
//! directories and policies: nested groups, owners, cross-organization
//! membership, `forbid`, `is` / `is in`, conditional policies and several
//! organizations, "own devices" (native and hand-written), exceptions,
//! `use_exit`, `@enabled`, `@schedule` and `@requires`; compilers updated
//! in place against compilers built from scratch, over random sequences of
//! changes; explanations against Cedar's determining policies; and impact
//! against the diff of full views.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions: a panic is the right failure"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use acequia_core::{
    DeviceId, DeviceName, DevicePublicKey, DeviceRecord, GroupId, Id, IdKind, LocalId, Netmap,
    OrgId, OrgSigningKey, Peer, Subject, Transport, UserId,
};
use acequia_policy::{
    Action, Change, ClientVersion, Compiler, Compliance, Directory, ImpactOptions, NodeView,
    Policy, PostureCheck, Reference, Timestamp, Verdict,
};
use proptest::prelude::*;
use proptest::strategy::ValueTree as _;

/// An entity of the generated world. `id` keeps it stable across mutations.
#[derive(Clone, Debug)]
struct GroupSpec {
    id: u16,
    org: u8,
    /// Indices of groups listed before this one, so nesting stays acyclic.
    parents: Vec<u8>,
}

#[derive(Clone, Debug)]
struct UserSpec {
    id: u16,
    org: u8,
    groups: Vec<u8>,
}

#[derive(Clone, Debug)]
struct DeviceSpec {
    id: u16,
    org: u8,
    owner: Option<u8>,
    groups: Vec<u8>,
    /// Posture bits, see [`compliance`].
    posture: u8,
}

/// Monday 2026-12-14 00:00 UTC.
const MONDAY: i64 = 1_797_206_400;

/// A device's compliance from generated bits: the four yes/no checks, then
/// a client version (none, 1.3.0, 1.4.0 or 2.0.0).
fn compliance(bits: u8) -> Compliance {
    let mut compliance = Compliance::default();
    for (bit, check) in [
        PostureCheck::OsCurrent,
        PostureCheck::DiskEncrypted,
        PostureCheck::ScreenLock,
        PostureCheck::Firewall,
    ]
    .into_iter()
    .enumerate()
    {
        if bits & (1 << bit) != 0 {
            compliance = compliance.with(check);
        }
    }
    let version = match (bits >> 4) & 3 {
        0 => None,
        1 => Some(ClientVersion::new(1, 3, 0)),
        2 => Some(ClientVersion::new(1, 4, 0)),
        _ => Some(ClientVersion::new(2, 0, 0)),
    };
    version.map_or(compliance, |version| {
        compliance.with(PostureCheck::ClientVersion(version))
    })
}

#[derive(Clone, Copy, Debug)]
enum ScopeSpec {
    Any,
    EqDevice(u8),
    In(u8),
    IsDevice,
    IsDeviceIn(u8),
}

#[derive(Clone, Copy, Debug)]
enum ConditionSpec {
    PrincipalIn(u8),
    UnlessResourceIn(u8),
    LiteralIn(u8, u8),
    Either(u8, u8),
    /// The rule editor's "own devices" clause, natively evaluated.
    OwnDevices,
    /// The same relation written differently, so Cedar evaluates it.
    OwnSwapped,
    /// The resource's owner is in an entity.
    OwnerIn(u8),
    /// The rule editor's exceptions, natively evaluated.
    Except(u8, u8),
    /// Own devices with exceptions.
    OwnExcept(u8),
}

#[derive(Clone, Debug)]
struct PolicySpec {
    forbid: bool,
    principal: ScopeSpec,
    resource: ScopeSpec,
    action: u8,
    condition: Option<ConditionSpec>,
    grant: u8,
    enabled: bool,
    schedule: Option<u8>,
    requires: Option<u8>,
}

#[derive(Clone, Debug)]
struct Spec {
    /// Minutes after [`MONDAY`] the compilers evaluate schedules at.
    at: u16,
    orgs: u8,
    groups: Vec<GroupSpec>,
    users: Vec<UserSpec>,
    devices: Vec<DeviceSpec>,
    policies: Vec<PolicySpec>,
}

fn org_key(org: u8) -> OrgSigningKey {
    OrgSigningKey::from_secret(&[org.wrapping_add(1); 32])
}

fn org_id(org: u8) -> OrgId {
    org_key(org).public_key().org_id()
}

fn id<K: IdKind>(org: u8, kind: u8, serial: u16) -> Id<K> {
    let [high, low] = serial.to_be_bytes();
    let mut local = [0; 16];
    local[..3].copy_from_slice(&[kind, high, low]);
    Id::new(org_id(org), LocalId::from(local))
}

fn pick<T: Copy>(items: &[T], n: u8) -> Option<T> {
    (!items.is_empty()).then(|| items[usize::from(n) % items.len()])
}

impl Spec {
    fn at(&self) -> Timestamp {
        Timestamp::from_unix_seconds(MONDAY + i64::from(self.at) * 60)
    }

    fn compiler(&self, policy: &Policy, directory: &Directory) -> Compiler {
        policy.compiler_at(directory, self.at()).unwrap()
    }

    fn reference(&self, policy: &Policy, directory: &Directory) -> Reference {
        policy.reference_at(directory, self.at()).unwrap()
    }

    /// Reduces every membership pick to the index it names, so entities
    /// appended later do not change what existing picks refer to.
    fn normalize(mut self) -> Self {
        let reduce = |picks: &mut Vec<u8>, len: usize| {
            if len == 0 {
                picks.clear();
            }
            for n in picks.iter_mut() {
                *n = u8::try_from(usize::from(*n) % len.max(1)).unwrap();
            }
        };
        let groups = self.groups.len();
        for (at, group) in self.groups.iter_mut().enumerate() {
            reduce(&mut group.parents, at);
        }
        for user in &mut self.users {
            reduce(&mut user.groups, groups);
        }
        let users = self.users.len();
        for device in &mut self.devices {
            reduce(&mut device.groups, groups);
            device.owner = device
                .owner
                .filter(|_| users > 0)
                .map(|n| u8::try_from(usize::from(n) % users).unwrap());
        }
        self
    }

    fn group(&self, at: usize) -> GroupId {
        let group = &self.groups[at];
        id(group.org, 1, group.id)
    }

    fn user(&self, at: usize) -> UserId {
        let user = &self.users[at];
        id(user.org, 2, user.id)
    }

    fn device(&self, at: usize) -> DeviceId {
        let device = &self.devices[at];
        id(device.org, 3, device.id)
    }

    fn group_ids(&self, picks: &[u8]) -> Vec<GroupId> {
        let all: Vec<usize> = (0..self.groups.len()).collect();
        picks
            .iter()
            .filter_map(|&n| pick(&all, n))
            .map(|at| self.group(at))
            .collect()
    }

    fn directory(&self) -> Directory {
        let mut directory = Directory::default();
        for (at, group) in self.groups.iter().enumerate() {
            let earlier: Vec<usize> = (0..at).collect();
            let parents = group
                .parents
                .iter()
                .filter_map(|&n| pick(&earlier, n))
                .map(|parent| self.group(parent));
            directory.add_group(self.group(at), parents);
        }
        for (at, user) in self.users.iter().enumerate() {
            directory.add_user(self.user(at), self.group_ids(&user.groups));
        }
        let users: Vec<usize> = (0..self.users.len()).collect();
        for (at, device) in self.devices.iter().enumerate() {
            let owner = device
                .owner
                .and_then(|n| pick(&users, n))
                .map(|user| self.user(user));
            directory.add_device(self.device(at), owner, self.group_ids(&device.groups));
            directory.set_compliance(self.device(at), compliance(device.posture));
            // The top bit marks approved exit nodes.
            directory.set_exit_node(self.device(at), device.posture & 0x80 != 0);
        }
        directory
    }

    /// Every entity uid policies may name, plus one the directory lacks.
    fn uids(&self) -> Vec<String> {
        let mut uids: Vec<String> = (0..self.orgs)
            .map(|org| format!("Acequia::Org::\"{}\"", org_id(org)))
            .collect();
        uids.extend((0..self.groups.len()).map(|at| uid("Group", self.group(at))));
        uids.extend((0..self.users.len()).map(|at| uid("User", self.user(at))));
        uids.extend((0..self.devices.len()).map(|at| uid("Device", self.device(at))));
        uids.push(uid("Group", id::<acequia_core::Group>(0, 9, 999)));
        uids
    }

    fn device_uids(&self) -> Vec<String> {
        (0..self.devices.len())
            .map(|at| uid("Device", self.device(at)))
            .collect()
    }

    fn policy_source(&self) -> String {
        let uids = self.uids();
        let devices = self.device_uids();
        let mut src = String::new();
        for policy in &self.policies {
            policy.write(&mut src, &uids, &devices);
        }
        src
    }
}

fn uid<K: IdKind>(kind: &str, id: Id<K>) -> String {
    format!("Acequia::{kind}::\"{id}\"")
}

impl PolicySpec {
    fn write(&self, src: &mut String, uids: &[String], devices: &[String]) {
        let entity = |n: u8| uids[usize::from(n) % uids.len()].clone();
        let device = |n: u8| devices[usize::from(n) % devices.len()].clone();
        let scope = |var: &str, scope: ScopeSpec| match scope {
            ScopeSpec::Any => var.to_owned(),
            ScopeSpec::EqDevice(n) => format!("{var} == {}", device(n)),
            ScopeSpec::In(n) => format!("{var} in {}", entity(n)),
            ScopeSpec::IsDevice => format!("{var} is Acequia::Device"),
            ScopeSpec::IsDeviceIn(n) => format!("{var} is Acequia::Device in {}", entity(n)),
        };
        if !self.enabled {
            src.push_str("@enabled(\"false\")\n");
        }
        if let Some(schedule) = self.schedule {
            src.push_str(match schedule % 3 {
                0 => "@schedule(\"mon-fri 08:00-20:00 UTC\")\n",
                1 => "@schedule(\"sat,sun 22:00-06:00 Europe/Madrid\")\n",
                _ => "@schedule(\"mon,wed,fri 00:00-12:00 America/Argentina/Buenos_Aires\")\n",
            });
        }
        if let (Some(requires), false) = (self.requires, self.forbid) {
            src.push_str(match requires % 3 {
                0 => "@requires(\"os-current\")\n",
                1 => "@requires(\"disk-encrypted, screen-lock\")\n",
                _ => "@requires(\"client-version(1.4.0)\")\n",
            });
        }
        if matches!(
            self.condition,
            Some(ConditionSpec::OwnDevices | ConditionSpec::OwnExcept(_))
        ) {
            src.push_str("@target(\"own-devices\")\n");
        }
        if !self.forbid {
            src.push_str(match self.grant % 5 {
                0 => "",
                1 => "@protocol(\"tcp\") @ports(\"22\")\n",
                2 => "@protocol(\"udp\") @ports(\"53, 1000-2000\")\n",
                3 => "@protocol(\"icmp\")\n",
                _ => "@protocol(\"tcp\") @ports(\"80-443\")\n",
            });
        }
        let action = match self.action % 5 {
            0 => "action",
            1 => "action == Acequia::Action::\"connect\"",
            2 => "action in [Acequia::Action::\"connect\"]",
            3 => "action == Acequia::Action::\"use_exit\"",
            _ => "action in [Acequia::Action::\"connect\", Acequia::Action::\"use_exit\"]",
        };
        let own = "principal has owner && resource has owner && resource.owner == principal.owner";
        let effect = if self.forbid { "forbid" } else { "permit" };
        let condition = match self.condition {
            None => String::new(),
            Some(ConditionSpec::PrincipalIn(n)) => {
                format!(" when {{ principal in {} }}", entity(n))
            }
            Some(ConditionSpec::UnlessResourceIn(n)) => {
                format!(" unless {{ resource in {} }}", entity(n))
            }
            Some(ConditionSpec::LiteralIn(d, n)) => {
                format!(" when {{ {} in {} }}", device(d), entity(n))
            }
            Some(ConditionSpec::Either(a, b)) => format!(
                " when {{ principal in {} || resource in {} }}",
                entity(a),
                entity(b)
            ),
            Some(ConditionSpec::OwnDevices) => format!(" when {{ {own} }}"),
            Some(ConditionSpec::OwnSwapped) => " when { principal has owner && resource has owner \
                 && principal.owner == resource.owner }"
                .to_owned(),
            Some(ConditionSpec::OwnerIn(n)) => {
                format!(
                    " when {{ resource has owner && resource.owner in {} }}",
                    entity(n)
                )
            }
            Some(ConditionSpec::Except(a, b)) => format!(
                " unless {{ principal in {} || principal in {} }}",
                entity(a),
                entity(b)
            ),
            Some(ConditionSpec::OwnExcept(n)) => {
                format!(" when {{ {own} }} unless {{ principal in {} }}", entity(n))
            }
        };
        writeln!(
            src,
            "{effect} ({}, {action}, {}){condition};",
            scope("principal", self.principal),
            scope("resource", self.resource),
        )
        .unwrap();
    }
}

fn scope_spec() -> impl Strategy<Value = ScopeSpec> {
    prop_oneof![
        2 => Just(ScopeSpec::Any),
        1 => any::<u8>().prop_map(ScopeSpec::EqDevice),
        4 => any::<u8>().prop_map(ScopeSpec::In),
        1 => Just(ScopeSpec::IsDevice),
        1 => any::<u8>().prop_map(ScopeSpec::IsDeviceIn),
    ]
}

fn condition_spec() -> impl Strategy<Value = Option<ConditionSpec>> {
    prop_oneof![
        6 => Just(None),
        1 => any::<u8>().prop_map(|n| Some(ConditionSpec::PrincipalIn(n))),
        1 => any::<u8>().prop_map(|n| Some(ConditionSpec::UnlessResourceIn(n))),
        1 => any::<(u8, u8)>().prop_map(|(d, n)| Some(ConditionSpec::LiteralIn(d, n))),
        1 => any::<(u8, u8)>().prop_map(|(a, b)| Some(ConditionSpec::Either(a, b))),
        2 => Just(Some(ConditionSpec::OwnDevices)),
        1 => Just(Some(ConditionSpec::OwnSwapped)),
        1 => any::<u8>().prop_map(|n| Some(ConditionSpec::OwnerIn(n))),
        2 => any::<(u8, u8)>().prop_map(|(a, b)| Some(ConditionSpec::Except(a, b))),
        1 => any::<u8>().prop_map(|n| Some(ConditionSpec::OwnExcept(n))),
    ]
}

fn policy_spec() -> impl Strategy<Value = PolicySpec> {
    (
        prop::bool::weighted(0.25),
        scope_spec(),
        scope_spec(),
        any::<u8>(),
        condition_spec(),
        any::<u8>(),
        prop::bool::weighted(0.85),
        prop::option::weighted(0.3, any::<u8>()),
        prop::option::weighted(0.3, any::<u8>()),
    )
        .prop_map(
            |(
                forbid,
                principal,
                resource,
                action,
                condition,
                grant,
                enabled,
                schedule,
                requires,
            )| {
                PolicySpec {
                    forbid,
                    principal,
                    resource,
                    action,
                    condition,
                    grant,
                    enabled,
                    schedule,
                    requires,
                }
            },
        )
}

fn picks() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..3)
}

fn spec() -> impl Strategy<Value = Spec> {
    (1u8..=3).prop_flat_map(|orgs| {
        let org = 0..orgs;
        (
            (Just(orgs), 0u16..7 * 24 * 60),
            prop::collection::vec((org.clone(), picks()), 0..6),
            prop::collection::vec((org.clone(), picks()), 0..6),
            prop::collection::vec(
                (
                    org,
                    prop::option::weighted(0.8, any::<u8>()),
                    picks(),
                    any::<u8>(),
                ),
                1..12,
            ),
            prop::collection::vec(policy_spec(), 1..6),
        )
            .prop_map(|((orgs, at), groups, users, devices, policies)| {
                Spec {
                    at,
                    orgs,
                    groups: (0..)
                        .zip(groups)
                        .map(|(id, (org, parents))| GroupSpec { id, org, parents })
                        .collect(),
                    users: (0..)
                        .zip(users)
                        .map(|(id, (org, groups))| UserSpec { id, org, groups })
                        .collect(),
                    devices: (0..)
                        .zip(devices)
                        .map(|(id, (org, owner, groups, posture))| DeviceSpec {
                            id,
                            org,
                            owner,
                            groups,
                            posture,
                        })
                        .collect(),
                    policies,
                }
                .normalize()
            })
    })
}

/// The peer entry a coordinator would send for `device`.
fn peer(directory: &Directory, device: DeviceId, orgs: u8) -> Peer {
    let key = (0..orgs)
        .map(org_key)
        .find(|key| key.public_key().org_id() == device.org())
        .unwrap();
    let record = DeviceRecord {
        id: device,
        name: DeviceName::try_from(format!("d{}", device.local().as_bytes()[2])).unwrap(),
        public_key: DevicePublicKey::from([7; 32]),
    };
    Peer {
        record: record.sign(&key).unwrap(),
        owner: directory.owner(device),
        groups: directory.groups_of(device),
        endpoints: Vec::new(),
    }
}

fn netmap(node: DeviceId, view: &NodeView, peers: &BTreeMap<DeviceId, Peer>) -> Netmap {
    let mut netmap = Netmap::empty(node);
    netmap.peers = view
        .peers
        .iter()
        .map(|&device| (device, peers[&device].clone()))
        .collect();
    netmap.rules.clone_from(&view.rules);
    netmap
}

fn transports() -> Vec<Transport> {
    let ports = [
        0, 21, 22, 23, 53, 79, 80, 443, 444, 999, 1000, 2000, 2001, 65535,
    ];
    ports
        .iter()
        .flat_map(|&port| [Transport::Tcp(port), Transport::Udp(port)])
        .chain([Transport::Icmp, Transport::Other(47)])
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig {
        // `PROPTEST_CASES` raises the count for long runs.
        cases: std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|cases| cases.parse().ok())
            .unwrap_or(384),
        max_global_rejects: 4096,
        ..ProptestConfig::default()
    })]

    /// Per-device views equal the exhaustive evaluation exactly; grouped
    /// views have the same peers and admit exactly the same packets.
    #[test]
    fn indexed_views_match_exhaustive_evaluation(spec in spec()) {
        let src = spec.policy_source();
        let policy = Policy::parse(&src);
        prop_assume!(policy.is_ok(), "rejected: {}", src);
        let policy = policy.unwrap();
        let directory = spec.directory();
        let compiler = spec.compiler(&policy, &directory);
        let oracle = spec.reference(&policy, &directory);
        let views = compiler.views();
        let peers: BTreeMap<DeviceId, Peer> = directory
            .devices()
            .map(|device| (device, peer(&directory, device, spec.orgs)))
            .collect();
        let transports = transports();

        for node in directory.devices() {
            let reference = oracle.view(node).unwrap();
            let per_device = compiler.view_per_device(node).unwrap();
            prop_assert_eq!(&per_device, &reference, "per-device view of {:?}\n{}", node, src);

            let grouped = &views[&node];
            prop_assert_eq!(&grouped.peers, &reference.peers, "peers of {:?}\n{}", node, src);
            prop_assert_eq!(grouped, &compiler.view(node).unwrap());

            let expected = netmap(node, &reference, &peers);
            let actual = netmap(node, grouped, &peers);
            for source in directory.devices() {
                for &transport in &transports {
                    prop_assert_eq!(
                        actual.admits(source, transport),
                        expected.admits(source, transport),
                        "{:?} -> {:?} over {:?}\nrules {:?}\n{}",
                        source, node, transport, grouped.rules, src
                    );
                }
            }
        }
    }

    /// Views split by direction equal the exhaustive evaluation split by
    /// direction: outbound peers are the devices Cedar lets the node reach,
    /// inbound devices and their rules are what Cedar lets reach it, single
    /// pairs agree, group rules are the undirected view's, and the netmap
    /// plus the rules of the devices that connected admit exactly what the
    /// undirected view admits from them (and never more from the others).
    #[test]
    fn directed_views_match_exhaustive_evaluation(spec in spec()) {
        let src = spec.policy_source();
        let policy = Policy::parse(&src);
        prop_assume!(policy.is_ok(), "rejected: {}", src);
        let policy = policy.unwrap();
        let directory = spec.directory();
        let compiler = spec.compiler(&policy, &directory);
        let oracle = spec.reference(&policy, &directory);
        let views = compiler.views();
        let netmap_views = compiler.netmap_views();
        let devices: Vec<DeviceId> = directory.devices().collect();
        let peers: BTreeMap<DeviceId, Peer> = devices
            .iter()
            .map(|&device| (device, peer(&directory, device, spec.orgs)))
            .collect();
        let transports = transports();

        for &node in &devices {
            let directed = compiler.directed_view(node).unwrap();
            let outbound: BTreeSet<DeviceId> = devices
                .iter()
                .copied()
                .filter(|&to| oracle.allows(node, to).unwrap().is_some())
                .collect();
            prop_assert_eq!(&directed.netmap.outbound, &outbound, "outbound of {:?}\n{}", node, src);
            let inbound: BTreeMap<_, _> = devices
                .iter()
                .filter_map(|&from| oracle.allows(from, node).unwrap().map(|rules| (from, rules)))
                .collect();
            prop_assert_eq!(&directed.inbound, &inbound, "inbound of {:?}\n{}", node, src);
            for &from in &devices {
                prop_assert_eq!(
                    compiler.allows(from, node).unwrap(),
                    oracle.allows(from, node).unwrap(),
                    "{:?} -> {:?}\n{}", from, node, src
                );
                // Tagged, the same rules, each from a policy that grants it.
                let tagged: Option<BTreeSet<_>> = compiler
                    .allows_tagged(from, node)
                    .unwrap()
                    .map(|tags| tags.into_iter().map(|(_, rule)| rule).collect());
                prop_assert_eq!(tagged, compiler.allows(from, node).unwrap());
            }

            let group_rules: BTreeSet<_> = views[&node]
                .rules
                .iter()
                .filter(|rule| !matches!(rule.from, Subject::Device(_)))
                .copied()
                .collect();
            prop_assert_eq!(&directed.netmap.group_rules, &group_rules, "group rules of {:?}\n{}", node, src);
            prop_assert_eq!(&netmap_views[&node], &directed.netmap);
            prop_assert_eq!(&compiler.netmap_view(node).unwrap(), &directed.netmap);
            prop_assert_eq!(&compiler.group_rules(node).unwrap(), &group_rules);
            let tagged: BTreeSet<_> = compiler
                .group_rule_tags(node)
                .unwrap()
                .into_iter()
                .map(|(_, rule)| rule)
                .collect();
            prop_assert_eq!(&tagged, &group_rules);
            let exits: BTreeSet<DeviceId> = devices
                .iter()
                .copied()
                .filter(|&exit| directory.is_exit_node(exit) && oracle.allows_exit(node, exit).unwrap())
                .collect();
            prop_assert_eq!(&directed.netmap.exits, &exits, "exits of {:?}\n{}", node, src);
            prop_assert_eq!(&compiler.exit_nodes(node).unwrap(), &exits);
            let exit_users: BTreeSet<DeviceId> = devices
                .iter()
                .copied()
                .filter(|&from| directory.is_exit_node(node) && oracle.allows_exit(from, node).unwrap())
                .collect();
            prop_assert_eq!(&directed.exit_users, &exit_users, "exit users of {:?}\n{}", node, src);
            prop_assert_eq!(&compiler.exit_users(node).unwrap(), &exit_users);
            for &to in &devices {
                prop_assert_eq!(
                    compiler.may_use_exit(node, to).unwrap(),
                    oracle.allows_exit(node, to).unwrap()
                );
            }
            let len = outbound.len();
            for cap in [0, 1, len / 2, len, len + 1, usize::MAX] {
                prop_assert_eq!(compiler.outbound_len(node, cap).unwrap(), len.min(cap));
            }

            // Every second inbound device has connected: those, and devices
            // that cannot connect, get exactly the undirected admission; the
            // others at most that.
            let expected = netmap(node, &oracle.view(node).unwrap(), &peers);
            let connected: BTreeSet<DeviceId> = inbound.keys().copied().step_by(2).collect();
            let known = NodeView {
                peers: outbound.union(&connected).copied().collect(),
                rules: group_rules
                    .iter()
                    .chain(connected.iter().flat_map(|from| &inbound[from]))
                    .copied()
                    .collect(),
            };
            let actual = netmap(node, &known, &peers);
            let all = NodeView {
                peers: outbound.iter().chain(inbound.keys()).copied().collect(),
                rules: group_rules.iter().chain(inbound.values().flatten()).copied().collect(),
            };
            let everything = netmap(node, &all, &peers);
            for &source in &devices {
                let exact = connected.contains(&source) || !inbound.contains_key(&source);
                for &transport in &transports {
                    let want = expected.admits(source, transport);
                    prop_assert_eq!(everything.admits(source, transport), want);
                    let got = actual.admits(source, transport);
                    if exact {
                        prop_assert_eq!(got, want, "{:?} -> {:?} over {:?}\n{}", source, node, transport, src);
                    } else {
                        prop_assert!(!got || want, "{:?} -> {:?} over {:?}\n{}", source, node, transport, src);
                    }
                }
            }
        }
    }

    /// Explanations decide exactly as Cedar does over the policies active at
    /// the asked instant, minus the permits the principal's posture fails:
    /// the deciding policies are Cedar's determining policies.
    #[test]
    fn explanations_match_determining_policies(spec in spec(), moment in 0u16..7 * 24 * 60) {
        let src = spec.policy_source();
        let policy = Policy::parse(&src);
        prop_assume!(policy.is_ok(), "rejected: {}", src);
        let policy = policy.unwrap();
        let directory = spec.directory();
        let compiler = spec.compiler(&policy, &directory);
        let elsewhen = Spec { at: moment, ..spec.clone() };
        let devices: Vec<DeviceId> = directory.devices().collect();
        for (at, oracle) in [
            (None, spec.reference(&policy, &directory)),
            (Some(elsewhen.at()), elsewhen.reference(&policy, &directory)),
        ] {
            for &from in &devices {
                for &to in devices.iter().filter(|&&to| to != from) {
                    for action in [Action::Connect, Action::UseExit] {
                        let explanation = match action {
                            Action::Connect => compiler.explain(from, to, None, at).unwrap(),
                            Action::UseExit => compiler.explain_exit(from, to, at).unwrap(),
                        };
                        let (allowed, reasons) = oracle.determining(action, from, to).unwrap();
                        let deciding: BTreeSet<String> = explanation
                            .deciding
                            .iter()
                            .map(|finding| finding.policy.clone())
                            .collect();
                        prop_assert_eq!(&deciding, &reasons, "{:?} {:?} -> {:?} at {:?}\n{}", action, from, to, at, src);
                        prop_assert_eq!(explanation.verdict == Verdict::Allowed, allowed);
                        prop_assert_eq!(
                            explanation.verdict == Verdict::BlockedByRule,
                            !allowed && !reasons.is_empty()
                        );
                        if explanation.verdict == Verdict::NotNow {
                            prop_assert!(!explanation.unmet.is_empty());
                        }
                        if action == Action::Connect && at.is_none() {
                            prop_assert_eq!(allowed, compiler.allows(from, to).unwrap().is_some());
                        }
                    }
                }
            }
        }
    }

    /// Recomputing only the affected nodes gives the full recomputation.
    #[test]
    fn affected_nodes_cover_every_changed_view(spec in spec(), mutation in mutation()) {
        let before_src = spec.policy_source();
        let before_policy = Policy::parse(&before_src);
        prop_assume!(before_policy.is_ok());
        let before_policy = before_policy.unwrap();
        let (after_spec, after_src, changes) = mutation.apply(&spec, &before_src);
        let after_policy = Policy::parse(&after_src);
        prop_assume!(after_policy.is_ok());
        let after_policy = after_policy.unwrap();

        let before_directory = spec.directory();
        let after_directory = after_spec.directory();
        let before = spec.compiler(&before_policy, &before_directory);
        let after = after_spec.compiler(&after_policy, &after_directory);
        let affected = after.affected_since(&before, &changes);
        let old = before.views();
        let new = after.views();

        for (node, view) in &new {
            if old.get(node) != Some(view) {
                prop_assert!(
                    affected.contains(node),
                    "{:?} changed but is not affected by {:?}\n{}\n=>\n{}",
                    node, changes, before_src, after_src
                );
            }
            // A peer whose entry changed must reach every node holding it.
            for peer in &view.peers {
                let moved = before_directory.groups_of(*peer) != after_directory.groups_of(*peer)
                    || before_directory.owner(*peer) != after_directory.owner(*peer);
                if moved {
                    prop_assert!(affected.contains(node), "{:?} holds moved peer {:?}", node, peer);
                }
            }
        }
        prop_assert!(affected.iter().all(|node| new.contains_key(node)));

        // A side reported unaffected keeps its devices and their entries.
        let directions = after.affected_by_direction_since(&before, &changes);
        prop_assert_eq!(&directions.keys().copied().collect::<BTreeSet<_>>(), &affected);
        let moved = |device: &DeviceId| {
            before_directory.groups_of(*device) != after_directory.groups_of(*device)
                || before_directory.owner(*device) != after_directory.owner(*device)
        };
        for node in new.keys().filter(|node| old.contains_key(node)) {
            let side = directions.get(node);
            let (was, is) = (before.directed_view(*node).unwrap(), after.directed_view(*node).unwrap());
            if !side.is_some_and(|side| side.outbound()) {
                prop_assert_eq!(
                    &was.netmap.outbound, &is.netmap.outbound,
                    "outbound of {:?} changed under {:?}\n{}\n=>\n{}", node, side, before_src, after_src
                );
                prop_assert!(!is.netmap.outbound.iter().any(moved), "{:?} reaches a moved peer", node);
            }
            if !side.is_some_and(|side| side.inbound()) {
                prop_assert_eq!(
                    &was.inbound, &is.inbound,
                    "inbound of {:?} changed under {:?}\n{}\n=>\n{}", node, side, before_src, after_src
                );
                prop_assert!(!is.inbound.keys().any(moved), "{:?} is reached by a moved peer", node);
            }
            if side.is_none() {
                prop_assert_eq!(&was, &is);
            }
        }

        // Impact equals the diff of every outbound view.
        let impact = Compiler::impact(&before, &after, &changes, ImpactOptions {
            online: Some(&|device: DeviceId| device.local().as_bytes()[2].is_multiple_of(2)),
            peer_cap: Some(1),
            examples: 3,
        });
        let (old_netmaps, new_netmaps) = (before.netmap_views(), after.netmap_views());
        let mut gains = BTreeMap::new();
        let mut losses = BTreeMap::new();
        let mut exit_gains = BTreeSet::new();
        let mut exit_losses = BTreeSet::new();
        for (node, view) in &new_netmaps {
            let empty = acequia_policy::NetmapView::default();
            let old = old_netmaps.get(node).unwrap_or(&empty);
            let gained = view.outbound.difference(&old.outbound).count();
            let lost = old.outbound.difference(&view.outbound).count();
            if gained > 0 {
                gains.insert(*node, gained);
            }
            if lost > 0 {
                losses.insert(*node, lost);
            }
            exit_gains.extend(view.exits.difference(&old.exits).map(|exit| (*node, *exit)));
            exit_losses.extend(old.exits.difference(&view.exits).map(|exit| (*node, *exit)));
        }
        prop_assert_eq!(&impact.gains, &gains, "gains under {:?}\n{}\n=>\n{}", changes, before_src, after_src);
        prop_assert_eq!(&impact.losses, &losses, "losses under {:?}\n{}\n=>\n{}", changes, before_src, after_src);
        prop_assert_eq!(impact.gained_pairs, gains.values().sum::<usize>() as u64);
        prop_assert_eq!(impact.lost_pairs, losses.values().sum::<usize>() as u64);
        prop_assert_eq!(&impact.exit_gains, &exit_gains);
        prop_assert_eq!(&impact.exit_losses, &exit_losses);
        prop_assert_eq!(&impact.updated, &directions);
        prop_assert!(impact.connected_losing.iter().all(|device| losses.contains_key(device)));
        prop_assert!(impact.examples.len() <= 3);
        for example in &impact.examples {
            let (old, new) = (
                old_netmaps.get(&example.from).is_some_and(|view| view.outbound.contains(&example.to)),
                new_netmaps[&example.from].outbound.contains(&example.to),
            );
            prop_assert_eq!((old, new), (!example.gained, example.gained));
        }

        // Incremental recomputation: keep the old views of unaffected nodes
        // still present, recompute the affected ones.
        let mut incremental: BTreeMap<DeviceId, NodeView> = old
            .into_iter()
            .filter(|(node, _)| new.contains_key(node))
            .collect();
        incremental.extend(after.views_of(affected.iter().copied()).unwrap());
        prop_assert_eq!(incremental, new);
    }

    /// A compiler updated in place through a sequence of changes, applied
    /// one at a time or several at once, equals a compiler built from
    /// scratch at every step: same views, same affected nodes.
    #[test]
    fn updates_in_place_match_fresh_compilers(
        spec in spec(),
        mutations in prop::collection::vec(mutation(), 1..8),
        batch in 1usize..4,
    ) {
        let src = spec.policy_source();
        let policy = Policy::parse(&src);
        prop_assume!(policy.is_ok());
        let mut policy = policy.unwrap();
        let (mut spec, mut src) = (spec, src);
        let mut directory = spec.directory();
        let mut updated = spec.compiler(&policy, &directory);
        let mut before = spec.compiler(&policy, &directory);
        let mut pending = Vec::new();
        let last = mutations.len() - 1;
        // The policy and directory `updated` reflects.
        let (mut applied_policy, mut applied_directory) = (policy.clone(), directory.clone());

        for (step, mutation) in mutations.iter().enumerate() {
            if let Mutation::SetInstant(minutes) = mutation {
                // A moved instant applies on its own, to the state the
                // compiler holds.
                spec.at = *minutes % (7 * 24 * 60);
                let fresh = spec.compiler(&applied_policy, &applied_directory);
                let directions = updated.set_instant(spec.at());
                prop_assert_eq!(
                    &directions,
                    &fresh.affected_by_direction_since(&before, &[]),
                    "moved to {}\n{}", spec.at, src
                );
                prop_assert_eq!(updated.views(), fresh.views());
                prop_assert_eq!(updated.netmap_views(), fresh.netmap_views());
                same_pairs(&updated, &fresh, &applied_directory)?;
                before = fresh;
                continue;
            }
            let (next_spec, next_src, changes) = mutation.apply(&spec, &src);
            if let Ok(next_policy) = Policy::parse(&next_src) {
                (spec, src, policy) = (next_spec, next_src, next_policy);
                directory = spec.directory();
                pending.extend(changes);
            }
            if (step + 1) % batch != 0 && step != last {
                continue;
            }
            let fresh = spec.compiler(&policy, &directory);
            let directions = updated.update_by_direction(&policy, &directory, &pending).unwrap();
            prop_assert_eq!(
                &directions.keys().copied().collect::<BTreeSet<_>>(),
                &fresh.affected_since(&before, &pending),
                "affected by {:?}\n{}", pending, src
            );
            prop_assert_eq!(
                &directions,
                &fresh.affected_by_direction_since(&before, &pending),
                "sides affected by {:?}\n{}", pending, src
            );
            prop_assert_eq!(updated.views(), fresh.views(), "after {:?}\n{}", pending, src);
            prop_assert_eq!(updated.netmap_views(), fresh.netmap_views(), "after {:?}\n{}", pending, src);
            // Also fills the updated compiler's shared answers, which the
            // next update must drop.
            same_pairs(&updated, &fresh, &directory)?;
            for node in directory.devices() {
                prop_assert_eq!(
                    updated.view_per_device(node).unwrap(),
                    fresh.view_per_device(node).unwrap()
                );
            }
            admits_as_per_device(&updated, &fresh, &directory, spec.orgs, &src)?;
            for at in 0..spec.groups.len() {
                let group = spec.group(at);
                prop_assert_eq!(updated.devices_in(group), fresh.devices_in(group));
            }
            pending.clear();
            before = fresh;
            (applied_policy, applied_directory) = (policy.clone(), directory.clone());
        }
    }
}

/// The grouped views of `updated` admit exactly the packets the per-device
/// views of `fresh` admit: an update in place never leaves a group or
/// organization rule broader than the policy allows, whatever else the views
/// compare.
fn admits_as_per_device(
    updated: &Compiler,
    fresh: &Compiler,
    directory: &Directory,
    orgs: u8,
    src: &str,
) -> Result<(), TestCaseError> {
    let peers: BTreeMap<DeviceId, Peer> = directory
        .devices()
        .map(|device| (device, peer(directory, device, orgs)))
        .collect();
    let transports = transports();
    for node in directory.devices() {
        let grouped = updated.view(node).unwrap();
        let actual = netmap(node, &grouped, &peers);
        let expected = netmap(node, &fresh.view_per_device(node).unwrap(), &peers);
        for source in directory.devices() {
            for &transport in &transports {
                prop_assert_eq!(
                    actual.admits(source, transport),
                    expected.admits(source, transport),
                    "{:?} -> {:?} over {:?}\nrules {:?}\n{}",
                    source,
                    node,
                    transport,
                    grouped.rules,
                    src
                );
            }
        }
    }
    Ok(())
}

/// Both compilers give the same directed view of every device and the same
/// answer for every pair.
fn same_pairs(
    updated: &Compiler,
    fresh: &Compiler,
    directory: &Directory,
) -> Result<(), TestCaseError> {
    for node in directory.devices() {
        prop_assert_eq!(
            updated.directed_view(node).unwrap(),
            fresh.directed_view(node).unwrap()
        );
        for from in directory.devices() {
            prop_assert_eq!(
                updated.allows(from, node).unwrap(),
                fresh.allows(from, node).unwrap(),
                "{:?} -> {:?}",
                from,
                node
            );
        }
    }
    Ok(())
}

/// One change to a generated world.
#[derive(Clone, Debug)]
enum Mutation {
    AddDevice(u8, Option<u8>, Vec<u8>),
    RemoveDevice(u8),
    RegroupDevice(u8, Vec<u8>),
    ChangeOwner(u8, Option<u8>),
    AddUser(u8, Vec<u8>),
    RegroupUser(u8, Vec<u8>),
    RemoveUser(u8),
    AddGroup(u8, Vec<u8>),
    ReparentGroup(u8, Vec<u8>),
    RemoveGroup(u8),
    AddPolicy(PolicySpec),
    RemovePolicy(u8),
    ReplacePolicy(u8, PolicySpec),
    /// A device reports a new posture.
    SetPosture(u8, u8),
    /// The compilers move to another instant (minutes after Monday).
    SetInstant(u16),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<u8>(), prop::option::of(any::<u8>()), picks())
            .prop_map(|(org, owner, groups)| Mutation::AddDevice(org, owner, groups)),
        any::<u8>().prop_map(Mutation::RemoveDevice),
        (any::<u8>(), picks()).prop_map(|(at, groups)| Mutation::RegroupDevice(at, groups)),
        (any::<u8>(), prop::option::of(any::<u8>()))
            .prop_map(|(at, owner)| Mutation::ChangeOwner(at, owner)),
        (any::<u8>(), picks()).prop_map(|(org, groups)| Mutation::AddUser(org, groups)),
        (any::<u8>(), picks()).prop_map(|(at, groups)| Mutation::RegroupUser(at, groups)),
        any::<u8>().prop_map(Mutation::RemoveUser),
        (any::<u8>(), picks()).prop_map(|(org, parents)| Mutation::AddGroup(org, parents)),
        (any::<u8>(), picks()).prop_map(|(at, parents)| Mutation::ReparentGroup(at, parents)),
        any::<u8>().prop_map(Mutation::RemoveGroup),
        policy_spec().prop_map(Mutation::AddPolicy),
        any::<u8>().prop_map(Mutation::RemovePolicy),
        (any::<u8>(), policy_spec()).prop_map(|(at, policy)| Mutation::ReplacePolicy(at, policy)),
        (any::<u8>(), any::<u8>()).prop_map(|(at, posture)| Mutation::SetPosture(at, posture)),
        any::<u16>().prop_map(Mutation::SetInstant),
    ]
}

impl Mutation {
    /// The mutated world, its policy source and the changes to report.
    /// Policy text is kept verbatim unless the mutation edits policies, so
    /// entity picks do not drift when entities come and go. Changes are
    /// every entity whose entry differs between the two worlds (removing an
    /// entity also moves the picks that named entities after it).
    fn apply(&self, spec: &Spec, src: &str) -> (Spec, String, Vec<Change>) {
        let mut next = spec.clone();
        let mut next_src = src.to_owned();
        let at = |n: u8, len: usize| usize::from(n) % len.max(1);
        let next_id = |ids: &mut dyn Iterator<Item = u16>| ids.max().map_or(0, |id| id + 1);
        match self {
            Self::AddDevice(org, owner, groups) => {
                let id = next_id(&mut spec.devices.iter().map(|device| device.id));
                next.devices.push(DeviceSpec {
                    id,
                    org: org % spec.orgs,
                    owner: *owner,
                    groups: groups.clone(),
                    posture: 0,
                });
            }
            Self::RemoveDevice(n) if spec.devices.len() > 1 => {
                next.devices.remove(at(*n, spec.devices.len()));
            }
            Self::RegroupDevice(n, groups) => {
                next.devices[at(*n, spec.devices.len())]
                    .groups
                    .clone_from(groups);
            }
            Self::ChangeOwner(n, owner) => {
                next.devices[at(*n, spec.devices.len())].owner = *owner;
            }
            Self::SetPosture(n, posture) => {
                next.devices[at(*n, spec.devices.len())].posture = *posture;
            }
            Self::SetInstant(minutes) => next.at = *minutes % (7 * 24 * 60),
            Self::AddUser(org, groups) => {
                let id = next_id(&mut spec.users.iter().map(|user| user.id));
                next.users.push(UserSpec {
                    id,
                    org: org % spec.orgs,
                    groups: groups.clone(),
                });
            }
            Self::RegroupUser(n, groups) if !spec.users.is_empty() => {
                next.users[at(*n, spec.users.len())]
                    .groups
                    .clone_from(groups);
            }
            Self::RemoveUser(n) if !spec.users.is_empty() => {
                next.users.remove(at(*n, spec.users.len()));
            }
            // Appended last, so existing group picks keep their meaning.
            Self::AddGroup(org, parents) => {
                let id = next_id(&mut spec.groups.iter().map(|group| group.id));
                next.groups.push(GroupSpec {
                    id,
                    org: org % spec.orgs,
                    parents: parents.clone(),
                });
            }
            Self::ReparentGroup(n, parents) if !spec.groups.is_empty() => {
                next.groups[at(*n, spec.groups.len())]
                    .parents
                    .clone_from(parents);
            }
            Self::RemoveGroup(n) if !spec.groups.is_empty() => {
                next.groups.remove(at(*n, spec.groups.len()));
            }
            Self::AddPolicy(policy) => {
                next.policies.push(policy.clone());
                next_src = next.policy_source_from(spec);
            }
            Self::RemovePolicy(n) if spec.policies.len() > 1 => {
                next.policies.remove(at(*n, spec.policies.len()));
                next_src = next.policy_source_from(spec);
            }
            Self::ReplacePolicy(n, policy) => {
                next.policies[at(*n, spec.policies.len())] = policy.clone();
                next_src = next.policy_source_from(spec);
            }
            Self::RemoveDevice(_)
            | Self::RegroupUser(..)
            | Self::RemoveUser(_)
            | Self::ReparentGroup(..)
            | Self::RemoveGroup(_)
            | Self::RemovePolicy(_) => {}
        }
        let next = next.normalize();
        let mut changes = spec.entries().diff(&next.entries());
        if next_src != src {
            changes.push(Change::Policy);
        }
        (next, next_src, changes)
    }
}

/// Every entity's entry, by id.
#[derive(Debug, Default, PartialEq, Eq)]
struct Entries {
    groups: BTreeMap<GroupId, BTreeSet<GroupId>>,
    users: BTreeMap<UserId, BTreeSet<GroupId>>,
    devices: BTreeMap<DeviceId, (Option<UserId>, BTreeSet<GroupId>, u8)>,
}

impl Entries {
    /// The entities whose entry was added, removed or edited.
    fn diff(&self, after: &Self) -> Vec<Change> {
        fn changed<K: Ord + Copy, V: PartialEq>(
            before: &BTreeMap<K, V>,
            after: &BTreeMap<K, V>,
        ) -> BTreeSet<K> {
            before
                .keys()
                .chain(after.keys())
                .copied()
                .filter(|key| before.get(key) != after.get(key))
                .collect()
        }
        changed(&self.groups, &after.groups)
            .into_iter()
            .map(Change::Group)
            .chain(
                changed(&self.users, &after.users)
                    .into_iter()
                    .map(Change::User),
            )
            .chain(
                changed(&self.devices, &after.devices)
                    .into_iter()
                    .map(Change::Device),
            )
            .collect()
    }
}

impl Spec {
    /// The entries [`Spec::directory`] builds.
    fn entries(&self) -> Entries {
        let mut entries = Entries::default();
        for (at, group) in self.groups.iter().enumerate() {
            let earlier: Vec<usize> = (0..at).collect();
            let parents = group
                .parents
                .iter()
                .filter_map(|&n| pick(&earlier, n))
                .map(|parent| self.group(parent))
                .collect();
            entries.groups.insert(self.group(at), parents);
        }
        for (at, user) in self.users.iter().enumerate() {
            let groups = self.group_ids(&user.groups).into_iter().collect();
            entries.users.insert(self.user(at), groups);
        }
        let users: Vec<usize> = (0..self.users.len()).collect();
        for (at, device) in self.devices.iter().enumerate() {
            let owner = device
                .owner
                .and_then(|n| pick(&users, n))
                .map(|user| self.user(user));
            let groups = self.group_ids(&device.groups).into_iter().collect();
            entries
                .devices
                .insert(self.device(at), (owner, groups, device.posture));
        }
        entries
    }
}

impl Spec {
    /// This spec's policies written with the entity picks of `world`.
    fn policy_source_from(&self, world: &Spec) -> String {
        let uids = world.uids();
        let devices = world.device_uids();
        let mut src = String::new();
        for policy in &self.policies {
            policy.write(&mut src, &uids, &devices);
        }
        src
    }
}

#[test]
fn generated_policies_mostly_validate() {
    // Guards the generator: rejected policies are skipped, so a generator
    // that only produced invalid Cedar would make the properties vacuous.
    let mut runner = proptest::test_runner::TestRunner::deterministic();
    let mut valid = 0;
    for _ in 0..200 {
        let spec = spec().new_tree(&mut runner).unwrap().current();
        if Policy::parse(&spec.policy_source()).is_ok() {
            valid += 1;
        }
    }
    assert!(
        valid > 150,
        "only {valid} of 200 generated policy sets validate"
    );
}

#[test]
fn views_cover_every_device() {
    let spec = Spec {
        at: 0,
        orgs: 1,
        groups: Vec::new(),
        users: Vec::new(),
        devices: (0..3)
            .map(|id| DeviceSpec {
                id,
                org: 0,
                owner: None,
                groups: Vec::new(),
                posture: 0,
            })
            .collect(),
        policies: Vec::new(),
    };
    let directory = spec.directory();
    let policy = Policy::parse("").unwrap();
    let views = policy.compile_all(&directory).unwrap();
    assert_eq!(
        views.keys().copied().collect::<BTreeSet<_>>(),
        directory.devices().collect()
    );
    assert!(views.values().all(|view| *view == NodeView::default()));
}

#[test]
fn literal_membership_change_affects_the_policy_scope() {
    let org = OrgId::from([1; 32]);
    let group = |n: u8| GroupId::new(org, LocalId::from([n; 16]));
    let device = |n: u8| DeviceId::new(org, LocalId::from([n; 16]));
    let (clients, servers, switch) = (group(1), group(2), group(3));
    let (laptop, server, flag) = (device(10), device(11), device(12));
    let build = |flag_on: bool| {
        let mut directory = Directory::default();
        for id in [clients, servers, switch] {
            directory.add_group(id, []);
        }
        directory.add_device(laptop, None, [clients]);
        directory.add_device(server, None, [servers]);
        directory.add_device(flag, None, flag_on.then_some(switch));
        directory
    };
    // Whether the laptop reaches the server depends on a third device.
    let policy = Policy::parse(&format!(
        "permit (principal in Acequia::Group::\"{clients}\", action, \
         resource in Acequia::Group::\"{servers}\") \
         when {{ Acequia::Device::\"{flag}\" in Acequia::Group::\"{switch}\" }};"
    ))
    .unwrap();
    let (off, on) = (build(false), build(true));
    let before = policy.compiler(&off).unwrap();
    let after = policy.compiler(&on).unwrap();
    assert!(before.view(server).unwrap().peers.is_empty());
    assert_eq!(after.view(server).unwrap().peers, BTreeSet::from([laptop]));
    let affected = after.affected_since(&before, &[Change::Device(flag)]);
    assert_eq!(affected, BTreeSet::from([laptop, server, flag]));
}

#[test]
fn empty_exception_entities_leave_views_and_index_alone() {
    let org = OrgId::from([1; 32]);
    let other = OrgId::from([2; 32]);
    let (staff, excluded) = (
        GroupId::new(org, LocalId::from([1; 16])),
        GroupId::new(org, LocalId::from([2; 16])),
    );
    let guest = UserId::new(other, LocalId::from([3; 16]));
    let (laptop, desktop, kiosk) = (
        DeviceId::new(org, LocalId::from([10; 16])),
        DeviceId::new(org, LocalId::from([11; 16])),
        DeviceId::new(org, LocalId::from([12; 16])),
    );
    // Exceptions name an organization and a group that may hold no device,
    // or exist only through an entity without devices.
    let policy = Policy::parse(&format!(
        "permit (principal, action, resource) \
         unless {{ principal in Acequia::Org::\"{other}\" \
         || principal in Acequia::Group::\"{excluded}\" }};\n\
         permit (principal in Acequia::Group::\"{staff}\", action, resource) \
         unless {{ principal in Acequia::Group::\"{excluded}\" }};"
    ))
    .unwrap();
    let build = |with_guest: bool, with_excluded: bool, kiosk_excluded: bool| {
        let mut directory = Directory::default();
        directory.add_group(staff, []);
        if with_excluded {
            directory.add_group(excluded, []);
        }
        if with_guest {
            directory.add_user(guest, []);
        }
        directory.add_device(laptop, None, [staff]);
        directory.add_device(desktop, None, [staff]);
        directory.add_device(kiosk, None, kiosk_excluded.then_some(excluded));
        directory
    };
    let steps = [
        (build(false, false, false), vec![]),
        (build(true, false, false), vec![Change::User(guest)]),
        (build(true, true, false), vec![Change::Group(excluded)]),
        (build(false, true, false), vec![Change::User(guest)]),
        // The kiosk is outside `staff`: excepting it narrows only the first
        // permit, whose grouped rules then become per-device.
        (build(false, true, true), vec![Change::Device(kiosk)]),
        (build(false, true, false), vec![Change::Device(kiosk)]),
        (build(false, false, false), vec![Change::Group(excluded)]),
    ];
    let mut updated = policy.compiler(&steps[0].0).unwrap();
    let mut before = policy.compiler(&steps[0].0).unwrap();
    for (directory, changes) in &steps[1..] {
        let fresh = policy.compiler(directory).unwrap();
        let affected = updated.update(&policy, directory, changes).unwrap();
        assert_eq!(
            affected,
            fresh.affected_since(&before, changes),
            "{changes:?}"
        );
        assert_eq!(updated.views(), fresh.views(), "{changes:?}");
        let old = before.views();
        let new = fresh.views();
        for (node, view) in &new {
            if !affected.contains(node) {
                assert_eq!(Some(view), old.get(node), "{node:?} after {changes:?}");
            }
        }
        before = fresh;
    }
}
