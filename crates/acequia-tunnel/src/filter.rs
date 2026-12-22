//! Inbound packet filter: the netmap's rules, indexed per peer, plus
//! connection tracking so replies to flows the node opened get in without a
//! rule.
//!
//! [`Netmap::admits`] scans every rule per packet (3.1 µs with 1 021 rules).
//! [`InboundFilter`] resolves the rules once per netmap instead: each peer
//! maps to the set of transports its rules admit ([`Admission`]), with port
//! ranges merged and sorted, and peers with identical sets share one
//! allocation. A packet costs one hash lookup and a binary search over the
//! merged ranges, whatever the number of rules.

mod conntrack;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use acequia_core::{
    DeviceId, GroupId, InboundRule, Netmap, PortRange, Protocol, Subject, Transport,
};

pub use self::conntrack::{Conntrack, ConntrackConfig, FlowScope, Verdict};

/// What one peer may send to the node.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Admission {
    /// Every protocol and port (`Protocol::Any`).
    any: bool,
    /// ICMP / `ICMPv6`.
    icmp: bool,
    /// Admitted TCP destination ports, merged, sorted, disjoint.
    tcp: Box<[(u16, u16)]>,
    /// Admitted UDP destination ports, merged, sorted, disjoint.
    udp: Box<[(u16, u16)]>,
}

impl Admission {
    fn from_rules<'a>(rules: impl IntoIterator<Item = &'a InboundRule>) -> Self {
        let mut any = false;
        let mut icmp = false;
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        for rule in rules {
            match rule.protocol {
                Protocol::Any => any = true,
                Protocol::Icmp => icmp = true,
                Protocol::Tcp => tcp.push(bounds(rule.ports)),
                Protocol::Udp => udp.push(bounds(rule.ports)),
            }
        }
        if any {
            return Self {
                any,
                ..Self::default()
            };
        }
        Self {
            any,
            icmp,
            tcp: merge(tcp),
            udp: merge(udp),
        }
    }

    /// Whether `transport` is admitted.
    #[must_use]
    pub fn admits(&self, transport: Transport) -> bool {
        if self.any {
            return true;
        }
        match transport {
            Transport::Tcp(port) => contains(&self.tcp, port),
            Transport::Udp(port) => contains(&self.udp, port),
            Transport::Icmp => self.icmp,
            Transport::Other(_) => false,
        }
    }
}

fn bounds(range: PortRange) -> (u16, u16) {
    range.into()
}

/// Sorts and merges overlapping or adjacent ranges.
fn merge(mut ranges: Vec<(u16, u16)>) -> Box<[(u16, u16)]> {
    ranges.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match merged.last_mut() {
            Some(prev) if u32::from(first) <= u32::from(prev.1) + 1 => prev.1 = prev.1.max(last),
            _ => merged.push((first, last)),
        }
    }
    merged.into_boxed_slice()
}

fn contains(ranges: &[(u16, u16)], port: u16) -> bool {
    // The last range starting at or before `port` is the only candidate.
    let after = ranges.partition_point(|&(first, _)| first <= port);
    after
        .checked_sub(1)
        .and_then(|i| ranges.get(i))
        .is_some_and(|&(_, last)| port <= last)
}

/// What analytics reads about a peer: the rules that apply to it, to name
/// the one an admission came through, and its groups, to count traffic by
/// the group it went to. Peers with the same facts share one allocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Facts {
    rules: Box<[InboundRule]>,
    groups: Box<[GroupId]>,
}

/// Whether `rule` lets `transport` through, whoever sends it.
const fn admits_transport(rule: &InboundRule, transport: Transport) -> bool {
    match (rule.protocol, transport) {
        (Protocol::Any, _) | (Protocol::Icmp, Transport::Icmp) => true,
        (Protocol::Tcp, Transport::Tcp(port)) | (Protocol::Udp, Transport::Udp(port)) => {
            rule.ports.contains(port)
        }
        _ => false,
    }
}

/// The netmap's inbound rules resolved per peer.
#[derive(Debug, Clone, Default)]
pub struct InboundFilter {
    peers: HashMap<DeviceId, Arc<Admission>>,
    facts: HashMap<DeviceId, Arc<Facts>>,
}

impl InboundFilter {
    /// Resolves the rules of `netmap` for each of its peers. Same semantics
    /// as [`Netmap::admits`].
    #[must_use]
    pub fn new(netmap: &Netmap) -> Self {
        let mut by_subject: HashMap<Subject, Vec<&InboundRule>> = HashMap::new();
        for rule in &netmap.rules {
            by_subject.entry(rule.from).or_default().push(rule);
        }
        let mut interned: HashSet<Arc<Admission>> = HashSet::new();
        let mut interned_facts: HashSet<Arc<Facts>> = HashSet::new();
        let mut peers = HashMap::with_capacity(netmap.peers.len());
        let mut facts = HashMap::with_capacity(netmap.peers.len());
        let mut matching: Vec<&InboundRule> = Vec::new();
        for (&device, peer) in &netmap.peers {
            matching.clear();
            let subjects = [
                Some(Subject::Org(device.org())),
                Some(Subject::Device(device)),
                peer.owner.map(Subject::User),
            ];
            for subject in subjects
                .into_iter()
                .flatten()
                .chain(peer.groups.iter().map(|&g| Subject::Group(g)))
            {
                if let Some(rules) = by_subject.get(&subject) {
                    matching.extend(rules);
                }
            }
            let mut rules: Vec<InboundRule> = matching.iter().map(|rule| **rule).collect();
            rules.sort_unstable();
            let found = Facts {
                rules: rules.into_boxed_slice(),
                groups: peer.groups.iter().copied().collect(),
            };
            let shared = if let Some(existing) = interned_facts.get(&found) {
                Arc::clone(existing)
            } else {
                let shared = Arc::new(found);
                interned_facts.insert(Arc::clone(&shared));
                shared
            };
            facts.insert(device, shared);
            if matching.is_empty() {
                continue;
            }
            let admission = Admission::from_rules(matching.iter().copied());
            let shared = if let Some(existing) = interned.get(&admission) {
                Arc::clone(existing)
            } else {
                let shared = Arc::new(admission);
                interned.insert(Arc::clone(&shared));
                shared
            };
            peers.insert(device, shared);
        }
        Self { peers, facts }
    }

    /// The first of `from`'s rules (in rule order) that admits
    /// `transport`.
    #[must_use]
    pub fn rule_for(&self, from: DeviceId, transport: Transport) -> Option<InboundRule> {
        self.facts.get(&from).and_then(|facts| {
            facts
                .rules
                .iter()
                .find(|rule| admits_transport(rule, transport))
                .copied()
        })
    }

    /// The groups of peer `peer`.
    #[must_use]
    pub fn groups_of(&self, peer: DeviceId) -> &[GroupId] {
        self.facts.get(&peer).map_or(&[], |facts| &facts.groups)
    }

    /// Whether the rules admit `transport` from `from`. Devices outside the
    /// netmap are never admitted.
    #[must_use]
    pub fn admits(&self, from: DeviceId, transport: Transport) -> bool {
        self.peers
            .get(&from)
            .is_some_and(|admission| admission.admits(transport))
    }

    /// Distinct admission sets (peers with the same rules share one).
    #[must_use]
    pub fn distinct(&self) -> usize {
        let mut seen: Vec<*const Admission> = self.peers.values().map(Arc::as_ptr).collect();
        seen.sort_unstable();
        seen.dedup();
        seen.len()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use acequia_core::{LocalId, OrgId};
    use proptest::prelude::*;

    use super::*;
    use crate::testing::NetmapFixture;

    #[test]
    fn merges_ranges() {
        let merged = merge(vec![(10, 20), (21, 30), (5, 7), (25, 40), (100, 100)]);
        assert_eq!(&*merged, &[(5, 7), (10, 40), (100, 100)]);
        assert!(contains(&merged, 10) && contains(&merged, 40) && contains(&merged, 100));
        assert!(!contains(&merged, 8) && !contains(&merged, 41) && !contains(&merged, 0));
        assert!(!contains(&[], 1));
    }

    #[test]
    fn peers_with_the_same_rules_share_an_admission() {
        let fx = NetmapFixture::default();
        let mut netmap = fx.netmap(fx.device(0), &[1, 2, 3]);
        netmap.rules.insert(InboundRule {
            from: Subject::Org(fx.org()),
            protocol: Protocol::Tcp,
            ports: PortRange::single(22),
        });
        netmap.rules.insert(InboundRule {
            from: Subject::Device(fx.device(3)),
            protocol: Protocol::Any,
            ports: PortRange::ALL,
        });
        let filter = InboundFilter::new(&netmap);
        assert_eq!(filter.distinct(), 2);
        assert!(filter.admits(fx.device(1), Transport::Tcp(22)));
        assert!(!filter.admits(fx.device(1), Transport::Tcp(23)));
        assert!(filter.admits(fx.device(3), Transport::Other(47)));
        let stranger = DeviceId::new(OrgId::from([1; 32]), LocalId::from([1; 16]));
        assert!(!filter.admits(stranger, Transport::Tcp(22)));
    }

    fn arb_rule(fx: &NetmapFixture) -> impl Strategy<Value = InboundRule> + use<> {
        let org = fx.org();
        let devices: Vec<DeviceId> = (1..6).map(|n| fx.device(n)).collect();
        let users: Vec<_> = (1..4).map(|n| fx.user(n)).collect();
        let groups: Vec<_> = (1..5).map(|n| fx.group(n)).collect();
        let other_org = OrgId::from([9; 32]);
        let subject = prop_oneof![
            Just(Subject::Org(org)),
            Just(Subject::Org(other_org)),
            prop::sample::select(devices).prop_map(Subject::Device),
            prop::sample::select(users).prop_map(Subject::User),
            prop::sample::select(groups).prop_map(Subject::Group),
        ];
        let protocol = prop_oneof![
            Just(Protocol::Any),
            Just(Protocol::Tcp),
            Just(Protocol::Udp),
            Just(Protocol::Icmp),
        ];
        let ports = (0u16..200, 0u16..60).prop_map(|(first, span)| {
            PortRange::try_from((first, first.saturating_add(span))).unwrap_or(PortRange::ALL)
        });
        (subject, protocol, ports).prop_map(|(from, protocol, ports)| InboundRule {
            from,
            protocol,
            ports,
        })
    }

    fn arb_transport() -> impl Strategy<Value = Transport> {
        prop_oneof![
            (0u16..300).prop_map(Transport::Tcp),
            (0u16..300).prop_map(Transport::Udp),
            Just(Transport::Icmp),
            any::<u8>().prop_map(Transport::Other),
        ]
    }

    proptest! {
        /// The indexed filter answers exactly what `Netmap::admits` answers.
        #[test]
        fn matches_netmap_admits(
            rules in prop::collection::vec(arb_rule(&NetmapFixture::default()), 0..12),
            owners in prop::collection::vec(prop::option::of(1u8..4), 5),
            memberships in prop::collection::vec(prop::collection::btree_set(1u8..5, 0..3), 5),
            probes in prop::collection::vec((1u8..7, arb_transport()), 1..40),
        ) {
            let fx = NetmapFixture::default();
            let mut netmap = fx.netmap(fx.device(0), &[]);
            for (i, (owner, groups)) in owners.iter().zip(&memberships).enumerate() {
                let n = u8::try_from(i + 1).unwrap();
                let groups: BTreeSet<_> = groups.iter().map(|&g| fx.group(g)).collect();
                netmap.peers.insert(fx.device(n), fx.peer(n, owner.map(|u| fx.user(u)), groups));
            }
            netmap.rules = rules.into_iter().collect();
            let filter = InboundFilter::new(&netmap);
            for (n, transport) in probes {
                let device = fx.device(n);
                prop_assert_eq!(
                    filter.admits(device, transport),
                    netmap.admits(device, transport),
                    "device {} {:?}", n, transport
                );
            }
        }
    }
}
