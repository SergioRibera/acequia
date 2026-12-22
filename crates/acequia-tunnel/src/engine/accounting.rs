//! What the engine counts for the organization's analytics, only while it
//! collects them ([`Collect`]): volumes by scope, protocol class and
//! direction, how inbound packets were admitted, the ports served and the
//! rules that admitted new flows, the senders whose first packets the
//! filter dropped, and bytes per peer (turned into bytes per group before
//! anything leaves the engine).
//!
//! Volumes are atomics, counted per packet without a lock; the rest is
//! gathered per inbound batch and per outbound frame into one map under a
//! mutex taken only while those are collected. Every map is bounded; the
//! analytics collector drains it on its tick ([`Engine::drain_accounting`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use acequia_core::control::analytics::{
    PROTOCOL_ICMP, PROTOCOL_OTHER, PROTOCOL_TCP, PROTOCOL_UDP, SCOPE_EXIT_SERVE, SCOPE_EXIT_USE,
    SCOPE_MESH,
};
use acequia_core::{DeviceId, GroupId, InboundRule, Transport};

use crate::packet::{IpHeader, ip};

/// Ports served kept per drain at most.
const SERVED_MAX: usize = 256;
/// Rules kept per drain at most.
const RULES_MAX: usize = 1_024;
/// Dropped senders kept per drain at most (the least dropped leaves).
const DROPPED_MAX: usize = 64;
/// Peers kept per drain at most for group pairs.
const PEERS_MAX: usize = 4_096;

/// What is collected now.
#[derive(Debug, Default)]
pub(crate) struct Collect {
    traffic: AtomicBool,
    pairs: AtomicBool,
    policy: AtomicBool,
}

/// What to collect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Collecting {
    /// Volumes, admissions, served ports.
    pub traffic: bool,
    /// Bytes per peer group.
    pub pairs: bool,
    /// Rules behind admissions and dropped senders.
    pub policy: bool,
}

impl Collect {
    pub(crate) fn set(&self, collecting: Collecting) {
        self.traffic.store(collecting.traffic, Ordering::Relaxed);
        self.pairs.store(collecting.pairs, Ordering::Relaxed);
        self.policy.store(collecting.policy, Ordering::Relaxed);
    }

    pub(crate) fn get(&self) -> Collecting {
        Collecting {
            traffic: self.traffic.load(Ordering::Relaxed),
            pairs: self.pairs.load(Ordering::Relaxed),
            policy: self.policy.load(Ordering::Relaxed),
        }
    }

    pub(crate) fn any(&self) -> bool {
        let collecting = self.get();
        collecting.traffic || collecting.pairs || collecting.policy
    }
}

/// Volumes per (scope, protocol class, direction), bytes and packets.
#[derive(Debug)]
pub(crate) struct Volumes([AtomicU64; 48]);

impl Default for Volumes {
    fn default() -> Self {
        Self(std::array::from_fn(|_| AtomicU64::new(0)))
    }
}

const fn slot(scope: u8, protocol: u8, inbound: bool) -> usize {
    let scope = if scope > 2 { 0 } else { scope as usize };
    let protocol = if protocol > 3 { 0 } else { protocol as usize };
    ((scope * 4 + protocol) * 2 + inbound as usize) * 2
}

impl Volumes {
    pub(crate) fn add(&self, scope: u8, protocol: u8, inbound: bool, bytes: usize) {
        let at = slot(scope, protocol, inbound);
        if let (Some(total), Some(packets)) = (self.0.get(at), self.0.get(at + 1)) {
            total.fetch_add(bytes as u64, Ordering::Relaxed);
            packets.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn take(&self) -> Vec<(u8, u8, bool, u64, u64)> {
        let mut out = Vec::new();
        for scope in [SCOPE_MESH, SCOPE_EXIT_USE, SCOPE_EXIT_SERVE] {
            for protocol in [PROTOCOL_OTHER, PROTOCOL_TCP, PROTOCOL_UDP, PROTOCOL_ICMP] {
                for inbound in [false, true] {
                    let at = slot(scope, protocol, inbound);
                    let bytes = self.0.get(at).map_or(0, |n| n.swap(0, Ordering::Relaxed));
                    let packets = self
                        .0
                        .get(at + 1)
                        .map_or(0, |n| n.swap(0, Ordering::Relaxed));
                    if packets > 0 {
                        out.push((scope, protocol, inbound, bytes, packets));
                    }
                }
            }
        }
        out
    }
}

/// The protocol class of a packet.
pub(crate) const fn protocol_class(header: &IpHeader) -> u8 {
    match header.protocol {
        ip::proto::TCP => PROTOCOL_TCP,
        ip::proto::UDP => PROTOCOL_UDP,
        ip::proto::ICMP | ip::proto::ICMPV6 => PROTOCOL_ICMP,
        _ => PROTOCOL_OTHER,
    }
}

/// Whether a packet opens a flow: a TCP SYN without ACK, a UDP datagram,
/// an ICMP echo request.
pub(crate) fn opens_flow(header: &IpHeader, packet: &[u8]) -> bool {
    let l4 = header.l4_offset;
    match header.protocol {
        ip::proto::TCP => packet
            .get(l4 + 13)
            .is_some_and(|flags| flags & 0x02 != 0 && flags & 0x10 == 0),
        ip::proto::UDP => true,
        ip::proto::ICMP => packet.get(l4).is_some_and(|kind| *kind == 8),
        ip::proto::ICMPV6 => packet.get(l4).is_some_and(|kind| *kind == 128),
        _ => false,
    }
}

/// How an inbound packet got in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Admitted {
    /// A rule admitted it.
    Rule,
    /// A reply to a flow the node opened.
    Reply,
    /// A reply from the internet through the exit node.
    Exit,
    /// The filter dropped it.
    Dropped,
}

/// What one inbound packet adds, gathered per batch.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Inbound {
    pub(crate) peer: DeviceId,
    pub(crate) transport: Transport,
    pub(crate) admitted: Admitted,
    pub(crate) opens: bool,
}

/// The maps behind the engine's mutex.
#[derive(Debug, Default)]
pub(crate) struct Accounting {
    admitted_rule: u64,
    admitted_reply: u64,
    admitted_exit: u64,
    served: HashMap<(u8, u16), u32>,
    rules: HashMap<InboundRule, u32>,
    untagged: u32,
    dropped: HashMap<DeviceId, (u8, u16, u32)>,
    peers: HashMap<DeviceId, (u64, u32)>,
}

/// Everything since the last drain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drained {
    /// (scope, protocol class, inbound, bytes, packets).
    pub volumes: Vec<(u8, u8, bool, u64, u64)>,
    /// Inbound packets a rule admitted.
    pub admitted_rule: u64,
    /// Replies to flows the node opened.
    pub admitted_reply: u64,
    /// Replies from the internet through the exit node.
    pub admitted_exit: u64,
    /// New flows served, per (protocol class, port).
    pub served: Vec<(u8, u16, u32)>,
    /// New flows admitted, per inbound rule.
    pub rules: Vec<(InboundRule, u32)>,
    /// New flows admitted by no rule of the filter (a DNS query to an exit
    /// node).
    pub untagged: u32,
    /// Senders whose first packets the filter dropped: (sender, protocol
    /// class, port of the last, packets).
    pub dropped: Vec<(DeviceId, u8, u16, u32)>,
    /// Bytes and flows sent, per peer group.
    pub groups: Vec<(GroupId, u64, u32)>,
}

fn bump<K: std::hash::Hash + Eq>(map: &mut HashMap<K, u32>, key: K, max: usize) {
    if let Some(count) = map.get_mut(&key) {
        *count = count.saturating_add(1);
    } else if map.len() < max {
        map.insert(key, 1);
    }
}

impl Accounting {
    /// Adds one batch of inbound packets; `rule_of` names the filter rule
    /// a peer's transport came through.
    pub(crate) fn inbound(
        &mut self,
        collecting: Collecting,
        packets: &[Inbound],
        rule_of: impl Fn(DeviceId, Transport) -> Option<InboundRule>,
    ) {
        for packet in packets {
            match packet.admitted {
                Admitted::Rule => self.admitted_rule += 1,
                Admitted::Reply => self.admitted_reply += 1,
                Admitted::Exit => self.admitted_exit += 1,
                Admitted::Dropped => {}
            }
            if !packet.opens {
                continue;
            }
            match packet.admitted {
                Admitted::Rule => {
                    if collecting.traffic {
                        let key = match packet.transport {
                            Transport::Tcp(port) => Some((PROTOCOL_TCP, port)),
                            Transport::Udp(port) => Some((PROTOCOL_UDP, port)),
                            Transport::Icmp | Transport::Other(_) => None,
                        };
                        if let Some(key) = key {
                            bump(&mut self.served, key, SERVED_MAX);
                        }
                    }
                    if collecting.policy {
                        match rule_of(packet.peer, packet.transport) {
                            Some(rule) => bump(&mut self.rules, rule, RULES_MAX),
                            None => self.untagged = self.untagged.saturating_add(1),
                        }
                    }
                }
                Admitted::Dropped if collecting.policy => {
                    let (protocol, port) = match packet.transport {
                        Transport::Tcp(port) => (PROTOCOL_TCP, port),
                        Transport::Udp(port) => (PROTOCOL_UDP, port),
                        Transport::Icmp => (PROTOCOL_ICMP, 0),
                        Transport::Other(_) => (PROTOCOL_OTHER, 0),
                    };
                    self.dropped_sender(packet.peer, protocol, port);
                }
                Admitted::Dropped | Admitted::Reply | Admitted::Exit => {}
            }
        }
    }

    /// Space-saving: a sender not held replaces the least dropped one.
    fn dropped_sender(&mut self, sender: DeviceId, protocol: u8, port: u16) {
        if let Some(entry) = self.dropped.get_mut(&sender) {
            *entry = (protocol, port, entry.2.saturating_add(1));
            return;
        }
        if self.dropped.len() >= DROPPED_MAX {
            let least = self
                .dropped
                .iter()
                .min_by_key(|(_, entry)| entry.2)
                .map(|(device, entry)| (*device, entry.2));
            if let Some((device, count)) = least {
                self.dropped.remove(&device);
                self.dropped
                    .insert(sender, (protocol, port, count.saturating_add(1)));
            }
            return;
        }
        self.dropped.insert(sender, (protocol, port, 1));
    }

    /// Bytes sent to `peer`, opening a flow or not.
    pub(crate) fn outbound(&mut self, peer: DeviceId, bytes: usize, opens: bool) {
        if let Some(entry) = self.peers.get_mut(&peer) {
            entry.0 = entry.0.saturating_add(bytes as u64);
            entry.1 = entry.1.saturating_add(u32::from(opens));
        } else if self.peers.len() < PEERS_MAX {
            self.peers.insert(peer, (bytes as u64, u32::from(opens)));
        }
    }

    /// Everything gathered, peers turned into their groups.
    pub(crate) fn drain<'a>(
        &mut self,
        volumes: &Volumes,
        groups_of: impl Fn(DeviceId) -> &'a [GroupId],
    ) -> Drained {
        let mut groups: HashMap<GroupId, (u64, u32)> = HashMap::new();
        for (peer, (bytes, flows)) in self.peers.drain() {
            for group in groups_of(peer) {
                let entry = groups.entry(*group).or_default();
                entry.0 = entry.0.saturating_add(bytes);
                entry.1 = entry.1.saturating_add(flows);
            }
        }
        Drained {
            volumes: volumes.take(),
            admitted_rule: std::mem::take(&mut self.admitted_rule),
            admitted_reply: std::mem::take(&mut self.admitted_reply),
            admitted_exit: std::mem::take(&mut self.admitted_exit),
            served: self
                .served
                .drain()
                .map(|((protocol, port), flows)| (protocol, port, flows))
                .collect(),
            rules: self.rules.drain().collect(),
            untagged: std::mem::take(&mut self.untagged),
            dropped: self
                .dropped
                .drain()
                .map(|(sender, (protocol, port, packets))| (sender, protocol, port, packets))
                .collect(),
            groups: groups
                .into_iter()
                .map(|(group, (bytes, flows))| (group, bytes, flows))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::{LocalId, OrgId, PortRange, Protocol, Subject};

    use super::*;

    fn device(n: u8) -> DeviceId {
        DeviceId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
    }

    #[test]
    fn new_flows_count_for_their_port_and_rule_and_drops_for_their_sender() {
        let rule = InboundRule {
            from: Subject::Device(device(1)),
            protocol: Protocol::Tcp,
            ports: PortRange::single(22),
        };
        let mut accounting = Accounting::default();
        let all = Collecting {
            traffic: true,
            pairs: true,
            policy: true,
        };
        let packets = [
            Inbound {
                peer: device(1),
                transport: Transport::Tcp(22),
                admitted: Admitted::Rule,
                opens: true,
            },
            Inbound {
                peer: device(1),
                transport: Transport::Tcp(22),
                admitted: Admitted::Rule,
                opens: false,
            },
            Inbound {
                peer: device(2),
                transport: Transport::Udp(53),
                admitted: Admitted::Dropped,
                opens: true,
            },
        ];
        accounting.inbound(all, &packets, |peer, _| (peer == device(1)).then_some(rule));
        accounting.outbound(device(1), 100, true);
        let volumes = Volumes::default();
        volumes.add(SCOPE_MESH, PROTOCOL_TCP, true, 60);
        let group = GroupId::new(OrgId::from([1; 32]), LocalId::from([9; 16]));
        let groups = [group];
        let drained = accounting.drain(&volumes, |_| &groups);
        assert_eq!(drained.admitted_rule, 2);
        assert_eq!(drained.served, vec![(PROTOCOL_TCP, 22, 1)]);
        assert_eq!(drained.rules, vec![(rule, 1)]);
        assert_eq!(drained.dropped, vec![(device(2), PROTOCOL_UDP, 53, 1)]);
        assert_eq!(drained.groups, vec![(group, 100, 1)]);
        assert_eq!(
            drained.volumes,
            vec![(SCOPE_MESH, PROTOCOL_TCP, true, 60, 1)]
        );
        // Drained means gone.
        assert_eq!(accounting.drain(&volumes, |_| &groups), Drained::default());
    }
}
