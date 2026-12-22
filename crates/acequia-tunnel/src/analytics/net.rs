//! Connectivity, traffic and policy for the organization's analytics: what
//! the host samples on its tick ([`NetSample`]) folded into the open hour,
//! and the report sections each level allows.
//!
//! Nothing here keeps a peer past the hour: per-peer counts come from the
//! engine already summed per group, and the senders the filter dropped are
//! held (at most [`DROPPED_SENDERS_MAX`]) only until the hour is sent; the
//! coordinator keeps the reason and rule and forgets the sender.

use std::collections::HashMap;
use std::time::Duration;

use acequia_core::control::analytics::{
    COMPONENTS_MAX, ConnectivityHour, DROPPED_SENDERS_MAX, DnsLevel, DroppedSender, EXITS_USED_MAX,
    ExitServingHour, ExitUseHour, ExitUsed, GROUP_PAIRS_MAX, GroupPairsHour, GroupTraffic,
    HourReport, InventoryFacts, OFFLINE_BUCKETS, PolicyHour, RTT_BUCKETS, RULE_HITS_MAX, RuleHit,
    RuleTags, SCOPE_EXIT_SERVE, SCOPE_EXIT_USE, SERVED_PORTS_MAX, Section, ServedPort,
    ServedPortsHour, StabilityHour, TrafficHour, TrafficLevel, VOLUMES_MAX, Volume, offline_bucket,
    rtt_bucket,
};
use acequia_core::{DeviceId, GroupId, InboundRule, RuleId};
use acequia_ipc::{Dials, Drops, PeerPath};

use crate::engine::Drained;

/// What every domain collects for one hour.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per collection domain, as the policy names them"
)]
pub(crate) struct Levels {
    pub(crate) dns: DnsLevel,
    pub(crate) connectivity: bool,
    pub(crate) traffic: TrafficLevel,
    pub(crate) policy: bool,
    pub(crate) exit: bool,
    pub(crate) inventory: bool,
}

impl Levels {
    /// Whether anything is collected.
    pub(crate) fn any(self) -> bool {
        self.dns.counts()
            || self.connectivity
            || self.traffic.counts()
            || self.policy
            || self.exit
            || self.inventory
    }

    /// Whether `self` collects less than `before` in some domain.
    pub(crate) fn below(self, before: Self) -> bool {
        self.dns < before.dns
            || (before.connectivity && !self.connectivity)
            || self.traffic < before.traffic
            || (before.policy && !self.policy)
            || (before.exit && !self.exit)
            || (before.inventory && !self.inventory)
    }

    /// What both `self` and `other` collect.
    pub(crate) fn min(self, other: Self) -> Self {
        Self {
            dns: self.dns.min(other.dns),
            connectivity: self.connectivity && other.connectivity,
            traffic: self.traffic.min(other.traffic),
            policy: self.policy && other.policy,
            exit: self.exit && other.exit,
            inventory: self.inventory && other.inventory,
        }
    }
}

/// The exit-node state the host saw on one tick.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExitSample {
    /// This device forwards for exit users.
    pub serving: bool,
    /// Exit users holding flows through it now.
    pub users: u32,
    /// The exit node carrying this device's internet traffic now.
    pub using: Option<DeviceId>,
    /// The chosen exit node is away and the kill switch holds traffic.
    pub held: bool,
    /// The chosen exit node is away and traffic goes direct.
    pub fallback: bool,
}

/// What the host saw on one tick.
#[derive(Debug, Clone, Default)]
pub struct NetSample {
    /// The tunnel is up.
    pub up: bool,
    /// The control session is identified.
    pub identified: bool,
    /// The organization holds the connection locked on.
    pub locked: bool,
    /// The coordinator the session is connected to, when known.
    pub coordinator: Option<std::net::SocketAddr>,
    /// The data plane's dials so far.
    pub dials: Option<Dials>,
    /// The engine's drops so far.
    pub drops: Option<Drops>,
    /// Bytes the gate holds now.
    pub gate_bytes: u64,
    /// Each peer's path and round trip now.
    pub paths: Vec<(PeerPath, Option<Duration>)>,
    /// What the engine counted since the last tick.
    pub drained: Option<Drained>,
    /// Exit nodes served and used.
    pub exit: ExitSample,
}

/// Counters carried from tick to tick.
#[derive(Debug, Default)]
pub(crate) struct NetState {
    last: Option<i64>,
    identified: bool,
    lost_at: Option<i64>,
    ever: bool,
    coordinator: Option<std::net::SocketAddr>,
    dials: Option<Dials>,
    drops: Option<Drops>,
    last_rtt: Option<i64>,
    /// Traffic went direct on the previous tick because the chosen exit
    /// node was away.
    fallback: bool,
    /// Which access rule each inbound rule came from, the first tag
    /// winning.
    tags: HashMap<InboundRule, RuleId>,
}

impl NetState {
    /// Seconds since the previous tick, which is now `now`; `None` on the
    /// first.
    pub(crate) fn tick(&mut self, now: i64) -> Option<u64> {
        self.last
            .replace(now)
            .map(|last| u64::try_from(now.saturating_sub(last)).unwrap_or(0))
    }

    /// Takes the coordinator's rule tags.
    pub(crate) fn set_tags(&mut self, tags: &RuleTags) {
        self.tags.clear();
        for tag in &tags.tags {
            self.tags.entry(tag.inbound).or_insert(tag.rule);
        }
    }

    /// Whether `port` is named by a single-port rule the node holds.
    fn named(&self, protocol: u8, port: u16) -> bool {
        use acequia_core::Protocol;
        use acequia_core::control::analytics::{PROTOCOL_TCP, PROTOCOL_UDP};
        self.tags.keys().any(|rule| {
            let matches_protocol = match rule.protocol {
                Protocol::Tcp => protocol == PROTOCOL_TCP,
                Protocol::Udp => protocol == PROTOCOL_UDP,
                Protocol::Any | Protocol::Icmp => false,
            };
            let (first, last): (u16, u16) = rule.ports.into();
            matches_protocol && first == port && last == port
        })
    }
}

/// What one hour gathered beyond DNS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NetHour {
    conn: ConnectivityHour,
    peer_secs: [u64; 2],
    traffic: TrafficHour,
    volumes: HashMap<(u8, u8, bool), (u64, u64)>,
    served: HashMap<(u8, u16), u32>,
    groups: HashMap<GroupId, (u64, u32)>,
    hits: HashMap<RuleId, u32>,
    untagged: u32,
    dropped: HashMap<DeviceId, (u8, u16, u32)>,
    serving: ExitServingHour,
    /// Per exit node used: seconds, bytes out, bytes in.
    uses: HashMap<DeviceId, (u64, u64, u64)>,
    held_secs: u64,
    fallbacks: u32,
    facts: Option<InventoryFacts>,
    stability: StabilityHour,
}

fn add32(total: &mut u32, value: u64) {
    *total = total.saturating_add(u32::try_from(value).unwrap_or(u32::MAX));
}

fn histogram(slots: usize) -> Vec<u32> {
    vec![0; slots]
}

impl NetHour {
    /// Folds one tick in, at the levels of the hour; `elapsed` is the time
    /// since the previous tick.
    pub(crate) fn add(
        &mut self,
        state: &mut NetState,
        sample: &NetSample,
        levels: Levels,
        now: i64,
        elapsed: u64,
    ) {
        if levels.connectivity {
            self.connectivity(state, sample, now, elapsed);
        } else {
            state.identified = sample.identified;
        }
        let drops = sample.drops;
        let previous = state.drops.replace(drops.unwrap_or_default());
        if levels.exit {
            self.exit(state, sample, drops, previous, elapsed);
        } else {
            state.fallback = sample.exit.fallback;
        }
        if let Some(drained) = &sample.drained {
            if levels.traffic.counts() {
                self.traffic(state, drained, drops, previous, sample.gate_bytes);
            }
            if levels.traffic.group_pairs() {
                for (group, bytes, flows) in &drained.groups {
                    let entry = self.groups.entry(*group).or_default();
                    entry.0 = entry.0.saturating_add(*bytes);
                    entry.1 = entry.1.saturating_add(*flows);
                }
            }
            if levels.policy {
                for (rule, flows) in &drained.rules {
                    match state.tags.get(rule) {
                        Some(id) => {
                            let entry = self.hits.entry(*id).or_default();
                            *entry = entry.saturating_add(*flows);
                        }
                        None => self.untagged = self.untagged.saturating_add(*flows),
                    }
                }
                self.untagged = self.untagged.saturating_add(drained.untagged);
                for (sender, protocol, port, packets) in &drained.dropped {
                    self.dropped_sender(*sender, *protocol, *port, *packets);
                }
            }
        }
    }

    fn exit(
        &mut self,
        state: &mut NetState,
        sample: &NetSample,
        drops: Option<Drops>,
        previous: Option<Drops>,
        elapsed: u64,
    ) {
        let exit = sample.exit;
        let s = &mut self.serving;
        if exit.serving {
            add32(&mut s.serving_secs, elapsed);
            s.users_peak = s.users_peak.max(exit.users);
            if let (Some(now), Some(before)) = (drops, previous) {
                s.refused += now.exit_refused.saturating_sub(before.exit_refused);
            }
        }
        let mut used = (0u64, 0u64);
        if let Some(drained) = &sample.drained {
            for (scope, _, inbound, bytes, packets) in &drained.volumes {
                match *scope {
                    SCOPE_EXIT_SERVE if exit.serving => {
                        if *inbound {
                            s.bytes_in = s.bytes_in.saturating_add(*bytes);
                        } else {
                            s.bytes_out = s.bytes_out.saturating_add(*bytes);
                        }
                        s.packets = s.packets.saturating_add(*packets);
                    }
                    SCOPE_EXIT_USE if *inbound => used.1 = used.1.saturating_add(*bytes),
                    SCOPE_EXIT_USE => used.0 = used.0.saturating_add(*bytes),
                    _ => {}
                }
            }
        }
        if let Some(through) = exit.using {
            let entry = self.uses.entry(through).or_default();
            entry.0 = entry.0.saturating_add(elapsed);
            entry.1 = entry.1.saturating_add(used.0);
            entry.2 = entry.2.saturating_add(used.1);
        }
        if exit.held {
            self.held_secs = self.held_secs.saturating_add(elapsed);
        }
        if exit.fallback && !state.fallback {
            self.fallbacks = self.fallbacks.saturating_add(1);
        }
        state.fallback = exit.fallback;
    }

    /// The device's facts and the starts and crashes seen since the last
    /// tick, for the inventory domain.
    pub(crate) fn inventory(&mut self, facts: Option<&InventoryFacts>, stability: &StabilityHour) {
        if let Some(facts) = facts {
            self.facts = Some(facts.clone());
            self.stability
                .client_version
                .clone_from(&facts.client_version);
        }
        self.stability.starts = self.stability.starts.saturating_add(stability.starts);
        for crashes in &stability.crashes {
            let held = &mut self.stability.crashes;
            if let Some(known) = held
                .iter_mut()
                .find(|known| known.component == crashes.component)
            {
                known.crashes = known.crashes.saturating_add(crashes.crashes);
            } else if held.len() < COMPONENTS_MAX {
                held.push(*crashes);
            }
        }
    }

    fn connectivity(&mut self, state: &mut NetState, sample: &NetSample, now: i64, elapsed: u64) {
        let c = &mut self.conn;
        if sample.up {
            add32(&mut c.up_secs, elapsed);
        }
        if sample.identified {
            add32(&mut c.session_secs, elapsed);
        }
        if sample.locked {
            add32(&mut c.locked_secs, elapsed);
            if !sample.up {
                add32(&mut c.locked_down_secs, elapsed);
            }
        }
        match (state.identified, sample.identified) {
            (true, false) => state.lost_at = Some(now),
            (false, true) => {
                if state.ever {
                    c.reconnects = c.reconnects.saturating_add(1);
                    let gap = state.lost_at.map_or(0, |lost| now.saturating_sub(lost));
                    let gap = Duration::from_secs(u64::try_from(gap).unwrap_or(0));
                    if c.offline.len() < OFFLINE_BUCKETS {
                        c.offline = histogram(OFFLINE_BUCKETS);
                    }
                    if let Some(slot) = c.offline.get_mut(offline_bucket(gap)) {
                        *slot = slot.saturating_add(1);
                    }
                }
                state.ever = true;
                state.lost_at = None;
            }
            _ => {}
        }
        state.identified = sample.identified;
        if let Some(coordinator) = sample.coordinator {
            if state
                .coordinator
                .is_some_and(|before| before.ip() != coordinator.ip())
            {
                c.replica_changes = c.replica_changes.saturating_add(1);
            }
            state.coordinator = Some(coordinator);
        }
        for (path, _) in &sample.paths {
            match path {
                PeerPath::Direct => self.peer_secs[0] = self.peer_secs[0].saturating_add(elapsed),
                PeerPath::Relayed => {
                    self.peer_secs[1] = self.peer_secs[1].saturating_add(elapsed);
                }
                PeerPath::None => {}
            }
        }
        if state
            .last_rtt
            .is_none_or(|last| now.saturating_sub(last) >= 60)
        {
            state.last_rtt = Some(now);
            for rtt in sample.paths.iter().filter_map(|(_, rtt)| *rtt) {
                if c.rtt.len() < RTT_BUCKETS {
                    c.rtt = histogram(RTT_BUCKETS);
                }
                if let Some(slot) = c.rtt.get_mut(rtt_bucket(rtt)) {
                    *slot = slot.saturating_add(1);
                }
            }
        }
        if let Some(dials) = sample.dials {
            let before = state.dials.replace(dials).unwrap_or(dials);
            add32(
                &mut c.dials_direct,
                dials.direct.saturating_sub(before.direct),
            );
            add32(
                &mut c.dials_relayed,
                dials.relayed.saturating_sub(before.relayed),
            );
            add32(
                &mut c.dials_failed,
                dials.failed.saturating_sub(before.failed),
            );
        }
    }

    fn traffic(
        &mut self,
        state: &NetState,
        drained: &Drained,
        drops: Option<Drops>,
        previous: Option<Drops>,
        gate_bytes: u64,
    ) {
        for (scope, protocol, inbound, bytes, packets) in &drained.volumes {
            let entry = self
                .volumes
                .entry((*scope, *protocol, *inbound))
                .or_default();
            entry.0 = entry.0.saturating_add(*bytes);
            entry.1 = entry.1.saturating_add(*packets);
        }
        let t = &mut self.traffic;
        t.admitted_rule = t.admitted_rule.saturating_add(drained.admitted_rule);
        t.admitted_reply = t.admitted_reply.saturating_add(drained.admitted_reply);
        t.admitted_exit = t.admitted_exit.saturating_add(drained.admitted_exit);
        if let (Some(now), Some(before)) = (drops, previous) {
            let delta = |now: u64, before: u64| now.saturating_sub(before);
            t.dropped_no_rule += delta(now.filtered, before.filtered);
            t.dropped_rejected += delta(now.rejected, before.rejected);
            t.dropped_malformed += delta(now.malformed, before.malformed);
            t.dropped_unroutable += delta(now.unroutable, before.unroutable);
            t.dropped_exit_refused += delta(now.exit_refused, before.exit_refused);
            t.dropped_gate += delta(now.held, before.held);
        }
        t.gate_peak_bytes = t.gate_peak_bytes.max(gate_bytes);
        for (protocol, port, flows) in &drained.served {
            let port = if *port < 1_024 || state.named(*protocol, *port) {
                *port
            } else {
                0
            };
            let entry = self.served.entry((*protocol, port)).or_default();
            *entry = entry.saturating_add(*flows);
        }
    }

    /// Space-saving over the hour's senders.
    fn dropped_sender(&mut self, sender: DeviceId, protocol: u8, port: u16, packets: u32) {
        if let Some(entry) = self.dropped.get_mut(&sender) {
            *entry = (protocol, port, entry.2.saturating_add(packets));
            return;
        }
        if self.dropped.len() < DROPPED_SENDERS_MAX * 2 {
            self.dropped.insert(sender, (protocol, port, packets));
            return;
        }
        let least = self
            .dropped
            .iter()
            .min_by_key(|(_, entry)| entry.2)
            .map(|(device, entry)| (*device, entry.2));
        if let Some((device, count)) = least {
            self.dropped.remove(&device);
            self.dropped
                .insert(sender, (protocol, port, count.saturating_add(packets)));
        }
    }

    /// This hour's sections at `levels`.
    pub(crate) fn sections(&self, levels: Levels) -> Vec<Section> {
        let mut sections = Vec::new();
        if levels.connectivity {
            let mut conn = self.conn.clone();
            let minutes = |secs: u64| u32::try_from(secs / 60).unwrap_or(u32::MAX);
            conn.peer_minutes_direct = minutes(self.peer_secs[0]);
            conn.peer_minutes_relayed = minutes(self.peer_secs[1]);
            sections.push(Section::Connectivity(conn));
        }
        if levels.traffic.counts() {
            let mut volumes: Vec<Volume> = self
                .volumes
                .iter()
                .map(|(&(scope, protocol, inbound), &(bytes, packets))| Volume {
                    scope,
                    protocol,
                    inbound,
                    bytes,
                    packets,
                })
                .collect();
            volumes.sort_by_key(|volume| (volume.scope, volume.protocol, volume.inbound));
            volumes.truncate(VOLUMES_MAX);
            sections.push(Section::Traffic(TrafficHour {
                volumes,
                ..self.traffic.clone()
            }));
            let mut ports: Vec<ServedPort> = self
                .served
                .iter()
                .map(|(&(protocol, port), &flows)| ServedPort {
                    protocol,
                    port,
                    flows,
                })
                .collect();
            ports.sort_by(|a, b| {
                b.flows
                    .cmp(&a.flows)
                    .then((a.protocol, a.port).cmp(&(b.protocol, b.port)))
            });
            ports.truncate(SERVED_PORTS_MAX);
            if !ports.is_empty() {
                sections.push(Section::ServedPorts(ServedPortsHour { ports }));
            }
        }
        if levels.traffic.group_pairs() && !self.groups.is_empty() {
            let mut groups: Vec<GroupTraffic> = self
                .groups
                .iter()
                .map(|(&group, &(bytes, flows))| GroupTraffic {
                    group,
                    bytes,
                    flows,
                })
                .collect();
            groups.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.group.cmp(&b.group)));
            groups.truncate(GROUP_PAIRS_MAX);
            sections.push(Section::GroupPairs(GroupPairsHour { groups }));
        }
        if levels.policy {
            let mut hits: Vec<RuleHit> = self
                .hits
                .iter()
                .map(|(&rule, &flows)| RuleHit { rule, flows })
                .collect();
            hits.sort_by(|a, b| b.flows.cmp(&a.flows).then(a.rule.cmp(&b.rule)));
            hits.truncate(RULE_HITS_MAX);
            let mut dropped: Vec<DroppedSender> = self
                .dropped
                .iter()
                .map(|(&device, &(protocol, port, packets))| DroppedSender {
                    device,
                    protocol,
                    port,
                    packets,
                })
                .collect();
            dropped.sort_by(|a, b| b.packets.cmp(&a.packets).then(a.device.cmp(&b.device)));
            dropped.truncate(DROPPED_SENDERS_MAX);
            sections.push(Section::Policy(PolicyHour {
                hits,
                untagged: self.untagged,
                dropped,
            }));
        }
        self.more_sections(levels, &mut sections);
        sections
    }

    /// The exit-node and inventory sections at `levels`.
    fn more_sections(&self, levels: Levels, sections: &mut Vec<Section>) {
        if levels.exit {
            if self.serving != ExitServingHour::default() {
                sections.push(Section::ExitServing(self.serving));
            }
            let secs = |value: u64| u32::try_from(value).unwrap_or(u32::MAX);
            let mut exits: Vec<ExitUsed> = self
                .uses
                .iter()
                .map(|(&exit, &(used, bytes_out, bytes_in))| ExitUsed {
                    exit,
                    secs: secs(used),
                    bytes_out,
                    bytes_in,
                })
                .collect();
            exits.sort_by(|a, b| b.secs.cmp(&a.secs).then(a.exit.cmp(&b.exit)));
            exits.truncate(EXITS_USED_MAX);
            if !exits.is_empty() || self.held_secs > 0 || self.fallbacks > 0 {
                sections.push(Section::ExitUse(ExitUseHour {
                    exits,
                    held_secs: secs(self.held_secs),
                    fallbacks: self.fallbacks,
                }));
            }
        }
        if levels.inventory {
            if let Some(facts) = &self.facts {
                sections.push(Section::Inventory(facts.clone()));
            }
            if self.stability.starts > 0 || !self.stability.crashes.is_empty() {
                sections.push(Section::Stability(self.stability.clone()));
            }
        }
    }

    /// The hour as a report held it.
    pub(crate) fn restore(report: &HourReport) -> Self {
        let mut hour = Self::default();
        if let Some(conn) = report.connectivity() {
            hour.conn = conn.clone();
            hour.peer_secs = [
                u64::from(conn.peer_minutes_direct) * 60,
                u64::from(conn.peer_minutes_relayed) * 60,
            ];
        }
        if let Some(traffic) = report.traffic() {
            for volume in &traffic.volumes {
                hour.volumes.insert(
                    (volume.scope, volume.protocol, volume.inbound),
                    (volume.bytes, volume.packets),
                );
            }
            hour.traffic = TrafficHour {
                volumes: Vec::new(),
                ..traffic.clone()
            };
        }
        if let Some(ports) = report.served_ports() {
            for port in &ports.ports {
                hour.served.insert((port.protocol, port.port), port.flows);
            }
        }
        if let Some(pairs) = report.group_pairs() {
            for group in &pairs.groups {
                hour.groups.insert(group.group, (group.bytes, group.flows));
            }
        }
        if let Some(serving) = report.exit_serving() {
            hour.serving = *serving;
        }
        if let Some(used) = report.exit_use() {
            for exit in &used.exits {
                hour.uses.insert(
                    exit.exit,
                    (u64::from(exit.secs), exit.bytes_out, exit.bytes_in),
                );
            }
            hour.held_secs = u64::from(used.held_secs);
            hour.fallbacks = used.fallbacks;
        }
        hour.facts = report.inventory().cloned();
        if let Some(stability) = report.stability() {
            hour.stability = stability.clone();
        }
        if let Some(policy) = report.policy() {
            for hit in &policy.hits {
                hour.hits.insert(hit.rule, hit.flows);
            }
            hour.untagged = policy.untagged;
            for sender in &policy.dropped {
                hour.dropped.insert(
                    sender.device,
                    (sender.protocol, sender.port, sender.packets),
                );
            }
        }
        hour
    }

    /// One switch of the active network into this one (`into`) or out.
    pub(crate) fn switched(&mut self, into: bool) {
        let counter = if into {
            &mut self.conn.switched_in
        } else {
            &mut self.conn.switched_out
        };
        *counter = counter.saturating_add(1);
    }

    /// Drops what `levels` no longer collects.
    pub(crate) fn purge(&mut self, levels: Levels) {
        if !levels.connectivity {
            self.conn = ConnectivityHour::default();
            self.peer_secs = [0; 2];
        }
        if !levels.traffic.counts() {
            self.traffic = TrafficHour::default();
            self.volumes.clear();
            self.served.clear();
        }
        if !levels.traffic.group_pairs() {
            self.groups.clear();
        }
        if !levels.policy {
            self.hits.clear();
            self.untagged = 0;
            self.dropped.clear();
        }
        if !levels.exit {
            self.serving = ExitServingHour::default();
            self.uses.clear();
            self.held_secs = 0;
            self.fallbacks = 0;
        }
        if !levels.inventory {
            self.facts = None;
            self.stability = StabilityHour::default();
        }
    }
}

/// Whether `section` is collected at `levels`.
pub(crate) const fn allowed(section: &Section, levels: Levels) -> bool {
    match section {
        Section::Dns(_) => levels.dns.counts(),
        Section::DnsDomains(_) => levels.dns.domains(),
        Section::Connectivity(_) => levels.connectivity,
        Section::Traffic(_) | Section::ServedPorts(_) => levels.traffic.counts(),
        Section::GroupPairs(_) => levels.traffic.group_pairs(),
        Section::Policy(_) => levels.policy,
        Section::ExitServing(_) | Section::ExitUse(_) => levels.exit,
        Section::Inventory(_) | Section::Stability(_) => levels.inventory,
    }
}
