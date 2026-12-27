//! Authoritative records for the mesh: `<device>.<org domain>` names of the
//! node, its netmap peers and its on-demand peers (AAAA = derived IPv6, A =
//! per-node alias) and the matching reverse zones. Built from a snapshot
//! ([`MeshZones::build`]), then moved by each delta in time proportional to
//! the change ([`MeshZones::apply`], [`MeshZones::upsert`],
//! [`MeshZones::remove`]), and swapped atomically into the resolver.

use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};

use acequia_core::{
    AliasChanges, AliasTable, DeviceId, DeviceName, Netmap, NetmapVersion, OrgDomain, OrgId,
    OrgPrefix, PeerChanges,
};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::rdata::{A, AAAA, PTR, SOA};
use hickory_proto::rr::{LowerName, Name, RData, Record, RecordType};

/// Organizations whose names the node resolves: its own and, with
/// federation, those it peers with. Every domain here is served only from
/// the netmap; names under it never leave the node.
#[derive(Clone, Debug)]
pub struct MeshDomains {
    domains: BTreeMap<OrgId, OrgDomain>,
}

/// Why a domain cannot be added to [`MeshDomains`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainConflict {
    /// The domain equals, contains or lies inside the domain of another
    /// organization, so one organization could shadow the other's names.
    #[error("domain {domain} overlaps {existing} of organization {org}")]
    Overlap {
        /// Domain being added.
        domain: OrgDomain,
        /// Domain already present.
        existing: OrgDomain,
        /// Organization of `existing`.
        org: OrgId,
    },
}

impl MeshDomains {
    /// Domains with only the node's own organization.
    #[must_use]
    pub fn new(org: OrgId, domain: OrgDomain) -> Self {
        Self {
            domains: BTreeMap::from([(org, domain)]),
        }
    }

    /// Adds or replaces the domain of a peered organization.
    ///
    /// # Errors
    ///
    /// [`DomainConflict::Overlap`] when `domain` overlaps the domain of
    /// another organization.
    pub fn insert(&mut self, org: OrgId, domain: OrgDomain) -> Result<(), DomainConflict> {
        if let Some((&other, existing)) = self
            .domains
            .iter()
            .find(|&(&other, existing)| other != org && overlaps(existing, &domain))
        {
            return Err(DomainConflict::Overlap {
                domain,
                existing: existing.clone(),
                org: other,
            });
        }
        self.domains.insert(org, domain);
        Ok(())
    }

    /// Removes a peered organization's domain.
    pub fn remove(&mut self, org: OrgId) -> Option<OrgDomain> {
        self.domains.remove(&org)
    }

    /// Domain of `org`.
    #[must_use]
    pub fn get(&self, org: OrgId) -> Option<&OrgDomain> {
        self.domains.get(&org)
    }

    /// The organizations' domains: a device's short name is completed with
    /// them.
    pub fn names(&self) -> impl Iterator<Item = &OrgDomain> {
        self.domains.values()
    }

    /// Every zone the stub answers authoritatively, without trailing dot:
    /// each organization's domain, its `/48` under `ip6.arpa`, and the 64
    /// reverse zones of the alias range (`64.100.in-addr.arpa` to
    /// `127.100.in-addr.arpa`). These are what the system resolver must
    /// route to the stub.
    #[must_use]
    pub fn zones(&self) -> Vec<String> {
        let mut zones: Vec<String> = Vec::with_capacity(2 * self.domains.len() + 64);
        for (&org, domain) in &self.domains {
            zones.push(domain.as_str().to_owned());
            let apex = reverse_v6_apex(org).to_ascii();
            zones.push(apex.trim_end_matches('.').to_owned());
        }
        zones.extend((64..=127u8).map(|second| format!("{second}.100.in-addr.arpa")));
        zones
    }
}

/// Whether one domain equals or contains the other.
fn overlaps(a: &OrgDomain, b: &OrgDomain) -> bool {
    let (a, b) = (a.as_str(), b.as_str());
    let inside = |inner: &str, outer: &str| {
        inner == outer
            || inner
                .strip_suffix(outer)
                .is_some_and(|rest| rest.ends_with('.'))
    };
    inside(a, b) || inside(b, a)
}

/// One named device.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Host {
    device: DeviceId,
    name: Name,
    v6: Ipv6Addr,
    v4: Option<Ipv4Addr>,
}

/// The hosts holding one name. A name resolves only while one host holds
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Holders {
    One(u32),
    Shared(Vec<u32>),
}

/// Forward zone of one organization.
#[derive(Clone, Debug)]
struct Zone {
    org: OrgId,
    apex: LowerName,
    name: Name,
}

/// Reverse IPv6 zone: an organization `/48`.
#[derive(Clone, Debug)]
struct ReverseV6 {
    prefix: [u8; 6],
    apex: Name,
}

/// The mesh records the stub answers authoritatively.
///
/// Hosts live in a slab (slots of removed hosts are reused), indexed by
/// device, name and, for uniquely named hosts, address.
#[derive(Clone, Debug, Default)]
pub struct MeshZones {
    serial: u32,
    zones: Vec<Zone>,
    reverse_v6: Vec<ReverseV6>,
    domains: BTreeMap<OrgId, OrgDomain>,
    hosts: Vec<Option<Host>>,
    free: Vec<u32>,
    by_device: HashMap<DeviceId, u32>,
    by_name: HashMap<LowerName, Holders>,
    by_v6: BTreeMap<u128, u32>,
    by_v4: BTreeMap<u32, u32>,
    /// Names held by several hosts, which therefore do not resolve.
    shared: usize,
}

/// An authoritative answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Authoritative {
    /// `NoError` or `NXDomain`.
    pub(crate) rcode: ResponseCode,
    pub(crate) answers: Vec<Record>,
    /// Zone SOA for the authority section of negative answers.
    pub(crate) soa: Option<Record>,
}

impl MeshZones {
    /// Records for `netmap`. The netmap must have been verified
    /// ([`Netmap::verify`] / [`Netmap::apply`]): names come from its signed
    /// device records. `own_name` is the node's own device name, served like
    /// a peer's. Devices of organizations without a domain in `domains` get
    /// no name; devices without an alias in `aliases` get no A record. When
    /// two devices of one organization share a name, neither resolves.
    #[must_use]
    pub fn build(
        netmap: &Netmap,
        own_name: Option<&DeviceName>,
        domains: &MeshDomains,
        aliases: &AliasTable,
    ) -> Self {
        let mut zones = MeshZones {
            domains: domains.domains.clone(),
            ..Self::default()
        };
        zones.set_version(netmap.version);
        for (&org, domain) in &domains.domains {
            let Ok(apex) = Name::from_ascii(format!("{domain}.")) else {
                tracing::warn!(%org, "organization domain is not a DNS name; skipped");
                continue;
            };
            zones.zones.push(Zone {
                org,
                apex: LowerName::from(&apex),
                name: apex,
            });
            zones.reverse_v6.push(ReverseV6 {
                prefix: prefix_octets(org),
                apex: reverse_v6_apex(org),
            });
        }

        let devices = own_name.map(|name| (netmap.node, name)).into_iter().chain(
            netmap
                .peers
                .iter()
                .map(|(&id, peer)| (id, &peer.record.unverified().name)),
        );
        zones.hosts.reserve(netmap.peers.len() + 1);
        for (device, name) in devices {
            zones.upsert(device, name, aliases.get(device));
        }
        if zones.shared > 0 {
            tracing::warn!(
                count = zones.shared,
                "device names shared by several devices are not resolved"
            );
        }
        zones
    }

    /// Moves the records by one netmap delta: hosts of removed peers go,
    /// upserted peers are (re)named from `netmap` (the netmap after the
    /// delta), and devices whose alias changed get their A record updated.
    /// Costs O(changes); leaves the records exactly as [`MeshZones::build`]
    /// on the new netmap would, as long as `aliases` is the table moved by
    /// the same delta and `alias_changes` what moving it reported.
    pub fn apply(
        &mut self,
        netmap: &Netmap,
        changes: &PeerChanges,
        aliases: &AliasTable,
        alias_changes: &AliasChanges,
    ) {
        self.set_version(netmap.version);
        for &device in &changes.removed {
            self.remove(device);
        }
        for device in &changes.upserted {
            if let Some(peer) = netmap.peers.get(device) {
                self.upsert(
                    *device,
                    &peer.record.unverified().name,
                    aliases.get(*device),
                );
            }
        }
        let realiased = alias_changes
            .assigned
            .iter()
            .chain(&alias_changes.released)
            .map(|(device, _)| *device);
        for device in realiased {
            self.set_alias(device, aliases.get(device));
        }
    }

    /// Sets the SOA serial from the netmap version.
    pub fn set_version(&mut self, version: NetmapVersion) {
        // The SOA serial is 32 bits; netmap versions only need to differ
        // between consecutive builds, which truncation keeps.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "serial arithmetic only compares nearby versions"
        )]
        let serial = version.0 as u32;
        self.serial = serial;
    }

    /// Names `device` (a peer, an on-demand peer or the node) `name` under
    /// its organization's domain, with `alias` as its A record. Replaces
    /// what the device had. Devices of organizations without a domain get
    /// no name. The record must have been verified.
    pub fn upsert(&mut self, device: DeviceId, name: &DeviceName, alias: Option<Ipv4Addr>) {
        let Some(domain) = self.domains.get(&device.org()) else {
            return;
        };
        let Ok(fqdn) = Name::from_ascii(format!("{name}.{domain}.")) else {
            tracing::debug!(%device, "device name too long under its domain; skipped");
            self.remove(device);
            return;
        };
        if let Some(&slot) = self.by_device.get(&device)
            && let Some(Some(host)) = self.hosts.get(slot as usize)
            && host.name == fqdn
        {
            self.set_alias(device, alias);
            return;
        }
        self.remove(device);
        let host = Host {
            device,
            name: fqdn,
            v6: OrgPrefix::device_address(device),
            v4: alias,
        };
        let key = LowerName::from(&host.name);
        let slot = self.store(host);
        self.by_device.insert(device, slot);
        match self.by_name.get_mut(&key) {
            None => {
                self.by_name.insert(key, Holders::One(slot));
                self.index(slot);
            }
            Some(Holders::One(other)) => {
                let other = *other;
                self.unindex(other);
                self.by_name.insert(key, Holders::Shared(vec![other, slot]));
                self.shared += 1;
            }
            Some(Holders::Shared(slots)) => slots.push(slot),
        }
    }

    /// Removes the name of `device`, if it has one. A name that two devices
    /// shared resolves again once one of them is gone.
    pub fn remove(&mut self, device: DeviceId) {
        let Some(slot) = self.by_device.remove(&device) else {
            return;
        };
        let Some(host) = self.hosts.get_mut(slot as usize).and_then(Option::take) else {
            return;
        };
        self.free.push(slot);
        let key = LowerName::from(&host.name);
        match self.by_name.get_mut(&key) {
            Some(Holders::One(_)) => {
                self.by_name.remove(&key);
                self.unindex_host(&host, slot);
            }
            Some(Holders::Shared(slots)) => {
                slots.retain(|&other| other != slot);
                if let [last] = slots.as_slice() {
                    let last = *last;
                    self.by_name.insert(key, Holders::One(last));
                    self.shared -= 1;
                    self.index(last);
                }
            }
            None => {}
        }
    }

    /// Replaces the A record of `device`.
    pub fn set_alias(&mut self, device: DeviceId, alias: Option<Ipv4Addr>) {
        let Some(&slot) = self.by_device.get(&device) else {
            return;
        };
        let unique = self.is_unique(slot);
        let Some(Some(host)) = self.hosts.get_mut(slot as usize) else {
            return;
        };
        if host.v4 == alias {
            return;
        }
        let old = std::mem::replace(&mut host.v4, alias);
        if unique {
            if let Some(old) = old
                && self.by_v4.get(&u32::from(old)) == Some(&slot)
            {
                self.by_v4.remove(&u32::from(old));
            }
            if let Some(new) = alias {
                self.by_v4.insert(u32::from(new), slot);
            }
        }
    }

    /// Number of names served.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_name.len() - self.shared
    }

    /// Whether no name is served.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn store(&mut self, host: Host) -> u32 {
        if let Some(slot) = self.free.pop()
            && let Some(free) = self.hosts.get_mut(slot as usize)
        {
            *free = Some(host);
            return slot;
        }
        let slot =
            u32::try_from(self.hosts.len()).expect("invariant: fewer than 2^32 named devices");
        self.hosts.push(Some(host));
        slot
    }

    fn host(&self, slot: u32) -> Option<&Host> {
        self.hosts.get(slot as usize).and_then(Option::as_ref)
    }

    fn is_unique(&self, slot: u32) -> bool {
        self.host(slot).is_some_and(|host| {
            matches!(
                self.by_name.get(&LowerName::from(&host.name)),
                Some(Holders::One(one)) if *one == slot
            )
        })
    }

    /// Adds the reverse entries of a host whose name became unique.
    fn index(&mut self, slot: u32) {
        let Some(host) = self.host(slot) else {
            return;
        };
        let (v6, v4) = (u128::from(host.v6), host.v4);
        self.by_v6.insert(v6, slot);
        if let Some(v4) = v4 {
            self.by_v4.insert(u32::from(v4), slot);
        }
    }

    /// Removes the reverse entries of a host whose name is no longer
    /// unique.
    fn unindex(&mut self, slot: u32) {
        if let Some(host) = self.host(slot).cloned() {
            self.unindex_host(&host, slot);
        }
    }

    fn unindex_host(&mut self, host: &Host, slot: u32) {
        let v6 = u128::from(host.v6);
        if self.by_v6.get(&v6) == Some(&slot) {
            self.by_v6.remove(&v6);
        }
        if let Some(v4) = host.v4.map(u32::from)
            && self.by_v4.get(&v4) == Some(&slot)
        {
            self.by_v4.remove(&v4);
        }
    }

    /// The device `name` would name if this node knew it: `name` is one
    /// label below an organization's domain, no host holds it, and the
    /// label is a valid device name. A node that looks peers up on demand
    /// asks for it before answering NXDOMAIN.
    pub(crate) fn unknown_host(&self, name: &Name) -> Option<(OrgId, DeviceName)> {
        let lower = LowerName::from(name);
        let zone = self
            .zones
            .iter()
            .filter(|zone| zone.apex.zone_of(&lower))
            .max_by_key(|zone| zone.apex.num_labels())?;
        if lower.num_labels() != zone.apex.num_labels() + 1 || self.by_name.contains_key(&lower) {
            return None;
        }
        let label = name.iter().next()?;
        let label = std::str::from_utf8(label).ok()?.to_ascii_lowercase();
        let device = DeviceName::try_from(label).ok()?;
        Some((zone.org, device))
    }

    /// Answer for `name`/`qtype`, or `None` when the name is outside every
    /// mesh zone and must be resolved elsewhere.
    pub(crate) fn lookup(&self, name: &Name, qtype: RecordType, ttl: u32) -> Option<Authoritative> {
        let lower = LowerName::from(name);
        if let Some(zone) = self
            .zones
            .iter()
            .filter(|zone| zone.apex.zone_of(&lower))
            .max_by_key(|zone| zone.apex.num_labels())
        {
            return Some(self.forward(zone, name, &lower, qtype, ttl));
        }
        let labels: Vec<Vec<u8>> = name.iter().map(<[u8]>::to_ascii_lowercase).collect();
        self.reverse_v4(name, &labels, qtype, ttl)
            .or_else(|| self.reverse_v6(name, &labels, qtype, ttl))
    }

    fn forward(
        &self,
        zone: &Zone,
        name: &Name,
        lower: &LowerName,
        qtype: RecordType,
        ttl: u32,
    ) -> Authoritative {
        let soa_record = self.soa_record(&zone.name, ttl);
        if *lower == zone.apex {
            let answers = if matches!(qtype, RecordType::SOA | RecordType::ANY) {
                vec![soa_record.clone()]
            } else {
                Vec::new()
            };
            return Authoritative::exists(answers, soa_record);
        }
        let unique = match self.by_name.get(lower) {
            Some(Holders::One(slot)) => self.host(*slot),
            Some(Holders::Shared(_)) | None => None,
        };
        let Some(host) = unique else {
            return Authoritative::nx(soa_record);
        };
        let mut answers = Vec::new();
        if matches!(qtype, RecordType::AAAA | RecordType::ANY) {
            answers.push(Record::from_rdata(
                name.clone(),
                ttl,
                RData::AAAA(AAAA(host.v6)),
            ));
        }
        if matches!(qtype, RecordType::A | RecordType::ANY)
            && let Some(v4) = host.v4
        {
            answers.push(Record::from_rdata(name.clone(), ttl, RData::A(A(v4))));
        }
        Authoritative::exists(answers, soa_record)
    }

    /// `d.c.b.100.in-addr.arpa` for the alias range `100.64.0.0/10`, served
    /// as the 64 zones `64.100.in-addr.arpa` to `127.100.in-addr.arpa`.
    fn reverse_v4(
        &self,
        name: &Name,
        labels: &[Vec<u8>],
        qtype: RecordType,
        ttl: u32,
    ) -> Option<Authoritative> {
        let [rest @ .., b, hundred, in_addr, arpa] = labels else {
            return None;
        };
        if arpa != b"arpa" || in_addr != b"in-addr" || hundred != b"100" {
            return None;
        }
        let second = decimal_octet(b).filter(|b| (64..=127).contains(b))?;
        let apex = Name::from_ascii(format!("{second}.100.in-addr.arpa.")).ok()?;
        let soa_record = self.soa_record(&apex, ttl);

        let octets: Option<Vec<u8>> = rest.iter().rev().map(|l| decimal_octet(l)).collect();
        let Some(octets) = octets else {
            return Some(Authoritative::nx(soa_record));
        };
        let base = u32::from_be_bytes([100, second, 0, 0]);
        let answer = match octets.as_slice() {
            [] => Authoritative::exists(Vec::new(), soa_record),
            [c] => {
                let low = base | (u32::from(*c) << 8);
                if self.by_v4.range(low..=low | 0xff).next().is_some() {
                    Authoritative::exists(Vec::new(), soa_record)
                } else {
                    Authoritative::nx(soa_record)
                }
            }
            [c, d] => {
                let addr = base | (u32::from(*c) << 8) | u32::from(*d);
                self.ptr(self.by_v4.get(&addr), name, qtype, ttl, soa_record)
            }
            _ => Authoritative::nx(soa_record),
        };
        Some(answer)
    }

    /// Nibble names under `ip6.arpa` for the `/48` of each mesh organization.
    fn reverse_v6(
        &self,
        name: &Name,
        labels: &[Vec<u8>],
        qtype: RecordType,
        ttl: u32,
    ) -> Option<Authoritative> {
        let [nibble_labels @ .., ip6, arpa] = labels else {
            return None;
        };
        if arpa != b"arpa" || ip6 != b"ip6" || nibble_labels.len() < PREFIX_NIBBLES {
            return None;
        }
        // Most significant nibble last in the name.
        let nibbles: Vec<Option<u8>> = nibble_labels.iter().rev().map(|l| hex_nibble(l)).collect();
        let (prefix_nibbles, host_nibbles) = nibbles.split_at(PREFIX_NIBBLES);
        let prefix_nibbles: Option<Vec<u8>> = prefix_nibbles.iter().copied().collect();
        let prefix = nibbles_to_octets(&prefix_nibbles?);
        let zone = self
            .reverse_v6
            .iter()
            .find(|zone| zone.prefix.as_slice() == prefix.as_slice())?;
        let soa_record = self.soa_record(&zone.apex, ttl);

        let host_nibbles: Option<Vec<u8>> = host_nibbles.iter().copied().collect();
        let Some(host_nibbles) = host_nibbles else {
            return Some(Authoritative::nx(soa_record));
        };
        if host_nibbles.len() > ADDRESS_NIBBLES - PREFIX_NIBBLES {
            return Some(Authoritative::nx(soa_record));
        }
        let all: Vec<u8> = prefix_nibbles_from(prefix)
            .into_iter()
            .chain(host_nibbles.iter().copied())
            .collect();
        let known = all.len();
        let value = all
            .iter()
            .chain(std::iter::repeat(&0))
            .take(ADDRESS_NIBBLES)
            .fold(0u128, |acc, &n| (acc << 4) | u128::from(n));
        let answer = if known == ADDRESS_NIBBLES {
            self.ptr(self.by_v6.get(&value), name, qtype, ttl, soa_record)
        } else {
            let span = (1u128 << (4 * (ADDRESS_NIBBLES - known))) - 1;
            if self.by_v6.range(value..=value | span).next().is_some() {
                Authoritative::exists(Vec::new(), soa_record)
            } else {
                Authoritative::nx(soa_record)
            }
        };
        Some(answer)
    }

    /// Synthesized SOA of a mesh zone. Only its `minimum` matters to
    /// clients: it bounds how long they cache negative answers (RFC 2308).
    fn soa_record(&self, apex: &Name, ttl: u32) -> Record {
        let rname = Name::from_ascii("hostmaster")
            .ok()
            .and_then(|label| label.append_domain(apex).ok())
            .unwrap_or_else(|| apex.clone());
        let soa = SOA::new(apex.clone(), rname, self.serial, 3600, 600, 86_400, ttl);
        Record::from_rdata(apex.clone(), ttl, RData::SOA(soa))
    }

    fn ptr(
        &self,
        host: Option<&u32>,
        name: &Name,
        qtype: RecordType,
        ttl: u32,
        soa_record: Record,
    ) -> Authoritative {
        let Some(host) = host.and_then(|&slot| self.host(slot)) else {
            return Authoritative::nx(soa_record);
        };
        let answers = if matches!(qtype, RecordType::PTR | RecordType::ANY) {
            vec![Record::from_rdata(
                name.clone(),
                ttl,
                RData::PTR(PTR(host.name.clone())),
            )]
        } else {
            Vec::new()
        };
        Authoritative::exists(answers, soa_record)
    }
}

impl Authoritative {
    fn exists(answers: Vec<Record>, soa: Record) -> Self {
        let soa = answers.is_empty().then_some(soa);
        Self {
            rcode: ResponseCode::NoError,
            answers,
            soa,
        }
    }

    fn nx(soa: Record) -> Self {
        Self {
            rcode: ResponseCode::NXDomain,
            answers: Vec::new(),
            soa: Some(soa),
        }
    }
}

const PREFIX_NIBBLES: usize = 12;
const ADDRESS_NIBBLES: usize = 32;

fn prefix_octets(org: OrgId) -> [u8; 6] {
    let octets = OrgPrefix::from(org).network().octets();
    let mut prefix = [0u8; 6];
    prefix.copy_from_slice(&octets[..6]);
    prefix
}

fn prefix_nibbles_from(prefix: [u8; 6]) -> Vec<u8> {
    prefix.iter().flat_map(|b| [b >> 4, b & 0x0f]).collect()
}

fn nibbles_to_octets(nibbles: &[u8]) -> [u8; 6] {
    let mut octets = [0u8; 6];
    for (octet, [high, low]) in octets.iter_mut().zip(nibbles.as_chunks::<2>().0) {
        *octet = (high << 4) | low;
    }
    octets
}

fn reverse_v6_apex(org: OrgId) -> Name {
    let labels: Vec<String> = prefix_nibbles_from(prefix_octets(org))
        .iter()
        .rev()
        .map(|n| format!("{n:x}"))
        .collect();
    Name::from_ascii(format!("{}.ip6.arpa.", labels.join(".")))
        .expect("invariant: 12 hex nibble labels under ip6.arpa form a valid name")
}

/// Canonical decimal octet label (`0`..`255`, no leading zeros).
fn decimal_octet(label: &[u8]) -> Option<u8> {
    if label.is_empty() || label.len() > 3 || (label.len() > 1 && label.first() == Some(&b'0')) {
        return None;
    }
    std::str::from_utf8(label).ok()?.parse().ok()
}

/// Single lowercase hex digit label.
fn hex_nibble(label: &[u8]) -> Option<u8> {
    match label {
        [c] => char::from(*c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Instant;

    use acequia_core::{
        DeviceId, DevicePublicKey, DeviceRecord, LocalId, NetmapVersion, NodeDns, OrgSigningKey,
        Peer,
    };

    use super::*;

    struct Fixture {
        netmap: Netmap,
        domains: MeshDomains,
        aliases: AliasTable,
    }

    fn peer(key: &OrgSigningKey, n: u8, name: &str) -> Peer {
        let record = DeviceRecord {
            id: DeviceId::new(key.public_key().org_id(), LocalId::from([n; 16])),
            name: DeviceName::try_from(name).unwrap(),
            public_key: DevicePublicKey::from([n; 32]),
        };
        Peer {
            record: record.sign(key).unwrap(),
            owner: None,
            groups: BTreeSet::new(),
            endpoints: Vec::new(),
        }
    }

    fn fixture() -> Fixture {
        let key = OrgSigningKey::from_secret(&[1; 32]);
        let org = key.public_key().org_id();
        let peers = [peer(&key, 2, "laptop"), peer(&key, 3, "server")];
        let netmap = Netmap {
            node: DeviceId::new(org, LocalId::from([1; 16])),
            version: NetmapVersion(7),
            peers: peers
                .into_iter()
                .map(|p| (p.record.id(), p))
                .collect::<BTreeMap<_, _>>(),
            rules: BTreeSet::new(),
            dns: NodeDns::default(),
            outbound: acequia_core::OutboundMode::Ahead,
            access: acequia_core::NodeAccess::default(),
            names: acequia_core::DirectoryNames::default(),
        };
        let mut aliases = AliasTable::default();
        aliases.sync_netmap(&netmap, Instant::now());
        Fixture {
            domains: MeshDomains::new(org, OrgDomain::try_from("acme.example").unwrap()),
            netmap,
            aliases,
        }
    }

    fn zones(f: &Fixture) -> MeshZones {
        let own = DeviceName::try_from("me").unwrap();
        MeshZones::build(&f.netmap, Some(&own), &f.domains, &f.aliases)
    }

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn device(f: &Fixture, n: u8) -> DeviceId {
        DeviceId::new(f.netmap.node.org(), LocalId::from([n; 16]))
    }

    #[test]
    fn forward_names_resolve() {
        let f = fixture();
        let z = zones(&f);
        assert_eq!(z.len(), 3);

        let aaaa = z
            .lookup(&name("Laptop.ACME.example."), RecordType::AAAA, 60)
            .unwrap();
        assert_eq!(aaaa.rcode, ResponseCode::NoError);
        assert_eq!(
            aaaa.answers[0].data,
            RData::AAAA(AAAA(OrgPrefix::device_address(device(&f, 2))))
        );
        assert_eq!(aaaa.answers[0].name, name("Laptop.ACME.example."));
        assert!(aaaa.soa.is_none());

        let a = z
            .lookup(&name("me.acme.example."), RecordType::A, 60)
            .unwrap();
        assert_eq!(
            a.answers[0].data,
            RData::A(A(f.aliases.get(f.netmap.node).unwrap()))
        );

        let any = z
            .lookup(&name("server.acme.example."), RecordType::ANY, 60)
            .unwrap();
        assert_eq!(any.answers.len(), 2);
    }

    #[test]
    fn nodata_and_nxdomain() {
        let z = zones(&fixture());
        let mx = z
            .lookup(&name("laptop.acme.example."), RecordType::MX, 60)
            .unwrap();
        assert_eq!(mx.rcode, ResponseCode::NoError);
        assert_eq!(mx.answers, Vec::<Record>::new());
        assert!(mx.soa.is_some());

        let missing = z
            .lookup(&name("ghost.acme.example."), RecordType::A, 60)
            .unwrap();
        assert_eq!(missing.rcode, ResponseCode::NXDomain);
        assert_eq!(missing.soa.unwrap().name, name("acme.example."));

        let deeper = z
            .lookup(&name("x.laptop.acme.example."), RecordType::A, 60)
            .unwrap();
        assert_eq!(deeper.rcode, ResponseCode::NXDomain);

        let apex = z
            .lookup(&name("acme.example."), RecordType::SOA, 60)
            .unwrap();
        assert_eq!(apex.answers.len(), 1);
        let apex_a = z.lookup(&name("acme.example."), RecordType::A, 60).unwrap();
        assert_eq!(apex_a.rcode, ResponseCode::NoError);
        assert_eq!(apex_a.answers, Vec::<Record>::new());

        assert!(z.lookup(&name("example.com."), RecordType::A, 60).is_none());
        assert!(z.lookup(&name("example."), RecordType::A, 60).is_none());
    }

    #[test]
    fn devices_outside_the_netmap_do_not_resolve() {
        let mut f = fixture();
        let removed = device(&f, 3);
        f.netmap.peers.remove(&removed);
        let z = zones(&f);
        let gone = z
            .lookup(&name("server.acme.example."), RecordType::AAAA, 60)
            .unwrap();
        assert_eq!(gone.rcode, ResponseCode::NXDomain);
    }

    /// Everything the records answer, in a comparable form.
    #[expect(
        clippy::type_complexity,
        reason = "a throwaway canonical form for comparisons"
    )]
    fn canonical(
        zones: &MeshZones,
    ) -> (
        u32,
        BTreeMap<String, (Ipv6Addr, Option<Ipv4Addr>)>,
        BTreeMap<u128, String>,
        BTreeMap<u32, String>,
        usize,
    ) {
        let name_of = |slot: &u32| zones.host(*slot).unwrap().name.to_ascii();
        let names = zones
            .by_name
            .iter()
            .filter_map(|(key, holders)| match holders {
                Holders::One(slot) => {
                    let host = zones.host(*slot).unwrap();
                    Some((key.to_string(), (host.v6, host.v4)))
                }
                Holders::Shared(_) => None,
            })
            .collect();
        (
            zones.serial,
            names,
            zones.by_v6.iter().map(|(&k, v)| (k, name_of(v))).collect(),
            zones.by_v4.iter().map(|(&k, v)| (k, name_of(v))).collect(),
            zones.len(),
        )
    }

    proptest::proptest! {
        /// Moving the records by deltas (peers coming, going, renamed,
        /// names shared and unshared, aliases moving) answers exactly what
        /// rebuilding them from each netmap answers.
        #[test]
        fn applied_deltas_match_rebuilds(
            steps in proptest::collection::vec(
                proptest::collection::btree_map(2u8..30, 0u8..6, 0..16),
                1..10,
            ),
        ) {
            let key = OrgSigningKey::from_secret(&[1; 32]);
            let org = key.public_key().org_id();
            let domains = MeshDomains::new(org, OrgDomain::try_from("acme.example").unwrap());
            let own = DeviceName::try_from("me").unwrap();
            let start = Instant::now();
            let mut netmap = Netmap::empty(DeviceId::new(org, LocalId::from([1; 16])));
            let mut aliases = AliasTable::new(std::time::Duration::from_secs(1));
            aliases.sync_netmap(&netmap, start);
            let mut zones = MeshZones::build(&netmap, Some(&own), &domains, &aliases);
            for (step, peers) in (1u64..).zip(steps) {
                let mut next = netmap.clone();
                next.version = NetmapVersion(step);
                next.peers = peers
                    .iter()
                    .map(|(&n, &label)| {
                        let peer = peer(&key, n, &format!("host{label}"));
                        (peer.record.id(), peer)
                    })
                    .collect();
                let delta = netmap.diff(&next);
                let changes = delta.peer_changes();
                let now = start + std::time::Duration::from_secs(step * 2);
                let alias_changes = aliases.apply_changes(&changes, now);
                netmap = next;
                zones.apply(&netmap, &changes, &aliases, &alias_changes);
                let rebuilt = MeshZones::build(&netmap, Some(&own), &domains, &aliases);
                proptest::prop_assert_eq!(canonical(&zones), canonical(&rebuilt));
            }
        }
    }

    #[test]
    fn duplicate_names_do_not_resolve() {
        let mut f = fixture();
        let key = OrgSigningKey::from_secret(&[1; 32]);
        let twin = peer(&key, 4, "laptop");
        f.netmap.peers.insert(twin.record.id(), twin);
        let z = zones(&f);
        let a = z
            .lookup(&name("laptop.acme.example."), RecordType::AAAA, 60)
            .unwrap();
        assert_eq!(a.rcode, ResponseCode::NXDomain);
        assert_eq!(z.len(), 2);
    }

    #[test]
    fn ptr_for_both_families() {
        let f = fixture();
        let z = zones(&f);
        let target = name("laptop.acme.example.");

        let v4 = f.aliases.get(device(&f, 2)).unwrap().octets();
        let v4_name = format!("{}.{}.{}.{}.in-addr.arpa.", v4[3], v4[2], v4[1], v4[0]);
        let ptr = z.lookup(&name(&v4_name), RecordType::PTR, 60).unwrap();
        assert_eq!(ptr.answers[0].data, RData::PTR(PTR(target.clone())));

        let v6 = OrgPrefix::device_address(device(&f, 2));
        let nibbles: Vec<String> = v6
            .octets()
            .iter()
            .flat_map(|b| [b >> 4, b & 0xf])
            .rev()
            .map(|n| format!("{n:x}"))
            .collect();
        let v6_name = format!("{}.ip6.arpa.", nibbles.join("."));
        let ptr = z.lookup(&name(&v6_name), RecordType::PTR, 60).unwrap();
        assert_eq!(ptr.answers[0].data, RData::PTR(PTR(target)));

        // An address of the prefix nobody has.
        let mut other = nibbles.clone();
        other[0] = if other[0] == "0" {
            "1".into()
        } else {
            "0".into()
        };
        let nx = z
            .lookup(
                &name(&format!("{}.ip6.arpa.", other.join("."))),
                RecordType::PTR,
                60,
            )
            .unwrap();
        assert_eq!(nx.rcode, ResponseCode::NXDomain);

        // Empty non-terminal: a partial nibble path to an existing address.
        let ent = format!("{}.ip6.arpa.", nibbles[4..].join("."));
        let ent = z.lookup(&name(&ent), RecordType::PTR, 60).unwrap();
        assert_eq!(ent.rcode, ResponseCode::NoError);
        assert_eq!(ent.answers, Vec::<Record>::new());

        // Outside the mesh prefixes: not ours.
        assert!(
            z.lookup(&name("1.0.0.127.in-addr.arpa."), RecordType::PTR, 60)
                .is_none()
        );
        assert!(
            z.lookup(&name("1.0.0.100.in-addr.arpa."), RecordType::PTR, 60)
                .is_none()
        );
        assert!(
            z.lookup(&name("8.b.d.0.1.0.0.2.ip6.arpa."), RecordType::PTR, 60)
                .is_none()
        );
    }

    #[test]
    fn reverse_v4_ent_and_nxdomain() {
        let f = fixture();
        let z = zones(&f);
        let v4 = f.aliases.get(device(&f, 2)).unwrap().octets();
        let ent = z
            .lookup(
                &name(&format!("{}.{}.100.in-addr.arpa.", v4[2], v4[1])),
                RecordType::PTR,
                60,
            )
            .unwrap();
        assert_eq!(ent.rcode, ResponseCode::NoError);
        let apex = z
            .lookup(
                &name(&format!("{}.100.in-addr.arpa.", v4[1])),
                RecordType::PTR,
                60,
            )
            .unwrap();
        assert_eq!(apex.rcode, ResponseCode::NoError);
        let bad = z
            .lookup(
                &name(&format!("x.{}.{}.100.in-addr.arpa.", v4[2], v4[1])),
                RecordType::PTR,
                60,
            )
            .unwrap();
        assert_eq!(bad.rcode, ResponseCode::NXDomain);
        let padded = z
            .lookup(
                &name(&format!("0{}.{}.100.in-addr.arpa.", v4[2], v4[1])),
                RecordType::PTR,
                60,
            )
            .unwrap();
        assert_eq!(padded.rcode, ResponseCode::NXDomain);
    }

    #[test]
    fn foreign_org_names_use_their_domain() {
        let mut f = fixture();
        let foreign = OrgSigningKey::from_secret(&[2; 32]);
        let build = peer(&foreign, 9, "build1");
        f.netmap.peers.insert(build.record.id(), build.clone());
        f.aliases.sync_netmap(&f.netmap, Instant::now());

        // Without a domain for the foreign org the device has no name.
        let z = zones(&f);
        assert!(
            z.lookup(&name("build1.client.example."), RecordType::AAAA, 60)
                .is_none()
        );

        f.domains
            .insert(
                foreign.public_key().org_id(),
                OrgDomain::try_from("client.example").unwrap(),
            )
            .unwrap();
        let z = zones(&f);
        let aaaa = z
            .lookup(&name("build1.client.example."), RecordType::AAAA, 60)
            .unwrap();
        assert_eq!(
            aaaa.answers[0].data,
            RData::AAAA(AAAA(OrgPrefix::device_address(build.record.id())))
        );
        // Not visible under the local domain.
        let local = z
            .lookup(&name("build1.acme.example."), RecordType::AAAA, 60)
            .unwrap();
        assert_eq!(local.rcode, ResponseCode::NXDomain);
    }

    #[test]
    fn overlapping_domains_are_rejected() {
        let mut f = fixture();
        let other = OrgId::from([5; 32]);
        for bad in ["acme.example", "eu.acme.example", "example"] {
            assert!(matches!(
                f.domains.insert(other, OrgDomain::try_from(bad).unwrap()),
                Err(DomainConflict::Overlap { .. })
            ));
        }
        assert!(
            f.domains
                .insert(other, OrgDomain::try_from("notacme.example").unwrap())
                .is_ok()
        );
        assert!(f.domains.remove(other).is_some());
    }

    #[test]
    fn zones_list_forward_and_reverse_apexes() {
        let f = fixture();
        let zones = f.domains.zones();
        assert_eq!(zones.len(), 2 + 64);
        assert_eq!(zones[0], "acme.example");
        assert!(zones[1].ends_with(".ip6.arpa") && !zones[1].ends_with('.'));
        // 12 nibble labels of the /48 plus "ip6" and "arpa".
        assert_eq!(zones[1].split('.').count(), 14);
        assert!(zones.contains(&"64.100.in-addr.arpa".to_owned()));
        assert!(zones.contains(&"127.100.in-addr.arpa".to_owned()));
        assert!(!zones.contains(&"128.100.in-addr.arpa".to_owned()));
    }
}
