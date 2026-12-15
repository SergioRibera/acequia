//! A company-shaped organization for measurements, the shape the per-peer
//! costs in the decision log were measured with: names of 10 to 20
//! characters, an owner per device, 0 to 10 groups per device (5 on
//! average) out of 64, and rules: one for the organization, 16 for groups,
//! 4 for users and one per 100 peers for a device.

use std::collections::BTreeSet;

use acequia_core::{
    DeviceId, DeviceName, DevicePublicKey, DeviceRecord, GroupId, InboundRule, LocalId, Netmap,
    OrgPublicKey, OrgSigningKey, Peer, PortRange, Protocol, Subject, UserId,
};

const GROUPS: u8 = 64;
const MAX_GROUPS_PER_DEVICE: u64 = 10;
const USERS: u32 = 1_000;
const PEERS_PER_DEVICE_RULE: u32 = 100;

/// One organization and the generator of its devices.
#[derive(Debug)]
pub struct Company {
    key: OrgSigningKey,
    groups: Vec<GroupId>,
}

impl Default for Company {
    fn default() -> Self {
        let key = OrgSigningKey::from_secret(&[7; 32]);
        let org = key.public_key().org_id();
        let groups = (0..GROUPS)
            .map(|serial| GroupId::new(org, LocalId::from([serial; 16])))
            .collect();
        Self { key, groups }
    }
}

impl Company {
    /// The organization's public key.
    pub fn org_key(&self) -> OrgPublicKey {
        self.key.public_key()
    }

    /// Device `serial`.
    pub fn device(&self, serial: u32) -> DeviceId {
        let mut local = [0; 16];
        local[0] = 3;
        local[1..5].copy_from_slice(&serial.to_be_bytes());
        DeviceId::new(self.key.public_key().org_id(), LocalId::from(local))
    }

    fn user(&self, serial: u32) -> UserId {
        let mut local = [0; 16];
        local[0] = 2;
        local[1..5].copy_from_slice(&serial.to_be_bytes());
        UserId::new(self.key.public_key().org_id(), LocalId::from(local))
    }

    /// Device `serial` as a peer, its shape drawn from a generator seeded
    /// by it.
    pub fn peer(&self, serial: u32) -> Peer {
        let mut rng = Rng(u64::from(serial).wrapping_mul(0x2545_F491_4F6C_DD1D));
        let record = DeviceRecord {
            id: self.device(serial),
            name: name(serial, &mut rng),
            public_key: DevicePublicKey::from(rng.bytes::<32>()),
        };
        let mut groups = BTreeSet::new();
        let count = rng.upto(MAX_GROUPS_PER_DEVICE);
        while (groups.len() as u64) < count {
            let index = usize::try_from(rng.next() % u64::from(GROUPS)).unwrap();
            groups.insert(self.groups[index]);
        }
        let owner = self.user(u32::try_from(rng.next() % u64::from(USERS)).unwrap());
        Peer {
            record: record.sign(&self.key).unwrap(),
            owner: Some(owner),
            groups,
            endpoints: Vec::new(),
        }
    }

    /// The netmap of device 0 holding devices `1..=peers`.
    pub fn netmap(&self, peers: u32) -> Netmap {
        let mut netmap = Netmap::empty(self.device(0));
        for serial in 1..=peers {
            netmap.peers.insert(self.device(serial), self.peer(serial));
        }
        netmap.rules = self.rules(peers);
        netmap
    }

    fn rules(&self, peers: u32) -> BTreeSet<InboundRule> {
        let tcp = |port| (Protocol::Tcp, PortRange::single(port));
        let mut rules = BTreeSet::from([InboundRule {
            from: Subject::Org(self.key.public_key().org_id()),
            protocol: Protocol::Icmp,
            ports: PortRange::ALL,
        }]);
        for (serial, &group) in (0u16..16).zip(&self.groups) {
            let (protocol, ports) = tcp(8000 + serial);
            rules.insert(InboundRule {
                from: Subject::Group(group),
                protocol,
                ports,
            });
        }
        for serial in 0..4 {
            rules.insert(InboundRule {
                from: Subject::User(self.user(serial)),
                protocol: Protocol::Any,
                ports: PortRange::ALL,
            });
        }
        for serial in (1..=peers).step_by(usize::try_from(PEERS_PER_DEVICE_RULE).unwrap()) {
            let (protocol, ports) = tcp(22);
            rules.insert(InboundRule {
                from: Subject::Device(self.device(serial)),
                protocol,
                ports,
            });
        }
        rules
    }
}

/// splitmix64: deterministic shapes without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn upto(&mut self, max: u64) -> u64 {
        self.next() % (max + 1)
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        for chunk in out.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        out
    }
}

/// `<kind>-<serial base 36>-<random>`, 10 to 20 characters, unique.
fn name(serial: u32, rng: &mut Rng) -> DeviceName {
    const KINDS: [&str; 6] = ["lap", "pc", "srv", "ph", "tab", "ci"];
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let kind = KINDS[usize::try_from(rng.next() % 6).unwrap()];
    let mut text = format!("{kind}-{}-", base36(serial));
    let length = 10 + usize::try_from(rng.upto(10)).unwrap();
    let fill = length.saturating_sub(text.len()).max(1);
    for _ in 0..fill {
        let index = usize::try_from(rng.next() % 36).unwrap();
        text.push(char::from(ALPHABET[index]));
    }
    DeviceName::try_from(text).unwrap()
}

fn base36(mut value: u32) -> String {
    let mut digits = Vec::new();
    loop {
        digits.push(char::from_digit(value % 36, 36).unwrap());
        value /= 36;
        if value == 0 {
            break;
        }
    }
    digits.iter().rev().collect()
}
