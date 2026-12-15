//! Netmaps and packets for unit tests.

pub(crate) mod packets;

use std::collections::BTreeSet;

use acequia_core::{
    DeviceId, DeviceName, DevicePublicKey, DeviceRecord, GroupId, LocalId, Netmap, OrgId,
    OrgSigningKey, Peer, UserId,
};

/// One organization with signed device records.
pub(crate) struct NetmapFixture {
    key: OrgSigningKey,
}

impl Default for NetmapFixture {
    fn default() -> Self {
        Self {
            key: OrgSigningKey::from_secret(&[7; 32]),
        }
    }
}

impl NetmapFixture {
    pub(crate) fn org(&self) -> OrgId {
        self.key.public_key().org_id()
    }

    pub(crate) fn device(&self, n: u8) -> DeviceId {
        DeviceId::new(self.org(), LocalId::from([n; 16]))
    }

    pub(crate) fn user(&self, n: u8) -> UserId {
        UserId::new(self.org(), LocalId::from([n; 16]))
    }

    pub(crate) fn group(&self, n: u8) -> GroupId {
        GroupId::new(self.org(), LocalId::from([n; 16]))
    }

    pub(crate) fn peer(&self, n: u8, owner: Option<UserId>, groups: BTreeSet<GroupId>) -> Peer {
        let record = DeviceRecord {
            id: self.device(n),
            name: DeviceName::try_from(format!("dev{n}")).expect("valid test name"),
            public_key: DevicePublicKey::from([n; 32]),
        };
        Peer {
            record: record.sign(&self.key).expect("test record signs"),
            owner,
            groups,
            endpoints: Vec::new(),
        }
    }

    /// Netmap of `node` with peers `peers`, no owners, groups or rules.
    pub(crate) fn netmap(&self, node: DeviceId, peers: &[u8]) -> Netmap {
        let mut netmap = Netmap::empty(node);
        for &n in peers {
            netmap
                .peers
                .insert(self.device(n), self.peer(n, None, BTreeSet::new()));
        }
        netmap
    }
}
