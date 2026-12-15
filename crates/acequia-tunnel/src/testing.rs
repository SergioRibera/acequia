//! Netmaps and packets for unit tests, here and in the crates built on
//! this one (feature `test-support`).

// Fixtures panic on impossible input: in a test that is the right answer.
// `allow`: under `cfg(test)` clippy already permits `unwrap`.
#![allow(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    reason = "test fixtures"
)]

pub mod company;
pub mod flow;
pub mod packets;

use std::collections::BTreeSet;

use acequia_core::{
    DeviceId, DeviceName, DevicePublicKey, DeviceRecord, GroupId, LocalId, Netmap, OrgId,
    OrgSigningKey, Peer, UserId,
};

/// One organization with signed device records.
pub struct NetmapFixture {
    key: OrgSigningKey,
}

impl std::fmt::Debug for NetmapFixture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetmapFixture")
            .field("org", &self.org())
            .finish_non_exhaustive()
    }
}

impl Default for NetmapFixture {
    fn default() -> Self {
        Self {
            key: OrgSigningKey::from_secret(&[7; 32]),
        }
    }
}

impl NetmapFixture {
    pub fn org(&self) -> OrgId {
        self.key.public_key().org_id()
    }

    pub fn device(&self, n: u8) -> DeviceId {
        DeviceId::new(self.org(), LocalId::from([n; 16]))
    }

    pub fn user(&self, n: u8) -> UserId {
        UserId::new(self.org(), LocalId::from([n; 16]))
    }

    pub fn group(&self, n: u8) -> GroupId {
        GroupId::new(self.org(), LocalId::from([n; 16]))
    }

    pub fn peer(&self, n: u8, owner: Option<UserId>, groups: BTreeSet<GroupId>) -> Peer {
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
    pub fn netmap(&self, node: DeviceId, peers: &[u8]) -> Netmap {
        let mut netmap = Netmap::empty(node);
        for &n in peers {
            netmap
                .peers
                .insert(self.device(n), self.peer(n, None, BTreeSet::new()));
        }
        netmap
    }
}
