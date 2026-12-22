//! What the mock's device reports in an hour beyond DNS (Q22).

use acequia_core::control::analytics::{
    COMPONENT_APP, ComponentCrashes, ConnectivityHour, DroppedSender, ExitUseHour, ExitUsed,
    FORM_DESKTOP, GroupPairsHour, GroupTraffic, InventoryFacts, OS_LINUX, PROTOCOL_TCP,
    PROTOCOL_UDP, PolicyHour, RuleHit, SCOPE_MESH, Section, ServedPort, ServedPortsHour,
    StabilityHour, TrafficHour, TrafficLevel, Volume,
};
use acequia_core::{DeviceId, GroupId, LocalId, OrgId, RuleId};

const ORG: [u8; 32] = [5; 32];

const fn volume(protocol: u8, inbound: bool, bytes: u64, packets: u64) -> Volume {
    Volume {
        scope: SCOPE_MESH,
        protocol,
        inbound,
        bytes,
        packets,
    }
}

pub(super) fn connectivity() -> Section {
    Section::Connectivity(ConnectivityHour {
        up_secs: 3_600,
        session_secs: 3_582,
        reconnects: 1,
        peer_minutes_direct: 212,
        peer_minutes_relayed: 18,
        dials_direct: 6,
        dials_relayed: 1,
        rtt: vec![0, 0, 0, 4, 61, 120, 33, 12],
        offline: vec![0, 0, 0, 0, 0, 1],
        ..ConnectivityHour::default()
    })
}

pub(super) fn traffic(level: TrafficLevel) -> Vec<Section> {
    let org = OrgId::from(ORG);
    let mut out = Vec::new();
    if level.counts() {
        out.push(Section::Traffic(TrafficHour {
            volumes: vec![
                volume(PROTOCOL_TCP, true, 48_200_000, 41_300),
                volume(PROTOCOL_TCP, false, 6_100_000, 22_800),
                volume(PROTOCOL_UDP, true, 910_000, 1_240),
            ],
            admitted_rule: 184,
            admitted_reply: 42_100,
            dropped_no_rule: 7,
            ..TrafficHour::default()
        }));
        out.push(Section::ServedPorts(ServedPortsHour {
            ports: vec![
                ServedPort {
                    protocol: PROTOCOL_TCP,
                    port: 22,
                    flows: 9,
                },
                ServedPort {
                    protocol: PROTOCOL_TCP,
                    port: 0,
                    flows: 3,
                },
            ],
        }));
    }
    if level.group_pairs() {
        out.push(Section::GroupPairs(GroupPairsHour {
            groups: vec![GroupTraffic {
                group: GroupId::new(org, LocalId::from([0x4f; 16])),
                bytes: 5_300_000,
                flows: 88,
            }],
        }));
    }
    out
}

pub(super) fn policy() -> Section {
    let org = OrgId::from(ORG);
    Section::Policy(PolicyHour {
        hits: vec![RuleHit {
            rule: RuleId::new(org, LocalId::from([0x0a; 16])),
            flows: 12,
        }],
        untagged: 0,
        dropped: vec![DroppedSender {
            device: DeviceId::new(org, LocalId::from([0xc3; 16])),
            protocol: PROTOCOL_TCP,
            port: 5_432,
            packets: 7,
        }],
    })
}

pub(super) fn exit() -> Section {
    Section::ExitUse(ExitUseHour {
        exits: vec![ExitUsed {
            exit: DeviceId::new(OrgId::from(ORG), LocalId::from([0xe1; 16])),
            secs: 1_260,
            bytes_out: 3_400_000,
            bytes_in: 71_000_000,
        }],
        ..ExitUseHour::default()
    })
}

pub(super) fn inventory() -> [Section; 2] {
    let client_version = env!("CARGO_PKG_VERSION").to_owned();
    [
        Section::Inventory(InventoryFacts {
            os: OS_LINUX,
            os_major: 6,
            form: FORM_DESKTOP,
            arch: "x86_64".to_owned(),
            client_version: client_version.clone(),
            ..InventoryFacts::default()
        }),
        Section::Stability(StabilityHour {
            client_version,
            starts: 1,
            crashes: vec![ComponentCrashes {
                component: COMPONENT_APP,
                crashes: 1,
            }],
        }),
    ]
}
