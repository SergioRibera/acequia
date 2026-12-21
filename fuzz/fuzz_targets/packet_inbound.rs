//! Packets a peer sends through the data plane, as the receiving node
//! classifies, translates and filters them. The sending device is the one
//! the session's key authenticated; everything in the packet is the
//! peer's choice.

#![no_main]

use std::collections::BTreeSet;
use std::net::IpAddr;

use acequia_core::{InboundRule, OrgPrefix};
use acequia_tunnel::filter::InboundFilter;
use acequia_tunnel::packet::{IpHeader, TransportOf as _};
use acequia_tunnel::translate::{Addressing, Delivery, ExitRole, outside_mesh};
use libfuzzer_sys::fuzz_target;

/// Whether the IPv4 header checksum of `packet` holds.
fn v4_header_checksum_holds(packet: &[u8]) -> bool {
    let Some(&first) = packet.first() else {
        return false;
    };
    let Some(header) = packet.get(..usize::from(first & 0x0f) * 4) else {
        return false;
    };
    let sum = header
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum::<u32>();
    let folded = (sum & 0xffff) + (sum >> 16);
    ((folded & 0xffff) + (folded >> 16)) == 0xffff
}

// Selector: bits 0-2 the sending peer, bit 3 it is the node's exit node,
// bit 4 it is an exit user. Part 0: the packet; part 1: the netmap's
// inbound rules (postcard).
fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    let rules: BTreeSet<InboundRule> =
        acequia_core::control::decode_value(parts.bytes(1), Some(acequia_fuzz::org()))
            .unwrap_or_default();
    let netmap = acequia_fuzz::netmap(rules);
    let aliases = acequia_fuzz::aliases(&netmap);
    let addressing = Addressing::new(&netmap, &aliases);
    let filter = InboundFilter::new(&netmap);

    // Peers 2 to 5 are in the netmap, 6 is not.
    let peer = acequia_fuzz::device(2 + (parts.selector & 7) % 5);
    let role = ExitRole {
        is_exit: parts.selector & 8 != 0,
        forwards: parts.selector & 16 != 0,
    };
    let mut packet = parts.bytes(0).to_vec();
    let checksum_held = v4_header_checksum_holds(&packet);
    let Ok((header, delivery)) = addressing.inbound_as(peer, &mut packet, role) else {
        return;
    };

    // The rewritten packet still reads as the header the node acts on.
    let reread = IpHeader::parse(&packet).expect("a translated packet parses");
    assert_eq!((reread.src, reread.dst), (header.src, header.dst));
    if header.src.is_ipv4() && checksum_held {
        assert!(
            v4_header_checksum_holds(&packet),
            "translation broke the checksum"
        );
    }

    match delivery {
        Delivery::Mesh => {
            match header.src {
                IpAddr::V6(src) => {
                    assert_eq!(src, OrgPrefix::device_address(peer), "spoofed source");
                    assert_eq!(header.dst, IpAddr::V6(addressing.own_v6()));
                }
                IpAddr::V4(src) => {
                    assert_eq!(
                        Some(src),
                        aliases.get(peer),
                        "source is not the peer's alias"
                    );
                    assert_eq!(Some(header.dst), addressing.own_v4().map(IpAddr::V4));
                }
            }
            // The indexed filter answers exactly what the netmap's rules say.
            let transport = header.transport(&packet);
            assert_eq!(
                filter.admits(peer, transport),
                netmap.admits(peer, transport),
                "{transport:?}"
            );
        }
        Delivery::Forward => {
            assert!(role.forwards, "forwarded for a peer that is no exit user");
            assert!(outside_mesh(header.dst));
        }
        Delivery::Internet => {
            assert!(
                role.is_exit,
                "internet traffic from a peer that is no exit node"
            );
            assert!(outside_mesh(header.src));
        }
    }
});
