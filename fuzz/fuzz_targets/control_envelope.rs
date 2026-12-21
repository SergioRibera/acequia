//! Control frames from an untrusted peer: what a node sends a coordinator,
//! what a coordinator sends a node and what replicas send each other, with
//! and without a home organization. A frame that decodes must encode and
//! decode back to the same message.

#![no_main]

use acequia_core::OrgId;
use acequia_core::control::{ClientMessage, Envelope, ReplicaMessage, ServerMessage};
use libfuzzer_sys::fuzz_target;

/// Decodes `bytes` as a frame of `M` and checks it survives a round trip.
macro_rules! round_trip {
    ($message:ty, $bytes:expr, $home:expr) => {{
        let home: Option<OrgId> = $home;
        if let Ok(envelope) = Envelope::<$message>::decode($bytes, home) {
            let encoded = envelope
                .encode(home)
                .expect("a decoded frame encodes again");
            let again =
                Envelope::<$message>::decode(&encoded, home).expect("an encoded frame decodes");
            assert_eq!(again, envelope);
        }
    }};
}

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    let (selector, bytes) = (parts.selector, parts.bytes(0));
    let home = (selector & 1 == 1).then(acequia_fuzz::org);
    match (selector >> 1) % 3 {
        0 => round_trip!(ClientMessage, bytes, home),
        1 => round_trip!(ServerMessage, bytes, home),
        _ => round_trip!(ReplicaMessage, bytes, home),
    }
});
