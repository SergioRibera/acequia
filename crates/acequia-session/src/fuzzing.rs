//! Entry points for the fuzz targets in `fuzz/` (feature `fuzzing`): the
//! node's handling of everything a coordinator sends, private to this
//! crate.

use std::sync::Arc;

use acequia_core::control::{Envelope, ProtocolVersion, ServerHello, ServerMessage};
use acequia_core::{
    DeviceId, DevicePublicKey, LocalId, Netmap, OrgDomain, OrgSigningKey, StaticKeypair,
};

use crate::state::State;
use crate::{Credentials, Held, SessionConfig};

/// The organization key the fuzzed coordinator speaks for, so seeds can
/// carry records it signed.
#[must_use]
pub fn org_key() -> OrgSigningKey {
    OrgSigningKey::from_secret(&[7; 32])
}

/// The device the fuzzed session is.
#[must_use]
pub fn device() -> DeviceId {
    DeviceId::new(org_key().public_key().org_id(), LocalId::from([1; 16]))
}

/// Runs a registered device's session over `frames`, each one control
/// frame from the coordinator (an [`Envelope`] of a [`ServerMessage`]),
/// after the hello and an accepted authentication. `held` is the netmap
/// the device resumes from. Stops at the first frame that ends the
/// session, as the driver does.
pub fn session(held: Option<Netmap>, frames: &[&[u8]]) {
    let key = org_key();
    let keys = StaticKeypair::from_secret(&[3; 32]);
    let mut config = SessionConfig::new(
        std::net::SocketAddr::from(([127, 0, 0, 1], 7447)),
        keys.coordinator_key(),
        keys,
    );
    // Small bounds, so chunked transfers and pair eviction are reachable.
    config.max_netmap_bytes = 1 << 16;
    config.max_on_demand = 4;
    let held = Held {
        netmap: held.map(Arc::new),
        on_demand: Vec::new(),
    };
    let mut state = State::new(
        Credentials::Device {
            device: device(),
            org_key: key.public_key(),
        },
        held,
        DevicePublicKey::from([1; 32]),
        &config,
    );
    let hello = ServerMessage::Hello(Box::new(ServerHello {
        version: ProtocolVersion::V1,
        org_key: key.public_key(),
        domain: OrgDomain::try_from("acme.example").expect("invariant: a valid domain literal"),
    }));
    if state.hello(hello).is_err() {
        return;
    }
    for frame in frames {
        let Ok(envelope) = Envelope::<ServerMessage>::decode(frame, state.home()) else {
            continue;
        };
        if state.handle(envelope.message).is_err() {
            return;
        }
    }
}
