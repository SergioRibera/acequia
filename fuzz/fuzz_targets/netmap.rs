//! Netmaps and netmap payloads as a node reads them from the coordinator
//! or from its own state directory, and deltas applied to a held netmap.

#![no_main]

use std::collections::BTreeSet;

use acequia_core::control::NetmapPayload;
use acequia_core::{Netmap, TrustedOrgs};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    let (relative, bytes) = (parts.selector & 1 == 1, parts.bytes(0));
    let home = relative.then(acequia_fuzz::org);
    let mut trusted = TrustedOrgs::default();
    trusted.pin(acequia_fuzz::org_key());

    if let Ok(netmap) = Netmap::decode(bytes, home) {
        let _ = netmap.verify(&trusted);
        let encoded = netmap.encode(home).expect("a decoded netmap encodes");
        let again = Netmap::decode(&encoded, home).expect("an encoded netmap decodes");
        assert_eq!(again, netmap);
    }
    match NetmapPayload::decode(bytes, home) {
        Ok(NetmapPayload::Delta(delta)) => {
            let before = acequia_fuzz::netmap(BTreeSet::new());
            let mut held = before.clone();
            if held.apply(delta, &trusted).is_ok() {
                // The change travels back as a diff that rebuilds it.
                let mut rebuilt = before.clone();
                rebuilt
                    .apply(before.diff(&held), &trusted)
                    .expect("a diff applies to its base");
                assert!(rebuilt.same_content(&held));
            }
        }
        Ok(NetmapPayload::Snapshot(netmap)) => {
            let _ = netmap.verify(&trusted);
        }
        Err(_) => {}
    }
});
