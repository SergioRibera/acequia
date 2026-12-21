//! A node's session fed whatever a coordinator could send once the device
//! is identified: snapshots, deltas, chunked transfers, on-demand pairs,
//! endpoints, notices and answers to requests. Each part is one frame.

#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    let held = (parts.selector & 1 == 1).then(|| acequia_fuzz::netmap(BTreeSet::new()));
    acequia_session::fuzzing::session(held, parts.rest(0));
});
