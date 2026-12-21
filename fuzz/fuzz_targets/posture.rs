//! Posture reports a node sends (part 0), as the coordinator stores their
//! compliance class, and the text forms of posture checks in rules
//! (part 1).

#![no_main]

use acequia_core::{ClientVersion, PostureCheck};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    acequia_coordinator::fuzzing::posture(parts.bytes(0));
    let Some(text) = parts.text(1) else {
        return;
    };
    if let Ok(check) = text.parse::<PostureCheck>() {
        assert_eq!(check.to_string().parse::<PostureCheck>().ok(), Some(check));
    }
    if let Ok(version) = text.parse::<ClientVersion>() {
        assert_eq!(
            version.to_string().parse::<ClientVersion>().ok(),
            Some(version)
        );
    }
});
