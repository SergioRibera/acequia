//! Webhook URLs an owner (or a token through a request) writes: the rules
//! that keep deliveries off internal addresses.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    acequia_coordinator::fuzzing::webhook_url(text);
});
