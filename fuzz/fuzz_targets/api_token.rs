//! API tokens from `Authorization` headers and the networks of token
//! address allowlists. Part 0 is the text, part 1 an address to match.

#![no_main]

use std::net::IpAddr;

use acequia_core::{ApiToken, IpNetwork};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    let Some(text) = parts.text(0) else {
        return;
    };
    if let Ok(token) = text.parse::<ApiToken>() {
        let again: ApiToken = token.to_string().parse().expect("a printed token parses");
        assert!(again == token);
        assert!(again.secret().verifier() == token.secret().verifier());
    }
    if let Ok(network) = text.parse::<IpNetwork>() {
        let again: IpNetwork = network
            .to_string()
            .parse()
            .expect("a printed network parses");
        assert_eq!(again, network);
        let mut address = [0; 16];
        let given = parts.bytes(1);
        let len = given.len().min(16);
        address[..len].copy_from_slice(&given[..len]);
        let v6 = IpAddr::from(address);
        let v4 = IpAddr::from([address[0], address[1], address[2], address[3]]);
        for ip in [v4, v6] {
            // IPv4-mapped addresses match as IPv4.
            assert_eq!(network.contains(ip), network.contains(ip.to_canonical()));
        }
    }
});
