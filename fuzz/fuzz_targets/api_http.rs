//! The HTTP admin API before a token is checked: route parsing, the
//! client address behind trusted proxies, and the JSON bodies handlers
//! read. Parts: method, path, peer address, body, then header name and
//! value pairs.

#![no_main]

use std::net::IpAddr;

use acequia_coordinator::api::schema::{ChangeSubmit, InviteCreate, Members, UserCreate};
use acequia_core::IpNetwork;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    if let Some(path) = parts.text(1) {
        acequia_coordinator::fuzzing::api_route(parts.bytes(0), path);
    }

    let peer = match *parts.bytes(2) {
        [a, b, c, d] => IpAddr::from([a, b, c, d]),
        ref other => {
            let mut address = [0; 16];
            let len = other.len().min(16);
            address[..len].copy_from_slice(&other[..len]);
            IpAddr::from(address)
        }
    };
    let trusted: Vec<IpNetwork> = match parts.selector % 3 {
        0 => Vec::new(),
        1 => vec!["10.0.0.0/8".parse().expect("a network literal")],
        _ => vec![
            "0.0.0.0/0".parse().expect("a network literal"),
            "::/0".parse().expect("a network literal"),
        ],
    };
    let headers: Vec<(&[u8], &[u8])> = parts
        .rest(4)
        .chunks(2)
        .map(|pair| (pair[0], pair.get(1).copied().unwrap_or_default()))
        .collect();
    acequia_coordinator::fuzzing::client(peer, &trusted, &headers);

    let body = parts.bytes(3);
    let _ = serde_json::from_slice::<InviteCreate>(body);
    let _ = serde_json::from_slice::<UserCreate>(body);
    let _ = serde_json::from_slice::<Members>(body);
    let _ = serde_json::from_slice::<ChangeSubmit>(body);
});
