//! Invite and open join links, invite codes and coordinator endpoints:
//! text from deep links, QR codes, the clipboard and the command line.
//! What parses must print back to text that parses to the same value.

#![no_main]

use acequia_core::{CoordinatorEndpoint, InviteCode, InviteLink, JoinLink, OpenLink};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    if let Ok(link) = text.parse::<InviteLink>() {
        let again: InviteLink = link.to_string().parse().expect("a printed link parses");
        assert!(again == link);
    }
    if let Ok(link) = text.parse::<OpenLink>() {
        let again: OpenLink = link.to_string().parse().expect("a printed link parses");
        assert!(again == link);
    }
    let _ = text.parse::<JoinLink>();
    if let Ok(code) = text.parse::<InviteCode>() {
        let again: InviteCode = code.to_string().parse().expect("a printed code parses");
        assert!(again == code);
    }
    if let Ok(endpoint) = text.parse::<CoordinatorEndpoint>() {
        let again: CoordinatorEndpoint = endpoint
            .to_string()
            .parse()
            .expect("a printed endpoint parses");
        assert_eq!(again, endpoint);
    }
});
