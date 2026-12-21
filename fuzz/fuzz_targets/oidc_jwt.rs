//! ID tokens and key sets from an OpenID provider: the header, the
//! signature check against any key of the set, and the claim checks.
//! Part 0 is the JWK set, part 1 the token, part 2 the claims.

#![no_main]

use acequia_coordinator::oidc::jwt::{self, Expected, JwkSet};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

const NOW: i64 = 1_800_000_000;

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    let token = parts.text(1).unwrap_or_default();
    let _ = jwt::key_id(token);
    let keys: JwkSet = serde_json::from_slice(parts.bytes(0)).unwrap_or_default();
    let _ = jwt::verify(token, &keys);

    let Ok(claims) = serde_json::from_slice::<Map<String, Value>>(parts.bytes(2)) else {
        return;
    };
    let expected = Expected {
        issuer: "https://issuer.example",
        client_id: "acequia",
        nonce: "n-0S6_WzA2Mj",
        now: NOW,
    };
    if let Ok(subject) = jwt::check(&claims, expected) {
        assert_eq!(
            claims.get("iss").and_then(Value::as_str),
            Some(expected.issuer)
        );
        assert_eq!(
            claims.get("nonce").and_then(Value::as_str),
            Some(expected.nonce)
        );
        assert!(!subject.is_empty());
    }
});
