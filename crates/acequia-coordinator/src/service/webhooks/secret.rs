//! Signing secrets and Standard Webhooks signatures.
//!
//! A secret is 32 random bytes, shown as `whsec_` and their base64. A
//! signature is `v1,` and the base64 of HMAC-SHA256 over
//! `<webhook-id>.<webhook-timestamp>.<body>` keyed with those bytes.

use acequia_core::control::admin::{WEBHOOK_SECRET_PREFIX, WebhookSecret};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

/// Bytes of a signing secret.
pub(crate) const SECRET_LEN: usize = 32;

/// A fresh secret's bytes.
///
/// # Errors
///
/// When no randomness is available.
pub(crate) fn generate() -> Result<Zeroizing<[u8; SECRET_LEN]>, getrandom::Error> {
    let mut bytes = Zeroizing::new([0u8; SECRET_LEN]);
    getrandom::fill(bytes.as_mut())?;
    Ok(bytes)
}

/// The text form of a secret's bytes.
pub(crate) fn text(bytes: &[u8]) -> WebhookSecret {
    WebhookSecret::new(format!("{WEBHOOK_SECRET_PREFIX}{}", STANDARD.encode(bytes)))
}

/// The key bytes of a secret's text form (`whsec_` and base64), as
/// receivers decode it.
#[must_use]
pub fn key_of(secret: &str) -> Option<Zeroizing<Vec<u8>>> {
    let encoded = secret.strip_prefix(WEBHOOK_SECRET_PREFIX).unwrap_or(secret);
    STANDARD.decode(encoded).ok().map(Zeroizing::new)
}

/// `v1,<base64 HMAC-SHA256 of id.timestamp.body>` under `key`.
#[must_use]
pub fn sign(key: &[u8], id: &str, timestamp: i64, body: &[u8]) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut context = ring::hmac::Context::with_key(&key);
    context.update(id.as_bytes());
    context.update(b".");
    context.update(timestamp.to_string().as_bytes());
    context.update(b".");
    context.update(body);
    format!("v1,{}", STANDARD.encode(context.sign().as_ref()))
}

/// Whether `header` (space-separated signatures) holds a `v1` signature of
/// `id.timestamp.body` under `secret` (its text form): what a receiver
/// checks.
#[must_use]
pub fn verify(secret: &str, id: &str, timestamp: i64, body: &[u8], header: &str) -> bool {
    let Some(key) = key_of(secret) else {
        return false;
    };
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
    let mut message = Vec::with_capacity(id.len() + body.len() + 24);
    message.extend_from_slice(id.as_bytes());
    message.push(b'.');
    message.extend_from_slice(timestamp.to_string().as_bytes());
    message.push(b'.');
    message.extend_from_slice(body);
    header.split_ascii_whitespace().any(|signature| {
        signature
            .strip_prefix("v1,")
            .and_then(|encoded| STANDARD.decode(encoded).ok())
            .is_some_and(|tag| ring::hmac::verify(&key, &message, &tag).is_ok())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test vector of the Standard Webhooks specification.
    #[test]
    fn signatures_match_the_standard_webhooks_vector() {
        let secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        let id = "msg_p5jXN8AQM9LWM0D4loKWxJek";
        let timestamp = 1_614_265_330;
        let body = br#"{"test": 2432232314}"#;
        let key = key_of(secret).unwrap();
        assert_eq!(
            sign(&key, id, timestamp, body),
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        );
        assert!(verify(
            secret,
            id,
            timestamp,
            body,
            "v1,bm9wZQ== v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        ));
        assert!(!verify(
            secret,
            id,
            timestamp + 1,
            body,
            &sign(&key, id, timestamp, body)
        ));
    }

    #[test]
    fn secrets_round_trip_through_their_text() {
        let bytes = generate().unwrap();
        let secret = text(bytes.as_ref());
        assert!(secret.expose().starts_with("whsec_"));
        assert_eq!(key_of(secret.expose()).unwrap().as_slice(), bytes.as_ref());
    }
}
