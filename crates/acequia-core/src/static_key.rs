//! X25519 static keys: the identity a device or a coordinator presents in the
//! zudp (Noise) handshake. A device's public half is its
//! [`DevicePublicKey`]; the coordinator's is the [`CoordinatorKey`] nodes pin.

use std::fmt;
use std::str::FromStr;

use curve25519_dalek::MontgomeryPoint;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{DevicePublicKey, bytes};

/// An X25519 key pair. The secret is zeroed on drop and never printed.
pub struct StaticKeypair {
    secret: [u8; 32],
    public: [u8; 32],
}

impl StaticKeypair {
    /// Generates a fresh key pair from the operating system's random source.
    ///
    /// # Errors
    ///
    /// Fails when the operating system cannot provide randomness.
    pub fn generate() -> Result<Self, getrandom::Error> {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret)?;
        let key = Self::from_secret(&secret);
        secret.zeroize();
        Ok(key)
    }

    /// Rebuilds the pair from its 32-byte secret; the public half is derived
    /// (X25519 with the secret clamped, as Noise does).
    #[must_use]
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        Self {
            secret: *secret,
            public: MontgomeryPoint::mul_base_clamped(*secret).to_bytes(),
        }
    }

    /// The 32-byte secret, for a key store or the transport.
    #[must_use]
    pub const fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// The public half.
    #[must_use]
    pub const fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// The public half as a device's data-plane key.
    #[must_use]
    pub const fn device_key(&self) -> DevicePublicKey {
        DevicePublicKey::from_bytes(self.public)
    }

    /// The public half as a coordinator key.
    #[must_use]
    pub const fn coordinator_key(&self) -> CoordinatorKey {
        CoordinatorKey(self.public)
    }
}

impl Clone for StaticKeypair {
    fn clone(&self) -> Self {
        Self::from_secret(&self.secret)
    }
}

impl Drop for StaticKeypair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticKeypair(")?;
        bytes::write_hex(f, &self.public)?;
        f.write_str(", ..)")
    }
}

/// The coordinators' X25519 static public key. Nodes pin it, so only a
/// coordinator of their organization completes the control handshake. Every
/// replica of an organization holds the same key. Written as 64 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CoordinatorKey(#[serde(with = "bytes")] [u8; 32]);

impl CoordinatorKey {
    /// Raw key bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for CoordinatorKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// A string that is not 64 hex digits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a coordinator key is 64 hex digits")]
pub struct ParseKeyError;

impl FromStr for CoordinatorKey {
    type Err = ParseKeyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        bytes::parse_hex(text.trim()).map(Self).ok_or(ParseKeyError)
    }
}

impl fmt::Display for CoordinatorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bytes::write_hex(f, &self.0)
    }
}

impl fmt::Debug for CoordinatorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CoordinatorKey({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_half_is_the_x25519_base_point_multiple() {
        // RFC 7748 section 6.1, Alice's key pair.
        let secret = bytes::parse_hex::<32>(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        )
        .unwrap();
        let pair = StaticKeypair::from_secret(&secret);
        assert_eq!(
            pair.coordinator_key().to_string(),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        assert_eq!(pair.clone().public(), pair.public());
    }

    #[test]
    fn coordinator_keys_round_trip_as_hex() {
        let key = StaticKeypair::generate().unwrap().coordinator_key();
        assert_eq!(key.to_string().parse::<CoordinatorKey>().unwrap(), key);
        assert_eq!("zz".parse::<CoordinatorKey>(), Err(ParseKeyError));
    }

    #[test]
    fn debug_hides_the_secret() {
        let pair = StaticKeypair::from_secret(&[7; 32]);
        assert!(!format!("{pair:?}").contains("0707070707"));
    }
}
