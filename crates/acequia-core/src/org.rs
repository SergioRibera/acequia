//! Organization identity: the Ed25519 key pair held by the coordinators, the
//! self-certifying [`OrgId`] derived from its public key, and the domain that
//! doubles as the organization's DNS suffix.

use std::fmt;

use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::bytes;

/// Context string for deriving an [`OrgId`] from an organization public key.
const ORG_ID_CONTEXT: &str = "acequia 2026-12-13 organization id";

/// Self-certifying organization identifier: a hash of the organization public
/// key, so anyone holding the key can check the id without asking anyone.
///
/// Serialized organization-relative inside a wire scope (see `wire`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrgId([u8; 32]);

impl OrgId {
    /// Raw id bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for OrgId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<&OrgPublicKey> for OrgId {
    fn from(key: &OrgPublicKey) -> Self {
        Self(blake3::derive_key(ORG_ID_CONTEXT, key.as_bytes()))
    }
}

impl std::str::FromStr for OrgId {
    type Err = crate::ParseIdError;

    /// Parses the 64 hex digits [`OrgId`]'s `Display` writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        bytes::parse_hex(text)
            .map(Self)
            .ok_or_else(|| crate::ParseIdError::new(text))
    }
}

impl fmt::Display for OrgId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bytes::write_hex(f, &self.0)
    }
}

impl fmt::Debug for OrgId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OrgId({self})")
    }
}

/// Organization public key (Ed25519). Coordinators sign device records with
/// the matching [`OrgSigningKey`]; nodes pin it to verify them.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "RawKey", into = "RawKey")]
pub struct OrgPublicKey(VerifyingKey);

impl OrgPublicKey {
    /// Raw key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// The organization this key identifies.
    #[must_use]
    pub fn org_id(&self) -> OrgId {
        OrgId::from(self)
    }

    /// Checks `signature` over `message` with strict (non-malleable) rules.
    pub(crate) fn verify(&self, message: &[u8], signature: &OrgSignature) -> bool {
        let signature = ed25519_dalek::Signature::from_bytes(&signature.0);
        self.0.verify_strict(message, &signature).is_ok()
    }

    /// Checks every signature over its message at once (Ed25519 batch
    /// verification, about twice as fast per signature as one by one).
    /// Batch verification follows the cofactored equation and does not
    /// apply the strict checks of [`OrgPublicKey::verify`]; that only
    /// matters for signatures the key holder crafted on purpose, which it
    /// could replace with valid ones anyway.
    pub(crate) fn verify_batch(&self, messages: &[&[u8]], signatures: &[OrgSignature]) -> bool {
        let signatures: Vec<ed25519_dalek::Signature> = signatures
            .iter()
            .map(|signature| ed25519_dalek::Signature::from_bytes(&signature.0))
            .collect();
        let keys = vec![self.0; messages.len()];
        ed25519_dalek::verify_batch(messages, &signatures, &keys).is_ok()
    }
}

impl TryFrom<[u8; 32]> for OrgPublicKey {
    type Error = ed25519_dalek::SignatureError;

    fn try_from(bytes: [u8; 32]) -> Result<Self, Self::Error> {
        VerifyingKey::from_bytes(&bytes).map(Self)
    }
}

impl fmt::Debug for OrgPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OrgPublicKey(")?;
        bytes::write_hex(f, self.as_bytes())?;
        f.write_str(")")
    }
}

/// Wire form of a public key; validated into [`OrgPublicKey`] on decode.
#[derive(Serialize, Deserialize)]
struct RawKey(#[serde(with = "bytes")] [u8; 32]);

impl TryFrom<RawKey> for OrgPublicKey {
    type Error = ed25519_dalek::SignatureError;

    fn try_from(raw: RawKey) -> Result<Self, Self::Error> {
        Self::try_from(raw.0)
    }
}

impl From<OrgPublicKey> for RawKey {
    fn from(key: OrgPublicKey) -> Self {
        Self(*key.as_bytes())
    }
}

/// Organization signing key. Held only by the coordinators; zeroed on drop.
pub struct OrgSigningKey(SigningKey);

impl OrgSigningKey {
    /// Generates a fresh key from the operating system's random source.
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

    /// Rebuilds the key from its 32-byte secret (as stored by the coordinator).
    #[must_use]
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(secret))
    }

    /// The 32-byte secret, for the coordinator's key store.
    #[must_use]
    pub fn to_secret(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> OrgPublicKey {
        OrgPublicKey(self.0.verifying_key())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> OrgSignature {
        OrgSignature(self.0.sign(message).to_bytes())
    }
}

impl fmt::Debug for OrgSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OrgSigningKey")
            .field(&self.public_key().org_id())
            .finish_non_exhaustive()
    }
}

/// Ed25519 signature made with an [`OrgSigningKey`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OrgSignature(#[serde(with = "bytes")] [u8; 64]);

impl OrgSignature {
    pub(crate) const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    pub(crate) const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for OrgSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OrgSignature(")?;
        bytes::write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// Organization domain (`acme.example`): a lowercase DNS name, also the DNS
/// suffix of every device in the organization.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OrgDomain(String);

/// Why a string is not a valid DNS name ([`OrgDomain`] or [`crate::DeviceName`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsNameError {
    /// Longer than the 253 characters DNS allows.
    #[error("domain is {len} characters long, at most 253 are allowed")]
    TooLong {
        /// Length of the rejected domain.
        len: usize,
    },
    /// A label is empty or longer than 63 characters.
    #[error("label `{label}` must be 1 to 63 characters long")]
    LabelLength {
        /// The offending label.
        label: String,
    },
    /// A label has characters other than ASCII letters, digits and inner hyphens.
    #[error("label `{label}` may only hold letters, digits and inner hyphens")]
    LabelCharacters {
        /// The offending label.
        label: String,
    },
}

impl OrgDomain {
    /// The domain as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for OrgDomain {
    type Error = DnsNameError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        let domain = value
            .strip_suffix('.')
            .unwrap_or(value)
            .to_ascii_lowercase();
        if domain.len() > 253 {
            return Err(DnsNameError::TooLong { len: domain.len() });
        }
        for label in domain.split('.') {
            check_dns_label(label)?;
        }
        Ok(Self(domain))
    }
}

impl TryFrom<String> for OrgDomain {
    type Error = DnsNameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl From<OrgDomain> for String {
    fn from(domain: OrgDomain) -> Self {
        domain.0
    }
}

impl fmt::Display for OrgDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Checks one lowercase DNS label (RFC 1123 hostname rules).
pub(crate) fn check_dns_label(label: &str) -> Result<(), DnsNameError> {
    if label.is_empty() || label.len() > 63 {
        return Err(DnsNameError::LabelLength {
            label: label.to_owned(),
        });
    }
    let valid_chars = label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid_chars || label.starts_with('-') || label.ends_with('-') {
        return Err(DnsNameError::LabelCharacters {
            label: label.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn org_id_is_derived_from_public_key() {
        let key = OrgSigningKey::from_secret(&[7; 32]);
        let id = key.public_key().org_id();
        assert_eq!(
            id,
            OrgSigningKey::from_secret(&[7; 32]).public_key().org_id()
        );
        assert_ne!(
            id,
            OrgSigningKey::from_secret(&[8; 32]).public_key().org_id()
        );
    }

    #[test]
    fn secret_round_trips() {
        let key = OrgSigningKey::generate().unwrap();
        let again = OrgSigningKey::from_secret(&key.to_secret());
        assert_eq!(key.public_key(), again.public_key());
    }

    #[test]
    fn signature_verifies_only_its_message() {
        let key = OrgSigningKey::from_secret(&[1; 32]);
        let sig = key.sign(b"hello");
        assert!(key.public_key().verify(b"hello", &sig));
        assert!(!key.public_key().verify(b"hellO", &sig));
    }

    #[test]
    fn domain_is_normalized_and_validated() {
        let domain = OrgDomain::try_from("Acme.Example.").unwrap();
        assert_eq!(domain.as_str(), "acme.example");
        assert!(matches!(
            OrgDomain::try_from("acme..example"),
            Err(DnsNameError::LabelLength { .. })
        ));
        assert!(matches!(
            OrgDomain::try_from("-acme.example"),
            Err(DnsNameError::LabelCharacters { .. })
        ));
        assert!(matches!(
            OrgDomain::try_from("ac_me.example"),
            Err(DnsNameError::LabelCharacters { .. })
        ));
    }
}
