//! Invite codes. A code is a selector (the invite's [`LocalId`]) plus a
//! random secret; the coordinator stores only the secret's
//! [`InviteVerifier`], finds the invite by its selector and compares
//! verifiers in constant time, so neither a database dump nor a timing
//! side channel yields a usable code.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{LocalId, bytes};

mod link;

pub use link::{
    CoordinatorCountError, CoordinatorEndpoint, DEFAULT_COORDINATOR_PORT, EndpointHost, HostName,
    InviteLink, JoinLink, LINK_SCHEME, LinkKey, MAX_COORDINATORS, MAX_LINK_LEN, MAX_QR_LEN,
    OpenLink, OrgName, OrgNameError, ParseEndpointError, ParseLinkError, WrongLinkKeyError,
};

/// Context string of [`InviteVerifier`] derivation.
const VERIFIER_CONTEXT: &str = "acequia 2026-12-14 invite verifier";
/// Context string of the typo-detecting checksum in the text form.
const CHECKSUM_CONTEXT: &str = "acequia 2026-12-14 invite checksum";
/// Prefix of the text form.
const PREFIX: &str = "aq-";
/// Base32 digits per dash-separated group in the text form.
const GROUP: usize = 8;
const SECRET_LEN: usize = 20;
const CHECKSUM_LEN: usize = 4;
const PAYLOAD_LEN: usize = 16 + SECRET_LEN + CHECKSUM_LEN;

/// The secret half of an invite code: 160 random bits.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteSecret(#[serde(with = "bytes")] [u8; SECRET_LEN]);

impl InviteSecret {
    /// The verifier the coordinator stores in place of the secret.
    #[must_use]
    pub fn verifier(&self) -> InviteVerifier {
        InviteVerifier(blake3::derive_key(VERIFIER_CONTEXT, &self.0))
    }
}

impl fmt::Debug for InviteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteSecret(<redacted>)")
    }
}

impl Drop for InviteSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Hash of an [`InviteSecret`], safe to store.
#[derive(Clone, Copy, Eq)]
pub struct InviteVerifier([u8; 32]);

impl InviteVerifier {
    /// Raw verifier bytes, for storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for InviteVerifier {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl PartialEq for InviteVerifier {
    /// Constant-time comparison (`blake3::Hash` equality).
    fn eq(&self, other: &Self) -> bool {
        blake3::Hash::from_bytes(self.0) == blake3::Hash::from_bytes(other.0)
    }
}

impl fmt::Debug for InviteVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InviteVerifier(")?;
        bytes::write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// A printable invite code: the invite id (selector) and its secret.
///
/// Text form: `aq-` followed by the unpadded base32 of id, secret and a
/// 4-byte checksum, in dash-separated groups of eight. Parsing ignores
/// case, dashes and whitespace.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCode {
    id: LocalId,
    secret: InviteSecret,
}

/// Why text is not an invite code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseInviteError {
    /// The text does not start with `aq-`.
    #[error("invite codes start with `aq-`")]
    Prefix,
    /// The text is not base32 of the right length.
    #[error("invite code is malformed")]
    Encoding,
    /// The checksum does not match: the code was mistyped or truncated.
    #[error("invite code checksum does not match; check for typos")]
    Checksum,
}

impl InviteCode {
    /// A fresh code for the invite `id`.
    ///
    /// # Errors
    ///
    /// Fails when the operating system cannot provide randomness.
    pub fn generate(id: LocalId) -> Result<Self, getrandom::Error> {
        let mut secret = [0u8; SECRET_LEN];
        getrandom::fill(&mut secret)?;
        Ok(Self {
            id,
            secret: InviteSecret(secret),
        })
    }

    /// The code of invite `id` with a known secret: fixtures and demo
    /// data that must render the same link (and QR code) every time.
    /// Real invites use [`InviteCode::generate`].
    #[must_use]
    pub const fn from_parts(id: LocalId, secret: [u8; SECRET_LEN]) -> Self {
        Self {
            id,
            secret: InviteSecret(secret),
        }
    }

    /// The invite this code redeems.
    #[must_use]
    pub const fn id(&self) -> LocalId {
        self.id
    }

    /// The secret that proves possession of the code.
    #[must_use]
    pub const fn secret(&self) -> &InviteSecret {
        &self.secret
    }

    fn checksum(id: &LocalId, secret: &InviteSecret) -> [u8; CHECKSUM_LEN] {
        let mut hasher = blake3::Hasher::new_derive_key(CHECKSUM_CONTEXT);
        hasher.update(id.as_bytes());
        hasher.update(&secret.0);
        let mut out = [0u8; CHECKSUM_LEN];
        out.copy_from_slice(&hasher.finalize().as_bytes()[..CHECKSUM_LEN]);
        out
    }
}

impl fmt::Display for InviteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut payload = Vec::with_capacity(PAYLOAD_LEN);
        payload.extend_from_slice(self.id.as_bytes());
        payload.extend_from_slice(&self.secret.0);
        payload.extend_from_slice(&Self::checksum(&self.id, &self.secret));
        let encoded = bytes::base32_encode(&payload);
        payload.zeroize();

        f.write_str(PREFIX)?;
        for (i, group) in encoded.as_bytes().chunks(GROUP).enumerate() {
            if i > 0 {
                f.write_str("-")?;
            }
            // Base32 output is ASCII, so every chunk is valid UTF-8.
            f.write_str(std::str::from_utf8(group).map_err(|_| fmt::Error)?)?;
        }
        Ok(())
    }
}

impl fmt::Debug for InviteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteCode")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl FromStr for InviteCode {
    type Err = ParseInviteError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let body = text
            .get(..PREFIX.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
            .and_then(|_| text.get(PREFIX.len()..))
            .ok_or(ParseInviteError::Prefix)?;
        let digits: String = body
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .collect();
        let mut payload = bytes::base32_decode(&digits).ok_or(ParseInviteError::Encoding)?;
        let parsed = parse_payload(&payload);
        payload.zeroize();
        parsed
    }
}

fn parse_payload(payload: &[u8]) -> Result<InviteCode, ParseInviteError> {
    if payload.len() != PAYLOAD_LEN {
        return Err(ParseInviteError::Encoding);
    }
    let (id, rest) = payload.split_at(16);
    let (secret, checksum) = rest.split_at(SECRET_LEN);
    let id = LocalId::from(<[u8; 16]>::try_from(id).map_err(|_| ParseInviteError::Encoding)?);
    let secret =
        InviteSecret(<[u8; SECRET_LEN]>::try_from(secret).map_err(|_| ParseInviteError::Encoding)?);
    if InviteCode::checksum(&id, &secret) != checksum {
        return Err(ParseInviteError::Checksum);
    }
    Ok(InviteCode { id, secret })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_round_trips_through_text() {
        let code = InviteCode::generate(LocalId::from([3; 16])).unwrap();
        let text = code.to_string();
        assert!(text.starts_with("aq-"));
        assert_eq!(text.parse::<InviteCode>().unwrap(), code);
        let sloppy = format!("  {} ", text.to_ascii_uppercase().replace('-', " - "));
        assert_eq!(
            sloppy
                .replacen("AQ - ", "AQ-", 1)
                .parse::<InviteCode>()
                .unwrap(),
            code
        );
    }

    #[test]
    fn typos_are_caught() {
        let code = InviteCode::generate(LocalId::from([3; 16])).unwrap();
        let mut text = code.to_string().into_bytes();
        let last = text.len() - 5;
        text[last] = if text[last] == b'a' { b'b' } else { b'a' };
        let text = String::from_utf8(text).unwrap();
        assert!(matches!(
            text.parse::<InviteCode>(),
            Err(ParseInviteError::Checksum | ParseInviteError::Encoding)
        ));
        assert_eq!(
            "xx-abc".parse::<InviteCode>(),
            Err(ParseInviteError::Prefix)
        );
        assert_eq!(
            "aq-abc".parse::<InviteCode>(),
            Err(ParseInviteError::Encoding)
        );
    }

    #[test]
    fn verifier_matches_only_its_secret() {
        let a = InviteCode::generate(LocalId::from([1; 16])).unwrap();
        let b = InviteCode::generate(LocalId::from([1; 16])).unwrap();
        assert_eq!(a.secret().verifier(), a.secret().verifier());
        assert_ne!(a.secret().verifier(), b.secret().verifier());
    }

    #[test]
    fn debug_never_shows_the_secret() {
        let code = InviteCode::generate(LocalId::from([1; 16])).unwrap();
        let text = code.to_string();
        let debug = format!("{code:?}");
        let secret_digits = &text[text.len() - 10..];
        assert!(!debug.contains(secret_digits));
    }
}
