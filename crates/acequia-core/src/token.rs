//! API tokens: bearer credentials for the coordinator's HTTP admin API.
//!
//! A token is a selector (the token's [`LocalId`]) plus a random secret,
//! like an invite code: the coordinator stores only the secret's
//! [`TokenVerifier`], finds the token by its selector and compares
//! verifiers in constant time, so neither a database dump nor a timing side
//! channel yields a usable token.
//!
//! Text form: `aqt_` followed by the unpadded lowercase base32 (RFC 4648)
//! of selector (16 bytes), secret (20 bytes) and a 4-byte BLAKE3 checksum:
//! 64 characters after the prefix.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{LocalId, bytes};

/// Context string of [`TokenVerifier`] derivation.
const VERIFIER_CONTEXT: &str = "acequia 2026-12-16 api token verifier";
/// Context string of the typo-detecting checksum in the text form.
const CHECKSUM_CONTEXT: &str = "acequia 2026-12-16 api token checksum";
/// Prefix of the text form.
pub const API_TOKEN_PREFIX: &str = "aqt_";
const SECRET_LEN: usize = 20;
const CHECKSUM_LEN: usize = 4;
const PAYLOAD_LEN: usize = 16 + SECRET_LEN + CHECKSUM_LEN;
/// Base32 digits after the prefix.
pub const API_TOKEN_DIGITS: usize = 64;

/// The secret half of an API token: 160 random bits.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSecret(#[serde(with = "bytes")] [u8; SECRET_LEN]);

impl TokenSecret {
    /// The verifier the coordinator stores in place of the secret.
    #[must_use]
    pub fn verifier(&self) -> TokenVerifier {
        TokenVerifier(blake3::derive_key(VERIFIER_CONTEXT, &self.0))
    }
}

impl fmt::Debug for TokenSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenSecret(<redacted>)")
    }
}

impl Drop for TokenSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Hash of a [`TokenSecret`], safe to store.
#[derive(Clone, Copy, Eq)]
pub struct TokenVerifier([u8; 32]);

impl TokenVerifier {
    /// Raw verifier bytes, for storage.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for TokenVerifier {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl PartialEq for TokenVerifier {
    /// Constant-time comparison (`blake3::Hash` equality).
    fn eq(&self, other: &Self) -> bool {
        blake3::Hash::from_bytes(self.0) == blake3::Hash::from_bytes(other.0)
    }
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenVerifier(")?;
        bytes::write_hex(f, &self.0)?;
        f.write_str(")")
    }
}

/// A printable API token: the token id (selector) and its secret. Shown
/// once, when its author claims it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiToken {
    id: LocalId,
    secret: TokenSecret,
}

/// Why text is not an API token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseTokenError {
    /// The text does not start with `aqt_`.
    #[error("API tokens start with `aqt_`")]
    Prefix,
    /// The text is not base32 of the right length.
    #[error("API token is malformed")]
    Encoding,
    /// The checksum does not match: the token was mistyped or truncated.
    #[error("API token checksum does not match")]
    Checksum,
}

impl ApiToken {
    /// A fresh token for the token `id`.
    ///
    /// # Errors
    ///
    /// Fails when the operating system cannot provide randomness.
    pub fn generate(id: LocalId) -> Result<Self, getrandom::Error> {
        let mut secret = [0u8; SECRET_LEN];
        getrandom::fill(&mut secret)?;
        Ok(Self {
            id,
            secret: TokenSecret(secret),
        })
    }

    /// The token of `id` with a known secret: fixtures that must print the
    /// same text every time. Real tokens use [`ApiToken::generate`].
    #[must_use]
    pub const fn from_parts(id: LocalId, secret: [u8; SECRET_LEN]) -> Self {
        Self {
            id,
            secret: TokenSecret(secret),
        }
    }

    /// The token this text selects.
    #[must_use]
    pub const fn id(&self) -> LocalId {
        self.id
    }

    /// The secret that proves possession of the token.
    #[must_use]
    pub const fn secret(&self) -> &TokenSecret {
        &self.secret
    }

    fn checksum(id: &LocalId, secret: &TokenSecret) -> [u8; CHECKSUM_LEN] {
        let mut hasher = blake3::Hasher::new_derive_key(CHECKSUM_CONTEXT);
        hasher.update(id.as_bytes());
        hasher.update(&secret.0);
        let mut out = [0u8; CHECKSUM_LEN];
        out.copy_from_slice(&hasher.finalize().as_bytes()[..CHECKSUM_LEN]);
        out
    }
}

impl fmt::Display for ApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut payload = Vec::with_capacity(PAYLOAD_LEN);
        payload.extend_from_slice(self.id.as_bytes());
        payload.extend_from_slice(&self.secret.0);
        payload.extend_from_slice(&Self::checksum(&self.id, &self.secret));
        let mut encoded = bytes::base32_encode(&payload);
        payload.zeroize();
        let written = f
            .write_str(API_TOKEN_PREFIX)
            .and_then(|()| f.write_str(&encoded));
        encoded.zeroize();
        written
    }
}

impl fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiToken")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl FromStr for ApiToken {
    type Err = ParseTokenError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let body = text
            .strip_prefix(API_TOKEN_PREFIX)
            .ok_or(ParseTokenError::Prefix)?;
        if body.len() != API_TOKEN_DIGITS {
            return Err(ParseTokenError::Encoding);
        }
        let mut payload = bytes::base32_decode(body).ok_or(ParseTokenError::Encoding)?;
        let parsed = parse_payload(&payload);
        payload.zeroize();
        parsed
    }
}

fn parse_payload(payload: &[u8]) -> Result<ApiToken, ParseTokenError> {
    if payload.len() != PAYLOAD_LEN {
        return Err(ParseTokenError::Encoding);
    }
    let (id, rest) = payload.split_at(16);
    let (secret, checksum) = rest.split_at(SECRET_LEN);
    let id = LocalId::from(<[u8; 16]>::try_from(id).map_err(|_| ParseTokenError::Encoding)?);
    let secret =
        TokenSecret(<[u8; SECRET_LEN]>::try_from(secret).map_err(|_| ParseTokenError::Encoding)?);
    if ApiToken::checksum(&id, &secret) != checksum {
        return Err(ParseTokenError::Checksum);
    }
    Ok(ApiToken { id, secret })
}

/// An IP network in CIDR notation (`203.0.113.0/24`, `2001:db8::/32`): host
/// bits are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "(IpAddr, u8)", into = "(IpAddr, u8)")]
pub struct IpNetwork {
    addr: IpAddr,
    prefix: u8,
}

/// Why text is not an IP network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseNetworkError {
    /// Not `address/prefix` or a bare address.
    #[error("not an IP network (address/prefix)")]
    Syntax,
    /// The prefix is longer than the address.
    #[error("prefix length out of range")]
    Prefix,
    /// Bits after the prefix are set.
    #[error("host bits are set; write the network address")]
    HostBits,
}

impl IpNetwork {
    /// The network `addr/prefix`.
    ///
    /// # Errors
    ///
    /// [`ParseNetworkError::Prefix`] when `prefix` exceeds the address
    /// length, [`ParseNetworkError::HostBits`] when bits after it are set.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, ParseNetworkError> {
        let bits = max_prefix(addr);
        if prefix > bits {
            return Err(ParseNetworkError::Prefix);
        }
        if mask(addr, prefix) != addr {
            return Err(ParseNetworkError::HostBits);
        }
        Ok(Self { addr, prefix })
    }

    /// The network holding only `addr`.
    #[must_use]
    pub const fn host(addr: IpAddr) -> Self {
        Self {
            addr,
            prefix: max_prefix(addr),
        }
    }

    /// Network address.
    #[must_use]
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Prefix length in bits.
    #[must_use]
    pub const fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Whether `addr` is inside. IPv4-mapped IPv6 addresses count as the
    /// IPv4 address they carry.
    #[must_use]
    pub fn contains(&self, addr: IpAddr) -> bool {
        let addr = addr.to_canonical();
        let same_family = matches!(
            (self.addr, addr),
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
        );
        same_family && mask(addr, self.prefix) == self.addr
    }
}

const fn max_prefix(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// `addr` with the bits after `prefix` cleared.
fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let kept = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            IpAddr::from((bits & kept).to_be_bytes())
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let kept = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            IpAddr::from((bits & kept).to_be_bytes())
        }
    }
}

impl TryFrom<(IpAddr, u8)> for IpNetwork {
    type Error = ParseNetworkError;

    fn try_from((addr, prefix): (IpAddr, u8)) -> Result<Self, Self::Error> {
        Self::new(addr, prefix)
    }
}

impl From<IpNetwork> for (IpAddr, u8) {
    fn from(network: IpNetwork) -> Self {
        (network.addr, network.prefix)
    }
}

impl fmt::Display for IpNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for IpNetwork {
    type Err = ParseNetworkError;

    /// Parses `address/prefix`, or a bare address as a single host.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        match text.split_once('/') {
            Some((addr, prefix)) => {
                let addr: IpAddr = addr.parse().map_err(|_| ParseNetworkError::Syntax)?;
                if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ParseNetworkError::Syntax);
                }
                let prefix: u8 = prefix.parse().map_err(|_| ParseNetworkError::Prefix)?;
                Self::new(addr, prefix)
            }
            None => text
                .parse()
                .map(Self::host)
                .map_err(|_| ParseNetworkError::Syntax),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_round_trips_through_text() {
        let token = ApiToken::generate(LocalId::from([7; 16])).unwrap();
        let text = token.to_string();
        assert!(text.starts_with("aqt_"));
        assert_eq!(text.len(), API_TOKEN_PREFIX.len() + API_TOKEN_DIGITS);
        assert_eq!(text, text.to_ascii_lowercase());
        assert_eq!(text.parse::<ApiToken>().unwrap(), token);
    }

    #[test]
    fn typos_and_other_secrets_are_caught() {
        let token = ApiToken::generate(LocalId::from([7; 16])).unwrap();
        let mut text = token.to_string().into_bytes();
        let last = text.len() - 3;
        text[last] = if text[last] == b'a' { b'b' } else { b'a' };
        let text = String::from_utf8(text).unwrap();
        assert!(matches!(
            text.parse::<ApiToken>(),
            Err(ParseTokenError::Checksum | ParseTokenError::Encoding)
        ));
        assert_eq!("aq-abc".parse::<ApiToken>(), Err(ParseTokenError::Prefix));
        assert_eq!(
            "aqt_abc".parse::<ApiToken>(),
            Err(ParseTokenError::Encoding)
        );
        let other = ApiToken::generate(LocalId::from([7; 16])).unwrap();
        assert_ne!(token.secret().verifier(), other.secret().verifier());
        assert_eq!(token.secret().verifier(), token.secret().verifier());
    }

    #[test]
    fn debug_never_shows_the_secret() {
        let token = ApiToken::generate(LocalId::from([7; 16])).unwrap();
        let text = token.to_string();
        let debug = format!("{token:?} {:?}", token.secret());
        assert!(!debug.contains(&text[API_TOKEN_PREFIX.len()..]));
    }

    #[test]
    fn networks_parse_and_contain() {
        let net: IpNetwork = "203.0.113.0/24".parse().unwrap();
        assert!(net.contains("203.0.113.9".parse().unwrap()));
        assert!(net.contains("::ffff:203.0.113.9".parse().unwrap()));
        assert!(!net.contains("203.0.114.1".parse().unwrap()));
        assert!(!net.contains("2001:db8::1".parse().unwrap()));
        assert_eq!(net.to_string(), "203.0.113.0/24");
        let v6: IpNetwork = "2001:db8::/32".parse().unwrap();
        assert!(v6.contains("2001:db8:1::5".parse().unwrap()));
        let host: IpNetwork = "10.1.2.3".parse().unwrap();
        assert_eq!(host.prefix(), 32);
        let any: IpNetwork = "0.0.0.0/0".parse().unwrap();
        assert!(any.contains("198.51.100.1".parse().unwrap()));
        assert_eq!(
            "203.0.113.1/24".parse::<IpNetwork>(),
            Err(ParseNetworkError::HostBits)
        );
        assert_eq!(
            "203.0.113.0/33".parse::<IpNetwork>(),
            Err(ParseNetworkError::Prefix)
        );
        assert_eq!("nope".parse::<IpNetwork>(), Err(ParseNetworkError::Syntax));
        assert_eq!(
            "10.0.0.0/+8".parse::<IpNetwork>(),
            Err(ParseNetworkError::Syntax)
        );
    }
}
