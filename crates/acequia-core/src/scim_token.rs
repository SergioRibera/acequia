//! The bearer token of the organization's directory (SCIM).
//!
//! Built like an [`ApiToken`](crate::ApiToken), with a prefix and
//! derivation contexts of its own: neither is ever good where the other is
//! asked for.
//!
//! Text form: `aqs_` followed by the unpadded lowercase base32 (RFC 4648)
//! of selector (16 bytes), secret (20 bytes) and a 4-byte BLAKE3 checksum.

use std::fmt;
use std::str::FromStr;

use zeroize::Zeroize;

use crate::{LocalId, TokenVerifier, bytes};

/// Context string of the verifier derivation.
const VERIFIER_CONTEXT: &str = "acequia 2026-12-16 scim token verifier";
/// Context string of the typo-detecting checksum in the text form.
const CHECKSUM_CONTEXT: &str = "acequia 2026-12-16 scim token checksum";
/// Prefix of the text form.
pub const SCIM_TOKEN_PREFIX: &str = "aqs_";
const SECRET_LEN: usize = 20;
const CHECKSUM_LEN: usize = 4;
const PAYLOAD_LEN: usize = 16 + SECRET_LEN + CHECKSUM_LEN;
/// Base32 digits after the prefix.
const DIGITS: usize = 64;

/// The directory's token: the connection it belongs to and 160 random bits.
/// Shown once, when the directory is connected or its token replaced.
#[derive(Clone, PartialEq, Eq)]
pub struct ScimToken {
    connection: LocalId,
    secret: [u8; SECRET_LEN],
}

/// Why text is not a directory token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseScimTokenError {
    /// The text does not start with `aqs_`.
    #[error("directory tokens start with `aqs_`")]
    Prefix,
    /// The text is not base32 of the right length.
    #[error("directory token is malformed")]
    Encoding,
    /// The checksum does not match: the token was mistyped or truncated.
    #[error("directory token checksum does not match")]
    Checksum,
}

impl ScimToken {
    /// A fresh token for the directory connection `connection`.
    ///
    /// # Errors
    ///
    /// Fails when the operating system cannot provide randomness.
    pub fn generate(connection: LocalId) -> Result<Self, getrandom::Error> {
        let mut secret = [0; SECRET_LEN];
        getrandom::fill(&mut secret)?;
        Ok(Self { connection, secret })
    }

    /// The connection this token belongs to.
    #[must_use]
    pub const fn connection(&self) -> LocalId {
        self.connection
    }

    /// What the coordinator stores in place of the secret.
    #[must_use]
    pub fn verifier(&self) -> TokenVerifier {
        TokenVerifier::from(blake3::derive_key(VERIFIER_CONTEXT, &self.secret))
    }

    fn checksum(&self) -> [u8; CHECKSUM_LEN] {
        let mut hasher = blake3::Hasher::new_derive_key(CHECKSUM_CONTEXT);
        hasher.update(self.connection.as_bytes());
        hasher.update(&self.secret);
        let mut out = [0; CHECKSUM_LEN];
        out.copy_from_slice(&hasher.finalize().as_bytes()[..CHECKSUM_LEN]);
        out
    }
}

impl Drop for ScimToken {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl fmt::Display for ScimToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut payload = Vec::with_capacity(PAYLOAD_LEN);
        payload.extend_from_slice(self.connection.as_bytes());
        payload.extend_from_slice(&self.secret);
        payload.extend_from_slice(&self.checksum());
        let mut encoded = bytes::base32_encode(&payload);
        payload.zeroize();
        let written = f
            .write_str(SCIM_TOKEN_PREFIX)
            .and_then(|()| f.write_str(&encoded));
        encoded.zeroize();
        written
    }
}

impl fmt::Debug for ScimToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScimToken")
            .field("connection", &self.connection)
            .finish_non_exhaustive()
    }
}

impl FromStr for ScimToken {
    type Err = ParseScimTokenError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let body = text
            .strip_prefix(SCIM_TOKEN_PREFIX)
            .ok_or(ParseScimTokenError::Prefix)?;
        if body.len() != DIGITS {
            return Err(ParseScimTokenError::Encoding);
        }
        let mut payload = bytes::base32_decode(body).ok_or(ParseScimTokenError::Encoding)?;
        let parsed = parse_payload(&payload);
        payload.zeroize();
        parsed
    }
}

fn parse_payload(payload: &[u8]) -> Result<ScimToken, ParseScimTokenError> {
    if payload.len() != PAYLOAD_LEN {
        return Err(ParseScimTokenError::Encoding);
    }
    let (connection, rest) = payload.split_at(16);
    let (secret, checksum) = rest.split_at(SECRET_LEN);
    let connection = <[u8; 16]>::try_from(connection).map_err(|_| ParseScimTokenError::Encoding)?;
    let secret = secret
        .try_into()
        .map_err(|_| ParseScimTokenError::Encoding)?;
    let token = ScimToken {
        connection: LocalId::from(connection),
        secret,
    };
    if token.checksum() != checksum {
        return Err(ParseScimTokenError::Checksum);
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ApiToken;

    #[test]
    fn it_round_trips_and_is_no_api_token() {
        let token = ScimToken::generate(LocalId::from([7; 16])).unwrap();
        let text = token.to_string();
        assert!(text.starts_with("aqs_"));
        assert_eq!(text.parse::<ScimToken>().unwrap(), token);
        text.parse::<ApiToken>().unwrap_err();
        // The same bytes under the other prefix are not one either.
        text.replace("aqs_", "aqt_")
            .parse::<ApiToken>()
            .unwrap_err();
        assert!(!format!("{token:?}").contains(&text[4..]));
    }

    #[test]
    fn typos_are_caught() {
        let text = ScimToken::generate(LocalId::from([7; 16]))
            .unwrap()
            .to_string();
        let last = if text.ends_with('a') { "b" } else { "a" };
        let typo = format!("{}{last}", &text[..text.len() - 1]);
        typo.parse::<ScimToken>().unwrap_err();
        assert_eq!(
            "aqs_abc".parse::<ScimToken>(),
            Err(ParseScimTokenError::Encoding)
        );
        assert_eq!("abc".parse::<ScimToken>(), Err(ParseScimTokenError::Prefix));
    }
}
