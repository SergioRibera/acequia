//! ID tokens: JWS compact serialization verified against a provider's JWKS,
//! then the claims OIDC Core section 3.1.3.7 requires.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{Map, Value};

/// Clock skew tolerated on `exp`, `iat` and `nbf`, in seconds.
const SKEW_SECS: i64 = 60;

/// Oldest `iat` accepted: the token was just minted for this exchange.
const MAX_AGE_SECS: i64 = 600;

/// Longest ID token accepted.
const MAX_TOKEN_LEN: usize = 16 * 1024;

/// Why an ID token was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    /// Not three base64url parts of JSON.
    #[error("malformed ID token")]
    Malformed,
    /// The algorithm is not one this coordinator verifies (`none`, HMAC).
    #[error("ID token algorithm `{0}` is not accepted")]
    Algorithm(String),
    /// No key of the provider matches the token's `kid` and algorithm.
    #[error("no provider key matches the ID token")]
    UnknownKey,
    /// The signature does not verify.
    #[error("ID token signature does not verify")]
    Signature,
    /// `iss` is not the provider's issuer.
    #[error("ID token issuer does not match")]
    Issuer,
    /// `aud` does not name this coordinator's client id, or `azp` names
    /// another client.
    #[error("ID token audience does not match")]
    Audience,
    /// `exp` passed, `iat` is too old or in the future, or `nbf` is in the
    /// future.
    #[error("ID token expired or not yet valid")]
    Expired,
    /// `nonce` is not the one sent with the authorization request.
    #[error("ID token nonce does not match")]
    Nonce,
    /// `sub` is missing or not a usable account id.
    #[error("ID token has no usable subject")]
    Subject,
}

/// One key of a JWK set.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default, rename = "use")]
    usage: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

/// A JWK set (`jwks_uri`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct JwkSet {
    /// Its keys; unknown key types are skipped when verifying.
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

/// Signature algorithms accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    EdDsa,
}

impl Alg {
    fn parse(name: &str) -> Result<Self, JwtError> {
        Ok(match name {
            "RS256" => Self::Rs256,
            "RS384" => Self::Rs384,
            "RS512" => Self::Rs512,
            "PS256" => Self::Ps256,
            "PS384" => Self::Ps384,
            "PS512" => Self::Ps512,
            "ES256" => Self::Es256,
            "ES384" => Self::Es384,
            "EdDSA" => Self::EdDsa,
            other => return Err(JwtError::Algorithm(other.to_owned())),
        })
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }

    /// Whether `key` can verify this algorithm.
    fn fits(self, key: &Jwk) -> bool {
        let kind = match self {
            Self::Rs256 | Self::Rs384 | Self::Rs512 | Self::Ps256 | Self::Ps384 | Self::Ps512 => {
                key.kty == "RSA"
            }
            Self::Es256 => key.kty == "EC" && key.crv.as_deref() == Some("P-256"),
            Self::Es384 => key.kty == "EC" && key.crv.as_deref() == Some("P-384"),
            Self::EdDsa => key.kty == "OKP" && key.crv.as_deref() == Some("Ed25519"),
        };
        kind && key.alg.as_deref().is_none_or(|alg| alg == self.name())
            && key.usage.as_deref().is_none_or(|usage| usage == "sig")
    }

    fn verify(self, key: &Jwk, message: &[u8], sig: &[u8]) -> Result<(), JwtError> {
        let field = |value: &Option<String>| {
            value
                .as_deref()
                .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
                .ok_or(JwtError::UnknownKey)
        };
        let rsa = |params: &'static signature::RsaParameters| {
            let components = RsaPublicKeyComponents {
                n: field(&key.n)?,
                e: field(&key.e)?,
            };
            components
                .verify(params, message, sig)
                .map_err(|_| JwtError::Signature)
        };
        let point = |params: &'static dyn signature::VerificationAlgorithm| {
            let mut public = vec![0x04];
            public.extend(field(&key.x)?);
            public.extend(field(&key.y)?);
            UnparsedPublicKey::new(params, public)
                .verify(message, sig)
                .map_err(|_| JwtError::Signature)
        };
        match self {
            Self::Rs256 => rsa(&signature::RSA_PKCS1_2048_8192_SHA256),
            Self::Rs384 => rsa(&signature::RSA_PKCS1_2048_8192_SHA384),
            Self::Rs512 => rsa(&signature::RSA_PKCS1_2048_8192_SHA512),
            Self::Ps256 => rsa(&signature::RSA_PSS_2048_8192_SHA256),
            Self::Ps384 => rsa(&signature::RSA_PSS_2048_8192_SHA384),
            Self::Ps512 => rsa(&signature::RSA_PSS_2048_8192_SHA512),
            Self::Es256 => point(&signature::ECDSA_P256_SHA256_FIXED),
            Self::Es384 => point(&signature::ECDSA_P384_SHA384_FIXED),
            Self::EdDsa => UnparsedPublicKey::new(&signature::ED25519, field(&key.x)?)
                .verify(message, sig)
                .map_err(|_| JwtError::Signature),
        }
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

/// The header's key id, if any: whether a refreshed key set could help.
///
/// # Errors
///
/// [`JwtError::Malformed`].
pub fn key_id(token: &str) -> Result<Option<String>, JwtError> {
    let (header, _, _) = split(token)?;
    Ok(header.kid)
}

fn split(token: &str) -> Result<(Header, &str, Vec<u8>), JwtError> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(JwtError::Malformed);
    }
    let mut parts = token.split('.');
    let (Some(head), Some(body), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwtError::Malformed);
    };
    let header: Header = URL_SAFE_NO_PAD
        .decode(head)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or(JwtError::Malformed)?;
    let sig = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|_| JwtError::Malformed)?;
    Ok((header, &token[..head.len() + 1 + body.len()], sig))
}

/// Verifies `token`'s signature with a key of `keys` and returns its
/// claims.
///
/// # Errors
///
/// [`JwtError::Malformed`], [`JwtError::Algorithm`],
/// [`JwtError::UnknownKey`], [`JwtError::Signature`].
pub fn verify(token: &str, keys: &JwkSet) -> Result<Map<String, Value>, JwtError> {
    let (header, signed, sig) = split(token)?;
    let alg = Alg::parse(&header.alg)?;
    let candidates: Vec<&Jwk> = keys
        .keys
        .iter()
        .filter(|key| alg.fits(key))
        .filter(|key| match (&header.kid, &key.kid) {
            (Some(wanted), Some(kid)) => wanted == kid,
            (Some(_), None) | (None, _) => true,
        })
        .collect();
    if candidates.is_empty() {
        return Err(JwtError::UnknownKey);
    }
    if !candidates
        .iter()
        .any(|key| alg.verify(key, signed.as_bytes(), &sig).is_ok())
    {
        return Err(JwtError::Signature);
    }
    let body = signed.split('.').nth(1).ok_or(JwtError::Malformed)?;
    URL_SAFE_NO_PAD
        .decode(body)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or(JwtError::Malformed)
}

/// What the claims of an ID token must say.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// The provider's issuer.
    pub issuer: &'a str,
    /// This coordinator's client id.
    pub client_id: &'a str,
    /// The nonce sent with the authorization request.
    pub nonce: &'a str,
    /// Now, in Unix seconds.
    pub now: i64,
}

/// Checks `iss`, `aud`/`azp`, `exp`/`iat`/`nbf`, `nonce` and `sub`; returns
/// the subject.
///
/// # Errors
///
/// The [`JwtError`] of the first claim that fails.
pub fn check(claims: &Map<String, Value>, expected: Expected<'_>) -> Result<String, JwtError> {
    if claims.get("iss").and_then(Value::as_str) != Some(expected.issuer) {
        return Err(JwtError::Issuer);
    }
    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(aud)) => vec![aud.as_str()],
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
        _ => return Err(JwtError::Audience),
    };
    if !audiences.contains(&expected.client_id) {
        return Err(JwtError::Audience);
    }
    match claims.get("azp").and_then(Value::as_str) {
        Some(azp) if azp != expected.client_id => return Err(JwtError::Audience),
        None if audiences.len() > 1 => return Err(JwtError::Audience),
        Some(_) | None => {}
    }
    let time = |name| claims.get(name).and_then(Value::as_i64);
    let exp = time("exp").ok_or(JwtError::Expired)?;
    if expected.now >= exp.saturating_add(SKEW_SECS) {
        return Err(JwtError::Expired);
    }
    if let Some(iat) = time("iat")
        && (iat > expected.now.saturating_add(SKEW_SECS)
            || iat < expected.now.saturating_sub(MAX_AGE_SECS))
    {
        return Err(JwtError::Expired);
    }
    if let Some(nbf) = time("nbf")
        && nbf > expected.now.saturating_add(SKEW_SECS)
    {
        return Err(JwtError::Expired);
    }
    let nonce = claims.get("nonce").and_then(Value::as_str);
    // Both are random tokens of the same length; a timing difference
    // reveals nothing an attacker can use, but compare in full anyway.
    if nonce.is_none_or(|nonce| !constant_eq(nonce.as_bytes(), expected.nonce.as_bytes())) {
        return Err(JwtError::Nonce);
    }
    match claims.get("sub").and_then(Value::as_str) {
        Some(sub) if !sub.is_empty() && sub.len() <= 255 && !sub.chars().any(char::is_control) => {
            Ok(sub.to_owned())
        }
        _ => Err(JwtError::Subject),
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
