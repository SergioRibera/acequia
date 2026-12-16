//! Self-service enrollment: signing in with an identity provider and
//! joining an open network.
//!
//! The coordinator is the OIDC client of every provider (it holds the client
//! secret); a node only carries the browser round trip:
//!
//! 1. The app reserves a callback with the platform's web-auth plugin (a
//!    loopback `http://127.0.0.1:<port>/…` listener on desktop, the
//!    `acequia://auth/…` scheme on phones) and mints its own `state` and
//!    PKCE pair.
//! 2. The node sends [`LoginCall::Start`] with that redirect, `state` and
//!    challenge. The coordinator stores a pending login bound to the
//!    session's static key and answers with the provider's authorization
//!    URL (its own `state`, `nonce` and PKCE towards the provider, and its
//!    public `https://<web host>/auth/callback` as `redirect_uri`).
//! 3. The provider sends the browser to the coordinator, which exchanges
//!    the code, validates the ID token and redirects the browser to the
//!    app's redirect with a one-time [`LoginCode`] and the app's `state`.
//! 4. The node presents the code with the app's PKCE verifier
//!    ([`LoginProof`]): in [`super::ClientMessage::Enroll`] to register a
//!    new device, or in [`LoginCall::Finish`] to link the identity to the
//!    owner of an already registered device (claiming a placeholder).
//!
//! The code is useless to anyone else: it is bound to the static key that
//! started the login and to the app's verifier.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::RequestId;
use crate::{DeviceName, DevicePublicKey, UserId};

/// Scheme of app redirects on platforms without a loopback listener.
pub const APP_REDIRECT_SCHEME: &str = "acequia";

/// Host of app redirects in the app scheme (`acequia://auth/…`).
pub const APP_REDIRECT_HOST: &str = "auth";

/// How new devices may join the organization.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub enum EnrollmentMode {
    /// Only with an invite issued by an admin. A provider login reaches
    /// only accounts the organization already knows.
    #[default]
    Invite,
    /// Also by signing in with one of the organization's providers: a new
    /// account is created for an identity the providers' filters admit.
    Providers,
    /// Also without anything: a device joins under a fresh guest account.
    /// Provider logins work as in [`Self::Providers`].
    Open,
}

impl EnrollmentMode {
    /// Whether a provider login may create an account.
    #[must_use]
    pub const fn creates_accounts(self) -> bool {
        matches!(self, Self::Providers | Self::Open)
    }
}

/// Identifier of a configured provider: 1 to 32 lowercase ASCII letters,
/// digits or `-`, not starting with `-`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProviderId(String);

/// The text is not a provider id.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("provider ids are 1-32 lowercase letters, digits or `-`, not starting with `-`")]
pub struct ProviderIdError;

impl ProviderId {
    /// Longest id.
    pub const MAX_LEN: usize = 32;

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProviderId {
    type Error = ProviderIdError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let valid = !text.is_empty()
            && text.len() <= Self::MAX_LEN
            && !text.starts_with('-')
            && text
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if valid {
            Ok(Self(text))
        } else {
            Err(ProviderIdError)
        }
    }
}

impl TryFrom<&str> for ProviderId {
    type Error = ProviderIdError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        Self::try_from(text.to_owned())
    }
}

impl std::str::FromStr for ProviderId {
    type Err = ProviderIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::try_from(text)
    }
}

impl From<ProviderId> for String {
    fn from(id: ProviderId) -> Self {
        id.0
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Display name of a provider: 1 to 64 bytes of text without control
/// characters.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProviderName(String);

/// The text is not a provider display name.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("provider names are 1-64 bytes without control characters")]
pub struct ProviderNameError;

impl ProviderName {
    /// Longest name, in bytes.
    pub const MAX_LEN: usize = 64;

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProviderName {
    type Error = ProviderNameError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        let valid = !text.trim().is_empty()
            && text.len() <= Self::MAX_LEN
            && !text.chars().any(char::is_control);
        if valid {
            Ok(Self(text))
        } else {
            Err(ProviderNameError)
        }
    }
}

impl From<ProviderName> for String {
    fn from(name: ProviderName) -> Self {
        name.0
    }
}

impl fmt::Display for ProviderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A provider a person may sign in with.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ProviderInfo {
    /// What [`LoginStart::provider`] names.
    pub id: ProviderId,
    /// What the sign-in button says.
    pub name: ProviderName,
}

/// How devices may join, answered to [`LoginCall::Enrollment`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct EnrollmentInfo {
    /// The organization's enrollment mode.
    pub mode: EnrollmentMode,
    /// The providers people may sign in with, in the configured order.
    pub providers: Vec<ProviderInfo>,
    /// Whether devices that join by themselves wait for an admin's
    /// approval.
    pub approval: bool,
}

/// Where the coordinator sends the browser back to, on the device: a
/// loopback listener (`http://127.0.0.1:<port>/<path>` or
/// `http://[::1]:<port>/<path>`, RFC 8252 section 7.3) or the app scheme
/// (`acequia://auth/<path>`). Nothing else: a redirect to any other place
/// would hand the login code to whoever serves it.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct LoginRedirect(String);

/// The redirect is neither a loopback nor an app-scheme callback.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error(
    "login redirects are http://127.0.0.1:<port>/<path>, http://[::1]:<port>/<path> or acequia://auth/<path>"
)]
pub struct LoginRedirectError;

impl LoginRedirect {
    /// Longest redirect.
    pub const MAX_LEN: usize = 160;

    /// The redirect.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether it is a loopback listener.
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        self.0.starts_with("http://")
    }
}

impl TryFrom<String> for LoginRedirect {
    type Error = LoginRedirectError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        if text.len() > Self::MAX_LEN {
            return Err(LoginRedirectError);
        }
        let path = if let Some(rest) = text.strip_prefix("http://") {
            let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
            let port = authority
                .strip_prefix("127.0.0.1:")
                .or_else(|| authority.strip_prefix("[::1]:"))
                .ok_or(LoginRedirectError)?;
            let valid_port = !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|port| port != 0);
            if !valid_port {
                return Err(LoginRedirectError);
            }
            path
        } else {
            let prefix = format!("{APP_REDIRECT_SCHEME}://{APP_REDIRECT_HOST}");
            text.strip_prefix(&prefix).ok_or(LoginRedirectError)?
        };
        // A path of unreserved characters only: no query, fragment, user
        // info or percent escapes for the coordinator to get wrong.
        let valid_path = path.starts_with('/')
            && path.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~')
            });
        if valid_path {
            Ok(Self(text))
        } else {
            Err(LoginRedirectError)
        }
    }
}

impl TryFrom<&str> for LoginRedirect {
    type Error = LoginRedirectError;

    fn try_from(text: &str) -> Result<Self, Self::Error> {
        Self::try_from(text.to_owned())
    }
}

impl From<LoginRedirect> for String {
    fn from(redirect: LoginRedirect) -> Self {
        redirect.0
    }
}

impl fmt::Display for LoginRedirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Defines a token of URL-unreserved characters with a length range whose
/// `Debug` hides it.
macro_rules! token {
    ($(#[$doc:meta])* $name:ident, $min:expr, $max:expr, $what:literal) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Shortest value.
            pub const MIN_LEN: usize = $min;
            /// Longest value.
            pub const MAX_LEN: usize = $max;

            /// The value.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = TokenError;

            fn try_from(text: String) -> Result<Self, Self::Error> {
                let valid = (Self::MIN_LEN..=Self::MAX_LEN).contains(&text.len())
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
                if valid {
                    Ok(Self(text))
                } else {
                    Err(TokenError { what: $what })
                }
            }
        }

        impl TryFrom<&str> for $name {
            type Error = TokenError;

            fn try_from(text: &str) -> Result<Self, Self::Error> {
                Self::try_from(text.to_owned())
            }
        }

        impl From<$name> for String {
            fn from(token: $name) -> Self {
                token.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

/// A login token is malformed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("malformed {what}")]
pub struct TokenError {
    /// Which token.
    pub what: &'static str,
}

token!(
    /// The app's `state` for its callback, echoed back to it.
    AppState,
    16,
    128,
    "login state"
);
token!(
    /// PKCE S256 challenge of the app's verifier: base64url of its SHA-256.
    PkceChallenge,
    43,
    43,
    "PKCE challenge"
);
token!(
    /// PKCE verifier (RFC 7636): 43 to 128 unreserved characters. A secret.
    PkceVerifier,
    43,
    128,
    "PKCE verifier"
);
token!(
    /// One-time code the coordinator hands the app once the provider
    /// vouched for the person. A secret.
    LoginCode,
    43,
    64,
    "login code"
);

/// Starts a login with a provider.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LoginStart {
    /// The provider.
    pub provider: ProviderId,
    /// Where the browser returns on the device.
    pub redirect: LoginRedirect,
    /// The app's `state`, returned with the code.
    pub state: AppState,
    /// The app's PKCE challenge; the code is redeemed only with its
    /// verifier.
    pub challenge: PkceChallenge,
}

/// The authorization page to open.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStarted {
    /// The provider's authorization URL (`https`).
    pub url: String,
    /// Seconds the login stays valid.
    pub expires_in: u32,
    /// Origin of the coordinator's callback (`https://<web host>`): the
    /// `iss` the app's callback carries.
    pub issuer: String,
}

impl fmt::Debug for LoginStarted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The URL carries state and nonce.
        f.debug_struct("LoginStarted")
            .field("expires_in", &self.expires_in)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// Proof of a finished provider login.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LoginProof {
    /// The code the app's callback received.
    pub code: LoginCode,
    /// The app's PKCE verifier.
    pub verifier: PkceVerifier,
}

/// A login call, answered without identifying the session: before
/// registration (a session that sends nothing else) or by an identified
/// device (linking an identity to its owner).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum LoginCall {
    /// How devices may join ([`LoginReply::Enrollment`]).
    Enrollment,
    /// Starts a provider login ([`LoginReply::Started`]).
    Start(LoginStart),
    /// Links the identity of a finished login to the owner of the
    /// session's device ([`LoginReply::Linked`]); identified sessions only.
    Finish(LoginProof),
}

/// One login call.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LoginRequest {
    /// Correlates the answer.
    pub id: RequestId,
    /// What is asked.
    pub call: LoginCall,
}

/// The device's owner after [`LoginCall::Finish`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LoginLinked {
    /// The owner now: the account bound to the identity.
    pub owner: UserId,
    /// Whether a guest account was converted or merged into it.
    pub claimed: bool,
}

/// What a login call gave.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum LoginReply {
    /// For [`LoginCall::Enrollment`].
    Enrollment(EnrollmentInfo),
    /// For [`LoginCall::Start`].
    Started(LoginStarted),
    /// For [`LoginCall::Finish`].
    Linked(LoginLinked),
}

/// Why a login or a self-service registration was refused.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize, thiserror::Error)]
pub enum LoginRejection {
    /// No provider has this id.
    #[error("unknown provider")]
    UnknownProvider,
    /// The organization does not let devices join this way.
    #[error("this network does not accept devices this way")]
    Closed,
    /// No login matches the code, the verifier or the device key; or the
    /// code was used.
    #[error("invalid login")]
    Invalid,
    /// The login took too long.
    #[error("the login expired")]
    Expired,
    /// The browser has not come back from the provider yet.
    #[error("the login is not finished")]
    NotFinished,
    /// The provider's account is outside what the organization admits
    /// (domain or claim filters).
    #[error("this account is not admitted")]
    NotAllowed,
    /// The identity has no account and the organization creates none
    /// (invite mode).
    #[error("no account for this identity")]
    NoAccount,
    /// The device's owner is bound to another identity.
    #[error("the device belongs to another account")]
    AlreadyLinked,
    /// The account reached its device limit.
    #[error("too many devices")]
    TooManyDevices,
    /// The provider refused or failed (token exchange, ID token).
    #[error("the provider failed")]
    ProviderFailed,
    /// Too many attempts; retry later.
    #[error("too many attempts")]
    Limited,
    /// The coordinator cannot run logins (no public web address).
    #[error("sign-in is not available")]
    Unavailable,
    /// The coordinator failed; retry later.
    #[error("coordinator error; retry later")]
    Internal,
}

/// The answer to a [`LoginRequest`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LoginResponse {
    /// The request.
    pub id: RequestId,
    /// What it gave.
    pub result: Result<LoginReply, LoginRejection>,
}

/// How a device registers without an invite.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum EnrollVia {
    /// Open enrollment: a fresh guest account.
    Open,
    /// A finished provider login: the identity's account.
    Login(LoginProof),
}

/// Registers the sending device without an invite
/// ([`super::ServerMessage::Registered`]).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Enroll {
    /// How.
    pub via: EnrollVia,
    /// Host name the device asks for.
    pub name: DeviceName,
    /// The device's data-plane public key; must be the session's key.
    pub public_key: DevicePublicKey,
    /// Outbound peers the node accepts ahead of time.
    pub outbound_budget: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirects_are_loopback_or_the_app_scheme() {
        for good in [
            "http://127.0.0.1:49152/callback",
            "http://[::1]:8080/a/b-c",
            "acequia://auth/callback",
        ] {
            assert!(LoginRedirect::try_from(good).is_ok(), "{good}");
        }
        for bad in [
            "https://127.0.0.1:1/cb",
            "http://localhost:80/cb",
            "http://127.0.0.1/cb",
            "http://127.0.0.1:0/cb",
            "http://127.0.0.1:99999/cb",
            "http://127.0.0.1:80",
            "http://127.0.0.1:80/cb?x=1",
            "http://127.0.0.1:80@evil.example/cb",
            "http://127.0.0.1:80/cb#f",
            "acequia://join/cb",
            "acequia://auth.evil/cb",
            "acequia://auth",
            "evil://auth/cb",
        ] {
            assert!(LoginRedirect::try_from(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tokens_check_length_and_alphabet() {
        assert!(PkceChallenge::try_from("a".repeat(43)).is_ok());
        assert!(PkceChallenge::try_from("a".repeat(42)).is_err());
        assert!(AppState::try_from("a b".repeat(8)).is_err());
        assert_eq!(
            format!("{:?}", LoginCode::try_from("x".repeat(43)).unwrap()),
            "LoginCode(..)"
        );
        assert!(ProviderId::try_from("google").is_ok());
        assert!(ProviderId::try_from("-x").is_err());
        assert!(ProviderId::try_from("Google").is_err());
    }
}
