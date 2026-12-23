//! The coordinator as the confidential client of identity providers
//! (authorization code flow): `OpenID` Connect issuers, whose ID token names
//! the account, and plain OAuth 2.0 servers without ID tokens (GitHub,
//! GitLab, Discord, any server with a user endpoint), whose user endpoint
//! does ([`oauth2`]).
//!
//! Each configured `OpenID` provider is discovered from its issuer
//! (`/.well-known/openid-configuration`, cached for an hour); its signing
//! keys come from `jwks_uri`, cached for an hour and fetched again when a
//! token names a key the cache does not hold (at most once a minute). The
//! coordinator talks to providers only from the callback handler: it
//! exchanges the code with its client secret and the PKCE verifier,
//! verifies the ID token and applies the provider's filters. Nothing it
//! fetches follows redirects or goes through a proxy, every response is
//! capped, and token and user answers must be JSON.

pub mod jwt;
pub mod oauth2;
#[cfg(feature = "testing")]
pub mod testing;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use acequia_core::control::admin::IdentityProviderView;
use acequia_core::control::{LoginRejection, ProviderId, ProviderInfo, ProviderName};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use self::jwt::{Expected, JwkSet, JwtError};
use self::oauth2::OAuth2Settings;

/// How long discovery documents and key sets are reused.
const CACHE_TTL: Duration = Duration::from_secs(3600);

/// Shortest interval between two key set fetches of one provider when a
/// token names an unknown key.
const JWKS_REFRESH_MIN: Duration = Duration::from_secs(60);

/// Largest provider response read.
const MAX_RESPONSE: usize = 1024 * 1024;

/// Time a provider request may take.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Scopes asked for when an `OpenID` provider configures none.
const DEFAULT_SCOPES: [&str; 3] = ["openid", "email", "profile"];

/// What the coordinator calls itself in provider requests (GitHub's API
/// refuses requests without a `User-Agent`).
const USER_AGENT: &str = "acequia-coordinator";

/// A client secret; never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientSecret(Zeroizing<String>);

impl ClientSecret {
    /// The secret.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for ClientSecret {
    fn from(secret: String) -> Self {
        Self(Zeroizing::new(secret))
    }
}

impl fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientSecret(..)")
    }
}

/// One provider as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderSettings {
    /// What nodes name it by.
    pub id: ProviderId,
    /// What the sign-in button says.
    pub name: ProviderName,
    /// The coordinator's client id at the provider.
    pub client_id: String,
    /// The coordinator's client secret at the provider.
    pub client_secret: ClientSecret,
    /// Scopes asked for. `OpenID`: `openid` is always added, and none
    /// means `openid email profile`; OAuth 2.0: exactly these.
    pub scopes: Vec<String>,
    /// Claims an account must carry (ID token claims, or top-level fields
    /// of an OAuth 2.0 user endpoint's answer): each claim must hold (or,
    /// for a list, contain) one of the values.
    pub required_claims: BTreeMap<String, Vec<String>>,
    /// How the provider says who signed in.
    pub protocol: Protocol,
}

/// How a provider says who signed in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// An `OpenID` Connect issuer: the ID token's `sub`.
    Oidc(OidcIssuer),
    /// A plain OAuth 2.0 server: a field of its user endpoint's answer.
    OAuth2(OAuth2Settings),
}

impl Protocol {
    /// What accounts name the provider by: the issuer, or the namespace of
    /// an OAuth 2.0 server.
    #[must_use]
    pub fn namespace(&self) -> &str {
        match self {
            Self::Oidc(oidc) => &oidc.issuer,
            Self::OAuth2(oauth2) => &oauth2.namespace,
        }
    }
}

/// An `OpenID` Connect issuer as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcIssuer {
    /// The issuer, exactly as its ID tokens carry it (`https://…`; plain
    /// `http` only on a loopback address, for tests).
    pub issuer: String,
    /// When not empty, only accounts with a verified `email` in one of
    /// these domains (lowercase) are admitted.
    pub allowed_domains: Vec<String>,
}

/// How the client authenticates at a token endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenAuth {
    /// HTTP Basic, both parts form-encoded first (`client_secret_basic`).
    #[default]
    Basic,
    /// `client_id` and `client_secret` in the form (`client_secret_post`).
    Post,
}

/// Whether `issuer` is an acceptable issuer URL.
#[must_use]
pub fn valid_issuer(issuer: &str) -> bool {
    let Ok(url) = url::Url::parse(issuer) else {
        return false;
    };
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name == "localhost",
        None => false,
    };
    let scheme = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    scheme
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

/// Whether `url` is an acceptable provider endpoint: like an issuer
/// ([`valid_issuer`]), but a query is allowed.
#[must_use]
pub fn valid_endpoint(url: &str) -> bool {
    let Ok(mut parsed) = url::Url::parse(url) else {
        return false;
    };
    parsed.set_query(None);
    valid_issuer(parsed.as_str()) && !url.contains('#')
}

/// The identity a provider vouched for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIdentity {
    /// The namespace of `subject`: the issuer of an `OpenID` provider, the
    /// configured namespace of an OAuth 2.0 one.
    pub issuer: String,
    /// The account's stable id in that namespace.
    pub subject: String,
    /// A name for a new account (`preferred_username`, `name` or the local
    /// part of `email`; an OAuth 2.0 provider's login, name or email
    /// fields).
    pub display: Option<String>,
}

/// Why a provider login failed on the coordinator's side.
#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// The HTTP client could not be built.
    #[error("cannot build the HTTP client: {0}")]
    Client(String),
    /// No provider has this id.
    #[error("unknown provider")]
    UnknownProvider,
    /// The provider could not be reached or answered badly.
    #[error("provider {provider}: {what}")]
    Provider {
        /// The provider.
        provider: ProviderId,
        /// What failed (never a secret, a code or a token).
        what: String,
    },
    /// The ID token was refused.
    #[error("provider {provider}: {source}")]
    Token {
        /// The provider.
        provider: ProviderId,
        /// Why.
        #[source]
        source: JwtError,
    },
    /// The account is outside the provider's filters.
    #[error("provider {provider}: account not admitted ({why})")]
    NotAllowed {
        /// The provider.
        provider: ProviderId,
        /// Which filter.
        why: &'static str,
    },
    /// An OAuth 2.0 user endpoint answered without a usable account id.
    #[error("provider {provider}: the user endpoint carries no usable `{field}`")]
    NoIdentity {
        /// The provider.
        provider: ProviderId,
        /// The configured id field.
        field: String,
    },
}

impl OidcError {
    /// What the node is told.
    #[must_use]
    pub const fn rejection(&self) -> LoginRejection {
        match self {
            Self::UnknownProvider => LoginRejection::UnknownProvider,
            Self::NotAllowed { .. } => LoginRejection::NotAllowed,
            Self::Client(_)
            | Self::Provider { .. }
            | Self::Token { .. }
            | Self::NoIdentity { .. } => LoginRejection::ProviderFailed,
        }
    }
}

/// What the coordinator sends to the provider's authorization endpoint.
#[derive(Debug, Clone, Copy)]
pub struct Authorize<'a> {
    /// State of this login.
    pub state: &'a str,
    /// Nonce the ID token must carry (`OpenID` only).
    pub nonce: &'a str,
    /// The coordinator's PKCE challenge (S256), sent unless an OAuth 2.0
    /// provider is configured without PKCE.
    pub challenge: &'a str,
}

/// The provider's metadata the coordinator uses.
#[derive(Debug, Clone, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// A value fetched at some instant.
#[derive(Debug, Clone)]
struct Cached<T> {
    value: Arc<T>,
    at: Instant,
}

#[derive(Debug)]
struct Provider {
    settings: ProviderSettings,
    discovery: Mutex<Option<Cached<Discovery>>>,
    jwks: Mutex<Option<Cached<JwkSet>>>,
}

/// Every configured provider and the HTTP client that reaches them.
#[derive(Debug)]
pub struct Oidc {
    providers: Vec<Provider>,
    http: reqwest::Client,
    redirect_uri: String,
}

impl Oidc {
    /// The providers in `settings`, reached with redirects to
    /// `redirect_uri` (the coordinator's public `…/auth/callback`).
    ///
    /// # Errors
    ///
    /// [`OidcError::Client`] when the HTTP client cannot be built.
    pub fn new(settings: Vec<ProviderSettings>, redirect_uri: String) -> Result<Self, OidcError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(USER_AGENT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|error| OidcError::Client(error.without_url().to_string()))?;
        Ok(Self {
            providers: settings
                .into_iter()
                .map(|settings| Provider {
                    settings,
                    discovery: Mutex::default(),
                    jwks: Mutex::default(),
                })
                .collect(),
            http,
            redirect_uri,
        })
    }

    /// The providers, in the configured order.
    #[must_use]
    pub fn providers(&self) -> Vec<ProviderInfo> {
        self.providers
            .iter()
            .map(|provider| ProviderInfo {
                id: provider.settings.id.clone(),
                name: provider.settings.name.clone(),
            })
            .collect()
    }

    /// The providers for administrators, `users` still to be counted.
    pub(crate) fn views(&self) -> Vec<IdentityProviderView> {
        self.providers
            .iter()
            .map(|Provider { settings, .. }| IdentityProviderView {
                id: settings.id.clone(),
                name: settings.name.clone(),
                issuer: settings.protocol.namespace().to_owned(),
                domains: match &settings.protocol {
                    Protocol::Oidc(oidc) => oidc.allowed_domains.clone(),
                    Protocol::OAuth2(_) => Vec::new(),
                },
                users: 0,
            })
            .collect()
    }

    /// The configured name of the provider whose identities are recorded
    /// under `issuer` (an `OpenID` issuer, or an OAuth 2.0 namespace).
    #[must_use]
    pub fn name_of_issuer(&self, issuer: &str) -> Option<String> {
        self.providers
            .iter()
            .find(|provider| provider.settings.protocol.namespace() == issuer)
            .map(|provider| provider.settings.name.as_str().to_owned())
    }

    /// Whether `id` is configured.
    #[must_use]
    pub fn knows(&self, id: &ProviderId) -> bool {
        self.find(id).is_ok()
    }

    /// The `redirect_uri` registered at every provider.
    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    fn find(&self, id: &ProviderId) -> Result<&Provider, OidcError> {
        self.providers
            .iter()
            .find(|provider| &provider.settings.id == id)
            .ok_or(OidcError::UnknownProvider)
    }

    /// The authorization URL of provider `id` for one login.
    ///
    /// # Errors
    ///
    /// [`OidcError::UnknownProvider`], [`OidcError::Provider`] when the
    /// provider cannot be discovered.
    pub async fn authorize_url(
        &self,
        id: &ProviderId,
        request: Authorize<'_>,
    ) -> Result<String, OidcError> {
        let provider = self.find(id)?;
        match &provider.settings.protocol {
            Protocol::Oidc(issuer) => self.authorize_oidc(provider, issuer, request).await,
            Protocol::OAuth2(oauth2) => self.authorize_oauth2(provider, oauth2, request),
        }
    }

    async fn authorize_oidc(
        &self,
        provider: &Provider,
        issuer: &OidcIssuer,
        request: Authorize<'_>,
    ) -> Result<String, OidcError> {
        let discovery = self.discovery(provider, issuer).await?;
        let mut url = url::Url::parse(&discovery.authorization_endpoint)
            .map_err(|_| provider.failed("invalid authorization endpoint"))?;
        let mut scopes = vec!["openid".to_owned()];
        if provider.settings.scopes.is_empty() {
            scopes.extend(DEFAULT_SCOPES.iter().skip(1).map(|&scope| scope.to_owned()));
        } else {
            scopes.extend(
                provider
                    .settings
                    .scopes
                    .iter()
                    .filter(|scope| scope.as_str() != "openid")
                    .cloned(),
            );
        }
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &provider.settings.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", request.state)
            .append_pair("nonce", request.nonce)
            .append_pair("code_challenge", request.challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(url.into())
    }

    /// Exchanges `code` at provider `id`, verifies the ID token against
    /// `nonce` at `now` (Unix seconds) and applies the provider's filters.
    ///
    /// # Errors
    ///
    /// [`OidcError`].
    pub async fn exchange(
        &self,
        id: &ProviderId,
        code: &str,
        verifier: &str,
        nonce: &str,
        now: i64,
    ) -> Result<VerifiedIdentity, OidcError> {
        let provider = self.find(id)?;
        match &provider.settings.protocol {
            Protocol::Oidc(issuer) => {
                self.exchange_oidc(provider, issuer, code, verifier, nonce, now)
                    .await
            }
            Protocol::OAuth2(oauth2) => {
                self.exchange_oauth2(provider, oauth2, code, verifier).await
            }
        }
    }

    async fn exchange_oidc(
        &self,
        provider: &Provider,
        issuer: &OidcIssuer,
        code: &str,
        verifier: &str,
        nonce: &str,
        now: i64,
    ) -> Result<VerifiedIdentity, OidcError> {
        let discovery = self.discovery(provider, issuer).await?;
        let auth = if discovery
            .token_endpoint_auth_methods_supported
            .as_ref()
            .is_none_or(|methods| methods.iter().any(|method| method == "client_secret_basic"))
        {
            TokenAuth::Basic
        } else {
            TokenAuth::Post
        };
        let answer = self
            .token_request(
                provider,
                &discovery.token_endpoint,
                code,
                Some(verifier),
                auth,
            )
            .await?;
        let token = answer
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| provider.failed("token response carries no ID token"))?;
        let keys = self.jwks(provider, &discovery, false).await?;
        let claims = match jwt::verify(token, &keys) {
            Err(JwtError::UnknownKey) if jwt::key_id(token).ok().flatten().is_some() => {
                // The provider may have rotated its keys.
                let keys = self.jwks(provider, &discovery, true).await?;
                jwt::verify(token, &keys)
            }
            other => other,
        }
        .map_err(|source| provider.token_error(source))?;
        let subject = jwt::check(
            &claims,
            Expected {
                issuer: &issuer.issuer,
                client_id: &provider.settings.client_id,
                nonce,
                now,
            },
        )
        .map_err(|source| provider.token_error(source))?;
        provider.admit_domain(issuer, &claims)?;
        provider.admit_claims(&claims)?;
        Ok(VerifiedIdentity {
            issuer: issuer.issuer.clone(),
            subject,
            display: display_name(&claims),
        })
    }

    /// Reads the discovery document and the signing keys of every `OpenID`
    /// provider, whose issuer is given; there is nothing to read of the
    /// others.
    pub async fn check(&self) -> Vec<(ProviderId, Option<String>, Result<(), OidcError>)> {
        let mut checked = Vec::with_capacity(self.providers.len());
        for provider in &self.providers {
            let id = provider.settings.id.clone();
            checked.push(match &provider.settings.protocol {
                Protocol::Oidc(issuer) => {
                    let result = match self.discovery(provider, issuer).await {
                        Ok(found) => self.jwks(provider, &found, false).await.map(drop),
                        Err(error) => Err(error),
                    };
                    (id, Some(issuer.issuer.clone()), result)
                }
                Protocol::OAuth2(_) => (id, None, Ok(())),
            });
        }
        checked
    }

    async fn discovery(
        &self,
        provider: &Provider,
        issuer: &OidcIssuer,
    ) -> Result<Arc<Discovery>, OidcError> {
        if let Some(cached) = fresh(&provider.discovery) {
            return Ok(cached);
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.issuer.trim_end_matches('/')
        );
        let body = self.get(provider, &url).await?;
        let discovery: Discovery = serde_json::from_slice(&body)
            .map_err(|_| provider.failed("malformed discovery document"))?;
        if discovery.issuer != issuer.issuer {
            return Err(provider.failed("discovery issuer differs from the configured one"));
        }
        for endpoint in [
            &discovery.authorization_endpoint,
            &discovery.token_endpoint,
            &discovery.jwks_uri,
        ] {
            if !valid_issuer(endpoint) {
                return Err(provider.failed("discovery names an endpoint that is not https"));
            }
        }
        let value = Arc::new(discovery);
        *lock(&provider.discovery) = Some(Cached {
            value: Arc::clone(&value),
            at: Instant::now(),
        });
        Ok(value)
    }

    async fn jwks(
        &self,
        provider: &Provider,
        discovery: &Discovery,
        refresh: bool,
    ) -> Result<Arc<JwkSet>, OidcError> {
        {
            let cached = lock(&provider.jwks);
            if let Some(cached) = cached.as_ref() {
                let age = cached.at.elapsed();
                let usable = if refresh {
                    age < JWKS_REFRESH_MIN
                } else {
                    age < CACHE_TTL
                };
                if usable {
                    return Ok(Arc::clone(&cached.value));
                }
            }
        }
        let body = self.get(provider, &discovery.jwks_uri).await?;
        let keys: JwkSet =
            serde_json::from_slice(&body).map_err(|_| provider.failed("malformed key set"))?;
        let value = Arc::new(keys);
        *lock(&provider.jwks) = Some(Cached {
            value: Arc::clone(&value),
            at: Instant::now(),
        });
        Ok(value)
    }

    /// Exchanges `code` at `endpoint`; the PKCE `verifier` is sent when
    /// given. Answers the token response, a JSON object without `error`.
    async fn token_request(
        &self,
        provider: &Provider,
        endpoint: &str,
        code: &str,
        verifier: Option<&str>,
        auth: TokenAuth,
    ) -> Result<Map<String, Value>, OidcError> {
        let settings = &provider.settings;
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("code", code)
                .append_pair("redirect_uri", &self.redirect_uri);
            if let Some(verifier) = verifier {
                form.append_pair("code_verifier", verifier);
            }
            if auth == TokenAuth::Post {
                form.append_pair("client_id", &settings.client_id)
                    .append_pair("client_secret", settings.client_secret.expose());
            }
            Zeroizing::new(form.finish())
        };
        let mut request = self
            .http
            .post(endpoint)
            .header("accept", "application/json")
            .header("content-type", "application/x-www-form-urlencoded");
        if auth == TokenAuth::Basic {
            // RFC 6749 section 2.3.1: both parts form-encoded first.
            let encode = |text: &str| {
                url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>()
            };
            let credentials = Zeroizing::new(format!(
                "{}:{}",
                encode(&settings.client_id),
                encode(settings.client_secret.expose())
            ));
            let header =
                Zeroizing::new(format!("Basic {}", STANDARD.encode(credentials.as_bytes())));
            request = request.header("authorization", sensitive(&header)?);
        }
        let response = request
            .body(body.as_str().to_owned())
            .send()
            .await
            .map_err(|error| provider.failed(&format!("token request: {}", error.without_url())))?;
        let status = response.status();
        let json = is_json(response.headers());
        let body = Zeroizing::new(
            read_capped(response)
                .await
                .map_err(|what| provider.failed(&what))?,
        );
        let answer = serde_json::from_slice::<Map<String, Value>>(&body).ok();
        // GitHub answers a refused exchange with 200 and an `error` field.
        let error = answer
            .as_ref()
            .and_then(|map| map.get("error"))
            .map(|code| error_code(code.as_str().unwrap_or("?")));
        if !status.is_success() || error.is_some() {
            // The error code only: descriptions may echo input.
            return Err(provider.failed(&format!(
                "token endpoint answered {status} {}",
                error.unwrap_or_default()
            )));
        }
        if !json {
            return Err(provider.failed("token response is not JSON"));
        }
        answer.ok_or_else(|| provider.failed("malformed token response"))
    }

    async fn get(&self, provider: &Provider, url: &str) -> Result<Vec<u8>, OidcError> {
        let response = self
            .http
            .get(url)
            .header("accept", "application/json")
            .send()
            .await
            .map_err(|error| provider.failed(&format!("fetch: {}", error.without_url())))?;
        if !response.status().is_success() {
            return Err(provider.failed(&format!("fetch answered {}", response.status())));
        }
        read_capped(response)
            .await
            .map_err(|what| provider.failed(&what))
    }
}

impl Provider {
    fn failed(&self, what: &str) -> OidcError {
        OidcError::Provider {
            provider: self.settings.id.clone(),
            what: what.to_owned(),
        }
    }

    fn token_error(&self, source: JwtError) -> OidcError {
        OidcError::Token {
            provider: self.settings.id.clone(),
            source,
        }
    }

    /// Applies the domain filter of an `OpenID` provider.
    fn admit_domain(
        &self,
        issuer: &OidcIssuer,
        claims: &Map<String, Value>,
    ) -> Result<(), OidcError> {
        if issuer.allowed_domains.is_empty() {
            return Ok(());
        }
        let verified = match claims.get("email_verified") {
            Some(Value::Bool(verified)) => *verified,
            Some(Value::String(text)) => text == "true",
            _ => false,
        };
        if !verified {
            return Err(self.refuse("no verified email"));
        }
        let domain = claims
            .get("email")
            .and_then(Value::as_str)
            .and_then(|email| email.rsplit_once('@'))
            .map(|(_, domain)| domain.to_ascii_lowercase())
            .ok_or_else(|| self.refuse("no email"))?;
        if !issuer.allowed_domains.contains(&domain) {
            return Err(self.refuse("email domain"));
        }
        Ok(())
    }

    /// Applies `required_claims`.
    fn admit_claims(&self, claims: &Map<String, Value>) -> Result<(), OidcError> {
        for (claim, allowed) in &self.settings.required_claims {
            if !claims
                .get(claim)
                .is_some_and(|value| matches_any(value, allowed))
            {
                return Err(self.refuse("required claim"));
            }
        }
        Ok(())
    }

    fn refuse(&self, why: &'static str) -> OidcError {
        OidcError::NotAllowed {
            provider: self.settings.id.clone(),
            why,
        }
    }
}

/// Whether `value` is one of `allowed` or, as a list, contains one.
fn matches_any(value: &Value, allowed: &[String]) -> bool {
    let holds = |value: &Value| match value {
        Value::String(text) => allowed.contains(text),
        Value::Bool(flag) => allowed.contains(&flag.to_string()),
        Value::Number(number) => allowed.contains(&number.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => false,
    };
    match value {
        Value::Array(values) => values.iter().any(holds),
        value => holds(value),
    }
}

/// A provider's error code as logged: at most 64 visible ASCII characters.
fn error_code(code: &str) -> String {
    code.chars()
        .take(64)
        .filter(char::is_ascii_graphic)
        .collect()
}

/// Whether a response says it carries JSON (`application/json` or
/// `application/*+json`).
fn is_json(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|media| media.trim().to_ascii_lowercase())
        .is_some_and(|media| {
            media == "application/json"
                || media
                    .strip_prefix("application/")
                    .is_some_and(|sub| sub.ends_with("+json"))
        })
}

/// A header value holding a credential, marked sensitive so the HTTP stack
/// never prints it.
fn sensitive(value: &str) -> Result<reqwest::header::HeaderValue, OidcError> {
    let mut header = reqwest::header::HeaderValue::from_str(value)
        .map_err(|_| OidcError::Client("a credential is not a valid header value".to_owned()))?;
    header.set_sensitive(true);
    Ok(header)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn fresh<T>(cache: &Mutex<Option<Cached<T>>>) -> Option<Arc<T>> {
    lock(cache)
        .as_ref()
        .filter(|cached| cached.at.elapsed() < CACHE_TTL)
        .map(|cached| Arc::clone(&cached.value))
}

async fn read_capped(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_RESPONSE as u64)
    {
        return Err("response too large".to_owned());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| format!("read: {}", error.without_url()))?
    {
        if body.len() + chunk.len() > MAX_RESPONSE {
            return Err("response too large".to_owned());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A name for a new account from the claims.
fn display_name(claims: &Map<String, Value>) -> Option<String> {
    let text = |name| claims.get(name).and_then(Value::as_str).map(str::trim);
    text("preferred_username")
        .filter(|name| !name.is_empty())
        .or_else(|| text("name").filter(|name| !name.is_empty()))
        .or_else(|| {
            text("email")
                .and_then(|email| email.split_once('@'))
                .map(|(local, _)| local)
                .filter(|local| !local.is_empty())
        })
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuers_are_https_or_loopback_http() {
        assert!(valid_issuer("https://accounts.google.com"));
        assert!(valid_issuer("http://127.0.0.1:8080/realms/x"));
        assert!(!valid_issuer("http://idp.example"));
        assert!(!valid_issuer("https://u:p@idp.example"));
        assert!(!valid_issuer("https://idp.example/?x=1"));
        assert!(valid_endpoint(
            "https://api.github.com/user/orgs?per_page=100"
        ));
        assert!(!valid_endpoint("https://api.github.com/user#x"));
        assert!(!valid_endpoint("http://api.github.com/user"));
    }

    #[test]
    fn json_content_types() {
        let mut headers = reqwest::header::HeaderMap::new();
        assert!(!is_json(&headers));
        for (value, json) in [
            ("application/json", true),
            ("application/json; charset=utf-8", true),
            ("application/vnd.github+json", true),
            ("text/html", false),
            ("application/x-www-form-urlencoded", false),
        ] {
            headers.insert(
                reqwest::header::CONTENT_TYPE,
                reqwest::header::HeaderValue::from_static(value),
            );
            assert_eq!(is_json(&headers), json, "{value}");
        }
    }
}
