//! Plain OAuth 2.0 providers: servers that issue access tokens but no ID
//! token (GitHub, GitLab, Discord, generic OAuth 2.0 servers).
//!
//! The browser side is the same as for `OpenID` issuers: the coordinator
//! sends the browser to the authorization URL with its `state` (and its
//! PKCE challenge unless the provider is configured without PKCE), and the
//! provider sends it back to `/auth/callback`. The coordinator then
//! exchanges the code for an access token with its client secret, calls
//! the user endpoint (and every configured check) with it, and drops the
//! token: it is never stored, logged or handed to nodes.
//!
//! The account is the value of the configured id field (GitHub's numeric
//! `id`, never `login` or `email`, which their owners can change or let
//! someone else take), recorded under the provider's namespace (by default
//! `oauth2:` and the origin of the user endpoint), so renaming the login
//! or the provider's id keeps the account.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use super::{
    Authorize, Oidc, OidcError, Provider, TokenAuth, VerifiedIdentity, sensitive, valid_issuer,
};

/// Longest account id accepted, as for an ID token's `sub`.
const MAX_SUBJECT: usize = 255;

/// Longest access token accepted.
const MAX_ACCESS_TOKEN: usize = 4096;

/// Most segments in a field path.
const MAX_FIELD_DEPTH: usize = 8;

/// An OAuth 2.0 provider as configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuth2Settings {
    /// Where the browser signs in.
    pub authorization_url: String,
    /// Where the coordinator exchanges the code.
    pub token_url: String,
    /// What the coordinator calls with the access token to learn who
    /// signed in (a JSON object).
    pub userinfo_url: String,
    /// The namespace account ids are recorded under (what an `OpenID`
    /// provider's issuer is).
    pub namespace: String,
    /// Whether PKCE (S256) is sent. Servers must ignore parameters they do
    /// not know (RFC 6749 section 3.1); turn it off for one that does not.
    pub pkce: bool,
    /// How the client secret reaches the token endpoint.
    pub token_auth: TokenAuth,
    /// The stable account id: a number or a non-empty string.
    pub id_field: FieldPath,
    /// A login name, the first choice for a new account's name.
    pub login_field: Option<FieldPath>,
    /// A display name, the second choice.
    pub name_field: Option<FieldPath>,
    /// An email, whose local part is the last choice. Only ever a name:
    /// accounts are never found or linked by email.
    pub email_field: Option<FieldPath>,
    /// Further requests every account must pass (organization or team
    /// membership).
    pub checks: Vec<Check>,
}

/// A request an account must pass: `url`, called with the access token,
/// answers a JSON object whose `field` is (or contains) one of `values`, or
/// a list holding such an object. 403 and 404 mean "no".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// The URL.
    pub url: String,
    /// The field compared.
    pub field: FieldPath,
    /// Values admitted.
    pub values: Vec<String>,
}

impl Check {
    fn holds(&self, answer: &Value) -> bool {
        let matches = |item: &Value| {
            self.field
                .get(item)
                .is_some_and(|value| super::matches_any(value, &self.values))
        };
        match answer {
            Value::Array(items) => items.iter().any(matches),
            item => matches(item),
        }
    }
}

/// A dotted path into a JSON object (`id`, `data.user.id`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldPath(Vec<String>);

impl FieldPath {
    /// The value at this path in `value`.
    #[must_use]
    pub fn get<'a>(&self, value: &'a Value) -> Option<&'a Value> {
        self.0
            .iter()
            .try_fold(value, |value, key| value.as_object()?.get(key))
    }

    /// The trimmed, non-empty text at this path.
    fn text<'a>(&self, value: &'a Value) -> Option<&'a str> {
        self.get(value)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
    }
}

/// A field path that is empty, has an empty segment or is too deep.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a field path (dot-separated names, at most 8)")]
pub struct InvalidFieldPath(String);

impl TryFrom<&str> for FieldPath {
    type Error = InvalidFieldPath;

    fn try_from(path: &str) -> Result<Self, Self::Error> {
        let segments: Vec<String> = path.split('.').map(str::to_owned).collect();
        if segments.len() > MAX_FIELD_DEPTH || segments.iter().any(String::is_empty) {
            return Err(InvalidFieldPath(path.to_owned()));
        }
        Ok(Self(segments))
    }
}

impl fmt::Display for FieldPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0.join("."))
    }
}

impl OAuth2Settings {
    /// The default namespace for a user endpoint: `oauth2:` and its origin.
    /// The prefix keeps these ids apart from an `OpenID` issuer's subjects
    /// on the same host, which need not be the same numbers.
    #[must_use]
    pub fn default_namespace(userinfo_url: &str) -> Option<String> {
        let url = url::Url::parse(userinfo_url).ok()?;
        Some(format!("oauth2:{}", url.origin().ascii_serialization()))
    }

    /// The account id in `user`.
    fn subject(&self, user: &Value) -> Option<String> {
        let id = match self.id_field.get(user)? {
            Value::Number(number) if number.is_u64() || number.is_i64() => number.to_string(),
            Value::String(text) => text.clone(),
            Value::Number(_)
            | Value::Null
            | Value::Bool(_)
            | Value::Array(_)
            | Value::Object(_) => {
                return None;
            }
        };
        (!id.is_empty() && id.len() <= MAX_SUBJECT && !id.chars().any(char::is_control))
            .then_some(id)
    }

    /// A name for a new account from `user`.
    fn display(&self, user: &Value) -> Option<String> {
        let text = |field: &Option<FieldPath>| field.as_ref().and_then(|field| field.text(user));
        text(&self.login_field)
            .or_else(|| text(&self.name_field))
            .or_else(|| {
                text(&self.email_field)
                    .and_then(|email| email.split_once('@'))
                    .map(|(local, _)| local)
                    .filter(|local| !local.is_empty())
            })
            .map(str::to_owned)
    }
}

/// Well-known OAuth 2.0 providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Preset {
    /// GitHub or GitHub Enterprise Server (OAuth apps).
    GitHub,
    /// GitLab.com or a self-managed GitLab.
    GitLab,
    /// Discord.
    Discord,
}

/// What a preset fills in; configuration overrides any of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresetDefaults {
    /// The authorization URL.
    pub authorization_url: String,
    /// The token URL.
    pub token_url: String,
    /// The user endpoint.
    pub userinfo_url: String,
    /// Scopes asked for.
    pub scopes: &'static [&'static str],
    /// How the client secret is sent.
    pub token_auth: TokenAuth,
    /// The stable account id.
    pub id_field: &'static str,
    /// The login name.
    pub login_field: &'static str,
    /// The display name.
    pub name_field: &'static str,
    /// The email (a name only).
    pub email_field: &'static str,
}

/// Why a preset cannot be filled in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PresetError {
    /// The base URL is not an https origin.
    #[error("base_url must be an https origin (http only on loopback)")]
    InvalidBase,
    /// The provider has a single public instance.
    #[error("this preset takes no base_url")]
    NoBase,
}

impl Preset {
    /// The endpoints and fields of this provider; `base` is the origin of
    /// a GitHub Enterprise Server or a self-managed GitLab.
    ///
    /// # Errors
    ///
    /// [`PresetError`] for a base URL that is not an origin, or one given
    /// to Discord.
    pub fn defaults(self, base: Option<&str>) -> Result<PresetDefaults, PresetError> {
        let base = base
            .map(|base| {
                let base = base.trim_end_matches('/');
                let origin = url::Url::parse(base).map_err(|_| PresetError::InvalidBase)?;
                if valid_issuer(base) && origin.path() == "/" {
                    Ok(base.to_owned())
                } else {
                    Err(PresetError::InvalidBase)
                }
            })
            .transpose()?;
        Ok(match self {
            Self::GitHub => {
                let (web, api) = match base.as_deref() {
                    None | Some("https://github.com") => (
                        "https://github.com".to_owned(),
                        "https://api.github.com".to_owned(),
                    ),
                    Some(base) => (base.to_owned(), format!("{base}/api/v3")),
                };
                PresetDefaults {
                    authorization_url: format!("{web}/login/oauth/authorize"),
                    token_url: format!("{web}/login/oauth/access_token"),
                    userinfo_url: format!("{api}/user"),
                    scopes: &["read:user"],
                    token_auth: TokenAuth::Post,
                    id_field: "id",
                    login_field: "login",
                    name_field: "name",
                    email_field: "email",
                }
            }
            Self::GitLab => {
                let web = base.unwrap_or_else(|| "https://gitlab.com".to_owned());
                PresetDefaults {
                    authorization_url: format!("{web}/oauth/authorize"),
                    token_url: format!("{web}/oauth/token"),
                    userinfo_url: format!("{web}/api/v4/user"),
                    scopes: &["read_user"],
                    token_auth: TokenAuth::Basic,
                    id_field: "id",
                    login_field: "username",
                    name_field: "name",
                    email_field: "email",
                }
            }
            Self::Discord => {
                if base.is_some() {
                    return Err(PresetError::NoBase);
                }
                PresetDefaults {
                    authorization_url: "https://discord.com/oauth2/authorize".to_owned(),
                    token_url: "https://discord.com/api/oauth2/token".to_owned(),
                    userinfo_url: "https://discord.com/api/users/@me".to_owned(),
                    scopes: &["identify"],
                    token_auth: TokenAuth::Basic,
                    id_field: "id",
                    login_field: "username",
                    name_field: "global_name",
                    email_field: "email",
                }
            }
        })
    }
}

/// An access token, held only while a login is finished.
struct AccessToken(Zeroizing<String>);

impl AccessToken {
    /// The bearer token of a token response.
    fn from_answer(answer: &Map<String, Value>) -> Result<Self, &'static str> {
        let bearer = answer
            .get("token_type")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind.eq_ignore_ascii_case("bearer"));
        if !bearer {
            return Err("token response carries no bearer token");
        }
        let token = answer
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|token| {
                !token.is_empty()
                    && token.len() <= MAX_ACCESS_TOKEN
                    && token.chars().all(|c| c.is_ascii_graphic())
            })
            .ok_or("token response carries no usable access token")?;
        Ok(Self(Zeroizing::new(token.to_owned())))
    }

    fn header(&self) -> Zeroizing<String> {
        Zeroizing::new(format!("Bearer {}", self.0.as_str()))
    }
}

/// What a request made with the access token answered.
enum Answer {
    /// A JSON document.
    Json(Value),
    /// A status other than success.
    Refused(reqwest::StatusCode),
}

impl Oidc {
    /// The authorization URL of an OAuth 2.0 provider for one login.
    pub(super) fn authorize_oauth2(
        &self,
        provider: &Provider,
        oauth2: &OAuth2Settings,
        request: Authorize<'_>,
    ) -> Result<String, OidcError> {
        let mut url = url::Url::parse(&oauth2.authorization_url)
            .map_err(|_| provider.failed("invalid authorization URL"))?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", &provider.settings.client_id)
                .append_pair("redirect_uri", &self.redirect_uri);
            if !provider.settings.scopes.is_empty() {
                query.append_pair("scope", &provider.settings.scopes.join(" "));
            }
            query.append_pair("state", request.state);
            if oauth2.pkce {
                query
                    .append_pair("code_challenge", request.challenge)
                    .append_pair("code_challenge_method", "S256");
            }
        }
        Ok(url.into())
    }

    /// Exchanges `code` at an OAuth 2.0 provider, asks its user endpoint
    /// who signed in and applies its filters and checks.
    pub(super) async fn exchange_oauth2(
        &self,
        provider: &Provider,
        oauth2: &OAuth2Settings,
        code: &str,
        verifier: &str,
    ) -> Result<VerifiedIdentity, OidcError> {
        let answer = self
            .token_request(
                provider,
                &oauth2.token_url,
                code,
                oauth2.pkce.then_some(verifier),
                oauth2.token_auth,
            )
            .await?;
        let token = AccessToken::from_answer(&answer).map_err(|what| provider.failed(what))?;
        drop(answer);
        let user = match self
            .get_authorized(provider, &oauth2.userinfo_url, &token)
            .await?
        {
            Answer::Json(user) => user,
            Answer::Refused(status) => {
                return Err(provider.failed(&format!("user endpoint answered {status}")));
            }
        };
        let Value::Object(fields) = &user else {
            return Err(provider.failed("user endpoint answered no object"));
        };
        let subject = oauth2.subject(&user).ok_or_else(|| OidcError::NoIdentity {
            provider: provider.settings.id.clone(),
            field: oauth2.id_field.to_string(),
        })?;
        provider.admit_claims(fields)?;
        for check in &oauth2.checks {
            match self.get_authorized(provider, &check.url, &token).await? {
                Answer::Json(answer) if check.holds(&answer) => {}
                Answer::Json(_) => return Err(provider.refuse("check")),
                Answer::Refused(status)
                    if status == reqwest::StatusCode::FORBIDDEN
                        || status == reqwest::StatusCode::NOT_FOUND =>
                {
                    return Err(provider.refuse("check"));
                }
                Answer::Refused(status) => {
                    return Err(provider.failed(&format!("check answered {status}")));
                }
            }
        }
        Ok(VerifiedIdentity {
            issuer: oauth2.namespace.clone(),
            subject,
            display: oauth2.display(&user),
        })
    }

    /// GETs `url` with the access token; a success must be JSON.
    async fn get_authorized(
        &self,
        provider: &Provider,
        url: &str,
        token: &AccessToken,
    ) -> Result<Answer, OidcError> {
        let response = self
            .http
            .get(url)
            .header("accept", "application/json")
            .header("authorization", sensitive(&token.header())?)
            .send()
            .await
            .map_err(|error| provider.failed(&format!("fetch: {}", error.without_url())))?;
        let status = response.status();
        if !status.is_success() {
            return Ok(Answer::Refused(status));
        }
        let json = super::is_json(response.headers());
        let body = super::read_capped(response)
            .await
            .map_err(|what| provider.failed(&what))?;
        if !json {
            return Err(provider.failed("answer is not JSON"));
        }
        serde_json::from_slice(&body)
            .map(Answer::Json)
            .map_err(|_| provider.failed("malformed JSON answer"))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn settings(id: &str) -> OAuth2Settings {
        let field = |path| FieldPath::try_from(path).unwrap();
        OAuth2Settings {
            authorization_url: "https://idp.example/authorize".to_owned(),
            token_url: "https://idp.example/token".to_owned(),
            userinfo_url: "https://api.idp.example/user".to_owned(),
            namespace: "oauth2:https://api.idp.example".to_owned(),
            pkce: true,
            token_auth: TokenAuth::Basic,
            id_field: field(id),
            login_field: Some(field("login")),
            name_field: Some(field("profile.name")),
            email_field: Some(field("email")),
            checks: Vec::new(),
        }
    }

    #[test]
    fn field_paths() {
        assert!(FieldPath::try_from("").is_err());
        assert!(FieldPath::try_from("a..b").is_err());
        assert!(FieldPath::try_from("a.b.c.d.e.f.g.h.i").is_err());
        let path = FieldPath::try_from("data.user.id").unwrap();
        assert_eq!(path.to_string(), "data.user.id");
        assert_eq!(
            path.get(&json!({"data": {"user": {"id": 7}}})),
            Some(&json!(7))
        );
        assert_eq!(path.get(&json!({"data": [1]})), None);
    }

    #[test]
    fn subjects_are_numbers_or_strings() {
        let flat = settings("id");
        assert_eq!(
            flat.subject(&json!({"id": 583_231})).as_deref(),
            Some("583231")
        );
        assert_eq!(flat.subject(&json!({"id": -4})).as_deref(), Some("-4"));
        assert_eq!(
            flat.subject(&json!({"id": "80351110224678912"})).as_deref(),
            Some("80351110224678912")
        );
        for user in [
            json!({}),
            json!({"id": 1.5}),
            json!({"id": true}),
            json!({"id": null}),
            json!({"id": ""}),
            json!({"id": "a\nb"}),
            json!({"id": "x".repeat(256)}),
            json!({"id": [1]}),
        ] {
            assert_eq!(flat.subject(&user), None, "{user}");
        }
        let nested = settings("data.uid");
        assert_eq!(
            nested.subject(&json!({"data": {"uid": "u-1"}})).as_deref(),
            Some("u-1")
        );
    }

    #[test]
    fn display_names_prefer_the_login() {
        let oauth2 = settings("id");
        let name = |user: Value| oauth2.display(&user);
        assert_eq!(
            name(json!({"login": "octo", "profile": {"name": "Octo Cat"}})).as_deref(),
            Some("octo")
        );
        assert_eq!(
            name(json!({"login": " ", "profile": {"name": "Octo Cat"}})).as_deref(),
            Some("Octo Cat")
        );
        assert_eq!(
            name(json!({"email": "octo@example.com"})).as_deref(),
            Some("octo")
        );
        assert_eq!(name(json!({"email": "@example.com"})), None);
    }

    #[test]
    fn checks_match_objects_and_lists() {
        let check = Check {
            url: "https://api.idp.example/user/orgs".to_owned(),
            field: FieldPath::try_from("login").unwrap(),
            values: vec!["acme".to_owned()],
        };
        assert!(check.holds(&json!([{"login": "other"}, {"login": "acme"}])));
        assert!(!check.holds(&json!([{"login": "other"}])));
        assert!(check.holds(&json!({"login": ["acme", "x"]})));
        assert!(!check.holds(&json!({"state": "active"})));
    }

    #[test]
    fn access_tokens_are_bearer_tokens() {
        let answer = |value: Value| AccessToken::from_answer(value.as_object().unwrap()).is_ok();
        assert!(answer(
            json!({"access_token": "gho_abc", "token_type": "bearer"})
        ));
        assert!(answer(
            json!({"access_token": "abc", "token_type": "Bearer"})
        ));
        assert!(!answer(json!({"access_token": "abc"})));
        assert!(!answer(json!({"access_token": "abc", "token_type": "mac"})));
        assert!(!answer(
            json!({"access_token": "a b", "token_type": "bearer"})
        ));
        assert!(!answer(json!({"access_token": "", "token_type": "bearer"})));
        assert!(!answer(json!({"token_type": "bearer"})));
    }

    #[test]
    fn presets() {
        let github = Preset::GitHub.defaults(None).unwrap();
        assert_eq!(github.userinfo_url, "https://api.github.com/user");
        assert_eq!(github.token_auth, TokenAuth::Post);
        let enterprise = Preset::GitHub
            .defaults(Some("https://ghe.acme.example/"))
            .unwrap();
        assert_eq!(
            enterprise.authorization_url,
            "https://ghe.acme.example/login/oauth/authorize"
        );
        assert_eq!(
            enterprise.userinfo_url,
            "https://ghe.acme.example/api/v3/user"
        );
        let gitlab = Preset::GitLab
            .defaults(Some("https://git.acme.example"))
            .unwrap();
        assert_eq!(gitlab.token_url, "https://git.acme.example/oauth/token");
        assert_eq!(gitlab.userinfo_url, "https://git.acme.example/api/v4/user");
        assert_eq!(
            Preset::Discord.defaults(Some("https://discord.com")),
            Err(PresetError::NoBase)
        );
        for base in [
            "http://git.acme.example",
            "https://git.acme.example/gitlab",
            "nope",
        ] {
            assert_eq!(
                Preset::GitLab.defaults(Some(base)),
                Err(PresetError::InvalidBase),
                "{base}"
            );
        }
        assert_eq!(
            OAuth2Settings::default_namespace("https://api.github.com/user").as_deref(),
            Some("oauth2:https://api.github.com")
        );
    }
}
