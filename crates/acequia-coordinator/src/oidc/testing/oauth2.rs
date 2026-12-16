//! A fake plain OAuth 2.0 server (no ID tokens) in two shapes: GitHub's
//! (served as the GitHub preset's `base_url`: secret in the token form,
//! refusals as 200 with `error`, PKCE ignored, numeric ids, an
//! organizations list) and a generic one (HTTP Basic, PKCE checked, the id
//! nested in the user answer). Each can fail in one way at a time.

#![expect(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "test support: a failure here is a broken test"
)]

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use acequia_core::control::{ProviderId, ProviderName};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

use super::read_request;
use crate::oidc::oauth2::{FieldPath, OAuth2Settings, Preset};
use crate::oidc::{ClientSecret, Protocol, ProviderSettings, TokenAuth};

/// Which provider the server imitates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shape {
    /// GitHub: `/login/oauth/authorize`, `/login/oauth/access_token`
    /// (client secret in the form, refusals answered 200 with `error`),
    /// `/api/v3/user` with a numeric `id`, `/api/v3/user/orgs`.
    GitHub,
    /// A generic server: `/authorize`, `/token` (HTTP Basic, PKCE
    /// checked), `/me` answering `{"data": {"uid", "handle", "display"}}`
    /// and `/groups`.
    Generic,
}

/// One way to make the next logins fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Fault {
    /// Nothing fails.
    #[default]
    None,
    /// The authorization endpoint answers `error=access_denied`.
    Deny,
    /// The authorization endpoint answers with another `state`.
    WrongState,
    /// The token endpoint refuses the code.
    TokenError,
    /// The token endpoint answers HTML.
    TokenNotJson,
    /// The user endpoint answers 500.
    UserError,
    /// The user endpoint answers HTML.
    UserNotJson,
    /// The organizations (groups) endpoint answers 403.
    ChecksForbidden,
}

struct Grant {
    challenge: Option<String>,
    redirect_uri: String,
}

#[derive(Default)]
struct State {
    user: Value,
    orgs: Value,
    fault: Fault,
    grants: HashMap<String, Grant>,
    tokens: HashSet<String>,
    issued: u32,
    codes: u32,
    challenges: Vec<bool>,
    verifiers: Vec<bool>,
    agents: Vec<bool>,
}

/// A running fake OAuth 2.0 server.
#[derive(Clone)]
pub struct FakeOAuth2 {
    /// Its origin (`http://127.0.0.1:<port>`).
    pub origin: String,
    /// The shape it imitates.
    pub shape: Shape,
    /// The client id it accepts.
    pub client_id: String,
    /// The client secret it accepts.
    pub client_secret: String,
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for FakeOAuth2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeOAuth2")
            .field("origin", &self.origin)
            .field("shape", &self.shape)
            .finish_non_exhaustive()
    }
}

/// An HTTP answer: status, content type, body.
type Reply = (u16, &'static str, String);

const JSON: &str = "application/json; charset=utf-8";
const HTML: &str = "text/html";

impl FakeOAuth2 {
    /// Starts the server on a loopback port. It signs people in as
    /// `{"id": 1, "login": "octo"}` (GitHub) or
    /// `{"data": {"uid": "u-1", "handle": "octo"}}` until told otherwise.
    pub async fn start(shape: Shape) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let user = match shape {
            Shape::GitHub => json!({"id": 1, "login": "octo"}),
            Shape::Generic => json!({"data": {"uid": "u-1", "handle": "octo"}}),
        };
        let this = Self {
            origin,
            shape,
            client_id: "acequia-oauth".to_owned(),
            client_secret: "oauth secret & co".to_owned(),
            state: Arc::new(Mutex::new(State {
                user,
                orgs: json!([]),
                ..State::default()
            })),
        };
        let server = this.clone();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let server = server.clone();
                tokio::spawn(async move { server.serve(socket).await });
            }
        });
        this
    }

    /// Settings for this server under `id`: the GitHub preset at this
    /// origin without PKCE, or the generic shape by hand with PKCE.
    #[must_use]
    pub fn provider(&self, id: &str) -> ProviderSettings {
        let field = |path| Some(FieldPath::try_from(path).unwrap());
        let (oauth2, scopes) = match self.shape {
            Shape::GitHub => {
                let preset = Preset::GitHub.defaults(Some(&self.origin)).unwrap();
                let oauth2 = OAuth2Settings {
                    namespace: OAuth2Settings::default_namespace(&preset.userinfo_url).unwrap(),
                    authorization_url: preset.authorization_url,
                    token_url: preset.token_url,
                    userinfo_url: preset.userinfo_url,
                    pkce: false,
                    token_auth: preset.token_auth,
                    id_field: field(preset.id_field).unwrap(),
                    login_field: field(preset.login_field),
                    name_field: field(preset.name_field),
                    email_field: field(preset.email_field),
                    checks: Vec::new(),
                };
                let scopes = preset
                    .scopes
                    .iter()
                    .map(|&scope| scope.to_owned())
                    .collect();
                (oauth2, scopes)
            }
            Shape::Generic => (
                OAuth2Settings {
                    authorization_url: format!("{}/authorize", self.origin),
                    token_url: format!("{}/token", self.origin),
                    userinfo_url: format!("{}/me", self.origin),
                    namespace: OAuth2Settings::default_namespace(&self.origin).unwrap(),
                    pkce: true,
                    token_auth: TokenAuth::Basic,
                    id_field: field("data.uid").unwrap(),
                    login_field: field("data.handle"),
                    name_field: field("data.display"),
                    email_field: field("data.email"),
                    checks: Vec::new(),
                },
                vec!["profile".to_owned()],
            ),
        };
        ProviderSettings {
            id: ProviderId::try_from(id).unwrap(),
            name: ProviderName::try_from(id.to_owned()).unwrap(),
            client_id: self.client_id.clone(),
            client_secret: ClientSecret::from(self.client_secret.clone()),
            scopes,
            required_claims: std::collections::BTreeMap::new(),
            protocol: Protocol::OAuth2(oauth2),
        }
    }

    /// The URL of the organizations (GitHub) or groups (generic) list.
    #[must_use]
    pub fn orgs_url(&self) -> String {
        match self.shape {
            Shape::GitHub => format!("{}/api/v3/user/orgs?per_page=100", self.origin),
            Shape::Generic => format!("{}/groups", self.origin),
        }
    }

    /// The user endpoint answers `user` from now on.
    pub fn sign_in_as(&self, user: &Value) {
        self.state.lock().unwrap().user = user.clone();
    }

    /// The organizations endpoint answers `orgs` from now on.
    pub fn member_of(&self, orgs: &Value) {
        self.state.lock().unwrap().orgs = orgs.clone();
    }

    /// Makes the next logins fail in one way.
    pub fn fault(&self, fault: Fault) {
        self.state.lock().unwrap().fault = fault;
    }

    /// Access tokens issued so far.
    #[must_use]
    pub fn tokens(&self) -> u32 {
        self.state.lock().unwrap().issued
    }

    /// Per authorization request so far, whether it carried a PKCE
    /// challenge.
    #[must_use]
    pub fn challenges(&self) -> Vec<bool> {
        self.state.lock().unwrap().challenges.clone()
    }

    /// Per code exchange so far, whether it carried a PKCE verifier.
    #[must_use]
    pub fn verifiers(&self) -> Vec<bool> {
        self.state.lock().unwrap().verifiers.clone()
    }

    /// Per user endpoint request so far, whether it named a `User-Agent`.
    #[must_use]
    pub fn user_agents(&self) -> Vec<bool> {
        self.state.lock().unwrap().agents.clone()
    }

    async fn serve(&self, mut socket: tokio::net::TcpStream) {
        let Some((head, body)) = read_request(&mut socket).await else {
            return;
        };
        let mut lines = head.lines();
        let request_line = lines.next().unwrap_or_default().to_owned();
        let headers: HashMap<String, String> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
            .collect();
        let mut parts = request_line.split(' ');
        let method = parts.next().unwrap_or_default();
        let target = parts.next().unwrap_or_default();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let (status, content_type, extra, body) = match (self.shape, method, path) {
            (Shape::GitHub, "GET", "/login/oauth/authorize")
            | (Shape::Generic, "GET", "/authorize") => self.authorize(query),
            (Shape::GitHub, "POST", "/login/oauth/access_token")
            | (Shape::Generic, "POST", "/token") => with_no_extra(self.token(&headers, &body)),
            (Shape::GitHub, "GET", "/api/v3/user") | (Shape::Generic, "GET", "/me") => {
                with_no_extra(self.user(&headers))
            }
            (Shape::GitHub, "GET", "/api/v3/user/orgs") | (Shape::Generic, "GET", "/groups") => {
                with_no_extra(self.orgs(&headers))
            }
            _ => (404, JSON, String::new(), "{}".to_owned()),
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
    }

    fn authorize(&self, query: &str) -> (u16, &'static str, String, String) {
        let params: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let mut shared = self.state.lock().unwrap();
        let challenge = params.get("code_challenge").cloned();
        shared.challenges.push(challenge.is_some());
        let method_ok = challenge.is_none()
            || params.get("code_challenge_method").map(String::as_str) == Some("S256");
        let (Some(redirect), Some(state), true, true) = (
            params.get("redirect_uri"),
            params.get("state"),
            params.get("client_id") == Some(&self.client_id)
                && params.get("response_type").map(String::as_str) == Some("code"),
            method_ok,
        ) else {
            return (
                400,
                JSON,
                String::new(),
                "{\"error\":\"invalid_request\"}".to_owned(),
            );
        };
        let mut url = url::Url::parse(redirect).unwrap();
        match shared.fault {
            Fault::Deny => {
                url.query_pairs_mut()
                    .append_pair("error", "access_denied")
                    .append_pair("error_description", "The user has denied your application")
                    .append_pair("state", state);
            }
            fault => {
                shared.codes += 1;
                let code = format!("oauth-code-{}", shared.codes);
                shared.grants.insert(
                    code.clone(),
                    Grant {
                        // GitHub's OAuth apps ignore PKCE in this shape.
                        challenge: challenge.filter(|_| self.shape == Shape::Generic),
                        redirect_uri: redirect.clone(),
                    },
                );
                let state = if fault == Fault::WrongState {
                    "not-the-state"
                } else {
                    state.as_str()
                };
                url.query_pairs_mut()
                    .append_pair("code", &code)
                    .append_pair("state", state);
            }
        }
        (302, JSON, format!("location: {url}\r\n"), "{}".to_owned())
    }

    fn token(&self, headers: &HashMap<String, String>, body: &[u8]) -> Reply {
        let params: HashMap<String, String> =
            url::form_urlencoded::parse(body).into_owned().collect();
        let mut shared = self.state.lock().unwrap();
        shared.verifiers.push(params.contains_key("code_verifier"));
        // GitHub answers refusals with 200; the generic server with 400.
        let refuse = |error: &str| match self.shape {
            Shape::GitHub => (200, JSON, json!({"error": error}).to_string()),
            Shape::Generic => (400, JSON, json!({"error": error}).to_string()),
        };
        let client = match self.shape {
            Shape::GitHub => {
                params.get("client_id") == Some(&self.client_id)
                    && params.get("client_secret") == Some(&self.client_secret)
                    && !headers.contains_key("authorization")
            }
            Shape::Generic => {
                let encode = |text: &str| {
                    url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>()
                };
                let expected = format!(
                    "Basic {}",
                    STANDARD.encode(format!(
                        "{}:{}",
                        encode(&self.client_id),
                        encode(&self.client_secret)
                    ))
                );
                headers.get("authorization") == Some(&expected)
                    && !params.contains_key("client_secret")
            }
        };
        if !client {
            return refuse("incorrect_client_credentials");
        }
        let Some(grant) = params
            .get("code")
            .and_then(|code| shared.grants.remove(code))
        else {
            return refuse("bad_verification_code");
        };
        if shared.fault == Fault::TokenError {
            return refuse("bad_verification_code");
        }
        if shared.fault == Fault::TokenNotJson {
            return (200, HTML, "<html>access_token=x</html>".to_owned());
        }
        let pkce = grant.challenge.is_none_or(|challenge| {
            let verifier = params.get("code_verifier").cloned().unwrap_or_default();
            URL_SAFE_NO_PAD.encode(ring::digest::digest(
                &ring::digest::SHA256,
                verifier.as_bytes(),
            )) == challenge
        });
        if params.get("grant_type").map(String::as_str) != Some("authorization_code")
            || params.get("redirect_uri") != Some(&grant.redirect_uri)
            || !pkce
        {
            return refuse("invalid_grant");
        }
        shared.issued += 1;
        let token = format!("oauth-token-{}", shared.issued);
        shared.tokens.insert(token.clone());
        let token_type = match self.shape {
            Shape::GitHub => "bearer",
            Shape::Generic => "Bearer",
        };
        (
            200,
            JSON,
            json!({"access_token": token, "token_type": token_type, "scope": "read:user"})
                .to_string(),
        )
    }

    /// Whether the request carries an access token this server issued.
    fn authorized(shared: &State, headers: &HashMap<String, String>) -> bool {
        headers
            .get("authorization")
            .and_then(|value| value.strip_prefix("Bearer "))
            .is_some_and(|token| shared.tokens.contains(token))
    }

    fn user(&self, headers: &HashMap<String, String>) -> Reply {
        let mut shared = self.state.lock().unwrap();
        shared.agents.push(headers.contains_key("user-agent"));
        if self.shape == Shape::GitHub && !headers.contains_key("user-agent") {
            // GitHub's API refuses requests without one.
            return (403, JSON, "{}".to_owned());
        }
        if !Self::authorized(&shared, headers) {
            return (401, JSON, "{}".to_owned());
        }
        match shared.fault {
            Fault::UserError => (500, JSON, "{}".to_owned()),
            Fault::UserNotJson => (200, HTML, "<html>octo</html>".to_owned()),
            _ => (200, JSON, shared.user.to_string()),
        }
    }

    fn orgs(&self, headers: &HashMap<String, String>) -> Reply {
        let shared = self.state.lock().unwrap();
        if !Self::authorized(&shared, headers) {
            return (401, JSON, "{}".to_owned());
        }
        if shared.fault == Fault::ChecksForbidden {
            return (403, JSON, "{}".to_owned());
        }
        (200, JSON, shared.orgs.to_string())
    }
}

fn with_no_extra((status, content_type, body): Reply) -> (u16, &'static str, String, String) {
    (status, content_type, String::new(), body)
}
