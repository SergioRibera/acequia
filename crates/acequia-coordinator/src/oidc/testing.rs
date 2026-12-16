//! A fake `OpenID` provider for tests (feature `testing`): discovery, JWKS,
//! an authorization endpoint that signs the browser in at once as whoever
//! the test chose, and a token endpoint issuing ES256 ID tokens, which the
//! test can make wrong in one way at a time. Plus [`browse`], a scripted
//! browser following redirects, and [`oauth2`], a fake plain OAuth 2.0
//! server.

#![expect(
    clippy::unwrap_used,
    clippy::missing_panics_doc,
    reason = "test support: a failure here is a broken test"
)]

pub mod oauth2;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use acequia_core::control::{ProviderId, ProviderName};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

use super::{ClientSecret, OidcIssuer, Protocol, ProviderSettings};

/// One way to make the next ID tokens wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Tamper {
    /// Correct tokens.
    #[default]
    None,
    /// Signed with a key the JWKS does not hold (same `kid`).
    BadSignature,
    /// `aud` names another client.
    WrongAudience,
    /// `nonce` is not the one sent.
    WrongNonce,
    /// `exp` passed an hour ago.
    Expired,
    /// `iss` is another issuer.
    WrongIssuer,
    /// The authorization endpoint answers `error=access_denied`.
    Deny,
}

struct Grant {
    nonce: String,
    challenge: String,
    redirect_uri: String,
}

struct State {
    subject: String,
    claims: Map<String, Value>,
    tamper: Tamper,
    grants: HashMap<String, Grant>,
    tokens: u32,
}

/// A running fake provider.
#[derive(Clone)]
pub struct FakeIssuer {
    /// Its issuer URL (`http://127.0.0.1:<port>`).
    pub issuer: String,
    /// The client id it accepts.
    pub client_id: String,
    /// The client secret it accepts.
    pub client_secret: String,
    state: Arc<Mutex<State>>,
}

impl std::fmt::Debug for FakeIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeIssuer")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

struct Keys {
    good: EcdsaKeyPair,
    bad: EcdsaKeyPair,
}

impl FakeIssuer {
    /// Starts the provider on a loopback port; `now` gives the time (Unix
    /// seconds) tokens are issued at.
    pub async fn start(now: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let rng = SystemRandom::new();
        let pair = |rng: &SystemRandom| {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), rng).unwrap()
        };
        let keys = Arc::new(Keys {
            good: pair(&rng),
            bad: pair(&rng),
        });
        let this = Self {
            issuer,
            client_id: "acequia-test".to_owned(),
            client_secret: "secret with spaces & symbols".to_owned(),
            state: Arc::new(Mutex::new(State {
                subject: "alice".to_owned(),
                claims: Map::new(),
                tamper: Tamper::None,
                grants: HashMap::new(),
                tokens: 0,
            })),
        };
        let server = this.clone();
        let now = Arc::new(now);
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let server = server.clone();
                let keys = Arc::clone(&keys);
                let now = Arc::clone(&now);
                tokio::spawn(async move { server.serve(socket, &keys, now()).await });
            }
        });
        this
    }

    /// The next sign-ins are the account `subject` with these extra
    /// claims (`email`, `email_verified`, `preferred_username`, ...).
    pub fn sign_in_as(&self, subject: &str, claims: &Value) {
        let mut state = self.state.lock().unwrap();
        subject.clone_into(&mut state.subject);
        state.claims = claims.as_object().cloned().unwrap_or_default();
    }

    /// Settings for this provider under `id`, without filters.
    #[must_use]
    pub fn provider(&self, id: &str) -> ProviderSettings {
        ProviderSettings {
            id: ProviderId::try_from(id).unwrap(),
            name: ProviderName::try_from(id.to_owned()).unwrap(),
            client_id: self.client_id.clone(),
            client_secret: ClientSecret::from(self.client_secret.clone()),
            scopes: Vec::new(),
            required_claims: std::collections::BTreeMap::new(),
            protocol: Protocol::Oidc(OidcIssuer {
                issuer: self.issuer.clone(),
                allowed_domains: Vec::new(),
            }),
        }
    }

    /// Makes the next tokens wrong in one way.
    pub fn tamper(&self, tamper: Tamper) {
        self.state.lock().unwrap().tamper = tamper;
    }

    /// ID tokens issued so far.
    #[must_use]
    pub fn tokens(&self) -> u32 {
        self.state.lock().unwrap().tokens
    }

    async fn serve(&self, mut socket: tokio::net::TcpStream, keys: &Keys, now: i64) {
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
        let (status, extra, body) = match (method, path) {
            ("GET", "/.well-known/openid-configuration") => (
                200,
                String::new(),
                json!({
                    "issuer": self.issuer,
                    "authorization_endpoint": format!("{}/authorize", self.issuer),
                    "token_endpoint": format!("{}/token", self.issuer),
                    "jwks_uri": format!("{}/jwks", self.issuer),
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                })
                .to_string(),
            ),
            ("GET", "/jwks") => {
                let public = keys.good.public_key().as_ref();
                (
                    200,
                    String::new(),
                    json!({"keys": [{
                        "kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig", "alg": "ES256",
                        "x": URL_SAFE_NO_PAD.encode(&public[1..33]),
                        "y": URL_SAFE_NO_PAD.encode(&public[33..65]),
                    }]})
                    .to_string(),
                )
            }
            ("GET", "/authorize") => self.authorize(query),
            ("POST", "/token") => self.token(&headers, &body, keys, now),
            _ => (404, String::new(), "{}".to_owned()),
        };
        let response = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
    }

    fn authorize(&self, query: &str) -> (u16, String, String) {
        let params: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let ok = params.get("client_id") == Some(&self.client_id)
            && params.get("response_type").map(String::as_str) == Some("code")
            && params.get("code_challenge_method").map(String::as_str) == Some("S256")
            && params
                .get("scope")
                .is_some_and(|scope| scope.split(' ').any(|s| s == "openid"));
        let (Some(redirect), Some(state), Some(nonce), Some(challenge), true) = (
            params.get("redirect_uri"),
            params.get("state"),
            params.get("nonce"),
            params.get("code_challenge"),
            ok,
        ) else {
            return (
                400,
                String::new(),
                "{\"error\":\"invalid_request\"}".to_owned(),
            );
        };
        let mut url = url::Url::parse(redirect).unwrap();
        let mut shared = self.state.lock().unwrap();
        if shared.tamper == Tamper::Deny {
            url.query_pairs_mut()
                .append_pair("error", "access_denied")
                .append_pair("state", state);
        } else {
            let code = format!("code-{}", shared.grants.len() + 1);
            shared.grants.insert(
                code.clone(),
                Grant {
                    nonce: nonce.clone(),
                    challenge: challenge.clone(),
                    redirect_uri: redirect.clone(),
                },
            );
            url.query_pairs_mut()
                .append_pair("code", &code)
                .append_pair("state", state);
        }
        (302, format!("location: {url}\r\n"), "{}".to_owned())
    }

    fn token(
        &self,
        headers: &HashMap<String, String>,
        body: &[u8],
        keys: &Keys,
        now: i64,
    ) -> (u16, String, String) {
        let refuse = |error: &str| (400, String::new(), json!({"error": error}).to_string());
        let encode =
            |text: &str| url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
        let expected = format!(
            "Basic {}",
            STANDARD.encode(format!(
                "{}:{}",
                encode(&self.client_id),
                encode(&self.client_secret)
            ))
        );
        if headers.get("authorization") != Some(&expected) {
            return (
                401,
                String::new(),
                json!({"error": "invalid_client"}).to_string(),
            );
        }
        let params: HashMap<String, String> =
            url::form_urlencoded::parse(body).into_owned().collect();
        let mut shared = self.state.lock().unwrap();
        let Some(grant) = params
            .get("code")
            .and_then(|code| shared.grants.remove(code))
        else {
            return refuse("invalid_grant");
        };
        let verifier = params.get("code_verifier").cloned().unwrap_or_default();
        let challenge = URL_SAFE_NO_PAD.encode(ring::digest::digest(
            &ring::digest::SHA256,
            verifier.as_bytes(),
        ));
        if params.get("grant_type").map(String::as_str) != Some("authorization_code")
            || params.get("redirect_uri") != Some(&grant.redirect_uri)
            || challenge != grant.challenge
        {
            return refuse("invalid_grant");
        }
        let mut claims = shared.claims.clone();
        claims.insert("iss".into(), json!(self.issuer));
        claims.insert("sub".into(), json!(shared.subject));
        claims.insert("aud".into(), json!(self.client_id));
        claims.insert("iat".into(), json!(now));
        claims.insert("exp".into(), json!(now + 300));
        claims.insert("nonce".into(), json!(grant.nonce));
        match shared.tamper {
            Tamper::WrongAudience => {
                claims.insert("aud".into(), json!("someone-else"));
            }
            Tamper::WrongNonce => {
                claims.insert("nonce".into(), json!("not-the-nonce"));
            }
            Tamper::Expired => {
                claims.insert("iat".into(), json!(now - 7200));
                claims.insert("exp".into(), json!(now - 3600));
            }
            Tamper::WrongIssuer => {
                claims.insert("iss".into(), json!("https://evil.example"));
            }
            Tamper::None | Tamper::BadSignature | Tamper::Deny => {}
        }
        let key = if shared.tamper == Tamper::BadSignature {
            &keys.bad
        } else {
            &keys.good
        };
        shared.tokens += 1;
        let header =
            URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "kid": "k1", "typ": "JWT"}).to_string());
        let payload = URL_SAFE_NO_PAD.encode(Value::Object(claims).to_string());
        let signed = format!("{header}.{payload}");
        let signature = key.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
        let token = format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));
        (
            200,
            String::new(),
            json!({"access_token": "at", "token_type": "Bearer", "id_token": token}).to_string(),
        )
    }
}

async fn read_request(socket: &mut tokio::net::TcpStream) -> Option<(String, Vec<u8>)> {
    let mut data = Vec::new();
    let mut buffer = [0u8; 4096];
    let end = loop {
        if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        match socket.read(&mut buffer).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => data.extend_from_slice(&buffer[..n]),
        }
    };
    let head = String::from_utf8_lossy(&data[..end]).into_owned();
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = data[end + 4..].to_vec();
    while body.len() < length {
        match socket.read(&mut buffer).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => body.extend_from_slice(&buffer[..n]),
        }
    }
    Some((head, body))
}

/// A scripted browser: GETs `url` and follows `Location` headers until one
/// starts with `stop_at` (returned without being fetched) or a page answers
/// without a redirect (`None`).
pub async fn browse(url: &str, stop_at: &str) -> Option<String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap();
    let mut next = url.to_owned();
    for _ in 0..8 {
        if next.starts_with(stop_at) {
            return Some(next);
        }
        let response = client.get(&next).send().await.ok()?;
        let location = response
            .headers()
            .get("location")
            .and_then(|value| value.to_str().ok())?
            .to_owned();
        next = location;
    }
    None
}
