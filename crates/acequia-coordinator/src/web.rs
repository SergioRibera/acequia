//! The coordinator's HTTP endpoint, served behind the organization's TLS
//! reverse proxy at `https://<web host>`:
//!
//! - `GET /auth/callback`: identity providers redirect browsers here; the
//!   coordinator finishes the provider login and sends the browser back to
//!   the app (loopback listener or app scheme) with a one-time code.
//! - `GET /invite`: a page that hands the link in its fragment (`#v=1&…`,
//!   never sent to the server) to the app as `acequia://join?…`. Invite
//!   links and open join links use it; no other path serves it.
//! - `GET /healthz`.
//! - `/api/v1/...`: the HTTP admin API ([`crate::api`]) when `[api]
//!   enabled`; 404 otherwise.
//! - `/scim/v2/...`: the SCIM server ([`crate::scim`]) when `[scim]
//!   enabled`; 404 otherwise.
//!
//! Every answer forbids caching, framing and referrers (the callback's
//! query holds the provider's code).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::api::Api;
use crate::model::Clock;
use crate::scim::{Scim, ScimSettings};
use crate::service::{CallbackOutcome, CallbackQuery, Coordinator};

/// Connections served at once; more wait in the listen backlog.
const MAX_CONNECTIONS: usize = 256;

/// Time a client may take to send its request head.
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Longest request target read (the callback's query).
const MAX_TARGET: usize = 8 * 1024;

/// Turns the fragment of the page's own URL into an `acequia://join` link.
const JOIN_SCRIPT: &str = "var p=location.hash.slice(1);var a=document.getElementById('open');\
if(/^v=\\d+&/.test(p)){a.href='acequia://join?'+p;}else{a.hidden=true;\
document.getElementById('none').hidden=false;}";

/// Why the HTTP endpoint stopped.
#[derive(Debug, thiserror::Error)]
pub enum WebError {
    /// The address could not be bound.
    #[error("cannot listen on {addr}")]
    Bind {
        /// The address.
        addr: SocketAddr,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The bound address could not be read.
    #[error("cannot read the web listener's address")]
    LocalAddr(#[source] std::io::Error),
}

/// A bound HTTP endpoint.
#[derive(Debug)]
pub struct WebServer {
    listener: TcpListener,
    api: Arc<Api>,
    scim: Arc<Scim>,
}

impl WebServer {
    /// Binds `addr` (plain HTTP: the TLS proxy in front terminates TLS).
    ///
    /// # Errors
    ///
    /// [`WebError::Bind`].
    pub async fn bind(addr: SocketAddr) -> Result<Self, WebError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|source| WebError::Bind { addr, source })?;
        Ok(Self {
            listener,
            api: Arc::new(Api::from(crate::api::ApiSettings::default())),
            scim: Arc::new(Scim::from(ScimSettings::default())),
        })
    }

    /// Serves the HTTP admin API under `/api/v1` as `api` says (off unless
    /// enabled).
    #[must_use]
    pub fn with_api(mut self, api: Api) -> Self {
        self.api = Arc::new(api);
        self
    }

    /// Serves the organization's directory under `/scim/v2` as `scim` says
    /// (off unless enabled).
    #[must_use]
    pub fn with_scim(mut self, scim: Scim) -> Self {
        self.scim = Arc::new(scim);
        self
    }

    /// The bound address.
    ///
    /// # Errors
    ///
    /// [`WebError::LocalAddr`].
    pub fn local_addr(&self) -> Result<SocketAddr, WebError> {
        self.listener.local_addr().map_err(WebError::LocalAddr)
    }

    /// Serves `coordinator` until `shutdown` completes.
    pub async fn run<C: Clock + 'static>(
        self,
        coordinator: Arc<Coordinator<C>>,
        shutdown: impl Future<Output = ()>,
    ) {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let pages = Arc::new(Pages::new());
        let mut connections = JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            let permit = tokio::select! {
                () = &mut shutdown => break,
                permit = Arc::clone(&slots).acquire_owned() => match permit {
                    Ok(permit) => permit,
                    Err(_) => break,
                },
            };
            let accepted = tokio::select! {
                () = &mut shutdown => break,
                accepted = self.listener.accept() => accepted,
            };
            // Reap finished connections so the set stays small.
            while connections.try_join_next().is_some() {}
            let (stream, peer) = match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::debug!(%error, "web accept failed");
                    continue;
                }
            };
            let coordinator = Arc::clone(&coordinator);
            let pages = Arc::clone(&pages);
            let api = Arc::clone(&self.api);
            let scim = Arc::clone(&self.scim);
            connections.spawn(async move {
                let _permit = permit;
                let service = hyper::service::service_fn(move |request| {
                    let coordinator = Arc::clone(&coordinator);
                    let pages = Arc::clone(&pages);
                    let api = Arc::clone(&api);
                    let scim = Arc::clone(&scim);
                    async move {
                        Ok::<_, Infallible>(
                            handle(&coordinator, &pages, &api, &scim, request, peer.ip()).await,
                        )
                    }
                });
                let served = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_TIMEOUT)
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
                if let Err(error) = served {
                    tracing::debug!(%error, "web connection failed");
                }
            });
        }
        connections.shutdown().await;
    }
}

/// The static pages and the policy that lets the join page's script run.
struct Pages {
    join: Bytes,
    join_policy: HeaderValue,
}

impl Pages {
    fn new() -> Self {
        let hash = STANDARD.encode(ring::digest::digest(
            &ring::digest::SHA256,
            JOIN_SCRIPT.as_bytes(),
        ));
        let join = page(
            "Join an acequia network",
            "<p>This link adds a device to an acequia network.</p>\
             <p><a id=\"open\" href=\"#\">Open in acequia</a></p>\
             <p id=\"none\" hidden>This link carries no network.</p>\
             <p>No acequia app yet? Install it, then open this link again.</p>",
            Some(JOIN_SCRIPT),
        );
        Self {
            join: Bytes::from(join),
            join_policy: HeaderValue::from_str(&format!(
                "default-src 'none'; script-src 'sha256-{hash}'; style-src 'unsafe-inline'"
            ))
            .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'")),
        }
    }
}

fn page(title: &str, body: &str, script: Option<&str>) -> String {
    let script = script.map_or_else(String::new, |script| format!("<script>{script}</script>"));
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{title}</title><style>body{{font-family:system-ui,sans-serif;max-width:32rem;\
         margin:3rem auto;padding:0 1rem;line-height:1.5}}</style></head>\
         <body><h1>{title}</h1>{body}{script}</body></html>"
    )
}

async fn handle<C: Clock>(
    coordinator: &Coordinator<C>,
    pages: &Pages,
    api: &Api,
    scim: &Scim,
    request: Request<Incoming>,
    peer: std::net::IpAddr,
) -> Response<Full<Bytes>> {
    if request.uri().to_string().len() > MAX_TARGET {
        return text(StatusCode::URI_TOO_LONG, "request too long");
    }
    if request.uri().path() == "/api" || request.uri().path().starts_with("/api/") {
        return Box::pin(crate::api::serve(api, coordinator, request, peer)).await;
    }
    if request.uri().path().starts_with("/scim/") {
        return Box::pin(crate::scim::serve(scim, coordinator, request, peer)).await;
    }
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    match request.uri().path() {
        "/auth/callback" => callback(coordinator, request.uri().query().unwrap_or("")).await,
        "/invite" => {
            let mut response = html(StatusCode::OK, pages.join.clone());
            response
                .headers_mut()
                .insert(header::CONTENT_SECURITY_POLICY, pages.join_policy.clone());
            response
        }
        "/healthz" => text(StatusCode::OK, "ok"),
        _ => text(StatusCode::NOT_FOUND, "not found"),
    }
}

async fn callback<C: Clock>(coordinator: &Coordinator<C>, query: &str) -> Response<Full<Bytes>> {
    let mut parsed = CallbackQuery::default();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let slot = match key.as_ref() {
            "state" => &mut parsed.state,
            "code" => &mut parsed.code,
            "error" => &mut parsed.error,
            _ => continue,
        };
        if slot.is_some() {
            return text(StatusCode::BAD_REQUEST, "repeated parameter");
        }
        *slot = Some(value.into_owned());
    }
    match coordinator.provider_callback(&parsed).await {
        Ok(CallbackOutcome::App(location)) => {
            let Ok(location) = HeaderValue::from_str(&location) else {
                return text(StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect");
            };
            let mut response = html(
                StatusCode::SEE_OTHER,
                Bytes::from(page("Signed in", "<p>Return to the acequia app.</p>", None)),
            );
            response.headers_mut().insert(header::LOCATION, location);
            response
        }
        Ok(CallbackOutcome::Unknown) => html(
            StatusCode::BAD_REQUEST,
            Bytes::from(page(
                "Sign-in not found",
                "<p>This sign-in expired or was already used. Start again from the acequia app.</p>",
                None,
            )),
        ),
        Err(error) => {
            tracing::warn!(%error, "provider callback failed");
            html(
                StatusCode::SERVICE_UNAVAILABLE,
                Bytes::from(page(
                    "Sign-in failed",
                    "<p>The network could not finish this sign-in. Try again later.</p>",
                    None,
                )),
            )
        }
    }
}

pub(crate) fn text(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    respond(
        status,
        Bytes::from_static(body.as_bytes()),
        "text/plain; charset=utf-8",
    )
}

fn html(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut response = respond(status, body, "text/html; charset=utf-8");
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
    );
    response
}

pub(crate) fn respond(
    status: StatusCode,
    body: Bytes,
    kind: &'static str,
) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(body));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}
