//! The HTTP admin API (`/api/v1`) on the coordinator's web endpoint, for
//! the organization's other systems: an HR platform creating invites, a
//! provisioning script, an audit export.
//!
//! Every call carries an API token (`Authorization: Bearer aqt_...`). The
//! token acts as its role on behalf of the owner who created it, and every
//! call goes through the same service functions and permission, reach and
//! approval checks as the app's calls over the control session; the API
//! adds what tokens alone have: scopes, an address allowlist, a request
//! budget, idempotency keys and a log of every call. Errors are RFC 9457
//! problems with a stable `code`.
//!
//! Off unless `[api] enabled`; then every replica serves it, stateless over
//! the shared database (budgets live in each replica's memory). The
//! `OpenAPI` 3.1 document is served at `/api/v1/openapi.json` and committed
//! as `docs/api/openapi.json`.

pub(crate) mod analytics;
pub(crate) mod client;
pub use client::ForwardedHeader;
pub(crate) mod limits;
pub(crate) mod routes;
pub mod schema;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::admin::{AdminError, Field, Scope};
use acequia_core::control::{ServerMessage, SpendingLimit};
use acequia_core::{IpNetwork, LocalId, TokenId};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use utoipa::OpenApi as _;

use self::limits::Limiter;
use self::schema::{FieldError, Problem};
use crate::limits::Caller;
use crate::model::Clock;
use crate::server::Router;
use crate::service::{ApiCall, ApiCaller, Coordinator, Dispatch, TokenRefusal};
use crate::store::KeyUse;

pub use routes::ApiDoc;

/// Largest request body read.
pub const MAX_BODY: usize = 64 * 1024;
/// Longest `Idempotency-Key`.
const MAX_KEY: usize = 255;

/// `[api]` with defaults applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiSettings {
    /// Serve `/api/v1`; otherwise it answers 404.
    pub enabled: bool,
    /// Networks of the proxies whose forwarding header names the client.
    pub trusted_proxies: Vec<IpNetwork>,
    /// The forwarding header those proxies write; the other is ignored.
    pub forwarded_header: client::ForwardedHeader,
    /// Requests per token per minute, sustained.
    pub requests_per_minute: u32,
    /// Requests per token in a burst.
    pub burst: u32,
    /// Failed authentications per client address per minute.
    pub failed_auth_per_minute: u32,
}

impl Default for ApiSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            trusted_proxies: Vec::new(),
            forwarded_header: client::ForwardedHeader::default(),
            requests_per_minute: 600,
            burst: 60,
            failed_auth_per_minute: 30,
        }
    }
}

/// The API's state on one replica.
pub struct Api {
    settings: ApiSettings,
    per_token: Arc<Limiter>,
    failures: Arc<Limiter>,
    /// Delivers notices (requests to approve, say) to sessions.
    router: Option<Arc<Router>>,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl From<ApiSettings> for Api {
    fn from(settings: ApiSettings) -> Self {
        Self {
            per_token: Arc::new(per_token(&settings)),
            failures: Arc::new(failures(&settings)),
            settings,
            router: None,
        }
    }
}

fn per_token(settings: &ApiSettings) -> Limiter {
    Limiter::new(settings.requests_per_minute, settings.burst)
}

fn failures(settings: &ApiSettings) -> Limiter {
    let per_minute = settings.failed_auth_per_minute;
    Limiter::new(per_minute, per_minute)
}

/// What a client address is counted as.
pub(crate) fn caller_at(client: IpAddr) -> Caller {
    match client {
        IpAddr::V4(ip) => Caller::new("ip4", &ip.octets()),
        IpAddr::V6(ip) => Caller::new("ip6", &ip.octets()),
    }
}

impl Api {
    /// Pushes the notices calls cause (a request to approve, say) through
    /// `router` to the sessions of the people concerned, and counts its
    /// budgets together with the replicas `router` links to.
    #[must_use]
    pub fn with_router(mut self, router: Arc<Router>) -> Self {
        let limits = router.limits();
        let join = |limit, counter: Limiter| {
            let counter = Arc::new(counter.reporting(limits.reporter(limit)));
            limits.join(limit, &counter);
            counter
        };
        self.per_token = join(SpendingLimit::ApiToken, per_token(&self.settings));
        self.failures = join(SpendingLimit::ApiFailures, failures(&self.settings));
        self.router = Some(router);
        self
    }

    /// Whether `/api/v1` is served.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.settings.enabled
    }
}

/// A refused call: a problem and what it is about.
#[derive(Debug)]
pub(crate) struct Fail {
    status: StatusCode,
    code: &'static str,
    detail: Option<String>,
    errors: Option<Vec<FieldError>>,
    scope: Option<Scope>,
    id: Option<String>,
    retry_after: Option<Duration>,
}

impl Fail {
    pub(crate) const fn new(status: StatusCode, code: &'static str) -> Self {
        Self {
            status,
            code,
            detail: None,
            errors: None,
            scope: None,
            id: None,
            retry_after: None,
        }
    }

    pub(crate) fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// `422 invalid` naming one field.
    pub(crate) fn invalid(field: &str, code: &str, message: impl Into<String>) -> Self {
        let mut fail = Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid");
        fail.errors = Some(vec![FieldError {
            field: field.to_owned(),
            code: code.to_owned(),
            message: message.into(),
        }]);
        fail
    }

    pub(crate) const fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found")
    }

    fn limited(wait: Duration) -> Self {
        let mut fail = Self::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        fail.retry_after = Some(wait);
        fail
    }

    fn title(&self) -> &'static str {
        match self.code {
            "token_missing" => "No API token",
            "token_invalid" => "Invalid API token",
            "token_expired" => "API token expired",
            "token_revoked" => "API token revoked",
            "token_owner_suspended" => "The API token's creator is suspended",
            "ip_not_allowed" => "Client address not allowed",
            "scope_missing" => "Scope missing",
            "forbidden" => "Not allowed",
            "not_found" => "Not found",
            "method_not_allowed" => "Method not allowed",
            "name_taken" => "Name taken",
            "last_owner" => "Last owner",
            "managed_by_scim" => "Managed by the directory",
            "idempotent_replay" => "Already done",
            "stale_base" => "Stale base version",
            "conflict" => "Conflict",
            "body_too_large" => "Body too large",
            "invalid" => "Invalid request",
            "rate_limited" => "Too many requests",
            _ => "Unavailable",
        }
    }

    fn response(self, request_id: &str) -> Response<Full<Bytes>> {
        let problem = Problem {
            kind: format!("urn:acequia:problem:{}", self.code),
            title: self.title().to_owned(),
            status: self.status.as_u16(),
            code: self.code.to_owned(),
            detail: self.detail,
            errors: self.errors,
            scope: self.scope.map(|scope| scope.as_str().to_owned()),
            id: self.id,
        };
        let body = serde_json::to_vec(&problem).unwrap_or_default();
        let mut response = json_response(self.status, body, request_id);
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if let Some(wait) = self.retry_after {
            let secs = wait
                .as_secs()
                .saturating_add(u64::from(wait.subsec_nanos() > 0))
                .max(1);
            if let Ok(value) = HeaderValue::from_str(&secs.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, value);
            }
        }
        if self.status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"acequia\""),
            );
        }
        response
    }
}

impl From<AdminError> for Fail {
    fn from(error: AdminError) -> Self {
        match error {
            AdminError::Forbidden | AdminError::SelfApproval => {
                Self::new(StatusCode::FORBIDDEN, "forbidden")
            }
            AdminError::NotFound => Self::not_found(),
            AdminError::Invalid(problems) => {
                let mut fail = Self::new(StatusCode::UNPROCESSABLE_ENTITY, "invalid");
                fail.errors = Some(
                    problems
                        .into_iter()
                        .map(|problem| FieldError {
                            field: field_name(problem.field).to_owned(),
                            code: "invalid".to_owned(),
                            message: problem.message,
                        })
                        .collect(),
                );
                fail
            }
            AdminError::StaleBase { current } => Self::new(StatusCode::CONFLICT, "stale_base")
                .detail(format!("the policy is at version {current}")),
            AdminError::NameTaken => Self::new(StatusCode::CONFLICT, "name_taken"),
            AdminError::LastOwner => Self::new(StatusCode::CONFLICT, "last_owner"),
            AdminError::ManagedByDirectory => Self::new(StatusCode::CONFLICT, "managed_by_scim")
                .detail("change it in the organization's identity provider"),
            AdminError::Limited => Self::limited(Duration::from_secs(2)),
            AdminError::Internal => Self::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            error @ (AdminError::Stale { .. }
            | AdminError::NotPending(_)
            | AdminError::TooManyPending { .. }
            | AdminError::NoChange
            | AdminError::NamedByRules { .. }) => {
                Self::new(StatusCode::CONFLICT, "conflict").detail(error.to_string())
            }
        }
    }
}

const fn field_name(field: Field) -> &'static str {
    match field {
        Field::Name => "name",
        Field::Description => "description",
        Field::Who => "who",
        Field::Except => "except",
        Field::Reaches => "reaches",
        Field::Ports => "ports",
        Field::Requires => "requires",
        Field::Schedule => "schedule",
        Field::Note => "note",
        Field::Request => "request",
        Field::Url => "url",
        Field::Events => "events",
    }
}

/// A successful answer.
#[derive(Debug)]
pub(crate) struct Reply {
    status: StatusCode,
    body: Option<Vec<u8>>,
    /// The body's media type.
    content_type: &'static str,
    /// What the call created or touched (`invite:<id>`), for the activity
    /// log and idempotency keys.
    object: Option<String>,
}

impl Reply {
    pub(crate) fn json(status: StatusCode, value: &impl serde::Serialize) -> Result<Self, Fail> {
        let body = serde_json::to_vec(value).map_err(|error| {
            tracing::error!(%error, "cannot encode an API answer");
            Fail::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
        })?;
        Ok(Self {
            status,
            body: Some(body),
            content_type: "application/json",
            object: None,
        })
    }

    /// `200` with a CSV body.
    pub(crate) fn csv(text: String) -> Self {
        Self {
            status: StatusCode::OK,
            body: Some(text.into_bytes()),
            content_type: "text/csv; charset=utf-8",
            object: None,
        }
    }

    /// `200` with a Parquet file.
    pub(crate) fn parquet(file: Vec<u8>) -> Self {
        Self {
            status: StatusCode::OK,
            body: Some(file),
            content_type: "application/vnd.apache.parquet",
            object: None,
        }
    }

    pub(crate) const fn empty() -> Self {
        Self {
            status: StatusCode::NO_CONTENT,
            body: None,
            content_type: "application/json",
            object: None,
        }
    }

    pub(crate) fn about(mut self, object: String) -> Self {
        self.object = Some(object);
        self
    }
}

pub(crate) fn json_response(
    status: StatusCode,
    body: Vec<u8>,
    request_id: &str,
) -> Response<Full<Bytes>> {
    let mut response = crate::web::respond(status, Bytes::from(body), "application/json");
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}

/// What a handler gets.
pub(crate) struct Context<'a, C> {
    pub(crate) coordinator: &'a Coordinator<C>,
    pub(crate) token: &'a ApiCaller,
    pub(crate) query: Vec<(String, String)>,
    pub(crate) body: Bytes,
    pub(crate) notices: Vec<Dispatch>,
}

impl<C> Context<'_, C> {
    /// The value of query parameter `name`.
    pub(crate) fn param(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The body as `T`.
    pub(crate) fn body<T: serde::de::DeserializeOwned>(&self) -> Result<T, Fail> {
        serde_json::from_slice(&self.body)
            .map_err(|error| Fail::invalid("body", "malformed", error.to_string()))
    }
}

/// Answers a request to `/api/...` from `peer`.
pub(crate) async fn serve<C: Clock>(
    api: &Api,
    coordinator: &Coordinator<C>,
    request: Request<Incoming>,
    peer: IpAddr,
) -> Response<Full<Bytes>> {
    if !api.settings.enabled {
        // No hint that the API exists.
        return crate::web::text(StatusCode::NOT_FOUND, "not found");
    }
    let Answered {
        route,
        problem,
        response,
    } = answer(api, coordinator, request, peer).await;
    let metrics = coordinator.metrics();
    metrics.api_requests.inc([
        route,
        crate::metrics::status_class(response.status().as_u16()),
    ]);
    if let Some(code) = problem {
        metrics.api_problems.inc([code]);
    }
    response
}

/// An answer, with what metrics may say about it.
struct Answered {
    /// The route's template, `unmatched` when no route matched.
    route: &'static str,
    /// The problem code of a refusal.
    problem: Option<&'static str>,
    response: Response<Full<Bytes>>,
}

async fn answer<C: Clock>(
    api: &Api,
    coordinator: &Coordinator<C>,
    request: Request<Incoming>,
    peer: IpAddr,
) -> Answered {
    let request_id = LocalId::random().map_or_else(|_| "0".repeat(32), |id| id.to_string());
    let failed = |route, fail: Fail| Answered {
        route,
        problem: Some(fail.code),
        response: fail.response(&request_id),
    };
    let (parts, body) = request.into_parts();
    let route = match routes::Route::parse(&parts.method, parts.uri.path(), coordinator.org_id()) {
        Ok(route) => route,
        Err(fail) => return failed("unmatched", fail),
    };
    let template = route.template();
    if route == routes::Route::OpenApi {
        let document = ApiDoc::openapi().to_pretty_json().unwrap_or_default();
        return Answered {
            route: template,
            problem: None,
            response: json_response(StatusCode::OK, document.into_bytes(), &request_id),
        };
    }
    let client = client::client_address(
        peer,
        &parts.headers,
        &api.settings.trusted_proxies,
        api.settings.forwarded_header,
    );
    if let Err(wait) = api.failures.check(caller_at(client)) {
        return failed(template, Fail::limited(wait));
    }
    let token = match authenticate(api, coordinator, &parts.headers, client).await {
        Ok(token) => token,
        Err(refused) => {
            let (fail, recognised) = *refused;
            if let Some(token) = recognised {
                record(
                    coordinator,
                    &route,
                    &parts.method,
                    token,
                    client,
                    &request_id,
                    Err(&fail),
                )
                .await;
            }
            return failed(template, fail);
        }
    };
    let result = call(api, coordinator, &route, &parts, body, &token).await;
    record(
        coordinator,
        &route,
        &parts.method,
        token.id(),
        client,
        &request_id,
        result.as_ref(),
    )
    .await;
    match result {
        Ok(reply) => Answered {
            route: template,
            problem: None,
            response: {
                let mut response =
                    json_response(reply.status, reply.body.unwrap_or_default(), &request_id);
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static(reply.content_type),
                );
                response
            },
        },
        Err(fail) => failed(template, fail),
    }
}

/// Checks the bearer token; on failure, the problem and the token when
/// the coordinator recognised it (its activity shows the refused call).
async fn authenticate<C: Clock>(
    api: &Api,
    coordinator: &Coordinator<C>,
    headers: &hyper::HeaderMap,
    client: IpAddr,
) -> Result<ApiCaller, Box<(Fail, Option<TokenId>)>> {
    let failed = |fail: Fail, token| {
        // Only the budget spent matters here; a refusal is coming anyway.
        let _spent = api.failures.take(caller_at(client));
        Err(Box::new((fail, token)))
    };
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
        });
    let Some(presented) = presented else {
        return failed(Fail::new(StatusCode::UNAUTHORIZED, "token_missing"), None);
    };
    match coordinator.authenticate_token(presented, client).await {
        Ok(Ok(token)) => Ok(token),
        Ok(Err(refusal)) => {
            let (fail, token) = match refusal {
                TokenRefusal::Invalid => {
                    (Fail::new(StatusCode::UNAUTHORIZED, "token_invalid"), None)
                }
                TokenRefusal::Expired(id) => (
                    Fail::new(StatusCode::UNAUTHORIZED, "token_expired"),
                    Some(id),
                ),
                TokenRefusal::Revoked(id) => (
                    Fail::new(StatusCode::UNAUTHORIZED, "token_revoked"),
                    Some(id),
                ),
                TokenRefusal::CreatorSuspended(id) => (
                    Fail::new(StatusCode::UNAUTHORIZED, "token_owner_suspended"),
                    Some(id),
                ),
                TokenRefusal::IpNotAllowed(id) => {
                    (Fail::new(StatusCode::FORBIDDEN, "ip_not_allowed"), Some(id))
                }
            };
            failed(fail, token)
        }
        Err(error) => {
            tracing::warn!(%error, "cannot check an API token");
            Err(Box::new((
                Fail::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
                None,
            )))
        }
    }
}

/// Runs an authenticated call: budget, scope, body, idempotency, handler.
async fn call<C: Clock>(
    api: &Api,
    coordinator: &Coordinator<C>,
    route: &routes::Route,
    parts: &hyper::http::request::Parts,
    body: Incoming,
    token: &ApiCaller,
) -> Result<Reply, Fail> {
    let caller = Caller::new("token", token.id().local().as_bytes());
    api.per_token.take(caller).map_err(Fail::limited)?;
    if let Some(scope) = route.scope()
        && !token.may(scope)
    {
        let mut fail = Fail::new(StatusCode::FORBIDDEN, "scope_missing")
            .detail(format!("this call needs the {scope} scope"));
        fail.scope = Some(scope);
        return Err(fail);
    }
    let body = match Limited::new(body, MAX_BODY).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => return Err(Fail::new(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large")),
    };
    let key = idempotency_key(&parts.headers)?;
    let writes = parts.method == Method::POST || parts.method == Method::PUT;
    if let (Some(key), true) = (&key, writes) {
        match coordinator
            .take_idempotency_key(token.id(), key, route.template(), &body)
            .await
        {
            Ok(KeyUse::Fresh) => {}
            Ok(KeyUse::Replay { object }) => {
                let mut fail = Fail::new(StatusCode::CONFLICT, "idempotent_replay").detail(
                    "this Idempotency-Key was used in the last 24 hours; secrets are not shown again",
                );
                fail.id =
                    object.and_then(|object| object.split_once(':').map(|(_, id)| id.to_owned()));
                return Err(fail);
            }
            Ok(KeyUse::Mismatch) => {
                return Err(Fail::invalid(
                    "Idempotency-Key",
                    "reused",
                    "the key was used for another request",
                ));
            }
            Err(error) => {
                tracing::warn!(%error, "cannot take an idempotency key");
                return Err(Fail::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable"));
            }
        }
    }
    let query = parts
        .uri
        .query()
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default();
    let mut context = Context {
        coordinator,
        token,
        query,
        body,
        notices: Vec::new(),
    };
    let result = routes::dispatch(&mut context, route).await;
    if let (Some(key), true) = (&key, writes) {
        let (status, object) = match &result {
            Ok(reply) => (reply.status.as_u16(), reply.object.as_deref()),
            Err(fail) => (fail.status.as_u16(), None),
        };
        if let Err(error) = coordinator
            .finish_idempotency_key(token.id(), key, status, object)
            .await
        {
            tracing::warn!(%error, "cannot record an idempotency key's outcome");
        }
    }
    if result.is_ok() {
        deliver(api, coordinator, std::mem::take(&mut context.notices)).await;
    }
    result
}

fn idempotency_key(headers: &hyper::HeaderMap) -> Result<Option<String>, Fail> {
    let Some(value) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let key = value
        .to_str()
        .ok()
        .filter(|key| !key.is_empty() && key.len() <= MAX_KEY)
        .ok_or_else(|| {
            Fail::invalid(
                "Idempotency-Key",
                "invalid",
                format!("1 to {MAX_KEY} visible ASCII characters"),
            )
        })?;
    Ok(Some(key.to_owned()))
}

/// Pushes notices to the sessions of their audience, as the control
/// server does for calls made over sessions.
async fn deliver<C: Clock>(api: &Api, coordinator: &Coordinator<C>, notices: Vec<Dispatch>) {
    let Some(router) = &api.router else {
        return;
    };
    for dispatch in notices {
        let devices = match coordinator.audience(&dispatch.audience).await {
            Ok(devices) => devices,
            Err(error) => {
                tracing::warn!(%error, "cannot resolve who a notice is for");
                continue;
            }
        };
        for device in devices {
            let message = ServerMessage::Notice(Box::new(dispatch.notice.clone()));
            // Offline and overloaded sessions miss it.
            let _missed = router.deliver(device, message);
        }
    }
}

/// Writes a call to its token's activity.
async fn record<C: Clock>(
    coordinator: &Coordinator<C>,
    route: &routes::Route,
    method: &Method,
    token: TokenId,
    client: IpAddr,
    request_id: &str,
    result: Result<&Reply, &Fail>,
) {
    let (status, error_code, object, used) = match result {
        Ok(reply) => (reply.status.as_u16(), None, reply.object.clone(), true),
        Err(fail) => (
            fail.status.as_u16(),
            Some(fail.code),
            None,
            // A refused token was not used.
            !matches!(
                fail.code,
                "token_expired" | "token_revoked" | "ip_not_allowed"
            ),
        ),
    };
    let call = ApiCall {
        token,
        method: method.as_str().to_owned(),
        route: route.template(),
        status,
        error_code,
        object,
        client,
        request_id: request_id.to_owned(),
    };
    if let Err(error) = coordinator.record_api_call(call, used).await {
        tracing::warn!(%error, "cannot record an API call");
    }
}
