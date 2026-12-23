//! The SCIM 2.0 server (`/scim/v2`, RFC 7643 and 7644) on the
//! coordinator's web endpoint: the organization's identity provider
//! creates, changes and turns off people, and says who is in its groups.
//! What that does to accounts and groups is the service's
//! ([`crate::Coordinator`]'s directory functions); this module speaks the
//! protocol as Okta and Microsoft Entra ID do.
//!
//! Every call carries the directory's own token (`Authorization: Bearer
//! aqs_...`), which is good nowhere else, as no API token is good here.
//!
//! Off unless `[scim] enabled`; then every replica serves it, stateless
//! over the shared database (budgets live in each replica's memory, which
//! counts what the others granted).

mod discovery;
mod filter;
mod resource;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::SpendingLimit;
use acequia_core::{IpNetwork, LocalId, ScimToken};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderValue};
use hyper::http::request::Parts;
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{Value, json};

use self::filter::Filter;
use self::resource::Edit as _;
use crate::api::caller_at;
use crate::api::client::{self, ForwardedHeader};
use crate::api::limits::Limiter;
use crate::error::Error;
use crate::limits::{Caller, SharedLimits};
use crate::model::Clock;
use crate::server::Router;
use crate::service::{Coordinator, SCIM_PAGE_MAX, ScimError, ScimPerson};
use crate::store::ScimKey;

/// Where the server is, below the public URL.
pub const SCIM_PATH: &str = "/scim/v2";
/// Largest request body read: a group of some 15 000 people.
pub const SCIM_MAX_BODY: usize = 1024 * 1024;
/// Resources in a page when the client names no `count`.
const PAGE_DEFAULT: u32 = 100;

const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// `[scim]` with defaults applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScimSettings {
    /// Serve `/scim/v2`; otherwise it answers 404.
    pub enabled: bool,
    /// The URL resources are located under, without a trailing slash;
    /// `None` when the public URL is not known.
    pub base_url: Option<String>,
    /// Networks of the proxies whose forwarding header names the client.
    pub trusted_proxies: Vec<IpNetwork>,
    /// The forwarding header those proxies write.
    pub forwarded_header: ForwardedHeader,
    /// Requests per minute, sustained.
    pub requests_per_minute: u32,
    /// Requests in a burst.
    pub burst: u32,
    /// Failed authentications per client address per minute.
    pub failed_auth_per_minute: u32,
    /// The sign-in provider, as accounts name it, whose subjects are the
    /// directory's external ids.
    pub identities: Option<String>,
}

impl Default for ScimSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: None,
            trusted_proxies: Vec::new(),
            forwarded_header: ForwardedHeader::default(),
            requests_per_minute: 1_200,
            burst: 120,
            failed_auth_per_minute: 30,
            identities: None,
        }
    }
}

/// The server's state on one replica.
#[derive(Debug)]
pub struct Scim {
    settings: ScimSettings,
    per_connection: Arc<Limiter>,
    failures: Arc<Limiter>,
}

impl From<ScimSettings> for Scim {
    fn from(settings: ScimSettings) -> Self {
        Self {
            per_connection: Arc::new(per_connection(&settings)),
            failures: Arc::new(failures(&settings)),
            settings,
        }
    }
}

fn per_connection(settings: &ScimSettings) -> Limiter {
    Limiter::new(settings.requests_per_minute, settings.burst)
}

fn failures(settings: &ScimSettings) -> Limiter {
    let per_minute = settings.failed_auth_per_minute;
    Limiter::new(per_minute, per_minute)
}

/// A refused call.
#[derive(Debug)]
struct Fail {
    status: StatusCode,
    kind: Option<&'static str>,
    detail: String,
    retry_after: Option<Duration>,
}

impl Fail {
    fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            kind: None,
            detail: detail.into(),
            retry_after: None,
        }
    }

    fn limited(wait: Duration) -> Self {
        Self {
            retry_after: Some(wait),
            ..Self::new(StatusCode::TOO_MANY_REQUESTS, "too many requests")
        }
    }

    fn response(self, request_id: &str) -> Response<Full<Bytes>> {
        let mut body = json!({
            "schemas": [ERROR_SCHEMA],
            "status": self.status.as_str(),
            "detail": self.detail,
        });
        if let Some(kind) = self.kind {
            body["scimType"] = kind.into();
        }
        let mut response = answer(self.status, &body, request_id);
        if let Some(wait) = self.retry_after {
            let secs = wait.as_secs().saturating_add(1);
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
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

impl From<ScimError> for Fail {
    fn from(error: ScimError) -> Self {
        let (status, kind) = match &error {
            ScimError::NotFound => (StatusCode::NOT_FOUND, None),
            ScimError::Uniqueness(_) | ScimError::Other(Error::UserNameTaken(_)) => {
                (StatusCode::CONFLICT, Some("uniqueness"))
            }
            ScimError::InvalidValue(_) => (StatusCode::BAD_REQUEST, Some("invalidValue")),
            ScimError::InvalidFilter(_) => (StatusCode::BAD_REQUEST, Some("invalidFilter")),
            ScimError::InvalidPath(_) => (StatusCode::BAD_REQUEST, Some("invalidPath")),
            ScimError::InvalidSyntax(_) => (StatusCode::BAD_REQUEST, Some("invalidSyntax")),
            ScimError::Mutability(_) => (StatusCode::BAD_REQUEST, Some("mutability")),
            ScimError::LastOwner => (StatusCode::CONFLICT, None),
            ScimError::TooMany(_) => (StatusCode::FORBIDDEN, None),
            // Disconnected since the token was checked.
            ScimError::Other(Error::NoDirectory) => return unauthorized(),
            ScimError::Other(error) => {
                tracing::error!(%error, "directory call failed");
                return Self::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable; try again");
            }
        };
        Self {
            kind,
            ..Self::new(status, error.to_string())
        }
    }
}

fn unauthorized() -> Fail {
    Fail::new(StatusCode::UNAUTHORIZED, "the token is missing or not good")
}

/// What a call names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route<'a> {
    Users,
    User(&'a str),
    Groups,
    Group(&'a str),
    Config,
    ResourceTypes,
    ResourceType(&'a str),
    Schemas,
    Schema(&'a str),
}

impl<'a> Route<'a> {
    fn parse(path: &'a str) -> Option<Self> {
        let path = path.strip_prefix(SCIM_PATH)?.strip_prefix('/')?;
        let path = path.strip_suffix('/').unwrap_or(path);
        let (kind, id) = match path.split_once('/') {
            Some((kind, id)) => (kind, Some(id)),
            None => (path, None),
        };
        Some(match (kind, id) {
            ("Users", None) => Self::Users,
            ("Users", Some(id)) => Self::User(id),
            ("Groups", None) => Self::Groups,
            ("Groups", Some(id)) => Self::Group(id),
            ("ServiceProviderConfig", None) => Self::Config,
            ("ResourceTypes", None) => Self::ResourceTypes,
            ("ResourceTypes", Some(name)) => Self::ResourceType(name),
            ("Schemas", None) => Self::Schemas,
            ("Schemas", Some(urn)) => Self::Schema(urn),
            _ => return None,
        })
    }

    /// For metrics.
    const fn template(self) -> &'static str {
        match self {
            Self::Users => "/scim/v2/Users",
            Self::User(_) => "/scim/v2/Users/{id}",
            Self::Groups => "/scim/v2/Groups",
            Self::Group(_) => "/scim/v2/Groups/{id}",
            Self::Config => "/scim/v2/ServiceProviderConfig",
            Self::ResourceTypes | Self::ResourceType(_) => "/scim/v2/ResourceTypes",
            Self::Schemas | Self::Schema(_) => "/scim/v2/Schemas",
        }
    }
}

/// An answer to a call that worked.
struct Reply {
    status: StatusCode,
    body: Option<Value>,
}

impl From<Value> for Reply {
    fn from(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            body: Some(body),
        }
    }
}

impl Reply {
    const EMPTY: Self = Self {
        status: StatusCode::NO_CONTENT,
        body: None,
    };

    fn created(body: Value) -> Self {
        Self {
            status: StatusCode::CREATED,
            body: Some(body),
        }
    }
}

/// Answers a request to `/scim/...` from `peer`.
pub(crate) async fn serve<C: Clock>(
    scim: &Scim,
    coordinator: &Coordinator<C>,
    request: Request<Incoming>,
    peer: IpAddr,
) -> Response<Full<Bytes>> {
    if !scim.settings.enabled {
        // No hint that the server exists.
        return crate::web::text(StatusCode::NOT_FOUND, "not found");
    }
    let request_id = LocalId::random().map_or_else(|_| "0".repeat(32), |id| id.to_string());
    let (parts, body) = request.into_parts();
    let path = parts.uri.path().to_owned();
    let route = Route::parse(&path);
    let response = match scim.call(coordinator, &parts, route, body, peer).await {
        Ok(Reply { status, body }) => {
            let body = body.unwrap_or(Value::Null);
            let mut response = answer(status, &body, &request_id);
            if status == StatusCode::CREATED
                && let Some(location) = body["meta"]["location"].as_str()
                && let Ok(location) = HeaderValue::from_str(location)
            {
                response.headers_mut().insert(header::LOCATION, location);
            }
            response
        }
        Err(fail) => {
            tracing::debug!(status = %fail.status, detail = fail.detail, %request_id, "directory call refused");
            fail.response(&request_id)
        }
    };
    coordinator.metrics().api_requests.inc([
        route.map_or("unmatched", Route::template),
        crate::metrics::status_class(response.status().as_u16()),
    ]);
    response
}

/// An answer with `body`, or without one when it is null.
fn answer(status: StatusCode, body: &Value, request_id: &str) -> Response<Full<Bytes>> {
    let bytes = if body.is_null() {
        Vec::new()
    } else {
        body.to_string().into_bytes()
    };
    let mut response = crate::api::json_response(status, bytes, request_id);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/scim+json"),
    );
    response
}

impl Scim {
    /// Counts its budgets together with the replicas `router` links to.
    #[must_use]
    pub fn with_router(self, router: &Router) -> Self {
        self.sharing(router.limits())
    }

    fn sharing(mut self, limits: &SharedLimits) -> Self {
        self.per_connection =
            per_connection(&self.settings).shared(limits, SpendingLimit::Directory);
        self.failures = failures(&self.settings).shared(limits, SpendingLimit::DirectoryFailures);
        self
    }

    /// Whether `/scim/v2` is served.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.settings.enabled
    }

    async fn call<C: Clock>(
        &self,
        coordinator: &Coordinator<C>,
        parts: &Parts,
        route: Option<Route<'_>>,
        body: Incoming,
        peer: IpAddr,
    ) -> Result<Reply, Fail> {
        let client = client::client_address(
            peer,
            &parts.headers,
            &self.settings.trusted_proxies,
            self.settings.forwarded_header,
        );
        let client = caller_at(client);
        self.failures.check(client).map_err(Fail::limited)?;
        let connection = self.authenticate(coordinator, parts, client).await?;
        self.per_connection
            .take(Caller::new("directory", connection.as_bytes()))
            .map_err(Fail::limited)?;
        let route = route.ok_or_else(|| Fail::from(ScimError::NotFound))?;
        let body = Limited::new(body, SCIM_MAX_BODY)
            .collect()
            .await
            .map_err(|_| {
                Fail::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("a request has at most {SCIM_MAX_BODY} bytes"),
                )
            })?
            .to_bytes();
        let call = Call {
            coordinator,
            base: self.settings.base_url.as_deref().unwrap_or(SCIM_PATH),
            query: Query::parse(parts.uri.query().unwrap_or("")),
            body,
        };
        call.run(&parts.method, route).await
    }

    /// The connection whose token the call carries.
    async fn authenticate<C: Clock>(
        &self,
        coordinator: &Coordinator<C>,
        parts: &Parts,
        client: Caller,
    ) -> Result<LocalId, Fail> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                let (scheme, token) = value.split_once(' ')?;
                scheme
                    .eq_ignore_ascii_case("bearer")
                    .then(|| token.trim().parse::<ScimToken>().ok())?
            });
        if let Some(token) = token
            && coordinator
                .scim_authenticate(&token)
                .await
                .map_err(|error| Fail::from(ScimError::from(error)))?
        {
            return Ok(token.connection());
        }
        // Only the budget spent matters here; a refusal is coming anyway.
        let _spent = self.failures.take(client);
        Err(unauthorized())
    }
}

/// The parameters a call may carry.
#[derive(Debug, Default)]
struct Query {
    filter: Option<String>,
    start: Option<i64>,
    count: Option<i64>,
    /// Members are left out of groups.
    without_members: bool,
}

impl Query {
    fn parse(query: &str) -> Self {
        let mut parsed = Self::default();
        let names_members = |list: &str| {
            list.split(',')
                .any(|name| name.trim().eq_ignore_ascii_case("members"))
        };
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.to_ascii_lowercase().as_str() {
                "filter" => parsed.filter = Some(value.into_owned()),
                "startindex" => parsed.start = value.parse().ok(),
                "count" => parsed.count = value.parse().ok(),
                "excludedattributes" => parsed.without_members |= names_members(&value),
                "attributes" => parsed.without_members |= !names_members(&value),
                _ => {}
            }
        }
        parsed
    }

    /// The first resource wanted, counted from 1, and how many.
    fn page(&self) -> (u32, u32) {
        let start = u32::try_from(self.start.unwrap_or(1).max(1)).unwrap_or(u32::MAX);
        let count = self.count.unwrap_or_else(|| PAGE_DEFAULT.into()).max(0);
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        (start, count.min(SCIM_PAGE_MAX))
    }
}

/// An authenticated call.
struct Call<'a, C> {
    coordinator: &'a Coordinator<C>,
    /// What resources are located under.
    base: &'a str,
    query: Query,
    body: Bytes,
}

impl<C: Clock> Call<'_, C> {
    async fn run(self, method: &Method, route: Route<'_>) -> Result<Reply, Fail> {
        match (route, method.as_str()) {
            (Route::Users, "GET") => self.list_users().await,
            (Route::Users, "POST") => self.create_user().await,
            (Route::User(id), "GET") => self.user(id).await,
            (Route::User(id), "PUT" | "PATCH") => self.update_user(id, method).await,
            (Route::User(id), "DELETE") => {
                self.coordinator.scim_delete_user(resource_id(id)?).await?;
                Ok(Reply::EMPTY)
            }
            (Route::Groups, "GET") => self.list_groups().await,
            (Route::Groups, "POST") => self.create_group().await,
            (Route::Group(id), "GET") => self.group(id).await,
            (Route::Group(id), "PUT" | "PATCH") => self.update_group(id, method).await,
            (Route::Group(id), "DELETE") => {
                self.coordinator.scim_delete_group(resource_id(id)?).await?;
                Ok(Reply::EMPTY)
            }
            (Route::Config, "GET") => Ok(discovery::config(self.base).into()),
            (Route::ResourceTypes, "GET") => {
                Ok(whole_list(&discovery::resource_types(self.base)).into())
            }
            (Route::ResourceType(name), "GET") => named(discovery::resource_types(self.base), name),
            (Route::Schemas, "GET") => Ok(whole_list(&discovery::schemas(self.base)).into()),
            (Route::Schema(urn), "GET") => named(discovery::schemas(self.base), urn),
            _ => Err(Fail::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method not allowed",
            )),
        }
    }

    fn json(&self) -> Result<Value, ScimError> {
        serde_json::from_slice(&self.body)
            .map_err(|error| ScimError::InvalidSyntax(format!("the body is not JSON: {error}")))
    }

    async fn list_users(&self) -> Result<Reply, Fail> {
        let (start, count) = self.query.page();
        let filter = Filter::parse(self.query.filter.as_deref())?;
        let name;
        let key = match &filter {
            Filter::All => ScimKey::All,
            Filter::Id(None) => return Ok(list(start, 0, &[]).into()),
            Filter::Id(Some(id)) => ScimKey::Id(*id),
            Filter::ExternalId(id) => ScimKey::ExternalId(id),
            Filter::UserName(text) => {
                name = text.to_lowercase();
                ScimKey::UserName(&name)
            }
            Filter::DisplayName(_) => return Err(Filter::unsupported().into()),
        };
        let (users, total) = self.coordinator.scim_users(key, start - 1, count).await?;
        let users: Vec<_> = users
            .iter()
            .map(|user| resource::user(user, self.base))
            .collect();
        Ok(list(start, total, &users).into())
    }

    async fn user(&self, id: &str) -> Result<Reply, Fail> {
        let key = ScimKey::Id(resource_id(id)?);
        let (users, _) = self.coordinator.scim_users(key, 0, 1).await?;
        let user = users.first().ok_or(ScimError::NotFound)?;
        Ok(resource::user(user, self.base).into())
    }

    async fn create_user(&self) -> Result<Reply, Fail> {
        let mut person = ScimPerson {
            active: true,
            ..ScimPerson::default()
        };
        resource::PersonEdit::new(&mut person, None).replace(&self.json()?)?;
        let user = self.coordinator.scim_create_user(person).await?;
        Ok(Reply::created(resource::user(&user, self.base)))
    }

    async fn update_user(&self, id: &str, method: &Method) -> Result<Reply, Fail> {
        let id = resource_id(id)?;
        let body = self.json()?;
        let patch = method == Method::PATCH;
        let user = self
            .coordinator
            .scim_update_user(id, |person| {
                if patch {
                    return resource::PersonEdit::new(person, Some(id)).patch(&body);
                }
                // What is not said about access or identity stays: leaving
                // it out is no order to change it.
                *person = ScimPerson {
                    active: person.active,
                    external_id: person.external_id.take(),
                    ..ScimPerson::default()
                };
                resource::PersonEdit::new(person, Some(id)).replace(&body)
            })
            .await?;
        Ok(resource::user(&user, self.base).into())
    }

    async fn list_groups(&self) -> Result<Reply, Fail> {
        let (start, count) = self.query.page();
        let filter = Filter::parse(self.query.filter.as_deref())?;
        let key = match &filter {
            Filter::All => ScimKey::All,
            Filter::Id(None) => return Ok(list(start, 0, &[]).into()),
            Filter::Id(Some(id)) => ScimKey::Id(*id),
            Filter::ExternalId(id) => ScimKey::ExternalId(id),
            Filter::DisplayName(name) => ScimKey::DisplayName(name),
            Filter::UserName(_) => return Err(Filter::unsupported().into()),
        };
        let (groups, total) = self.coordinator.scim_groups(key, start - 1, count).await?;
        let groups: Vec<_> = groups
            .iter()
            .map(|group| resource::group(group, self.base, !self.query.without_members))
            .collect();
        Ok(list(start, total, &groups).into())
    }

    async fn group(&self, id: &str) -> Result<Reply, Fail> {
        let key = ScimKey::Id(resource_id(id)?);
        let (groups, _) = self.coordinator.scim_groups(key, 0, 1).await?;
        let group = groups.first().ok_or(ScimError::NotFound)?;
        Ok(resource::group(group, self.base, !self.query.without_members).into())
    }

    async fn create_group(&self) -> Result<Reply, Fail> {
        let mut said = resource::GroupEdit::default();
        said.replace(&self.json()?)?;
        let group = self
            .coordinator
            .scim_create_group(said.external_id, said.display_name, said.members)
            .await?;
        Ok(Reply::created(resource::group(&group, self.base, true)))
    }

    async fn update_group(&self, id: &str, method: &Method) -> Result<Reply, Fail> {
        let id = resource_id(id)?;
        let body = self.json()?;
        let patch = method == Method::PATCH;
        let group = self
            .coordinator
            .scim_update_group(id, |group| {
                let mut said = resource::GroupEdit {
                    id: Some(id),
                    external_id: group.external_id.take(),
                    display_name: std::mem::take(&mut group.display_name),
                    members: std::mem::take(&mut group.members),
                };
                if patch {
                    said.patch(&body)?;
                } else {
                    said.replace(&body)?;
                }
                group.external_id = said.external_id;
                group.display_name = said.display_name;
                group.members = said.members;
                Ok(())
            })
            .await?;
        if patch {
            return Ok(Reply::EMPTY);
        }
        Ok(resource::group(&group, self.base, true).into())
    }
}

/// The id in a path; one that is not an id names nothing.
fn resource_id(text: &str) -> Result<LocalId, ScimError> {
    text.parse().map_err(|_| ScimError::NotFound)
}

fn list(start: u32, total: u32, resources: &[Value]) -> Value {
    json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    })
}

fn whole_list(resources: &[Value]) -> Value {
    list(
        1,
        u32::try_from(resources.len()).unwrap_or(u32::MAX),
        resources,
    )
}

/// The one of `resources` with the id `id`.
fn named(resources: Vec<Value>, id: &str) -> Result<Reply, Fail> {
    resources
        .into_iter()
        .find(|resource| resource["id"] == *id)
        .map(Reply::from)
        .ok_or_else(|| ScimError::NotFound.into())
}

/// Members named by a value: a list of `{"value": id}`, one of them, or an
/// id alone.
fn members(value: &Value) -> Result<BTreeSet<LocalId>, ScimError> {
    let id = |member: &Value| {
        let text = member.as_str().or_else(|| member["value"].as_str());
        text.and_then(|text| text.parse().ok())
            .ok_or_else(|| ScimError::InvalidValue(format!("members: no user is {member}")))
    };
    match value {
        Value::Null => Ok(BTreeSet::new()),
        Value::Array(list) => list.iter().map(id).collect(),
        one => Ok(BTreeSet::from([id(one)?])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_parse() {
        assert_eq!(Route::parse("/scim/v2/Users"), Some(Route::Users));
        assert_eq!(Route::parse("/scim/v2/Users/"), Some(Route::Users));
        assert_eq!(Route::parse("/scim/v2/Users/a"), Some(Route::User("a")));
        assert_eq!(Route::parse("/scim/v2/Bulk"), None);
        assert_eq!(Route::parse("/scim/v2"), None);
        assert_eq!(Route::parse("/scim/v2x/Users"), None);
    }

    #[test]
    fn pages_are_bounded() {
        assert_eq!(Query::parse("").page(), (1, PAGE_DEFAULT));
        assert_eq!(Query::parse("startIndex=0&count=-3").page(), (1, 0));
        assert_eq!(
            Query::parse("startIndex=201&count=5000").page(),
            (201, SCIM_PAGE_MAX)
        );
        assert!(Query::parse("excludedAttributes=members").without_members);
        assert!(Query::parse("attributes=id,displayName").without_members);
        assert!(!Query::parse("attributes=members").without_members);
    }

    #[test]
    fn replicas_count_the_budgets_together() {
        let settings = ScimSettings {
            burst: 2,
            failed_auth_per_minute: 2,
            ..ScimSettings::default()
        };
        let (here, there) = (SharedLimits::default(), SharedLimits::default());
        let one = Scim::from(settings.clone()).sharing(&here);
        let other = Scim::from(settings).sharing(&there);
        let caller = Caller::new("directory", b"okta");
        for _ in 0..2 {
            one.per_connection.take(caller).unwrap();
            one.failures.take(caller).unwrap();
        }
        assert!(other.per_connection.check(caller).is_ok());
        there.spent_elsewhere(&here.take());
        assert!(other.per_connection.check(caller).is_err());
        assert!(other.failures.check(caller).is_err());
    }
}
