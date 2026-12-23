//! The SCIM 2.0 server end to end, with the requests Okta and Microsoft
//! Entra ID send, over loopback HTTP, and what they do to accounts, groups
//! and devices. Every test runs on SQLite and on Postgres when
//! `ACEQUIA_TEST_POSTGRES` names a server (`just test-postgres`).

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]
#![expect(
    clippy::too_many_lines,
    reason = "each scenario reads top to bottom as a provider's calls come"
)]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::model::{ExternalIdentity, InviteApproval, User, UserKind, UserName};
use acequia_coordinator::scim::{Scim, ScimSettings};
use acequia_coordinator::web::WebServer;
use acequia_coordinator::{
    Coordinator, Disconnect, ErasureOptions, Error, MapTo, NewInvite, NewInviteTarget,
    OnDeactivate, ScimError, ScimEventKind, ScimProvider, ScimState,
};
use acequia_core::control::admin::{AdminCall, AdminError, AdminReply, Change, Role};
use acequia_core::{ApiToken, DeviceId, GroupId, LocalId, UserId};
use serde_json::{Value, json};
use support::{Db, Harness, ManualClock};
use tokio::sync::oneshot;

macro_rules! on_every_backend {
    ($($name:ident),* $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    let harness = super::Harness::new(super::Db::Sqlite).await.unwrap();
                    super::$name(harness).await;
                }
            )*
        }
        mod postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    if let Some(harness) = super::Harness::new(super::Db::Postgres).await {
                        super::$name(harness).await;
                    }
                }
            )*
        }
    };
}

on_every_backend!(
    only_the_directory_s_token_opens_it,
    okta_brings_people_in_and_takes_them_out,
    entra_s_requests_work,
    pages_and_filters_follow_the_protocol,
    an_account_with_the_same_address_waits_for_an_administrator,
    people_who_sign_in_with_the_directory_are_recognised,
    the_last_active_owner_stays,
    mapped_groups_follow_and_give_no_role,
    administrators_do_not_undo_the_directory,
    revoking_takes_devices_and_invitations,
    a_replaced_token_works_for_an_hour_and_then_fails,
    a_person_s_records_are_exported_and_erased,
);

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/// The identity provider's end of the connection.
struct Idp {
    base: String,
    token: String,
    client: reqwest::Client,
    _stop: oneshot::Sender<()>,
}

#[derive(Debug)]
struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    json: Value,
}

impl Answer {
    #[track_caller]
    fn ok(&self, status: u16) -> &Value {
        assert_eq!(self.status, status, "{:?}", self.json);
        &self.json
    }

    #[track_caller]
    fn refused(&self, status: u16, kind: Option<&str>) {
        assert_eq!(self.status, status, "{:?}", self.json);
        assert_eq!(
            self.json["schemas"][0],
            "urn:ietf:params:scim:api:messages:2.0:Error"
        );
        assert_eq!(self.json["status"], status.to_string());
        assert_eq!(self.json["scimType"].as_str(), kind);
    }

    fn id(&self) -> String {
        self.json["id"].as_str().unwrap().to_owned()
    }
}

impl Idp {
    async fn connect(h: &Harness) -> Self {
        let token = h
            .admin
            .scim_connect(ScimProvider::Okta, OnDeactivate::Suspend)
            .await
            .unwrap();
        Self::serve(h.replica().await, settings(), &token.to_string()).await
    }

    async fn serve(
        coordinator: Coordinator<ManualClock>,
        settings: ScimSettings,
        token: &str,
    ) -> Self {
        let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap()
            .with_scim(Scim::from(settings));
        let base = format!("http://{}/scim/v2", web.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(web.run(Arc::new(coordinator), async {
            let _ = stopped.await;
        }));
        Self {
            base,
            token: token.to_owned(),
            client: reqwest::Client::new(),
            _stop: stop,
        }
    }

    async fn send(&self, method: &str, path: &str, body: Option<String>) -> Answer {
        let mut request = self
            .client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
                format!("{}{path}", self.base),
            )
            .header("content-type", "application/scim+json");
        if !self.token.is_empty() {
            request = request.bearer_auth(&self.token);
        }
        if let Some(body) = body {
            request = request.body(body);
        }
        let response = request.send().await.unwrap();
        let (status, headers) = (response.status().as_u16(), response.headers().clone());
        let text = response.text().await.unwrap();
        Answer {
            status,
            headers,
            json: serde_json::from_str(&text).unwrap_or(Value::Null),
        }
    }

    async fn get(&self, path: &str) -> Answer {
        self.send("GET", path, None).await
    }

    async fn post(&self, path: &str, body: &Value) -> Answer {
        self.send("POST", path, Some(body.to_string())).await
    }

    async fn put(&self, path: &str, body: &Value) -> Answer {
        self.send("PUT", path, Some(body.to_string())).await
    }

    async fn patch(&self, path: &str, operations: &Value) -> Answer {
        let body = json!({ "schemas": [PATCH], "Operations": operations });
        self.send("PATCH", path, Some(body.to_string())).await
    }

    async fn delete(&self, path: &str) -> Answer {
        self.send("DELETE", path, None).await
    }

    /// Adds a person as Okta does and returns their path.
    async fn person(&self, name: &str) -> String {
        let made = self.post("/Users", &okta_user(name)).await;
        made.ok(201);
        format!("/Users/{}", made.id())
    }

    async fn active(&self, path: &str, active: bool) -> Answer {
        self.patch(
            path,
            &json!([{ "op": "replace", "value": { "active": active } }]),
        )
        .await
    }
}

fn settings() -> ScimSettings {
    ScimSettings {
        enabled: true,
        base_url: Some("https://join.acme.example/scim/v2".to_owned()),
        burst: 1_000,
        ..ScimSettings::default()
    }
}

fn okta_user(name: &str) -> Value {
    json!({
        "schemas": [USER],
        "userName": format!("{name}@acme.example"),
        "name": { "givenName": name, "familyName": "Paz" },
        "emails": [{ "primary": true, "value": format!("{name}@acme.example"), "type": "work" }],
        "displayName": format!("{name} Paz"),
        "locale": "en-US",
        "externalId": format!("00u-{name}"),
        "groups": [],
        "password": "never kept",
        "active": true,
    })
}

async fn account(h: &Harness, name: &str) -> User {
    h.admin.user(name).await.unwrap()
}

async fn suspended(h: &Harness, name: &str) -> bool {
    account(h, name).await.suspended.is_some()
}

async fn member(h: &Harness, name: &str) -> UserId {
    let name = UserName::try_from(name).unwrap();
    h.admin.create_user(name, false, None).await.unwrap().id
}

async fn role(h: &Harness, user: UserId, role: Role) {
    let member = true;
    h.admin
        .apply_as_operator(Change::RoleSet { user, role, member })
        .await
        .unwrap();
}

async fn group(h: &Harness, name: &str) -> GroupId {
    h.admin
        .create_group(name.try_into().unwrap(), BTreeSet::new())
        .await
        .unwrap()
        .id
}

async fn people_of(h: &Harness, group: GroupId) -> BTreeSet<UserId> {
    let members = h.admin.group_members(group).await.unwrap();
    members.users.into_iter().collect()
}

async fn kinds(h: &Harness) -> Vec<ScimEventKind> {
    let events = h.admin.scim_events(100).await.unwrap();
    events.into_iter().map(|event| event.kind).collect()
}

async fn call(h: &Harness, device: DeviceId, call: AdminCall) -> Result<AdminReply, AdminError> {
    h.admin.admin(device, call, &|_| false).await.result
}

async fn only_the_directory_s_token_opens_it(h: Harness) {
    let mut idp = Idp::connect(&h).await;
    idp.get("/ServiceProviderConfig").await.ok(200);
    let types = idp.get("/ResourceTypes").await;
    assert_eq!(types.ok(200)["totalResults"], 2);
    let schema = idp.get(&format!("/Schemas/{USER}")).await;
    assert_eq!(schema.ok(200)["name"], "User");
    idp.get("/Schemas/urn:nothing").await.refused(404, None);
    idp.get("/Bulk").await.refused(404, None);
    idp.post("/ServiceProviderConfig", &json!({}))
        .await
        .refused(405, None);
    idp.send("POST", "/Users", Some("{".to_owned()))
        .await
        .refused(400, Some("invalidSyntax"));
    let large = format!("\"{}\"", "a".repeat(1024 * 1024 + 1));
    idp.send("POST", "/Users", Some(large))
        .await
        .refused(413, None);

    let good = std::mem::take(&mut idp.token);
    let refused = idp.get("/Users").await;
    refused.refused(401, None);
    assert!(refused.headers.contains_key("www-authenticate"));
    for token in [
        "nonsense".to_owned(),
        ApiToken::generate(LocalId::from([1; 16]))
            .unwrap()
            .to_string(),
        good.replace("aqs_", "aqt_"),
    ] {
        idp.token = token;
        idp.get("/Users").await.refused(401, None);
    }
    // None of those was the directory's: they say nothing about it.
    let status = h.admin.scim_status().await.unwrap().unwrap();
    assert_eq!(status.state, ScimState::Connected);

    // Off, nothing is there.
    let off = ScimSettings {
        enabled: false,
        ..settings()
    };
    let closed = Idp::serve(h.replica().await, off, &good).await;
    let answer = closed.get("/Users").await;
    assert_eq!((answer.status, answer.json), (404, Value::Null));

    let tight = ScimSettings {
        requests_per_minute: 1,
        burst: 2,
        failed_auth_per_minute: 1,
        ..settings()
    };
    let mut tight = Idp::serve(h.replica().await, tight, &good).await;
    tight.get("/Users").await.ok(200);
    tight.get("/Users").await.ok(200);
    let limited = tight.get("/Users").await;
    limited.refused(429, None);
    assert!(limited.headers.contains_key("retry-after"));
    tight.token.clear();
    tight.get("/Users").await.refused(401, None);
    tight.get("/Users").await.refused(429, None);

    h.admin
        .scim_disconnect(Disconnect::KeepSuspended)
        .await
        .unwrap();
    idp.token = good;
    idp.get("/Users").await.refused(401, None);
}

async fn okta_brings_people_in_and_takes_them_out(h: Harness) {
    let idp = Idp::connect(&h).await;
    let found = idp
        .get("/Users?filter=userName%20eq%20%22ana%40acme.example%22&startIndex=1&count=100")
        .await;
    assert_eq!(found.ok(200)["totalResults"], 0);
    assert_eq!(found.json["Resources"], json!([]));

    let made = idp.post("/Users", &okta_user("ana")).await;
    let ana = format!("/Users/{}", made.ok(201)["id"].as_str().unwrap());
    let location = format!("https://join.acme.example/scim/v2{ana}");
    assert_eq!(made.headers["location"], location.as_str());
    assert_eq!(made.headers["content-type"], "application/scim+json");
    assert_eq!(made.json["meta"]["location"], location);
    assert_eq!(made.json["active"], true);
    assert_eq!(made.json["name"]["givenName"], "ana");
    assert!(made.json.get("password").is_none());
    let user = account(&h, "ana@acme.example").await;
    assert_eq!(user.kind, UserKind::Member { identity: None });
    let device = h.device("ana-laptop", "ana@acme.example").await;
    idp.post("/Users", &okta_user("ana"))
        .await
        .refused(409, Some("uniqueness"));

    // Okta updates a profile by reading it and putting it back.
    let mut profile = idp.get(&ana).await.ok(200).clone();
    profile["userName"] = "Ana.Paz@acme.example".into();
    profile["name"]["familyName"] = "Paz Sol".into();
    let put = idp.put(&ana, &profile).await;
    assert_eq!(put.ok(200)["name"]["familyName"], "Paz Sol");
    assert_eq!(account(&h, "Ana.Paz@acme.example").await.id, user.id);

    // Turned off: nothing works; turned on: everything is back.
    assert_eq!(idp.active(&ana, false).await.ok(200)["active"], false);
    let held = account(&h, "Ana.Paz@acme.example").await.suspended.unwrap();
    assert!(held.by_directory);
    assert!(matches!(
        h.admin.netmap(device.id).await,
        Err(Error::UserSuspended(_))
    ));
    idp.active(&ana, true).await.ok(200);
    h.admin.netmap(device.id).await.unwrap();

    // The operator lets somebody in whom the directory keeps out; the
    // directory repeating itself does not undo that.
    idp.active(&ana, false).await.ok(200);
    assert!(h.admin.reactivate_user(user.id).await.unwrap());
    idp.active(&ana, false).await.ok(200);
    assert!(!suspended(&h, "Ana.Paz@acme.example").await);
    idp.active(&ana, true).await.ok(200);

    // Leaving `active` out of a PUT changes nobody's access.
    profile.as_object_mut().unwrap().remove("active");
    assert_eq!(idp.put(&ana, &profile).await.ok(200)["active"], true);

    // Deleted: suspended, unknown to the directory, and the same account
    // when they return.
    assert_eq!(idp.delete(&ana).await.status, 204);
    idp.get(&ana).await.refused(404, None);
    idp.delete(&ana).await.refused(404, None);
    assert!(suspended(&h, "Ana.Paz@acme.example").await);
    let again = idp.post("/Users", &okta_user("ana")).await;
    assert_eq!(
        format!("/Users/{}", again.ok(201)["id"].as_str().unwrap()),
        ana
    );
    let back = h.admin.user(&user.id.to_string()).await.unwrap();
    assert_eq!(back.suspended, None);
    h.admin.netmap(device.id).await.unwrap();
    assert_eq!(h.admin.users().await.unwrap().len(), 1);
}

async fn entra_s_requests_work(h: Harness) {
    let idp = Idp::connect(&h).await;
    let made = idp
        .post(
            "/Users",
            &json!({
                "schemas": [USER, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
                "externalId": "58342554-38d6-4ec8-948c-50044d0a33fd",
                "userName": "bea@acme.example",
                "active": true,
                "displayName": "Bea",
                "emails": [{ "primary": true, "type": "work", "value": "bea@acme.example" }],
                "meta": { "resourceType": "User" },
                "name": { "formatted": "Bea Sol", "familyName": "Sol", "givenName": "Bea" },
                "roles": [],
            }),
        )
        .await;
    made.ok(201);
    let bea = format!("/Users/{}", made.id());
    let changed = idp
        .patch(
            &bea,
            &json!([
                { "op": "Replace", "path": "emails[type eq \"work\"].value", "value": "b@acme.example" },
                { "op": "Replace", "path": "name.familyName", "value": "Luna" },
                { "op": "Add",
                  "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department",
                  "value": "Ops" },
                { "op": "Replace", "value": { "displayName": "Bea Luna" } },
            ]),
        )
        .await;
    assert_eq!(changed.ok(200)["emails"][0]["value"], "b@acme.example");
    assert_eq!(changed.json["name"]["familyName"], "Luna");
    assert_eq!(changed.json["displayName"], "Bea Luna");
    idp.patch(
        &bea,
        &json!([{ "op": "Replace", "path": "active", "value": "False" }]),
    )
    .await
    .ok(200);
    assert!(suspended(&h, "bea@acme.example").await);
    idp.patch(
        &bea,
        &json!([{ "op": "Replace", "path": "active", "value": "True" }]),
    )
    .await
    .ok(200);
    assert!(!suspended(&h, "bea@acme.example").await);
    idp.patch(
        &bea,
        &json!([{ "op": "Replace", "path": "id", "value": "x" }]),
    )
    .await
    .refused(400, Some("mutability"));

    let made = idp
        .post(
            "/Groups",
            &json!({
                "schemas": [GROUP],
                "externalId": "8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159",
                "displayName": "Engineering",
                "meta": { "resourceType": "Group" },
            }),
        )
        .await;
    let engineering = format!("/Groups/{}", made.ok(201)["id"].as_str().unwrap());
    let ref_bea = json!([{ "$ref": null, "value": bea.trim_start_matches("/Users/") }]);
    let added = idp
        .patch(
            &engineering,
            &json!([{ "op": "Add", "path": "members", "value": ref_bea }]),
        )
        .await;
    assert_eq!((added.status, added.json), (204, Value::Null));
    let whole = idp.get(&engineering).await;
    assert_eq!(whole.ok(200)["members"].as_array().unwrap().len(), 1);
    let without = idp
        .get("/Groups?excludedAttributes=members&filter=displayName%20eq%20%22Engineering%22")
        .await;
    assert_eq!(without.ok(200)["totalResults"], 1);
    assert!(without.json["Resources"][0].get("members").is_none());
    let removed = idp
        .patch(
            &engineering,
            &json!([{ "op": "Remove", "path": "members", "value": ref_bea }]),
        )
        .await;
    assert_eq!(removed.status, 204);
    assert_eq!(idp.get(&engineering).await.json["members"], json!([]));
    idp.patch(
        &engineering,
        &json!([{ "op": "Add", "path": "members", "value": [{ "value": "nobody" }] }]),
    )
    .await
    .refused(400, Some("invalidValue"));
    let stranger = LocalId::from([3; 16]).to_string();
    idp.patch(
        &engineering,
        &json!([{ "op": "Add", "path": "members", "value": [{ "value": stranger }] }]),
    )
    .await
    .refused(400, Some("invalidValue"));
    assert_eq!(idp.delete(&engineering).await.status, 204);
    idp.get(&engineering).await.refused(404, None);
}

async fn pages_and_filters_follow_the_protocol(h: Harness) {
    let idp = Idp::connect(&h).await;
    let mut names = BTreeSet::new();
    for n in 0..5 {
        idp.person(&format!("p{n}")).await;
        names.insert(format!("p{n}@acme.example"));
    }
    let mut seen = BTreeSet::new();
    for start in [1, 3, 5] {
        let page = idp.get(&format!("/Users?startIndex={start}&count=2")).await;
        assert_eq!(page.ok(200)["totalResults"], 5);
        assert_eq!(page.json["startIndex"], start);
        let users = page.json["Resources"].as_array().unwrap();
        assert_eq!(page.json["itemsPerPage"], users.len());
        seen.extend(
            users
                .iter()
                .map(|user| user["userName"].as_str().unwrap().to_owned()),
        );
    }
    assert_eq!(seen, names);
    let none = idp.get("/Users?count=0").await;
    assert_eq!(none.ok(200)["totalResults"], 5);
    assert_eq!(none.json["Resources"], json!([]));
    for (filter, total) in [
        ("userName%20eq%20%22P1%40ACME.example%22", 1),
        ("externalId%20eq%20%2200u-p2%22", 1),
        ("externalId%20eq%20%2200U-P2%22", 0),
        ("id%20eq%20%22nothing%22", 0),
    ] {
        let found = idp.get(&format!("/Users?filter={filter}")).await;
        assert_eq!(found.ok(200)["totalResults"], total, "{filter}");
    }
    for filter in ["title%20eq%20%22x%22", "userName%20co%20%22p%22"] {
        idp.get(&format!("/Users?filter={filter}"))
            .await
            .refused(400, Some("invalidFilter"));
    }
    idp.post("/Users", &json!({ "userName": "" }))
        .await
        .refused(400, Some("invalidValue"));
    idp.post("/Users", &json!({ "userName": "a\nb" }))
        .await
        .refused(400, Some("invalidValue"));
}

async fn an_account_with_the_same_address_waits_for_an_administrator(h: Harness) {
    let idp = Idp::connect(&h).await;
    let ana = member(&h, "Ana@acme.example").await;
    let bruno = member(&h, "bruno@acme.example").await;
    let team = group(&h, "team").await;
    let (ana_there, bruno_there) = (idp.person("ana").await, idp.person("bruno").await);
    let id = |path: &str| path.trim_start_matches("/Users/").to_owned();
    let made = idp
        .post(
            "/Groups",
            &json!({ "displayName": "Team", "externalId": "g",
                "members": [{ "value": id(&ana_there) }, { "value": id(&bruno_there) }] }),
        )
        .await;
    made.ok(201);
    h.admin
        .scim_map("Team", MapTo::Existing(team))
        .await
        .unwrap();
    let pending = h.admin.scim_unlinked().await.unwrap();
    assert_eq!(
        pending
            .iter()
            .map(|user| user.candidate)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([Some(ana), Some(bruno)])
    );

    // Until then nothing the directory says reaches the accounts.
    idp.active(&ana_there, false).await.ok(200);
    assert!(!suspended(&h, "Ana@acme.example").await);
    assert_eq!(people_of(&h, team).await, BTreeSet::new());
    assert_eq!(h.admin.users().await.unwrap().len(), 2);

    // The same person: what was said meanwhile applies.
    let (_, linked) = h.admin.scim_link("ANA@acme.example").await.unwrap();
    assert_eq!(linked.id, ana);
    assert!(suspended(&h, "Ana@acme.example").await);
    assert_eq!(people_of(&h, team).await, BTreeSet::from([ana]));

    // Somebody else: an account of their own.
    let (_, separate) = h.admin.scim_separate(&id(&bruno_there)).await.unwrap();
    assert_ne!(separate.id, bruno);
    assert_eq!(
        people_of(&h, team).await,
        BTreeSet::from([ana, separate.id])
    );
    assert!(matches!(
        h.admin.scim_link("bruno@acme.example").await,
        Err(ScimError::NotFound)
    ));
    let seen = kinds(&h).await;
    for kind in [
        ScimEventKind::UserUnlinked,
        ScimEventKind::UserLinked,
        ScimEventKind::UserCreated,
        ScimEventKind::UserSuspended,
    ] {
        assert!(seen.contains(&kind), "{kind:?} in {seen:?}");
    }
}

async fn people_who_sign_in_with_the_directory_are_recognised(h: Harness) {
    let issuer = "https://acme.okta.example".to_owned();
    let identity = |subject: &str| ExternalIdentity {
        provider: issuer.clone(),
        subject: subject.to_owned(),
    };
    let ana = h
        .admin
        .create_user(
            UserName::try_from("ana").unwrap(),
            false,
            Some(identity("00u-ana")),
        )
        .await
        .unwrap();
    let token = h
        .admin
        .scim_connect(ScimProvider::Okta, OnDeactivate::Suspend)
        .await
        .unwrap();
    let coordinator = h.replica().await.with_scim_identities(Some(issuer.clone()));
    let idp = Idp::serve(coordinator, settings(), &token.to_string()).await;
    let there = idp.person("ana").await;
    assert_eq!(h.admin.users().await.unwrap().len(), 1);
    idp.active(&there, false).await.ok(200);
    assert!(suspended(&h, "ana").await);
    assert_eq!(account(&h, "ana").await.id, ana.id);
    // Somebody new signs in as the account the directory made.
    idp.person("bea").await;
    assert_eq!(
        account(&h, "bea@acme.example").await.kind,
        UserKind::Member {
            identity: Some(identity("00u-bea"))
        }
    );
}

async fn the_last_active_owner_stays(h: Harness) {
    let idp = Idp::connect(&h).await;
    let (olga_there, omar_there) = (idp.person("olga").await, idp.person("omar").await);
    let olga = account(&h, "olga@acme.example").await.id;
    let omar = account(&h, "omar@acme.example").await.id;
    role(&h, olga, Role::Owner).await;
    role(&h, omar, Role::Owner).await;

    // One of two owners goes like anybody else.
    idp.active(&olga_there, false).await.ok(200);
    assert!(suspended(&h, "olga@acme.example").await);
    idp.active(&omar_there, false).await.refused(409, None);
    idp.delete(&omar_there).await.refused(409, None);
    assert!(!suspended(&h, "omar@acme.example").await);
    // The directory reads what is true, and tries again later.
    assert_eq!(idp.get(&omar_there).await.ok(200)["active"], true);
    assert_eq!(
        kinds(&h)
            .await
            .iter()
            .filter(|kind| **kind == ScimEventKind::Rejected)
            .count(),
        2
    );
    idp.active(&olga_there, true).await.ok(200);
    idp.active(&omar_there, false).await.ok(200);
}

async fn mapped_groups_follow_and_give_no_role(h: Harness) {
    let idp = Idp::connect(&h).await;
    let owner = member(&h, "root").await;
    role(&h, owner, Role::Owner).await;
    let console = h.device("root-laptop", "root").await.id;
    let ana = idp.person("ana").await;
    let ana_id = ana.trim_start_matches("/Users/").to_owned();
    let local = member(&h, "local").await;
    let owners = group(&h, "owners").await;
    h.admin.add_user_to_group(local, owners).await.unwrap();
    let made = idp
        .post(
            "/Groups",
            &json!({ "displayName": "owners", "externalId": "g1",
                "members": [{ "value": ana_id }] }),
        )
        .await;
    let there = format!("/Groups/{}", made.ok(201)["id"].as_str().unwrap());
    let user = account(&h, "ana@acme.example").await.id;
    // A group of the same name changes nothing by itself.
    assert_eq!(people_of(&h, owners).await, BTreeSet::from([local]));

    h.admin
        .scim_map("owners", MapTo::Existing(owners))
        .await
        .unwrap();
    assert_eq!(people_of(&h, owners).await, BTreeSet::from([user]));
    let device = h.device("ana-laptop", "ana@acme.example").await.id;
    assert!(
        call(&h, device, AdminCall::Invites).await.is_err(),
        "no role"
    );

    // Nobody else changes who is in it.
    assert!(matches!(
        h.admin.add_user_to_group(local, owners).await,
        Err(Error::GroupManagedByDirectory(_))
    ));
    let history = AdminCall::History {
        before: None,
        rule: None,
        author: None,
    };
    let AdminReply::History(versions) = call(&h, console, history).await.unwrap() else {
        panic!()
    };
    let refused = call(
        &h,
        console,
        AdminCall::Submit {
            change: Change::Membership {
                group: owners,
                member: acequia_core::control::admin::Member::User(local),
                join: true,
            },
            base_version: versions[0].version,
            note: String::new(),
        },
    )
    .await;
    assert!(
        matches!(refused, Err(AdminError::Invalid(_))),
        "{refused:?}"
    );

    let other = h
        .admin
        .create_group("other".try_into().unwrap(), BTreeSet::new())
        .await
        .unwrap();
    idp.post(
        "/Groups",
        &json!({ "displayName": "Other", "externalId": "g2" }),
    )
    .await
    .ok(201);
    assert!(matches!(
        h.admin.scim_map("Other", MapTo::Existing(owners)).await,
        Err(ScimError::Uniqueness(_))
    ));
    h.admin
        .scim_map("Other", MapTo::Existing(other.id))
        .await
        .unwrap();

    // Leaving out the members empties nothing; an empty list does.
    idp.put(
        &there,
        &json!({ "displayName": "Owners", "externalId": "g1" }),
    )
    .await
    .ok(200);
    assert_eq!(people_of(&h, owners).await, BTreeSet::from([user]));
    idp.put(&there, &json!({ "displayName": "Owners", "members": [] }))
        .await
        .ok(200);
    assert_eq!(people_of(&h, owners).await, BTreeSet::new());
    idp.patch(
        &there,
        &json!([{ "op": "add", "path": "members", "value": [{ "value": ana_id }] }]),
    )
    .await;
    // Gone from the directory, or unmapped: the people stay, and are
    // administered here again.
    assert_eq!(idp.delete(&there).await.status, 204);
    assert_eq!(people_of(&h, owners).await, BTreeSet::from([user]));
    assert!(h.admin.add_user_to_group(local, owners).await.unwrap());
    h.admin.delete_group(other.id).await.unwrap();
    let groups = h.admin.scim_all_groups().await.unwrap();
    assert_eq!(
        groups[0].target,
        acequia_coordinator::ScimTarget::Unassigned
    );
}

async fn administrators_do_not_undo_the_directory(h: Harness) {
    let idp = Idp::connect(&h).await;
    let owner = member(&h, "root").await;
    role(&h, owner, Role::Owner).await;
    let helper = member(&h, "helper").await;
    role(&h, helper, Role::PeopleAdmin).await;
    let consoles = [
        h.device("root-laptop", "root").await.id,
        h.device("helper-laptop", "helper").await.id,
    ];
    let there = idp.person("ana").await;
    let ana = account(&h, "ana@acme.example").await.id;
    let suspend = || AdminCall::UserSuspend { user: ana };
    let reactivate = || AdminCall::UserReactivate { user: ana };
    let refused = Err(AdminError::ManagedByDirectory);

    idp.active(&there, false).await.ok(200);
    for console in consoles {
        assert_eq!(call(&h, console, reactivate()).await, refused);
        // Taking the suspension over would be the way around it.
        assert_eq!(call(&h, console, suspend()).await, refused);
        assert_eq!(call(&h, console, reactivate()).await, refused);
        assert!(
            account(&h, "ana@acme.example")
                .await
                .suspended
                .unwrap()
                .by_directory
        );
    }

    // The operator can, and it is in the audit log.
    assert!(h.admin.reactivate_user(ana).await.unwrap());
    let log = h.admin.audit_log(1).await.unwrap();
    assert_eq!(log[0].2, "user.reactivate");
    // The directory still says no: administrators do not, whoever holds it.
    assert!(h.admin.suspend_user(ana).await.unwrap());
    assert_eq!(call(&h, consoles[0], reactivate()).await, refused);
    // Once it says yes, the operator's suspension is theirs to lift.
    idp.active(&there, true).await.ok(200);
    assert!(suspended(&h, "ana@acme.example").await);
    call(&h, consoles[0], reactivate()).await.unwrap();
    assert!(!suspended(&h, "ana@acme.example").await);

    // Deleted there while suspended: still the directory's decision.
    idp.delete(&there).await;
    assert_eq!(call(&h, consoles[1], suspend()).await, refused);
    assert_eq!(call(&h, consoles[1], reactivate()).await, refused);
    // Without a directory nobody is stuck.
    h.admin
        .scim_disconnect(Disconnect::KeepSuspended)
        .await
        .unwrap();
    assert!(suspended(&h, "ana@acme.example").await);
    call(&h, consoles[1], reactivate()).await.unwrap();
    assert!(!suspended(&h, "ana@acme.example").await);

    // Or everyone comes back with the disconnection.
    let token = h
        .admin
        .scim_connect(ScimProvider::Okta, OnDeactivate::Suspend)
        .await
        .unwrap();
    let idp = Idp::serve(h.replica().await, settings(), &token.to_string()).await;
    let there = idp.person("bea").await;
    idp.active(&there, false).await.ok(200);
    let bea = account(&h, "bea@acme.example").await.id;
    let back = h
        .admin
        .scim_disconnect(Disconnect::Reactivate)
        .await
        .unwrap();
    assert_eq!(back, [bea]);
}

async fn revoking_takes_devices_and_invitations(h: Harness) {
    let idp = Idp::connect(&h).await;
    h.admin
        .scim_set_on_deactivate(OnDeactivate::Revoke)
        .await
        .unwrap();
    let there = idp.person("ana").await;
    let ana = account(&h, "ana@acme.example").await.id;
    let device = h.device("ana-laptop", "ana@acme.example").await;
    let other = h.device("server", "bruno").await;
    let (invite, _) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::User(ana),
            max_uses: Some(1),
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: InviteApproval::None,
        })
        .await
        .unwrap();
    idp.active(&there, false).await.ok(200);
    let devices = h.admin.devices().await.unwrap();
    let revoked = |id| {
        let found = devices.iter().find(|device| device.id == id).unwrap();
        found.revoked_at.is_some()
    };
    assert!(revoked(device.id));
    assert!(!revoked(other.id));
    let invites = h.admin.invites().await.unwrap();
    let found = invites.iter().find(|found| found.id == invite.id).unwrap();
    assert!(found.revoked_at.is_some());
    assert_eq!(kinds(&h).await[0], ScimEventKind::UserRevoked);
    // The account returns; the devices do not.
    idp.active(&there, true).await.ok(200);
    assert!(!suspended(&h, "ana@acme.example").await);
    h.admin.netmap(device.id).await.unwrap_err();
}

async fn a_replaced_token_works_for_an_hour_and_then_fails(h: Harness) {
    let mut idp = Idp::connect(&h).await;
    let state = async || h.admin.scim_status().await.unwrap().unwrap().state;
    assert_eq!(state().await, ScimState::Waiting);
    idp.get("/Users").await.ok(200);
    assert_eq!(state().await, ScimState::Connected);
    assert!(matches!(
        h.admin
            .scim_connect(ScimProvider::Entra, OnDeactivate::Suspend)
            .await,
        Err(Error::DirectoryConnected)
    ));
    let new = h.admin.scim_rotate().await.unwrap().to_string();
    h.clock.advance(3_599);
    idp.get("/Users").await.ok(200);
    h.clock.advance(1);
    for _ in 0..4 {
        idp.get("/Users").await.refused(401, None);
        assert_eq!(state().await, ScimState::Connected);
    }
    idp.get("/Users").await.refused(401, None);
    assert_eq!(state().await, ScimState::Failing);
    // Nobody loses access; the new token ends it.
    let old = std::mem::replace(&mut idp.token, new);
    idp.get("/Users").await.ok(200);
    assert_eq!(state().await, ScimState::Connected);
    // One refused call and silence for two hours is failing too.
    idp.token = old;
    idp.get("/Users").await.refused(401, None);
    h.clock.advance(2 * 3_600);
    h.admin.sweep_scim().await.unwrap();
    assert_eq!(state().await, ScimState::Failing);
}

async fn a_person_s_records_are_exported_and_erased(h: Harness) {
    let idp = Idp::connect(&h).await;
    let there = idp.person("ana").await;
    idp.active(&there, false).await.ok(200);
    member(&h, "bruno@acme.example").await;
    idp.person("bruno").await;
    let ana = account(&h, "ana@acme.example").await.id;
    let bruno = account(&h, "bruno@acme.example").await.id;
    let export = h.admin.export_person(ana, Vec::new()).await.unwrap();
    let export = serde_json::to_value(export).unwrap();
    assert_eq!(export["provisioned"][0]["external_id"], "00u-ana");
    assert_eq!(export["provisioned"][0]["family_name"], "Paz");
    let export = h.admin.export_person(bruno, Vec::new()).await.unwrap();
    let export = serde_json::to_value(export).unwrap();
    assert_eq!(export["provisioned"][0]["account"], Value::Null);

    for user in [ana, bruno] {
        h.admin
            .erase_user(user, &ErasureOptions::default())
            .await
            .unwrap();
    }
    assert_eq!(idp.get("/Users").await.ok(200)["totalResults"], 0);
    let events = h.admin.scim_events(100).await.unwrap();
    assert_ne!(events, []);
    for event in events {
        let text = format!("{} {}", event.subject, event.detail);
        assert!(!text.contains("acme.example"), "{text}");
    }
}
