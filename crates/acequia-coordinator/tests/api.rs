//! The HTTP admin API end to end: API tokens created and managed through
//! the admin calls the app makes, and `/api/v1` served by the web endpoint
//! over loopback HTTP. Every test runs on SQLite and on Postgres when
//! `ACEQUIA_TEST_POSTGRES` names a server (`just test-postgres`).

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]
#![expect(
    clippy::too_many_lines,
    reason = "each scenario reads top to bottom as the contract describes it"
)]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

use std::sync::Arc;

use acequia_coordinator::InviteLinks;
use acequia_coordinator::api::{Api, ApiDoc, ApiSettings};
use acequia_coordinator::model::{Timestamp, UserName};
use acequia_coordinator::web::WebServer;
use acequia_core::control::RedeemInvite;
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminEvent, AdminReply, Change, ConnectionLock, Notice, OrgSettings,
    Role, Scope, TokenCreated, TokenLifetime, TokenSpec, TokenState, TokenView,
};
use acequia_core::{
    ApiToken, CoordinatorEndpoint, DeviceId, DeviceName, HostName, InviteLink, IpNetwork, UserId,
};
use serde_json::{Value, json};
use support::{Db, Harness};
use tokio::sync::oneshot;
use utoipa::OpenApi as _;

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
    tokens_are_created_used_revoked_and_expire,
    two_owners_approve_and_the_author_claims_once,
    tokens_without_expiry_need_acknowledging_and_tell_owners,
    people_admins_create_tokens_when_owners_allow_it,
    every_endpoint_needs_its_scope_and_its_role,
    allowlists_follow_trusted_proxies,
    budgets_answer_429,
    idempotency_keys_replay_without_secrets,
    calls_land_in_activity_and_audit,
    hr_onboarding_end_to_end,
    problems_follow_rfc_9457,
    people_are_suspended_and_their_tokens_with_them,
);

/// The web endpoint with the API, on a loopback port.
struct Web {
    base: String,
    client: reqwest::Client,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Web {
    async fn start(h: &Harness, settings: ApiSettings) -> Self {
        let links = InviteLinks {
            name: Some(acequia_core::OrgName::try_from("Acme").unwrap()),
            endpoints: vec![
                "vpn.acme.example:7447"
                    .parse::<CoordinatorEndpoint>()
                    .unwrap(),
            ],
            coordinator_key: acequia_core::StaticKeypair::from_secret(&[0x42; 32])
                .coordinator_key(),
            web_host: Some(HostName::try_from("join.acme.example").unwrap()),
        };
        let coordinator = Arc::new(h.replica().await.with_invite_links(links));
        let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap()
            .with_api(Api::from(settings));
        let base = format!("http://{}", web.local_addr().unwrap());
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(web.run(coordinator, async {
            let _ = stopped.await;
        }));
        Self {
            base,
            client: reqwest::Client::new(),
            stop: Some(stop),
            task,
        }
    }

    async fn enabled(h: &Harness) -> Self {
        Self::start(
            h,
            ApiSettings {
                enabled: true,
                ..ApiSettings::default()
            },
        )
        .await
    }

    /// Calls `method path` with `token`, `body` and extra headers.
    async fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
        headers: &[(&str, &str)],
    ) -> Answer {
        let mut request = self.client.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{path}", self.base),
        );
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let text = response.text().await.unwrap();
        let json = serde_json::from_str(&text).unwrap_or(Value::Null);
        Answer {
            status,
            headers,
            json,
            text,
        }
    }

    async fn get(&self, path: &str, token: &str) -> Answer {
        self.call("GET", path, Some(token), None, &[]).await
    }

    async fn post(&self, path: &str, token: &str, body: &Value) -> Answer {
        self.call("POST", path, Some(token), Some(body), &[]).await
    }

    async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.task.await.unwrap();
    }
}

/// One HTTP answer.
#[derive(Debug)]
struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    json: Value,
    text: String,
}

impl Answer {
    fn code(&self) -> &str {
        self.json["code"].as_str().unwrap_or_default()
    }

    /// Asserts a problem with `status` and `code`.
    #[track_caller]
    fn problem(&self, status: u16, code: &str) {
        assert_eq!((self.status, self.code()), (status, code), "{}", self.text);
        assert_eq!(
            self.headers["content-type"], "application/problem+json",
            "{}",
            self.text
        );
    }

    #[track_caller]
    fn ok(&self, status: u16) -> &Value {
        assert_eq!(self.status, status, "{}", self.text);
        &self.json
    }
}

/// A person with roles and a device to make admin calls from.
struct Person {
    user: UserId,
    device: DeviceId,
}

impl Person {
    async fn new(h: &Harness, name: &str, roles: &[Role]) -> Self {
        let user = h
            .admin
            .create_user(UserName::try_from(name).unwrap(), false, None)
            .await
            .unwrap();
        for &role in roles {
            h.admin
                .apply_as_operator(Change::RoleSet {
                    user: user.id,
                    role,
                    member: true,
                })
                .await
                .unwrap();
        }
        let device = h.device(&format!("{name}-laptop"), name).await;
        Self {
            user: user.id,
            device: device.id,
        }
    }

    async fn call(&self, h: &Harness, call: AdminCall) -> Result<AdminReply, AdminError> {
        h.admin.admin(self.device, call, &|_| false).await.result
    }

    async fn call_noting(
        &self,
        h: &Harness,
        call: AdminCall,
    ) -> (Result<AdminReply, AdminError>, Vec<Notice>) {
        let outcome = h.admin.admin(self.device, call, &|_| false).await;
        (
            outcome.result,
            outcome
                .notices
                .into_iter()
                .map(|dispatch| dispatch.notice)
                .collect(),
        )
    }

    /// Creates a token applied at once and returns it with its secret.
    async fn token(&self, h: &Harness, spec: TokenSpec) -> (TokenView, String) {
        match self
            .call(
                h,
                AdminCall::TokenCreate {
                    spec,
                    note: String::new(),
                },
            )
            .await
            .unwrap()
        {
            AdminReply::TokenCreated(TokenCreated::Active { token, secret }) => {
                (*token, secret.to_string())
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

fn spec(name: &str, role: Role, scopes: &[Scope]) -> TokenSpec {
    TokenSpec {
        name: name.to_owned(),
        role,
        scopes: scopes.iter().copied().collect(),
        ip_allow: Vec::new(),
        lifetime: TokenLifetime::Days90,
        acknowledge_no_expiry: false,
    }
}

fn all_scopes(role: Role) -> Vec<Scope> {
    Scope::of_role(role)
}

async fn token_view(h: &Harness, by: &Person, id: acequia_core::TokenId) -> TokenView {
    match by.call(h, AdminCall::Token { id }).await.unwrap() {
        AdminReply::Token(token) => *token,
        other => panic!("unexpected {other:?}"),
    }
}

async fn people_are_suspended_and_their_tokens_with_them(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let ana = Person::new(&h, "ana", &[]).await;
    let web = Web::enabled(&h).await;
    let (_, secret) = olga
        .token(
            &h,
            spec(
                "hr",
                Role::PeopleAdmin,
                &[Scope::UsersRead, Scope::UsersWrite],
            ),
        )
        .await;
    Person::new(&h, "pepa", &[Role::Owner]).await;
    let path = |user: UserId, what: &str| format!("/api/v1/users/{}{what}", user.local());

    let shown = web.get(&path(ana.user, ""), &secret).await;
    assert_eq!(shown.ok(200)["suspended_at"], Value::Null);
    let suspended = web
        .post(&path(ana.user, "/suspend"), &secret, &json!({}))
        .await;
    let since = suspended.ok(200)["suspended_at"].clone();
    assert!(since.is_string());
    let again = web
        .post(&path(ana.user, "/suspend"), &secret, &json!({}))
        .await;
    assert_eq!(again.ok(200)["suspended_at"], since);
    let listed = web.get("/api/v1/users", &secret).await;
    let ana_id = ana.user.local().to_string();
    assert!(
        listed.ok(200)["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|user| (user["id"] == ana_id.as_str()) == user["suspended_at"].is_string())
    );
    // Role holders are beyond a people admin's token.
    web.post(&path(olga.user, "/suspend"), &secret, &json!({}))
        .await
        .problem(403, "forbidden");
    let back = web
        .post(&path(ana.user, "/reactivate"), &secret, &json!({}))
        .await;
    assert_eq!(back.ok(200)["suspended_at"], Value::Null);

    // The token stops with its creator and works again with them.
    h.admin.suspend_user(olga.user).await.unwrap();
    web.get("/api/v1/whoami", &secret)
        .await
        .problem(401, "token_owner_suspended");
    h.admin.reactivate_user(olga.user).await.unwrap();
    web.get("/api/v1/whoami", &secret).await.ok(200);
    web.stop().await;
}

async fn tokens_are_created_used_revoked_and_expire(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let web = Web::enabled(&h).await;

    // Validation: owners never delegate the owner role, scopes stay within
    // the role, names are slugs, networks are bounded.
    let refused = [
        spec("bad", Role::Owner, &[Scope::UsersRead]),
        spec("bad", Role::Auditor, &[Scope::InvitesCreate]),
        spec("Bad Name", Role::Auditor, &[Scope::UsersRead]),
        spec("bad", Role::Auditor, &[]),
        TokenSpec {
            ip_allow: vec!["10.0.0.0/8".parse().unwrap(); 17],
            ..spec("bad", Role::Auditor, &[Scope::UsersRead])
        },
    ];
    for refused in refused {
        let result = olga
            .call(
                &h,
                AdminCall::TokenCreate {
                    spec: refused.clone(),
                    note: String::new(),
                },
            )
            .await;
        // Delegating the owner role is refused as beyond the creator's
        // reach; the rest as invalid.
        if refused.role == Role::Owner {
            assert_eq!(result, Err(AdminError::Forbidden));
        } else {
            assert!(
                matches!(result, Err(AdminError::Invalid(_))),
                "{refused:?}: {result:?}"
            );
        }
    }

    // A sole owner's token applies at once and its secret is answered once.
    let (token, secret) = olga
        .token(&h, spec("reports", Role::Auditor, &[Scope::UsersRead]))
        .await;
    assert_eq!(token.state, TokenState::Active);
    assert!(secret.starts_with("aqt_"));
    assert_eq!(secret.len(), 68);
    let expires = token.expires_at.unwrap();
    assert_eq!(expires - token.claimed_at.unwrap(), 90 * 86_400);
    // The name is taken while the token is listed.
    assert_eq!(
        olga.call(
            &h,
            AdminCall::TokenCreate {
                spec: spec("reports", Role::Auditor, &[Scope::UsersRead]),
                note: String::new(),
            }
        )
        .await,
        Err(AdminError::NameTaken)
    );
    // It cannot be claimed again.
    assert!(matches!(
        olga.call(&h, AdminCall::TokenClaim { id: token.id }).await,
        Err(AdminError::Invalid(_))
    ));

    let me = web.get("/api/v1/whoami", &secret).await;
    let me = me.ok(200);
    assert_eq!(me["name"], "reports");
    assert_eq!(me["role"], "auditor");
    assert_eq!(me["scopes"], json!(["users:read"]));
    assert_eq!(me["never_expires"], false);
    assert_eq!(me["created_by"], olga.user.local().to_string());

    // Missing, garbled, wrong-secret and foreign tokens.
    web.call("GET", "/api/v1/whoami", None, None, &[])
        .await
        .problem(401, "token_missing");
    web.get("/api/v1/whoami", "aqt_nope")
        .await
        .problem(401, "token_invalid");
    let forged = ApiToken::generate(token.id.local()).unwrap().to_string();
    web.get("/api/v1/whoami", &forged)
        .await
        .problem(401, "token_invalid");

    // Listed with its last use.
    let AdminReply::Tokens(listed) = olga
        .call(
            &h,
            AdminCall::Tokens {
                state: None,
                cursor: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(listed.len(), 1);
    assert!(listed[0].last_used_at.is_some());
    assert_eq!(listed[0].last_used_from, Some("127.0.0.1".parse().unwrap()));

    // Revocation applies at once; callers get the precise code.
    let AdminReply::Token(revoked) = olga
        .call(
            &h,
            AdminCall::TokenRevoke {
                id: token.id,
                reason: "rotated".to_owned(),
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(revoked.state, TokenState::Revoked);
    assert_eq!(revoked.revoked_by, Some(olga.user));
    web.get("/api/v1/whoami", &secret)
        .await
        .problem(401, "token_revoked");
    assert!(matches!(
        olga.call(
            &h,
            AdminCall::TokenRevoke {
                id: token.id,
                reason: String::new(),
            }
        )
        .await,
        Err(AdminError::Invalid(_))
    ));

    // Expiry: a 30-day token stops after 30 days.
    let (short, short_secret) = olga
        .token(
            &h,
            TokenSpec {
                lifetime: TokenLifetime::Days30,
                ..spec("short", Role::Auditor, &[Scope::UsersRead])
            },
        )
        .await;
    web.get("/api/v1/whoami", &short_secret).await.ok(200);
    h.clock.advance(30 * 86_400 + 1);
    web.get("/api/v1/whoami", &short_secret)
        .await
        .problem(401, "token_expired");
    assert_eq!(
        token_view(&h, &olga, short.id).await.state,
        TokenState::Expired
    );

    // A token ends with its creator's ownership.
    let (kept, kept_secret) = olga
        .token(&h, spec("kept", Role::Auditor, &[Scope::UsersRead]))
        .await;
    let other = Person::new(&h, "otto", &[Role::Owner]).await;
    h.admin
        .apply_as_operator(Change::RoleSet {
            user: olga.user,
            role: Role::Owner,
            member: false,
        })
        .await
        .unwrap();
    web.get("/api/v1/whoami", &kept_secret)
        .await
        .problem(401, "token_revoked");
    assert_eq!(
        token_view(&h, &other, kept.id).await.state,
        TokenState::Revoked
    );

    // Revoked and expired tokens leave the list 90 days later.
    h.clock.advance(91 * 86_400);
    h.admin.sweep_tokens().await.unwrap();
    let AdminReply::Tokens(listed) = other
        .call(
            &h,
            AdminCall::Tokens {
                state: None,
                cursor: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(listed.is_empty(), "{listed:?}");
    web.get("/api/v1/whoami", &kept_secret)
        .await
        .problem(401, "token_invalid");
    web.stop().await;
}

async fn two_owners_approve_and_the_author_claims_once(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let omar = Person::new(&h, "omar", &[Role::Owner]).await;
    let web = Web::enabled(&h).await;

    let created = olga
        .call(
            &h,
            AdminCall::TokenCreate {
                spec: spec("terraform", Role::NetworkAdmin, &[Scope::RulesRead]),
                note: "for the pipeline".to_owned(),
            },
        )
        .await
        .unwrap();
    let AdminReply::TokenCreated(TokenCreated::Requested { id: request }) = created else {
        panic!("{created:?}")
    };
    // Nothing exists until it is approved; the author cannot approve.
    let AdminReply::Tokens(listed) = olga
        .call(
            &h,
            AdminCall::Tokens {
                state: None,
                cursor: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(listed, []);
    assert_eq!(
        olga.call(&h, AdminCall::Approve { id: request }).await,
        Err(AdminError::SelfApproval)
    );
    omar.call(&h, AdminCall::Approve { id: request })
        .await
        .unwrap();
    let AdminReply::Tokens(listed) = omar
        .call(
            &h,
            AdminCall::Tokens {
                state: None,
                cursor: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    let token = listed[0].clone();
    assert_eq!(token.state, TokenState::Unclaimed);
    assert_eq!(token.request, Some(request));
    assert_eq!(token.approved_by, Some(omar.user));
    assert_eq!(token.expires_at, None);
    // The approver never sees the secret.
    assert_eq!(
        omar.call(&h, AdminCall::TokenClaim { id: token.id }).await,
        Err(AdminError::NotFound)
    );
    let AdminReply::TokenClaimed {
        token: claimed,
        secret,
    } = olga
        .call(&h, AdminCall::TokenClaim { id: token.id })
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(claimed.state, TokenState::Active);
    web.get("/api/v1/whoami", &secret.to_string()).await.ok(200);
    assert!(matches!(
        olga.call(&h, AdminCall::TokenClaim { id: token.id }).await,
        Err(AdminError::Invalid(_))
    ));
    // The version names the token's creation.
    let AdminReply::History(versions) = omar
        .call(
            &h,
            AdminCall::History {
                before: None,
                rule: None,
                author: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(versions[0].summary.contains("terraform"), "{versions:?}");
    assert_eq!(versions[0].approver, Some(omar.user));

    // Unclaimed for 24 hours: revoked, and the author asks again.
    let AdminReply::TokenCreated(TokenCreated::Requested { id: request }) = olga
        .call(
            &h,
            AdminCall::TokenCreate {
                spec: spec("late", Role::Auditor, &[Scope::UsersRead]),
                note: String::new(),
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    omar.call(&h, AdminCall::Approve { id: request })
        .await
        .unwrap();
    let AdminReply::Tokens(listed) = omar
        .call(
            &h,
            AdminCall::Tokens {
                state: Some(TokenState::Unclaimed),
                cursor: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    let late = listed[0].id;
    h.clock.advance(24 * 3_600 + 1);
    assert_eq!(token_view(&h, &olga, late).await.state, TokenState::Revoked);
    assert!(matches!(
        olga.call(&h, AdminCall::TokenClaim { id: late }).await,
        Err(AdminError::Invalid(_))
    ));
    h.admin.sweep_tokens().await.unwrap();
    let late = token_view(&h, &olga, late).await;
    assert_eq!(late.state, TokenState::Revoked);
    assert!(late.revoked_at.is_some());
    web.stop().await;
}

async fn tokens_without_expiry_need_acknowledging_and_tell_owners(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let web = Web::enabled(&h).await;
    let forever = TokenSpec {
        lifetime: TokenLifetime::Never,
        ..spec("forever", Role::Auditor, &[Scope::UsersRead])
    };
    assert!(matches!(
        olga.call(
            &h,
            AdminCall::TokenCreate {
                spec: forever.clone(),
                note: String::new(),
            }
        )
        .await,
        Err(AdminError::Invalid(_))
    ));
    let (result, notices) = olga
        .call_noting(
            &h,
            AdminCall::TokenCreate {
                spec: TokenSpec {
                    acknowledge_no_expiry: true,
                    ..forever
                },
                note: String::new(),
            },
        )
        .await;
    let AdminReply::TokenCreated(TokenCreated::Active { token, secret }) = result.unwrap() else {
        panic!()
    };
    assert_eq!(token.lifetime, TokenLifetime::Never);
    assert_eq!(token.expires_at, None);
    assert!(notices.iter().any(|notice| matches!(
        notice,
        Notice::Admin(AdminEvent::TokenWithoutExpiry { token: id, by, .. })
            if *id == token.id && *by == olga.user
    )));
    // Marked in the history and on the token.
    let AdminReply::History(versions) = olga
        .call(
            &h,
            AdminCall::History {
                before: None,
                rule: None,
                author: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(
        versions[0].summary.contains("never expires"),
        "{versions:?}"
    );
    let me = web.get("/api/v1/whoami", &secret.to_string()).await;
    assert_eq!(me.ok(200)["never_expires"], true);
    assert_eq!(me.json["expires_at"], Value::Null);
    h.clock.advance(400 * 86_400);
    web.get("/api/v1/whoami", &secret.to_string()).await.ok(200);
    olga.call(
        &h,
        AdminCall::TokenRevoke {
            id: token.id,
            reason: String::new(),
        },
    )
    .await
    .unwrap();
    web.get("/api/v1/whoami", &secret.to_string())
        .await
        .problem(401, "token_revoked");
    web.stop().await;
}

async fn people_admins_create_tokens_when_owners_allow_it(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let pia = Person::new(&h, "pia", &[Role::PeopleAdmin]).await;
    let nora = Person::new(&h, "nora", &[Role::NetworkAdmin]).await;
    let ana = Person::new(&h, "ana", &[Role::Auditor]).await;
    let (owned, _) = olga
        .token(&h, spec("owned", Role::Auditor, &[Scope::UsersRead]))
        .await;
    let people = spec("hr", Role::PeopleAdmin, &[Scope::InvitesCreate]);
    let create = |spec: TokenSpec| AdminCall::TokenCreate {
        spec,
        note: String::new(),
    };
    // Off by default.
    assert_eq!(
        pia.call(&h, create(people.clone())).await,
        Err(AdminError::Forbidden)
    );
    assert_eq!(
        pia.call(
            &h,
            AdminCall::Tokens {
                state: None,
                cursor: None
            }
        )
        .await,
        Err(AdminError::Forbidden)
    );
    // Network admins and auditors read tokens; they create and revoke none.
    for reader in [&nora, &ana] {
        assert!(
            reader
                .call(
                    &h,
                    AdminCall::Tokens {
                        state: None,
                        cursor: None
                    }
                )
                .await
                .is_ok()
        );
        reader
            .call(&h, AdminCall::Token { id: owned.id })
            .await
            .unwrap();
        reader
            .call(
                &h,
                AdminCall::TokenActivity {
                    id: owned.id,
                    before: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            reader
                .call(&h, create(spec("x", Role::Auditor, &[Scope::UsersRead])))
                .await,
            Err(AdminError::Forbidden)
        );
        assert_eq!(
            reader
                .call(
                    &h,
                    AdminCall::TokenRevoke {
                        id: owned.id,
                        reason: String::new(),
                    }
                )
                .await,
            Err(AdminError::Forbidden)
        );
        assert_eq!(
            reader.call(&h, AdminCall::TokenDelegable).await,
            Err(AdminError::Forbidden)
        );
    }
    // Only owners change the setting.
    let allow = OrgSettings {
        posture_stale_secs: 86_400,
        request_expiry_secs: 604_800,
        people_admins_create_tokens: true,
        connection_lock: ConnectionLock::default(),
    };
    assert_eq!(
        pia.call(
            &h,
            AdminCall::SettingsSet {
                settings: allow.clone()
            }
        )
        .await,
        Err(AdminError::Forbidden)
    );
    olga.call(
        &h,
        AdminCall::SettingsSet {
            settings: allow.clone(),
        },
    )
    .await
    .unwrap();
    // Now people admins create tokens of their own role only.
    let AdminReply::TokenDelegable(roles) = pia.call(&h, AdminCall::TokenDelegable).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].role, Role::PeopleAdmin);
    assert_eq!(
        pia.call(&h, create(spec("x", Role::Auditor, &[Scope::UsersRead])))
            .await,
        Err(AdminError::Forbidden)
    );
    // One people admin: applied at once, as their role's changes are.
    let (hr, secret) = pia.token(&h, people.clone()).await;
    assert_eq!(hr.created_by, pia.user);
    let web = Web::enabled(&h).await;
    web.get("/api/v1/whoami", &secret).await.ok(200);
    // They revoke their own tokens, not an owner's.
    assert_eq!(
        pia.call(
            &h,
            AdminCall::TokenRevoke {
                id: owned.id,
                reason: String::new(),
            }
        )
        .await,
        Err(AdminError::Forbidden)
    );
    // Two people admins: a request another people admin (or an owner)
    // approves.
    let _paul = Person::new(&h, "paul", &[Role::PeopleAdmin]).await;
    let AdminReply::TokenCreated(TokenCreated::Requested { .. }) = pia
        .call(
            &h,
            create(spec("hr-two", Role::PeopleAdmin, &[Scope::UsersRead])),
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    // Turning the setting off ends the people admins' tokens.
    olga.call(
        &h,
        AdminCall::SettingsSet {
            settings: OrgSettings {
                people_admins_create_tokens: false,
                ..allow
            },
        },
    )
    .await
    .unwrap();
    web.get("/api/v1/whoami", &secret)
        .await
        .problem(401, "token_revoked");
    web.stop().await;
}

/// Each route, a call that needs its scope, and the scope.
fn routes(ids: &Ids) -> Vec<(&'static str, String, Option<Value>, Scope)> {
    vec![
        (
            "GET",
            "/api/v1/invites".to_owned(),
            None,
            Scope::InvitesRead,
        ),
        (
            "GET",
            format!("/api/v1/invites/{}", ids.invite),
            None,
            Scope::InvitesRead,
        ),
        (
            "POST",
            "/api/v1/invites".to_owned(),
            Some(json!({ "target": { "guest": {} } })),
            Scope::InvitesCreate,
        ),
        (
            "POST",
            format!("/api/v1/invites/{}/revoke", ids.invite),
            None,
            Scope::InvitesRevoke,
        ),
        ("GET", "/api/v1/users".to_owned(), None, Scope::UsersRead),
        (
            "GET",
            format!("/api/v1/users/{}", ids.user),
            None,
            Scope::UsersRead,
        ),
        (
            "POST",
            "/api/v1/users".to_owned(),
            Some(json!({ "name": "new-person" })),
            Scope::UsersWrite,
        ),
        ("GET", "/api/v1/groups".to_owned(), None, Scope::GroupsRead),
        (
            "PUT",
            format!("/api/v1/groups/{}/members", ids.group),
            Some(json!({ "users": [ids.user] })),
            Scope::GroupsWrite,
        ),
        (
            "GET",
            "/api/v1/devices".to_owned(),
            None,
            Scope::DevicesRead,
        ),
        (
            "GET",
            "/api/v1/devices/pending".to_owned(),
            None,
            Scope::DevicesRead,
        ),
        (
            "GET",
            format!("/api/v1/devices/{}", ids.device),
            None,
            Scope::DevicesRead,
        ),
        (
            "POST",
            format!("/api/v1/devices/{}/approve", ids.pending),
            None,
            Scope::DevicesApprove,
        ),
        (
            "POST",
            format!("/api/v1/devices/{}/reject", ids.pending),
            None,
            Scope::DevicesApprove,
        ),
        (
            "POST",
            format!("/api/v1/devices/{}/revoke", ids.device),
            None,
            Scope::DevicesRevoke,
        ),
        ("GET", "/api/v1/rules".to_owned(), None, Scope::RulesRead),
        ("GET", "/api/v1/history".to_owned(), None, Scope::RulesRead),
        ("GET", "/api/v1/requests".to_owned(), None, Scope::RulesRead),
        (
            "POST",
            "/api/v1/changes".to_owned(),
            Some(json!({
                "change": { "kind": "undo", "version": 999 },
                "base_version": 0,
            })),
            Scope::RulesWrite,
        ),
        (
            "POST",
            "/api/v1/changes".to_owned(),
            Some(json!({
                "change": { "kind": "dns_allowed_domains", "group": ids.group, "domains": ["example.com"] },
                "base_version": 0,
            })),
            Scope::DnsWrite,
        ),
        (
            "GET",
            "/api/v1/dns/lists".to_owned(),
            None,
            Scope::RulesRead,
        ),
        (
            "GET",
            "/api/v1/dns/rules".to_owned(),
            None,
            Scope::RulesRead,
        ),
        (
            "GET",
            format!(
                "/api/v1/dns/explain?user={}&domain=social.example",
                ids.user
            ),
            None,
            Scope::RulesRead,
        ),
        (
            "POST",
            "/api/v1/changes".to_owned(),
            Some(json!({
                "change": { "kind": "dns_rule_create", "rule": {
                    "name": "Working hours",
                    "effect": "block",
                    "who": { "groups": [ids.group] },
                    "except": { "users": [ids.user] },
                    "domains": ["social.example"],
                    "hours": "mon-fri 09:00-18:00 Europe/Madrid",
                    "until": "2100-01-01T00:00:00Z",
                } },
                "base_version": 1_000,
            })),
            Scope::DnsWrite,
        ),
        ("GET", "/api/v1/activity".to_owned(), None, Scope::AuditRead),
        ("GET", "/api/v1/audit".to_owned(), None, Scope::AuditRead),
    ]
}

struct Ids {
    invite: String,
    user: String,
    group: String,
    device: String,
    pending: String,
}

async fn every_endpoint_needs_its_scope_and_its_role(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let web = Web::enabled(&h).await;
    let group = h
        .admin
        .create_group(
            acequia_coordinator::model::GroupName::try_from("devs").unwrap(),
            std::collections::BTreeSet::new(),
        )
        .await
        .unwrap();
    let carl = h.device("carl-phone", "carl").await;
    let (invite, _) = h
        .admin
        .create_invite(acequia_coordinator::NewInvite {
            target: acequia_coordinator::NewInviteTarget::RandomPlaceholder,
            max_uses: None,
            ttl: std::time::Duration::from_hours(24),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::Required,
        })
        .await
        .unwrap();
    let ids = Ids {
        invite: invite.id.local().to_string(),
        user: carl.owner.local().to_string(),
        group: group.id.local().to_string(),
        device: carl.id.local().to_string(),
        pending: invite.id.local().to_string(),
    };

    // Without the scope, every route answers 403 scope_missing naming it.
    let (_, nothing) = olga
        .token(&h, spec("nothing", Role::PeopleAdmin, &[Scope::UsersRead]))
        .await;
    for (method, path, body, scope) in routes(&ids) {
        if scope == Scope::UsersRead {
            continue;
        }
        let answer = web
            .call(method, &path, Some(&nothing), body.as_ref(), &[])
            .await;
        answer.problem(403, "scope_missing");
        assert_eq!(answer.json["scope"], scope.as_str(), "{method} {path}");
    }

    // With the scope, the role decides: one token per role holding every
    // scope it may.
    let mut tokens = Vec::new();
    for (name, role) in [
        ("people", Role::PeopleAdmin),
        ("network", Role::NetworkAdmin),
        ("audit", Role::Auditor),
    ] {
        let (_, secret) = olga.token(&h, spec(name, role, &all_scopes(role))).await;
        tokens.push((role, secret));
    }
    for (method, path, body, scope) in routes(&ids) {
        for (role, secret) in &tokens {
            let answer = web
                .call(method, &path, Some(secret), body.as_ref(), &[])
                .await;
            if scope.within(*role) {
                assert_ne!(answer.code(), "scope_missing", "{role:?} {method} {path}");
                assert_ne!(
                    answer.code(),
                    "forbidden",
                    "{role:?} {method} {path}: {}",
                    answer.text
                );
            } else {
                answer.problem(403, "scope_missing");
            }
        }
    }

    // Reach: a people-admin token touches nobody holding a role.
    let people = &tokens[0].1;
    web.call(
        "PUT",
        &format!("/api/v1/groups/{}/members", ids.group),
        Some(people),
        Some(&json!({ "users": [olga.user.local().to_string()] })),
        &[],
    )
    .await
    .problem(403, "forbidden");
    web.post(
        "/api/v1/invites",
        people,
        &json!({ "target": { "user": olga.user.local().to_string() } }),
    )
    .await
    .problem(403, "forbidden");
    web.post(
        &format!("/api/v1/devices/{}/revoke", olga.device.local()),
        people,
        &json!({}),
    )
    .await
    .problem(403, "forbidden");
    // Unknown and foreign ids are 404.
    web.get(&format!("/api/v1/users/{}", "0".repeat(32)), people)
        .await
        .problem(404, "not_found");
    web.get("/api/v1/users/not-an-id", people)
        .await
        .problem(404, "not_found");
    web.stop().await;
}

async fn allowlists_follow_trusted_proxies(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let (_, secret) = olga
        .token(
            &h,
            TokenSpec {
                ip_allow: vec!["203.0.113.0/24".parse::<IpNetwork>().unwrap()],
                ..spec("hr", Role::Auditor, &[Scope::UsersRead])
            },
        )
        .await;
    let forwarded = [("x-forwarded-for", "203.0.113.5")];
    // Without trusted proxies the loopback peer is the client, whatever
    // headers say.
    let web = Web::enabled(&h).await;
    web.get("/api/v1/whoami", &secret)
        .await
        .problem(403, "ip_not_allowed");
    web.call("GET", "/api/v1/whoami", Some(&secret), None, &forwarded)
        .await
        .problem(403, "ip_not_allowed");
    web.stop().await;
    // Behind a trusted proxy, its forwarding headers name the client.
    let web = Web::start(
        &h,
        ApiSettings {
            enabled: true,
            trusted_proxies: vec!["127.0.0.0/8".parse().unwrap()],
            ..ApiSettings::default()
        },
    )
    .await;
    web.call("GET", "/api/v1/whoami", Some(&secret), None, &forwarded)
        .await
        .ok(200);
    // Only the configured header (`X-Forwarded-For` by default) is read: a
    // `Forwarded` the proxy passed through as the client wrote it names
    // nobody, so the call is the proxy's and the allowlist refuses it.
    web.call(
        "GET",
        "/api/v1/whoami",
        Some(&secret),
        None,
        &[("forwarded", "for=203.0.113.9;proto=https")],
    )
    .await
    .problem(403, "ip_not_allowed");
    // A client's own entry further left does not help it.
    web.call(
        "GET",
        "/api/v1/whoami",
        Some(&secret),
        None,
        &[("x-forwarded-for", "203.0.113.5, 198.51.100.4")],
    )
    .await
    .problem(403, "ip_not_allowed");
    web.get("/api/v1/whoami", &secret)
        .await
        .problem(403, "ip_not_allowed");
    // The address in the activity is the forwarded client's.
    let web_calls = h.admin.tokens_for_operator().await.unwrap();
    assert_eq!(
        web_calls[0].last_used_from,
        Some("203.0.113.5".parse().unwrap())
    );
    web.stop().await;
}

async fn budgets_answer_429(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let (_, secret) = olga
        .token(&h, spec("busy", Role::Auditor, &[Scope::UsersRead]))
        .await;
    let (_, other) = olga
        .token(&h, spec("calm", Role::Auditor, &[Scope::UsersRead]))
        .await;
    let web = Web::start(
        &h,
        ApiSettings {
            enabled: true,
            requests_per_minute: 1,
            burst: 3,
            failed_auth_per_minute: 2,
            ..ApiSettings::default()
        },
    )
    .await;
    for _ in 0..3 {
        web.get("/api/v1/whoami", &secret).await.ok(200);
    }
    let limited = web.get("/api/v1/whoami", &secret).await;
    limited.problem(429, "rate_limited");
    let retry: u64 = limited.headers["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    // Budgets are per token.
    web.get("/api/v1/whoami", &other).await.ok(200);
    // Failed authentications are counted per client address.
    web.get("/api/v1/whoami", "aqt_bad")
        .await
        .problem(401, "token_invalid");
    web.get("/api/v1/whoami", "aqt_bad")
        .await
        .problem(401, "token_invalid");
    web.get("/api/v1/whoami", "aqt_bad")
        .await
        .problem(429, "rate_limited");
    // ... and then the address waits, valid token or not.
    web.get("/api/v1/whoami", &other)
        .await
        .problem(429, "rate_limited");
    web.stop().await;
}

async fn idempotency_keys_replay_without_secrets(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let (_, secret) = olga
        .token(
            &h,
            spec(
                "hr",
                Role::PeopleAdmin,
                &[Scope::InvitesCreate, Scope::UsersWrite],
            ),
        )
        .await;
    let web = Web::enabled(&h).await;
    let body = json!({ "target": { "placeholder": { "name": "ana" } }, "external_ref": "HR-1" });
    let key = [("idempotency-key", "hr-1-ana")];
    let first = web
        .call("POST", "/api/v1/invites", Some(&secret), Some(&body), &key)
        .await;
    let first = first.ok(201).clone();
    assert!(
        first["link"]
            .as_str()
            .unwrap()
            .starts_with("https://join.acme.example/invite#")
    );
    let replay = web
        .call("POST", "/api/v1/invites", Some(&secret), Some(&body), &key)
        .await;
    replay.problem(409, "idempotent_replay");
    assert_eq!(replay.json["id"], first["id"]);
    assert!(!replay.text.contains("link"));
    assert!(!replay.text.contains(first["code"].as_str().unwrap()));
    // Another body under the same key.
    let other = json!({ "target": { "guest": {} } });
    web.call("POST", "/api/v1/invites", Some(&secret), Some(&other), &key)
        .await
        .problem(422, "invalid");
    // A failed write leaves its key free.
    let bad = json!({ "target": { "guest": {} }, "expires_in_days": 99 });
    let retry = [("idempotency-key", "hr-2")];
    web.call("POST", "/api/v1/invites", Some(&secret), Some(&bad), &retry)
        .await
        .problem(422, "invalid");
    web.call(
        "POST",
        "/api/v1/invites",
        Some(&secret),
        Some(&other),
        &retry,
    )
    .await
    .ok(201);
    // Keys are per token and last a day.
    h.clock.advance(24 * 3_600 + 1);
    web.call("POST", "/api/v1/invites", Some(&secret), Some(&body), &key)
        .await
        .ok(201);
    // Only one invite per accepted key: three made with the token.
    let AdminReply::Invites(invites) = olga.call(&h, AdminCall::Invites).await.unwrap() else {
        panic!()
    };
    let by_token = invites
        .iter()
        .filter(|invite| invite.created_by_token.is_some())
        .count();
    assert_eq!(by_token, 3);
    web.stop().await;
}

async fn calls_land_in_activity_and_audit(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let (hr, secret) = olga
        .token(
            &h,
            spec(
                "hr",
                Role::PeopleAdmin,
                &[Scope::InvitesCreate, Scope::UsersRead],
            ),
        )
        .await;
    let (_, auditor) = olga
        .token(&h, spec("audit", Role::Auditor, &[Scope::AuditRead]))
        .await;
    let web = Web::enabled(&h).await;
    let made = web
        .post(
            "/api/v1/invites?ignored=secret-query",
            &secret,
            &json!({ "target": { "guest": {} } }),
        )
        .await;
    let invite = made.ok(201)["id"].as_str().unwrap().to_owned();
    web.get("/api/v1/users", &secret).await.ok(200);
    web.get("/api/v1/groups", &secret)
        .await
        .problem(403, "scope_missing");
    let request_id = made.headers["x-request-id"].to_str().unwrap().to_owned();

    // The token's activity: every call, reads and refusals included, with
    // the route template and never the query.
    let AdminReply::TokenActivity(calls) = olga
        .call(
            &h,
            AdminCall::TokenActivity {
                id: hr.id,
                before: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(calls.len(), 3, "{calls:?}");
    let created = calls
        .iter()
        .find(|call| call.request_id == request_id)
        .unwrap();
    assert_eq!(created.method, "POST");
    assert_eq!(created.route, "/api/v1/invites");
    assert_eq!(created.status, 201);
    assert_eq!(
        created.object.as_deref(),
        Some(format!("invite:{invite}").as_str())
    );
    assert!(calls.iter().any(|call| call.status == 403
        && call.error_code.as_deref() == Some("scope_missing")
        && call.route == "/api/v1/groups"));
    assert!(calls.iter().all(|call| !call.route.contains('?')));

    // Over the API, auditors read activity across tokens and the audit
    // log, which names the token next to its creator.
    let activity = web.get("/api/v1/activity", &auditor).await;
    let items = activity.ok(200)["items"].as_array().unwrap().clone();
    assert!(
        items
            .iter()
            .any(|item| item["request_id"] == request_id.as_str())
    );
    let audit = web.get("/api/v1/audit", &auditor).await;
    let entries = audit.ok(200)["items"].as_array().unwrap().clone();
    let entry = entries
        .iter()
        .find(|entry| entry["action"] == "invite.create")
        .unwrap();
    assert_eq!(entry["token"], hr.id.local().to_string());
    assert_eq!(entry["actor"], olga.user.local().to_string());

    // Activity is kept 90 days.
    h.clock.advance(91 * 86_400);
    h.admin.sweep_tokens().await.unwrap();
    let AdminReply::TokenActivity(calls) = olga
        .call(
            &h,
            AdminCall::TokenActivity {
                id: hr.id,
                before: None,
            },
        )
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(calls, []);
    web.stop().await;
}

async fn hr_onboarding_end_to_end(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let devs = h
        .admin
        .create_group(
            acequia_coordinator::model::GroupName::try_from("devs").unwrap(),
            std::collections::BTreeSet::new(),
        )
        .await
        .unwrap();
    // H01 step 1: an owner gives HR a people-admin token.
    let (hr, secret) = olga
        .token(
            &h,
            spec(
                "rrhh-onboarding",
                Role::PeopleAdmin,
                &[Scope::InvitesCreate, Scope::UsersRead],
            ),
        )
        .await;
    let web = Web::enabled(&h).await;
    // Step 1-2: HR creates the invite for the new hire.
    let created = web
        .call(
            "POST",
            "/api/v1/invites",
            Some(&secret),
            Some(&json!({
                "target": { "placeholder": { "name": "ana.gomez", "contact_email": "ana@acme.example" } },
                "groups": ["devs"],
                "uses": 1,
                "expires_in_days": 7,
                "external_ref": "HR-2291",
            })),
            &[("idempotency-key", "HR-2291")],
        )
        .await;
    assert_eq!(created.headers["cache-control"], "no-store");
    let created = created.ok(201).clone();
    let link: InviteLink = created["link"].as_str().unwrap().parse().unwrap();
    assert_eq!(created["invite"]["created_by_token"], "rrhh-onboarding");
    assert_eq!(created["invite"]["external_ref"], "HR-2291");
    assert_eq!(
        created["invite"]["groups"],
        json!([devs.id.local().to_string()])
    );
    assert_eq!(created["qr"], created["link"]);
    assert_eq!(created["qr_fits"], true);
    let expires = created["expires_at"].as_str().unwrap();
    assert_eq!(expires, Timestamp(h.clock_now() + 7 * 86_400).to_string());

    // H02/H03: admins see where it came from, never its link again.
    let invite_id = created["id"].as_str().unwrap().to_owned();
    let made = |invites: Vec<acequia_core::control::admin::InviteView>| {
        invites
            .into_iter()
            .find(|invite| invite.id.local().to_string() == invite_id)
            .unwrap()
    };
    let AdminReply::Invites(invites) = olga.call(&h, AdminCall::Invites).await.unwrap() else {
        panic!()
    };
    let invite = made(invites);
    assert_eq!(invite.created_by_token.as_deref(), Some("rrhh-onboarding"));
    assert_eq!(invite.external_ref.as_deref(), Some("HR-2291"));
    let read = web
        .get(
            &format!("/api/v1/invites/{}", created["id"].as_str().unwrap()),
            &secret,
        )
        .await;
    read.problem(403, "scope_missing");

    // Step 4: Ana opens the link and joins.
    let registration = h
        .admin
        .redeem(&RedeemInvite {
            code: link.code().clone(),
            name: DeviceName::try_from("ana-laptop").unwrap(),
            public_key: h.fresh_key(),
            outbound_budget: u32::MAX,
        })
        .await
        .unwrap();
    // H04: the placeholder, made by the token, owns the device and is in
    // the invite's groups.
    let found = web
        .get("/api/v1/users?email=ANA@acme.example", &secret)
        .await;
    let ana = found.ok(200)["items"][0].clone();
    assert_eq!(ana["name"], "ana.gomez");
    assert_eq!(ana["placeholder"], true);
    assert_eq!(ana["contact_email"], "ana@acme.example");
    assert_eq!(ana["created_by_token"], "rrhh-onboarding");
    assert_eq!(ana["groups"], json!([devs.id.local().to_string()]));
    assert_eq!(ana["devices"], 1);
    assert_eq!(registration.record.id().org(), h.admin.org_id());
    let in_group = web.get("/api/v1/users?group=devs", &secret).await;
    assert_eq!(in_group.ok(200)["items"].as_array().unwrap().len(), 1);
    // The invite is used up.
    let AdminReply::Invites(invites) = olga.call(&h, AdminCall::Invites).await.unwrap() else {
        panic!()
    };
    assert_eq!(made(invites).uses, 1);
    // The audit names the token.
    let audit = h.admin.audit_log(10).await.unwrap();
    assert!(
        audit
            .iter()
            .any(|(_, actor, action, _)| *actor == olga.user && action == "invite.create")
    );
    assert_eq!(hr.role, Role::PeopleAdmin);
    web.stop().await;
}

async fn problems_follow_rfc_9457(h: Harness) {
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let (_, secret) = olga
        .token(&h, spec("hr", Role::PeopleAdmin, &[Scope::InvitesCreate]))
        .await;
    // Disabled: 404 with no hint.
    let off = Web::start(&h, ApiSettings::default()).await;
    let answer = off.get("/api/v1/whoami", &secret).await;
    assert_eq!(answer.status, 404);
    assert!(!answer.text.contains("token"));
    off.stop().await;

    let web = Web::enabled(&h).await;
    let missing = web.call("GET", "/api/v1/whoami", None, None, &[]).await;
    missing.problem(401, "token_missing");
    assert_eq!(missing.json["type"], "urn:acequia:problem:token_missing");
    assert_eq!(missing.json["status"], 401);
    assert!(missing.json["title"].is_string());
    assert!(missing.headers.contains_key("x-request-id"));
    assert_eq!(missing.headers["cache-control"], "no-store");
    assert!(missing.headers.contains_key("www-authenticate"));

    let invalid = web
        .post(
            "/api/v1/invites",
            &secret,
            &json!({ "target": { "guest": {} }, "uses": 0 }),
        )
        .await;
    invalid.problem(422, "invalid");
    let errors = invalid.json["errors"].as_array().unwrap();
    assert!(errors[0]["field"].is_string() && errors[0]["code"].is_string());
    let malformed = web
        .post("/api/v1/invites", &secret, &json!({ "target": "everyone" }))
        .await;
    malformed.problem(422, "invalid");
    assert_eq!(malformed.json["errors"][0]["field"], "body");
    let big = json!({ "target": { "guest": {} }, "external_ref": "x".repeat(70_000) });
    web.post("/api/v1/invites", &secret, &big)
        .await
        .problem(413, "body_too_large");
    web.call("DELETE", "/api/v1/invites", Some(&secret), None, &[])
        .await
        .problem(405, "method_not_allowed");
    web.get("/api/v1/nothing", &secret)
        .await
        .problem(404, "not_found");
    web.post(
        "/api/v1/invites",
        &secret,
        &json!({ "target": { "placeholder": { "name": "olga" } } }),
    )
    .await
    .problem(409, "name_taken");

    // The document describes the API as served.
    let document = web
        .call("GET", "/api/v1/openapi.json", None, None, &[])
        .await;
    let document = document.ok(200);
    assert_eq!(document["openapi"], "3.1.0");
    assert!(document["paths"]["/api/v1/invites"]["post"].is_object());
    web.stop().await;
}

/// The committed document matches the generated one; regenerate it with
/// `ACEQUIA_UPDATE_OPENAPI=1 cargo test -p acequia-coordinator --test api`.
#[test]
fn committed_openapi_document_is_current() {
    let generated = ApiDoc::openapi().to_pretty_json().unwrap() + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
    if std::env::var_os("ACEQUIA_UPDATE_OPENAPI").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &generated).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == generated,
        "docs/api/openapi.json is out of date; run ACEQUIA_UPDATE_OPENAPI=1 cargo test -p acequia-coordinator --test api"
    );
}

impl Harness {
    fn clock_now(&self) -> i64 {
        acequia_coordinator::model::Clock::now(&self.clock).0
    }
}
