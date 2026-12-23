//! Provider logins and open enrollment against a fake `OpenID` provider
//! (in-process HTTP server signing ES256 ID tokens): the coordinator's web
//! callback, ID token validation, identity mapping, guest claims, open
//! joins with their limits, and the node side over zudp. Every test runs on
//! SQLite and on Postgres when `ACEQUIA_TEST_POSTGRES` names a server
//! (`just test-postgres`).

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]
#![expect(clippy::too_many_lines, reason = "each scenario reads top to bottom")]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::model::{Clock as _, GroupName, InviteApproval, UserKind, UserName};
use acequia_coordinator::oidc::oauth2::{Check, FieldPath};
use acequia_coordinator::oidc::testing::oauth2::{FakeOAuth2, Fault, Shape};
use acequia_coordinator::oidc::testing::{FakeIssuer, Tamper, browse};
use acequia_coordinator::oidc::{Oidc, Protocol, ProviderSettings};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::web::WebServer;
use acequia_coordinator::{Coordinator, Enrollment, Error, NewInvite, NewInviteTarget};
use acequia_core::control::admin::{AdminCall, AdminError, AdminReply, Change, Role};
use acequia_core::control::{
    AppState, ControlError, Enroll, EnrollVia, EnrollmentMode, LoginCall, LoginCode, LoginProof,
    LoginRedirect, LoginRejection, LoginReply, LoginStart, PkceChallenge, PkceVerifier, ProviderId,
    RedeemInvite,
};
use acequia_core::{DeviceId, DeviceName, DevicePublicKey, StaticKeypair, UserId};
use acequia_session::{Credentials, Disconnect, Event, Session, SessionConfig, enroll};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use support::{Db, Harness, ManualClock};
use tokio::sync::{mpsc, oneshot};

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
    a_provider_login_registers_and_maps_identities,
    login_codes_are_bound_to_their_key_and_verifier,
    bad_tokens_and_filters_are_refused,
    invite_mode_needs_an_account_and_never_links_by_email,
    a_guest_claims_its_identity,
    open_enrollment_limits_and_approval,
    nodes_enroll_and_link_over_zudp,
    an_oauth2_login_keys_accounts_by_the_provider_id,
    oauth2_failures_are_refused,
    a_generic_oauth2_server_with_pkce_and_nested_fields,
);

const PATIENCE: Duration = Duration::from_secs(10);

/// Where the fake app's callback listens; never fetched, the browser stops
/// there.
const APP: &str = "http://127.0.0.1:5555/callback";

/// A coordinator serving logins: the fake provider, the web callback and a
/// replica configured for them.
struct Sso<P = FakeIssuer> {
    issuer: P,
    coordinator: Arc<Coordinator<ManualClock>>,
    origin: String,
    _web: oneshot::Sender<()>,
}

impl Sso {
    async fn start(h: &Harness, enrollment: Enrollment) -> Self {
        let clock = h.clock.clone();
        let issuer = FakeIssuer::start(move || clock.now().0).await;
        let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let origin = format!("http://{}", web.local_addr().unwrap());
        let provider = issuer.provider("corp");
        Self::with_provider(h, enrollment, issuer, web, origin, provider).await
    }
}

impl Sso<FakeOAuth2> {
    /// A fake OAuth 2.0 server of `shape` as provider `corp`; `adjust`
    /// changes its settings (checks, claims).
    async fn oauth2(
        h: &Harness,
        enrollment: Enrollment,
        shape: Shape,
        adjust: impl FnOnce(&FakeOAuth2, &mut ProviderSettings),
    ) -> Self {
        let server = FakeOAuth2::start(shape).await;
        let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let origin = format!("http://{}", web.local_addr().unwrap());
        let mut provider = server.provider("corp");
        adjust(&server, &mut provider);
        Self::with_provider(h, enrollment, server, web, origin, provider).await
    }
}

impl<P> Sso<P> {
    async fn with_provider(
        h: &Harness,
        enrollment: Enrollment,
        issuer: P,
        web: WebServer,
        origin: String,
        provider: ProviderSettings,
    ) -> Self {
        let oidc = Oidc::new(vec![provider], format!("{origin}/auth/callback")).unwrap();
        let coordinator = Arc::new(h.replica().await.with_enrollment(Enrollment {
            oidc: Some(Arc::new(oidc)),
            origin: Some(origin.clone()),
            ..enrollment
        }));
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(web.run(Arc::clone(&coordinator), async {
            let _ = stopped.await;
        }));
        Self {
            issuer,
            coordinator,
            origin,
            _web: stop,
        }
    }

    /// Runs a provider login for `key` through the browser; returns the
    /// proof the app would hold.
    async fn login(&self, key: &DevicePublicKey) -> LoginProof {
        let (verifier, start) = app_start();
        let started = self.coordinator.start_login(key, &start).await.unwrap();
        assert_eq!(started.issuer, self.origin);
        self.finish_in_browser(&started.url, &start, verifier).await
    }

    async fn finish_in_browser(
        &self,
        url: &str,
        start: &LoginStart,
        verifier: PkceVerifier,
    ) -> LoginProof {
        let back = tokio::time::timeout(PATIENCE, browse(url, APP))
            .await
            .unwrap()
            .expect("the browser never came back to the app");
        let parsed = url::Url::parse(&back).unwrap();
        let param = |name: &str| {
            parsed
                .query_pairs()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.into_owned())
        };
        assert_eq!(param("state").as_deref(), Some(start.state.as_str()));
        assert_eq!(param("iss").as_deref(), Some(self.origin.as_str()));
        LoginProof {
            code: LoginCode::try_from(param("code").unwrap()).unwrap(),
            verifier,
        }
    }
}

/// What the app mints before a login: its verifier, and the start naming
/// the challenge, its state and the callback.
fn app_start() -> (PkceVerifier, LoginStart) {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    let challenge = URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        verifier.as_bytes(),
    ));
    getrandom::fill(&mut bytes).unwrap();
    let start = LoginStart {
        provider: ProviderId::try_from("corp").unwrap(),
        redirect: LoginRedirect::try_from(APP).unwrap(),
        state: AppState::try_from(URL_SAFE_NO_PAD.encode(bytes)).unwrap(),
        challenge: PkceChallenge::try_from(challenge).unwrap(),
    };
    (PkceVerifier::try_from(verifier).unwrap(), start)
}

fn enroll_with(proof: LoginProof, name: &str, key: DevicePublicKey) -> Enroll {
    Enroll {
        via: EnrollVia::Login(proof),
        name: DeviceName::try_from(name).unwrap(),
        public_key: key,
        outbound_budget: u32::MAX,
    }
}

fn open(name: &str, key: DevicePublicKey) -> Enroll {
    Enroll {
        via: EnrollVia::Open,
        name: DeviceName::try_from(name).unwrap(),
        public_key: key,
        outbound_budget: u32::MAX,
    }
}

fn mode(mode: EnrollmentMode) -> Enrollment {
    Enrollment {
        mode,
        ..Enrollment::default()
    }
}

fn refusal<T: std::fmt::Debug>(result: Result<T, Error>) -> LoginRejection {
    match result {
        Err(Error::Login(reason)) => reason,
        other => panic!("expected a login refusal, got {other:?}"),
    }
}

/// Any role reads which providers there are and how many people use them;
/// members do not.
async fn administrators_see_the_provider(h: &Harness, sso: &Sso, user: UserId, device: DeviceId) {
    let ask = async || {
        let call = AdminCall::IdentityProviders;
        sso.coordinator.admin(device, call, &|_| false).await.result
    };
    assert_eq!(ask().await, Err(AdminError::Forbidden));
    let role = Role::Auditor;
    let change = Change::RoleSet {
        user,
        role,
        member: true,
    };
    h.admin.apply_as_operator(change).await.unwrap();
    let Ok(AdminReply::IdentityProviders(providers)) = ask().await else {
        panic!("the providers were refused");
    };
    let [provider] = &providers[..] else {
        panic!("{providers:?}");
    };
    assert_eq!(provider.id.as_str(), "corp");
    assert_eq!(provider.issuer, sso.issuer.issuer);
    assert_eq!(provider.users, 1);
    let role = Role::Auditor;
    let change = Change::RoleSet {
        user,
        role,
        member: false,
    };
    h.admin.apply_as_operator(change).await.unwrap();
}

async fn a_provider_login_registers_and_maps_identities(h: Harness) {
    let sso = Sso::start(&h, mode(EnrollmentMode::Providers)).await;
    let info = sso.coordinator.enrollment_info();
    assert_eq!(info.mode, EnrollmentMode::Providers);
    assert_eq!(info.providers[0].id.as_str(), "corp");
    sso.issuer.sign_in_as("alice-sub", &json!({"preferred_username": "alice", "email": "alice@acme.example", "email_verified": true}),
    );
    let first = h.fresh_key();
    let proof = sso.login(&first).await;
    let (registration, notice) = sso
        .coordinator
        .enroll(&first, &enroll_with(proof.clone(), "laptop", first))
        .await
        .unwrap();
    assert!(notice.is_none());
    let alice = h.admin.user(&registration.owner.to_string()).await.unwrap();
    assert_eq!(alice.name.as_str(), "alice");
    let UserKind::Member {
        identity: Some(identity),
    } = &alice.kind
    else {
        panic!("a provider account was not bound: {:?}", alice.kind);
    };
    assert_eq!(identity.provider, sso.issuer.issuer);
    assert_eq!(identity.subject, "alice-sub");
    administrators_see_the_provider(&h, &sso, registration.owner, registration.record.id()).await;
    let device = h
        .admin
        .device(&registration.record.id().to_string())
        .await
        .unwrap();
    assert!(!device.pending);

    // The same registration again answers with the device; the code is
    // spent and does nothing for another key.
    let (again, _) = sso
        .coordinator
        .enroll(&first, &enroll_with(proof.clone(), "laptop", first))
        .await
        .unwrap();
    assert_eq!(again.record.id(), registration.record.id());
    let other = h.fresh_key();
    assert_eq!(
        refusal(
            sso.coordinator
                .enroll(&other, &enroll_with(proof, "phone", other))
                .await
        ),
        LoginRejection::Invalid
    );

    // A second device of the same account joins it; no account is made.
    let users = h.admin.users().await.unwrap().len();
    let proof = sso.login(&other).await;
    let (phone, _) = sso
        .coordinator
        .enroll(&other, &enroll_with(proof, "phone", other))
        .await
        .unwrap();
    assert_eq!(phone.owner, alice.id);
    assert_eq!(h.admin.users().await.unwrap().len(), users);

    // A name another person holds gets a suffix.
    sso.issuer
        .sign_in_as("alice-2-sub", &json!({"preferred_username": "alice"}));
    let third = h.fresh_key();
    let proof = sso.login(&third).await;
    let (tablet, _) = sso
        .coordinator
        .enroll(&third, &enroll_with(proof, "tablet", third))
        .await
        .unwrap();
    let namesake = h.admin.user(&tablet.owner.to_string()).await.unwrap();
    assert_eq!(namesake.name.as_str(), "alice-2");

    // Audited, with the account as actor.
    let log = h.admin.audit_log(10).await.unwrap();
    assert!(
        log.iter()
            .any(|(_, actor, action, _)| *actor == alice.id && action == "device.enroll")
    );

    // An unknown state shows a page and sends the browser nowhere.
    let unknown = format!("{}/auth/callback?state=nothing&code=x", sso.origin);
    assert_eq!(browse(&unknown, APP).await, None);
}

async fn login_codes_are_bound_to_their_key_and_verifier(h: Harness) {
    let sso = Sso::start(&h, mode(EnrollmentMode::Providers)).await;
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    let thief = h.fresh_key();
    assert_eq!(
        refusal(
            sso.coordinator
                .enroll(&thief, &enroll_with(proof.clone(), "thief", thief))
                .await
        ),
        LoginRejection::Invalid
    );
    let (other_verifier, _) = app_start();
    let wrong = LoginProof {
        code: proof.code.clone(),
        verifier: other_verifier,
    };
    assert_eq!(
        refusal(
            sso.coordinator
                .enroll(&key, &enroll_with(wrong, "mine", key))
                .await
        ),
        LoginRejection::Invalid
    );
    // Both failures left the login to its owner.
    sso.coordinator
        .enroll(&key, &enroll_with(proof, "mine", key))
        .await
        .unwrap();

    // Logins expire.
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    h.clock.advance(11 * 60);
    assert_eq!(
        refusal(
            sso.coordinator
                .enroll(&key, &enroll_with(proof, "late", key))
                .await
        ),
        LoginRejection::Expired
    );

    // A key holds a few logins at once, no more.
    let key = h.fresh_key();
    for _ in 0..acequia_coordinator::MAX_LOGINS_PER_KEY {
        sso.coordinator
            .start_login(&key, &app_start().1)
            .await
            .unwrap();
    }
    assert_eq!(
        refusal(sso.coordinator.start_login(&key, &app_start().1).await),
        LoginRejection::Limited
    );
    let mut unknown = app_start().1;
    unknown.provider = ProviderId::try_from("nope").unwrap();
    assert_eq!(
        refusal(sso.coordinator.start_login(&h.fresh_key(), &unknown).await),
        LoginRejection::UnknownProvider
    );
}

async fn bad_tokens_and_filters_are_refused(h: Harness) {
    let sso = Sso::start(&h, mode(EnrollmentMode::Providers)).await;
    for (tamper, expected) in [
        (Tamper::BadSignature, LoginRejection::ProviderFailed),
        (Tamper::WrongAudience, LoginRejection::ProviderFailed),
        (Tamper::WrongNonce, LoginRejection::ProviderFailed),
        (Tamper::Expired, LoginRejection::ProviderFailed),
        (Tamper::WrongIssuer, LoginRejection::ProviderFailed),
        (Tamper::Deny, LoginRejection::ProviderFailed),
    ] {
        sso.issuer.tamper(tamper);
        let key = h.fresh_key();
        let proof = sso.login(&key).await;
        assert_eq!(
            refusal(
                sso.coordinator
                    .enroll(&key, &enroll_with(proof, "device", key))
                    .await
            ),
            expected,
            "{tamper:?}"
        );
    }
    assert_eq!(h.admin.devices().await.unwrap().len(), 0);

    // Domain and claim filters.
    sso.issuer.tamper(Tamper::None);
    let clock = h.clock.clone();
    let issuer = FakeIssuer::start(move || clock.now().0).await;
    let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let origin = format!("http://{}", web.local_addr().unwrap());
    let mut provider = issuer.provider("corp");
    provider.required_claims = [("groups".to_owned(), vec!["vpn".to_owned()])]
        .into_iter()
        .collect();
    let Protocol::Oidc(oidc) = &mut provider.protocol else {
        unreachable!("the fake issuer is an OpenID provider");
    };
    oidc.allowed_domains = vec!["acme.example".to_owned()];
    let filtered = Sso::with_provider(
        &h,
        mode(EnrollmentMode::Providers),
        issuer,
        web,
        origin,
        provider,
    )
    .await;
    for (claims, admitted) in [
        (
            json!({"email": "a@acme.example", "email_verified": true, "groups": ["vpn", "x"]}),
            true,
        ),
        (
            json!({"email": "a@acme.example", "email_verified": false, "groups": ["vpn"]}),
            false,
        ),
        (
            json!({"email": "a@evil.example", "email_verified": true, "groups": ["vpn"]}),
            false,
        ),
        (
            json!({"email": "a@acme.example", "email_verified": true, "groups": ["x"]}),
            false,
        ),
    ] {
        filtered.issuer.sign_in_as("filtered", &claims);
        let key = h.fresh_key();
        let proof = filtered.login(&key).await;
        let result = filtered
            .coordinator
            .enroll(
                &key,
                &enroll_with(proof, &format!("d{}", h.fresh_key().as_bytes()[0]), key),
            )
            .await;
        if admitted {
            result.unwrap();
        } else {
            assert_eq!(refusal(result), LoginRejection::NotAllowed, "{claims}");
        }
    }
}

async fn invite_mode_needs_an_account_and_never_links_by_email(h: Harness) {
    let sso = Sso::start(&h, mode(EnrollmentMode::Invite)).await;
    // Bob is known by an account at this provider.
    let bob = h
        .admin
        .create_user(
            UserName::try_from("bob").unwrap(),
            false,
            Some(acequia_coordinator::model::ExternalIdentity {
                provider: sso.issuer.issuer.clone(),
                subject: "bob-sub".to_owned(),
            }),
        )
        .await
        .unwrap();
    // Someone else with Bob's email (another account) is no one here.
    sso.issuer.sign_in_as(
        "mallory-sub",
        &json!({"email": "bob@acme.example", "email_verified": true, "preferred_username": "bob"}),
    );
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    assert_eq!(
        refusal(
            sso.coordinator
                .enroll(&key, &enroll_with(proof, "mallory", key))
                .await
        ),
        LoginRejection::NoAccount
    );
    // Bob signs in a new device of his.
    sso.issuer.sign_in_as("bob-sub", &json!({}));
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    let (device, _) = sso
        .coordinator
        .enroll(&key, &enroll_with(proof, "bob-laptop", key))
        .await
        .unwrap();
    assert_eq!(device.owner, bob.id);
    // Open joins are closed in invite mode.
    let key = h.fresh_key();
    assert_eq!(
        refusal(sso.coordinator.enroll(&key, &open("guest", key)).await),
        LoginRejection::Closed
    );

    // With accounts created by logins, the same email still gets its own
    // account, never Bob's.
    let creating = Sso::start(&h, mode(EnrollmentMode::Providers)).await;
    creating.issuer.sign_in_as(
        "mallory-sub",
        &json!({"email": "bob@acme.example", "email_verified": true, "preferred_username": "bob"}),
    );
    let key = h.fresh_key();
    let proof = creating.login(&key).await;
    let (mallory, _) = creating
        .coordinator
        .enroll(&key, &enroll_with(proof, "mallory", key))
        .await
        .unwrap();
    assert_ne!(mallory.owner, bob.id);
    let account = h.admin.user(&mallory.owner.to_string()).await.unwrap();
    assert_eq!(account.name.as_str(), "bob-2");
}

async fn a_guest_claims_its_identity(h: Harness) {
    let sso = Sso::start(&h, mode(EnrollmentMode::Invite)).await;
    let guest_device = |name: &'static str| {
        let h = &h;
        async move {
            let (_, code) = h
                .admin
                .create_invite(NewInvite {
                    target: NewInviteTarget::RandomPlaceholder,
                    max_uses: Some(1),
                    ttl: Duration::from_hours(1),
                    groups: Vec::new(),
                    approval: InviteApproval::None,
                })
                .await
                .unwrap();
            let key = h.fresh_key();
            let registration = h
                .admin
                .redeem(&RedeemInvite {
                    code,
                    name: DeviceName::try_from(name).unwrap(),
                    public_key: key,
                    outbound_budget: u32::MAX,
                })
                .await
                .unwrap();
            (registration, key)
        }
    };
    let (laptop, laptop_key) = guest_device("laptop").await;
    let guest = h.admin.user(&laptop.owner.to_string()).await.unwrap();
    assert_eq!(guest.kind, UserKind::Placeholder);
    sso.issuer
        .sign_in_as("carol-sub", &json!({"preferred_username": "carol"}));
    let proof = sso.login(&laptop_key).await;
    // Only the device's own key redeems the code.
    assert_eq!(
        refusal(
            sso.coordinator
                .link_login(laptop.record.id(), &h.fresh_key(), &proof)
                .await
        ),
        LoginRejection::Invalid
    );
    let linked = sso
        .coordinator
        .link_login(laptop.record.id(), &laptop_key, &proof)
        .await
        .unwrap();
    assert!(linked.claimed);
    // Converted in place: same account, now Carol's, renamed.
    assert_eq!(linked.owner, guest.id);
    let carol = h.admin.user(&guest.id.to_string()).await.unwrap();
    assert_eq!(carol.name.as_str(), "carol");
    assert!(matches!(carol.kind, UserKind::Member { identity: Some(_) }));

    // A second guest device of Carol's merges into her account.
    let (phone, phone_key) = guest_device("phone").await;
    let proof = sso.login(&phone_key).await;
    let linked = sso
        .coordinator
        .link_login(phone.record.id(), &phone_key, &proof)
        .await
        .unwrap();
    assert!(linked.claimed);
    assert_eq!(linked.owner, carol.id);
    let moved = h
        .admin
        .device(&phone.record.id().to_string())
        .await
        .unwrap();
    assert_eq!(moved.owner, carol.id);
    assert!(h.admin.user(&phone.owner.to_string()).await.is_err());

    // Carol signing in again changes nothing; Dave cannot take her device.
    let proof = sso.login(&laptop_key).await;
    let again = sso
        .coordinator
        .link_login(laptop.record.id(), &laptop_key, &proof)
        .await
        .unwrap();
    assert!(!again.claimed);
    sso.issuer.sign_in_as("dave-sub", &json!({}));
    let proof = sso.login(&laptop_key).await;
    assert_eq!(
        refusal(
            sso.coordinator
                .link_login(laptop.record.id(), &laptop_key, &proof)
                .await
        ),
        LoginRejection::AlreadyLinked
    );
    let log = h.admin.audit_log(20).await.unwrap();
    assert!(
        log.iter()
            .any(|(_, actor, action, _)| *actor == carol.id && action == "login.claim")
    );
}

async fn open_enrollment_limits_and_approval(h: Harness) {
    let staff = h
        .admin
        .create_group(GroupName::try_from("visitors").unwrap(), BTreeSet::new())
        .await
        .unwrap();
    let sso = Sso::start(
        &h,
        Enrollment {
            mode: EnrollmentMode::Open,
            approval: true,
            default_groups: vec![
                GroupName::try_from("visitors").unwrap(),
                GroupName::try_from("missing").unwrap(),
            ],
            max_devices_per_user: Some(1),
            ..Enrollment::default()
        },
    )
    .await;
    let key = h.fresh_key();
    let (registration, notice) = sso
        .coordinator
        .enroll(&key, &open("visitor", key))
        .await
        .unwrap();
    assert!(notice.is_some(), "approvers hear of a waiting device");
    let device = h
        .admin
        .device(&registration.record.id().to_string())
        .await
        .unwrap();
    assert!(device.pending);
    let guest = h.admin.user(&registration.owner.to_string()).await.unwrap();
    assert_eq!(guest.kind, UserKind::Placeholder);
    assert!(guest.name.as_str().starts_with("guest-"));
    // Default groups only once admitted.
    assert!(!guest.groups.contains(&staff.id));
    sso.coordinator.approve_device(device.id).await.unwrap();
    let guest = h.admin.user(&guest.id.to_string()).await.unwrap();
    assert!(guest.groups.contains(&staff.id));

    // A provider account reaches its device limit.
    sso.issuer.sign_in_as("erin-sub", &json!({}));
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    sso.coordinator
        .enroll(&key, &enroll_with(proof, "erin-1", key))
        .await
        .unwrap();
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    assert_eq!(
        refusal(
            sso.coordinator
                .enroll(&key, &enroll_with(proof, "erin-2", key))
                .await
        ),
        LoginRejection::TooManyDevices
    );
    // A taken name is refused like for invites.
    let key = h.fresh_key();
    assert!(matches!(
        sso.coordinator.enroll(&key, &open("visitor", key)).await,
        Err(Error::DeviceNameTaken(_))
    ));
}

/// A control server over `coordinator`.
async fn control(
    coordinator: Arc<Coordinator<ManualClock>>,
    config: ServerConfig,
) -> (
    std::net::SocketAddr,
    acequia_core::CoordinatorKey,
    oneshot::Sender<()>,
) {
    let key = StaticKeypair::from_secret(&[0x42; 32]);
    let server = Server::bind(
        coordinator,
        &key,
        ServerConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            session_timeout: Duration::from_secs(2),
            revision_poll: Duration::from_millis(50),
            linger: Duration::from_millis(300),
            ..config
        },
    )
    .await
    .unwrap();
    let addr = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(async move {
        server
            .run(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    (addr, key.coordinator_key(), stop)
}

fn session_config(
    addr: std::net::SocketAddr,
    key: acequia_core::CoordinatorKey,
    keypair: StaticKeypair,
) -> SessionConfig {
    SessionConfig {
        keepalive: Duration::from_millis(500),
        timeout: Duration::from_secs(5),
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(200),
        ..SessionConfig::new(addr, key, keypair)
    }
}

async fn until<T>(
    events: &mut mpsc::Receiver<Event>,
    mut pick: impl FnMut(Event) -> Option<T>,
) -> T {
    tokio::time::timeout(PATIENCE, async {
        loop {
            let event = events.recv().await.expect("the session ended");
            if let Some(found) = pick(event) {
                return found;
            }
        }
    })
    .await
    .expect("timed out waiting for a session event")
}

async fn nodes_enroll_and_link_over_zudp(h: Harness) {
    let sso = Sso::start(&h, mode(EnrollmentMode::Open)).await;
    let (addr, coordinator_key, _stop) = control(
        Arc::clone(&sso.coordinator),
        ServerConfig {
            enrollments_per_source: 2,
            ..ServerConfig::default()
        },
    )
    .await;

    // Before registering: how to join, then a login with the device key.
    let keypair = StaticKeypair::generate().unwrap();
    let config = session_config(addr, coordinator_key, keypair.clone());
    let answer = enroll::ask(&config, Some(h.admin.org_key()), LoginCall::Enrollment)
        .await
        .unwrap();
    let LoginReply::Enrollment(info) = answer.reply else {
        panic!("unexpected reply");
    };
    assert_eq!(info.mode, EnrollmentMode::Open);
    assert_eq!(info.providers.len(), 1);
    sso.issuer
        .sign_in_as("frank-sub", &json!({"preferred_username": "frank"}));
    let (verifier, start) = app_start();
    let LoginReply::Started(started) = enroll::ask(&config, None, LoginCall::Start(start.clone()))
        .await
        .unwrap()
        .reply
    else {
        panic!("unexpected reply");
    };
    let proof = sso.finish_in_browser(&started.url, &start, verifier).await;
    let (session, mut events) = Session::start(
        config,
        Credentials::Enroll {
            via: EnrollVia::Login(proof),
            name: DeviceName::try_from("frank-laptop").unwrap(),
            org_key: Some(h.admin.org_key()),
        },
        None,
    );
    let registration = until(&mut events, |event| match event {
        Event::Registered(registration) => Some(registration),
        _ => None,
    })
    .await;
    let frank = h.admin.user(&registration.owner.to_string()).await.unwrap();
    assert_eq!(frank.name.as_str(), "frank");
    until(&mut events, |event| match event {
        Event::Netmap { .. } => Some(()),
        _ => None,
    })
    .await;
    session.shutdown().await;

    // An open join, then the guest links an identity over its session.
    let keypair = StaticKeypair::generate().unwrap();
    let (session, mut events) = Session::start(
        session_config(addr, coordinator_key, keypair),
        Credentials::Enroll {
            via: EnrollVia::Open,
            name: DeviceName::try_from("kiosk").unwrap(),
            org_key: None,
        },
        None,
    );
    let registration = until(&mut events, |event| match event {
        Event::Registered(registration) => Some(registration),
        _ => None,
    })
    .await;
    until(&mut events, |event| match event {
        Event::Netmap { .. } => Some(()),
        _ => None,
    })
    .await;
    sso.issuer.sign_in_as("frank-sub", &json!({}));
    let (verifier, start) = app_start();
    let LoginReply::Started(started) = session
        .login(LoginCall::Start(start.clone()))
        .await
        .unwrap()
    else {
        panic!("unexpected reply");
    };
    let proof = sso.finish_in_browser(&started.url, &start, verifier).await;
    let linked = session.link_login(proof).await.unwrap();
    assert!(linked.claimed);
    assert_eq!(linked.owner, frank.id);
    let kiosk = h
        .admin
        .device(&registration.record.id().to_string())
        .await
        .unwrap();
    assert_eq!(kiosk.owner, frank.id);
    session.shutdown().await;

    // The source used its joins: the next one is limited, and the session
    // retries instead of giving up.
    let keypair = StaticKeypair::generate().unwrap();
    let (session, mut events) = Session::start(
        session_config(addr, coordinator_key, keypair),
        Credentials::Enroll {
            via: EnrollVia::Open,
            name: DeviceName::try_from("spam").unwrap(),
            org_key: None,
        },
        None,
    );
    until(&mut events, |event| match event {
        Event::Disconnected(Disconnect::Refused(ControlError::EnrollRejected(
            LoginRejection::Limited,
        ))) => Some(()),
        Event::Registered(_) => panic!("past the per-source limit"),
        _ => None,
    })
    .await;
    session.shutdown().await;
}

/// Adds a membership check against the fake server's list to `provider`.
fn check_membership(
    server: &FakeOAuth2,
    provider: &mut ProviderSettings,
    field: &str,
    value: &str,
) {
    let Protocol::OAuth2(oauth2) = &mut provider.protocol else {
        unreachable!("the fake server is an OAuth 2.0 provider");
    };
    oauth2.checks.push(Check {
        url: server.orgs_url(),
        field: FieldPath::try_from(field).unwrap(),
        values: vec![value.to_owned()],
    });
}

async fn an_oauth2_login_keys_accounts_by_the_provider_id(h: Harness) {
    let sso = Sso::oauth2(
        &h,
        mode(EnrollmentMode::Providers),
        Shape::GitHub,
        |_, _| {},
    )
    .await;
    let namespace = format!("oauth2:{}", sso.issuer.origin);
    sso.issuer.sign_in_as(&json!({
        "id": 583_231, "login": "octocat", "name": "The Octocat", "email": "octo@acme.example",
    }));
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    let (laptop, _) = sso
        .coordinator
        .enroll(&key, &enroll_with(proof, "laptop", key))
        .await
        .unwrap();
    let octo = h.admin.user(&laptop.owner.to_string()).await.unwrap();
    assert_eq!(octo.name.as_str(), "octocat");
    let UserKind::Member {
        identity: Some(identity),
    } = &octo.kind
    else {
        panic!("an OAuth 2.0 account was not bound: {:?}", octo.kind);
    };
    assert_eq!(identity.provider, namespace);
    assert_eq!(identity.subject, "583231");
    // These settings send no PKCE; every request names the coordinator.
    assert_eq!(sso.issuer.challenges(), [false]);
    assert_eq!(sso.issuer.verifiers(), [false]);
    assert_eq!(sso.issuer.user_agents(), [true]);

    // A renamed login and a new email are still the same account.
    sso.issuer
        .sign_in_as(&json!({"id": 583_231, "login": "octo-renamed", "email": "octo@else.example"}));
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    let (phone, _) = sso
        .coordinator
        .enroll(&key, &enroll_with(proof, "phone", key))
        .await
        .unwrap();
    assert_eq!(phone.owner, octo.id);

    // Another account that took the old login and the email is someone
    // else: accounts are never found by login or email.
    sso.issuer
        .sign_in_as(&json!({"id": 9, "login": "octocat", "email": "octo@acme.example"}));
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    let (tablet, _) = sso
        .coordinator
        .enroll(&key, &enroll_with(proof, "tablet", key))
        .await
        .unwrap();
    assert_ne!(tablet.owner, octo.id);
    let namesake = h.admin.user(&tablet.owner.to_string()).await.unwrap();
    assert_eq!(namesake.name.as_str(), "octocat-2");
    assert_eq!(sso.issuer.tokens(), 3);

    // Invite mode: only an account bound to the id signs in, whatever
    // login or email another account shows.
    let invite = Sso::oauth2(&h, mode(EnrollmentMode::Invite), Shape::GitHub, |_, _| {}).await;
    let bob = h
        .admin
        .create_user(
            UserName::try_from("bob").unwrap(),
            false,
            Some(acequia_coordinator::model::ExternalIdentity {
                provider: format!("oauth2:{}", invite.issuer.origin),
                subject: "42".to_owned(),
            }),
        )
        .await
        .unwrap();
    invite
        .issuer
        .sign_in_as(&json!({"id": 43, "login": "bob", "email": "bob@acme.example"}));
    let key = h.fresh_key();
    let proof = invite.login(&key).await;
    assert_eq!(
        refusal(
            invite
                .coordinator
                .enroll(&key, &enroll_with(proof, "mallory", key))
                .await
        ),
        LoginRejection::NoAccount
    );
    invite
        .issuer
        .sign_in_as(&json!({"id": 42, "login": "bobby"}));
    let key = h.fresh_key();
    let proof = invite.login(&key).await;
    let (device, _) = invite
        .coordinator
        .enroll(&key, &enroll_with(proof, "bob-laptop", key))
        .await
        .unwrap();
    assert_eq!(device.owner, bob.id);
}

async fn oauth2_failures_are_refused(h: Harness) {
    let sso = Sso::oauth2(
        &h,
        mode(EnrollmentMode::Providers),
        Shape::GitHub,
        |server, provider| check_membership(server, provider, "login", "acme"),
    )
    .await;
    sso.issuer.member_of(&json!([{"login": "acme", "id": 1}]));
    for (fault, expected) in [
        (Fault::Deny, LoginRejection::ProviderFailed),
        (Fault::TokenError, LoginRejection::ProviderFailed),
        (Fault::TokenNotJson, LoginRejection::ProviderFailed),
        (Fault::UserError, LoginRejection::ProviderFailed),
        (Fault::UserNotJson, LoginRejection::ProviderFailed),
        (Fault::ChecksForbidden, LoginRejection::NotAllowed),
    ] {
        sso.issuer.fault(fault);
        let key = h.fresh_key();
        let proof = sso.login(&key).await;
        assert_eq!(
            refusal(
                sso.coordinator
                    .enroll(&key, &enroll_with(proof, "device", key))
                    .await
            ),
            expected,
            "{fault:?}"
        );
    }
    sso.issuer.fault(Fault::None);

    // No usable id: never a fallback to the login or the email.
    for user in [
        json!({"login": "noid", "email": "noid@acme.example"}),
        json!({"id": null, "login": "x"}),
        json!({"id": 1.5}),
        json!({"id": true}),
        json!({"id": ""}),
        json!([{"id": 1}]),
    ] {
        sso.issuer.sign_in_as(&user);
        let key = h.fresh_key();
        let proof = sso.login(&key).await;
        assert_eq!(
            refusal(
                sso.coordinator
                    .enroll(&key, &enroll_with(proof, "device", key))
                    .await
            ),
            LoginRejection::ProviderFailed,
            "{user}"
        );
    }

    // Outside the organization.
    sso.issuer
        .sign_in_as(&json!({"id": 7, "login": "outsider"}));
    sso.issuer.member_of(&json!([{"login": "other"}]));
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    assert_eq!(
        refusal(
            sso.coordinator
                .enroll(&key, &enroll_with(proof, "device", key))
                .await
        ),
        LoginRejection::NotAllowed
    );

    // A provider answering another state sends the browser nowhere.
    sso.issuer.member_of(&json!([{"login": "acme"}]));
    sso.issuer.fault(Fault::WrongState);
    let (_, start) = app_start();
    let started = sso
        .coordinator
        .start_login(&h.fresh_key(), &start)
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(PATIENCE, browse(&started.url, APP))
            .await
            .unwrap(),
        None
    );
    assert_eq!(h.admin.devices().await.unwrap().len(), 0);
    assert_eq!(h.admin.users().await.unwrap().len(), 0);

    // A member of the organization gets in.
    sso.issuer.fault(Fault::None);
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    sso.coordinator
        .enroll(&key, &enroll_with(proof, "member", key))
        .await
        .unwrap();
}

async fn a_generic_oauth2_server_with_pkce_and_nested_fields(h: Harness) {
    let sso = Sso::oauth2(
        &h,
        mode(EnrollmentMode::Providers),
        Shape::Generic,
        |server, provider| {
            provider.required_claims = [("active".to_owned(), vec!["true".to_owned()])]
                .into_iter()
                .collect();
            check_membership(server, provider, "slug", "vpn");
        },
    )
    .await;
    sso.issuer.member_of(&json!({"slug": ["staff", "vpn"]}));
    sso.issuer.sign_in_as(&json!({
        "active": true,
        "data": {"uid": "u-77", "display": "ana", "email": "someone@acme.example"},
    }));
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    let (device, _) = sso
        .coordinator
        .enroll(&key, &enroll_with(proof, "ana-laptop", key))
        .await
        .unwrap();
    let ana = h.admin.user(&device.owner.to_string()).await.unwrap();
    assert_eq!(ana.name.as_str(), "ana");
    let UserKind::Member {
        identity: Some(identity),
    } = &ana.kind
    else {
        panic!("an OAuth 2.0 account was not bound: {:?}", ana.kind);
    };
    assert_eq!(identity.subject, "u-77");
    // PKCE went out and the server checked it.
    assert_eq!(sso.issuer.challenges(), [true]);
    assert_eq!(sso.issuer.verifiers(), [true]);

    // The required claim and the check both apply.
    sso.issuer
        .sign_in_as(&json!({"active": false, "data": {"uid": "u-78"}}));
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    assert_eq!(
        refusal(
            sso.coordinator
                .enroll(&key, &enroll_with(proof, "inactive", key))
                .await
        ),
        LoginRejection::NotAllowed
    );
    sso.issuer
        .sign_in_as(&json!({"active": true, "data": {"uid": "u-79"}}));
    sso.issuer.member_of(&json!({"slug": ["staff"]}));
    let key = h.fresh_key();
    let proof = sso.login(&key).await;
    assert_eq!(
        refusal(
            sso.coordinator
                .enroll(&key, &enroll_with(proof, "staff-only", key))
                .await
        ),
        LoginRejection::NotAllowed
    );
    assert_eq!(h.admin.devices().await.unwrap().len(), 1);
}
