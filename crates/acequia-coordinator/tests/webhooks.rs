//! Webhooks end to end: created and managed through the admin calls the
//! app makes, events written with the changes that cause them, deliveries
//! claimed by the workers of one or two replicas and sent to a receiver
//! over loopback HTTP. The coordinator's clock is moved by hand, so retry
//! schedules and pauses play out without waiting. Every test runs on
//! SQLite and on Postgres when `ACEQUIA_TEST_POSTGRES` names a server
//! (`just test-postgres`).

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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use acequia_coordinator::api::{Api, ApiSettings};
use acequia_coordinator::keys::IntegrationsKey;
use acequia_coordinator::model::UserName;
use acequia_coordinator::web::WebServer;
use acequia_coordinator::{Coordinator, RETRY_DELAYS, WebhookDestinations, webhook_secret};
use acequia_core::control::RedeemInvite;
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminEvent, AdminReply, Change, DeliveryError, DeliveryState,
    EventSelection, EventType, Field, InviteTargetSpec, Notice, Role, Scope, Submitted,
    TokenCreated, TokenLifetime, TokenSpec, WebhookChanges, WebhookContent, WebhookCreated,
    WebhookPause, WebhookSpec, WebhookView,
};
use acequia_core::{DeviceId, DeviceName, UserId, WebhookId};
use serde_json::Value;
use support::{Db, Harness, ManualClock};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

type Hooks = Arc<Coordinator<ManualClock>>;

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
    deliveries_are_signed_and_identifiers_only_by_default,
    retries_follow_the_schedule_and_gone_pauses,
    failing_webhooks_pause_keep_queuing_and_resume,
    two_replicas_deliver_each_event_once,
    rolled_back_changes_emit_nothing,
    urls_outside_the_rules_are_refused_and_redirects_not_followed,
    owners_manage_admins_and_auditors_read,
    tests_retries_and_rotations,
    the_api_reads_webhooks_with_audit_read,
    requests_approvals_and_expiring_tokens_emit_their_events,
    a_new_integrations_key_reseals_every_secret,
);

/// One request a receiver got.
#[derive(Clone, Debug)]
struct Received {
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

impl Received {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn header(&self, name: &str) -> &str {
        self.headers.get(name).map_or("", String::as_str)
    }

    /// Whether the signature header verifies under `secret`.
    fn signed_by(&self, secret: &str) -> bool {
        webhook_secret::verify(
            secret,
            self.header("webhook-id"),
            self.header("webhook-timestamp").parse().unwrap(),
            &self.body,
            self.header("webhook-signature"),
        )
    }
}

/// What a receiver answers.
#[derive(Clone, Debug)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: String::new(),
        }
    }
}

/// An HTTP receiver on loopback that records what it gets.
struct Receiver {
    url: String,
    got: Arc<Mutex<Vec<Received>>>,
    answer: Arc<Mutex<Answer>>,
}

impl Receiver {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hooks", listener.local_addr().unwrap());
        let got = Arc::new(Mutex::new(Vec::new()));
        let answer = Arc::new(Mutex::new(Answer {
            status: 200,
            headers: Vec::new(),
            body: "{\"ok\":true}".to_owned(),
        }));
        let (record, respond) = (Arc::clone(&got), Arc::clone(&answer));
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let (record, respond) = (Arc::clone(&record), Arc::clone(&respond));
                tokio::spawn(async move {
                    let mut buffer = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let head_end = loop {
                        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                            break at + 4;
                        }
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
                    let mut lines = head.split("\r\n");
                    let path = lines
                        .next()
                        .and_then(|line| line.split(' ').nth(1))
                        .unwrap_or_default()
                        .to_owned();
                    let headers: BTreeMap<String, String> = lines
                        .filter_map(|line| line.split_once(':'))
                        .map(|(name, value)| {
                            (name.trim().to_ascii_lowercase(), value.trim().to_owned())
                        })
                        .collect();
                    let length: usize = headers
                        .get("content-length")
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(0);
                    while buffer.len() < head_end + length {
                        match socket.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let body = buffer[head_end..head_end + length].to_vec();
                    record.lock().unwrap().push(Received {
                        path,
                        headers,
                        body,
                    });
                    let answer = respond.lock().unwrap().clone();
                    let mut reply = format!(
                        "HTTP/1.1 {} X\r\ncontent-length: {}\r\ncontent-type: application/json\r\nconnection: close\r\n",
                        answer.status,
                        answer.body.len()
                    );
                    for (name, value) in &answer.headers {
                        reply.push_str(name);
                        reply.push_str(": ");
                        reply.push_str(value);
                        reply.push_str("\r\n");
                    }
                    reply.push_str("\r\n");
                    reply.push_str(&answer.body);
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        Self { url, got, answer }
    }

    fn answer(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    fn got(&self) -> Vec<Received> {
        self.got.lock().unwrap().clone()
    }

    fn of_type(&self, kind: &str) -> Vec<Received> {
        self.got()
            .into_iter()
            .filter(|received| received.json()["type"] == kind)
            .collect()
    }

    fn clear(&self) {
        self.got.lock().unwrap().clear();
    }
}

/// A replica that delivers webhooks to `destinations`, with `key`.
async fn hooks_with(
    h: &Harness,
    key: &IntegrationsKey,
    destinations: WebhookDestinations,
) -> Hooks {
    Arc::new(
        h.replica()
            .await
            .with_webhooks(key.clone(), destinations)
            .await
            .unwrap(),
    )
}

/// A replica delivering anywhere (the receivers are on loopback).
async fn hooks(h: &Harness) -> (Hooks, IntegrationsKey) {
    let key = IntegrationsKey::generate().unwrap();
    (hooks_with(h, &key, WebhookDestinations::Any).await, key)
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

    async fn call(&self, hooks: &Hooks, call: AdminCall) -> Result<AdminReply, AdminError> {
        hooks.admin(self.device, call, &|_| false).await.result
    }

    async fn call_noting(
        &self,
        hooks: &Hooks,
        call: AdminCall,
    ) -> (Result<AdminReply, AdminError>, Vec<Notice>) {
        let outcome = hooks.admin(self.device, call, &|_| false).await;
        (
            outcome.result,
            outcome.notices.into_iter().map(|d| d.notice).collect(),
        )
    }

    /// Creates a webhook applied at once; its view and secret.
    async fn webhook(&self, hooks: &Hooks, spec: WebhookSpec) -> (WebhookView, String) {
        match self
            .call(
                hooks,
                AdminCall::WebhookCreate {
                    spec,
                    note: String::new(),
                },
            )
            .await
            .unwrap()
        {
            AdminReply::WebhookCreated(WebhookCreated::Active { webhook, secret }) => {
                (*webhook, secret.expose().to_owned())
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    async fn view(&self, hooks: &Hooks, id: WebhookId) -> WebhookView {
        match self.call(hooks, AdminCall::Webhook { id }).await.unwrap() {
            AdminReply::Webhook(view) => *view,
            other => panic!("unexpected {other:?}"),
        }
    }

    async fn deliveries(
        &self,
        hooks: &Hooks,
        id: WebhookId,
        state: Option<DeliveryState>,
    ) -> Vec<acequia_core::control::admin::DeliveryView> {
        match self
            .call(
                hooks,
                AdminCall::WebhookDeliveries {
                    id,
                    state,
                    before: None,
                },
            )
            .await
            .unwrap()
        {
            AdminReply::WebhookDeliveries(rows) => rows,
            other => panic!("unexpected {other:?}"),
        }
    }

    async fn create_user(&self, hooks: &Hooks, name: &str) {
        self.call(
            hooks,
            AdminCall::UserCreate {
                name: name.to_owned(),
            },
        )
        .await
        .unwrap();
    }
}

fn spec(name: &str, url: &str, content: WebhookContent) -> WebhookSpec {
    WebhookSpec {
        name: name.to_owned(),
        url: url.to_owned(),
        events: EventSelection::All,
        content,
        enabled: true,
    }
}

fn only(kinds: &[EventType]) -> EventSelection {
    EventSelection::Only(kinds.iter().copied().collect())
}

/// Runs delivery rounds until nothing is due now.
async fn drain(hooks: &Hooks) -> Vec<Notice> {
    let mut notices = Vec::new();
    for _ in 0..200 {
        let round = hooks.deliver_webhooks().await.unwrap();
        notices.extend(round.notices.into_iter().map(|d| d.notice));
        if round.attempted == 0 {
            return notices;
        }
    }
    panic!("deliveries never ran out");
}

async fn deliveries_are_signed_and_identifiers_only_by_default(h: Harness) {
    let (hooks, _) = hooks(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let ids_receiver = Receiver::start().await;
    let full_receiver = Receiver::start().await;
    let (ids, ids_secret) = olga
        .webhook(
            &hooks,
            spec("hr-ids", &ids_receiver.url, WebhookContent::default()),
        )
        .await;
    assert_eq!(ids.content, WebhookContent::Identifiers);
    assert!(ids_secret.starts_with("whsec_"));
    let (_, full_secret) = olga
        .webhook(
            &hooks,
            spec("hr-full", &full_receiver.url, WebhookContent::Full),
        )
        .await;
    assert_ne!(ids_secret, full_secret);

    // An invitation for a new placeholder, redeemed by a device.
    let invite = olga
        .call(
            &hooks,
            AdminCall::InviteCreate {
                target: InviteTargetSpec::Placeholder("ana.gomez".to_owned()),
                max_uses: Some(1),
                ttl_secs: 3_600,
                groups: Vec::new(),
                approval: false,
            },
        )
        .await
        .unwrap();
    let AdminReply::Invite { code, .. } = invite else {
        panic!("unexpected {invite:?}");
    };
    let code_text = code.to_string();
    hooks
        .redeem(&RedeemInvite {
            code,
            name: DeviceName::try_from("ana-laptop").unwrap(),
            public_key: h.fresh_key(),
            outbound_budget: u32::MAX,
        })
        .await
        .unwrap();
    drain(&hooks).await;

    for (receiver, secret, full) in [
        (&ids_receiver, &ids_secret, false),
        (&full_receiver, &full_secret, true),
    ] {
        let got = receiver.got();
        let kinds: BTreeSet<String> = got
            .iter()
            .map(|received| received.json()["type"].as_str().unwrap().to_owned())
            .collect();
        for kind in ["user.created", "invite.created", "invite.used"] {
            assert!(kinds.contains(kind), "{kind} missing from {kinds:?}");
        }
        for received in &got {
            assert_eq!(received.path, "/hooks");
            assert!(received.signed_by(secret), "unsigned {received:?}");
            assert!(!received.signed_by(if full { &ids_secret } else { &full_secret }));
            assert!(received.header("webhook-id").starts_with("msg_"));
            assert_eq!(received.header("content-type"), "application/json");
            assert!(
                received
                    .header("user-agent")
                    .starts_with("acequia-coordinator/")
            );
            let body = received.json();
            assert!(body["id"].as_str().unwrap().starts_with("evt_"));
            assert_eq!(body["org"], "acme.example");
            assert!(body["timestamp"].as_str().unwrap().ends_with('Z'));
            let text = String::from_utf8(received.body.clone()).unwrap();
            // Never the invite's code or link, nor any address.
            assert!(!text.contains(&code_text));
            assert!(!text.contains("acequia://"));
            assert!(!text.contains("127.0.0.1"));
            if !full {
                for name in ["ana.gomez", "ana-laptop", "olga"] {
                    assert!(!text.contains(name), "{name} in {text}");
                }
            }
        }
        let all: String = got
            .iter()
            .map(|received| String::from_utf8(received.body.clone()).unwrap())
            .collect();
        for name in ["ana.gomez", "ana-laptop", "olga"] {
            assert_eq!(all.contains(name), full, "{name}");
        }
        let used = &receiver.of_type("invite.used")[0].json()["data"];
        assert_eq!(used["device"]["id"].as_str().unwrap().len(), 32);
        assert_eq!(used["user"]["id"].as_str().unwrap().len(), 32);
        assert_eq!(used["invite"]["id"].as_str().unwrap().len(), 32);
        assert!(used["revision"].as_u64().is_some());
        let created = &receiver.of_type("invite.created")[0].json()["data"];
        assert_eq!(created["by"]["kind"], "user");
        assert_eq!(created["by"]["id"], olga.user.local().to_string());
        assert_eq!(created["invite"]["target"]["kind"], "placeholder");
    }
    // A delivery id is per webhook and event: the two receivers never
    // share one.
    let ids_ids: BTreeSet<String> = ids_receiver
        .got()
        .iter()
        .map(|r| r.header("webhook-id").to_owned())
        .collect();
    assert!(
        full_receiver
            .got()
            .iter()
            .all(|r| !ids_ids.contains(r.header("webhook-id")))
    );

    // A webhook subscribed to one type gets only that type.
    let narrow_receiver = Receiver::start().await;
    olga.webhook(
        &hooks,
        WebhookSpec {
            events: only(&[EventType::DeviceRevoked]),
            ..spec("narrow", &narrow_receiver.url, WebhookContent::Identifiers)
        },
    )
    .await;
    olga.create_user(&hooks, "bruno").await;
    let device = hooks.device("ana-laptop").await.unwrap();
    olga.call(&hooks, AdminCall::DeviceRevoke { device: device.id })
        .await
        .unwrap();
    drain(&hooks).await;
    let narrow: Vec<String> = narrow_receiver
        .got()
        .iter()
        .map(|r| r.json()["type"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(narrow, ["device.revoked"]);
    assert_eq!(narrow_receiver.got()[0].json()["data"]["reason"], "admin");
}

async fn retries_follow_the_schedule_and_gone_pauses(h: Harness) {
    let (hooks, _) = hooks(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let receiver = Receiver::start().await;
    let (webhook, _) = olga
        .webhook(
            &hooks,
            WebhookSpec {
                events: only(&[EventType::UserCreated]),
                ..spec("flaky", &receiver.url, WebhookContent::Identifiers)
            },
        )
        .await;
    receiver.answer(Answer::status(503));
    olga.create_user(&hooks, "first").await;

    // Attempt 1 at once, then the schedule: 5 s, 5 min, 30 min, 2 h, 5 h,
    // 10 h and 10 h. Nothing is sent before its slot.
    drain(&hooks).await;
    assert_eq!(receiver.got().len(), 1);
    let mut ids = BTreeSet::from([receiver.got()[0].header("webhook-id").to_owned()]);
    for (made, delay) in RETRY_DELAYS.iter().enumerate() {
        let delivery = &olga.deliveries(&hooks, webhook.id, None).await[0];
        assert_eq!(delivery.state, DeliveryState::Retrying);
        assert_eq!(usize::from(delivery.attempt), made + 1);
        assert_eq!(delivery.status, Some(503));
        h.clock.advance(delay - 1);
        drain(&hooks).await;
        assert_eq!(receiver.got().len(), made + 1, "sent before its slot");
        h.clock.advance(1);
        drain(&hooks).await;
        assert_eq!(receiver.got().len(), made + 2);
        ids.insert(
            receiver
                .got()
                .last()
                .unwrap()
                .header("webhook-id")
                .to_owned(),
        );
    }
    // The same webhook-id on every attempt; after the eighth, it failed.
    assert_eq!(ids.len(), 1);
    let delivery = &olga.deliveries(&hooks, webhook.id, None).await[0];
    assert_eq!(
        (delivery.attempt, delivery.state),
        (8, DeliveryState::Failed)
    );
    assert_eq!(delivery.next_attempt_at, None);
    h.clock.advance(100_000);
    drain(&hooks).await;
    assert_eq!(receiver.got().len(), 8);

    // Retry-After on 503 waits longer, up to the next slot.
    receiver.clear();
    receiver.answer(Answer {
        headers: vec![("retry-after".to_owned(), "60".to_owned())],
        ..Answer::status(503)
    });
    olga.create_user(&hooks, "second").await;
    drain(&hooks).await;
    let delivery = olga.deliveries(&hooks, webhook.id, None).await[0].clone();
    assert_eq!(
        delivery.next_attempt_at.unwrap() - delivery.updated_at.unwrap(),
        60
    );

    // A redirect is a failure and is not followed.
    receiver.clear();
    let elsewhere = Receiver::start().await;
    receiver.answer(Answer {
        headers: vec![("location".to_owned(), elsewhere.url.clone())],
        ..Answer::status(302)
    });
    olga.create_user(&hooks, "third").await;
    drain(&hooks).await;
    let delivery = olga.deliveries(&hooks, webhook.id, None).await[0].clone();
    assert_eq!(delivery.error, Some(DeliveryError::Redirect));
    assert_eq!(delivery.status, Some(302));
    assert_eq!(delivery.state, DeliveryState::Retrying);
    assert!(elsewhere.got().is_empty());

    // 410 Gone pauses the webhook; owners hear it; nothing queues after.
    receiver.answer(Answer {
        body: "gone for good".to_owned(),
        ..Answer::status(410)
    });
    olga.create_user(&hooks, "fourth").await;
    let notices = drain(&hooks).await;
    assert!(notices.iter().any(|notice| matches!(
        notice,
        Notice::Admin(AdminEvent::WebhookPaused { webhook: paused, pause: WebhookPause::Gone, .. })
            if *paused == webhook.id
    )));
    let view = olga.view(&hooks, webhook.id).await;
    assert_eq!(view.paused, Some(WebhookPause::Gone));
    assert!(!view.enabled);
    let gone = olga
        .deliveries(&hooks, webhook.id, Some(DeliveryState::Failed))
        .await;
    assert!(gone.iter().any(
        |delivery| delivery.status == Some(410) && delivery.response_excerpt == "gone for good"
    ));
    let before = receiver.got().len();
    olga.create_user(&hooks, "fifth").await;
    h.clock.advance(100_000);
    drain(&hooks).await;
    assert_eq!(receiver.got().len(), before);
    let users: Vec<_> = olga
        .deliveries(&hooks, webhook.id, None)
        .await
        .into_iter()
        .filter(|delivery| delivery.event_type == EventType::UserCreated)
        .collect();
    assert_eq!(users.len(), 4, "the paused webhook queued the fifth user");
}

async fn failing_webhooks_pause_keep_queuing_and_resume(h: Harness) {
    let (hooks, _) = hooks(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let receiver = Receiver::start().await;
    let (webhook, secret) = olga
        .webhook(
            &hooks,
            WebhookSpec {
                events: only(&[EventType::UserCreated]),
                ..spec("ops", &receiver.url, WebhookContent::Identifiers)
            },
        )
        .await;
    receiver.answer(Answer::status(500));
    for n in 0..20 {
        olga.create_user(&hooks, &format!("person-{n}")).await;
    }
    drain(&hooks).await;
    assert_eq!(receiver.got().len(), 20);

    // An hour of failures: owners hear it once.
    h.clock.advance(3_600);
    let notices: Vec<Notice> = hooks
        .sweep_webhooks()
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.notice)
        .collect();
    assert!(notices.iter().any(|notice| matches!(
        notice,
        Notice::Admin(AdminEvent::WebhookFailing { webhook: failing, status: Some(500), .. })
            if *failing == webhook.id
    )));
    let again = hooks.sweep_webhooks().await.unwrap();
    assert!(again.is_empty(), "told twice: {again:?}");
    assert_eq!(olga.view(&hooks, webhook.id).await.paused, None);

    // Three days without a success and 20 failed events: paused.
    h.clock.advance(3 * 86_400);
    let notices = drain(&hooks).await;
    let swept: Vec<Notice> = hooks
        .sweep_webhooks()
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.notice)
        .collect();
    assert!(
        notices.iter().chain(&swept).any(|notice| matches!(
            notice,
            Notice::Admin(AdminEvent::WebhookPaused {
                pause: WebhookPause::Failing { .. },
                ..
            })
        )),
        "{notices:?} {swept:?}"
    );
    let view = olga.view(&hooks, webhook.id).await;
    assert!(matches!(view.paused, Some(WebhookPause::Failing { .. })));

    // Paused for failures, events keep queuing but nothing is sent.
    let sent = receiver.got().len();
    for n in 0..3 {
        olga.create_user(&hooks, &format!("later-{n}")).await;
    }
    h.clock.advance(100_000);
    drain(&hooks).await;
    assert_eq!(receiver.got().len(), sent);
    let queued = olga
        .deliveries(&hooks, webhook.id, Some(DeliveryState::Pending))
        .await;
    assert_eq!(queued.len(), 3);

    // "Reactivar y reenviar": everything queued or failed since the
    // failures began goes out again.
    receiver.clear();
    receiver.answer(Answer::status(204));
    let resumed = olga
        .call(&hooks, AdminCall::WebhookResume { id: webhook.id })
        .await
        .unwrap();
    let AdminReply::WebhookResumed {
        webhook: view,
        requeued,
    } = resumed
    else {
        panic!("unexpected {resumed:?}");
    };
    // The 20 events that failed before the pause were held for 3 days and
    // dropped; the 3 queued while paused go out.
    assert_eq!(view.dropped, 20);
    assert_eq!(requeued, 3);
    assert!(view.enabled);
    drain(&hooks).await;
    let got = receiver.got();
    assert_eq!(got.len(), 3);
    assert!(got.iter().all(|received| received.signed_by(&secret)));
    let view = olga.view(&hooks, webhook.id).await;
    assert_eq!((view.queued, view.failing_since), (0, None));
    assert!(view.last_success_at.is_some());

    // A manual pause queues nothing.
    olga.call(
        &hooks,
        AdminCall::WebhookSetEnabled {
            id: webhook.id,
            enabled: false,
        },
    )
    .await
    .unwrap();
    olga.create_user(&hooks, "while-off").await;
    assert_eq!(olga.view(&hooks, webhook.id).await.queued, 0);
}

async fn two_replicas_deliver_each_event_once(h: Harness) {
    let key = IntegrationsKey::generate().unwrap();
    let first = hooks_with(&h, &key, WebhookDestinations::Any).await;
    let second = hooks_with(&h, &key, WebhookDestinations::Any).await;
    // A replica with another key is refused: it could not open the
    // secrets.
    let stranger = h
        .replica()
        .await
        .with_webhooks(
            IntegrationsKey::generate().unwrap(),
            WebhookDestinations::Any,
        )
        .await;
    assert!(matches!(
        stranger,
        Err(acequia_coordinator::Error::IntegrationsKeyMismatch)
    ));
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let receivers = [Receiver::start().await, Receiver::start().await];
    for (n, receiver) in receivers.iter().enumerate() {
        olga.webhook(
            &first,
            WebhookSpec {
                events: only(&[EventType::UserCreated]),
                ..spec(
                    &format!("hook-{n}"),
                    &receiver.url,
                    WebhookContent::Identifiers,
                )
            },
        )
        .await;
    }
    for n in 0..30 {
        olga.create_user(&first, &format!("person-{n}")).await;
    }
    loop {
        let (a, b) = tokio::join!(first.deliver_webhooks(), second.deliver_webhooks());
        let (a, b) = (a.unwrap(), b.unwrap());
        if a.attempted == 0 && b.attempted == 0 {
            break;
        }
    }
    for receiver in &receivers {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for received in receiver.got() {
            *counts
                .entry(received.header("webhook-id").to_owned())
                .or_default() += 1;
        }
        assert_eq!(counts.len(), 30);
        assert!(counts.values().all(|&n| n == 1), "{counts:?}");
    }
}

async fn rolled_back_changes_emit_nothing(h: Harness) {
    let (hooks, _) = hooks(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let receiver = Receiver::start().await;
    olga.webhook(&hooks, spec("all", &receiver.url, WebhookContent::Full))
        .await;
    let rows = || async { h.store.table_rows().await.unwrap() };
    let before = rows().await;
    // The placeholder is created (and its user.created written) before
    // the unknown group fails the invitation: the transaction rolls back
    // with its events.
    let unknown = acequia_core::GroupId::random(hooks.org_id()).unwrap();
    let refused = olga
        .call(
            &hooks,
            AdminCall::InviteCreate {
                target: InviteTargetSpec::Placeholder("ghost".to_owned()),
                max_uses: Some(1),
                ttl_secs: 3_600,
                groups: vec![unknown],
                approval: false,
            },
        )
        .await;
    assert!(refused.is_err());
    let after = rows().await;
    for table in ["webhook_events", "webhook_deliveries", "users", "invites"] {
        assert_eq!(before[table], after[table], "{table} changed");
    }
    assert!(hooks.user("ghost").await.is_err());
    drain(&hooks).await;
    assert!(receiver.got().is_empty());
    // The same change without the bad group emits both events.
    olga.call(
        &hooks,
        AdminCall::InviteCreate {
            target: InviteTargetSpec::Placeholder("ghost".to_owned()),
            max_uses: Some(1),
            ttl_secs: 3_600,
            groups: Vec::new(),
            approval: false,
        },
    )
    .await
    .unwrap();
    drain(&hooks).await;
    let kinds: BTreeSet<String> = receiver
        .got()
        .iter()
        .map(|r| r.json()["type"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from(["invite.created".to_owned(), "user.created".to_owned()])
    );
}

async fn urls_outside_the_rules_are_refused_and_redirects_not_followed(h: Harness) {
    let key = IntegrationsKey::generate().unwrap();
    let public = hooks_with(&h, &key, WebhookDestinations::Public).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    for url in [
        "https://127.0.0.1/hooks",
        "https://[::1]/hooks",
        "https://localhost/hooks",
        "https://10.1.2.3/hooks",
        "https://192.168.0.10/hooks",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.7/hooks",
        "https://[fd00:ec2::254]/hooks",
        "http://hooks.example.com/hooks",
        "https://user:secret@hooks.example.com/hooks",
        "https://hooks.example.com/hooks#fragment",
        "ftp://hooks.example.com/hooks",
    ] {
        let refused = olga
            .call(
                &public,
                AdminCall::WebhookCreate {
                    spec: spec("bad", url, WebhookContent::Identifiers),
                    note: String::new(),
                },
            )
            .await;
        match refused {
            Err(AdminError::Invalid(problems)) => {
                assert_eq!(problems[0].field, Field::Url, "{url}");
            }
            other => panic!("{url}: {other:?}"),
        }
    }
    // A device of the organization's mesh is a destination, over http too.
    let (_, _) = olga
        .webhook(
            &public,
            WebhookSpec {
                events: only(&[EventType::ExitDown]),
                ..spec(
                    "mesh",
                    "http://olga-laptop.acme.example:8080/hooks",
                    WebhookContent::Identifiers,
                )
            },
        )
        .await;

    // A receiver URL that was admitted (a deployment allowing private
    // destinations) is refused at delivery by one that does not.
    let receiver = Receiver::start().await;
    let any = hooks_with(&h, &key, WebhookDestinations::Any).await;
    let (webhook, _) = olga
        .webhook(
            &any,
            WebhookSpec {
                events: only(&[EventType::UserCreated]),
                ..spec("loopback", &receiver.url, WebhookContent::Identifiers)
            },
        )
        .await;
    olga.create_user(&any, "someone").await;
    drain(&public).await;
    assert!(receiver.got().is_empty());
    let delivery = olga.deliveries(&any, webhook.id, None).await[0].clone();
    assert_eq!(delivery.error, Some(DeliveryError::RefusedAddress));
    assert_eq!(delivery.state, DeliveryState::Retrying);

    // Redirects are never followed, even to an admitted address.
    let target = Receiver::start().await;
    receiver.answer(Answer {
        headers: vec![("location".to_owned(), target.url.clone())],
        ..Answer::status(307)
    });
    h.clock.advance(10);
    drain(&any).await;
    assert_eq!(receiver.got().len(), 1);
    assert!(target.got().is_empty());
    let delivery = olga.deliveries(&any, webhook.id, None).await[0].clone();
    assert_eq!(delivery.error, Some(DeliveryError::Redirect));
}

async fn owners_manage_admins_and_auditors_read(h: Harness) {
    let (hooks, _) = hooks(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let nico = Person::new(&h, "nico", &[Role::NetworkAdmin]).await;
    let aida = Person::new(&h, "aida", &[Role::Auditor]).await;
    let pablo = Person::new(&h, "pablo", &[Role::PeopleAdmin]).await;
    let mona = Person::new(&h, "mona", &[]).await;
    let receiver = Receiver::start().await;
    let (webhook, _) = olga
        .webhook(
            &hooks,
            spec("ops", &receiver.url, WebhookContent::Identifiers),
        )
        .await;
    olga.call(&hooks, AdminCall::WebhookTest { id: webhook.id })
        .await
        .unwrap();
    let delivery = olga.deliveries(&hooks, webhook.id, None).await[0]
        .id
        .clone();

    for reader in [&olga, &nico, &aida] {
        let reads = [
            AdminCall::Webhooks,
            AdminCall::Webhook { id: webhook.id },
            AdminCall::WebhookDeliveries {
                id: webhook.id,
                state: None,
                before: None,
            },
            AdminCall::WebhookDelivery {
                webhook: webhook.id,
                id: delivery.clone(),
            },
        ];
        for call in reads {
            assert!(reader.call(&hooks, call.clone()).await.is_ok(), "{call:?}");
        }
    }
    // Receiver paths often carry credentials: owners see the URL, network
    // admins and auditors its origin only.
    let origin = url::Url::parse(&receiver.url)
        .unwrap()
        .origin()
        .ascii_serialization();
    for (reader, full) in [(&olga, true), (&nico, false), (&aida, false)] {
        let AdminReply::Webhook(view) = reader
            .call(&hooks, AdminCall::Webhook { id: webhook.id })
            .await
            .unwrap()
        else {
            panic!("expected a webhook");
        };
        let AdminReply::Webhooks(all) = reader.call(&hooks, AdminCall::Webhooks).await.unwrap()
        else {
            panic!("expected webhooks");
        };
        let expected = if full {
            receiver.url.clone()
        } else {
            origin.clone()
        };
        assert_eq!(view.url, expected);
        assert!(all.iter().all(|v| v.id != webhook.id || v.url == expected));
    }
    let manage = [
        AdminCall::WebhookCreate {
            spec: spec("other", "http://127.0.0.1:9/x", WebhookContent::Identifiers),
            note: String::new(),
        },
        AdminCall::WebhookUpdate {
            id: webhook.id,
            changes: WebhookChanges {
                content: Some(WebhookContent::Full),
                ..WebhookChanges::default()
            },
            note: String::new(),
        },
        AdminCall::WebhookSetEnabled {
            id: webhook.id,
            enabled: false,
        },
        AdminCall::WebhookRotateSecret { id: webhook.id },
        AdminCall::WebhookTest { id: webhook.id },
        AdminCall::WebhookRetry {
            webhook: webhook.id,
            id: delivery.clone(),
        },
        AdminCall::WebhookResume { id: webhook.id },
        AdminCall::WebhookClaimSecret { id: webhook.id },
        AdminCall::WebhookDelete { id: webhook.id },
    ];
    for person in [&nico, &aida, &pablo, &mona] {
        for call in &manage {
            assert_eq!(
                person.call(&hooks, call.clone()).await,
                Err(AdminError::Forbidden),
                "{call:?}"
            );
        }
    }
    for person in [&pablo, &mona] {
        assert_eq!(
            person.call(&hooks, AdminCall::Webhooks).await,
            Err(AdminError::Forbidden)
        );
    }

    // With two owners, creating or changing a webhook is a request; the
    // other owner approves; only the author sees the secret, once.
    let otto = Person::new(&h, "otto", &[Role::Owner]).await;
    let other_receiver = Receiver::start().await;
    let (created, notices) = olga
        .call_noting(
            &hooks,
            AdminCall::WebhookCreate {
                spec: spec("approved", &other_receiver.url, WebhookContent::Identifiers),
                note: "for the SIEM".to_owned(),
            },
        )
        .await;
    let AdminReply::WebhookCreated(WebhookCreated::Requested { id: request }) = created.unwrap()
    else {
        panic!("not a request");
    };
    assert!(
        notices
            .iter()
            .any(|notice| matches!(notice, Notice::Admin(AdminEvent::RequestCreated { .. })))
    );
    assert_eq!(
        olga.call(&hooks, AdminCall::Approve { id: request }).await,
        Err(AdminError::SelfApproval)
    );
    otto.call(&hooks, AdminCall::Approve { id: request })
        .await
        .unwrap();
    let AdminReply::Webhooks(all) = olga.call(&hooks, AdminCall::Webhooks).await.unwrap() else {
        panic!("not webhooks");
    };
    let approved = all.iter().find(|w| w.name == "approved").unwrap().clone();
    assert_eq!(approved.approved_by, Some(otto.user));
    assert_eq!(approved.created_by, olga.user);
    assert!(approved.secret_claimable_until.is_some());
    assert_eq!(
        otto.call(&hooks, AdminCall::WebhookClaimSecret { id: approved.id })
            .await,
        Err(AdminError::NotFound)
    );
    let claimed = olga
        .call(&hooks, AdminCall::WebhookClaimSecret { id: approved.id })
        .await
        .unwrap();
    let AdminReply::WebhookSecret { secret, .. } = claimed else {
        panic!("unexpected {claimed:?}");
    };
    assert!(secret.expose().starts_with("whsec_"));
    assert!(matches!(
        olga.call(&hooks, AdminCall::WebhookClaimSecret { id: approved.id })
            .await,
        Err(AdminError::Invalid(_))
    ));
    // The approved webhook delivers, signed with the claimed secret.
    olga.call(&hooks, AdminCall::WebhookTest { id: approved.id })
        .await
        .unwrap();
    assert!(other_receiver.got()[0].signed_by(secret.expose()));

    // Changing the URL is a request too.
    let changed = olga
        .call(
            &hooks,
            AdminCall::WebhookUpdate {
                id: approved.id,
                changes: WebhookChanges {
                    events: Some(only(&[EventType::ExitDown])),
                    ..WebhookChanges::default()
                },
                note: String::new(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        changed,
        AdminReply::Submitted(Submitted::Requested { .. })
    ));
    // Switching off, deleting and rotating apply at once.
    otto.call(&hooks, AdminCall::WebhookDelete { id: approved.id })
        .await
        .unwrap();
}

async fn tests_retries_and_rotations(h: Harness) {
    let (hooks, _) = hooks(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let receiver = Receiver::start().await;
    let (webhook, secret) = olga
        .webhook(
            &hooks,
            WebhookSpec {
                events: only(&[EventType::UserCreated]),
                ..spec("rotating", &receiver.url, WebhookContent::Identifiers)
            },
        )
        .await;
    // A test waits for the answer and is never retried.
    let tested = olga
        .call(&hooks, AdminCall::WebhookTest { id: webhook.id })
        .await
        .unwrap();
    let AdminReply::WebhookDelivery(delivery) = tested else {
        panic!("unexpected {tested:?}");
    };
    assert_eq!(delivery.event_type, EventType::WebhookTest);
    assert_eq!(
        (delivery.state, delivery.status),
        (DeliveryState::Succeeded, Some(200))
    );
    assert_eq!(delivery.response_excerpt, "{\"ok\":true}");
    let got = receiver.got();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].json()["type"], "webhook.test");
    assert!(got[0].signed_by(&secret));
    receiver.answer(Answer::status(500));
    let failed = olga
        .call(&hooks, AdminCall::WebhookTest { id: webhook.id })
        .await
        .unwrap();
    let AdminReply::WebhookDelivery(failed) = failed else {
        panic!("not a delivery");
    };
    assert_eq!(
        (failed.state, failed.status),
        (DeliveryState::Failed, Some(500))
    );
    h.clock.advance(100_000);
    drain(&hooks).await;
    assert_eq!(receiver.got().len(), 2);
    // A test leaves the webhook's health alone.
    assert_eq!(olga.view(&hooks, webhook.id).await.failing_since, None);

    // "Reintentar ahora" makes a waiting delivery due at once.
    olga.create_user(&hooks, "retried").await;
    drain(&hooks).await;
    let waiting = olga
        .deliveries(&hooks, webhook.id, Some(DeliveryState::Retrying))
        .await;
    assert_eq!(waiting.len(), 1);
    receiver.answer(Answer::status(200));
    olga.call(
        &hooks,
        AdminCall::WebhookRetry {
            webhook: webhook.id,
            id: waiting[0].id.clone(),
        },
    )
    .await
    .unwrap();
    drain(&hooks).await;
    let done = olga
        .deliveries(&hooks, webhook.id, Some(DeliveryState::Succeeded))
        .await;
    assert!(
        done.iter()
            .any(|delivery| delivery.id == waiting[0].id && delivery.attempt == 2)
    );

    // Rotation: a new secret, both signatures for 24 hours, then only the
    // new one.
    let rotated = olga
        .call(&hooks, AdminCall::WebhookRotateSecret { id: webhook.id })
        .await
        .unwrap();
    let AdminReply::WebhookSecret {
        secret: new,
        webhook: view,
    } = rotated
    else {
        panic!("unexpected {rotated:?}");
    };
    assert_ne!(new.expose(), secret);
    assert!(view.previous_secret_until.is_some());
    receiver.clear();
    olga.create_user(&hooks, "during-grace").await;
    drain(&hooks).await;
    let delivered = &receiver.got()[0];
    assert_eq!(delivered.header("webhook-signature").split(' ').count(), 2);
    assert!(delivered.signed_by(&secret));
    assert!(delivered.signed_by(new.expose()));
    h.clock.advance(86_400);
    receiver.clear();
    olga.create_user(&hooks, "after-grace").await;
    drain(&hooks).await;
    let delivered = &receiver.got()[0];
    assert!(!delivered.signed_by(&secret));
    assert!(delivered.signed_by(new.expose()));
    // The secret of a webhook made at once is not claimable again.
    assert!(matches!(
        olga.call(&hooks, AdminCall::WebhookClaimSecret { id: webhook.id })
            .await,
        Err(AdminError::Invalid(_))
    ));
    // Every management action is in the audit log.
    let actions: BTreeSet<String> = hooks
        .audit_log(50)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, _, action, _)| action)
        .collect();
    for action in ["webhook.test", "webhook.retry", "webhook.rotate"] {
        assert!(
            actions.contains(action),
            "{action} missing from {actions:?}"
        );
    }
}

async fn the_api_reads_webhooks_with_audit_read(h: Harness) {
    let (hooks, _) = hooks(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let receiver = Receiver::start().await;
    let (webhook, secret) = olga
        .webhook(
            &hooks,
            spec(
                "siem",
                &format!("{}?token=receiver-credential", receiver.url),
                WebhookContent::Identifiers,
            ),
        )
        .await;
    olga.call(&hooks, AdminCall::WebhookTest { id: webhook.id })
        .await
        .unwrap();
    let token = |name: &str, role: Role, scopes: &[Scope]| TokenSpec {
        name: name.to_owned(),
        role,
        scopes: scopes.iter().copied().collect(),
        ip_allow: Vec::new(),
        lifetime: TokenLifetime::Days90,
        acknowledge_no_expiry: false,
    };
    let mut tokens = BTreeMap::new();
    for (name, role, scopes) in [
        ("audit", Role::Auditor, vec![Scope::AuditRead]),
        ("users", Role::Auditor, vec![Scope::UsersRead]),
    ] {
        let created = olga
            .call(
                &hooks,
                AdminCall::TokenCreate {
                    spec: token(name, role, &scopes),
                    note: String::new(),
                },
            )
            .await
            .unwrap();
        let AdminReply::TokenCreated(TokenCreated::Active { secret, .. }) = created else {
            panic!("unexpected {created:?}");
        };
        tokens.insert(name, secret.to_string());
    }
    let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap()
        .with_api(Api::from(ApiSettings {
            enabled: true,
            ..ApiSettings::default()
        }));
    let base = format!("http://{}", web.local_addr().unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(web.run(Arc::clone(&hooks), async {
        let _ = stopped.await;
    }));
    let client = reqwest::Client::new();
    let get = |path: String, token: &str| {
        client
            .get(format!("{base}{path}"))
            .header("authorization", format!("Bearer {token}"))
            .send()
    };
    let list = get("/api/v1/webhooks".to_owned(), &tokens["audit"])
        .await
        .unwrap();
    assert_eq!(list.status(), 200);
    let text = list.text().await.unwrap();
    // Never the secret, nor the credential in the receiver's URL.
    assert!(!text.contains(&secret));
    assert!(!text.contains("receiver-credential"));
    let listed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(listed[0]["name"], "siem");
    assert_eq!(listed[0]["content"], "identifiers");
    assert_eq!(listed[0]["all_events"], true);
    assert!(
        listed[0]["origin"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:")
    );
    let local = webhook.id.local().to_string();
    let one: Value = serde_json::from_str(
        &get(format!("/api/v1/webhooks/{local}"), &tokens["audit"])
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(one["id"], local);
    let page: Value = serde_json::from_str(
        &get(
            format!("/api/v1/webhooks/{local}/deliveries?state=succeeded"),
            &tokens["audit"],
        )
        .await
        .unwrap()
        .text()
        .await
        .unwrap(),
    )
    .unwrap();
    assert_eq!(page["items"][0]["type"], "webhook.test");
    assert_eq!(page["items"][0]["status"], 200);
    let missing = get("/api/v1/webhooks".to_owned(), &tokens["users"])
        .await
        .unwrap();
    assert_eq!(missing.status(), 403);
    let problem: Value = serde_json::from_str(&missing.text().await.unwrap()).unwrap();
    assert_eq!(problem["code"], "scope_missing");
    let unknown = get(
        format!("/api/v1/webhooks/{}", "0".repeat(32)),
        &tokens["audit"],
    )
    .await
    .unwrap();
    assert_eq!(unknown.status(), 404);
    let _ = stop.send(());
    task.await.unwrap();
}

async fn requests_approvals_and_expiring_tokens_emit_their_events(h: Harness) {
    let (hooks, _) = hooks(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let mona = Person::new(&h, "mona", &[]).await;
    let receiver = Receiver::start().await;
    olga.webhook(&hooks, spec("all", &receiver.url, WebhookContent::Full))
        .await;

    // A token expiring in 30 days is announced 7 days before, once.
    let created = olga
        .call(
            &hooks,
            AdminCall::TokenCreate {
                spec: TokenSpec {
                    name: "hr".to_owned(),
                    role: Role::Auditor,
                    scopes: BTreeSet::from([Scope::UsersRead]),
                    ip_allow: Vec::new(),
                    lifetime: TokenLifetime::Days30,
                    acknowledge_no_expiry: false,
                },
                note: String::new(),
            },
        )
        .await
        .unwrap();
    let AdminReply::TokenCreated(TokenCreated::Active { token, .. }) = created else {
        panic!("unexpected {created:?}");
    };
    h.clock.advance(22 * 86_400);
    hooks.sweep_tokens().await.unwrap();
    drain(&hooks).await;
    assert!(receiver.of_type("token.expiring").is_empty());
    h.clock.advance(86_400 + 1);
    hooks.sweep_tokens().await.unwrap();
    hooks.sweep_tokens().await.unwrap();
    drain(&hooks).await;
    let expiring = receiver.of_type("token.expiring");
    assert_eq!(expiring.len(), 1);
    let data = &expiring[0].json()["data"];
    assert_eq!(data["token"]["id"], token.id.local().to_string());
    assert_eq!(data["token"]["name"], "hr");
    assert!(data["expires_at"].as_str().unwrap().ends_with('Z'));

    // Devices waiting for approval, approved and rejected.
    for (device, approve) in [("ana-phone", true), ("eve-phone", false)] {
        let invite = olga
            .call(
                &hooks,
                AdminCall::InviteCreate {
                    target: InviteTargetSpec::User(mona.user),
                    max_uses: Some(1),
                    ttl_secs: 3_600,
                    groups: Vec::new(),
                    approval: true,
                },
            )
            .await
            .unwrap();
        let AdminReply::Invite { code, .. } = invite else {
            panic!("unexpected {invite:?}");
        };
        let registration = hooks
            .redeem(&RedeemInvite {
                code,
                name: DeviceName::try_from(device).unwrap(),
                public_key: h.fresh_key(),
                outbound_budget: u32::MAX,
            })
            .await
            .unwrap();
        let id = registration.record.id();
        let call = if approve {
            AdminCall::DeviceApprove { device: id }
        } else {
            AdminCall::DeviceReject { device: id }
        };
        olga.call(&hooks, call).await.unwrap();
    }
    drain(&hooks).await;
    let device_events = |kind: &str| -> BTreeSet<String> {
        receiver
            .of_type(kind)
            .iter()
            .map(|r| {
                r.json()["data"]["device"]["name"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    };
    let names = |list: &[&str]| -> BTreeSet<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    };
    assert_eq!(
        device_events("device.pending_approval"),
        names(&["ana-phone", "eve-phone"])
    );
    assert_eq!(device_events("device.approved"), names(&["ana-phone"]));
    assert_eq!(device_events("device.rejected"), names(&["eve-phone"]));
    let approved = &receiver.of_type("device.approved")[0].json()["data"];
    assert_eq!(approved["by"]["name"], "olga");
    assert_eq!(approved["user"]["name"], "mona");

    // With two owners, a role change is a request: created, then approved,
    // rejected or withdrawn.
    let otto = Person::new(&h, "otto", &[Role::Owner]).await;
    let mut requests = Vec::new();
    for role in [Role::Auditor, Role::NetworkAdmin, Role::PeopleAdmin] {
        let submitted = olga
            .call(
                &hooks,
                AdminCall::Submit {
                    change: Change::RoleSet {
                        user: mona.user,
                        role,
                        member: true,
                    },
                    base_version: 0,
                    note: String::new(),
                },
            )
            .await
            .unwrap();
        let AdminReply::Submitted(Submitted::Requested { id, .. }) = submitted else {
            panic!("unexpected {submitted:?}");
        };
        requests.push(id);
    }
    otto.call(&hooks, AdminCall::Approve { id: requests[0] })
        .await
        .unwrap();
    otto.call(
        &hooks,
        AdminCall::Reject {
            id: requests[1],
            reason: "not now".to_owned(),
        },
    )
    .await
    .unwrap();
    olga.call(&hooks, AdminCall::Withdraw { id: requests[2] })
        .await
        .unwrap();
    drain(&hooks).await;
    assert_eq!(receiver.of_type("request.created").len(), 3);
    let decided: BTreeMap<String, Value> = receiver
        .of_type("request.decided")
        .iter()
        .map(|r| {
            let data = r.json()["data"].clone();
            (data["decision"].as_str().unwrap().to_owned(), data)
        })
        .collect();
    assert_eq!(
        decided.keys().cloned().collect::<Vec<_>>(),
        ["approved", "rejected", "withdrawn"]
    );
    assert!(decided["approved"]["version"].as_u64().is_some());
    assert_eq!(decided["approved"]["request"]["role"], "owner");
    assert_eq!(
        decided["approved"]["request"]["author"],
        olga.user.local().to_string()
    );
    assert!(
        decided["approved"]["request"]["summary"]
            .as_str()
            .unwrap()
            .contains("mona")
    );
}

/// `integrations-key rotate`: every secret (current and the one a rotation
/// keeps for 24 hours) is re-sealed under the new key in one transaction,
/// replicas must be stopped, the old key stops working and deliveries keep
/// the same signatures; running it again changes nothing.
async fn a_new_integrations_key_reseals_every_secret(h: Harness) {
    let (hooks, old) = hooks(&h).await;
    let olga = Person::new(&h, "olga", &[Role::Owner]).await;
    let receiver = Receiver::start().await;
    let (rotated_hook, _) = olga
        .webhook(
            &hooks,
            spec("rotated", &receiver.url, WebhookContent::default()),
        )
        .await;
    let (_, plain_secret) = olga
        .webhook(
            &hooks,
            spec(
                "plain",
                &format!("{}/other", receiver.url),
                WebhookContent::default(),
            ),
        )
        .await;
    // One webhook holds a replaced secret too.
    let rotated = olga
        .call(
            &hooks,
            AdminCall::WebhookRotateSecret {
                id: rotated_hook.id,
            },
        )
        .await
        .unwrap();
    let AdminReply::WebhookSecret {
        secret: current, ..
    } = rotated
    else {
        panic!("unexpected {rotated:?}");
    };
    drop(hooks);

    let new = IntegrationsKey::generate().unwrap();
    let operator = h.replica().await;
    // A registered replica blocks it, unless forced.
    let replica = acequia_core::control::ReplicaId::random().unwrap();
    operator
        .heartbeat_replica(
            replica,
            "127.0.0.1:7447".parse().unwrap(),
            None,
            std::time::Duration::from_secs(30),
        )
        .await
        .unwrap();
    assert!(matches!(
        operator
            .reseal_integrations(&old, &new, std::time::Duration::from_secs(30), false)
            .await,
        Err(acequia_coordinator::Error::ReplicasRunning { count: 1 })
    ));
    operator.forget_replica(replica).await.unwrap();
    let wrong = IntegrationsKey::generate().unwrap();
    assert!(matches!(
        operator
            .reseal_integrations(&wrong, &new, std::time::Duration::from_secs(30), false)
            .await,
        Err(acequia_coordinator::Error::IntegrationsKeyMismatch)
    ));
    assert_eq!(
        operator
            .reseal_integrations(&old, &new, std::time::Duration::from_secs(30), false)
            .await
            .unwrap(),
        acequia_coordinator::Reseal::Resealed { webhooks: 2 }
    );
    assert_eq!(
        operator
            .reseal_integrations(&old, &new, std::time::Duration::from_secs(30), false)
            .await
            .unwrap(),
        acequia_coordinator::Reseal::Done
    );

    // The old key no longer starts a replica; the new one does.
    assert!(matches!(
        h.replica()
            .await
            .with_webhooks(old.clone(), WebhookDestinations::Any)
            .await,
        Err(acequia_coordinator::Error::IntegrationsKeyMismatch)
    ));
    let hooks = hooks_with(&h, &new, WebhookDestinations::Any).await;
    receiver.clear();
    olga.create_user(&hooks, "after-rotation").await;
    drain(&hooks).await;
    let got = receiver.got();
    let to_rotated = got.iter().find(|r| r.path == "/hooks").unwrap();
    let to_plain = got.iter().find(|r| r.path == "/hooks/other").unwrap();
    // The same secrets sign: both of the rotated webhook's, the plain one's.
    assert!(to_rotated.signed_by(current.expose()));
    assert_eq!(to_rotated.header("webhook-signature").split(' ').count(), 2);
    assert!(to_plain.signed_by(&plain_secret));
}
