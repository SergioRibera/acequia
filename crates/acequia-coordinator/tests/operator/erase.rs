//! Erasing a person: nothing stored names them afterwards, and the records
//! still say what happened.

use std::collections::BTreeSet;

use acequia_coordinator::analytics::AnalyticsStore;
use acequia_coordinator::keys::IntegrationsKey;
use acequia_coordinator::model::Timestamp;
use acequia_coordinator::{Coordinator, ErasureOptions, Error, WebhookDestinations};
use acequia_core::control::admin::{
    AdminCall, AdminReply, Change, EventSelection, InviteTargetSpec, Role, RuleSpec, Target,
    WebhookContent, WebhookSpec,
};
use acequia_core::{DeviceId, DeviceName, UserId};
use acequia_policy::Policy;

use crate::scan::{holding, run};
use crate::support::{Harness, ManualClock};
use crate::{allow, analytics_url, command, holder, member, stderr, stdout, url};

/// Everything the person is called, now and before: words that appear
/// nowhere else.
const CALLED: [&str; 7] = [
    "xiomara",
    "zulema",
    "xio@corp.example",
    "sub-qwx-4242",
    "quetzalbook",
    "wombatphone",
    "tlacuache",
];

pub(crate) struct Scene {
    pub(crate) admin: Coordinator<ManualClock>,
    root: DeviceId,
    pub(crate) person: UserId,
    pub(crate) devices: Vec<DeviceId>,
}

impl Scene {
    async fn call(&self, device: DeviceId, call: AdminCall) -> AdminReply {
        self.admin
            .admin(device, call, &|_| false)
            .await
            .result
            .unwrap()
    }

    /// Applies `change` as `device`'s person, with a note.
    async fn submit(&self, device: DeviceId, change: Change, note: &str) -> AdminReply {
        let base_version = self
            .admin
            .policy()
            .await
            .unwrap()
            .map_or(0, |policy| policy.version);
        self.call(
            device,
            AdminCall::Submit {
                change,
                base_version,
                note: note.to_owned(),
            },
        )
        .await
    }

    pub(crate) async fn new(h: &Harness) -> Self {
        let analytics = AnalyticsStore::connect(&analytics_url(h), 2).await.unwrap();
        analytics.migrate().await.unwrap();
        let admin = h
            .replica()
            .await
            .with_analytics(analytics)
            .with_webhooks(
                IntegrationsKey::generate().unwrap(),
                WebhookDestinations::Any,
            )
            .await
            .unwrap();
        let root = holder(h, "root-laptop", "root", Role::Owner).await.id;
        let bob = holder(h, "bob-laptop", "bob", Role::NetworkAdmin).await;
        let person = UserId::random(admin.org_id()).unwrap();
        let mut scene = Self {
            admin,
            root,
            person,
            devices: Vec::new(),
        };

        // Known by another name first, in a second of its own.
        h.clock.advance(10);
        scene
            .call(
                root,
                AdminCall::UserCreate {
                    name: "Zulema".to_owned(),
                },
            )
            .await;
        h.clock.advance(10);
        scene.person = h.admin.user("Zulema").await.unwrap().id;
        let person = scene.person;
        let mac = h.device("quetzalbook", "Zulema").await;
        let phone = h.device("phone", "Zulema").await;
        scene.devices = vec![mac.id, phone.id];
        scene
            .call(
                root,
                AdminCall::UserRename {
                    user: person,
                    name: "Xiomara".to_owned(),
                },
            )
            .await;
        for name in ["wombatphone", "xiomara-phone"] {
            scene
                .call(
                    root,
                    AdminCall::DeviceRename {
                        device: phone.id,
                        name: DeviceName::try_from(name).unwrap(),
                    },
                )
                .await;
        }
        scene.records(root, bob.id, mac.id).await;
        scene.rows(h, &mac).await;
        // Another node holds a netmap with their devices.
        scene.admin.sync(bob.id, None).await.unwrap();
        scene
    }

    /// Rules, requests, invitations and webhooks that name the person.
    async fn records(&self, root: DeviceId, bob: DeviceId, mac: DeviceId) {
        self.submit(root, Change::WebhookCreate(hook("audit")), "")
            .await;
        let mut rule = RuleSpec {
            name: "Xiomara to her Mac".to_owned(),
            description: "asked by \"Zulema\"".to_owned(),
            ..allow(bob, mac)
        };
        self.submit(root, Change::RuleCreate(rule.clone()), "XIOMARA asked")
            .await;
        let AdminReply::Rules { rules, .. } = self
            .call(
                root,
                AdminCall::Rules {
                    filter: acequia_core::control::admin::RuleFilter::All,
                    query: String::new(),
                    cursor: 0,
                },
            )
            .await
        else {
            panic!("not the rules");
        };
        let acequia_core::control::admin::RuleView::Visual { id, .. } = &rules[0].rule else {
            panic!("not a visual rule");
        };
        self.submit(root, Change::RuleDelete { id: *id }, "for Xiomara")
            .await;
        // A request of someone else, waiting.
        rule.enabled = false;
        self.submit(root, Change::RuleCreate(rule), "").await;
        // One that names nobody and shows bob every device.
        let mut everyone = RuleSpec {
            name: "network admins".to_owned(),
            ..allow(bob, root)
        };
        everyone.reaches.any_of = vec![Target::Org(self.admin.org_id())];
        self.admin
            .apply_as_operator(Change::RuleCreate(everyone))
            .await
            .unwrap();
        self.call(
            root,
            AdminCall::InviteCreate {
                target: InviteTargetSpec::User(self.person),
                max_uses: Some(1),
                ttl_secs: 3_600,
                groups: Vec::new(),
                approval: false,
            },
        )
        .await;
    }

    /// Rows other parts of the coordinator write, straight into both
    /// databases.
    async fn rows(&self, h: &Harness, mac: &acequia_coordinator::model::Device) {
        let (url, analytics) = (url(h), analytics_url(h));
        let org = self.admin.org_id();
        let org = org.as_bytes();
        let person = *self.person.local().as_bytes();
        let device = *mac.id.local().as_bytes();
        let hex = mac.id.local().to_string();
        let token: &[u8] = &[7; 16];
        run(
            &url,
            "UPDATE users SET provider = $3, subject = $4, contact_email = $5 \
             WHERE org = $1 AND id = $2",
            &[org, &person],
            &["google", "sub-qwx-4242", "xio@corp.example"],
        )
        .await;
        run(
            &url,
            "INSERT INTO api_tokens (org, id, created_by, name, role, scopes, ip_allow, \
             lifetime_days, created_at, claim_deadline, last_used_from) \
             VALUES ($1, $2, $3, $4, 'auditor', '', '', 0, 0, 0, $5)",
            &[org, token, &person],
            &["tlacuache", "192.0.2.77"],
        )
        .await;
        run(
            &url,
            "INSERT INTO api_token_activity (org, token, at, method, route, status, client, \
             request_id) VALUES ($1, $2, 0, 'GET', '/', 200, $3, 'r')",
            &[org, token],
            &["192.0.2.77"],
        )
        .await;
        run(
            &url,
            "INSERT INTO logins (org, id, device_key, provider, subject, display, nonce, \
             verifier, redirect, app_state, app_challenge, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, '', '', '', '', '', 0, 0)",
            &[org, &[1; 32], &[2; 32]],
            &["google", "sub-qwx-4242", "Xiomara"],
        )
        .await;
        run(
            &url,
            "UPDATE webhook_deliveries SET excerpt = $2 WHERE org = $1",
            &[org],
            &["thanks, xio@corp.example"],
        )
        .await;
        for sql in [
            "INSERT INTO analytics_cursor (org, device, last_hour) VALUES ($1, $2, 1)",
            "INSERT INTO analytics_activity (org, device, last_day) VALUES ($1, $2, 1)",
        ] {
            run(&analytics, sql, &[org, &device], &[]).await;
        }
        if h.postgres.is_some() {
            for table in ["analytics_metric_sensitive_daily", "analytics_owners_daily"] {
                let sql = format!("CREATE TABLE {table}_rest PARTITION OF {table} DEFAULT");
                run(&analytics, &sql, &[], &[]).await;
            }
        }
        let zeros = "0, 0, 0, 0, 0, 0, 0, 0";
        let values = "v0, v1, v2, v3, v4, v5, devices, peak";
        run(
            &analytics,
            &format!(
                "INSERT INTO analytics_metric_sensitive_daily (org, group_id, day, dataset, k1, \
                 k2, {values}) VALUES ($1, $2, 1, 'exit_use_device', '', '', {zeros})"
            ),
            &[org, &device],
            &[],
        )
        .await;
        let group: &[u8] = &[0; 16];
        run(
            &analytics,
            "INSERT INTO analytics_owners_daily (org, group_id, day, dimension, key, bucket) \
             VALUES ($1, $2, 1, 'metric', $3, 5)",
            &[org, group],
            &[&format!("1:{hex}")],
        )
        .await;
        run(
            &analytics,
            "INSERT INTO analytics_schedule_windows (org, rule, opened_at, devices) \
             VALUES ($1, $2, 1, 1)",
            &[org],
            &[&format!("exit:{hex}")],
        )
        .await;
        run(
            &analytics,
            "INSERT INTO analytics_reads (org, actor, subject, at, count) \
             VALUES ($1, $2, 'x', 1, 1)",
            &[org],
            &[&format!("user:{}", self.person.local())],
        )
        .await;
    }
}

fn hook(name: &str) -> WebhookSpec {
    WebhookSpec {
        name: name.to_owned(),
        url: format!("https://hooks.example/{name}"),
        events: EventSelection::All,
        content: WebhookContent::Full,
        enabled: true,
    }
}

pub(crate) async fn an_erased_person_is_named_nowhere(h: Harness) {
    let scene = Box::pin(Scene::new(&h)).await;
    // The scene is worth erasing: the names are all over.
    let before = holding(&url(&h), &CALLED).await;
    for place in [
        "users.name",
        "users.subject",
        "users.contact_email",
        "devices.name",
        "admin_audit.subject",
        "policies.source",
        "policies.summary",
        "policies.note",
        "policies.change",
        "webhook_events.data",
        "webhook_deliveries.excerpt",
        "netmap_state.sent",
        "logins.display",
        "api_tokens.name",
    ] {
        assert!(before.contains(place), "{place} not in {before:?}");
    }

    // A rule in use names them: the erasure stops there.
    let options = ErasureOptions::default();
    let plan = scene
        .admin
        .plan_erasure(scene.person, &options)
        .await
        .unwrap();
    assert_ne!(plan.in_use, []);
    assert_eq!(plan.tokens, ["tlacuache"]);
    let refused = scene.admin.erase_user(scene.person, &options).await;
    assert!(matches!(refused, Err(Error::InUse { .. })), "{refused:?}");
    assert_eq!(holding(&url(&h), &CALLED).await, before);

    // The rule is deleted, as the message asks.
    delete_rules_naming(&scene, "Xiomara").await;
    let audit = h.admin.audit_log(1_000).await.unwrap();
    let versions = h.admin.policy().await.unwrap().unwrap().version;
    let erased = scene
        .admin
        .erase_user(scene.person, &options)
        .await
        .unwrap();
    assert_eq!(erased.devices, 2);
    assert_eq!(erased.analytics, 6);

    let left = holding(&url(&h), &CALLED).await;
    assert_eq!(left, BTreeSet::new());
    let addresses = holding(&url(&h), &["192.0.2.77"]).await;
    assert_eq!(addresses, BTreeSet::new());
    let mac = scene.devices[0].local();
    let in_analytics = holding(&analytics_url(&h), &CALLED).await;
    assert_eq!(in_analytics, BTreeSet::new());
    // The directory shares the database with analytics on Postgres, and
    // its records keep the ids.
    let ids = holding(&analytics_url(&h), &[&mac.to_string()]).await;
    assert!(
        ids.iter().all(|place| !place.starts_with("analytics_")),
        "{ids:?}"
    );

    records_still_tell_what_happened(&h, &scene, &plan.pseudonym, &audit).await;
    assert_eq!(h.admin.policy().await.unwrap().unwrap().version, versions);
    // Others go on: their next netmap is whole and without the device.
    let bob = h.admin.device("bob-laptop").await.unwrap();
    let netmap = h.admin.netmap(bob.id).await.unwrap();
    assert!(!netmap.peers.contains_key(&scene.devices[0]));
    assert!(matches!(
        h.admin.sync(scene.devices[0], None).await,
        Err(Error::UnknownDevice(_))
    ));
}

/// What happened is still told, by a pseudonym that is always the same.
async fn records_still_tell_what_happened(
    h: &Harness,
    scene: &Scene,
    pseudonym: &str,
    audit: &[(Timestamp, UserId, String, String)],
) {
    let now = h.admin.audit_log(1_000).await.unwrap();
    assert_eq!(now.len(), audit.len() + 1);
    // Who did what is as it was; entries of one second have no order.
    let who_did_what = |log: &[(_, UserId, String, String)]| {
        let mut all: Vec<_> = log
            .iter()
            .filter(|(_, _, action, _)| action != "user.erase")
            .map(|(_, actor, action, _)| (*actor, action.clone()))
            .collect();
        all.sort();
        all
    };
    assert_eq!(who_did_what(&now), who_did_what(audit));
    assert!(now.iter().any(|(_, actor, action, subject)| {
        *actor == h.admin.operator()
            && action == "user.erase"
            && *subject == scene.person.to_string()
    }));
    assert!(now.iter().any(|(_, _, action, subject)| {
        action == "user.rename" && *subject == format!("{} {pseudonym}", scene.person)
    }));
    assert!(
        now.iter()
            .any(|(_, _, action, subject)| action == "user.create" && subject == pseudonym)
    );
    let AdminReply::History(history) = h
        .admin
        .operator_view(AdminCall::History {
            before: None,
            rule: None,
            author: None,
        })
        .await
        .unwrap()
    else {
        panic!("not the history");
    };
    assert!(
        history
            .iter()
            .any(|version| version.note == format!("{pseudonym} asked"))
    );
    // Every text kept is still a policy.
    for version in history {
        let AdminReply::Version { source, .. } = h
            .admin
            .operator_view(AdminCall::Version {
                version: version.version,
            })
            .await
            .unwrap()
        else {
            panic!("not a version");
        };
        Policy::parse(&source).unwrap();
    }
}

async fn delete_rules_naming(scene: &Scene, name: &str) {
    let AdminReply::Rules { rules, .. } = scene
        .call(
            scene.root,
            AdminCall::Rules {
                filter: acequia_core::control::admin::RuleFilter::All,
                query: name.to_owned(),
                cursor: 0,
            },
        )
        .await
    else {
        panic!("not the rules");
    };
    for rule in rules {
        let acequia_core::control::admin::RuleView::Visual { id, .. } = rule.rule else {
            panic!("not a visual rule");
        };
        // As the operator: a person's changes are budgeted by the minute.
        scene
            .admin
            .apply_as_operator(Change::RuleDelete { id })
            .await
            .unwrap();
    }
}

pub(crate) async fn others_with_the_name_inside_theirs_keep_it(h: Harness) {
    let root = holder(&h, "root-laptop", "root", Role::Owner).await;
    let ana = member(&h, "ana-laptop", "Ana").await;
    member(&h, "luz-laptop", "Ana Luz").await;
    for name in ["Ana", "Ana Luz"] {
        h.admin
            .admin(
                root.id,
                AdminCall::DnsProfileCreate {
                    profile: acequia_core::control::admin::DnsProfileSpec {
                        name: format!("for {name} Banana"),
                        block_doh: false,
                        lists: Vec::new(),
                    },
                },
                &|_| false,
            )
            .await
            .result
            .unwrap();
    }
    let keep = ErasureOptions {
        keep_mentions: true,
        also: Vec::new(),
    };
    let plan = h.admin.plan_erasure(ana.owner, &keep).await.unwrap();
    let in_use: Vec<String> = plan.in_use.iter().map(ToString::to_string).collect();
    assert_eq!(in_use.len(), 2, "{in_use:?}");
    h.admin.erase_user(ana.owner, &keep).await.unwrap();
    let subjects: Vec<String> = h
        .admin
        .audit_log(100)
        .await
        .unwrap()
        .into_iter()
        .filter(|(_, _, action, _)| action == "dns.profile.create")
        .map(|(_, _, _, subject)| subject)
        .collect();
    // What stays in use under its name is called the same in the records.
    assert!(subjects.contains(&"for Ana Luz Banana".to_owned()));
    assert!(subjects.contains(&"for Ana Banana".to_owned()));
    assert!(h.admin.user("Ana Luz").await.is_ok());
}

pub(crate) async fn the_only_owner_is_not_erased(h: Harness) {
    let root = holder(&h, "root-laptop", "root", Role::Owner).await;
    let before = holding(&url(&h), &["root"]).await;
    let options = ErasureOptions::default();
    assert!(matches!(
        h.admin.plan_erasure(root.owner, &options).await,
        Err(Error::LastOwner)
    ));
    assert!(matches!(
        h.admin.erase_user(root.owner, &options).await,
        Err(Error::LastOwner)
    ));
    let refused = command(&h, &["user", "erase", "root", "--yes"]).await;
    assert!(!refused.status.success());
    assert_eq!(holding(&url(&h), &["root"]).await, before);

    // With another owner, they can go.
    holder(&h, "eva-laptop", "eva", Role::Owner).await;
    h.admin.erase_user(root.owner, &options).await.unwrap();
    assert!(h.admin.user("root").await.is_err());
}

pub(crate) async fn erasing_from_the_command_line_asks_first(h: Harness) {
    holder(&h, "root-laptop", "root", Role::Owner).await;
    member(&h, "quetzalbook", "Xiomara").await;
    let before = holding(&url(&h), &CALLED).await;
    let asked = command(&h, &["user", "erase", "Xiomara"]).await;
    assert!(!asked.status.success());
    assert!(stdout(&asked).contains("quetzalbook"));
    assert!(stderr(&asked).contains("nothing was changed"));
    assert_eq!(holding(&url(&h), &CALLED).await, before);

    let done = command(&h, &["user", "erase", "Xiomara", "--yes"]).await;
    assert!(done.status.success(), "{}", stderr(&done));
    assert_eq!(holding(&url(&h), &CALLED).await, BTreeSet::new());
    // The file itself no longer has the pages they were in.
    if h.postgres.is_none() {
        let file = std::fs::read(h.dir.path().join("coordinator.db")).unwrap();
        let text = String::from_utf8_lossy(&file).to_lowercase();
        assert!(!text.contains("xiomara") && !text.contains("quetzalbook"));
    }
}

pub(crate) async fn late_analytics_of_removed_devices_go(h: Harness) {
    let scene = Box::pin(Scene::new(&h)).await;
    delete_rules_naming(&scene, "Xiomara").await;
    scene
        .admin
        .erase_user(scene.person, &ErasureOptions::default())
        .await
        .unwrap();
    let org = scene.admin.org_id();
    let bob = h.admin.device("bob-laptop").await.unwrap().id;
    // A replica flushes what it held in memory; another device reports.
    for device in [scene.devices[0], bob] {
        run(
            &analytics_url(&h),
            "INSERT INTO analytics_cursor (org, device, last_hour) VALUES ($1, $2, 1)",
            &[org.as_bytes(), device.local().as_bytes()],
            &[],
        )
        .await;
    }
    assert_eq!(scene.admin.maintain_analytics().await.unwrap().orphaned, 1);
    assert_eq!(scene.admin.maintain_analytics().await.unwrap().orphaned, 0);
}
