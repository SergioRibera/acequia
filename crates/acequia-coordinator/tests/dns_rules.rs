//! DNS rules: who edits them, which ones each device gets, how they end,
//! how groups' filters are rules too, and why a name is blocked. Every test
//! runs on `SQLite` and on Postgres when `ACEQUIA_TEST_POSTGRES` names a
//! server (`just test-postgres`).

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

use std::collections::BTreeSet;

use acequia_coordinator::RefreshScope;
use acequia_coordinator::model::{Device, GroupName, UserName};
use acequia_core::control::DnsLevel;
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, Change, DnsExplanation, DnsFilterLockSpec,
    DnsFilterLockView, DnsGroupFilter, DnsListSource, DnsListSpec, DnsOutcome, DnsRuleRole,
    DnsRuleSpec, DnsRuleView, Effect, Field, Role, ScheduleSpec, Selector, Submitted, Target,
};
use acequia_core::{BlocklistFormat, DnsListId, DnsRuleId, GroupId, UserId};
use acequia_dns::{Destinations, FetchConfig, Fetcher};
use support::{Db, Harness, ListServer};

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
    the_closest_rule_wins_and_its_end_turns_it_off,
    exceptions_and_hours_reach_the_device,
    a_groups_filter_is_its_own_rule,
    only_network_admins_edit_and_edits_are_checked,
    what_rules_name_is_not_deleted_under_them,
    a_blocked_name_is_explained,
    undo_sees_every_change_of_a_groups_rule,
    a_rule_tells_only_when_an_admin_says_so,
    the_filter_lock_reaches_whom_owners_choose,
    the_filter_lock_survives_whom_it_names,
);

async fn person(h: &Harness, name: &str, device: &str, group: Option<GroupId>) -> Device {
    let user = h
        .admin
        .create_user(UserName::try_from(name).unwrap(), false, None)
        .await
        .unwrap();
    if let Some(group) = group {
        h.admin.add_user_to_group(user.id, group).await.unwrap();
    }
    h.device(device, name).await
}

async fn group(h: &Harness, name: &str) -> GroupId {
    h.admin
        .create_group(GroupName::try_from(name).unwrap(), BTreeSet::new())
        .await
        .unwrap()
        .id
}

async fn grant(h: &Harness, user: UserId, role: Role) {
    h.admin
        .apply_as_operator(Change::RoleSet {
            user,
            role,
            member: true,
        })
        .await
        .unwrap();
}

async fn admin(h: &Harness) -> Device {
    let device = person(h, "nora", "nora-laptop", None).await;
    grant(h, device.owner, Role::NetworkAdmin).await;
    device
}

async fn call(h: &Harness, device: &Device, call: AdminCall) -> Result<AdminReply, AdminError> {
    h.admin.admin(device.id, call, &|_| false).await.result
}

/// The newest version: what an editor just opened shows.
async fn version(h: &Harness) -> u64 {
    h.admin
        .policy()
        .await
        .unwrap()
        .map_or(0, |policy| policy.version)
}

async fn submit(h: &Harness, device: &Device, change: Change) -> Result<u64, AdminError> {
    let submitted = call(
        h,
        device,
        AdminCall::Submit {
            change,
            note: String::new(),
            base_version: version(h).await,
        },
    )
    .await?;
    match submitted {
        AdminReply::Submitted(Submitted::Applied { version }) => Ok(version),
        other => panic!("not applied: {other:?}"),
    }
}

async fn refresh(h: &Harness, scope: RefreshScope) {
    let fetcher = Fetcher::new(FetchConfig {
        destinations: Destinations::Any,
        ..FetchConfig::new(h.dir.path().join("cache"))
    })
    .unwrap();
    h.admin.refresh_blocklists(&fetcher, scope).await.unwrap();
}

async fn rules(h: &Harness, device: &Device) -> Vec<DnsRuleView> {
    match call(h, device, AdminCall::DnsRules).await.unwrap() {
        AdminReply::DnsRules(rules) => rules,
        other => panic!("not rules: {other:?}"),
    }
}

async fn rule(h: &Harness, device: &Device, name: &str) -> DnsRuleView {
    rules(h, device)
        .await
        .into_iter()
        .find(|view| view.rule.name == name)
        .unwrap()
}

/// A list with `names`, downloaded.
async fn list(h: &Harness, admin: &Device, name: &str, names: &str) -> DnsListId {
    let server = ListServer::start(names.as_bytes()).await;
    submit(
        h,
        admin,
        Change::DnsListCreate(DnsListSpec {
            name: name.to_owned(),
            reason: String::new(),
            source: DnsListSource::Url(server.url.clone()),
            format: BlocklistFormat::Domains,
            notify: false,
            requests: true,
        }),
    )
    .await
    .unwrap();
    refresh(h, RefreshScope::Url(server.url.clone())).await;
    let AdminReply::DnsLists(lists) = call(h, admin, AdminCall::DnsLists).await.unwrap() else {
        panic!("not lists");
    };
    lists
        .into_iter()
        .find(|view| view.list.name == name)
        .unwrap()
        .id
}

fn spec(name: &str, effect: Effect, who: Target) -> DnsRuleSpec {
    DnsRuleSpec {
        name: name.to_owned(),
        effect,
        enabled: true,
        who: Selector {
            any_of: vec![who],
            except: Vec::new(),
        },
        lists: Vec::new(),
        names: Vec::new(),
        block_doh: false,
        schedule: None,
        until: None,
    }
}

async fn explain(h: &Harness, admin: &Device, who: Target, name: &str) -> DnsExplanation {
    let asked = AdminCall::DnsExplain {
        who,
        name: name.to_owned(),
    };
    match call(h, admin, asked).await.unwrap() {
        AdminReply::DnsExplanation(explanation) => *explanation,
        other => panic!("not an explanation: {other:?}"),
    }
}

async fn the_closest_rule_wins_and_its_end_turns_it_off(h: Harness) {
    let staff = group(&h, "staff").await;
    let nora = admin(&h).await;
    let lucia = person(&h, "lucia", "lucia-laptop", Some(staff)).await;
    let social = list(&h, &nora, "Social", "social.example\nvideo.example\n").await;
    let mut block = spec("No social", Effect::Block, Target::Group(staff));
    block.lists = vec![social];
    submit(&h, &nora, Change::DnsRuleCreate(block))
        .await
        .unwrap();

    let now = acequia_coordinator::model::Clock::now(&h.clock).0;
    let mut allow = spec("Lucia's campaign", Effect::Allow, Target::User(lucia.owner));
    allow.names = vec![" Social.Example. ".to_owned()];
    allow.until = Some(now + 3_600);
    submit(&h, &nora, Change::DnsRuleCreate(allow))
        .await
        .unwrap();

    let told = h.admin.dns_rules_of(lucia.id).await.unwrap();
    assert_eq!(told.now, now);
    assert_eq!((told.lists.len(), told.rules.len()), (1, 2));
    let own = told.rules.iter().find(|rule| rule.allows).unwrap();
    assert_eq!(own.level, DnsLevel::Person);
    assert_eq!(own.names, ["social.example"]);
    assert_eq!(own.until, Some(now + 3_600));
    assert_eq!(h.admin.dns_rules_of(nora.id).await.unwrap().rules, []);

    // An older node hears of the list and of nothing that ends.
    let netmap = h.admin.netmap(lucia.id).await.unwrap();
    assert_eq!(netmap.dns.blocklists.len(), 1);
    assert!(netmap.dns.allowed.is_empty());

    let view = rule(&h, &nora, "Lucia's campaign").await;
    assert_eq!((view.people, view.devices), (1, 1));
    assert_eq!(view.created_by, Some(nora.owner));
    assert!(view.active && !view.expired && !view.broken);
    assert_eq!(view.changes_at, Some(now + 3_600));
    let version_before = version(&h).await;
    assert_eq!(h.admin.end_dns_rules().await.unwrap(), 0);

    h.clock.advance(3_600);
    assert_eq!(h.admin.end_dns_rules().await.unwrap(), 1);
    assert_eq!(h.admin.end_dns_rules().await.unwrap(), 0);
    let view = rule(&h, &nora, "Lucia's campaign").await;
    assert!(view.expired && !view.active && !view.rule.enabled);
    // Ending changes what the device applies, and is nobody's version.
    assert_eq!(h.admin.dns_rules_of(lucia.id).await.unwrap().rules.len(), 1);
    assert_eq!(version(&h).await, version_before);

    // It is on again only with a later end.
    let refused = submit(
        &h,
        &nora,
        Change::DnsRuleEnable {
            id: view.id,
            enabled: true,
        },
    )
    .await;
    let Err(AdminError::Invalid(problems)) = refused else {
        panic!("not refused: {refused:?}");
    };
    assert_eq!(problems[0].field, Field::Until);
    let mut again = view.rule.clone();
    again.enabled = true;
    again.until = None;
    let change = Change::DnsRuleUpdate {
        id: view.id,
        rule: again,
    };
    submit(&h, &nora, change).await.unwrap();
    let view = rule(&h, &nora, "Lucia's campaign").await;
    assert!(view.active && !view.expired);
    let netmap = h.admin.netmap(lucia.id).await.unwrap();
    assert!(netmap.dns.allowed.contains("social.example"));
}

async fn exceptions_and_hours_reach_the_device(h: Harness) {
    let staff = group(&h, "staff").await;
    let marketing = group(&h, "marketing").await;
    let nora = admin(&h).await;
    let lucia = person(&h, "lucia", "lucia-laptop", Some(staff)).await;
    let marta = person(&h, "marta", "marta-laptop", Some(staff)).await;
    h.admin
        .add_user_to_group(marta.owner, marketing)
        .await
        .unwrap();
    let hours = ScheduleSpec {
        days: 0b001_1111,
        from: 9 * 60,
        to: 18 * 60,
        zone: "America/Argentina/Buenos_Aires".to_owned(),
    };
    let mut block = spec("Working hours", Effect::Block, Target::Group(staff));
    block.who.except = vec![Target::Group(marketing)];
    block.names = vec!["video.example".to_owned()];
    block.schedule = Some(hours.clone());
    submit(&h, &nora, Change::DnsRuleCreate(block))
        .await
        .unwrap();

    let told = h.admin.dns_rules_of(lucia.id).await.unwrap();
    assert_eq!(told.rules.len(), 1);
    assert_eq!(told.rules[0].schedule, Some(hours));
    assert_eq!(told.rules[0].label, "Working hours");
    assert_eq!(h.admin.dns_rules_of(marta.id).await.unwrap().rules, []);

    // Whoever leaves the excepted group gets the rule.
    h.admin
        .remove_user_from_group(marta.owner, marketing)
        .await
        .unwrap();
    assert_eq!(h.admin.dns_rules_of(marta.id).await.unwrap().rules.len(), 1);
    let view = rule(&h, &nora, "Working hours").await;
    assert_eq!((view.people, view.devices), (2, 2));
    assert!(view.changes_at.is_some());
}

async fn a_groups_filter_is_its_own_rule(h: Harness) {
    let kids = group(&h, "kids").await;
    let nora = admin(&h).await;
    let tablet = person(&h, "tim", "tablet", Some(kids)).await;
    let social = list(&h, &nora, "Social", "social.example\n").await;
    submit(
        &h,
        &nora,
        Change::DnsGroupLists {
            group: kids,
            filter: DnsGroupFilter {
                lists: vec![social],
                block_doh: true,
            },
        },
    )
    .await
    .unwrap();
    submit(
        &h,
        &nora,
        Change::DnsAllowedDomains {
            group: kids,
            domains: vec!["school.example".to_owned()],
        },
    )
    .await
    .unwrap();
    let own = rules(&h, &nora).await;
    assert_eq!(own.len(), 2);
    assert!(own.iter().all(|view| view.rule.name == "kids"));
    assert_eq!(
        h.admin.dns_rules_of(tablet.id).await.unwrap().rules.len(),
        2
    );

    // A rule edited into more than a group's filter is no longer it.
    let block = own
        .iter()
        .find(|view| view.rule.effect == Effect::Block)
        .unwrap();
    let mut edited = block.rule.clone();
    edited.names = vec!["game.example".to_owned()];
    let change = Change::DnsRuleUpdate {
        id: block.id,
        rule: edited,
    };
    submit(&h, &nora, change).await.unwrap();
    let AdminReply::DnsGroupFilter(filter) =
        call(&h, &nora, AdminCall::DnsGroupFilter { group: kids })
            .await
            .unwrap()
    else {
        panic!("not a filter");
    };
    assert_eq!(filter.filter.lists, []);
    assert_eq!(filter.allowed_domains, ["school.example"]);

    // Its own rules go with the group; the other keeps naming nobody.
    h.admin.delete_group(kids).await.unwrap();
    let left = rules(&h, &nora).await;
    assert_eq!(left.len(), 1);
    assert!(left[0].broken);
    assert_eq!(left[0].devices, 0);
    assert_eq!(h.admin.dns_rules_of(tablet.id).await.unwrap().rules, []);
}

async fn only_network_admins_edit_and_edits_are_checked(h: Harness) {
    let staff = group(&h, "staff").await;
    let nora = admin(&h).await;
    let pat = person(&h, "pat", "pat-laptop", None).await;
    grant(&h, pat.owner, Role::PeopleAdmin).await;
    let tim = person(&h, "tim", "tim-laptop", Some(staff)).await;
    let mut good = spec("Video", Effect::Block, Target::Group(staff));
    good.names = vec!["video.example".to_owned()];
    for other in [&pat, &tim] {
        assert_eq!(
            submit(&h, other, Change::DnsRuleCreate(good.clone())).await,
            Err(AdminError::Forbidden)
        );
    }
    assert_eq!(
        call(&h, &tim, AdminCall::DnsRules).await,
        Err(AdminError::Forbidden)
    );

    let field = |spec: DnsRuleSpec| {
        let (h, nora) = (&h, &nora);
        async move {
            match submit(h, nora, Change::DnsRuleCreate(spec)).await {
                Err(AdminError::Invalid(problems)) => problems[0].field,
                other => panic!("not refused: {other:?}"),
            }
        }
    };
    let with = |edit: fn(&mut DnsRuleSpec)| {
        let mut spec = good.clone();
        edit(&mut spec);
        spec
    };
    assert_eq!(
        field(with(|rule| " ".clone_into(&mut rule.name))).await,
        Field::Name
    );
    assert_eq!(
        field(with(|rule| rule.who.any_of.clear())).await,
        Field::Who
    );
    assert_eq!(
        field(with(|rule| rule.who.any_of = vec![Target::OwnDevices])).await,
        Field::Who
    );
    assert_eq!(field(with(|rule| rule.names.clear())).await, Field::Domains);
    assert_eq!(
        field(with(|rule| rule.names = vec!["not a name".to_owned()])).await,
        Field::Domains
    );
    assert_eq!(field(with(|rule| rule.until = Some(1))).await, Field::Until);
    let no_days = |rule: &mut DnsRuleSpec| {
        rule.schedule = Some(ScheduleSpec {
            days: 0,
            from: 0,
            to: 60,
            zone: "Europe/Madrid".to_owned(),
        });
    };
    assert_eq!(field(with(no_days)).await, Field::Schedule);
    // Allowing never opens public encrypted DNS: it is not even stored.
    let mut allow = good.clone();
    allow.effect = Effect::Allow;
    allow.block_doh = true;
    submit(&h, &nora, Change::DnsRuleCreate(allow))
        .await
        .unwrap();
    let stored = rules(&h, &nora).await.remove(0);
    assert!(!stored.rule.block_doh);
    let same = Change::DnsRuleUpdate {
        id: stored.id,
        rule: stored.rule,
    };
    assert_eq!(submit(&h, &nora, same).await, Err(AdminError::NoChange));
    let unknown = DnsRuleId::random(h.admin.org_id()).unwrap();
    assert_eq!(
        submit(&h, &nora, Change::DnsRuleDelete { id: unknown }).await,
        Err(AdminError::NotFound)
    );
}

async fn what_rules_name_is_not_deleted_under_them(h: Harness) {
    let staff = group(&h, "staff").await;
    let nora = admin(&h).await;
    grant(&h, nora.owner, Role::PeopleAdmin).await;
    let social = list(&h, &nora, "Social", "social.example\n").await;
    let mut allow = spec("Staff may", Effect::Allow, Target::Group(staff));
    allow.lists = vec![social];
    submit(&h, &nora, Change::DnsRuleCreate(allow))
        .await
        .unwrap();
    assert!(matches!(
        submit(&h, &nora, Change::DnsListDelete { id: social }).await,
        Err(AdminError::Invalid(_))
    ));
    let refused = call(&h, &nora, AdminCall::GroupDelete { group: staff }).await;
    assert_eq!(
        refused,
        Err(AdminError::NamedByRules {
            rules: vec!["Staff may".to_owned()]
        })
    );
    let view = rules(&h, &nora).await.remove(0);
    let deleted = submit(&h, &nora, Change::DnsRuleDelete { id: view.id })
        .await
        .unwrap();
    assert_eq!(rules(&h, &nora).await, []);
    submit(&h, &nora, Change::Undo { version: deleted })
        .await
        .unwrap();
    let back = rules(&h, &nora).await.remove(0);
    assert_eq!((back.id, back.rule), (view.id, view.rule));
}

async fn a_blocked_name_is_explained(h: Harness) {
    let staff = group(&h, "staff").await;
    let nora = admin(&h).await;
    let lucia = person(&h, "lucia", "lucia-laptop", Some(staff)).await;
    let social = list(&h, &nora, "Social", "social.example\n").await;
    let mut block = spec("No social", Effect::Block, Target::Group(staff));
    block.lists = vec![social];
    submit(&h, &nora, Change::DnsRuleCreate(block))
        .await
        .unwrap();
    let mut allow = spec("Campaign", Effect::Allow, Target::User(lucia.owner));
    allow.names = vec!["social.example".to_owned()];
    let until = acequia_coordinator::model::Clock::now(&h.clock).0 + 600;
    allow.until = Some(until);
    submit(&h, &nora, Change::DnsRuleCreate(allow))
        .await
        .unwrap();
    let mut other = spec("Nora's own", Effect::Block, Target::User(nora.owner));
    other.names = vec!["social.example".to_owned()];
    submit(&h, &nora, Change::DnsRuleCreate(other))
        .await
        .unwrap();
    let ids = |name: &'static str| {
        let (h, nora) = (&h, &nora);
        async move { rule(h, nora, name).await.id }
    };
    let (block, allow, other) = (
        ids("No social").await,
        ids("Campaign").await,
        ids("Nora's own").await,
    );

    for who in [Target::User(lucia.owner), Target::Device(lucia.id)] {
        let told = explain(&h, &nora, who, "WWW.social.example").await;
        assert_eq!(told.name, "www.social.example");
        assert_eq!(told.outcome, DnsOutcome::Allowed);
        assert_eq!(told.until, Some(until));
        let roles: Vec<_> = told
            .rules
            .iter()
            .map(|one| (one.id, one.role, one.list))
            .collect();
        assert_eq!(
            roles,
            [
                (allow, DnsRuleRole::Wins, None),
                (block, DnsRuleRole::Beaten, Some(social)),
                (other, DnsRuleRole::NotForThem, None),
            ]
        );
        assert_eq!(told.unread, []);
    }
    h.clock.advance(600);
    h.admin.end_dns_rules().await.unwrap();
    let told = explain(&h, &nora, Target::Device(lucia.id), "social.example").await;
    assert_eq!((told.outcome, told.until), (DnsOutcome::Blocked, None));
    let told = explain(&h, &nora, Target::Device(lucia.id), "open.example").await;
    assert_eq!((told.outcome, told.rules), (DnsOutcome::Open, vec![]));
    let asked = AdminCall::DnsExplain {
        who: Target::Group(staff),
        name: "social.example".to_owned(),
    };
    assert_eq!(call(&h, &nora, asked).await, Err(AdminError::NotFound));
}

async fn undo_sees_every_change_of_a_groups_rule(h: Harness) {
    let kids = group(&h, "kids").await;
    let nora = admin(&h).await;
    let social = list(&h, &nora, "Social", "social.example\n").await;
    let filter = |block_doh| Change::DnsGroupLists {
        group: kids,
        filter: DnsGroupFilter {
            lists: vec![social],
            block_doh,
        },
    };
    let first = submit(&h, &nora, filter(false)).await.unwrap();
    // The same rule, edited as a rule: undoing the first would undo it too.
    let view = rules(&h, &nora).await.remove(0);
    let mut timed = view.rule.clone();
    timed.until = Some(acequia_coordinator::model::Clock::now(&h.clock).0 + 600);
    let second = Change::DnsRuleUpdate {
        id: view.id,
        rule: timed.clone(),
    };
    let second = submit(&h, &nora, second).await.unwrap();
    assert_eq!(
        submit(&h, &nora, Change::Undo { version: first }).await,
        Err(AdminError::Stale { changed_in: second })
    );
    // No longer the group's, it is still the rule the second one edited.
    "Until later".clone_into(&mut timed.name);
    let third = Change::DnsRuleUpdate {
        id: view.id,
        rule: timed,
    };
    let third = submit(&h, &nora, third).await.unwrap();
    assert_eq!(
        submit(&h, &nora, Change::Undo { version: second }).await,
        Err(AdminError::Stale { changed_in: third })
    );
}

async fn a_rule_tells_only_when_an_admin_says_so(h: Harness) {
    let nora = admin(&h).await;
    let mut block = spec("Games", Effect::Block, Target::Org(nora.id.org()));
    block.names = vec!["games.example".to_owned()];
    submit(&h, &nora, Change::DnsRuleCreate(block.clone()))
        .await
        .unwrap();
    let telling = async || {
        let AdminReply::DnsRulesTelling(ids) =
            call(&h, &nora, AdminCall::DnsRulesTelling).await.unwrap()
        else {
            panic!("not the rules that tell");
        };
        let (told, rules) = h.admin.told_dns_rules_of(nora.id).await.unwrap();
        assert_eq!(rules.rules.len(), 1);
        assert_eq!(told.rules.len(), ids.len());
        ids
    };
    assert_eq!(telling().await, []);

    let id = rule(&h, &nora, "Games").await.id;
    let save = |rule: &DnsRuleSpec, tell| Change::DnsRuleSave {
        id: Some(id),
        rule: rule.clone(),
        tell,
    };
    let told = submit(&h, &nora, save(&block, true)).await.unwrap();
    assert_eq!(telling().await, [id]);
    assert_eq!(
        submit(&h, &nora, save(&block, true)).await,
        Err(AdminError::NoChange)
    );

    // An app that knows nothing of it edits the rule and leaves it as it is.
    block.names.push("play.example".to_owned());
    let edit = Change::DnsRuleUpdate {
        id,
        rule: block.clone(),
    };
    let edited = submit(&h, &nora, edit).await.unwrap();
    assert_eq!(telling().await, [id]);
    // Nor does it get a change it could not read.
    for version in [told, edited] {
        let AdminReply::Version { version: shown, .. } =
            call(&h, &nora, AdminCall::Version { version })
                .await
                .unwrap()
        else {
            panic!("not a version");
        };
        assert!(
            matches!(shown.change, Some(Change::DnsRuleUpdate { .. })),
            "{:?}",
            shown.change
        );
    }

    submit(&h, &nora, Change::Undo { version: edited })
        .await
        .unwrap();
    assert_eq!(telling().await, [id]);
    block.names.pop();
    submit(&h, &nora, save(&block, false)).await.unwrap();
    assert_eq!(telling().await, []);

    // A deleted rule comes back telling, if it did.
    submit(&h, &nora, save(&block, true)).await.unwrap();
    let gone = submit(&h, &nora, Change::DnsRuleDelete { id })
        .await
        .unwrap();
    submit(&h, &nora, Change::Undo { version: gone })
        .await
        .unwrap();
    assert_eq!(telling().await, [id]);

    // What lets names through has nothing to tell.
    block.effect = Effect::Allow;
    submit(&h, &nora, save(&block, true)).await.unwrap();
    assert_eq!(telling().await, []);
}

async fn filter_lock(h: &Harness, device: &Device) -> DnsFilterLockView {
    match call(h, device, AdminCall::DnsFilterLock).await.unwrap() {
        AdminReply::DnsFilterLock(view) => *view,
        other => panic!("not the lock: {other:?}"),
    }
}

async fn set_filter_lock(
    h: &Harness,
    device: &Device,
    enabled: bool,
    any_of: Vec<Target>,
    except: Vec<Target>,
) -> Result<DnsFilterLockView, AdminError> {
    let lock = DnsFilterLockSpec {
        enabled,
        who: Selector { any_of, except },
    };
    match call(h, device, AdminCall::DnsFilterLockSet { lock }).await? {
        AdminReply::DnsFilterLock(view) => Ok(*view),
        other => panic!("not the lock: {other:?}"),
    }
}

async fn locked(h: &Harness, device: &Device) -> bool {
    h.admin.dns_filter_lock_of(device.id).await.unwrap().locked
}

async fn the_filter_lock_reaches_whom_owners_choose(h: Harness) {
    let staff = group(&h, "staff").await;
    let olga = person(&h, "olga", "olga-laptop", None).await;
    grant(&h, olga.owner, Role::Owner).await;
    let nora = admin(&h).await;
    let lucia = person(&h, "lucia", "lucia-laptop", Some(staff)).await;
    let tim = person(&h, "tim", "tim-laptop", Some(staff)).await;
    let org = Target::Org(olga.id.org());

    assert_eq!(filter_lock(&h, &nora).await, DnsFilterLockView::default());
    assert!(!locked(&h, &lucia).await);

    // Network admins read it, members do not, owners alone change it.
    let everyone = || vec![org];
    for other in [&nora, &tim] {
        assert_eq!(
            set_filter_lock(&h, other, true, everyone(), Vec::new()).await,
            Err(AdminError::Forbidden)
        );
    }
    assert_eq!(
        call(&h, &tim, AdminCall::DnsFilterLock).await,
        Err(AdminError::Forbidden)
    );

    let view = set_filter_lock(
        &h,
        &olga,
        true,
        vec![Target::Group(staff)],
        vec![Target::Device(tim.id)],
    )
    .await
    .unwrap();
    assert_eq!((view.people, view.devices), (1, 1));
    assert!(locked(&h, &lucia).await);
    assert!(!locked(&h, &tim).await);
    assert!(!locked(&h, &nora).await);
    // It is no rule, and is not listed with them.
    assert_eq!(rules(&h, &nora).await, []);

    // Whoever joins the group gets it, and whoever leaves loses it.
    h.admin.add_user_to_group(nora.owner, staff).await.unwrap();
    assert!(locked(&h, &nora).await);

    // Off, it keeps whom it was for.
    let view = set_filter_lock(&h, &olga, false, view.lock.who.any_of, view.lock.who.except)
        .await
        .unwrap();
    assert_eq!(view.lock.who.any_of, [Target::Group(staff)]);
    assert!(!locked(&h, &lucia).await);

    let view = set_filter_lock(&h, &olga, true, everyone(), Vec::new())
        .await
        .unwrap();
    assert_eq!(view.lock.who.any_of, everyone());
    for device in [&olga, &nora, &lucia, &tim] {
        assert!(locked(&h, device).await);
    }

    // A lock that is on is for somebody, and not for everyone but everyone.
    for (any_of, except) in [(Vec::new(), Vec::new()), (everyone(), everyone())] {
        match set_filter_lock(&h, &olga, true, any_of, except).await {
            Err(AdminError::Invalid(problems)) => assert_eq!(problems[0].field, Field::Who),
            other => panic!("not refused: {other:?}"),
        }
    }
}

async fn the_filter_lock_survives_whom_it_names(h: Harness) {
    let staff = group(&h, "staff").await;
    let olga = person(&h, "olga", "olga-laptop", None).await;
    grant(&h, olga.owner, Role::Owner).await;
    let lucia = person(&h, "lucia", "lucia-laptop", None).await;
    set_filter_lock(
        &h,
        &olga,
        true,
        vec![Target::Group(staff), Target::User(lucia.owner)],
        Vec::new(),
    )
    .await
    .unwrap();
    // It does not hold on to the group: deleting it takes it out.
    h.admin.delete_group(staff).await.unwrap();
    let view = filter_lock(&h, &olga).await;
    assert!(view.lock.enabled);
    assert_eq!(view.lock.who.any_of, [Target::User(lucia.owner)]);
    assert!(locked(&h, &lucia).await);
}
