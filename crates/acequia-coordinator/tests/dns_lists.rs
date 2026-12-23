//! The organization's DNS block lists: who edits them, their history,
//! files, the copy nodes fall back to and what nodes are told. Every test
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
use std::time::Duration;

use acequia_coordinator::model::{Device, GroupName, UserName};
use acequia_coordinator::{NetmapUpdate, RefreshScope};
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, Change, DNS_LIST_PART_SIZE, DnsGroupFilter, DnsListProblem,
    DnsListSource, DnsListSpec, DnsListView, DnsProfileSpec, Role, Submitted,
};
use acequia_core::{BlocklistFormat, DnsListId, GroupId, UserId};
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
    a_list_is_added_applied_explained_and_undone,
    files_are_imported_in_parts_and_served_to_who_applies_them,
    only_network_admins_edit,
    edits_are_checked,
    profiles_and_the_command_line_make_lists,
    failed_downloads_are_told,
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

async fn lists(h: &Harness, device: &Device) -> Vec<DnsListView> {
    match call(h, device, AdminCall::DnsLists).await.unwrap() {
        AdminReply::DnsLists(lists) => lists,
        other => panic!("not lists: {other:?}"),
    }
}

fn from_url(name: &str, url: &str) -> DnsListSpec {
    DnsListSpec {
        name: name.to_owned(),
        reason: "Not during work".to_owned(),
        source: DnsListSource::Url(url.to_owned()),
        format: BlocklistFormat::Domains,
        notify: true,
        requests: true,
    }
}

fn apply(group: GroupId, lists: &[DnsListId], block_doh: bool) -> Change {
    Change::DnsGroupLists {
        group,
        filter: DnsGroupFilter {
            lists: lists.to_vec(),
            block_doh,
        },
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

/// A file as the app uploads it.
async fn upload(h: &Harness, device: &Device, content: &[u8]) -> Result<[u8; 32], AdminError> {
    let blake3 = *blake3::hash(content).as_bytes();
    for (index, part) in (0u32..).zip(content.chunks(DNS_LIST_PART_SIZE as usize)) {
        call(
            h,
            device,
            AdminCall::DnsListUpload {
                blake3,
                size: u32::try_from(content.len()).unwrap(),
                index,
                data: part.to_vec(),
            },
        )
        .await?;
    }
    Ok(blake3)
}

async fn a_list_is_added_applied_explained_and_undone(h: Harness) {
    let kids = group(&h, "kids").await;
    let nora = admin(&h).await;
    let tablet = person(&h, "tim", "tablet", Some(kids)).await;
    let server = ListServer::start(b"facebook.example\ntiktok.example\n").await;

    let created = submit(
        &h,
        &nora,
        Change::DnsListCreate(from_url("Social", &server.url)),
    )
    .await
    .unwrap();
    let list = lists(&h, &nora).await.remove(0);
    assert_eq!((list.rules, list.pinned_at), (None, None));
    refresh(&h, RefreshScope::Due(Duration::from_hours(24))).await;
    let list_now = lists(&h, &nora).await.remove(0);
    assert_eq!(list_now.rules, Some(2));
    assert_eq!(list_now.problem, None);

    submit(&h, &nora, apply(kids, &[list.id], true))
        .await
        .unwrap();
    let NetmapUpdate::Snapshot(netmap) = h.admin.sync(tablet.id, None).await.unwrap() else {
        panic!("expected a snapshot");
    };
    let pin = netmap.dns.blocklists.first().unwrap().blake3;
    let told = h.admin.dns_list_notes(tablet.id).await.unwrap();
    assert!(told.block_doh);
    assert_eq!(told.lists.len(), 1);
    assert_eq!(told.lists[0].blake3, pin);
    assert_eq!(told.lists[0].name, "Social");
    assert_eq!(told.lists[0].reason, "Not during work");
    let other = h.admin.dns_list_notes(nora.id).await.unwrap();
    assert!(other.lists.is_empty() && !other.block_doh);

    // The words reach the node; the netmap does not change with them.
    let mut quiet = from_url("Networks", &server.url);
    quiet.notify = false;
    submit(
        &h,
        &nora,
        Change::DnsListUpdate {
            id: list.id,
            list: quiet,
        },
    )
    .await
    .unwrap();
    let told = h.admin.dns_list_notes(tablet.id).await.unwrap();
    assert_eq!(told.lists[0].name, "Networks");
    assert!(!told.lists[0].notify);
    assert_eq!(lists(&h, &nora).await[0].rules, Some(2));

    // In use, it cannot be deleted; undoing its creation is a deletion.
    assert!(matches!(
        submit(&h, &nora, Change::DnsListDelete { id: list.id }).await,
        Err(AdminError::Invalid(_))
    ));
    assert!(matches!(
        submit(&h, &nora, Change::Undo { version: created }).await,
        Err(AdminError::Stale { .. })
    ));
    let filtered = submit(&h, &nora, apply(kids, &[], false)).await.unwrap();
    assert_eq!(h.admin.dns_list_notes(tablet.id).await.unwrap().lists, []);
    submit(&h, &nora, Change::Undo { version: filtered })
        .await
        .unwrap();
    let AdminReply::DnsGroupFilter(view) =
        call(&h, &nora, AdminCall::DnsGroupFilter { group: kids })
            .await
            .unwrap()
    else {
        panic!("not a filter");
    };
    assert_eq!(view.filter.lists, [list.id]);
    assert!(view.filter.block_doh);

    submit(&h, &nora, apply(kids, &[], false)).await.unwrap();
    let deleted = submit(&h, &nora, Change::DnsListDelete { id: list.id })
        .await
        .unwrap();
    assert_eq!(lists(&h, &nora).await, []);
    submit(&h, &nora, Change::Undo { version: deleted })
        .await
        .unwrap();
    assert_eq!(lists(&h, &nora).await[0].id, list.id);
}

async fn files_are_imported_in_parts_and_served_to_who_applies_them(h: Harness) {
    let kids = group(&h, "kids").await;
    let nora = admin(&h).await;
    let tablet = person(&h, "tim", "tablet", Some(kids)).await;
    let content: Vec<u8> = (0..20_000)
        .flat_map(|n| format!("host-{n}.example\n").into_bytes())
        .collect();
    assert!(content.len() > 2 * DNS_LIST_PART_SIZE as usize);

    let mut spec = from_url("Ours", "");
    spec.source = DnsListSource::File {
        blake3: *blake3::hash(&content).as_bytes(),
        name: "ours.txt".to_owned(),
    };
    assert!(matches!(
        submit(&h, &nora, Change::DnsListCreate(spec.clone())).await,
        Err(AdminError::Invalid(_))
    ));
    let blake3 = upload(&h, &nora, &content).await.unwrap();
    submit(&h, &nora, Change::DnsListCreate(spec))
        .await
        .unwrap();
    let list = lists(&h, &nora).await.remove(0);
    assert_eq!(list.rules, Some(20_000));
    submit(&h, &nora, apply(kids, &[list.id], false))
        .await
        .unwrap();
    // A refresh never tries to download it.
    refresh(&h, RefreshScope::All).await;
    assert_eq!(lists(&h, &nora).await[0].problem, None);

    let part = |index| AdminCall::DnsListPart { blake3, index };
    let mut served = Vec::new();
    let mut index = 0;
    loop {
        let AdminReply::DnsListPart(got) = call(&h, &tablet, part(index)).await.unwrap() else {
            panic!("not a part");
        };
        served.extend(got.data);
        index += 1;
        if index == got.count {
            break;
        }
    }
    assert_eq!(served, content);
    assert_eq!(
        call(&h, &tablet, part(index)).await,
        Err(AdminError::NotFound)
    );
    // Nobody reads a list their groups do not apply.
    assert_eq!(call(&h, &nora, part(0)).await, Err(AdminError::NotFound));

    // A file that is not what it said is refused and forgotten.
    let wrong = call(
        &h,
        &nora,
        AdminCall::DnsListUpload {
            blake3: [9; 32],
            size: 3,
            index: 0,
            data: b"a.b".to_vec(),
        },
    )
    .await;
    assert!(matches!(wrong, Err(AdminError::Invalid(_))));

    // Unused, it is kept a month so its deletion can be undone.
    submit(&h, &nora, apply(kids, &[], false)).await.unwrap();
    let deleted = submit(&h, &nora, Change::DnsListDelete { id: list.id })
        .await
        .unwrap();
    h.clock.advance(20 * 86_400);
    refresh(&h, RefreshScope::All).await;
    submit(&h, &nora, Change::Undo { version: deleted })
        .await
        .unwrap();
    assert_eq!(lists(&h, &nora).await[0].rules, Some(20_000));
    submit(&h, &nora, Change::DnsListDelete { id: list.id })
        .await
        .unwrap();
    refresh(&h, RefreshScope::All).await;
    h.clock.advance(31 * 86_400);
    refresh(&h, RefreshScope::All).await;
    let rows = h.store.table_rows().await.unwrap();
    assert_eq!((rows["dns_list_contents"], rows["dns_list_parts"]), (0, 0));
}

async fn only_network_admins_edit(h: Harness) {
    let kids = group(&h, "kids").await;
    let nora = admin(&h).await;
    let tim = person(&h, "tim", "tablet", Some(kids)).await;
    let paula = person(&h, "paula", "paula-laptop", None).await;
    grant(&h, paula.owner, Role::PeopleAdmin).await;
    let url = "https://lists.example/a.txt";
    submit(&h, &nora, Change::DnsListCreate(from_url("A", url)))
        .await
        .unwrap();
    let id = lists(&h, &nora).await[0].id;
    for device in [&tim, &paula] {
        for change in [
            Change::DnsListCreate(from_url("B", "https://lists.example/b.txt")),
            Change::DnsListUpdate {
                id,
                list: from_url("C", url),
            },
            Change::DnsListDelete { id },
            apply(kids, &[id], true),
        ] {
            assert_eq!(submit(&h, device, change).await, Err(AdminError::Forbidden));
        }
        assert_eq!(
            upload(&h, device, b"a.example\n").await,
            Err(AdminError::Forbidden)
        );
        assert_eq!(
            call(&h, device, AdminCall::DnsListRefresh { id }).await,
            Err(AdminError::Forbidden)
        );
    }
    assert_eq!(
        call(&h, &tim, AdminCall::DnsLists).await,
        Err(AdminError::Forbidden)
    );
    assert_eq!(lists(&h, &paula).await.len(), 1);
}

async fn edits_are_checked(h: Harness) {
    let nora = admin(&h).await;
    let url = "https://lists.example/a.txt";
    submit(&h, &nora, Change::DnsListCreate(from_url("Social", url)))
        .await
        .unwrap();
    let id = lists(&h, &nora).await[0].id;
    let create = |name: &str, url: &str| Change::DnsListCreate(from_url(name, url));
    assert_eq!(
        submit(&h, &nora, create("sOCIAL", "https://lists.example/b.txt")).await,
        Err(AdminError::NameTaken)
    );
    for bad in [
        create("Other", url),
        create("Other", "ftp://lists.example/a"),
        create("Other", "acequia:0011"),
        create("Other", "https://lists.example/a b"),
        create(" ", "https://lists.example/c.txt"),
        create(&"x".repeat(61), "https://lists.example/c.txt"),
    ] {
        assert!(matches!(
            submit(&h, &nora, bad).await,
            Err(AdminError::Invalid(_))
        ));
    }
    assert_eq!(
        submit(
            &h,
            &nora,
            Change::DnsListUpdate {
                id,
                list: from_url("Social", url)
            }
        )
        .await,
        Err(AdminError::NoChange)
    );
    let unknown = DnsListId::random(h.admin.org_id()).unwrap();
    let kids = group(&h, "kids").await;
    assert_eq!(
        submit(&h, &nora, apply(kids, &[unknown], false)).await,
        Err(AdminError::NotFound)
    );
}

async fn profiles_and_the_command_line_make_lists(h: Harness) {
    let kids = group(&h, "kids").await;
    let nora = admin(&h).await;
    let tablet = person(&h, "tim", "tablet", Some(kids)).await;
    h.admin
        .assign_blocklist(
            kids,
            "https://lists.example/ads.txt",
            BlocklistFormat::Hosts,
            Some([1; 32]),
        )
        .await
        .unwrap();
    let list = lists(&h, &nora).await.remove(0);
    assert_eq!(list.list.name, "lists.example: ads.txt");
    assert_eq!(list.groups, [kids]);

    let AdminReply::DnsProfile(profile) = call(
        &h,
        &nora,
        AdminCall::DnsProfileCreate {
            profile: DnsProfileSpec {
                name: "Strict".to_owned(),
                block_doh: true,
                lists: Vec::new(),
            },
        },
    )
    .await
    .unwrap() else {
        panic!("not a profile");
    };
    let version = submit(
        &h,
        &nora,
        Change::DnsProfileAssign {
            group: kids,
            profile: Some(profile.id),
        },
    )
    .await
    .unwrap();
    assert!(h.admin.dns_list_notes(tablet.id).await.unwrap().block_doh);
    // Undoing it brings back the lists the group had without a profile.
    submit(&h, &nora, Change::Undo { version }).await.unwrap();
    let told = h.admin.dns_list_notes(tablet.id).await.unwrap();
    assert!(!told.block_doh);
    assert_eq!(lists(&h, &nora).await[0].groups, [kids]);
}

async fn failed_downloads_are_told(h: Harness) {
    let nora = admin(&h).await;
    let server = ListServer::start(b"ads.example\n").await;
    submit(
        &h,
        &nora,
        Change::DnsListCreate(from_url("Ads", &server.url)),
    )
    .await
    .unwrap();
    refresh(&h, RefreshScope::All).await;
    server.serve(200, b"<html>not found</html>\n");
    refresh(&h, RefreshScope::All).await;
    let list = lists(&h, &nora).await.remove(0);
    assert_eq!(list.problem, Some(DnsListProblem::Empty));
    assert_eq!(list.rules, Some(1), "what was approved stays");

    server.serve(200, b"ads.example\nmore.example\n");
    let id = list.id;
    call(&h, &nora, AdminCall::DnsListRefresh { id })
        .await
        .unwrap();
    refresh(&h, RefreshScope::Due(Duration::from_hours(24))).await;
    let list = lists(&h, &nora).await.remove(0);
    assert_eq!((list.problem, list.rules), (None, Some(2)));
}
