//! Escalation and race paths of the admin API, through
//! `Coordinator::admin` (what a session runs, without the transport). Every
//! test runs on SQLite and on Postgres when `ACEQUIA_TEST_POSTGRES` names a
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

use acequia_coordinator::Error;
use acequia_coordinator::model::{Device, GroupName, UserName};
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminEvent, AdminReply, Change, DirectoryRefs, Effect, ExitState,
    InviteTargetSpec, Member, Notice, RequestStatus, Role, RuleSpec, Selector, Submitted, Target,
};
use acequia_core::control::{InviteRejection, RedeemInvite};
use acequia_core::{ChangeRequestId, DeviceName, GroupId, InviteCode, UserId};
use support::{Db, Harness};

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
    people_admins_reach_only_people_without_roles,
    people_admins_change_memberships_of_people_without_roles,
    people_admins_add_nobody_to_owner_only_groups,
    people_admins_delete_only_groups_without_role_holders,
    approvals_name_the_revision_they_saw,
    decided_requests_stay_decided,
    pending_requests_are_capped_under_concurrency,
    approval_needs_the_author_to_keep_the_role,
    exit_notices_follow_transitions,
    wrong_codes_never_wait_for_the_directory_lock,
    previews_never_stall_netmaps,
    previews_are_kept_and_budgeted,
    submissions_are_budgeted,
    members_read_their_own_account_and_devices,
    parts_of_a_large_directory_are_read_alone,
);

/// Screens over a large organization read the entries, members and
/// devices they show and nothing else, page by page; nobody without a role
/// reads any of it.
#[expect(clippy::too_many_lines, reason = "one scenario, read top to bottom")]
async fn parts_of_a_large_directory_are_read_alone(h: Harness) {
    let (olga, groups) = departments(&h, 1, 60).await;
    let group = groups[0];
    let printer = h.device("printer", "olga").await;
    h.admin
        .add_device_to_group(printer.id, group)
        .await
        .unwrap();
    let gone = h.device("gone", "u0-0").await;
    h.admin.revoke_device(gone.id).await.unwrap();
    let person = h.admin.device("d0-0").await.unwrap();

    let resolve = |users: &[UserId], groups: &[GroupId], devices: &[acequia_core::DeviceId]| {
        AdminCall::Resolve(DirectoryRefs {
            users: users.to_vec(),
            groups: groups.to_vec(),
            devices: devices.to_vec(),
        })
    };
    let foreign = UserId::new(acequia_core::OrgId::from([7; 32]), person.owner.local());
    let reply = call(
        &h,
        &olga,
        resolve(&[person.owner, foreign], &[group], &[person.id, gone.id]),
    )
    .await
    .unwrap();
    let AdminReply::Resolved(found) = reply else {
        panic!("not entries: {reply:?}");
    };
    assert_eq!(found.users.len(), 1, "another organization's id is unknown");
    assert_eq!(found.users[0].name, "u0-0");
    assert_eq!(found.users[0].devices, 1);
    assert_eq!(found.users[0].groups, [group]);
    assert_eq!(found.groups[0].group.name, "dept-0");
    assert_eq!(
        (found.groups[0].people, found.groups[0].group.devices),
        (60, 61)
    );
    assert_eq!(
        found.devices.len(),
        2,
        "a revoked device still has its name"
    );

    let AdminReply::DirectoryCounts(counts) =
        call(&h, &olga, AdminCall::DirectoryCounts).await.unwrap()
    else {
        panic!("not counts");
    };
    assert_eq!((counts.users, counts.groups, counts.devices), (61, 1, 62));

    let mut names = Vec::new();
    loop {
        let skip = u32::try_from(names.len()).unwrap();
        let AdminReply::GroupMembers { members, total } =
            call(&h, &olga, AdminCall::GroupMembers { group, skip })
                .await
                .unwrap()
        else {
            panic!("not members");
        };
        assert_eq!(total, 61);
        if members.is_empty() {
            break;
        }
        names.extend(members.into_iter().map(|member| member.name));
    }
    assert_eq!(names.len(), 61);
    assert!(names.is_sorted() && names.contains(&"printer".to_owned()));

    let AdminReply::Devices(devices) = call(
        &h,
        &olga,
        AdminCall::UserDevices {
            user: person.owner,
            skip: 0,
        },
    )
    .await
    .unwrap() else {
        panic!("not devices");
    };
    let devices: Vec<&str> = devices.iter().map(|device| device.name.as_str()).collect();
    assert_eq!(devices, ["d0-0"], "the revoked one is not held");

    let AdminReply::DnsGroups(filtered) = call(&h, &olga, AdminCall::DnsGroups { skip: 0 })
        .await
        .unwrap()
    else {
        panic!("not groups");
    };
    assert_eq!(filtered, [], "no group filters anything");
    h.admin
        .apply_as_operator(Change::DnsAllowedDomains {
            group,
            domains: vec!["example.com".to_owned()],
        })
        .await
        .unwrap();
    let AdminReply::DnsGroups(filtered) = call(&h, &olga, AdminCall::DnsGroups { skip: 0 })
        .await
        .unwrap()
    else {
        panic!("not groups");
    };
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].allowed_domains, ["example.com"]);

    let many = vec![person.owner; acequia_core::control::admin::RESOLVE_MAX + 1];
    assert!(matches!(
        call(&h, &olga, resolve(&many, &[], &[])).await,
        Err(AdminError::Invalid(_))
    ));
    for read in [
        resolve(&[person.owner], &[], &[]),
        AdminCall::DirectoryCounts,
        AdminCall::GroupMembers { group, skip: 0 },
        AdminCall::UserDevices {
            user: person.owner,
            skip: 0,
        },
        AdminCall::DnsGroups { skip: 0 },
    ] {
        assert_eq!(call(&h, &person, read).await, Err(AdminError::Forbidden));
    }
}

/// Every member reads their own account and devices, and nobody else's;
/// API tokens have no account to read.
async fn members_read_their_own_account_and_devices(h: Harness) {
    let laptop = member(&h, "olga", "olga-laptop").await;
    let phone = h.device("olga-phone", "olga").await;
    let tablet = h.device("olga-tablet", "olga").await;
    member(&h, "bob", "bob-laptop").await;
    h.admin.revoke_device(tablet.id).await.unwrap();

    let reply = h
        .admin
        .admin(laptop.id, AdminCall::MyAccount, &|device| {
            device == phone.id
        })
        .await
        .result
        .unwrap();
    let AdminReply::MyAccount(account) = reply else {
        panic!("not an account: {reply:?}");
    };
    assert_eq!(account.user, laptop.owner);
    assert_eq!(account.name, "olga");
    assert!(!account.guest);
    assert_eq!(account.provider, None);
    assert_eq!(account.email, None);
    let devices: Vec<(&str, bool, bool)> = account
        .devices
        .iter()
        .map(|device| (device.name.as_str(), device.online, device.this))
        .collect();
    assert_eq!(
        devices,
        [("olga-laptop", false, true), ("olga-phone", true, false)],
        "own live devices only, the revoked one and bob's left out"
    );

    // A device registered with an invitation for a fresh guest.
    let (_, code) = h
        .admin
        .create_invite(acequia_coordinator::NewInvite {
            target: acequia_coordinator::NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: std::time::Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    let registration = h
        .admin
        .redeem(&RedeemInvite {
            code,
            name: DeviceName::try_from("guest-phone").unwrap(),
            public_key: h.fresh_key(),
            outbound_budget: u32::MAX,
        })
        .await
        .unwrap();
    let guest = registration.record.id();
    let reply = h
        .admin
        .admin(guest, AdminCall::MyAccount, &|_| false)
        .await
        .result
        .unwrap();
    let AdminReply::MyAccount(account) = reply else {
        panic!("not an account: {reply:?}");
    };
    assert!(account.guest);
    assert_eq!(account.devices.len(), 1);
    assert!(account.devices[0].this);
}

/// A member named `user` with one device.
async fn member(h: &Harness, user: &str, device: &str) -> Device {
    h.admin
        .create_user(UserName::try_from(user).unwrap(), false, None)
        .await
        .unwrap();
    h.device(device, user).await
}

/// Runs `call` from the session of `device`.
async fn call(h: &Harness, device: &Device, call: AdminCall) -> Result<AdminReply, AdminError> {
    h.admin.admin(device.id, call, &|_| false).await.result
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

fn invite_for(user: UserId) -> AdminCall {
    AdminCall::InviteCreate {
        target: InviteTargetSpec::User(user),
        max_uses: Some(1),
        ttl_secs: 3_600,
        groups: Vec::new(),
        approval: false,
    }
}

async fn redeem(h: &Harness, reply: AdminReply, name: &str) -> Result<(), Error> {
    let AdminReply::Invite { code, .. } = reply else {
        panic!("not an invitation: {reply:?}");
    };
    h.admin
        .redeem(&RedeemInvite {
            code,
            name: DeviceName::try_from(name).unwrap(),
            public_key: h.fresh_key(),
            outbound_budget: u32::MAX,
        })
        .await
        .map(|_| ())
}

/// A people admin manages people without roles only: inviting a device
/// for an owner, revoking or renaming an owner's device, renaming or
/// deleting a role holder would hand them the owner's rights or take an
/// administrator out unseen. Deleting a role holder needs their roles
/// taken away first, by anyone.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario per kind of target, read top to bottom"
)]
async fn people_admins_reach_only_people_without_roles(h: Harness) {
    let olga = member(&h, "olga", "olga-laptop").await;
    grant(&h, olga.owner, Role::Owner).await;
    let pablo = member(&h, "pablo", "pablo-laptop").await;
    grant(&h, pablo.owner, Role::PeopleAdmin).await;
    let xavi = member(&h, "xavi", "xavi-laptop").await;
    let yara = member(&h, "yara", "yara-laptop").await;

    // An invitation to register a device as the owner.
    assert_eq!(
        call(&h, &pablo, invite_for(olga.owner)).await,
        Err(AdminError::Forbidden)
    );
    // Issued while xavi held no role, redeemed after he got one.
    let early = call(&h, &pablo, invite_for(xavi.owner)).await.unwrap();
    grant(&h, xavi.owner, Role::NetworkAdmin).await;
    assert!(matches!(
        redeem(&h, early, "xavi-phone").await,
        Err(Error::InviteRejected(InviteRejection::Invalid))
    ));
    // An owner's invitation for a role holder works.
    let by_owner = call(&h, &olga, invite_for(xavi.owner)).await.unwrap();
    redeem(&h, by_owner, "xavi-tablet").await.unwrap();
    // The audit names whom the invitation was for.
    let log = h.admin.audit_log(10).await.unwrap();
    assert!(
        log.iter()
            .any(|(_, actor, action, subject)| *actor == olga.owner
                && action == "invite.create"
                && *subject == xavi.owner.to_string()),
        "{log:?}"
    );

    // Devices and accounts of role holders.
    for attempt in [
        AdminCall::DeviceRevoke { device: olga.id },
        AdminCall::DeviceRename {
            device: olga.id,
            name: DeviceName::try_from("pwned").unwrap(),
        },
        AdminCall::UserRename {
            user: olga.owner,
            name: "pwned".to_owned(),
        },
        AdminCall::UserDelete { user: olga.owner },
    ] {
        let refused = call(&h, &pablo, attempt.clone()).await;
        assert!(
            matches!(
                refused,
                Err(AdminError::Forbidden | AdminError::LastOwner | AdminError::Invalid(_))
            ),
            "{attempt:?}: {refused:?}"
        );
    }
    assert!(
        h.admin
            .device(&olga.id.to_string())
            .await
            .unwrap()
            .is_live()
    );
    assert_eq!(
        h.admin
            .user(&olga.owner.to_string())
            .await
            .unwrap()
            .name
            .as_str(),
        "olga"
    );

    // People without roles stay the people admin's to manage.
    call(
        &h,
        &pablo,
        AdminCall::DeviceRename {
            device: yara.id,
            name: DeviceName::try_from("yara-desk").unwrap(),
        },
    )
    .await
    .unwrap();
    call(&h, &pablo, AdminCall::DeviceRevoke { device: yara.id })
        .await
        .unwrap();

    // A role holder without devices is deleted only once the roles are
    // gone, whoever asks; the last owner never.
    let otto = h
        .admin
        .create_user(UserName::try_from("otto").unwrap(), false, None)
        .await
        .unwrap();
    grant(&h, otto.id, Role::Owner).await;
    for caller in [&pablo, &olga] {
        assert!(matches!(
            call(&h, caller, AdminCall::UserDelete { user: otto.id }).await,
            Err(AdminError::Invalid(_))
        ));
    }
    h.admin
        .apply_as_operator(Change::RoleSet {
            user: otto.id,
            role: Role::Owner,
            member: false,
        })
        .await
        .unwrap();
    call(&h, &pablo, AdminCall::UserDelete { user: otto.id })
        .await
        .unwrap();
}

fn submit(change: Change) -> AdminCall {
    AdminCall::Submit {
        change,
        base_version: 0,
        note: String::new(),
    }
}

/// Group membership is access: a people admin adding themselves (or
/// another administrator, or a group holding one) to a group would grant
/// access no rule change was approved for.
async fn people_admins_change_memberships_of_people_without_roles(h: Harness) {
    let olga = member(&h, "olga", "olga-laptop").await;
    grant(&h, olga.owner, Role::Owner).await;
    let pablo = member(&h, "pablo", "pablo-laptop").await;
    grant(&h, pablo.owner, Role::PeopleAdmin).await;
    let yara = member(&h, "yara", "yara-laptop").await;
    let group = |reply: AdminReply| match reply {
        AdminReply::Group(group) => group.id,
        other => panic!("not a group: {other:?}"),
    };
    let prod = group(
        call(
            &h,
            &pablo,
            AdminCall::GroupCreate {
                name: "prod".to_owned(),
            },
        )
        .await
        .unwrap(),
    );
    let ops = group(
        call(
            &h,
            &pablo,
            AdminCall::GroupCreate {
                name: "ops".to_owned(),
            },
        )
        .await
        .unwrap(),
    );
    let join = |member| Change::Membership {
        group: prod,
        member,
        join: true,
    };
    for member in [
        Member::User(pablo.owner),
        Member::Device(pablo.id),
        Member::User(olga.owner),
        Member::Device(olga.id),
    ] {
        assert_eq!(
            call(&h, &pablo, submit(join(member))).await,
            Err(AdminError::Forbidden),
            "{member:?}"
        );
        assert_eq!(
            call(
                &h,
                &pablo,
                AdminCall::Preview {
                    change: join(member),
                    base_version: 0
                }
            )
            .await
            .map(|_| ()),
            Err(AdminError::Forbidden),
        );
    }
    // A group holding an administrator's device.
    call(
        &h,
        &olga,
        submit(Change::Membership {
            group: ops,
            member: Member::Device(pablo.id),
            join: true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(
        call(&h, &pablo, submit(join(Member::Group(ops)))).await,
        Err(AdminError::Forbidden)
    );
    // People without roles, and owners for anyone.
    call(&h, &pablo, submit(join(Member::Device(yara.id))))
        .await
        .unwrap();
    call(&h, &olga, submit(join(Member::User(pablo.owner))))
        .await
        .unwrap();
}

/// Joining a group grants what the group reaches: a people admin adds
/// nobody, not even people without roles, to a group holding a role holder
/// (as a member user, as the owner of a member device or through a nested
/// group), as for renames, deletions and invitations. Leaving stays theirs
/// to decide, and the reach is decided again when a request is approved.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario per kind of owner-only group, read top to bottom"
)]
async fn people_admins_add_nobody_to_owner_only_groups(h: Harness) {
    let olga = member(&h, "olga", "olga-laptop").await;
    grant(&h, olga.owner, Role::Owner).await;
    let pablo = member(&h, "pablo", "pablo-laptop").await;
    grant(&h, pablo.owner, Role::PeopleAdmin).await;
    let yara = member(&h, "yara", "yara-laptop").await;
    let create = async |name: &str| match call(
        &h,
        &olga,
        AdminCall::GroupCreate {
            name: name.to_owned(),
        },
    )
    .await
    .unwrap()
    {
        AdminReply::Group(group) => group.id,
        other => panic!("not a group: {other:?}"),
    };
    let staff = create("staff").await;
    let outer = create("outer").await;
    let lab = create("lab").await;
    let devs = create("devs").await;
    for (group, member) in [
        (staff, Member::User(olga.owner)),
        (outer, Member::Group(staff)),
        (lab, Member::Device(olga.id)),
    ] {
        call(
            &h,
            &olga,
            submit(Change::Membership {
                group,
                member,
                join: true,
            }),
        )
        .await
        .unwrap();
    }
    for group in [staff, outer, lab] {
        for member in [Member::User(yara.owner), Member::Device(yara.id)] {
            let join = Change::Membership {
                group,
                member,
                join: true,
            };
            assert_eq!(
                call(&h, &pablo, submit(join.clone())).await,
                Err(AdminError::Forbidden),
                "{group:?} {member:?}"
            );
            assert_eq!(
                call(
                    &h,
                    &pablo,
                    AdminCall::Preview {
                        change: join,
                        base_version: 0
                    }
                )
                .await
                .map(|_| ()),
                Err(AdminError::Forbidden),
            );
        }
    }
    // Owners add anyone; a people admin still takes people without roles out.
    let added = call(
        &h,
        &olga,
        submit(Change::Membership {
            group: staff,
            member: Member::User(yara.owner),
            join: true,
        }),
    )
    .await
    .unwrap();
    let AdminReply::Submitted(Submitted::Applied { version }) = added else {
        panic!("not applied: {added:?}");
    };
    call(
        &h,
        &pablo,
        AdminCall::Submit {
            change: Change::Membership {
                group: staff,
                member: Member::User(yara.owner),
                join: false,
            },
            base_version: version,
            note: String::new(),
        },
    )
    .await
    .unwrap();
    // Requested while `devs` held no role holder, approved after it gained one.
    let paz = member(&h, "paz", "paz-laptop").await;
    grant(&h, paz.owner, Role::PeopleAdmin).await;
    let id = request(
        &h,
        &pablo,
        Change::Membership {
            group: devs,
            member: Member::User(yara.owner),
            join: true,
        },
    )
    .await;
    h.admin
        .apply_as_operator(Change::Membership {
            group: devs,
            member: Member::User(olga.owner),
            join: true,
        })
        .await
        .unwrap();
    assert_eq!(
        call(&h, &paz, AdminCall::ApproveRevision { id, revision: 0 }).await,
        Err(AdminError::Forbidden)
    );
}

/// Deleting a group changes whom the rules naming it match, and the
/// access of everyone in it: a people admin quarantined by a block rule
/// cannot leave the group, so deleting it must not work either. Groups
/// holding a role holder (as a member user, with or without devices, as
/// the owner of a member device, or through a nested group) are an
/// owner's to rename or delete, and nobody deletes a group or person that
/// rules name until the rules are edited.
#[expect(
    clippy::too_many_lines,
    reason = "one scenario per way a group can hold a role holder"
)]
async fn people_admins_delete_only_groups_without_role_holders(h: Harness) {
    let olga = member(&h, "olga", "olga-laptop").await;
    grant(&h, olga.owner, Role::Owner).await;
    let pablo = member(&h, "pablo", "pablo-laptop").await;
    grant(&h, pablo.owner, Role::PeopleAdmin).await;
    let yara = member(&h, "yara", "yara-laptop").await;
    let group = |reply: AdminReply| match reply {
        AdminReply::Group(group) => group.id,
        other => panic!("not a group: {other:?}"),
    };
    let create = async |name: &str| {
        group(
            call(
                &h,
                &olga,
                AdminCall::GroupCreate {
                    name: name.to_owned(),
                },
            )
            .await
            .unwrap(),
        )
    };
    let join = |group, member| {
        submit(Change::Membership {
            group,
            member,
            join: true,
        })
    };
    // Set up by the operator: an owner's own submissions are budgeted.
    let place = async |group, member| {
        h.admin
            .apply_as_operator(Change::Membership {
                group,
                member,
                join: true,
            })
            .await
            .unwrap();
    };
    let quarantine = create("quarantine").await;
    place(quarantine, Member::User(pablo.owner)).await;
    h.admin
        .apply_as_operator(Change::RuleCreate(rule(&h, "everyone")))
        .await
        .unwrap();
    h.admin
        .apply_as_operator(Change::RuleCreate(RuleSpec {
            effect: Effect::Block,
            who: Selector {
                any_of: vec![Target::Group(quarantine)],
                except: Vec::new(),
            },
            reaches: Selector {
                any_of: vec![Target::Device(olga.id)],
                except: Vec::new(),
            },
            ..rule(&h, "quarantined")
        }))
        .await
        .unwrap();
    let reaches_olga = async || {
        h.admin
            .netmap(pablo.id)
            .await
            .unwrap()
            .peers
            .contains_key(&olga.id)
    };
    assert!(!reaches_olga().await);
    assert_eq!(
        call(
            &h,
            &pablo,
            submit(Change::Membership {
                group: quarantine,
                member: Member::User(pablo.owner),
                join: false,
            })
        )
        .await,
        Err(AdminError::Forbidden)
    );
    for attempt in [
        AdminCall::GroupDelete { group: quarantine },
        AdminCall::GroupRename {
            group: quarantine,
            name: "lobby".to_owned(),
        },
    ] {
        assert_eq!(
            call(&h, &pablo, attempt.clone()).await.map(|_| ()),
            Err(AdminError::Forbidden),
            "{attempt:?}"
        );
    }
    assert!(!reaches_olga().await);
    // Owners too: the block rule names it.
    assert_eq!(
        call(&h, &olga, AdminCall::GroupDelete { group: quarantine }).await,
        Err(AdminError::NamedByRules {
            rules: vec!["quarantined".to_owned()]
        })
    );
    assert!(!reaches_olga().await);

    // A role holder without devices, one owning a member device, and one
    // in a nested group.
    let otto = h
        .admin
        .create_user(UserName::try_from("otto").unwrap(), false, None)
        .await
        .unwrap();
    grant(&h, otto.id, Role::NetworkAdmin).await;
    let staff = create("staff").await;
    place(staff, Member::User(otto.id)).await;
    let desks = create("desks").await;
    place(desks, Member::Device(olga.id)).await;
    let outer = create("outer").await;
    let inner = create("inner").await;
    place(inner, Member::User(otto.id)).await;
    place(outer, Member::Group(inner)).await;
    for held in [staff, desks, outer] {
        assert_eq!(
            call(&h, &pablo, AdminCall::GroupDelete { group: held }).await,
            Err(AdminError::Forbidden),
            "{held}"
        );
    }
    // Nesting a group whose only role holder has no device is a membership
    // change reaching that person.
    let open = create("open").await;
    assert_eq!(
        call(&h, &pablo, join(open, Member::Group(staff))).await,
        Err(AdminError::Forbidden)
    );
    call(&h, &olga, AdminCall::GroupDelete { group: staff })
        .await
        .unwrap();

    // People without roles stay the people admin's to manage.
    let crew = create("crew").await;
    call(&h, &pablo, join(crew, Member::User(yara.owner)))
        .await
        .unwrap();
    call(
        &h,
        &pablo,
        AdminCall::GroupRename {
            group: crew,
            name: "crew-b".to_owned(),
        },
    )
    .await
    .unwrap();
    call(&h, &pablo, AdminCall::GroupDelete { group: crew })
        .await
        .unwrap();

    // A person named by a rule is not deleted either.
    let zoe = h
        .admin
        .create_user(UserName::try_from("zoe").unwrap(), false, None)
        .await
        .unwrap();
    h.admin
        .apply_as_operator(Change::RuleCreate(RuleSpec {
            who: Selector {
                any_of: vec![Target::User(zoe.id)],
                except: Vec::new(),
            },
            ..rule(&h, "zoe-only")
        }))
        .await
        .unwrap();
    assert_eq!(
        call(&h, &olga, AdminCall::UserDelete { user: zoe.id }).await,
        Err(AdminError::NamedByRules {
            rules: vec!["zoe-only".to_owned()]
        })
    );
}

fn rule(h: &Harness, name: &str) -> RuleSpec {
    RuleSpec {
        name: name.to_owned(),
        description: String::new(),
        effect: Effect::Allow,
        enabled: true,
        who: Selector {
            any_of: vec![Target::Org(h.admin.org_id())],
            except: Vec::new(),
        },
        reaches: Selector {
            any_of: vec![Target::Org(h.admin.org_id())],
            except: Vec::new(),
        },
        ports: Vec::new(),
        schedule: None,
        requires: Vec::new(),
    }
}

/// Two network admins (so their changes need approval) and an owner.
async fn network_admins(h: &Harness) -> (Device, Device, Device) {
    let olga = member(h, "olga", "olga-laptop").await;
    grant(h, olga.owner, Role::Owner).await;
    let nina = member(h, "nina", "nina-laptop").await;
    grant(h, nina.owner, Role::NetworkAdmin).await;
    let nico = member(h, "nico", "nico-laptop").await;
    grant(h, nico.owner, Role::NetworkAdmin).await;
    (olga, nina, nico)
}

async fn request(h: &Harness, author: &Device, change: Change) -> ChangeRequestId {
    match call(h, author, submit(change)).await.unwrap() {
        AdminReply::Submitted(Submitted::Requested { id, .. }) => id,
        other => panic!("not a request: {other:?}"),
    }
}

async fn revision(h: &Harness, viewer: &Device, id: ChangeRequestId) -> u64 {
    match call(h, viewer, AdminCall::Request { id }).await.unwrap() {
        AdminReply::Request(detail) => detail.request.revision,
        other => panic!("not a request: {other:?}"),
    }
}

/// An approver approves what they looked at: an update by the author in
/// between refuses the approval instead of applying the new content.
async fn approvals_name_the_revision_they_saw(h: Harness) {
    let (_, nina, nico) = network_admins(&h).await;
    let id = request(&h, &nina, Change::RuleCreate(rule(&h, "harmless"))).await;
    assert_eq!(revision(&h, &nico, id).await, 0);
    call(
        &h,
        &nina,
        AdminCall::RequestUpdate {
            id,
            change: Change::RuleCreate(rule(&h, "swapped")),
            base_version: 0,
        },
    )
    .await
    .unwrap();
    for stale in [
        AdminCall::Approve { id },
        AdminCall::ApproveRevision { id, revision: 0 },
        AdminCall::Reject {
            id,
            reason: String::new(),
        },
        AdminCall::RejectRevision {
            id,
            reason: String::new(),
            revision: 0,
        },
    ] {
        assert_eq!(
            call(&h, &nico, stale.clone()).await,
            Err(AdminError::StaleBase { current: 1 }),
            "{stale:?}"
        );
    }
    let seen = revision(&h, &nico, id).await;
    assert_eq!(seen, 1);
    assert!(matches!(
        call(&h, &nico, AdminCall::ApproveRevision { id, revision: seen }).await,
        Ok(AdminReply::Approved { .. })
    ));
}

/// Rejected and withdrawn requests are not brought back by an update.
async fn decided_requests_stay_decided(h: Harness) {
    let (_, nina, nico) = network_admins(&h).await;
    let rejected = request(&h, &nina, Change::RuleCreate(rule(&h, "first"))).await;
    call(
        &h,
        &nico,
        AdminCall::RejectRevision {
            id: rejected,
            reason: "no".to_owned(),
            revision: 0,
        },
    )
    .await
    .unwrap();
    let withdrawn = request(&h, &nina, Change::RuleCreate(rule(&h, "second"))).await;
    call(&h, &nina, AdminCall::Withdraw { id: withdrawn })
        .await
        .unwrap();
    for (id, status) in [
        (rejected, RequestStatus::Rejected),
        (withdrawn, RequestStatus::Withdrawn),
    ] {
        assert_eq!(
            call(
                &h,
                &nina,
                AdminCall::RequestUpdate {
                    id,
                    change: Change::RuleCreate(rule(&h, "again")),
                    base_version: 0,
                },
            )
            .await,
            Err(AdminError::NotPending(status))
        );
        assert_eq!(
            call(&h, &nico, AdminCall::ApproveRevision { id, revision: 0 }).await,
            Err(AdminError::NotPending(status))
        );
    }
}

/// Concurrent submissions cannot pass the cap of pending requests
/// together. They submit one change, previewed first, so its measurement
/// is kept and no submission is refused for the budget.
async fn pending_requests_are_capped_under_concurrency(h: Harness) {
    let (_, nina, _) = network_admins(&h).await;
    call(
        &h,
        &nina,
        AdminCall::Preview {
            change: Change::RuleCreate(rule(&h, "rule")),
            base_version: 0,
        },
    )
    .await
    .unwrap();
    let h = std::sync::Arc::new(h);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let h = std::sync::Arc::clone(&h);
        let nina = nina.clone();
        tasks.spawn(
            async move { call(&h, &nina, submit(Change::RuleCreate(rule(&h, "rule")))).await },
        );
    }
    let mut requested = 0;
    while let Some(result) = tasks.join_next().await {
        match result.unwrap() {
            Ok(AdminReply::Submitted(Submitted::Requested { .. })) => requested += 1,
            Err(AdminError::TooManyPending { .. }) => {}
            other => panic!("unexpected: {other:?}"),
        }
    }
    assert_eq!(requested, acequia_coordinator::MAX_PENDING_PER_AUTHOR);
}

/// A request is approved only while its author still holds the role it
/// was made as.
async fn approval_needs_the_author_to_keep_the_role(h: Harness) {
    let (_, nina, nico) = network_admins(&h).await;
    let id = request(&h, &nina, Change::RuleCreate(rule(&h, "by-nina"))).await;
    h.admin
        .apply_as_operator(Change::RoleSet {
            user: nina.owner,
            role: Role::NetworkAdmin,
            member: false,
        })
        .await
        .unwrap();
    assert_eq!(
        call(&h, &nico, AdminCall::ApproveRevision { id, revision: 0 }).await,
        Err(AdminError::Forbidden)
    );
}

/// Notices about `device` advertising itself, from one call.
async fn advertised(h: &Harness, device: &Device, call: AdminCall) -> usize {
    let outcome = h.admin.admin(device.id, call, &|_| false).await;
    outcome.result.unwrap();
    outcome
        .notices
        .iter()
        .filter(|dispatch| {
            matches!(
                dispatch.notice,
                Notice::Admin(AdminEvent::ExitNodeAdvertised { device: id, .. }) if id == device.id
            )
        })
        .count()
}

async fn exit_state(h: &Harness, viewer: &Device, device: &Device) -> Option<(ExitState, String)> {
    match call(h, viewer, AdminCall::ExitNodes).await.unwrap() {
        AdminReply::ExitNodes(nodes) => nodes
            .into_iter()
            .find(|node| node.device == device.id)
            .map(|node| (node.state, node.region)),
        other => panic!("not exit nodes: {other:?}"),
    }
}

fn advertise(region: &str) -> AdminCall {
    AdminCall::ExitAdvertise {
        region: region.to_owned(),
    }
}

/// Network admins hear of an exit node when its state moves, at most once
/// per cooldown for advertisements and outages; a rejection sticks through
/// withdrawals, and a new region needs approving again.
async fn exit_notices_follow_transitions(h: Harness) {
    let olga = member(&h, "olga", "olga-laptop").await;
    grant(&h, olga.owner, Role::Owner).await;
    let gw = member(&h, "gwen", "gw-fra").await;
    let rogue = member(&h, "rafa", "rafa-laptop").await;

    // Advertising again, or withdrawing and advertising, does not page.
    assert_eq!(advertised(&h, &gw, advertise("fra")).await, 1);
    assert_eq!(advertised(&h, &gw, advertise("fra")).await, 0);
    assert_eq!(advertised(&h, &gw, AdminCall::ExitWithdraw).await, 0);
    assert_eq!(advertised(&h, &gw, advertise("fra")).await, 0);

    // Approved for fra; advertising fra again keeps it, a new region
    // takes the approval away and is told at once.
    call(
        &h,
        &olga,
        submit(Change::ExitNodeApprove {
            device: gw.id,
            approve: true,
        }),
    )
    .await
    .unwrap();
    assert_eq!(advertised(&h, &gw, advertise("fra")).await, 0);
    assert_eq!(
        exit_state(&h, &olga, &gw).await,
        Some((ExitState::Approved, "fra".to_owned()))
    );
    assert_eq!(advertised(&h, &gw, advertise("mia")).await, 1);
    assert_eq!(
        exit_state(&h, &olga, &gw).await,
        Some((ExitState::Pending, "mia".to_owned()))
    );

    // A rejection sticks, withdrawn or not.
    assert_eq!(advertised(&h, &rogue, advertise("ams")).await, 1);
    call(
        &h,
        &olga,
        submit(Change::ExitNodeApprove {
            device: rogue.id,
            approve: false,
        }),
    )
    .await
    .unwrap();
    h.clock
        .advance(acequia_coordinator::EXIT_NOTICE_COOLDOWN_SECS);
    for _ in 0..3 {
        assert_eq!(advertised(&h, &rogue, AdminCall::ExitWithdraw).await, 0);
        assert_eq!(advertised(&h, &rogue, advertise("ams")).await, 0);
    }
    assert_eq!(
        exit_state(&h, &olga, &rogue).await,
        Some((ExitState::Rejected, "ams".to_owned()))
    );

    // Outages of an approved node: once per cooldown.
    let AdminReply::WhoAmI(me) = call(&h, &olga, AdminCall::WhoAmI).await.unwrap() else {
        panic!("not who am i");
    };
    call(
        &h,
        &olga,
        AdminCall::Submit {
            change: Change::ExitNodeApprove {
                device: gw.id,
                approve: true,
            },
            base_version: me.policy_version,
            note: String::new(),
        },
    )
    .await
    .unwrap();
    assert_eq!(h.admin.exit_presence(gw.id, false).await.unwrap().len(), 1);
    assert_eq!(h.admin.exit_presence(gw.id, false).await.unwrap().len(), 0);
    h.clock
        .advance(acequia_coordinator::EXIT_NOTICE_COOLDOWN_SECS);
    assert_eq!(h.admin.exit_presence(gw.id, false).await.unwrap().len(), 1);
}

/// A wrong invite code is refused from a read: it never queues behind
/// (nor holds) the organization lock every directory write takes.
async fn wrong_codes_never_wait_for_the_directory_lock(h: Harness) {
    use sqlx::Connection as _;
    // SQLite in memory has one connection: a held write blocks everything.
    let Some(url) = h.postgres.clone() else {
        return;
    };
    let reply = call(
        &h,
        &member(&h, "olga", "olga-laptop").await,
        AdminCall::WhoAmI,
    )
    .await;
    assert!(reply.is_ok());
    let olga = h.admin.user("olga").await.unwrap();
    grant(&h, olga.id, Role::Owner).await;
    let (_, code) = h
        .admin
        .create_invite(acequia_coordinator::NewInvite {
            target: acequia_coordinator::NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: std::time::Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    let wrong = InviteCode::generate(code.id()).unwrap();
    // Another writer holds the organization row (as a directory write does).
    let mut writer = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::raw_sql("BEGIN; UPDATE orgs SET revision = revision;")
        .execute(&mut writer)
        .await
        .unwrap();
    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        h.admin.redeem(&RedeemInvite {
            code: wrong,
            name: DeviceName::try_from("intruder").unwrap(),
            public_key: h.fresh_key(),
            outbound_budget: u32::MAX,
        }),
    )
    .await
    .expect("a wrong code waited for the directory lock");
    assert!(matches!(
        refused,
        Err(Error::InviteRejected(InviteRejection::Invalid))
    ));
    sqlx::raw_sql("ROLLBACK;")
        .execute(&mut writer)
        .await
        .unwrap();
}

/// An acknowledgement of the version a node already acknowledged writes
/// nothing: it is answered while another writer holds the database.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_acks_never_wait_for_writers() {
    use sqlx::Connection as _;
    let dir = tempfile::tempdir().unwrap();
    let url = format!("sqlite://{}?mode=rwc", dir.path().join("c.db").display());
    let store = acequia_coordinator::store::Store::connect(&url, 4)
        .await
        .unwrap();
    store.migrate().await.unwrap();
    let key_file =
        acequia_coordinator::keys::OrgKeyFile::from(dir.path().join("state").join("org.key"));
    let coordinator = acequia_coordinator::Coordinator::init(
        store,
        acequia_core::OrgDomain::try_from("acme.example").unwrap(),
        &key_file,
        acequia_coordinator::model::SystemClock,
    )
    .await
    .unwrap();
    let (_, code) = coordinator
        .create_invite(acequia_coordinator::NewInvite {
            target: acequia_coordinator::NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: std::time::Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    let device = coordinator
        .redeem(&RedeemInvite {
            code,
            name: DeviceName::try_from("laptop").unwrap(),
            public_key: acequia_core::DevicePublicKey::from([7; 32]),
            outbound_budget: u32::MAX,
        })
        .await
        .unwrap()
        .record
        .id();
    let version = match coordinator.sync(device, None).await.unwrap() {
        acequia_coordinator::NetmapUpdate::Snapshot(netmap) => netmap.version,
        other => panic!("not a snapshot: {other:?}"),
    };
    coordinator.ack(device, version).await.unwrap();
    let mut writer = sqlx::AnyConnection::connect(&url).await.unwrap();
    sqlx::raw_sql("BEGIN IMMEDIATE; UPDATE orgs SET revision = revision;")
        .execute(&mut writer)
        .await
        .unwrap();
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        coordinator.ack(device, version),
    )
    .await
    .expect("a repeated acknowledgement waited for the writer")
    .unwrap();
    sqlx::raw_sql("ROLLBACK;")
        .execute(&mut writer)
        .await
        .unwrap();
}

/// Departments of `per_group` people with one device each, every
/// department reaching the next; the owner previewing is `admin`.
async fn departments(h: &Harness, groups: usize, per_group: usize) -> (Device, Vec<GroupId>) {
    let admin = member(h, "olga", "olga-laptop").await;
    grant(h, admin.owner, Role::Owner).await;
    let mut ids = Vec::new();
    for g in 0..groups {
        let group = h
            .admin
            .create_group(
                GroupName::try_from(format!("dept-{g}")).unwrap(),
                std::collections::BTreeSet::new(),
            )
            .await
            .unwrap();
        ids.push(group.id);
        for p in 0..per_group {
            let device = h.device(&format!("d{g}-{p}"), &format!("u{g}-{p}")).await;
            h.admin
                .add_user_to_group(device.owner, group.id)
                .await
                .unwrap();
        }
    }
    for (n, pair) in ids.windows(2).enumerate() {
        let mut spec = rule(h, &format!("dept {n} to next"));
        spec.who.any_of = vec![Target::Group(pair[0])];
        spec.reaches.any_of = vec![Target::Group(pair[1])];
        h.admin
            .apply_as_operator(Change::RuleCreate(spec))
            .await
            .unwrap();
    }
    (admin, ids)
}

/// A preview of `user` joining `group`, against the current policy.
async fn join(h: &Harness, group: GroupId, user: UserId) -> AdminCall {
    AdminCall::Preview {
        change: Change::Membership {
            group,
            member: Member::User(user),
            join: true,
        },
        base_version: h.admin.policy().await.unwrap().map_or(0, |p| p.version),
    }
}

/// A preview compiles the directory again; a directory write meanwhile
/// does not wait for it, so nodes keep getting netmaps.
async fn previews_never_stall_netmaps(h: Harness) {
    let (admin, groups) = departments(&h, 40, 150).await;
    let node = h.admin.device("d3-3").await.unwrap();
    let mover = h.admin.device("d5-5").await.unwrap().owner;
    let other = h.admin.device("d6-6").await.unwrap().owner;
    h.admin.netmap(node.id).await.unwrap();

    let started = std::time::Instant::now();
    call(&h, &admin, join(&h, groups[0], mover).await)
        .await
        .unwrap();
    let preview = started.elapsed();

    let h = std::sync::Arc::new(h);
    let previewing = {
        let h = std::sync::Arc::clone(&h);
        let admin = admin.clone();
        let group = groups[1];
        tokio::spawn(async move { call(&h, &admin, join(&h, group, other).await).await })
    };
    tokio::time::sleep(preview / 4).await;
    let started = std::time::Instant::now();
    h.admin.add_user_to_group(mover, groups[2]).await.unwrap();
    h.admin.netmap(node.id).await.unwrap();
    let netmap = started.elapsed();
    previewing.await.unwrap().unwrap();
    eprintln!("preview {preview:?}; write and netmap during a preview {netmap:?}");
    assert!(
        netmap < preview / 3,
        "a netmap waited {netmap:?} for a preview of {preview:?}"
    );
}

/// The same preview twice compiles once; distinct ones past the budget
/// are refused until it refills.
async fn previews_are_kept_and_budgeted(h: Harness) {
    let (admin, groups) = departments(&h, 4, 3).await;
    let user = h.admin.device("d1-1").await.unwrap().owner;
    let before = h.admin.impact_measurements();
    call(&h, &admin, join(&h, groups[0], user).await)
        .await
        .unwrap();
    call(&h, &admin, join(&h, groups[0], user).await)
        .await
        .unwrap();
    assert_eq!(h.admin.impact_measurements() - before, 1);
    let mut limited = false;
    for (n, &group) in groups.iter().enumerate().skip(2) {
        for member in ["d0-0", "d0-1", "d0-2", "d3-0", "d3-1"] {
            let user = h.admin.device(member).await.unwrap().owner;
            if n == 2 || member.starts_with("d0") {
                match call(&h, &admin, join(&h, group, user).await).await {
                    Err(AdminError::Limited) => limited = true,
                    Ok(AdminReply::Preview(_)) => {}
                    other => panic!("unexpected: {other:?}"),
                }
            }
        }
    }
    assert!(
        limited,
        "eight distinct previews in a row were all computed"
    );
}

/// Submitting measures the change like a preview, and withdrawing frees a
/// place under the cap of pending requests, so submissions are on the same
/// budget: submitting and withdrawing distinct changes in a loop is
/// refused once it is spent.
async fn submissions_are_budgeted(h: Harness) {
    let (admin, groups) = departments(&h, 4, 3).await;
    // A second owner, so an owner's changes are requests.
    let otto = member(&h, "otto", "otto-laptop").await;
    grant(&h, otto.owner, Role::Owner).await;
    let mut limited = false;
    for &group in &groups[2..] {
        for member in ["d0-0", "d0-1", "d0-2", "d1-0", "d1-1"] {
            let user = h.admin.device(member).await.unwrap().owner;
            let change = Change::Membership {
                group,
                member: Member::User(user),
                join: true,
            };
            match call(&h, &admin, submit(change)).await {
                Err(AdminError::Limited) => limited = true,
                Ok(AdminReply::Submitted(Submitted::Requested { id, .. })) => {
                    call(&h, &admin, AdminCall::Withdraw { id }).await.unwrap();
                }
                other => panic!("unexpected: {other:?}"),
            }
        }
    }
    assert!(
        limited,
        "ten distinct submissions in a row were all measured"
    );
}
