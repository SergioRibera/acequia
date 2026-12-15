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
use acequia_coordinator::model::{Device, UserName};
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, Change, InviteTargetSpec, Member, Role,
};
use acequia_core::control::{InviteRejection, RedeemInvite};
use acequia_core::{DeviceName, UserId};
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
);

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
