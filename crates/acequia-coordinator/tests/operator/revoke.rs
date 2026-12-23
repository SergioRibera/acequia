//! Revoking many devices at once.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use acequia_coordinator::model::{GroupName, InviteApproval, Timestamp};
use acequia_coordinator::{DeviceSelection, Error, NewInvite, NewInviteTarget};
use acequia_core::control::admin::Role;
use acequia_core::control::{AuthRejection, AuthResult, RedeemInvite};
use acequia_core::{DeviceId, DeviceName};

use crate::support::Harness;
use crate::{command, grant, holder, member, stderr, stdout};

/// Every device and when it was revoked, and the revision.
async fn state(h: &Harness) -> (BTreeMap<DeviceId, Option<Timestamp>>, u64) {
    let devices = h.admin.devices().await.unwrap();
    (
        devices
            .into_iter()
            .map(|device| (device.id, device.revoked_at))
            .collect(),
        h.admin.org().await.unwrap().revision,
    )
}

async fn selected(h: &Harness, selection: DeviceSelection) -> Vec<String> {
    let plan = h.admin.plan_revocation(&selection).await.unwrap();
    assert!(plan.held.is_empty(), "{plan:?}");
    plan.revoke
        .iter()
        .map(|found| found.device.name.as_str().to_owned())
        .collect()
}

pub(crate) async fn a_plan_changes_nothing(h: Harness) {
    let owner = holder(&h, "ana-laptop", "ana", Role::Owner).await;
    h.device("intruder", "mallory").await;
    let before = (state(&h).await, h.admin.audit_log(100).await.unwrap());
    let plan = h
        .admin
        .plan_revocation(&DeviceSelection {
            since: Some(Timestamp(0)),
            ..DeviceSelection::default()
        })
        .await
        .unwrap();
    assert_eq!(plan.revoke.len(), 1);
    assert_eq!(plan.held.len(), 1);
    assert_eq!(plan.held[0].device.id, owner.id);
    assert_eq!(
        (state(&h).await, h.admin.audit_log(100).await.unwrap()),
        before
    );
    // Without a criterion it would be every device.
    assert!(matches!(
        h.admin.plan_revocation(&DeviceSelection::default()).await,
        Err(Error::EmptySelection)
    ));
}

pub(crate) async fn every_criterion_narrows_the_selection(h: Harness) {
    let ana = h.device("ana-laptop", "ana").await;
    h.clock.advance(100);
    let bob = h.device("bob-laptop", "bob").await;
    let team = h
        .admin
        .create_group(GroupName::try_from("team").unwrap(), BTreeSet::new())
        .await
        .unwrap();
    let nested = h
        .admin
        .create_group(
            GroupName::try_from("nested").unwrap(),
            BTreeSet::from([team.id]),
        )
        .await
        .unwrap();
    h.admin
        .add_user_to_group(bob.owner, nested.id)
        .await
        .unwrap();
    h.clock.advance(100);
    let (invite, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::User(ana.owner),
            max_uses: Some(5),
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: InviteApproval::Required,
        })
        .await
        .unwrap();
    h.admin
        .redeem(&RedeemInvite {
            code,
            name: DeviceName::try_from("ana-phone").unwrap(),
            public_key: h.fresh_key(),
            outbound_budget: u32::MAX,
        })
        .await
        .unwrap();
    let none = DeviceSelection::default;

    let since = DeviceSelection {
        since: Some(bob.created_at),
        ..none()
    };
    assert_eq!(selected(&h, since).await, ["bob-laptop", "ana-phone"]);
    let until = DeviceSelection {
        until: Some(bob.created_at),
        ..none()
    };
    assert_eq!(selected(&h, until).await, ["ana-laptop"]);
    let by_invite = DeviceSelection {
        invite: Some(invite.id),
        ..none()
    };
    assert_eq!(selected(&h, by_invite).await, ["ana-phone"]);
    let by_owner = DeviceSelection {
        owner: Some(ana.owner),
        ..none()
    };
    assert_eq!(selected(&h, by_owner).await, ["ana-laptop", "ana-phone"]);
    let by_group = DeviceSelection {
        group: Some(team.id),
        ..none()
    };
    assert_eq!(selected(&h, by_group).await, ["bob-laptop"]);
    let pending = DeviceSelection {
        pending: true,
        ..none()
    };
    assert_eq!(selected(&h, pending).await, ["ana-phone"]);
    // Criteria add up.
    let both = DeviceSelection {
        owner: Some(ana.owner),
        since: Some(bob.created_at),
        ..none()
    };
    assert_eq!(selected(&h, both).await, ["ana-phone"]);
    let without_invite = DeviceSelection {
        without_invite: true,
        ..none()
    };
    assert_eq!(selected(&h, without_invite).await, Vec::<String>::new());
    let placeholders = DeviceSelection {
        placeholders: true,
        ..none()
    };
    assert_eq!(selected(&h, placeholders).await.len(), 3);
}

pub(crate) async fn owners_keep_a_way_in(h: Harness) {
    let everything = DeviceSelection {
        since: Some(Timestamp(0)),
        ..DeviceSelection::default()
    };
    let ana = holder(&h, "ana-laptop", "ana", Role::Owner).await;
    let bob = member(&h, "bob-laptop", "bob").await;

    // The only owner keeps every device, even one of two.
    let spare = h.device("ana-spare", "ana").await;
    let only_spare = BTreeSet::from([spare.id]);
    let done = h
        .admin
        .revoke_devices(&only_spare, "test", false)
        .await
        .unwrap();
    assert_eq!((done.revoked, done.skipped), (vec![], vec![spare.id]));

    // Two owners: one may lose everything while the other keeps a device.
    grant(&h, bob.owner, Role::Owner).await;
    let of_ana = DeviceSelection {
        owner: Some(ana.owner),
        ..DeviceSelection::default()
    };
    let plan = h.admin.plan_revocation(&of_ana).await.unwrap();
    assert_eq!(plan.ids(), BTreeSet::from([ana.id, spare.id]));
    assert!(plan.held.is_empty());

    // Not both.
    let plan = h.admin.plan_revocation(&everything).await.unwrap();
    assert_eq!(plan.revoke, []);
    assert_eq!(plan.held.len(), 3);

    // The plan is checked again when applied: bob's device went meanwhile.
    let plan = h.admin.plan_revocation(&of_ana).await.unwrap();
    h.admin.revoke_device(bob.id).await.unwrap();
    let before = state(&h).await;
    let done = h
        .admin
        .revoke_devices(&plan.ids(), "test", false)
        .await
        .unwrap();
    assert_eq!(done.revoked, []);
    assert_eq!(state(&h).await, before);

    // Only asking for it by name revokes the last ones.
    let done = h
        .admin
        .revoke_devices(&plan.ids(), "test", true)
        .await
        .unwrap();
    assert_eq!(done.revoked.len(), 2);
}

pub(crate) async fn revocations_are_audited_and_told(h: Harness) {
    let replica = h.replica().await;
    holder(&h, "ana-laptop", "ana", Role::Owner).await;
    let first = h.device("first", "mallory").await;
    let second = h.device("second", "mallory").await;
    // The other replica has its directory in memory already.
    assert!(replica.sync(first.id, None).await.is_ok());

    let devices = BTreeSet::from([first.id, second.id]);
    let done = h
        .admin
        .revoke_devices(&devices, "owner=mallory", false)
        .await
        .unwrap();
    assert_eq!(done.revoked.len(), 2);

    // What a live session does next on any replica is refused, which is
    // what ends it.
    assert!(matches!(
        replica.sync(first.id, None).await,
        Err(Error::DeviceRevoked(_) | Error::UnknownDevice(_))
    ));
    assert_eq!(
        replica
            .authenticate(second.id, &second.public_key)
            .await
            .unwrap(),
        AuthResult::Rejected(AuthRejection::Revoked)
    );

    let log = h.admin.audit_log(100).await.unwrap();
    for id in devices.iter().map(ToString::to_string) {
        assert!(
            log.iter()
                .any(|(_, actor, action, subject)| *actor == h.admin.operator()
                    && action == "device.revoke"
                    && *subject == id)
        );
    }
    assert!(
        log.iter()
            .any(|(_, _, action, subject)| action == "device.revoke_bulk"
                && subject == "2 owner=mallory")
    );

    // Doing it again finds nothing to do and leaves no trace.
    let before = (state(&h).await, h.admin.audit_log(100).await.unwrap());
    let again = h
        .admin
        .revoke_devices(&devices, "owner=mallory", false)
        .await
        .unwrap();
    assert_eq!((again.revoked.len(), again.skipped.len()), (0, 2));
    assert_eq!(
        (state(&h).await, h.admin.audit_log(100).await.unwrap()),
        before
    );
}

pub(crate) async fn the_command_line_asks_first(h: Harness) {
    let ana = holder(&h, "ana-laptop", "ana", Role::Owner).await;
    let intruder = h.device("intruder", "mallory").await;
    let before = state(&h).await;
    let args = ["device", "revoke-bulk", "--since", "2020-01-01"];

    let asked = command(&h, &args).await;
    assert!(!asked.status.success());
    assert!(stdout(&asked).contains("intruder"), "{}", stdout(&asked));
    assert!(stderr(&asked).contains("nothing was changed"));
    assert_eq!(state(&h).await, before);

    let refused = command(&h, &["device", "revoke-bulk", "--yes"]).await;
    assert!(!refused.status.success());
    assert_eq!(state(&h).await, before);

    let done = command(&h, &[&args[..], &["--yes"]].concat()).await;
    assert!(done.status.success(), "{}", stderr(&done));
    assert!(stdout(&done).contains("revoked 1 device(s)"));
    assert!(stdout(&done).contains("left alone"));
    let (devices, _) = state(&h).await;
    assert!(devices[&intruder.id].is_some());
    assert!(devices[&ana.id].is_none());

    let audit = stdout(&command(&h, &["audit"]).await);
    assert!(
        audit.contains("(operator)") && audit.contains("device.revoke_bulk"),
        "{audit}"
    );
}
