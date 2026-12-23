//! How long the audit log and the history are kept.

use std::time::Duration;

use acequia_coordinator::{Pruned, Retention};
use acequia_core::control::admin::{AdminCall, AdminReply, Change, Role, Submitted};

use crate::support::{Harness, ManualClock};
use crate::{grant, holder};

const DAY: i64 = 86_400;

/// The numbers of the policy versions kept, newest first.
async fn versions(h: &Harness) -> Vec<u64> {
    let AdminReply::History(versions) = h
        .admin
        .operator_view(AdminCall::History {
            before: None,
            rule: None,
            author: None,
        })
        .await
        .unwrap()
    else {
        panic!("not a history");
    };
    versions.iter().map(|version| version.version).collect()
}

async fn keeping(h: &Harness, days: u64) -> acequia_coordinator::Coordinator<ManualClock> {
    let kept = Some(Duration::from_hours(days * 24));
    h.replica().await.with_retention(Retention {
        audit: kept,
        history: kept,
    })
}

pub(crate) async fn records_are_kept_unless_told_otherwise(h: Harness) {
    let ana = holder(&h, "ana-laptop", "ana", Role::Owner).await;
    grant(&h, ana.owner, Role::Auditor).await;
    h.admin
        .leave(h.device("gone", "bob").await.id)
        .await
        .unwrap();
    let before = (versions(&h).await, h.admin.audit_log(100).await.unwrap());
    assert!(!before.0.is_empty() && !before.1.is_empty());
    h.clock.advance(20 * 365 * DAY);
    assert_eq!(h.admin.sweep_records().await.unwrap(), Pruned::default());
    assert_eq!(
        (versions(&h).await, h.admin.audit_log(100).await.unwrap()),
        before
    );
}

pub(crate) async fn records_past_their_retention_go(h: Harness) {
    let keeper = keeping(&h, 60).await;
    let other = keeping(&h, 60).await;
    let ana = holder(&h, "ana-laptop", "ana", Role::NetworkAdmin).await;
    let bob = holder(&h, "bob-laptop", "bob", Role::NetworkAdmin).await;
    h.admin
        .leave(h.device("old", "eve").await.id)
        .await
        .unwrap();
    let old = versions(&h).await;

    // A request started from the version of now, still pending later.
    h.clock.advance(50 * DAY);
    grant(&h, bob.owner, Role::Auditor).await;
    let settings = AdminCall::Settings;
    let AdminReply::Settings(mut settings) = h.admin.operator_view(settings).await.unwrap() else {
        panic!("not the settings");
    };
    settings.request_expiry_secs = 90 * 86_400;
    h.admin
        .admin(
            holder(&h, "root-laptop", "root", Role::Owner).await.id,
            AdminCall::SettingsSet { settings },
            &|_| false,
        )
        .await
        .result
        .unwrap();
    let base = versions(&h).await[0];
    let reply = h
        .admin
        .admin(
            ana.id,
            AdminCall::Submit {
                change: Change::RuleCreate(crate::allow(ana.id, bob.id)),
                base_version: base,
                note: String::new(),
            },
            &|_| false,
        )
        .await
        .result
        .unwrap();
    assert!(
        matches!(reply, AdminReply::Submitted(Submitted::Requested { .. })),
        "{reply:?}"
    );
    grant(&h, ana.owner, Role::Auditor).await;
    let recent = versions(&h).await[0];
    h.admin
        .leave(h.device("new", "eve").await.id)
        .await
        .unwrap();

    // 70 days after the first records, 20 after the others.
    h.clock.advance(20 * DAY);
    let (first, second) = tokio::join!(keeper.sweep_records(), other.sweep_records());
    let (first, second) = (first.unwrap(), second.unwrap());
    assert_eq!(first.audit + second.audit, 1);
    assert_eq!(first.versions + second.versions, old.len() as u64);
    let left = versions(&h).await;
    assert!(old.iter().all(|version| !left.contains(version)));
    assert!(left.contains(&base) && left.contains(&recent));
    let subjects: Vec<String> = h
        .admin
        .audit_log(100)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, _, action, _)| action)
        .collect();
    assert!(subjects.contains(&"device.leave".to_owned()));

    // 120 days after: past the retention, but the request still waits.
    h.clock.advance(50 * DAY);
    let pruned = keeper.sweep_records().await.unwrap();
    assert!(pruned.audit > 0);
    assert_eq!(pruned.requests, 0);
    let left = versions(&h).await;
    assert!(left.contains(&base) && left.contains(&recent));

    // Once it expired and that is past too, only the newest version stays.
    h.clock.advance(45 * DAY);
    h.admin.expire_requests().await.unwrap();
    h.clock.advance(61 * DAY);
    let pruned = keeper.sweep_records().await.unwrap();
    assert_eq!(pruned.requests, 1);
    keeper.sweep_records().await.unwrap();
    let AdminReply::Roles(roles) = h.admin.operator_view(AdminCall::Roles).await.unwrap() else {
        panic!("not the roles");
    };
    assert!(!roles.is_empty());
    assert_eq!(versions(&h).await, [recent]);
    // The next change still gets the next number.
    grant(&h, bob.owner, Role::Owner).await;
    assert_eq!(versions(&h).await[0], recent + 1);
}
