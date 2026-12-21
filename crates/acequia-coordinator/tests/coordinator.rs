//! Coordinator behaviour over a real database. Every test runs on SQLite
//! (in memory) and on Postgres when `ACEQUIA_TEST_POSTGRES` names a server
//! (`just test-postgres` starts a throwaway one).

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]

#[path = "coordinator/support.rs"]
mod support;

#[path = "coordinator/incremental.rs"]
mod incremental;

use std::collections::BTreeSet;
use std::time::Duration;

use acequia_coordinator::keys::{KeyError, OrgKeyFile};
use acequia_coordinator::model::{
    ExternalIdentity, GroupName, InviteStatus, InviteTarget, UserKind, UserName,
};
use acequia_coordinator::{
    Affected, ClaimTarget, Coordinator, Error, NetmapUpdate, NewInvite, NewInviteTarget,
    RefreshOutcome, RefreshScope,
};
use acequia_core::control::{AuthRejection, AuthResult, InviteRejection, RedeemInvite};
use acequia_core::{
    BlocklistFormat, DeviceId, DeviceName, GroupId, InviteCode, LocalId, Netmap, NetmapVersion,
    OrgDomain, Transport,
};
use acequia_dns::{Destinations, FetchConfig, Fetcher};
use incremental::{
    incremental_netmaps_match_full_recompute, large_change_sets_reload_in_full,
    pruned_log_reloads_in_full, replicas_apply_the_log_and_agree,
};
use support::{Db, Harness, ListServer};

/// Runs each test body on both backends.
macro_rules! on_every_backend {
    ($($name:ident),* $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test]
                async fn $name() {
                    let harness = super::Harness::new(super::Db::Sqlite).await.unwrap();
                    super::$name(harness).await;
                }
            )*
        }
        mod postgres {
            $(
                #[tokio::test]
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
    init_and_open,
    invite_lifecycle,
    invite_expiry_and_revocation,
    redemption_conflicts,
    random_placeholders_per_use,
    users_and_groups,
    claim_placeholder_with_new_identity,
    claim_placeholder_into_member,
    authentication,
    policy_versions,
    netmap_from_group_policy,
    nested_groups_and_forbid,
    revoke_removes_peer_by_delta,
    placeholder_merge_keeps_access,
    blocklists_produce_dns_deltas,
    sync_and_ack_lifecycle,
    replicas_agree,
    blocklist_refresh,
    blocklist_refresh_keeps_pin_on_bad_content,
    blocklist_refresh_when_due,
    concurrent_replicas,
    incremental_netmaps_match_full_recompute,
    replicas_apply_the_log_and_agree,
    pruned_log_reloads_in_full,
    large_change_sets_reload_in_full,
    affected_sets_cover_exactly_the_changed_netmaps,
);

fn group_permit(from: GroupId, to: GroupId) -> String {
    format!(
        "permit (principal in Acequia::Group::\"{from}\", \
         action == Acequia::Action::\"connect\", \
         resource in Acequia::Group::\"{to}\");\n"
    )
}

async fn group(h: &Harness, name: &str) -> GroupId {
    h.admin
        .create_group(GroupName::try_from(name).unwrap(), BTreeSet::new())
        .await
        .unwrap()
        .id
}

async fn member(h: &Harness, name: &str, groups: &[GroupId]) -> acequia_core::UserId {
    let user = h
        .admin
        .create_user(UserName::try_from(name).unwrap(), false, None)
        .await
        .unwrap();
    for &group in groups {
        h.admin.add_user_to_group(user.id, group).await.unwrap();
    }
    user.id
}

fn peers(netmap: &Netmap) -> BTreeSet<DeviceId> {
    netmap.peers.keys().copied().collect()
}

async fn init_and_open(h: Harness) {
    let org = h.admin.org().await.unwrap();
    assert_eq!(org.domain.as_str(), "acme.example");
    assert_eq!(org.public_key, h.admin.org_key());
    assert_eq!(org.revision, 0);

    let again = Coordinator::init(
        h.store.clone(),
        OrgDomain::try_from("other.example").unwrap(),
        &OrgKeyFile::from(h.dir.path().join("other.key")),
        h.clock.clone(),
    )
    .await;
    assert!(matches!(again, Err(Error::AlreadyInitialized { .. })));
    assert!(!h.dir.path().join("other.key").exists());

    let replica = h.replica().await;
    assert_eq!(replica.org_id(), h.admin.org_id());

    let foreign = OrgKeyFile::from(h.dir.path().join("foreign.key"));
    foreign
        .create(&acequia_core::OrgSigningKey::generate().unwrap())
        .unwrap();
    assert!(matches!(
        Coordinator::open(h.store.clone(), &foreign, h.clock.clone()).await,
        Err(Error::ForeignKey { .. })
    ));
    let missing = OrgKeyFile::from(h.dir.path().join("missing.key"));
    assert!(matches!(
        Coordinator::open(h.store.clone(), &missing, h.clock.clone()).await,
        Err(Error::Key(KeyError::Missing { .. }))
    ));
}

async fn invite_lifecycle(h: Harness) {
    let (invite, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::NamedPlaceholder(UserName::try_from("bob").unwrap()),
            max_uses: Some(2),
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    let bob = h.admin.user("bob").await.unwrap();
    assert_eq!(bob.kind, UserKind::Placeholder);
    assert_eq!(invite.target, InviteTarget::User(bob.id));

    // The code survives its text form, as a user would paste it.
    let code: InviteCode = code.to_string().parse().unwrap();
    let request = |name: &str, key| RedeemInvite {
        code: code.clone(),
        name: DeviceName::try_from(name).unwrap(),
        public_key: key,
        outbound_budget: u32::MAX,
    };
    let laptop_key = h.fresh_key();
    let registration = h
        .admin
        .redeem(&request("laptop", laptop_key))
        .await
        .unwrap();
    assert_eq!(registration.owner, bob.id);
    assert_eq!(registration.org_key, h.admin.org_key());
    assert_eq!(registration.domain.as_str(), "acme.example");
    let record = registration.record.verify(&h.trusted()).unwrap();
    assert_eq!(record.name.as_str(), "laptop");

    h.admin
        .redeem(&request("phone", h.fresh_key()))
        .await
        .unwrap();
    assert!(matches!(
        h.admin.redeem(&request("tablet", h.fresh_key())).await,
        Err(Error::InviteRejected(InviteRejection::Exhausted))
    ));
    // A node that lost the answer retries with the same key and name and
    // gets its registration back, even though the invite is exhausted.
    let retried = h
        .admin
        .redeem(&request("laptop", laptop_key))
        .await
        .unwrap();
    assert_eq!(retried.record.id(), registration.record.id());
    assert_eq!(retried.owner, bob.id);
    assert!(matches!(
        h.admin.redeem(&request("desktop", laptop_key)).await,
        Err(Error::DeviceKeyTaken)
    ));
    let listed = &h.admin.invites().await.unwrap()[0];
    assert_eq!(listed.uses, 2);
    assert_eq!(listed.status(h.clock_now()), InviteStatus::Exhausted);

    // Wrong secret and unknown id are indistinguishable.
    let forged: InviteCode = InviteCode::generate(code.id()).unwrap();
    let unknown = InviteCode::generate(LocalId::from([9; 16])).unwrap();
    for code in [forged, unknown] {
        let result = h
            .admin
            .redeem(&RedeemInvite {
                code,
                name: DeviceName::try_from("evil").unwrap(),
                public_key: h.fresh_key(),
                outbound_budget: u32::MAX,
            })
            .await;
        assert!(matches!(
            result,
            Err(Error::InviteRejected(InviteRejection::Invalid))
        ));
    }
}

async fn invite_expiry_and_revocation(h: Harness) {
    let (expiring, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: None,
            ttl: Duration::from_secs(60),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    h.clock.advance(60);
    assert!(matches!(
        h.admin
            .redeem(&RedeemInvite {
                code,
                name: DeviceName::try_from("late").unwrap(),
                public_key: h.fresh_key(),
                outbound_budget: u32::MAX,
            })
            .await,
        Err(Error::InviteRejected(InviteRejection::Expired))
    ));
    let (revoked, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: None,
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    h.admin.revoke_invite(revoked.id).await.unwrap();
    assert!(matches!(
        h.admin.revoke_invite(revoked.id).await,
        Err(Error::InviteAlreadyRevoked(_))
    ));
    assert!(matches!(
        h.admin
            .redeem(&RedeemInvite {
                code,
                name: DeviceName::try_from("nope").unwrap(),
                public_key: h.fresh_key(),
                outbound_budget: u32::MAX,
            })
            .await,
        Err(Error::InviteRejected(InviteRejection::Revoked))
    ));
    let statuses: Vec<_> = h
        .admin
        .invites()
        .await
        .unwrap()
        .iter()
        .map(|invite| (invite.id, invite.status(h.clock_now())))
        .collect();
    assert!(statuses.contains(&(expiring.id, InviteStatus::Expired)));
    assert!(statuses.contains(&(revoked.id, InviteStatus::Revoked)));
}

async fn redemption_conflicts(h: Harness) {
    let laptop = h.device("laptop", "alice").await;
    let (invite, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: Some(3),
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    let taken_name = h
        .admin
        .redeem(&RedeemInvite {
            code: code.clone(),
            name: DeviceName::try_from("laptop").unwrap(),
            public_key: h.fresh_key(),
            outbound_budget: u32::MAX,
        })
        .await;
    assert!(matches!(taken_name, Err(Error::DeviceNameTaken(_))));
    let taken_key = h
        .admin
        .redeem(&RedeemInvite {
            code: code.clone(),
            name: DeviceName::try_from("other").unwrap(),
            public_key: laptop.public_key,
            outbound_budget: u32::MAX,
        })
        .await;
    assert!(matches!(taken_key, Err(Error::DeviceKeyTaken)));
    // Failed redemptions do not consume uses.
    let stored = h.admin.invites().await.unwrap();
    assert_eq!(stored.iter().find(|i| i.id == invite.id).unwrap().uses, 0);

    // A revoked device frees its name and key.
    h.admin.revoke_device(laptop.id).await.unwrap();
    h.admin
        .redeem(&RedeemInvite {
            code,
            name: DeviceName::try_from("laptop").unwrap(),
            public_key: laptop.public_key,
            outbound_budget: u32::MAX,
        })
        .await
        .unwrap();
}

async fn random_placeholders_per_use(h: Harness) {
    let (_, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: None,
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    let mut owners = BTreeSet::new();
    for name in ["a", "b", "c"] {
        let registration = h
            .admin
            .redeem(&RedeemInvite {
                code: code.clone(),
                name: DeviceName::try_from(name).unwrap(),
                public_key: h.fresh_key(),
                outbound_budget: u32::MAX,
            })
            .await
            .unwrap();
        owners.insert(registration.owner);
    }
    assert_eq!(owners.len(), 3);
    let users = h.admin.users().await.unwrap();
    assert!(
        users
            .iter()
            .all(|user| user.kind == UserKind::Placeholder
                && user.name.as_str().starts_with("guest-"))
    );
}

async fn users_and_groups(h: Harness) {
    let staff = group(&h, "staff").await;
    let devs = h
        .admin
        .create_group(
            GroupName::try_from("devs").unwrap(),
            BTreeSet::from([staff]),
        )
        .await
        .unwrap();
    assert_eq!(devs.parents, BTreeSet::from([staff]));
    assert!(matches!(
        h.admin
            .create_group(GroupName::try_from("devs").unwrap(), BTreeSet::new())
            .await,
        Err(Error::GroupNameTaken(_))
    ));
    assert!(matches!(
        h.admin.nest_group(staff, devs.id).await,
        Err(Error::GroupCycle { .. })
    ));
    assert!(matches!(
        h.admin.nest_group(staff, staff).await,
        Err(Error::GroupCycle { .. })
    ));
    assert!(!h.admin.nest_group(devs.id, staff).await.unwrap());

    let alice = h
        .admin
        .create_user(
            UserName::try_from("alice").unwrap(),
            true,
            Some(ExternalIdentity {
                provider: "github".to_owned(),
                subject: "42".to_owned(),
            }),
        )
        .await
        .unwrap();
    assert!(matches!(
        h.admin
            .create_user(UserName::try_from("alice").unwrap(), false, None)
            .await,
        Err(Error::UserNameTaken(_))
    ));
    assert!(matches!(
        h.admin
            .create_user(
                UserName::try_from("other").unwrap(),
                false,
                Some(ExternalIdentity {
                    provider: "github".to_owned(),
                    subject: "42".to_owned(),
                }),
            )
            .await,
        Err(Error::IdentityTaken { .. })
    ));
    assert!(h.admin.add_user_to_group(alice.id, devs.id).await.unwrap());
    assert!(!h.admin.add_user_to_group(alice.id, devs.id).await.unwrap());
    let found = h.admin.user(&alice.id.to_string()).await.unwrap();
    assert_eq!(found.groups, BTreeSet::from([devs.id]));
    assert!(found.admin);
    let renamed = h
        .admin
        .rename_user(alice.id, UserName::try_from("alicia").unwrap())
        .await
        .unwrap();
    assert_eq!(h.admin.user("alicia").await.unwrap().id, renamed.id);
    assert!(!h.admin.set_admin(alice.id, false).await.unwrap().admin);

    let laptop = h.device("laptop", "alicia").await;
    assert!(h.admin.add_device_to_group(laptop.id, staff).await.unwrap());
    let members = h.admin.group_members(staff).await.unwrap();
    assert_eq!(members.devices, BTreeSet::from([laptop.id]));
    assert_eq!(members.groups, BTreeSet::from([devs.id]));
    assert!(matches!(
        h.admin.delete_user(alice.id).await,
        Err(Error::UserOwnsDevices { count: 1, .. })
    ));

    // Deleting a group removes its memberships and nesting.
    h.admin.delete_group(devs.id).await.unwrap();
    assert!(h.admin.user("alicia").await.unwrap().groups.is_empty());
    assert!(matches!(
        h.admin.group("devs").await,
        Err(Error::UnknownGroup(_))
    ));

    h.admin.revoke_device(laptop.id).await.unwrap();
    h.admin.delete_user(alice.id).await.unwrap();
    assert_eq!(h.admin.devices().await.unwrap(), Vec::new());
}

async fn claim_placeholder_with_new_identity(h: Harness) {
    let laptop = h.device("laptop", "guest").await;
    let guest = h.admin.user("guest").await.unwrap();
    let identity = ExternalIdentity {
        provider: "google".to_owned(),
        subject: "abc".to_owned(),
    };
    let user = h
        .admin
        .claim_placeholder(
            guest.id,
            ClaimTarget::Identity {
                identity: identity.clone(),
                name: Some(UserName::try_from("carol").unwrap()),
            },
        )
        .await
        .unwrap();
    assert_eq!(user.id, guest.id);
    assert_eq!(user.name.as_str(), "carol");
    assert_eq!(
        user.kind,
        UserKind::Member {
            identity: Some(identity)
        }
    );
    assert_eq!(h.admin.device("laptop").await.unwrap().owner, laptop.owner);
    assert!(matches!(
        h.admin
            .claim_placeholder(guest.id, ClaimTarget::User(guest.id))
            .await,
        Err(Error::NotPlaceholder(_))
    ));
}

async fn claim_placeholder_into_member(h: Harness) {
    let devs = group(&h, "devs").await;
    let ops = group(&h, "ops").await;
    let dana = member(&h, "dana", &[devs]).await;
    h.device("desk", "dana").await;
    let phone = h.device("phone", "guest").await;
    let guest = h.admin.user("guest").await.unwrap();
    h.admin.add_user_to_group(guest.id, ops).await.unwrap();
    // A pending invite for the placeholder follows it.
    let (invite, _) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::User(guest.id),
            max_uses: None,
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    // A placeholder cannot absorb another one.
    let other = h.device("other", "guest2").await;
    assert!(matches!(
        h.admin
            .claim_placeholder(guest.id, ClaimTarget::User(other.owner))
            .await,
        Err(Error::PlaceholderTarget(_))
    ));

    let user = h
        .admin
        .claim_placeholder(guest.id, ClaimTarget::User(dana))
        .await
        .unwrap();
    assert_eq!(user.id, dana);
    assert_eq!(user.groups, BTreeSet::from([devs, ops]));
    assert_eq!(h.admin.device("phone").await.unwrap().owner, dana);
    assert_eq!(phone.id, h.admin.device("phone").await.unwrap().id);
    assert!(matches!(
        h.admin.user("guest").await,
        Err(Error::UnknownUser(_))
    ));
    let invite = h
        .admin
        .invites()
        .await
        .unwrap()
        .into_iter()
        .find(|i| i.id == invite.id)
        .unwrap();
    assert_eq!(invite.target, InviteTarget::User(dana));

    // Logging in with an account bound to a member merges into it too.
    h.admin
        .create_user(
            UserName::try_from("erin").unwrap(),
            false,
            Some(ExternalIdentity {
                provider: "oidc".to_owned(),
                subject: "erin".to_owned(),
            }),
        )
        .await
        .unwrap();
    let merged = h
        .admin
        .claim_placeholder(
            other.owner,
            ClaimTarget::Identity {
                identity: ExternalIdentity {
                    provider: "oidc".to_owned(),
                    subject: "erin".to_owned(),
                },
                name: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(merged.name.as_str(), "erin");
    assert_eq!(h.admin.device("other").await.unwrap().owner, merged.id);
}

async fn authentication(h: Harness) {
    let laptop = h.device("laptop", "alice").await;
    match h
        .admin
        .authenticate(laptop.id, &laptop.public_key)
        .await
        .unwrap()
    {
        AuthResult::Accepted { record, owner } => {
            assert_eq!(owner, laptop.owner);
            assert_eq!(record.verify(&h.trusted()).unwrap().id, laptop.id);
        }
        AuthResult::Rejected(reason) => panic!("rejected: {reason:?}"),
    }
    assert_eq!(
        h.admin
            .authenticate(laptop.id, &h.fresh_key())
            .await
            .unwrap(),
        AuthResult::Rejected(AuthRejection::KeyMismatch)
    );
    let unknown = DeviceId::new(h.admin.org_id(), LocalId::from([7; 16]));
    assert_eq!(
        h.admin
            .authenticate(unknown, &laptop.public_key)
            .await
            .unwrap(),
        AuthResult::Rejected(AuthRejection::UnknownDevice)
    );
    h.admin.revoke_device(laptop.id).await.unwrap();
    assert_eq!(
        h.admin
            .authenticate(laptop.id, &laptop.public_key)
            .await
            .unwrap(),
        AuthResult::Rejected(AuthRejection::Revoked)
    );
}

async fn policy_versions(h: Harness) {
    assert!(h.admin.policy().await.unwrap().is_none());
    assert!(matches!(
        h.admin.set_policy("permit (principal ==").await,
        Err(Error::InvalidPolicy(_))
    ));
    assert!(h.admin.policy().await.unwrap().is_none());
    let all = group(&h, "all").await;
    member(&h, "alice", &[all]).await;
    h.device("a", "alice").await;
    h.device("b", "alice").await;
    let first = h.admin.set_policy(&group_permit(all, all)).await.unwrap();
    assert_eq!(first.version, 1);
    let second = h.admin.set_policy("// deny all\n").await.unwrap();
    assert_eq!(second.version, 2);
    assert_eq!(h.admin.policy().await.unwrap().unwrap(), second);
    let report = h.admin.check_policy(&group_permit(all, all)).await.unwrap();
    assert_eq!(report.devices, 2);
    assert_eq!(report.connected, 2);
    assert_eq!(report.peer_entries, 2);
    assert_eq!(report.rules, 2);
    // Checking does not save.
    assert_eq!(h.admin.policy().await.unwrap().unwrap().version, 2);
}

async fn netmap_from_group_policy(h: Harness) {
    let devs = group(&h, "devs").await;
    let servers = group(&h, "servers").await;
    member(&h, "alice", &[devs]).await;
    member(&h, "ops", &[servers]).await;
    let laptop = h.device("laptop", "alice").await;
    let server = h.device("server", "ops").await;
    let other = h.device("printer", "nobody").await;

    // No policy: nobody reaches anybody.
    assert!(h.admin.netmap(laptop.id).await.unwrap().peers.is_empty());

    let policy = format!(
        "@protocol(\"tcp\")\n@ports(\"22\")\n{}",
        group_permit(devs, servers)
    );
    h.admin.set_policy(&policy).await.unwrap();
    // The server may be reached but reaches no one: its netmap holds no
    // peer; the laptop arrives with its connection, with the rules that
    // admit it.
    let server_map = h.admin.netmap(server.id).await.unwrap();
    assert!(server_map.peers.is_empty());
    let (peer, rules) = h
        .admin
        .connect(laptop.id, server.id)
        .await
        .unwrap()
        .unwrap();
    let mut admitted = server_map.clone();
    admitted.peers.insert(laptop.id, peer.clone());
    admitted.rules.extend(rules);
    assert!(admitted.admits(laptop.id, Transport::Tcp(22)));
    assert!(!admitted.admits(laptop.id, Transport::Tcp(23)));
    assert!(!admitted.admits(laptop.id, Transport::Udp(22)));
    assert!(!admitted.admits(other.id, Transport::Tcp(22)));
    assert_eq!(h.admin.connect(other.id, server.id).await.unwrap(), None);
    assert_eq!(h.admin.connect(server.id, laptop.id).await.unwrap(), None);
    assert_eq!(peer.owner, Some(laptop.owner));
    assert_eq!(peer.groups, BTreeSet::from([devs]));
    assert_eq!(peer.endpoints, Vec::<std::net::SocketAddr>::new());
    admitted.verify(&h.trusted()).unwrap();

    let laptop_map = h.admin.netmap(laptop.id).await.unwrap();
    assert_eq!(peers(&laptop_map), BTreeSet::from([server.id]));
    // The names of the peer's owner and groups travel with it, and
    // nothing else of the directory.
    assert_eq!(laptop_map.names.user(server.owner), Some("ops"));
    assert_eq!(laptop_map.names.group(servers), Some("servers"));
    assert_eq!(laptop_map.names.users.len(), 1);
    assert_eq!(laptop_map.names.groups.len(), 1);
    assert_eq!(laptop_map.names.account.as_deref(), Some("alice"));
    assert!(laptop_map.rules.is_empty());
    assert!(h.admin.netmap(other.id).await.unwrap().peers.is_empty());
    assert_eq!(
        laptop_map.version,
        NetmapVersion(h.admin.org().await.unwrap().revision)
    );
    let all = h.admin.netmaps().await.unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[&server.id], server_map);
}

async fn nested_groups_and_forbid(h: Harness) {
    let everyone = group(&h, "everyone").await;
    let devs = h
        .admin
        .create_group(
            GroupName::try_from("devs").unwrap(),
            BTreeSet::from([everyone]),
        )
        .await
        .unwrap()
        .id;
    let contractors = group(&h, "contractors").await;
    member(&h, "alice", &[devs]).await;
    member(&h, "bob", &[devs, contractors]).await;
    member(&h, "carol", &[everyone]).await;
    let a = h.device("a", "alice").await;
    let b = h.device("b", "bob").await;
    let c = h.device("c", "carol").await;
    let policy = format!(
        "{}forbid (principal in Acequia::Group::\"{contractors}\", action, resource);\n",
        group_permit(everyone, everyone)
    );
    h.admin.set_policy(&policy).await.unwrap();

    let c_map = h.admin.netmap(c.id).await.unwrap();
    // Nested membership grants alice access; bob may still be reached.
    assert_eq!(peers(&c_map), BTreeSet::from([a.id, b.id]));
    assert!(h.admin.connect(a.id, c.id).await.unwrap().is_some());
    assert_eq!(h.admin.connect(b.id, c.id).await.unwrap(), None);
    assert_eq!(c_map.peers[&a.id].groups, BTreeSet::from([devs, everyone]));
    // The contractor reaches no one but is still reachable.
    let b_map = h.admin.netmap(b.id).await.unwrap();
    assert!(b_map.peers.is_empty());
    assert!(h.admin.connect(a.id, b.id).await.unwrap().is_some());
    assert!(h.admin.connect(c.id, b.id).await.unwrap().is_some());
}

async fn revoke_removes_peer_by_delta(h: Harness) {
    let all = group(&h, "all").await;
    member(&h, "alice", &[all]).await;
    let a = h.device("a", "alice").await;
    let b = h.device("b", "alice").await;
    h.admin.set_policy(&group_permit(all, all)).await.unwrap();

    let NetmapUpdate::Snapshot(first) = h.admin.sync(a.id, None).await.unwrap() else {
        panic!("first sync must be a snapshot");
    };
    assert_eq!(peers(&first), BTreeSet::from([b.id]));
    h.admin.ack(a.id, first.version).await.unwrap();

    h.admin.revoke_device(b.id).await.unwrap();
    let NetmapUpdate::Delta(delta) = h.admin.sync(a.id, Some(first.version)).await.unwrap() else {
        panic!("expected a delta");
    };
    assert_eq!(delta.removed, vec![b.id]);
    assert_eq!(delta.upserts, Vec::new());
    assert_eq!(delta.rules, Some(BTreeSet::new()));
    let mut netmap = *first;
    netmap.apply(*delta, &h.trusted()).unwrap();
    assert!(netmap.peers.is_empty());

    assert!(matches!(
        h.admin.sync(b.id, None).await,
        Err(Error::DeviceRevoked(_))
    ));
    assert!(matches!(
        h.admin.netmap(b.id).await,
        Err(Error::DeviceRevoked(_))
    ));
}

async fn placeholder_merge_keeps_access(h: Harness) {
    let devs = group(&h, "devs").await;
    let dana = member(&h, "dana", &[devs]).await;
    let desk = h.device("desk", "dana").await;
    let phone = h.device("phone", "guest").await;
    h.admin.set_policy(&group_permit(devs, devs)).await.unwrap();
    // The placeholder is in no group: its phone reaches no one.
    assert!(h.admin.netmap(phone.id).await.unwrap().peers.is_empty());

    let NetmapUpdate::Snapshot(before) = h.admin.sync(desk.id, None).await.unwrap() else {
        panic!("expected a snapshot");
    };
    h.admin
        .claim_placeholder(phone.owner, ClaimTarget::User(dana))
        .await
        .unwrap();
    let NetmapUpdate::Delta(delta) = h.admin.sync(desk.id, Some(before.version)).await.unwrap()
    else {
        panic!("expected a delta");
    };
    assert_eq!(delta.upserts.len(), 1);
    assert_eq!(delta.upserts[0].record.id(), phone.id);
    assert_eq!(delta.upserts[0].owner, Some(dana));
    assert_eq!(
        peers(&h.admin.netmap(phone.id).await.unwrap()),
        BTreeSet::from([desk.id])
    );
}

async fn blocklists_produce_dns_deltas(h: Harness) {
    let kids = group(&h, "kids").await;
    let family = h
        .admin
        .create_group(GroupName::try_from("family").unwrap(), BTreeSet::new())
        .await
        .unwrap()
        .id;
    h.admin.nest_group(kids, family).await.unwrap();
    member(&h, "tim", &[kids]).await;
    let tablet = h.device("tablet", "tim").await;
    let laptop = h.device("laptop", "mum").await;

    let NetmapUpdate::Snapshot(first) = h.admin.sync(tablet.id, None).await.unwrap() else {
        panic!("expected a snapshot");
    };
    assert!(first.dns.blocklists.is_empty());

    // A pin on the parent group reaches members of nested groups.
    h.admin
        .assign_blocklist(
            family,
            "https://lists.example/ads.txt",
            BlocklistFormat::Domains,
            Some([1; 32]),
        )
        .await
        .unwrap();
    // An unpinned source is not sent to nodes.
    h.admin
        .assign_blocklist(
            kids,
            "https://lists.example/new.txt",
            BlocklistFormat::Hosts,
            None,
        )
        .await
        .unwrap();
    let NetmapUpdate::Delta(delta) = h.admin.sync(tablet.id, Some(first.version)).await.unwrap()
    else {
        panic!("expected a delta");
    };
    assert!(delta.upserts.is_empty() && delta.removed.is_empty() && delta.rules.is_none());
    let dns = delta.dns.clone().unwrap();
    assert_eq!(dns.blocklists.len(), 1);
    assert_eq!(dns.blocklists.first().unwrap().blake3, [1; 32]);
    h.admin.ack(tablet.id, delta.version).await.unwrap();
    assert!(
        h.admin
            .netmap(laptop.id)
            .await
            .unwrap()
            .dns
            .blocklists
            .is_empty()
    );

    // Re-pinning changes the hash; unassigning removes the list.
    h.admin
        .assign_blocklist(
            family,
            "https://lists.example/ads.txt",
            BlocklistFormat::Domains,
            Some([2; 32]),
        )
        .await
        .unwrap();
    let NetmapUpdate::Delta(second) = h.admin.sync(tablet.id, Some(delta.version)).await.unwrap()
    else {
        panic!("expected a delta");
    };
    assert_eq!(
        second.dns.unwrap().blocklists.first().unwrap().blake3,
        [2; 32]
    );
    assert!(
        h.admin
            .unassign_blocklist(family, "https://lists.example/ads.txt")
            .await
            .unwrap()
    );
    assert!(
        h.admin
            .netmap(tablet.id)
            .await
            .unwrap()
            .dns
            .blocklists
            .is_empty()
    );
    assert!(matches!(
        h.admin
            .assign_blocklist(family, "ftp://x", BlocklistFormat::Hosts, None)
            .await,
        Err(Error::InvalidBlocklist(_))
    ));
}

async fn sync_and_ack_lifecycle(h: Harness) {
    let all = group(&h, "all").await;
    member(&h, "alice", &[all]).await;
    let a = h.device("a", "alice").await;
    h.device("b", "alice").await;
    h.admin.set_policy(&group_permit(all, all)).await.unwrap();

    let NetmapUpdate::Snapshot(snapshot) = h.admin.sync(a.id, None).await.unwrap() else {
        panic!("expected a snapshot");
    };
    // Holding the sent version counts as received even before the ack.
    assert_eq!(
        h.admin.sync(a.id, Some(snapshot.version)).await.unwrap(),
        NetmapUpdate::Current(snapshot.version)
    );
    // Unrelated changes bump the revision but leave this netmap alone.
    group(&h, "unrelated").await;
    assert_eq!(
        h.admin.sync(a.id, Some(snapshot.version)).await.unwrap(),
        NetmapUpdate::Current(snapshot.version)
    );
    h.admin.ack(a.id, snapshot.version).await.unwrap();
    assert!(matches!(
        h.admin.ack(a.id, NetmapVersion(9_999)).await,
        Err(Error::UnknownNetmapVersion { .. })
    ));
    // An unknown version gets a snapshot.
    assert!(matches!(
        h.admin
            .sync(a.id, Some(NetmapVersion(9_999)))
            .await
            .unwrap(),
        NetmapUpdate::Snapshot(_)
    ));

    // A lost delta: the node still holds the acked version and gets the
    // whole change again.
    h.device("c", "alice").await;
    let NetmapUpdate::Delta(lost) = h.admin.sync(a.id, Some(snapshot.version)).await.unwrap()
    else {
        panic!("expected a delta");
    };
    let NetmapUpdate::Delta(again) = h.admin.sync(a.id, Some(snapshot.version)).await.unwrap()
    else {
        panic!("expected the delta again");
    };
    assert_eq!(lost, again);
    let payload = NetmapUpdate::Delta(again).into_payload();
    assert!(matches!(
        payload,
        Some(acequia_core::control::NetmapPayload::Delta(_))
    ));
}

async fn replicas_agree(h: Harness) {
    let all = group(&h, "all").await;
    member(&h, "alice", &[all]).await;
    let a = h.device("a", "alice").await;
    let b = h.device("b", "alice").await;
    h.admin.set_policy(&group_permit(all, all)).await.unwrap();
    let replica = h.replica().await;
    assert_eq!(
        h.admin.netmap(a.id).await.unwrap(),
        replica.netmap(a.id).await.unwrap()
    );

    // Sent by one replica, continued by the other with a delta.
    let NetmapUpdate::Snapshot(first) = h.admin.sync(a.id, None).await.unwrap() else {
        panic!("expected a snapshot");
    };
    replica.ack(a.id, first.version).await.unwrap();
    // A change made through the replica invalidates the other's cache.
    replica.revoke_device(b.id).await.unwrap();
    let NetmapUpdate::Delta(delta) = h.admin.sync(a.id, Some(first.version)).await.unwrap() else {
        panic!("expected a delta");
    };
    assert_eq!(delta.removed, vec![b.id]);
}

/// A fetcher admitting any destination: the list server is on loopback.
fn local_fetcher(h: &Harness) -> Fetcher {
    Fetcher::new(FetchConfig {
        destinations: Destinations::Any,
        ..FetchConfig::new(h.dir.path().join("cache"))
    })
    .unwrap()
}

async fn blocklist_refresh(h: Harness) {
    let kids = group(&h, "kids").await;
    member(&h, "tim", &[kids]).await;
    let tablet = h.device("tablet", "tim").await;
    let server = ListServer::start(b"ads.example\ntracker.example\n").await;
    let fetcher = local_fetcher(&h);

    h.admin
        .assign_blocklist(kids, &server.url, BlocklistFormat::Domains, None)
        .await
        .unwrap();
    let NetmapUpdate::Snapshot(first) = h.admin.sync(tablet.id, None).await.unwrap() else {
        panic!("expected a snapshot");
    };
    assert!(first.dns.blocklists.is_empty());

    let report = h
        .admin
        .refresh_blocklists(&fetcher, RefreshScope::All)
        .await
        .unwrap();
    assert!(report.changed());
    let expected = *blake3::hash(b"ads.example\ntracker.example\n").as_bytes();
    assert!(matches!(
        report.sources[0].outcome,
        RefreshOutcome::Pinned { blake3, assignments: 1 } if blake3 == expected
    ));
    let NetmapUpdate::Delta(delta) = h.admin.sync(tablet.id, Some(first.version)).await.unwrap()
    else {
        panic!("expected a DNS delta");
    };
    let pinned = delta.dns.clone().unwrap().blocklists;
    assert_eq!(pinned.first().unwrap().blake3, expected);
    assert_eq!(pinned.first().unwrap().url, server.url);

    // Same content: nothing changes, not even the revision.
    let revision = h.admin.org().await.unwrap().revision;
    let report = h
        .admin
        .refresh_blocklists(&fetcher, RefreshScope::All)
        .await
        .unwrap();
    assert!(matches!(
        report.sources[0].outcome,
        RefreshOutcome::Unchanged
    ));
    assert_eq!(h.admin.org().await.unwrap().revision, revision);
    assert_eq!(
        h.admin.sync(tablet.id, Some(delta.version)).await.unwrap(),
        NetmapUpdate::Current(delta.version)
    );

    // Not due yet; due after a day.
    let report = h
        .admin
        .refresh_blocklists(
            &fetcher,
            RefreshScope::Due(acequia_coordinator::BLOCKLIST_REFRESH_INTERVAL),
        )
        .await
        .unwrap();
    assert!(report.sources.is_empty());
}

async fn blocklist_refresh_keeps_pin_on_bad_content(h: Harness) {
    let kids = group(&h, "kids").await;
    member(&h, "tim", &[kids]).await;
    let tablet = h.device("tablet", "tim").await;
    let server = ListServer::start(b"ads.example\n").await;
    let fetcher = local_fetcher(&h);
    h.admin
        .assign_blocklist(kids, &server.url, BlocklistFormat::Domains, None)
        .await
        .unwrap();
    let first = h
        .admin
        .refresh_blocklists(&fetcher, RefreshScope::All)
        .await
        .unwrap();
    assert!(first.changed());
    let expected = *blake3::hash(b"ads.example\n").as_bytes();
    let NetmapUpdate::Snapshot(before) = h.admin.sync(tablet.id, None).await.unwrap() else {
        panic!("expected a snapshot");
    };

    // Failures and empty content keep the pin.
    server.serve(404, b"gone");
    let report = h
        .admin
        .refresh_blocklists(&fetcher, RefreshScope::All)
        .await
        .unwrap();
    assert!(matches!(
        report.sources[0].outcome,
        RefreshOutcome::Failed(_)
    ));
    server.serve(200, b"<html>maintenance</html>\n");
    let report = h
        .admin
        .refresh_blocklists(&fetcher, RefreshScope::Url(server.url.clone()))
        .await
        .unwrap();
    assert!(matches!(report.sources[0].outcome, RefreshOutcome::Empty));
    assert_eq!(
        h.admin
            .netmap(tablet.id)
            .await
            .unwrap()
            .dns
            .blocklists
            .first()
            .unwrap()
            .blake3,
        expected
    );

    assert_eq!(
        h.admin.sync(tablet.id, Some(before.version)).await.unwrap(),
        NetmapUpdate::Current(before.version)
    );
}

async fn blocklist_refresh_when_due(h: Harness) {
    let kids = group(&h, "kids").await;
    member(&h, "tim", &[kids]).await;
    let tablet = h.device("tablet", "tim").await;
    let server = ListServer::start(b"ads.example\n").await;
    let fetcher = local_fetcher(&h);
    h.admin
        .assign_blocklist(kids, &server.url, BlocklistFormat::Domains, None)
        .await
        .unwrap();
    h.admin
        .refresh_blocklists(&fetcher, RefreshScope::All)
        .await
        .unwrap();
    let NetmapUpdate::Snapshot(before) = h.admin.sync(tablet.id, None).await.unwrap() else {
        panic!("expected a snapshot");
    };

    // New content is pinned and reaches the node as a delta once due.
    server.serve(200, b"ads.example\nnew.example\n");
    h.clock.advance(23 * 3600);
    let report = h
        .admin
        .refresh_blocklists(
            &fetcher,
            RefreshScope::Due(acequia_coordinator::BLOCKLIST_REFRESH_INTERVAL),
        )
        .await
        .unwrap();
    assert!(report.sources.is_empty());
    h.clock.advance(3600);
    let report = h
        .admin
        .refresh_blocklists(
            &fetcher,
            RefreshScope::Due(acequia_coordinator::BLOCKLIST_REFRESH_INTERVAL),
        )
        .await
        .unwrap();
    assert!(report.changed());
    let NetmapUpdate::Delta(next) = h.admin.sync(tablet.id, Some(before.version)).await.unwrap()
    else {
        panic!("expected a DNS delta");
    };
    assert_eq!(
        next.dns.unwrap().blocklists.first().unwrap().blake3,
        *blake3::hash(b"ads.example\nnew.example\n").as_bytes()
    );
}

async fn concurrent_replicas(h: Harness) {
    let (_, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: Duration::from_hours(1),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    // Replicas run in spawned tasks: their futures must be `Send`.
    let replicas = [
        std::sync::Arc::new(h.replica().await),
        std::sync::Arc::new(h.replica().await),
        std::sync::Arc::new(h.replica().await),
    ];
    let tasks: Vec<_> = replicas
        .iter()
        .enumerate()
        .map(|(n, replica)| {
            let replica = std::sync::Arc::clone(replica);
            let request = RedeemInvite {
                code: code.clone(),
                name: DeviceName::try_from(format!("racer{n}")).unwrap(),
                public_key: h.fresh_key(),
                outbound_budget: u32::MAX,
            };
            tokio::spawn(async move { replica.redeem(&request).await })
        })
        .collect();
    let mut registered = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => registered += 1,
            Err(Error::InviteRejected(InviteRejection::Exhausted)) => {}
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert_eq!(
        registered, 1,
        "a single-use invite registered {registered} devices"
    );

    // Concurrent directory writes get distinct, gapless revisions.
    let before = h.admin.org().await.unwrap().revision;
    let tasks: Vec<_> = replicas
        .iter()
        .enumerate()
        .map(|(n, replica)| {
            let replica = std::sync::Arc::clone(replica);
            tokio::spawn(async move {
                replica
                    .create_group(
                        GroupName::try_from(format!("g{n}")).unwrap(),
                        BTreeSet::new(),
                    )
                    .await
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(h.admin.org().await.unwrap().revision, before + 3);
}

impl Harness {
    fn clock_now(&self) -> acequia_coordinator::model::Timestamp {
        use acequia_coordinator::model::Clock as _;
        self.clock.now()
    }
}

/// Devices whose netmap differs between two sets of netmaps, versions aside.
fn changed_netmaps(
    before: &std::collections::BTreeMap<DeviceId, Netmap>,
    after: &std::collections::BTreeMap<DeviceId, Netmap>,
) -> BTreeSet<DeviceId> {
    let content = |netmap: &Netmap| Netmap {
        version: NetmapVersion(0),
        ..netmap.clone()
    };
    before
        .keys()
        .chain(after.keys())
        .filter(|device| before.get(device).map(content) != after.get(device).map(content))
        .copied()
        .collect()
}

async fn affected_sets_cover_exactly_the_changed_netmaps(h: Harness) {
    let ops = group(&h, "ops").await;
    member(&h, "alice", &[ops]).await;
    member(&h, "bob", &[]).await;
    let a = h.device("a", "alice").await;
    let b = h.device("b", "alice").await;
    let c = h.device("c", "bob").await;
    h.admin.set_policy(&group_permit(ops, ops)).await.unwrap();

    let mut netmaps = h.admin.netmaps().await.unwrap();
    let mut revision = h.admin.org().await.unwrap().revision;
    // A span the cache never saw move in place is unknown.
    assert_eq!(h.admin.affected_since(0).await.unwrap().1, Affected::All);

    // One step at a time: what changed, and the affected set the cache
    // reports for it.
    let steps: Vec<(&str, BTreeSet<DeviceId>)> = vec![
        // A device nobody holds: only itself.
        ("rename c", BTreeSet::from([c.id])),
        // A device held by b: itself and b.
        ("rename a", BTreeSet::from([a.id, b.id])),
        // Their owner renamed: whoever holds her devices gets the name.
        ("rename alice", BTreeSet::from([a.id, b.id])),
        // Bob joins ops: his device and everyone who now reaches it.
        ("bob joins ops", BTreeSet::from([a.id, b.id, c.id])),
        // A blocklist pinned on ops: its members' DNS.
        ("pin a blocklist", BTreeSet::from([a.id, b.id, c.id])),
        // Their group renamed: whoever holds a member gets the name.
        ("rename ops", BTreeSet::from([a.id, b.id, c.id])),
    ];
    for (step, expected) in steps {
        match step {
            "rename c" => {
                h.admin
                    .rename_device(c.id, DeviceName::try_from("c2").unwrap())
                    .await
                    .unwrap();
            }
            "rename a" => {
                h.admin
                    .rename_device(a.id, DeviceName::try_from("a2").unwrap())
                    .await
                    .unwrap();
            }
            "rename alice" => {
                let alice = h.admin.user("alice").await.unwrap();
                h.admin
                    .rename_user(alice.id, UserName::try_from("alicia").unwrap())
                    .await
                    .unwrap();
            }
            "rename ops" => {
                h.admin
                    .rename_group(ops, GroupName::try_from("operaciones").unwrap())
                    .await
                    .unwrap();
            }
            "bob joins ops" => {
                let bob = h.admin.user("bob").await.unwrap();
                h.admin.add_user_to_group(bob.id, ops).await.unwrap();
            }
            _ => {
                h.admin
                    .assign_blocklist(
                        ops,
                        "https://lists.example/ads.txt",
                        BlocklistFormat::Domains,
                        Some([7; 32]),
                    )
                    .await
                    .unwrap();
            }
        }
        let (through, affected) = h.admin.affected_since(revision).await.unwrap();
        assert_eq!(affected, Affected::Devices(expected.clone()), "{step}");
        let current = h.admin.netmaps().await.unwrap();
        let changed = changed_netmaps(&netmaps, &current);
        assert!(
            changed.iter().all(|&device| affected.contains(device)),
            "{step}: {changed:?} not all affected"
        );
        assert_eq!(through, h.admin.org().await.unwrap().revision, "{step}");
        netmaps = current;
        revision = through;
    }
    // Nothing moved since: nobody is affected.
    assert_eq!(
        h.admin.affected_since(revision).await.unwrap().1,
        Affected::Devices(BTreeSet::new())
    );
}
