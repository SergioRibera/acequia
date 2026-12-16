//! Latency of the admin API at 10 000 devices: preview (impact), explain,
//! direct apply and a scheduled boundary, measured through
//! [`Coordinator::admin`] (everything a session does but the transport).
//! Ignored by default; run with
//! `cargo test --release -p acequia-coordinator --test admin_scale -- --ignored --nocapture`.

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
use std::time::{Duration, Instant};

use acequia_coordinator::model::{GroupName, UserName};
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::control::RedeemInvite;
use acequia_core::control::admin::{
    AdminCall, AdminReply, Change, Effect, Member, PortRule, Role, RuleSpec, ScheduleSpec,
    Selector, Target,
};
use acequia_core::{DeviceId, DeviceName, DevicePublicKey, GroupId, PortRange, Protocol};
use support::{Db, Harness, ManualClock};

const USERS: usize = 2_000;
const DEVICES_PER_USER: usize = 5;
const GROUPS: usize = 40;
const RUNS: usize = 20;

fn rule(name: &str, who: Target, to: Target, port: Option<u16>) -> RuleSpec {
    RuleSpec {
        name: name.to_owned(),
        description: String::new(),
        effect: Effect::Allow,
        enabled: true,
        who: Selector {
            any_of: vec![who],
            except: Vec::new(),
        },
        reaches: Selector {
            any_of: vec![to],
            except: Vec::new(),
        },
        ports: port
            .map(|port| vec![PortRule::Tcp(PortRange::single(port))])
            .unwrap_or_default(),
        schedule: None,
        requires: Vec::new(),
    }
}

/// Median and 90th percentile of `runs` timings of `f`.
async fn measure<F, Fut>(runs: usize, mut f: F) -> (Duration, Duration)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut times = Vec::with_capacity(runs);
    for _ in 0..runs {
        let start = Instant::now();
        f().await;
        times.push(start.elapsed());
    }
    times.sort_unstable();
    (times[runs / 2], times[runs * 9 / 10])
}

/// A company: `GROUPS` departments, `USERS` people in one each, five
/// devices per person, servers in the last groups.
async fn company(h: &Harness) -> (Vec<GroupId>, Vec<DeviceId>) {
    let mut groups = Vec::new();
    for n in 0..GROUPS {
        let group = h
            .admin
            .create_group(
                GroupName::try_from(format!("dept-{n}")).unwrap(),
                BTreeSet::new(),
            )
            .await
            .unwrap();
        groups.push(group.id);
    }
    let mut devices = Vec::new();
    let mut key = 0u32;
    for n in 0..USERS {
        let user = h
            .admin
            .create_user(
                UserName::try_from(format!("user-{n}")).unwrap(),
                false,
                None,
            )
            .await
            .unwrap()
            .id;
        h.admin
            .add_user_to_group(user, groups[n % GROUPS])
            .await
            .unwrap();
        let (_, code) = h
            .admin
            .create_invite(NewInvite {
                target: NewInviteTarget::User(user),
                max_uses: None,
                ttl: Duration::from_hours(1),
                groups: Vec::new(),
                approval: acequia_coordinator::model::InviteApproval::None,
            })
            .await
            .unwrap();
        for d in 0..DEVICES_PER_USER {
            key += 1;
            let mut bytes = [0u8; 32];
            bytes[..4].copy_from_slice(&key.to_le_bytes());
            let registration = h
                .admin
                .redeem(&RedeemInvite {
                    code: code.clone(),
                    name: DeviceName::try_from(format!("d{n}-{d}")).unwrap(),
                    public_key: DevicePublicKey::from(bytes),
                    outbound_budget: u32::MAX,
                })
                .await
                .unwrap();
            devices.push(registration.record.id());
        }
    }
    (groups, devices)
}

async fn admin_call(
    coordinator: &Coordinator<ManualClock>,
    device: DeviceId,
    call: AdminCall,
) -> AdminReply {
    coordinator
        .admin(device, call, &|_| false)
        .await
        .result
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "builds a 10 000-device organization; run by hand in release"]
#[expect(
    clippy::too_many_lines,
    reason = "one measurement after another, printed in order"
)]
async fn admin_latency_at_ten_thousand_devices() {
    let h = Harness::new(Db::Sqlite).await.unwrap();
    let start = Instant::now();
    let (groups, devices) = company(&h).await;
    eprintln!(
        "built {} devices in {:.1} s",
        devices.len(),
        start.elapsed().as_secs_f64()
    );
    let admin = devices[0];
    let owner = h.admin.device(&admin.to_string()).await.unwrap().owner;
    h.admin
        .apply_as_operator(Change::RoleSet {
            user: owner,
            role: Role::Owner,
            member: true,
        })
        .await
        .unwrap();
    // Departments reach their neighbours' servers on a port each.
    for n in 0..GROUPS / 2 {
        h.admin
            .apply_as_operator(Change::RuleCreate(rule(
                &format!("dept-{n} to dept-{}", n + 1),
                Target::Group(groups[n]),
                Target::Group(groups[n + 1]),
                Some(8000 + u16::try_from(n).unwrap()),
            )))
            .await
            .unwrap();
    }
    h.admin
        .apply_as_operator(Change::RuleCreate(rule(
            "everyone to their own devices",
            Target::Org(h.admin.org_id()),
            Target::OwnDevices,
            None,
        )))
        .await
        .unwrap();
    let start = Instant::now();
    h.admin.netmaps().await.unwrap();
    eprintln!(
        "first full compile {:.0} ms",
        start.elapsed().as_secs_f64() * 1e3
    );

    let candidate = Change::RuleCreate(rule(
        "dept-30 to dept-31 staging",
        Target::Group(groups[30]),
        Target::Group(groups[31]),
        Some(8080),
    ));
    let version = || async { h.admin.policy().await.unwrap().unwrap().version };
    let base = version().await;
    let (median, p90) = measure(RUNS, || async {
        let AdminReply::Preview(preview) = admin_call(
            &h.admin,
            admin,
            AdminCall::Preview {
                change: candidate.clone(),
                base_version: base,
            },
        )
        .await
        else {
            panic!("expected a preview");
        };
        assert!(preview.impact.gain_devices > 0);
    })
    .await;
    eprintln!("preview (impact) of a department rule: median {median:?}, p90 {p90:?}");

    let wide = Change::RuleCreate(rule(
        "everyone to dept-0",
        Target::Org(h.admin.org_id()),
        Target::Group(groups[0]),
        Some(443),
    ));
    let (median, p90) = measure(RUNS / 4, || async {
        admin_call(
            &h.admin,
            admin,
            AdminCall::Preview {
                change: wide.clone(),
                base_version: base,
            },
        )
        .await;
    })
    .await;
    eprintln!("preview (impact) of an organization-wide rule: median {median:?}, p90 {p90:?}");

    let (from, to) = (devices[DEVICES_PER_USER * 3], devices[DEVICES_PER_USER * 4]);
    let (median, p90) = measure(RUNS * 5, || async {
        admin_call(
            &h.admin,
            admin,
            AdminCall::Explain {
                from,
                to,
                port: Some((Protocol::Tcp, 8003)),
                at: None,
            },
        )
        .await;
    })
    .await;
    eprintln!("explain: median {median:?}, p90 {p90:?}");

    let (median, p90) = measure(RUNS, || async {
        admin_call(
            &h.admin,
            admin,
            AdminCall::Rules {
                filter: acequia_core::control::admin::RuleFilter::All,
                query: String::new(),
                cursor: 0,
            },
        )
        .await;
    })
    .await;
    eprintln!("rule list with counts: median {median:?}, p90 {p90:?}");

    let start = Instant::now();
    admin_call(
        &h.admin,
        admin,
        AdminCall::Submit {
            change: candidate,
            base_version: base,
            note: String::new(),
        },
    )
    .await;
    let applied = start.elapsed();
    let start = Instant::now();
    h.admin
        .netmap(devices[30 * DEVICES_PER_USER])
        .await
        .unwrap();
    eprintln!(
        "submit applied directly {applied:?}; next netmap after it {:?}",
        start.elapsed()
    );

    // A membership preview compiles the directory again; a directory write
    // and a node's netmap meanwhile.
    let current = version().await;
    let membership = |user| AdminCall::Preview {
        change: Change::Membership {
            group: groups[7],
            member: Member::User(user),
            join: true,
        },
        base_version: current,
    };
    let (h, devices) = (&h, &devices);
    let owner_of = |n: usize| async move {
        h.admin
            .device(&devices[n * DEVICES_PER_USER].to_string())
            .await
            .unwrap()
            .owner
    };
    let start = Instant::now();
    admin_call(&h.admin, admin, membership(owner_of(40).await)).await;
    let preview = start.elapsed();
    let mover = owner_of(41).await;
    let (_, during) = tokio::join!(admin_call(&h.admin, admin, membership(mover)), async {
        tokio::time::sleep(preview / 4).await;
        let start = Instant::now();
        h.admin
            .add_user_to_group(owner_of(42).await, groups[9])
            .await
            .unwrap();
        h.admin
            .netmap(devices[50 * DEVICES_PER_USER])
            .await
            .unwrap();
        start.elapsed()
    });
    eprintln!("membership preview {preview:?}; a write and a netmap during one {during:?}");

    // A scheduled rule: the boundary's bump and the replica catching up.
    let mut scheduled = rule(
        "night shift",
        Target::Group(groups[5]),
        Target::Group(groups[6]),
        Some(22),
    );
    scheduled.schedule = Some(ScheduleSpec {
        days: 0x7f,
        from: 600,
        to: 660,
        zone: "UTC".to_owned(),
    });
    h.admin
        .apply_as_operator(Change::RuleCreate(scheduled))
        .await
        .unwrap();
    h.admin.netmaps().await.unwrap();
    h.clock.advance(31 * 60);
    let start = Instant::now();
    let won = h.admin.advance_schedule().await.unwrap();
    let bump = start.elapsed();
    assert!(won.is_some());
    let start = Instant::now();
    h.admin.netmap(devices[5 * DEVICES_PER_USER]).await.unwrap();
    let catch_up = start.elapsed();
    let start = Instant::now();
    h.admin.netmaps().await.unwrap();
    eprintln!(
        "schedule boundary: bump {bump:?}, cache catch-up with set_instant {catch_up:?}, \
         recomputing every affected view {:?}",
        start.elapsed()
    );
}
