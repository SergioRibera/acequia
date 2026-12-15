//! Policy compilation over an organization shaped like a company: departments
//! of teams, users with two devices each, a small server fleet per
//! department, shared services, monitoring, contractors and a quarantine
//! group, with 22 policies over 47 groups.
//!
//! `cargo bench -p acequia-policy` measures 1k, 10k and 100k devices;
//! `cargo test` runs every benchmark once on a small organization.
//! `RAYON_NUM_THREADS=1` measures `compile_all` without parallelism.

#![expect(
    clippy::unwrap_used,
    reason = "benchmark setup: a panic is the right failure"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock, Mutex};

use acequia_core::{DeviceId, GroupId, Id, IdKind, LocalId, OrgId, UserId};
use acequia_policy::{Change, Directory, Policy};
use divan::Bencher;

const DEPARTMENTS: u32 = 8;
const TEAMS_PER_DEPARTMENT: u32 = 3;

// Group serials.
const SERVERS: u32 = 0;
const SHARED: u32 = 1;
const ADMINS: u32 = 2;
const MONITORING: u32 = 3;
const QUARANTINE: u32 = 4;
const CONTRACTORS: u32 = 5;
const STAGING: u32 = 6;
const DEPARTMENT: u32 = 100;
const DEPARTMENT_SERVERS: u32 = 200;
const TEAM: u32 = 300;

/// A generated organization and its policy.
struct Fixture {
    directory: Directory,
    policy: Policy,
    /// A user laptop and a server: the two kinds of node views.
    laptop: DeviceId,
    server: DeviceId,
    /// A server of the laptop's department, which the laptop may reach.
    laptop_server: DeviceId,
    /// Another server of `server`'s department.
    server_peer: DeviceId,
    /// A contractor's laptop and a staging server: a pair only the
    /// conditional policy decides.
    contractor: DeviceId,
    staging: DeviceId,
    /// A monitoring server, which may reach every device.
    monitor: DeviceId,
}

fn org() -> OrgId {
    OrgId::from([7; 32])
}

fn id<K: IdKind>(kind: u8, serial: u32) -> Id<K> {
    let mut local = [0; 16];
    local[0] = kind;
    local[1..5].copy_from_slice(&serial.to_be_bytes());
    Id::new(org(), LocalId::from(local))
}

fn group(serial: u32) -> GroupId {
    id(1, serial)
}

impl Fixture {
    fn new(devices: u32) -> Self {
        let mut directory = Directory::default();
        for serial in [
            SERVERS,
            SHARED,
            ADMINS,
            MONITORING,
            QUARANTINE,
            CONTRACTORS,
            STAGING,
        ] {
            directory.add_group(group(serial), []);
        }
        for department in 0..DEPARTMENTS {
            directory.add_group(group(DEPARTMENT + department), []);
            directory.add_group(group(DEPARTMENT_SERVERS + department), [group(SERVERS)]);
            for team in 0..TEAMS_PER_DEPARTMENT {
                let team = TEAM + department * TEAMS_PER_DEPARTMENT + team;
                directory.add_group(group(team), [group(DEPARTMENT + department)]);
            }
        }

        // 2% servers, the rest user devices, two per user.
        let servers = (devices / 50).max(DEPARTMENTS);
        let user_devices = devices - servers;
        for user in 0..user_devices.div_ceil(2) {
            directory.add_user(id::<acequia_core::User>(2, user), user_groups(user));
        }
        for device in 0..user_devices {
            let owner: UserId = id(2, device / 2);
            let groups = (device % 200 == 13).then(|| group(QUARANTINE));
            directory.add_device(id(3, device), Some(owner), groups);
        }
        for device in 0..servers {
            let mut groups = vec![group(DEPARTMENT_SERVERS + device % DEPARTMENTS)];
            match device % 100 {
                0..20 => groups.push(group(SHARED)),
                20..30 => groups.push(group(MONITORING)),
                30..60 => groups.push(group(STAGING)),
                _ => {}
            }
            directory.add_device(id(4, device), None, groups);
        }

        // Not an admin, contractor or quarantined; a plain department server.
        let laptop = user_devices / 2;
        let team = (laptop / 2) % (DEPARTMENTS * TEAMS_PER_DEPARTMENT);
        let server = servers - 1;
        // Small organizations lack some of these; any server then does.
        let server_at = |serial: u32| id(4, serial.min(servers - 1));
        Self {
            directory,
            policy: Policy::parse(&policy_source()).unwrap(),
            laptop: id(3, laptop),
            server: id(4, server),
            laptop_server: server_at(team / TEAMS_PER_DEPARTMENT),
            server_peer: server_at(server % DEPARTMENTS),
            // User 7 is a contractor (`user_groups`); devices 14 and 15 are theirs.
            contractor: id(3, 14),
            staging: server_at(30),
            monitor: server_at(20),
        }
    }
}

/// Groups of the user with serial `user`.
fn user_groups(user: u32) -> Vec<GroupId> {
    let mut groups = vec![group(TEAM + user % (DEPARTMENTS * TEAMS_PER_DEPARTMENT))];
    if user % 50 == 7 {
        groups.push(group(CONTRACTORS));
    }
    if user < 20 {
        groups.push(group(ADMINS));
    }
    groups
}

fn policy_source() -> String {
    let group_uid = |serial| format!("Acequia::Group::\"{}\"", group(serial));
    let mut src = String::new();
    for department in 0..DEPARTMENTS {
        let people = group_uid(DEPARTMENT + department);
        let servers = group_uid(DEPARTMENT_SERVERS + department);
        writeln!(
            src,
            "@protocol(\"tcp\") @ports(\"22, 443\")\n\
             permit (principal in {people}, action, resource in {servers});\n\
             permit (principal in {servers}, action, resource in {servers});"
        )
        .unwrap();
    }
    let org = format!("Acequia::Org::\"{}\"", org());
    let [
        servers,
        shared,
        admins,
        monitoring,
        quarantine,
        contractors,
        staging,
    ] = [
        SERVERS,
        SHARED,
        ADMINS,
        MONITORING,
        QUARANTINE,
        CONTRACTORS,
        STAGING,
    ]
    .map(group_uid);
    let first_servers = group_uid(DEPARTMENT_SERVERS);
    writeln!(
        src,
        "permit (principal in {admins}, action, resource in {servers});\n\
         @protocol(\"tcp\") @ports(\"443\")\n\
         permit (principal in {org}, action, resource in {shared});\n\
         @protocol(\"udp\") @ports(\"161\")\n\
         permit (principal in {monitoring}, action, resource in {org});\n\
         forbid (principal in {quarantine}, action, resource);\n\
         forbid (principal in {contractors}, action, resource in {first_servers});\n\
         permit (principal in {contractors}, action, resource in {staging})\n\
             unless {{ principal in {quarantine} }};"
    )
    .unwrap();
    src
}

/// Fixtures are expensive at 100k devices; build each size once.
fn fixture(devices: u32) -> Arc<Fixture> {
    static CACHE: LazyLock<Mutex<BTreeMap<u32, Arc<Fixture>>>> = LazyLock::new(Mutex::default);
    let mut cache = CACHE.lock().unwrap();
    Arc::clone(
        cache
            .entry(devices)
            .or_insert_with(|| Arc::new(Fixture::new(devices))),
    )
}

/// Benchmark sizes; one small size when run as a test.
fn sizes(full: &'static [u32]) -> &'static [u32] {
    if std::env::args().any(|arg| arg == "--bench") {
        full
    } else {
        &[200]
    }
}

fn main() {
    divan::main();
}

/// Builds the Cedar entities and the membership index.
#[divan::bench(args = sizes(&[1_000, 10_000, 100_000]), sample_count = 10)]
fn prepare(bencher: Bencher<'_, '_>, devices: u32) {
    let fixture = fixture(devices);
    bencher.bench(|| fixture.policy.compiler(&fixture.directory).unwrap());
}

/// Every node's view: indexed, parallel.
#[divan::bench(args = sizes(&[1_000, 10_000, 100_000]), sample_count = 5)]
fn compile_all(bencher: Bencher<'_, '_>, devices: u32) {
    let fixture = fixture(devices);
    bencher.bench(|| fixture.policy.compile_all(&fixture.directory).unwrap());
}

/// Every node's view by exhaustive Cedar evaluation.
#[divan::bench(args = sizes(&[1_000]), sample_count = 1, sample_size = 1)]
fn compile_all_exhaustive(bencher: Bencher<'_, '_>, devices: u32) {
    let fixture = fixture(devices);
    let reference = fixture.policy.reference(&fixture.directory).unwrap();
    bencher.bench(|| {
        fixture
            .directory
            .devices()
            .map(|node| reference.view(node).unwrap())
            .collect::<Vec<_>>()
    });
}

/// After one user moves to a team of another department: the affected
/// nodes and their recomputed views, from prepared compilers.
#[divan::bench(args = sizes(&[1_000, 10_000, 100_000]), sample_count = 10)]
fn recompute_after_regroup(bencher: Bencher<'_, '_>, devices: u32) {
    let fixture = fixture(devices);
    let user = id::<acequia_core::User>(2, 1000 % (devices / 3));
    let mut directory = fixture.directory.clone();
    directory.add_user(user, [group(TEAM + DEPARTMENTS * TEAMS_PER_DEPARTMENT - 1)]);
    let before = fixture.policy.compiler(&fixture.directory).unwrap();
    let after = fixture.policy.compiler(&directory).unwrap();
    let changes = [Change::User(user)];
    bencher.bench(|| {
        let affected = after.affected_since(&before, &changes);
        after.views_of(affected).unwrap()
    });
}

/// The user of the regroup benchmarks: a plain member of the first
/// department, moved to a team of the last one.
fn moved_user(devices: u32) -> (UserId, Vec<GroupId>, Vec<GroupId>) {
    let serial = 1000 % (devices / 3);
    let moved = vec![group(TEAM + DEPARTMENTS * TEAMS_PER_DEPARTMENT - 1)];
    (id(2, serial), user_groups(serial), moved)
}

/// One user moving department, applied in place to a prepared compiler:
/// the index update and the affected nodes. Iterations alternate between
/// moving the user away and back, each a single-entity change.
#[divan::bench(args = sizes(&[1_000, 10_000, 100_000]), sample_count = 20)]
fn update_after_regroup(bencher: Bencher<'_, '_>, devices: u32) {
    let fixture = fixture(devices);
    let (user, home, away) = moved_user(devices);
    let mut directory = fixture.directory.clone();
    let mut compiler = fixture.policy.compiler(&directory).unwrap();
    let changes = [Change::User(user)];
    let mut flip = false;
    bencher.bench_local(|| {
        flip = !flip;
        directory.add_user(user, if flip { away.clone() } else { home.clone() });
        compiler
            .update(&fixture.policy, &directory, &changes)
            .unwrap()
    });
}

/// The same move, plus recomputing the affected nodes' views: the whole
/// per-change cost of the coordinator.
#[divan::bench(args = sizes(&[1_000, 10_000, 100_000]), sample_count = 10)]
fn update_and_recompute_after_regroup(bencher: Bencher<'_, '_>, devices: u32) {
    let fixture = fixture(devices);
    let (user, home, away) = moved_user(devices);
    let mut directory = fixture.directory.clone();
    let mut compiler = fixture.policy.compiler(&directory).unwrap();
    let changes = [Change::User(user)];
    let mut flip = false;
    bencher.bench_local(|| {
        flip = !flip;
        directory.add_user(user, if flip { away.clone() } else { home.clone() });
        let affected = compiler
            .update(&fixture.policy, &directory, &changes)
            .unwrap();
        compiler.views_of(affected).unwrap()
    });
}

/// A new laptop registered for an existing user, then removed again
/// (alternating), applied in place: the index update and affected nodes.
#[divan::bench(args = sizes(&[1_000, 10_000, 100_000]), sample_count = 20)]
fn update_after_new_device(bencher: Bencher<'_, '_>, devices: u32) {
    let fixture = fixture(devices);
    let (owner, _, _) = moved_user(devices);
    let laptop: DeviceId = id(3, u32::MAX);
    let mut directory = fixture.directory.clone();
    let mut compiler = fixture.policy.compiler(&directory).unwrap();
    let changes = [Change::Device(laptop)];
    let mut present = false;
    bencher.bench_local(|| {
        present = !present;
        if present {
            directory.add_device(laptop, Some(owner), []);
        } else {
            directory.remove_device(laptop);
        }
        compiler
            .update(&fixture.policy, &directory, &changes)
            .unwrap()
    });
}

#[divan::bench_group(sample_count = 20)]
mod node {
    use super::{Bencher, fixture, sizes};

    /// A laptop's view from a prepared compiler.
    #[divan::bench(args = sizes(&[1_000, 10_000, 100_000]))]
    fn laptop(bencher: Bencher<'_, '_>, devices: u32) {
        let fixture = fixture(devices);
        let compiler = fixture.policy.compiler(&fixture.directory).unwrap();
        bencher.bench(|| compiler.view(fixture.laptop).unwrap());
    }

    /// A server's view: every member of its department is a peer.
    #[divan::bench(args = sizes(&[1_000, 10_000, 100_000]))]
    fn server(bencher: Bencher<'_, '_>, devices: u32) {
        let fixture = fixture(devices);
        let compiler = fixture.policy.compiler(&fixture.directory).unwrap();
        bencher.bench(|| compiler.view(fixture.server).unwrap());
    }

    /// A laptop's view by exhaustive Cedar evaluation.
    #[divan::bench(args = sizes(&[1_000, 10_000, 100_000]), sample_count = 1, sample_size = 1)]
    fn laptop_exhaustive(bencher: Bencher<'_, '_>, devices: u32) {
        let fixture = fixture(devices);
        let reference = fixture.policy.reference(&fixture.directory).unwrap();
        bencher.bench(|| reference.view(fixture.laptop).unwrap());
    }

    /// A server's view by exhaustive Cedar evaluation.
    #[divan::bench(args = sizes(&[1_000, 10_000, 100_000]), sample_count = 1, sample_size = 1)]
    fn server_exhaustive(bencher: Bencher<'_, '_>, devices: u32) {
        let fixture = fixture(devices);
        let reference = fixture.policy.reference(&fixture.directory).unwrap();
        bencher.bench(|| reference.view(fixture.server).unwrap());
    }
}

/// The netmap part of every node's view (outbound peers and group rules),
/// indexed, parallel: what peers on demand computes instead of
/// `compile_all`.
#[divan::bench(args = sizes(&[1_000, 10_000, 100_000]), sample_count = 5)]
fn compile_netmap_all(bencher: Bencher<'_, '_>, devices: u32) {
    let fixture = fixture(devices);
    let compiler = fixture.policy.compiler(&fixture.directory).unwrap();
    bencher.bench(|| compiler.netmap_views());
}

/// Single nodes' netmap views and the queries peers on demand adds, from a
/// prepared compiler.
#[divan::bench_group(sample_count = 20)]
mod on_demand {
    use std::sync::Arc;

    use acequia_core::DeviceId;
    use acequia_policy::Compiler;

    use super::{Bencher, Fixture, fixture, sizes};

    fn prepared(devices: u32) -> (Arc<Fixture>, Compiler) {
        let fixture = fixture(devices);
        let compiler = fixture.policy.compiler(&fixture.directory).unwrap();
        (fixture, compiler)
    }

    /// A laptop's netmap view.
    #[divan::bench(args = sizes(&[1_000, 10_000, 100_000]))]
    fn laptop_netmap(bencher: Bencher<'_, '_>, devices: u32) {
        let (fixture, compiler) = prepared(devices);
        bencher.bench(|| compiler.netmap_view(fixture.laptop).unwrap());
    }

    /// A server's netmap view: its department's servers, without the
    /// department's people that may reach it.
    #[divan::bench(args = sizes(&[1_000, 10_000, 100_000]))]
    fn server_netmap(bencher: Bencher<'_, '_>, devices: u32) {
        let (fixture, compiler) = prepared(devices);
        bencher.bench(|| compiler.netmap_view(fixture.server).unwrap());
    }

    /// A server's group rules alone.
    #[divan::bench(args = sizes(&[1_000, 10_000, 100_000]))]
    fn server_group_rules(bencher: Bencher<'_, '_>, devices: u32) {
        let (fixture, compiler) = prepared(devices);
        bencher.bench(|| compiler.group_rules(fixture.server).unwrap());
    }

    fn allows(bencher: Bencher<'_, '_>, devices: u32, pair: fn(&Fixture) -> (DeviceId, DeviceId)) {
        let (fixture, compiler) = prepared(devices);
        let (from, to) = pair(&fixture);
        // The small organization of test runs lacks some of the pairs.
        assert!(
            devices < 10_000 || compiler.allows(from, to).unwrap().is_some(),
            "the benchmarked pair is allowed"
        );
        bencher.bench(|| compiler.allows(from, to).unwrap());
    }

    /// A laptop connecting to a server of its department.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn allows_laptop_server(bencher: Bencher<'_, '_>, devices: u32) {
        allows(bencher, devices, |fixture| {
            (fixture.laptop, fixture.laptop_server)
        });
    }

    /// A server connecting to another server of its department.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn allows_server_server(bencher: Bencher<'_, '_>, devices: u32) {
        allows(bencher, devices, |fixture| {
            (fixture.server, fixture.server_peer)
        });
    }

    /// A contractor connecting to a staging server: the conditional policy
    /// decides, from the compiler's shared answers after the first call.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn allows_conditional(bencher: Bencher<'_, '_>, devices: u32) {
        allows(bencher, devices, |fixture| {
            (fixture.contractor, fixture.staging)
        });
    }

    /// The same pair on a fresh compiler each time, so Cedar is asked.
    #[divan::bench(args = sizes(&[10_000]), sample_count = 5, sample_size = 1)]
    fn allows_conditional_uncached(bencher: Bencher<'_, '_>, devices: u32) {
        let fixture = fixture(devices);
        bencher
            .with_inputs(|| fixture.policy.compiler(&fixture.directory).unwrap())
            .bench_local_refs(|compiler| {
                compiler
                    .allows(fixture.contractor, fixture.staging)
                    .unwrap()
            });
    }

    fn outbound_len(bencher: Bencher<'_, '_>, devices: u32, node: fn(&Fixture) -> DeviceId) {
        let (fixture, compiler) = prepared(devices);
        let node = node(&fixture);
        bencher.bench(|| compiler.outbound_len(node, usize::MAX).unwrap());
    }

    /// How many devices a laptop may reach.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn outbound_len_laptop(bencher: Bencher<'_, '_>, devices: u32) {
        outbound_len(bencher, devices, |fixture| fixture.laptop);
    }

    /// How many devices a server may reach.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn outbound_len_server(bencher: Bencher<'_, '_>, devices: u32) {
        outbound_len(bencher, devices, |fixture| fixture.server);
    }

    /// How many devices a monitoring server may reach: all of them.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn outbound_len_monitor(bencher: Bencher<'_, '_>, devices: u32) {
        outbound_len(bencher, devices, |fixture| fixture.monitor);
    }
}

/// The rule editor's "each person to their own devices" for the whole
/// organization, added to the fixture's policy.
fn own_devices_source() -> String {
    format!(
        "{}@target(\"own-devices\")\n\
         permit (principal, action == Acequia::Action::\"connect\", resource) \
         when {{ principal has owner && resource has owner && resource.owner == principal.owner }};\n",
        policy_source()
    )
}

/// One allow rule added: a department's people to the staging servers on
/// TCP 8080 (an eighth of the users, 30% of the servers).
fn department_rule_source() -> String {
    format!(
        "{}@rule(\"{}/{}\")\n@name(\"dept to shared\")\n@protocol(\"tcp\")\n@ports(\"8080\")\n\
         permit (principal in Acequia::Group::\"{}\", action == Acequia::Action::\"connect\", \
         resource in Acequia::Group::\"{}\");\n",
        policy_source(),
        org(),
        LocalId::from([9; 16]),
        group(DEPARTMENT),
        group(STAGING)
    )
}

/// "Own devices": netmap views and updates with the relation read from the
/// index.
#[divan::bench_group(sample_count = 10)]
mod own_devices {
    use acequia_policy::{Change, Policy};

    use super::{Bencher, fixture, own_devices_source, sizes};

    /// Every node's netmap view with the own-devices rule.
    #[divan::bench(args = sizes(&[10_000, 100_000]), sample_count = 5)]
    fn netmap_all(bencher: Bencher<'_, '_>, devices: u32) {
        let fixture = fixture(devices);
        let policy = Policy::parse(&own_devices_source()).unwrap();
        let compiler = policy.compiler(&fixture.directory).unwrap();
        bencher.bench(|| compiler.netmap_views());
    }

    /// A laptop's netmap view with the own-devices rule.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn laptop_netmap(bencher: Bencher<'_, '_>, devices: u32) {
        let fixture = fixture(devices);
        let policy = Policy::parse(&own_devices_source()).unwrap();
        let compiler = policy.compiler(&fixture.directory).unwrap();
        bencher.bench(|| compiler.netmap_view(fixture.laptop).unwrap());
    }

    /// A new laptop for an existing user, added and removed alternately:
    /// through the relation, only the owner's devices are affected by it.
    #[divan::bench(args = sizes(&[10_000, 100_000]), sample_count = 20)]
    fn update_after_new_device(bencher: Bencher<'_, '_>, devices: u32) {
        let fixture = fixture(devices);
        let policy = Policy::parse(&own_devices_source()).unwrap();
        let (owner, _, _) = super::moved_user(devices);
        let laptop: acequia_core::DeviceId = super::id(3, u32::MAX);
        let mut directory = fixture.directory.clone();
        let mut compiler = policy.compiler(&directory).unwrap();
        let changes = [Change::Device(laptop)];
        let mut present = false;
        bencher.bench_local(|| {
            present = !present;
            if present {
                directory.add_device(laptop, Some(owner), []);
            } else {
                directory.remove_device(laptop);
            }
            compiler.update(&policy, &directory, &changes).unwrap()
        });
    }
}

/// Explanations of single pairs, for the check-access screens.
#[divan::bench_group(sample_count = 20)]
mod explain {
    use acequia_core::DeviceId;

    use super::{Bencher, Fixture, fixture, sizes};

    fn explain(
        bencher: Bencher<'_, '_>,
        devices: u32,
        pair: fn(&Fixture) -> (DeviceId, DeviceId),
    ) {
        let fixture = fixture(devices);
        let compiler = fixture.policy.compiler(&fixture.directory).unwrap();
        let (from, to) = pair(&fixture);
        bencher.bench(|| compiler.explain(from, to, None, None).unwrap());
    }

    /// A laptop to a server of its department: allowed by one rule.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn laptop_server(bencher: Bencher<'_, '_>, devices: u32) {
        explain(bencher, devices, |fixture| {
            (fixture.laptop, fixture.laptop_server)
        });
    }

    /// A server to a laptop: no rule.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn server_laptop(bencher: Bencher<'_, '_>, devices: u32) {
        explain(bencher, devices, |fixture| (fixture.server, fixture.laptop));
    }

    /// A contractor to a staging server: the conditional policy, so Cedar
    /// is asked on every explanation.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn contractor_staging(bencher: Bencher<'_, '_>, devices: u32) {
        explain(bencher, devices, |fixture| {
            (fixture.contractor, fixture.staging)
        });
    }
}

/// The impact of a one-rule change for the review screens: a compiler of
/// the candidate policy sharing the index, then the comparison.
#[divan::bench_group(sample_count = 5)]
mod impact {
    use acequia_policy::{Change, Compiler, ImpactOptions, Policy};

    use super::{Bencher, department_rule_source, fixture, own_devices_source, sizes};

    fn impact(bencher: Bencher<'_, '_>, devices: u32, source: fn() -> String) {
        let fixture = fixture(devices);
        let before = fixture.policy.compiler(&fixture.directory).unwrap();
        let candidate = Policy::parse(&source()).unwrap();
        let options = ImpactOptions {
            online: None,
            peer_cap: Some(1_900),
            examples: 5,
        };
        let summary = Compiler::impact(
            &before,
            &before.with_policy(&candidate),
            &[Change::Policy],
            options,
        );
        eprintln!(
            "impact at {devices}: {} updated, {} gaining ({} pairs), {} losing, largest {:?}",
            summary.updated.len(),
            summary.gains.len(),
            summary.gained_pairs,
            summary.losses.len(),
            summary.largest_outbound.map(|size| size.peers)
        );
        bencher.bench(|| {
            let after = before.with_policy(&candidate);
            Compiler::impact(&before, &after, &[Change::Policy], options)
        });
    }

    /// A department's people to the staging servers on one port.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn department_rule(bencher: Bencher<'_, '_>, devices: u32) {
        impact(bencher, devices, department_rule_source);
    }

    /// Everyone to their own devices: every user device is affected.
    #[divan::bench(args = sizes(&[10_000, 100_000]))]
    fn own_devices_rule(bencher: Bencher<'_, '_>, devices: u32) {
        impact(bencher, devices, own_devices_source);
    }
}
