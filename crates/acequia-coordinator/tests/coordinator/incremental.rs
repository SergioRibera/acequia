//! Netmap caches moved forward by the change log against netmaps computed
//! from scratch, over random sequences of directory, policy and blocklist
//! operations.

use std::collections::{BTreeMap, BTreeSet};

use acequia_coordinator::model::{GroupName, UserKind, UserName};
use acequia_coordinator::{ClaimTarget, Coordinator, NetmapUpdate};
use acequia_core::{BlocklistFormat, DeviceId, DeviceName, GroupId, Netmap, UserId};

use super::support::{Harness, ManualClock};

/// Deterministic xorshift generator: sequences replay from their seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len())])
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

/// What the generator knows exists, to aim operations at live entities.
#[derive(Default)]
struct World {
    groups: Vec<GroupId>,
    users: Vec<UserId>,
    devices: Vec<DeviceId>,
    serial: u32,
}

impl World {
    fn name(&mut self, prefix: &str) -> String {
        self.serial += 1;
        format!("{prefix}{}", self.serial)
    }
}

fn group_uid(group: GroupId) -> String {
    format!("Acequia::Group::\"{group}\"")
}

/// A random policy over the world's groups and devices: group permits with
/// and without ports, forbids, conditions and organization-wide scopes.
fn random_policy(rng: &mut Rng, world: &World, org: &str) -> String {
    let mut src = String::new();
    let group = |rng: &mut Rng| {
        rng.pick(&world.groups)
            .map_or_else(|| format!("Acequia::Org::\"{org}\""), group_uid)
    };
    for _ in 0..=rng.below(4) {
        let (from, to) = (group(rng), group(rng));
        let rule = match rng.below(6) {
            0 => format!("permit (principal in {from}, action, resource in {to});"),
            1 => format!(
                "@protocol(\"tcp\") @ports(\"22, 443\")\n\
                 permit (principal in {from}, action, resource in {to});"
            ),
            2 => format!(
                "permit (principal in {from}, action, resource) when {{ resource in {to} }};"
            ),
            3 => format!(
                "permit (principal, action, resource in {to}) unless {{ principal in {from} }};"
            ),
            4 => match rng.pick(&world.devices) {
                Some(device) => format!(
                    "forbid (principal == Acequia::Device::\"{device}\", action, resource in {to});"
                ),
                None => format!("forbid (principal in {from}, action, resource in {to});"),
            },
            _ => format!(
                "@protocol(\"udp\") @ports(\"53\")\npermit (principal, action, resource in {to});"
            ),
        };
        src.push_str(&rule);
        src.push('\n');
    }
    src
}

/// One random operation through `coordinator`. Operations an admin could
/// get refused (a nesting cycle, a user that still owns devices) are
/// allowed to fail: they must leave netmaps alone.
async fn random_operation(
    rng: &mut Rng,
    h: &Harness,
    coordinator: &Coordinator<ManualClock>,
    world: &mut World,
) -> String {
    match rng.below(16) {
        0..=4 => group_operation(rng, coordinator, world).await,
        5 | 6 | 15 => user_operation(rng, coordinator, world).await,
        7..=11 => device_operation(rng, h, coordinator, world).await,
        _ => configuration_operation(rng, coordinator, world).await,
    }
}

async fn group_operation(
    rng: &mut Rng,
    coordinator: &Coordinator<ManualClock>,
    world: &mut World,
) -> String {
    let (Some(group), Some(other)) = (rng.pick(&world.groups), rng.pick(&world.groups)) else {
        return create_group(rng, coordinator, world).await;
    };
    match rng.below(5) {
        0 | 1 => create_group(rng, coordinator, world).await,
        2 => {
            let nested = coordinator.nest_group(group, other).await.is_ok();
            format!("nest {group} in {other}: {nested}")
        }
        3 => {
            coordinator.unnest_group(group, other).await.unwrap();
            format!("unnest {group} from {other}")
        }
        _ => {
            coordinator.delete_group(group).await.unwrap();
            world.groups.retain(|&kept| kept != group);
            format!("delete group {group}")
        }
    }
}

async fn create_group(
    rng: &mut Rng,
    coordinator: &Coordinator<ManualClock>,
    world: &mut World,
) -> String {
    let name = world.name("g");
    let parents: BTreeSet<GroupId> = rng.pick(&world.groups).into_iter().collect();
    let group = coordinator
        .create_group(GroupName::try_from(name.as_str()).unwrap(), parents)
        .await
        .unwrap();
    world.groups.push(group.id);
    format!("create group {name}")
}

async fn user_operation(
    rng: &mut Rng,
    coordinator: &Coordinator<ManualClock>,
    world: &mut World,
) -> String {
    let (Some(user), Some(group)) = (rng.pick(&world.users), rng.pick(&world.groups)) else {
        let name = world.name("u");
        let user = coordinator
            .create_user(UserName::try_from(name.as_str()).unwrap(), false, None)
            .await
            .unwrap();
        world.users.push(user.id);
        return format!("create user {name}");
    };
    match rng.below(4) {
        0 => {
            let name = world.name("u");
            let user = coordinator
                .create_user(UserName::try_from(name.as_str()).unwrap(), false, None)
                .await
                .unwrap();
            world.users.push(user.id);
            format!("create user {name}")
        }
        1 => {
            coordinator.add_user_to_group(user, group).await.unwrap();
            format!("add user {user} to {group}")
        }
        2 => {
            coordinator
                .remove_user_from_group(user, group)
                .await
                .unwrap();
            format!("remove user {user} from {group}")
        }
        _ => merge_or_delete_user(user, coordinator, world).await,
    }
}

/// Merges `user` into a member when it is a placeholder, deletes it
/// otherwise (refused while it owns live devices).
async fn merge_or_delete_user(
    user: UserId,
    coordinator: &Coordinator<ManualClock>,
    world: &mut World,
) -> String {
    let is_placeholder = |user: UserId| async move {
        coordinator.user(&user.to_string()).await.unwrap().kind == UserKind::Placeholder
    };
    if is_placeholder(user).await
        && let Some(&member) = world.users.iter().find(|&&other| other != user)
        && !is_placeholder(member).await
    {
        coordinator
            .claim_placeholder(user, ClaimTarget::User(member))
            .await
            .unwrap();
        world.users.retain(|&other| other != user);
        return format!("merge {user} into {member}");
    }
    match coordinator.delete_user(user).await {
        Ok(()) => {
            world.users.retain(|&other| other != user);
            format!("delete user {user}")
        }
        Err(_) => format!("keep user {user} (owns devices)"),
    }
}

async fn device_operation(
    rng: &mut Rng,
    h: &Harness,
    coordinator: &Coordinator<ManualClock>,
    world: &mut World,
) -> String {
    let (Some(device), Some(group)) = (rng.pick(&world.devices), rng.pick(&world.groups)) else {
        return register_device(rng, h, coordinator, world).await;
    };
    match rng.below(6) {
        0 | 1 => register_device(rng, h, coordinator, world).await,
        2 => {
            coordinator.revoke_device(device).await.unwrap();
            world.devices.retain(|&other| other != device);
            format!("revoke {device}")
        }
        3 => {
            let name = world.name("r");
            coordinator
                .rename_device(device, DeviceName::try_from(name.as_str()).unwrap())
                .await
                .unwrap();
            format!("rename {device} to {name}")
        }
        4 => {
            coordinator
                .add_device_to_group(device, group)
                .await
                .unwrap();
            format!("add device {device} to {group}")
        }
        _ => {
            coordinator
                .remove_device_from_group(device, group)
                .await
                .unwrap();
            format!("remove device {device} from {group}")
        }
    }
}

/// Registers a device for an existing user or a new placeholder.
async fn register_device(
    rng: &mut Rng,
    h: &Harness,
    coordinator: &Coordinator<ManualClock>,
    world: &mut World,
) -> String {
    let name = world.name("d");
    let owner = match rng.pick(&world.users) {
        Some(user) if rng.chance(70) => coordinator.user(&user.to_string()).await.unwrap().name,
        _ => UserName::try_from(world.name("p").as_str()).unwrap(),
    };
    let device = h.device(&name, owner.as_str()).await;
    if !world.users.contains(&device.owner) {
        world.users.push(device.owner);
    }
    world.devices.push(device.id);
    format!("register {name} for {owner}")
}

/// A new policy, or a blocklist pinned on or removed from a group.
async fn configuration_operation(
    rng: &mut Rng,
    coordinator: &Coordinator<ManualClock>,
    world: &World,
) -> String {
    let group = rng.pick(&world.groups);
    match group {
        Some(group) if rng.chance(40) => {
            let url = format!("https://lists.example/{}.txt", rng.below(3));
            if rng.chance(70) {
                let hash = [u8::try_from(rng.below(250)).unwrap(); 32];
                coordinator
                    .assign_blocklist(group, &url, BlocklistFormat::Domains, Some(hash))
                    .await
                    .unwrap();
                format!("pin {url} on {group}")
            } else {
                coordinator.unassign_blocklist(group, &url).await.unwrap();
                format!("unassign {url} from {group}")
            }
        }
        _ => {
            let src = random_policy(rng, world, &coordinator.org_id().to_string());
            coordinator.set_policy(&src).await.unwrap();
            format!("policy\n{src}")
        }
    }
}

/// Netmaps from a replica that has never cached anything: the full
/// recomputation.
async fn recomputed(h: &Harness) -> BTreeMap<DeviceId, Netmap> {
    let fresh = h.replica().await;
    let netmaps = fresh.netmaps().await.unwrap();
    assert_eq!(fresh.netmap_cache_stats().incremental_updates, 0);
    netmaps
}

pub(crate) async fn incremental_netmaps_match_full_recompute(h: Harness) {
    let mut world = World::default();
    for seed in [0x9e37_79b9_7f4a_7c15_u64, 0xd1b5_4a32_d192_ed03, 7] {
        let mut rng = Rng(seed);
        // Warm the cache: every later netmap comes from the change log.
        h.admin.netmaps().await.unwrap();
        let loads = h.admin.netmap_cache_stats().full_loads;
        for step in 0..60 {
            let op = random_operation(&mut rng, &h, &h.admin, &mut world).await;
            if step % 3 != 0 {
                continue;
            }
            assert_eq!(
                h.admin.netmaps().await.unwrap(),
                recomputed(&h).await,
                "seed {seed:#x}, step {step}: {op}"
            );
        }
        assert_eq!(h.admin.netmaps().await.unwrap(), recomputed(&h).await);
        let stats = h.admin.netmap_cache_stats();
        assert_eq!(stats.full_loads, loads, "seed {seed:#x}: reloaded");
        assert!(stats.incremental_updates > 0);
        assert_eq!(stats.revision, Some(h.admin.org().await.unwrap().revision));
    }
}

pub(crate) async fn replicas_apply_the_log_and_agree(h: Harness) {
    let a = h.replica().await;
    let b = h.replica().await;
    a.netmaps().await.unwrap();
    b.netmaps().await.unwrap();
    let mut rng = Rng(0x5851_f42d_4c95_7f2d);
    let mut world = World::default();
    // What each node holds, as it would after applying what it was sent.
    let mut held: BTreeMap<DeviceId, Netmap> = BTreeMap::new();
    for step in 0..50 {
        let writer = if rng.chance(50) { &a } else { &b };
        let op = random_operation(&mut rng, &h, writer, &mut world).await;
        let (from_a, from_b) = (a.netmaps().await.unwrap(), b.netmaps().await.unwrap());
        assert_eq!(from_a, from_b, "step {step}: {op}");
        if step % 5 == 0 {
            assert_eq!(from_a, recomputed(&h).await, "step {step}: {op}");
        }
        // Nodes sync through either replica, acknowledge through the other
        // and always end up holding the current netmap.
        for (&device, expected) in &from_a {
            let (syncing, acking) = if rng.chance(50) { (&a, &b) } else { (&b, &a) };
            let have = held.get(&device).map(|netmap| netmap.version);
            let netmap = match syncing.sync(device, have).await.unwrap() {
                NetmapUpdate::Snapshot(netmap) => *netmap,
                NetmapUpdate::Delta(delta) => {
                    let mut netmap = held.remove(&device).unwrap();
                    netmap.apply(*delta, &h.trusted()).unwrap();
                    netmap
                }
                NetmapUpdate::Current(version) => {
                    let netmap = held.remove(&device).unwrap();
                    assert_eq!(netmap.version, version);
                    // Unaffected: same content, still at the older version.
                    assert!(netmap.version <= expected.version);
                    assert_eq!(
                        (&netmap.peers, &netmap.rules, &netmap.dns),
                        (&expected.peers, &expected.rules, &expected.dns),
                        "step {step}: {op}"
                    );
                    netmap
                }
            };
            if netmap.version == expected.version {
                assert_eq!(netmap, *expected, "step {step}: {op}");
            }
            acking.ack(device, netmap.version).await.unwrap();
            held.insert(device, netmap);
        }
        held.retain(|device, _| from_a.contains_key(device));
    }
    for replica in [&a, &b] {
        let stats = replica.netmap_cache_stats();
        assert_eq!(stats.full_loads, 1);
        assert!(stats.incremental_updates > 0);
    }
}

pub(crate) async fn pruned_log_reloads_in_full(h: Harness) {
    let lagging = h.replica().await;
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut world = World::default();
    for _ in 0..20 {
        random_operation(&mut rng, &h, &h.admin, &mut world).await;
    }
    lagging.netmaps().await.unwrap();
    assert_eq!(lagging.netmap_cache_stats().full_loads, 1);

    // Within the log: applied in place.
    for _ in 0..10 {
        random_operation(&mut rng, &h, &h.admin, &mut world).await;
    }
    assert_eq!(lagging.netmaps().await.unwrap(), recomputed(&h).await);
    let stats = lagging.netmap_cache_stats();
    assert_eq!((stats.full_loads, stats.incremental_updates), (1, 1));

    // Pruned past the cache: a full reload, then in place again.
    for _ in 0..10 {
        random_operation(&mut rng, &h, &h.admin, &mut world).await;
    }
    h.admin.prune_changes(3).await.unwrap();
    assert_eq!(lagging.netmaps().await.unwrap(), recomputed(&h).await);
    assert_eq!(lagging.netmap_cache_stats().full_loads, 2);
    for _ in 0..10 {
        random_operation(&mut rng, &h, &h.admin, &mut world).await;
    }
    assert_eq!(lagging.netmaps().await.unwrap(), recomputed(&h).await);
    let stats = lagging.netmap_cache_stats();
    assert_eq!((stats.full_loads, stats.incremental_updates), (2, 2));

    // Pruning everything up to the current revision leaves caches at it
    // valid: nothing is missing after them.
    h.admin.prune_changes(0).await.unwrap();
    random_operation(&mut rng, &h, &h.admin, &mut world).await;
    let current = h.replica().await;
    current.netmaps().await.unwrap();
    h.admin.prune_changes(0).await.unwrap();
    random_operation(&mut rng, &h, &h.admin, &mut world).await;
    assert_eq!(current.netmaps().await.unwrap(), recomputed(&h).await);
    assert_eq!(current.netmap_cache_stats().full_loads, 1);
}

pub(crate) async fn large_change_sets_reload_in_full(h: Harness) {
    let replica = h.replica().await.with_incremental_limit(2);
    replica.netmaps().await.unwrap();
    let team = h
        .admin
        .create_group(GroupName::try_from("team").unwrap(), BTreeSet::new())
        .await
        .unwrap()
        .id;
    replica.netmaps().await.unwrap();
    assert_eq!(replica.netmap_cache_stats().incremental_updates, 1);
    // Deleting a group with members changes every member: over the limit.
    for name in ["ann", "bob", "cat"] {
        let user = h
            .admin
            .create_user(UserName::try_from(name).unwrap(), false, None)
            .await
            .unwrap();
        h.admin.add_user_to_group(user.id, team).await.unwrap();
    }
    h.admin
        .set_policy(&format!(
            "permit (principal in {0}, action, resource in {0});",
            group_uid(team)
        ))
        .await
        .unwrap();
    replica.netmaps().await.unwrap();
    assert_eq!(replica.netmap_cache_stats().full_loads, 2);
    h.admin.delete_group(team).await.unwrap();
    assert_eq!(replica.netmaps().await.unwrap(), recomputed(&h).await);
    assert_eq!(replica.netmap_cache_stats().full_loads, 3);
}
