//! Golden files of the node's state directory (docs/compatibility.md):
//! `identity`, `netmap`, `on-demand`, `coordinators`,
//! `next-coordinator-key`, `dns-history`, `analytics`, `update`,
//! `networks/index`, `networks/active` and `device.key`, written by this version and read back by the real
//! readers (what the next version must still read); and files a newer
//! version wrote, refused and left untouched.
//!
//! `ACEQUIA_UPDATE_GOLDEN=1 cargo test -p acequia-tunnel --test state_golden`
//! appends fixtures for new variants; it never rewrites one.

#![expect(
    clippy::unwrap_used,
    reason = "helpers outside #[test] functions panic on failures"
)]

use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

use acequia_core::control::{CoordinatorList, NextCoordinatorKey, OnDemandPeer};
use acequia_core::golden::{self, Form};
use acequia_core::{DeviceId, Netmap, OrgId, StaticKeypair};
use acequia_tunnel::state::networks::{NetworkStore, SavedNetwork};
use acequia_tunnel::state::{
    AnalyticsFile, DnsFilterLockFile, DnsHistoryFile, Identity, LocalNetworkFile, StateDir,
    StateError, UpdateFile,
};
use serde::de::DeserializeOwned;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name)
}

/// Writes `bytes` as the file `name` of a fresh state directory, owner-only.
fn planted(name: &str, bytes: &[u8]) -> (tempfile::TempDir, StateDir) {
    let dir = tempfile::tempdir().unwrap();
    let state = StateDir::from(dir.path().join("state"));
    let path = state.path().join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(&path).unwrap().write_all(bytes).unwrap();
    (dir, state)
}

/// Every variant reachable from `T`, saved by `save` into the file `name`;
/// a fixture is read back and saved again by `resave`.
fn check_file<T: DeserializeOwned>(
    fixture_name: &str,
    title: &str,
    name: &str,
    save: impl Fn(&StateDir, &T),
    resave: impl Fn(&StateDir, &[u8]) -> Result<(), StateError>,
) {
    let generated = golden::generate::<T>(None);
    let uncovered: Vec<_> = generated
        .uncovered
        .iter()
        .filter(|reason| !reason.starts_with("WireOrg::Home:"))
        .collect();
    assert!(
        uncovered.is_empty(),
        "variants without a sample:\n{uncovered:#?}"
    );
    let entries: Vec<_> = generated
        .samples
        .iter()
        .map(|sample| {
            let dir = tempfile::tempdir().unwrap();
            let state = StateDir::from(dir.path().join("state"));
            save(&state, &sample.value);
            (
                sample.label.clone(),
                fs::read(state.path().join(name)).unwrap(),
            )
        })
        .collect();
    let reencode = |bytes: &[u8]| {
        let (_dir, state) = planted(name, bytes);
        resave(&state, bytes).map_err(|e| e.to_string())?;
        fs::read(state.path().join(name)).map_err(|e| e.to_string())
    };
    golden::check(
        &fixture(fixture_name),
        title,
        Form::Hex,
        &entries,
        &reencode,
    )
    .unwrap_or_else(|report| panic!("{report}"));
}

/// The postcard body after a state file's magic line.
fn body(bytes: &[u8]) -> &[u8] {
    let at = bytes.iter().position(|&byte| byte == b'\n').unwrap();
    &bytes[at + 1..]
}

#[test]
fn identity_files() {
    check_file::<Identity>(
        "identity.hex",
        "State file `identity` (acequia-identity v1).",
        "identity",
        |state, identity| state.save_identity(identity).unwrap(),
        |state, _| {
            let identity = state.identity()?.unwrap();
            state.save_identity(&identity)
        },
    );
}

#[test]
fn netmap_files() {
    check_file::<Netmap>(
        "netmap.hex",
        "State file `netmap` (acequia-netmap v1), peers without endpoints.",
        "netmap",
        |state, netmap| state.save_netmap(netmap).unwrap(),
        |state, bytes| {
            let node = Netmap::decode(body(bytes), None).unwrap().node;
            let netmap = state.netmap(node)?.unwrap();
            state.save_netmap(&netmap)
        },
    );
}

#[test]
fn on_demand_files() {
    check_file::<(DeviceId, Vec<OnDemandPeer>)>(
        "on_demand.hex",
        "State file `on-demand` (acequia-on-demand v1), pairs without endpoints.",
        "on-demand",
        |state, (node, pairs)| state.save_on_demand(*node, pairs).unwrap(),
        |state, bytes| {
            let (node, _) = postcard::take_from_bytes::<DeviceId>(body(bytes)).unwrap();
            let pairs = state.on_demand(node)?;
            state.save_on_demand(node, &pairs)
        },
    );
}

#[test]
fn next_coordinator_key_files() {
    check_file::<NextCoordinatorKey>(
        "next_coordinator_key.hex",
        "State file `next-coordinator-key` (acequia-next-coordinator-key v1).",
        "next-coordinator-key",
        |state, next| state.save_next_coordinator_key(Some(next.key)).unwrap(),
        |state, _| {
            let key = state.next_coordinator_key()?;
            state.save_next_coordinator_key(key)
        },
    );
}

#[test]
fn coordinators_files() {
    check_file::<CoordinatorList>(
        "coordinators.hex",
        "State file `coordinators` (acequia-coordinators v1).",
        "coordinators",
        |state, list| state.save_coordinators(&list.endpoints).unwrap(),
        |state, _| {
            let endpoints = state.coordinators()?;
            state.save_coordinators(&endpoints)
        },
    );
}

#[test]
fn dns_history_files() {
    check_file::<DnsHistoryFile>(
        "dns_history.hex",
        "State file `dns-history` (acequia-dns-history v1).",
        "dns-history",
        |state, history| state.save_dns_history(history).unwrap(),
        |state, _| {
            let history = state.dns_history()?.unwrap_or_default();
            state.save_dns_history(&history)
        },
    );
}

#[test]
fn analytics_files() {
    check_file::<AnalyticsFile>(
        "analytics.hex",
        "State file `analytics` (acequia-analytics v1).",
        "analytics",
        |state, analytics| state.save_analytics(analytics).unwrap(),
        |state, _| {
            let analytics = state.analytics()?.unwrap_or_default();
            state.save_analytics(&analytics)
        },
    );
}

#[test]
fn update_files() {
    check_file::<UpdateFile>(
        "update.hex",
        "State file `update` (acequia-update v1).",
        "update",
        |state, update| state.save_update(update).unwrap(),
        |state, _| {
            let update = state.update()?.unwrap_or_default();
            state.save_update(&update)
        },
    );
}

#[test]
fn local_network_files() {
    check_file::<LocalNetworkFile>(
        "local_network.hex",
        "State file `local-network` (acequia-local-network v1).",
        "local-network",
        |state, chosen| state.save_local_network(*chosen).unwrap(),
        |state, _| {
            let chosen = state.local_network()?.unwrap_or_default();
            state.save_local_network(chosen)
        },
    );
}

#[test]
fn dns_filter_lock_files() {
    check_file::<DnsFilterLockFile>(
        "dns_filter_lock.hex",
        "State file `dns-filter-lock` (acequia-dns-filter-lock v1).",
        "dns-filter-lock",
        |state, lock| state.save_dns_filter_lock(*lock).unwrap(),
        |state, _| {
            let lock = state.dns_filter_lock()?.unwrap_or_default();
            state.save_dns_filter_lock(lock)
        },
    );
}

#[test]
fn network_index_files() {
    check_file::<Vec<SavedNetwork>>(
        "networks_index.hex",
        "State file `networks/index` (acequia-networks v2).",
        "networks/index",
        |state, networks| NetworkStore::of(state).save_index(networks).unwrap(),
        |state, _| {
            let store = NetworkStore::of(state);
            let networks = store.index()?;
            store.save_index(&networks)
        },
    );
}

#[test]
fn active_network_files() {
    check_file::<Option<OrgId>>(
        "networks_active.hex",
        "State file `networks/active` (acequia-active-network v1).",
        "networks/active",
        |state, active| NetworkStore::of(state).set_active(*active).unwrap(),
        |state, _| {
            let store = NetworkStore::of(state);
            let active = store.active()?;
            store.set_active(active)
        },
    );
}

#[test]
fn device_key_files() {
    let dir = tempfile::tempdir().unwrap();
    let state = StateDir::from(dir.path().join("state"));
    state
        .device_key()
        .create(&StaticKeypair::from_secret(&[7; 32]))
        .unwrap();
    let text = fs::read(state.device_key().path()).unwrap();
    let line = text.strip_suffix(b"\n").unwrap().to_vec();
    let reencode = |bytes: &[u8]| {
        let mut file = bytes.to_vec();
        file.push(b'\n');
        let (_dir, state) = planted("device.key", &file);
        let key = state.device_key().load().map_err(|e| e.to_string())?;
        state.device_key().remove().map_err(|e| e.to_string())?;
        state.device_key().create(&key).map_err(|e| e.to_string())?;
        let mut again = fs::read(state.device_key().path()).map_err(|e| e.to_string())?;
        again.pop();
        Ok(again)
    };
    golden::check(
        &fixture("device_key.txt"),
        "State file `device.key` (acequia-device-key v1), one line.",
        Form::Text,
        &[("device-key".to_owned(), line)],
        &reencode,
    )
    .unwrap_or_else(|report| panic!("{report}"));
}

/// `act` refuses the file `name` a newer acequia wrote and leaves it as it
/// was.
fn check(name: &str, magic: &str, act: &dyn Fn(&StateDir) -> Result<(), StateError>) {
    let newer = format!("{magic}\nwhatever a later layout holds");
    let (_dir, state) = planted(name, newer.as_bytes());
    let error = act(&state).unwrap_err();
    assert!(
        matches!(error, StateError::NewerVersion { found: 9, .. }),
        "{name}: {error:?}"
    );
    assert_eq!(
        fs::read(state.path().join(name)).unwrap(),
        newer.as_bytes(),
        "{name} was touched"
    );
}

/// Files a newer acequia wrote are refused with a typed error and left
/// byte for byte as they were, whatever this version would write there.
#[test]
fn newer_files_are_refused_and_left_untouched() {
    let device = DeviceId::new(golden::home(), acequia_core::LocalId::from([1; 16]));
    let read_identity = |state: &StateDir| state.identity().map(drop);
    let write_identity = |state: &StateDir| {
        let generated = golden::generate::<Identity>(None);
        state.save_identity(&generated.samples[0].value)
    };
    check("identity", "acequia-identity v9", &read_identity);
    check("identity", "acequia-identity v9", &write_identity);
    check("prefs", "acequia-prefs v9", &|state: &StateDir| {
        state.prefs::<bool>().map(drop)
    });
    check("prefs", "acequia-prefs v9", &|state: &StateDir| {
        state.save_prefs(&true)
    });
    check("netmap", "acequia-netmap v9", &|state: &StateDir| {
        state.netmap(device).map(drop)
    });
    check("on-demand", "acequia-on-demand v9", &|state: &StateDir| {
        state.on_demand(device).map(drop)
    });
    check("on-demand", "acequia-on-demand v9", &|state: &StateDir| {
        state.save_on_demand(device, &[])
    });
    check(
        "coordinators",
        "acequia-coordinators v9",
        &|state: &StateDir| state.coordinators().map(drop),
    );
    check(
        "coordinators",
        "acequia-coordinators v9",
        &|state: &StateDir| state.save_coordinators(&[]),
    );
    check(
        "next-coordinator-key",
        "acequia-next-coordinator-key v9",
        &|state: &StateDir| state.next_coordinator_key().map(drop),
    );
    check(
        "next-coordinator-key",
        "acequia-next-coordinator-key v9",
        &|state: &StateDir| state.save_next_coordinator_key(None),
    );
    check(
        "dns-history",
        "acequia-dns-history v9",
        &|state: &StateDir| state.dns_history().map(drop),
    );
    check(
        "dns-history",
        "acequia-dns-history v9",
        &|state: &StateDir| state.save_dns_history(&DnsHistoryFile::default()),
    );
    check("analytics", "acequia-analytics v9", &|state: &StateDir| {
        state.analytics().map(drop)
    });
    check("analytics", "acequia-analytics v9", &|state: &StateDir| {
        state.save_analytics(&AnalyticsFile::default())
    });
    check("update", "acequia-update v9", &|state: &StateDir| {
        state.update().map(drop)
    });
    check("update", "acequia-update v9", &|state: &StateDir| {
        state.save_update(&UpdateFile::default())
    });
    check(
        "networks/index",
        "acequia-networks v9",
        &|state: &StateDir| NetworkStore::of(state).index().map(drop),
    );
    check(
        "networks/index",
        "acequia-networks v9",
        &|state: &StateDir| NetworkStore::of(state).save_index(&[]),
    );
    check(
        "networks/active",
        "acequia-active-network v9",
        &|state: &StateDir| NetworkStore::of(state).active().map(drop),
    );
    check(
        "networks/active",
        "acequia-active-network v9",
        &|state: &StateDir| NetworkStore::of(state).set_active(None),
    );
}

/// So is the choice about the local network.
#[test]
fn a_newer_local_network_choice_is_left_untouched() {
    check(
        "local-network",
        "acequia-local-network v9",
        &|state: &StateDir| state.local_network().map(drop),
    );
    check(
        "local-network",
        "acequia-local-network v9",
        &|state: &StateDir| state.save_local_network(LocalNetworkFile::default()),
    );
}

/// So is whether the organization keeps the DNS filter on.
#[test]
fn a_newer_dns_filter_lock_is_left_untouched() {
    check(
        "dns-filter-lock",
        "acequia-dns-filter-lock v9",
        &|state: &StateDir| state.dns_filter_lock().map(drop),
    );
    check(
        "dns-filter-lock",
        "acequia-dns-filter-lock v9",
        &|state: &StateDir| state.save_dns_filter_lock(DnsFilterLockFile::default()),
    );
}

/// The netmap a newer acequia wrote is not overwritten by this one's.
#[test]
fn newer_netmaps_are_not_overwritten() {
    let generated = golden::generate::<Netmap>(None);
    let netmap = &generated.samples[0].value;
    let newer = b"acequia-netmap v2\nlater".to_vec();
    let (_dir, state) = planted("netmap", &newer);
    assert!(matches!(
        state.save_netmap(netmap),
        Err(StateError::NewerVersion { found: 2, .. })
    ));
    assert_eq!(fs::read(state.path().join("netmap")).unwrap(), newer);
    // An older or foreign file is replaced as before.
    let (_dir, state) = planted("netmap", b"acequia-netmap v0\nold");
    state.save_netmap(netmap).unwrap();
    assert_eq!(
        state.netmap(netmap.node).unwrap().as_ref(),
        Some(&{
            let mut stored = netmap.clone();
            for peer in stored.peers.values_mut() {
                peer.endpoints.clear();
            }
            stored
        })
    );
}
