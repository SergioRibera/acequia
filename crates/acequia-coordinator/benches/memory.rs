//! What the coordinator holds per peer of an attached node: the peer set a
//! cached netmap view, the session and the router share, and the router's
//! watcher entries.
//!
//! `cargo bench -p acequia-coordinator --bench memory`; `cargo test` runs
//! each benchmark once with a small size. Retained heap is
//! `alloc + grow - dealloc - shrink`: every benchmark returns what it
//! builds.

use std::collections::BTreeSet;
use std::sync::Arc;

use acequia_coordinator::server::measure_router;
use acequia_core::{DeviceId, LocalId, OrgId};
use divan::{AllocProfiler, Bencher};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

fn main() {
    divan::main();
}

fn device(serial: u32) -> DeviceId {
    let mut local = [0; 16];
    local[..4].copy_from_slice(&serial.to_be_bytes());
    DeviceId::new(OrgId::from([7; 32]), LocalId::from(local))
}

fn sizes() -> &'static [u32] {
    if std::env::args().any(|arg| arg == "--bench") {
        &[1_000, 10_000, 100_000]
    } else {
        &[100]
    }
}

/// One `BTreeSet<DeviceId>` of the peers, as each of the view cache, the
/// session and the router held before.
#[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
fn btree_peer_set(bencher: Bencher<'_, '_>, peers: u32) {
    bencher.bench(|| (1..=peers).map(device).collect::<BTreeSet<DeviceId>>());
}

/// The shared sorted slice the three hold now (one allocation for all).
#[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
fn shared_peer_set(bencher: Bencher<'_, '_>, peers: u32) {
    bencher.bench(|| (1..=peers).map(device).collect::<Arc<[DeviceId]>>());
}

/// The router with ten attached sessions holding the same peers: watcher
/// entries are 4-byte session slots. The peer slice is built outside the
/// measurement (it belongs to the view cache).
#[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
fn router_ten_sessions(bencher: Bencher<'_, '_>, peers: u32) {
    let shared: Arc<[DeviceId]> = (1..=peers).map(device).collect();
    let sessions: Vec<DeviceId> = (0..10).map(|n| device(u32::MAX - n)).collect();
    bencher.bench(|| measure_router(&sessions, &shared));
}

/// The router with one attached session.
#[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
fn router_one_session(bencher: Bencher<'_, '_>, peers: u32) {
    let shared: Arc<[DeviceId]> = (1..=peers).map(device).collect();
    let sessions = [device(u32::MAX)];
    bencher.bench(|| measure_router(&sessions, &shared));
}
