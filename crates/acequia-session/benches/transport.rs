//! Heap of one established zudp secure session over loopback: a listening
//! socket and a connected client that exchanged one message, against two
//! idle sockets. The difference is the per-session state of both ends
//! (Noise transport state, peer tables, stream buffers) after the
//! handshake, before any traffic is in flight.
//!
//! Everything runs on a fresh current-thread runtime on the benchmark
//! thread, so the allocation profiler sees the tasks zudp spawns and no
//! task of an earlier iteration frees memory inside a later one. Retained bytes are
//! `alloc + grow - dealloc - shrink`.

#![expect(
    clippy::unwrap_used,
    reason = "benchmark setup: a panic is the right failure"
)]

use std::net::{IpAddr, Ipv4Addr};

use acequia_core::StaticKeypair;
use bytes::Bytes;
use divan::{AllocProfiler, Bencher};
use tokio::runtime::Runtime;
use zudp::{Keypair, RawBytes, Zudp, ZudpConn, ZudpSocket};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn main() {
    divan::main();
}

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn keypair() -> Keypair {
    let keys = StaticKeypair::generate().unwrap();
    Keypair {
        public: *keys.public(),
        private: *keys.secret(),
    }
}

async fn socket(keys: Keypair) -> ZudpSocket<RawBytes> {
    Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .security(keys)
        .listen::<RawBytes>()
        .await
        .unwrap()
}

/// Two idle secure sockets: the baseline.
#[divan::bench(sample_count = 5, sample_size = 1)]
fn idle_sockets(bencher: Bencher<'_, '_>) {
    bencher
        .with_inputs(|| (runtime(), keypair(), keypair()))
        .bench_local_values(|(runtime, a, b)| {
            let sockets = runtime.block_on(async { (socket(a).await, socket(b).await) });
            (runtime, sockets)
        });
}

/// A listening socket and a client after the handshake and one message.
#[divan::bench(sample_count = 5, sample_size = 1)]
fn established_session(bencher: Bencher<'_, '_>) {
    bencher
        .with_inputs(|| (runtime(), keypair(), keypair()))
        .bench_local_values(|(runtime, server, client)| {
            let session = runtime.block_on(async {
                let server_key = server.public;
                let mut listener = socket(server).await;
                let addr = listener.local_addr().unwrap();
                let conn: ZudpConn<RawBytes> = Zudp::default()
                    .bind_ip(LOOPBACK)
                    .port(0)
                    .security(client)
                    .pin_remote_key(server_key)
                    .connect::<RawBytes>(addr)
                    .await
                    .unwrap();
                conn.send(RawBytes(Bytes::from_static(b"hello")))
                    .await
                    .unwrap();
                listener.recv().await.unwrap();
                (listener, conn)
            });
            (runtime, session)
        });
}
