//! Fixtures shared by the fuzz targets and the seed writer: one
//! organization, a node and a few peers with signed records, owners,
//! groups and aliases.

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Instant;

use acequia_core::{AliasTable, DeviceId, InboundRule, Netmap, OrgId, OrgPublicKey, OrgSigningKey};
use acequia_dns::{MeshDomains, MeshZones, Resolver, ResolverConfig, Upstreams};
use acequia_tunnel::testing::NetmapFixture;

/// The node every target runs as.
pub const NODE: u8 = 1;

/// Its peers.
pub const PEERS: [u8; 4] = [2, 3, 4, 5];

/// The organization of every fixture (the same key as the crates' fuzzing
/// entry points use).
#[must_use]
pub fn fixture() -> NetmapFixture {
    NetmapFixture::default()
}

/// The organization's public key (the fixture's secret is `[7; 32]`).
#[must_use]
pub fn org_key() -> OrgPublicKey {
    OrgSigningKey::from_secret(&[7; 32]).public_key()
}

/// The organization's id.
#[must_use]
pub fn org() -> OrgId {
    fixture().org()
}

/// The node's netmap: its peers, peer 2 and 3 owned by user 9, peer 3 and
/// 4 in group 8, and `rules`.
#[must_use]
pub fn netmap(rules: BTreeSet<InboundRule>) -> Netmap {
    // Signing the records dominates a target's cost per input: sign once.
    static SIGNED: OnceLock<Netmap> = OnceLock::new();
    let mut netmap = SIGNED
        .get_or_init(|| {
            let fx = fixture();
            let mut netmap = fx.netmap(fx.device(NODE), &[]);
            for n in PEERS {
                let owner = (n <= 3).then(|| fx.user(9));
                let groups = if (3..=4).contains(&n) {
                    BTreeSet::from([fx.group(8)])
                } else {
                    BTreeSet::new()
                };
                netmap.peers.insert(fx.device(n), fx.peer(n, owner, groups));
            }
            netmap
        })
        .clone();
    netmap.rules = rules;
    netmap
}

/// Aliases synced with `netmap`.
#[must_use]
pub fn aliases(netmap: &Netmap) -> AliasTable {
    let mut aliases = AliasTable::default();
    aliases.sync_netmap(netmap, Instant::now());
    aliases
}

/// Peer `n` of the fixture.
#[must_use]
pub fn device(n: u8) -> DeviceId {
    fixture().device(n)
}

/// The organization's domain.
pub const DOMAIN: &str = "acme.example";

/// A resolver answering the fixture's netmap names under [`DOMAIN`], with
/// no upstreams (names outside the mesh get SERVFAIL without a packet
/// leaving the process).
#[must_use]
pub fn resolver() -> Resolver {
    let netmap = netmap(BTreeSet::new());
    let aliases = aliases(&netmap);
    let domains = MeshDomains::new(
        org(),
        acequia_core::OrgDomain::try_from(DOMAIN).expect("invariant: a valid domain literal"),
    );
    let resolver = Resolver::new(ResolverConfig::default(), Upstreams::default());
    resolver.set_zones(MeshZones::build(&netmap, None, &domains, &aliases));
    resolver
}

/// Runs `future` to completion on a runtime shared by every input.
pub fn block_on<F: std::future::Future>(future: F) -> F::Output {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime builds")
        })
        .block_on(future)
}

/// An input cut into parts: a selector byte, then parts of a 16-bit
/// little-endian length and that many bytes (the last part takes what is
/// left when the length runs past the end). Seeds are written with
/// [`frame`], so the fuzzer starts from inputs that reach deep.
#[derive(Debug)]
pub struct Parts<'a> {
    /// The selector byte (0 when the input is empty).
    pub selector: u8,
    parts: Vec<&'a [u8]>,
}

impl<'a> Parts<'a> {
    /// Cuts `data`.
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        let Some((&selector, mut rest)) = data.split_first() else {
            return Self {
                selector: 0,
                parts: Vec::new(),
            };
        };
        let mut parts = Vec::new();
        while let Some((len, tail)) = rest.split_first_chunk::<2>() {
            let len = usize::from(u16::from_le_bytes(*len));
            let (part, next) = tail.split_at(len.min(tail.len()));
            parts.push(part);
            rest = next;
        }
        Self { selector, parts }
    }

    /// Part `index`, empty when absent.
    #[must_use]
    pub fn bytes(&self, index: usize) -> &'a [u8] {
        self.parts.get(index).copied().unwrap_or_default()
    }

    /// Part `index` as text, when it is UTF-8.
    #[must_use]
    pub fn text(&self, index: usize) -> Option<&'a str> {
        std::str::from_utf8(self.bytes(index)).ok()
    }

    /// Every part from `index` on.
    #[must_use]
    pub fn rest(&self, index: usize) -> &[&'a [u8]] {
        self.parts.get(index..).unwrap_or_default()
    }
}

/// The input [`Parts::new`] cuts into `selector` and `parts`.
///
/// # Panics
///
/// When a part is longer than 65 535 bytes.
#[must_use]
pub fn frame(selector: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![selector];
    for part in parts {
        let len = u16::try_from(part.len()).expect("a seed part fits 64 KiB");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}
