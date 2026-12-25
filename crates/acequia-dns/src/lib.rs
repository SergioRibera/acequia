//! Cross-platform DNS for acequia: the local stub resolver every client
//! runs.
//!
//! - **Mesh names** ([`MeshZones`]): `<device>.<org domain>` for the node
//!   and its netmap peers, answered authoritatively (AAAA = derived IPv6,
//!   A = the node's [`acequia_core::AliasTable`] alias, PTR for both). Names
//!   under a mesh domain never leave the node.
//! - **Split DNS**: everything else goes to [`Upstreams`] over UDP, with TCP
//!   on truncation, retries, failover and response validation.
//! - **Filtering** ([`Filter`]): coordinator-pinned [`Blocklist`]s, local
//!   allowlist, public DoH endpoints, and the Firefox canary.
//! - **Block history** ([`BlockHistory`]): the names the filter blocked,
//!   kept on the device for the person using it, fed through one
//!   [`BlockSink`] hook that other consumers can share.
//! - **Cache** honoring TTLs, with negative caching (RFC 2308).
//! - **Server**: UDP + TCP listener with limits and graceful shutdown.
//! - **Fetcher** (feature `fetch`): downloads pinned lists, verifies them and
//!   caches them on disk by hash.
//!
//! Pointing the operating system at the stub (systemd-resolved, NRPT, macOS
//! resolver files, mobile VPN DNS settings) is the job of a per-OS
//! integration layered on [`Server::local_addr`] and the mesh domains;
//! embedders that see DNS packets directly (mobile packet tunnels) call
//! [`Resolver::handle`] instead of running a [`Server`].
//!
//! ```no_run
//! # async fn example(
//! #     netmap: acequia_core::Netmap,
//! #     own_name: acequia_core::DeviceName,
//! #     domain: acequia_core::OrgDomain,
//! #     lists: Vec<acequia_dns::Blocklist>,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//! use std::time::Instant;
//!
//! use acequia_core::AliasTable;
//! use acequia_dns::{
//!     Filter, MeshDomains, MeshZones, Resolver, ResolverConfig, Server, ServerConfig, Upstreams,
//! };
//!
//! let system_resolvers = ["192.0.2.53:53".parse()?];
//! let resolver = Arc::new(Resolver::new(
//!     ResolverConfig::default(),
//!     Upstreams::from_node(&netmap.dns, &system_resolvers),
//! ));
//! let server = Server::bind(
//!     "127.0.0.53:53".parse()?,
//!     Arc::clone(&resolver),
//!     ServerConfig::default(),
//! )
//! .await?;
//!
//! // On every netmap change:
//! let mut aliases = AliasTable::default();
//! aliases.sync_netmap(&netmap, Instant::now());
//! let domains = MeshDomains::new(netmap.node.org(), domain);
//! resolver.set_zones(MeshZones::build(&netmap, Some(&own_name), &domains, &aliases));
//!
//! // When the pinned blocklists are loaded:
//! let filter = lists
//!     .into_iter()
//!     .fold(Filter::builder(), |builder, list| builder.blocklist(list))
//!     .block_doh_endpoints(true)
//!     .build();
//! resolver.set_filter(filter);
//!
//! server.shutdown().await;
//! # Ok(())
//! # }
//! ```

mod blocklist;
mod cache;
#[cfg(feature = "fetch")]
mod fetch;
mod filter;
mod forward;
mod history;
mod resolver;
mod server;
mod stats;
mod zone;

pub use blocklist::{BlockSource, Blocklist, BlocklistError};
pub use cache::CacheConfig;
#[cfg(feature = "fetch")]
pub use fetch::{Destinations, FetchConfig, FetchError, Fetcher, Loaded, UrlOrigin};
pub use filter::{
    BlockResponse, Considered, DEFAULT_BLOCKED_TTL, DOH_ENDPOINTS, FIREFOX_CANARY, Filter,
    FilterBuilder, FilterRule, InvalidRuleName, PASSED_TTL,
};
pub use forward::{ForwardConfig, Upstreams};
pub use history::{BlockEvent, BlockHistory, BlockSink, BlockSinks, BlockedName, HistoryLimits};
pub use resolver::{MeshLookup, Resolver, ResolverConfig, Transport};
pub use server::{RateLimit, Server, ServerConfig, ServerError};
pub use stats::Stats;
pub use zone::{DomainConflict, MeshDomains, MeshZones};
