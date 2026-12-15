//! acequia coordinator: the control plane of one organization.
//!
//! It owns identities, devices, groups, invites and policy in a SQLite or
//! Postgres database ([`store`]) and turns them into the per-node netmaps
//! each device receives ([`Coordinator::sync`]). Replicas share nothing but
//! the database and the organization key file ([`keys`]).

pub mod config;
mod error;
pub mod keys;
pub mod model;
pub mod server;
mod service;
pub mod store;

pub use error::Error;
pub use service::{
    Affected, BLOCKLIST_REFRESH_INTERVAL, CHANGES_RETAINED, ClaimTarget, Coordinator,
    DEFAULT_INCREMENTAL_LIMIT, GroupMembers, NetmapCacheStats, NetmapUpdate, NewInvite,
    NewInviteTarget, PolicyReport, RefreshOutcome, RefreshReport, RefreshScope, SourceRefresh,
};
