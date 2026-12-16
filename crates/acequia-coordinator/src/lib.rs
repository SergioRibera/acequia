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
pub mod oidc;
pub mod server;
mod service;
pub mod setup;
pub mod store;
pub mod web;

pub use error::Error;
pub use service::{
    AdminOutcome, Admission, Affected, Audience, BLOCKLIST_REFRESH_INTERVAL, CHANGES_RETAINED,
    CallbackOutcome, CallbackQuery, Caller, ClaimTarget, Coordinator, DEFAULT_INCREMENTAL_LIMIT,
    Dispatch, EXIT_NOTICE_COOLDOWN_SECS, Enrollment, GroupMembers, InviteLinks, LOGIN_TTL,
    MAX_LOGINS_PER_KEY, MAX_PENDING_PER_AUTHOR, NetmapCacheStats, NetmapUpdate, NewInvite,
    NewInviteTarget, PEER_CAP, POSTURE_INTERVAL_SECS, PolicyReport, RefreshOutcome, RefreshReport,
    RefreshScope, SourceRefresh,
};
