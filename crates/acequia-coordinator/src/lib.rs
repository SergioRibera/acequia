//! acequia coordinator: the control plane of one organization.
//!
//! It owns identities, devices, groups, invites and policy in a SQLite or
//! Postgres database ([`store`]) and turns them into the per-node netmaps
//! each device receives ([`Coordinator::sync`]). Replicas share nothing but
//! the database and the organization key file ([`keys`]).

pub mod analytics;
pub mod api;
pub mod backup;
pub mod config;
pub mod doctor;
mod error;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
pub mod keys;
mod limits;
pub mod metrics;
pub mod model;
pub mod oidc;
pub mod scim;
pub mod server;
mod service;
pub mod setup;
pub mod store;
pub mod web;

pub use error::Error;
pub use service::{
    ACTIVITY_RETENTION_SECS, AdminOutcome, Admission, Affected, ApiCall, ApiCaller, ApiInvite,
    ApiInviteTarget, ApiUserOrigin, Audience, BLOCKLIST_REFRESH_INTERVAL, CHANGES_RETAINED,
    CLAIM_WINDOW_SECS, CONTACT_EMAIL_MAX, CallbackOutcome, CallbackQuery, Caller, ClaimTarget,
    Coordinator, DEFAULT_INCREMENTAL_LIMIT, Dispatch, EXIT_NOTICE_COOLDOWN_SECS, EXTERNAL_REF_MAX,
    Enrollment, GroupMembers, InviteLinks, InviteMade, KEY_RETENTION_SECS, KeyRotation, LOGIN_TTL,
    LiveReplica, MAX_LIVE_TOKENS, MAX_LOGINS_PER_KEY, MAX_PENDING_PER_AUTHOR, MemberChange,
    NetmapCacheStats, NetmapUpdate, NewInvite, NewInviteTarget, PEER_CAP, POSTURE_INTERVAL_SECS,
    PolicyReport, Pruned, RETENTION_DAYS_MIN, RefreshOutcome, RefreshReport, RefreshScope,
    Retention, SourceRefresh, TOKEN_RETENTION_SECS, TokenRefusal, Upkeep, UserFilter, Via,
};
pub use service::{
    DELIVERY_RETENTION_SECS, DeliveryRound, FAILING_NOTICE_AFTER_SECS, HELD_MAX, LEASE_SECS,
    MAX_ATTEMPTS, PAUSE_AFTER_EVENTS, PAUSE_AFTER_SECS, PAYLOAD_MAX, REPLICA_IN_FLIGHT,
    RETRY_DELAYS, ROTATION_GRACE_SECS, RUNTIME_WINDOW_SECS, Reseal, SECRET_CLAIM_SECS,
    WEBHOOK_IN_FLIGHT, WebhookDestinations, next_delay, webhook_secret,
};
pub use service::{
    DIRECTORY_FORMAT, DeviceSelection, DirectoryExport, EXPORT_VERSION, Erased, ErasureOptions,
    ErasurePlan, Mention, PERSON_FORMAT, PersonExport, RevocationPlan, Revoked, SelectedDevice,
};
pub use service::{
    Disconnect, MapTo, OnDeactivate, SCIM_EVENT_RETENTION_SECS, SCIM_FAILING_AFTER_SECS,
    SCIM_FAILURES, SCIM_MAPPED_MAX, SCIM_PAGE_MAX, SCIM_ROTATION_GRACE_SECS, ScimError, ScimEvent,
    ScimEventKind, ScimGroup, ScimPerson, ScimProvider, ScimState, ScimStatus, ScimTarget,
    ScimUser, UnknownValue,
};
