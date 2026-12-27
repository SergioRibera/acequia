//! The IPC API of the acequia client service: what the app (UI/tray) and the
//! CLI send to the privileged daemon and what it answers.
//!
//! On desktop the transport is istmo's `SystemEndpoint` (a Unix socket in
//! `/run/istmo`, a protected named pipe on Windows), open to every local
//! user; the daemon authorizes each request from the peer's OS credentials:
//! reads ([`Access::Read`]) are allowed to everyone, changes
//! ([`Access::Change`]) only to administrators and the operator account,
//! and choosing the operator ([`Access::Admin`]) only to administrators.
//! Registering a device nobody registered ([`Access::Register`]) is open
//! to every local user, who then becomes its operator.
//! On Android and iOS the same messages travel between the app and the
//! tunnel the OS runs ([`tunnel`]), through any [`transport::Transport`].
//!
//! Every message is a varint protocol version followed by the postcard
//! encoding of a [`Request`], a [`Response`], [`Topics`] or an [`Event`]
//! ([`codec`]). Decoding checks the version first, rejects trailing bytes and
//! validates every field through the `acequia-core` types (`DeviceName`,
//! `InviteCode`, `CoordinatorKey`, …) and [`OperatorName`].
//!
//! Nothing secret crosses this API: no private key, no peer underlay
//! endpoint (only whether a peer is online). The one secret a reply carries
//! is the code (and link) of an invitation an authorized caller just
//! created through [`Request::Admin`], answered to that caller only (never
//! in events or logs; the `Debug` of `InviteCode` and `InviteLink` hides
//! it). Requests carry invite codes and links the other way
//! ([`Request::Login`], [`Request::Join`], [`Request::InspectInvite`]);
//! the service logs neither.
//!
//! Admin calls ([`Request::Admin`]) are relayed over the device's control
//! session and act as the device's owner, so only administrators and the
//! operator may make them ([`Access::Account`]); the coordinator then
//! authorizes each call by that person's roles. The same rule applies to
//! reading what the coordinator tells that person ([`Topics::notices`],
//! [`Request::Posture`]), and to the names the DNS filter blocked on the
//! device ([`dns_history`]), which reveal what the person browses.

pub mod analytics;
mod client;
pub mod codec;
pub mod diagnostics;
pub mod dns_history;
mod session_end;
pub mod transport;
pub mod tunnel;
mod types;
pub mod updates;

use std::time::Duration;

pub use client::{Client, ClientError, EventStream};
pub use codec::{CodecError, PROTOCOL_VERSION};
pub use session_end::SessionEnd;
pub use types::{
    Access, BlocklistStatus, CoordinatorTarget, Dials, DnsStats, DnsStatus, Drops, EnrollRequest,
    EnrollTarget, EnrollmentView, Event, ExitNode, ExitNodeInfo, ExitServing, ExitStatus, ExitUse,
    InvitePreview, IpcError, Join, JoinError, LocalNetwork, LockedAction, Login, LoginStartRequest,
    LoginState, MAX_NETWORKS, Membership, NetmapInfo, NetworkError, NetworkInfo, NetworkLabel,
    NetworkLabelError, NetworkState, Networks, OperatorName, OperatorNameError, PathCounts,
    PeerInfo, PeerPage, PeerPath, PinMismatch, Pong, PostureState, Preferences, PreferencesUpdate,
    Reply, Request, Response, SelfDevice, SessionState, Status, SwitchConfirmation, SwitchProgress,
    SwitchStep, SystemDns, Topics, Traffic, TunnelMetrics, TunnelState, UNREACHABLE_AFTER_SECS,
};

/// Name of the service's system endpoint.
pub const ENDPOINT_NAME: &str = "acequia.service";

/// Largest request the service decodes, in bytes. Requests are small (the
/// largest is a login with an invite code and a device name).
pub const MAX_REQUEST_BYTES: usize = 4096;

/// Largest admin request the service decodes, in bytes: a rule edit with
/// every selector full, or a group's allowed domains (up to
/// [`acequia_core::control::admin::DOMAINS_MAX`] names).
pub const MAX_ADMIN_REQUEST_BYTES: usize = 256 * 1024;

/// How long the service waits for the coordinator to answer an admin call
/// before answering [`IpcError::Timeout`]; below [`REPLY_WAIT`] so the
/// requester gets that answer instead of a dropped connection.
pub const ADMIN_TIMEOUT: Duration = Duration::from_secs(8);

/// How long the service waits for the answer to a [`Request::Ping`]
/// before answering it unanswered.
pub const PING_WAIT: Duration = Duration::from_secs(3);

/// How long the node looks at the device's posture checks for
/// [`Request::DeviceChecks`].
pub const DEVICE_CHECKS_WAIT: Duration = Duration::from_secs(8);

/// Admin calls the service relays at once; more are answered
/// [`IpcError::Busy`].
pub const MAX_ADMIN_IN_FLIGHT: usize = 8;

/// Largest message either end accepts: replies and events. A status, a page
/// of peers or a log tail stays well below it.
pub const MAX_MESSAGE_BYTES: u32 = 1 << 20;

/// Most peers one [`Request::Peers`] page returns.
pub const MAX_PEERS_PAGE: u32 = 256;

/// Most log lines one [`Request::Logs`] returns.
pub const MAX_LOG_LINES: u16 = 500;

/// Connections one local user may hold at once, subscriptions included.
/// The desktop app alone keeps five subscriptions open (the tray, and the
/// state and the coordinator's notices once for the window and once for
/// when there is none), reads the status with five requests at once, and an
/// action of another program makes up to six; with fewer, its requests and
/// resubscriptions are turned away as busy while the window waits for them.
pub const MAX_CLIENTS_PER_USER: usize = 16;

/// Event subscriptions the service keeps at once.
pub const MAX_SUBSCRIBERS: usize = 32;

/// How long a requester waits for the service's reply. Changes are answered
/// once the daemon accepted them, never after slow work (registering, the
/// tunnel coming up): watch [`Event`]s or poll [`Request::Status`] for that.
pub const REPLY_WAIT: Duration = Duration::from_secs(10);

/// The service's endpoint with the limits both ends must agree on.
///
/// # Panics
///
/// Never: [`ENDPOINT_NAME`] is a valid endpoint name (checked by a test).
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[must_use]
pub fn endpoint() -> istmo_plugins::SystemEndpoint {
    use istmo_plugins::{EndpointName, SystemEndpoint};

    let name = EndpointName::try_from(ENDPOINT_NAME)
        .expect("invariant: the endpoint name is a valid istmo endpoint name");
    SystemEndpoint::from(name)
        .with_max_message_len(MAX_MESSAGE_BYTES)
        .with_max_clients_per_user(MAX_CLIENTS_PER_USER)
        .with_max_subscribers(MAX_SUBSCRIBERS)
        .with_reply_wait(REPLY_WAIT)
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod tests {
    #[test]
    fn the_endpoint_name_is_valid() {
        assert_eq!(super::endpoint().name().as_str(), super::ENDPOINT_NAME);
    }
}
