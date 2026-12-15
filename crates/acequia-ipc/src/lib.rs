//! The IPC API of the acequia client service: what the app (UI/tray) and the
//! CLI send to the privileged daemon and what it answers.
//!
//! Transport is istmo's [`SystemEndpoint`] (a Unix socket in `/run/istmo`, a
//! protected named pipe on Windows), open to every local user; the daemon
//! authorizes each request from the peer's OS credentials: reads
//! ([`Access::Read`]) are allowed to everyone, changes ([`Access::Change`])
//! only to administrators and the operator account.
//!
//! Every message is a varint protocol version followed by the postcard
//! encoding of a [`Request`], a [`Response`], [`Topics`] or an [`Event`]
//! ([`codec`]). Decoding checks the version first, rejects trailing bytes and
//! validates every field through the `acequia-core` types (`DeviceName`,
//! `InviteCode`, `CoordinatorKey`, …) and [`OperatorName`].
//!
//! Nothing secret crosses this API: no private key, no invite secret in a
//! reply, no peer underlay endpoint (only whether a peer is online).

mod client;
pub mod codec;
mod types;

use std::time::Duration;

use istmo_plugins::{EndpointName, SystemEndpoint};

pub use client::{Client, ClientError, EventStream};
pub use codec::{CodecError, PROTOCOL_VERSION};
pub use types::{
    Access, BlocklistStatus, CoordinatorTarget, DnsStats, DnsStatus, Event, ExitNode, IpcError,
    Login, LoginState, NetmapInfo, OperatorName, OperatorNameError, PeerInfo, PeerPage,
    Preferences, PreferencesUpdate, Reply, Request, Response, SelfDevice, SessionState, Status,
    SystemDns, Topics, Traffic, TunnelState,
};

/// Name of the service's system endpoint.
pub const ENDPOINT_NAME: &str = "acequia.service";

/// Largest request the service decodes, in bytes. Requests are small (the
/// largest is a login with an invite code and a device name).
pub const MAX_REQUEST_BYTES: usize = 4096;

/// Largest message either end accepts: replies and events. A status, a page
/// of peers or a log tail stays well below it.
pub const MAX_MESSAGE_BYTES: u32 = 1 << 20;

/// Most peers one [`Request::Peers`] page returns.
pub const MAX_PEERS_PAGE: u32 = 256;

/// Most log lines one [`Request::Logs`] returns.
pub const MAX_LOG_LINES: u16 = 500;

/// Requests one local user may have in flight (plus subscriptions).
pub const MAX_CLIENTS_PER_USER: usize = 4;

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
#[must_use]
pub fn endpoint() -> SystemEndpoint {
    let name = EndpointName::try_from(ENDPOINT_NAME)
        .expect("invariant: the endpoint name is a valid istmo endpoint name");
    SystemEndpoint::from(name)
        .with_max_message_len(MAX_MESSAGE_BYTES)
        .with_max_clients_per_user(MAX_CLIENTS_PER_USER)
        .with_max_subscribers(MAX_SUBSCRIBERS)
        .with_reply_wait(REPLY_WAIT)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_endpoint_name_is_valid() {
        assert_eq!(super::endpoint().name().as_str(), super::ENDPOINT_NAME);
    }
}
