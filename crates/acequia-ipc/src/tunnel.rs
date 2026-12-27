//! The API between the app and the tunnel on Android and iOS.
//!
//! There the node runs where the OS starts the tunnel: in the app's
//! process on Android (the `VpnService`), in the packet tunnel extension
//! on iOS. The app talks to it through istmo's VPN plugin: an
//! [`AppMessage`] goes out with `VpnClient::send_message` and its answer
//! comes back as the reply; events come on `VpnClient::tunnel_messages`,
//! each an encoded [`Event`](crate::Event). Every message uses the
//! versioned [`codec`](crate::codec).
//!
//! The messages are the service's own ([`Request`](crate::Request),
//! [`Response`](crate::Response), [`Topics`](crate::Topics)), so the app's
//! backend is the same on every platform; only the transport differs.
//! The tunnel serves a single app (the OS lets no other process talk to
//! it), so it authorizes nothing: every request is the device owner's.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::types::{Join, Login, Request, Topics};

/// How long the tunnel waits for its node to take a change.
pub const CHANGE_WAIT: Duration = Duration::from_secs(5);
/// How long the tunnel waits for an admin call or a provider login step,
/// above the relay's own timeout ([`crate::ADMIN_TIMEOUT`]).
pub const ADMIN_WAIT: Duration = Duration::from_secs(10);
/// How long the tunnel resolves a link's coordinators before a join or an
/// enrollment.
pub const RESOLVE_WAIT: Duration = Duration::from_secs(3);
/// What the app adds to the tunnel's own wait before it gives up: the
/// message's trip and the node's work around the wait.
const ANSWER_MARGIN: Duration = Duration::from_secs(2);

/// How long the app waits for the tunnel's answer to `request`: longer
/// than the tunnel itself waits, so the tunnel's typed answer (a refusal,
/// a timeout of its own) arrives before the app gives up.
#[must_use]
pub fn answer_wait(request: &Request) -> Duration {
    let tunnel = match request {
        Request::Status
        | Request::Peers { .. }
        | Request::Dns
        | Request::Logs { .. }
        | Request::Posture
        | Request::ExitNodes
        | Request::InspectInvite(_)
        | Request::Networks
        | Request::Metrics
        | Request::Diagnostics(_)
        | Request::DnsHistory(_)
        | Request::DnsLists
        | Request::DnsRules
        | Request::DnsFilterLock
        | Request::AnalyticsPreview
        | Request::Updates
        | Request::CheckUpdates
        | Request::InstallUpdate { .. }
        | Request::Reauthentication
        | Request::Suspension
        | Request::LocalNetwork
        | Request::SetOperator { .. } => Duration::ZERO,
        Request::Up
        | Request::Down
        | Request::StopService
        | Request::Login(_)
        | Request::Logout
        | Request::SetPreferences(_)
        | Request::SetLocalNetwork { .. }
        | Request::SwitchNetwork { .. }
        | Request::CancelSwitch
        | Request::RenameNetwork { .. }
        | Request::RemoveNetwork { .. }
        | Request::CheckNetwork { .. }
        | Request::ClearDnsHistory
        | Request::RecordDnsHistory { .. } => CHANGE_WAIT,
        Request::Admin(_) | Request::LinkLogin(_) => ADMIN_WAIT,
        Request::Ping { .. } => crate::PING_WAIT,
        Request::DeviceChecks => crate::DEVICE_CHECKS_WAIT,
        Request::Join(_) | Request::Enroll(_) => RESOLVE_WAIT.saturating_add(CHANGE_WAIT),
        Request::Enrollment(_) | Request::LoginStart(_) => RESOLVE_WAIT.saturating_add(ADMIN_WAIT),
    };
    tunnel.saturating_add(ANSWER_MARGIN)
}

/// What the app sends the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppMessage {
    /// A request; the answer is an encoded [`Response`](crate::Response).
    Request(Request),
    /// Start receiving events of `topics`; the answer is the encoded
    /// snapshot (`Vec<Event>`), the events follow as tunnel messages. A
    /// new subscription replaces the previous one.
    Subscribe(Topics),
}

/// What the app hands the OS when it starts the tunnel (the start
/// options, or the VPN profile's configuration for starts without the
/// app: Android always-on, iOS on-demand and the Settings toggle).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StartOptions {
    /// Register with this invite before connecting; `None`: resume the
    /// registered device (or join with [`StartOptions::join`]).
    pub login: Option<Login>,
    /// Register with this invite link before connecting (the tunnel
    /// resolves its coordinator); taken when `login` is `None`.
    pub join: Option<Join>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec;

    #[test]
    fn app_messages_round_trip() {
        for message in [
            AppMessage::Request(Request::Status),
            AppMessage::Subscribe(Topics {
                state: true,
                peers: true,
                ..Topics::default()
            }),
        ] {
            let bytes = codec::encode(&message).unwrap();
            assert_eq!(
                codec::decode::<AppMessage>(&bytes, crate::MAX_ADMIN_REQUEST_BYTES).unwrap(),
                message
            );
        }
        let bytes = codec::encode(&StartOptions::default()).unwrap();
        assert_eq!(
            codec::decode::<StartOptions>(&bytes, crate::MAX_REQUEST_BYTES).unwrap(),
            StartOptions::default()
        );
    }

    #[test]
    fn the_app_outwaits_the_tunnel() {
        use acequia_core::control::admin::AdminCall;
        assert_eq!(answer_wait(&Request::Status), ANSWER_MARGIN);
        assert!(answer_wait(&Request::Up) > CHANGE_WAIT);
        assert!(answer_wait(&Request::Admin(Box::new(AdminCall::WhoAmI))) > ADMIN_WAIT);
        assert!(answer_wait(&Request::Admin(Box::new(AdminCall::WhoAmI))) > crate::ADMIN_TIMEOUT);
        let peer = acequia_core::DeviceId::new(
            acequia_core::OrgSigningKey::from_secret(&[1; 32])
                .public_key()
                .org_id(),
            acequia_core::LocalId::from([2; 16]),
        );
        assert!(answer_wait(&Request::Ping { peer }) > crate::PING_WAIT);
    }
}
