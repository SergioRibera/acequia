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

use serde::{Deserialize, Serialize};

use crate::types::{Join, Login, Request, Topics};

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
}
