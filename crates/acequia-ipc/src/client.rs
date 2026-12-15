//! The requester side: what the app and the CLI use.

use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::admin::{AdminCall, AdminReply};

use crate::MAX_MESSAGE_BYTES;
use crate::codec::{self, CodecError};
use crate::transport::{Subscription, Transport, TransportError};
use crate::types::{Event, IpcError, Reply, Request, Response, Topics};

/// Why a request did not get a reply.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The service (or the mobile tunnel) could not be reached: not
    /// running, busy, or not the account the endpoint trusts.
    #[error("cannot reach the acequia service")]
    Transport(#[source] TransportError),
    /// The reply did not decode.
    #[error("unreadable reply from the acequia service")]
    Codec(#[source] CodecError),
    /// The service refused the request.
    #[error(transparent)]
    Service(IpcError),
}

/// Client of the node: the service's endpoint on desktop, the tunnel on
/// mobile.
#[derive(Debug, Clone)]
pub struct Client {
    transport: Arc<dyn Transport>,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Default for Client {
    /// A client of the service's endpoint ([`crate::endpoint`]).
    fn default() -> Self {
        Self::from(crate::endpoint())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl From<istmo_plugins::SystemEndpoint> for Client {
    /// A client of `endpoint`, e.g. [`crate::endpoint`] with another
    /// directory (tests, a non-default service setup).
    fn from(endpoint: istmo_plugins::SystemEndpoint) -> Self {
        Self {
            transport: Arc::new(endpoint),
        }
    }
}

impl From<Arc<dyn Transport>> for Client {
    /// A client reaching the node through `transport` (the mobile tunnel).
    fn from(transport: Arc<dyn Transport>) -> Self {
        Self { transport }
    }
}

impl Client {
    /// Sends `request` and waits for the reply (blocking).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the service is unreachable, refuses the request
    /// or answers something unreadable.
    pub fn request(&self, request: &Request) -> Result<Reply, ClientError> {
        let body = codec::encode(request).map_err(ClientError::Codec)?;
        let reply = self
            .transport
            .request(&body)
            .map_err(ClientError::Transport)?;
        decode_response(&reply)
    }

    /// [`Self::request`] for async code, on any executor.
    ///
    /// # Errors
    ///
    /// As [`Self::request`].
    pub async fn request_async(&self, request: &Request) -> Result<Reply, ClientError> {
        let body = codec::encode(request).map_err(ClientError::Codec)?;
        let reply = self
            .transport
            .request_async(body)
            .await
            .map_err(ClientError::Transport)?;
        decode_response(&reply)
    }

    /// Relays one admin call to the coordinator (blocking).
    ///
    /// # Errors
    ///
    /// As [`Self::request`]; a refusal of the coordinator is
    /// `ClientError::Service(IpcError::Admin(..))`.
    pub fn admin(&self, call: AdminCall) -> Result<AdminReply, ClientError> {
        admin_reply(self.request(&Request::Admin(Box::new(call)))?)
    }

    /// [`Self::admin`] for async code, on any executor.
    ///
    /// # Errors
    ///
    /// As [`Self::admin`].
    pub async fn admin_async(&self, call: AdminCall) -> Result<AdminReply, ClientError> {
        admin_reply(self.request_async(&Request::Admin(Box::new(call))).await?)
    }

    /// Subscribes to `topics`. The returned stream starts with the snapshot
    /// events ([`EventStream::snapshot`]).
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the service is unreachable or refuses.
    pub fn subscribe(&self, topics: Topics) -> Result<EventStream, ClientError> {
        let body = codec::encode(&topics).map_err(ClientError::Codec)?;
        let subscription = self
            .transport
            .subscribe(&body)
            .map_err(ClientError::Transport)?;
        EventStream::new(subscription)
    }
}

fn admin_reply(reply: Reply) -> Result<AdminReply, ClientError> {
    match reply {
        Reply::Admin(reply) => Ok(*reply),
        _ => Err(ClientError::Codec(CodecError::Malformed)),
    }
}

fn decode_response(bytes: &[u8]) -> Result<Reply, ClientError> {
    codec::decode::<Response>(bytes, MAX_MESSAGE_BYTES as usize)
        .map_err(ClientError::Codec)?
        .map_err(ClientError::Service)
}

/// Events of a subscription.
#[derive(Debug)]
pub struct EventStream {
    subscription: Box<dyn Subscription>,
    snapshot: Vec<Event>,
}

impl EventStream {
    fn new(subscription: Box<dyn Subscription>) -> Result<Self, ClientError> {
        let snapshot =
            codec::decode::<Vec<Event>>(subscription.snapshot(), MAX_MESSAGE_BYTES as usize)
                .map_err(ClientError::Codec)?;
        Ok(Self {
            subscription,
            snapshot,
        })
    }

    /// The state when the subscription started: one event per topic.
    #[must_use]
    pub fn snapshot(&self) -> &[Event] {
        &self.snapshot
    }

    /// The next event (blocking); `None` after `timeout`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] once the subscription ended (the service
    /// stopped or dropped a subscriber that fell behind: subscribe again).
    pub fn recv_timeout(&self, timeout: Duration) -> Result<Option<Event>, ClientError> {
        self.subscription
            .recv_timeout(timeout)
            .map_err(ClientError::Transport)?
            .map(|bytes| decode_event(&bytes))
            .transpose()
    }

    /// The next event, for async code on any executor.
    ///
    /// # Errors
    ///
    /// As [`Self::recv_timeout`].
    pub async fn recv_async(&self) -> Result<Event, ClientError> {
        let bytes = self
            .subscription
            .recv_async()
            .await
            .map_err(ClientError::Transport)?;
        decode_event(&bytes)
    }
}

fn decode_event(bytes: &[u8]) -> Result<Event, ClientError> {
    codec::decode::<Event>(bytes, MAX_MESSAGE_BYTES as usize).map_err(ClientError::Codec)
}
