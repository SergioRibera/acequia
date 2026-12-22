//! The requester side: what the app and the CLI use.

use std::sync::Arc;
use std::time::{Duration, Instant};

use acequia_core::control::admin::{AdminCall, AdminReply};

use crate::MAX_MESSAGE_BYTES;
use crate::codec::{self, CodecError};
use crate::transport::{Subscription, Transport, TransportError};
use crate::types::{Event, IpcError, Reply, Request, Topics};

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

/// A reply or error of a variant a newer service appended is
/// `ClientError::Codec(CodecError::Unsupported { .. })`.
fn decode_response(bytes: &[u8]) -> Result<Reply, ClientError> {
    codec::decode_response(bytes, MAX_MESSAGE_BYTES as usize)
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

    /// The next event (blocking); `None` after `timeout`. Events of a
    /// variant a newer service appended are skipped.
    ///
    /// # Errors
    ///
    /// [`ClientError::Transport`] once the subscription ended (the service
    /// stopped or dropped a subscriber that fell behind: subscribe again).
    pub fn recv_timeout(&self, timeout: Duration) -> Result<Option<Event>, ClientError> {
        let deadline = Instant::now().checked_add(timeout);
        loop {
            let left = deadline.map_or(timeout, |deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            let Some(bytes) = self
                .subscription
                .recv_timeout(left)
                .map_err(ClientError::Transport)?
            else {
                return Ok(None);
            };
            if let Some(event) = decode_event(&bytes)? {
                return Ok(Some(event));
            }
        }
    }

    /// The next event, for async code on any executor. Events of a variant
    /// a newer service appended are skipped.
    ///
    /// # Errors
    ///
    /// As [`Self::recv_timeout`].
    pub async fn recv_async(&self) -> Result<Event, ClientError> {
        loop {
            let bytes = self
                .subscription
                .recv_async()
                .await
                .map_err(ClientError::Transport)?;
            if let Some(event) = decode_event(&bytes)? {
                return Ok(event);
            }
        }
    }
}

/// `None` for an event of a variant this build does not know.
fn decode_event(bytes: &[u8]) -> Result<Option<Event>, ClientError> {
    match codec::decode::<Event>(bytes, MAX_MESSAGE_BYTES as usize) {
        Ok(event) => Ok(Some(event)),
        Err(CodecError::Unsupported { .. }) => Ok(None),
        Err(error) => Err(ClientError::Codec(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use acequia_core::shape;

    use super::*;
    use crate::transport::BoxFuture;

    /// A service of a newer protocol 1: answers every request with a reply
    /// variant this build does not know, and sends an unknown event before
    /// a known one.
    #[derive(Debug)]
    struct Newer;

    fn appended<T: serde::de::DeserializeOwned>() -> u8 {
        u8::try_from(shape::enum_variants::<T>().unwrap().len()).unwrap()
    }

    impl Transport for Newer {
        fn request(&self, _body: &[u8]) -> Result<Vec<u8>, TransportError> {
            Ok(vec![1, 0, appended::<Reply>(), 0])
        }

        fn request_async(&self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
            Box::pin(async move { self.request(&body) })
        }

        fn subscribe(&self, _topics: &[u8]) -> Result<Box<dyn Subscription>, TransportError> {
            let peers = codec::encode(&Event::Peers {
                netmap_version: 3,
                total: 2,
                online: 1,
            })
            .unwrap();
            Ok(Box::new(Events(Mutex::new(vec![
                peers,
                vec![1, appended::<Event>(), 7, 7],
            ]))))
        }
    }

    #[derive(Debug)]
    struct Events(Mutex<Vec<Vec<u8>>>);

    impl Subscription for Events {
        fn snapshot(&self) -> &[u8] {
            &[1, 0]
        }

        fn recv_timeout(&self, _timeout: Duration) -> Result<Option<Vec<u8>>, TransportError> {
            Ok(self.0.lock().unwrap().pop())
        }

        fn recv_async(&self) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
            Box::pin(async move {
                self.recv_timeout(Duration::ZERO)?
                    .ok_or_else(|| TransportError::timed_out(Duration::ZERO))
            })
        }
    }

    #[test]
    fn newer_replies_are_unsupported_and_newer_events_skipped() {
        let client = Client::from(Arc::new(Newer) as Arc<dyn Transport>);
        let error = client.request(&Request::Status).unwrap_err();
        assert!(
            matches!(error, ClientError::Codec(CodecError::Unsupported { .. })),
            "{error:?}"
        );
        let events = client.subscribe(Topics::default()).unwrap();
        assert!(events.snapshot().is_empty());
        assert_eq!(
            events.recv_timeout(Duration::from_secs(1)).unwrap(),
            Some(Event::Peers {
                netmap_version: 3,
                total: 2,
                online: 1
            })
        );
        assert_eq!(events.recv_timeout(Duration::from_secs(1)).unwrap(), None);
    }
}
