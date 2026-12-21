//! How a [`Client`](crate::Client) reaches the node that answers it.
//!
//! On desktop the node is the client service and the transport is istmo's
//! [`SystemEndpoint`](istmo_plugins::SystemEndpoint) ([`endpoint`](crate::endpoint)).
//! On Android and iOS the node is the tunnel the OS runs (in the app's
//! process on Android, in the packet tunnel extension on iOS) and the app
//! carries the same messages through istmo's VPN plugin
//! ([`crate::tunnel`]); it implements [`Transport`] for that.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// A boxed, sendable future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a message did not reach the node or its answer did not come back.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct TransportError(Box<dyn std::error::Error + Send + Sync>);

impl TransportError {
    /// Wraps the transport's own error.
    pub fn new(error: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self(Box::new(error))
    }

    /// The node took longer than `after` to answer: it may still apply the
    /// request.
    #[must_use]
    pub fn timed_out(after: Duration) -> Self {
        Self::new(TimedOut(after))
    }

    /// Whether the node did not answer in time (rather than being
    /// unreachable).
    #[must_use]
    pub fn is_timeout(&self) -> bool {
        self.0.is::<TimedOut>()
    }
}

/// See [`TransportError::timed_out`].
#[derive(Debug, thiserror::Error)]
#[error("no answer within {0:?}")]
struct TimedOut(Duration);

/// Request/reply and subscriptions between a client and a node, as bytes
/// the [`codec`](crate::codec) encodes.
pub trait Transport: Send + Sync + fmt::Debug {
    /// Sends `body` and waits for the reply (blocking).
    ///
    /// # Errors
    ///
    /// [`TransportError`] when the node is unreachable.
    fn request(&self, body: &[u8]) -> Result<Vec<u8>, TransportError>;

    /// [`Transport::request`] for async code, on any executor.
    fn request_async(&self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, TransportError>>;

    /// Subscribes with the encoded topics `topics`.
    ///
    /// # Errors
    ///
    /// [`TransportError`] when the node is unreachable or refuses.
    fn subscribe(&self, topics: &[u8]) -> Result<Box<dyn Subscription>, TransportError>;
}

/// A subscription's encoded events.
pub trait Subscription: Send + Sync + fmt::Debug {
    /// The encoded snapshot events the subscription started with.
    fn snapshot(&self) -> &[u8];

    /// The next encoded event (blocking); `None` after `timeout`.
    ///
    /// # Errors
    ///
    /// [`TransportError`] once the subscription ended.
    fn recv_timeout(&self, timeout: Duration) -> Result<Option<Vec<u8>>, TransportError>;

    /// The next encoded event, for async code on any executor.
    fn recv_async(&self) -> BoxFuture<'_, Result<Vec<u8>, TransportError>>;
}

/// The client service's endpoint.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod endpoint {
    use std::time::Duration;

    use istmo_plugins::SystemEndpoint;

    use super::{BoxFuture, Subscription, Transport, TransportError};

    impl Transport for SystemEndpoint {
        fn request(&self, body: &[u8]) -> Result<Vec<u8>, TransportError> {
            Self::request(self, body).map_err(TransportError::new)
        }

        fn request_async(&self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
            Box::pin(async move {
                Self::request_async(self, &body)
                    .await
                    .map_err(TransportError::new)
            })
        }

        fn subscribe(&self, topics: &[u8]) -> Result<Box<dyn Subscription>, TransportError> {
            Self::subscribe(self, topics)
                .map(|subscription| Box::new(subscription) as Box<dyn Subscription>)
                .map_err(TransportError::new)
        }
    }

    impl Subscription for istmo_plugins::Subscription {
        fn snapshot(&self) -> &[u8] {
            Self::snapshot(self)
        }

        fn recv_timeout(&self, timeout: Duration) -> Result<Option<Vec<u8>>, TransportError> {
            Self::recv_timeout(self, timeout).map_err(TransportError::new)
        }

        fn recv_async(&self) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
            Box::pin(async move { Self::recv_async(self).await.map_err(TransportError::new) })
        }
    }
}
