//! The read side of the daemon: the tunnel core's read model
//! ([`acequia_tunnel::status`]) published to the service's IPC
//! subscribers, with the operator account that decides who may read what
//! concerns the device's owner.

use std::ops::Deref;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use acequia_dns::Resolver;
use acequia_ipc::{Access, Event, Topics, codec};
use acequia_tunnel::status::{Audience, EventSink};
pub(crate) use acequia_tunnel::status::{Core, DnsCore, self_device};
use istmo_plugins::{EventPublisher, UserId};

use crate::ipc::Caller;
use crate::logs::LogRing;

/// The read model plus who it is published to.
#[derive(Debug)]
pub(crate) struct Shared {
    model: acequia_tunnel::status::Shared,
    sink: Arc<IpcSink>,
}

impl Deref for Shared {
    type Target = acequia_tunnel::status::Shared;

    fn deref(&self) -> &Self::Target {
        &self.model
    }
}

impl Shared {
    pub(crate) fn new(
        core: Core,
        operator: Option<UserId>,
        resolver: Arc<Resolver>,
        logs: Arc<LogRing>,
    ) -> Self {
        let model = acequia_tunnel::status::Shared::new(core, resolver, logs);
        let sink = Arc::new(IpcSink {
            publisher: OnceLock::new(),
            operator: RwLock::new(operator),
        });
        model.set_sink(Arc::clone(&sink) as Arc<dyn EventSink>);
        Self { model, sink }
    }

    pub(crate) fn set_publisher(&self, publisher: EventPublisher) {
        if self.sink.publisher.set(publisher).is_err() {
            tracing::warn!("event publisher set twice; keeping the first");
        }
    }

    pub(crate) fn set_operator(&self, operator: Option<UserId>) {
        *self
            .sink
            .operator
            .write()
            .unwrap_or_else(PoisonError::into_inner) = operator;
    }

    /// The operator account, resolved.
    pub(crate) fn operator(&self) -> Option<UserId> {
        self.sink.operator()
    }
}

/// The service's IPC subscribers.
#[derive(Debug)]
struct IpcSink {
    publisher: OnceLock<EventPublisher>,
    operator: RwLock<Option<UserId>>,
}

impl IpcSink {
    fn operator(&self) -> Option<UserId> {
        self.operator
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EventSink for IpcSink {
    /// Subscribers allowed [`Access::Account`] are checked at this moment:
    /// the operator may have changed since they subscribed.
    fn publish(&self, event: &Event, wants: fn(Topics) -> bool, audience: Audience) {
        let Some(publisher) = self.publisher.get() else {
            return;
        };
        if publisher.subscribers() == 0 {
            return;
        }
        let bytes = match codec::encode(event) {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::error!(%error, "cannot encode an IPC event");
                return;
            }
        };
        let operator = match audience {
            Audience::Everyone => None,
            Audience::Account => Some(self.operator()),
        };
        if let Err(error) = publisher.publish_to(&bytes, |subscriber| {
            crate::ipc::topics(subscriber.topics()).is_some_and(wants)
                && operator.as_ref().is_none_or(|operator| {
                    Caller::from(subscriber.peer()).may(Access::Account, operator.as_ref())
                })
        }) {
            tracing::debug!(%error, "IPC event not published");
        }
    }
}
