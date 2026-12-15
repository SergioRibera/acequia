//! Peers on demand between a node's driver and the coordinator: connects
//! on the first packet of a pair, lookups of unknown addresses and names on
//! lazy nodes.
//!
//! Requests run as tasks of their own ([`PeerRequests`]), so the driver's
//! task never waits for the coordinator; their answers come back as
//! [`Answer`]s, which the driver applies before releasing the packets the
//! engine held for them. The DNS stub asks for names through
//! [`LazyNames`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::{ConnectOutcome, LookupKey};
use acequia_core::{DeviceId, DeviceName, OrgId, Peer};
use acequia_dns::MeshLookup;
use acequia_session::{ConnectReply, RequestError, Session};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

/// How long the DNS stub waits for a name lookup before answering
/// NXDOMAIN: well within the usual 5 s client timeout.
pub const NAME_LOOKUP_WAIT: Duration = Duration::from_secs(3);

/// Name lookups the DNS stub may queue for the driver.
pub const NAME_QUEUE: usize = 64;

/// A name the DNS stub asks the driver to look up.
#[derive(Debug)]
pub struct NameQuery {
    /// The organization the name is under.
    pub org: OrgId,
    /// The device name.
    pub name: DeviceName,
    /// Whether a device was found (and entered the view).
    pub reply: oneshot::Sender<bool>,
}

/// The stub's [`MeshLookup`]: forwards unknown names to the driver.
#[derive(Debug)]
pub struct LazyNames {
    queries: mpsc::Sender<NameQuery>,
}

impl From<mpsc::Sender<NameQuery>> for LazyNames {
    fn from(queries: mpsc::Sender<NameQuery>) -> Self {
        Self { queries }
    }
}

impl MeshLookup for LazyNames {
    fn lookup(
        &self,
        org: OrgId,
        name: DeviceName,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            if self
                .queries
                .try_send(NameQuery { org, name, reply })
                .is_err()
            {
                return false;
            }
            tokio::time::timeout(NAME_LOOKUP_WAIT, answer)
                .await
                .is_ok_and(|found| found.unwrap_or(false))
        })
    }
}

/// What a request to the coordinator came back with.
#[derive(Debug)]
pub enum Answer {
    /// A connect to `peer`.
    Connect {
        /// The peer.
        peer: DeviceId,
        /// The coordinator's answer.
        result: Result<ConnectReply, RequestError>,
    },
    /// A lookup.
    Lookup {
        /// What was looked up.
        key: LookupKey,
        /// The device found, if any.
        result: Result<Option<Box<Peer>>, RequestError>,
        /// The DNS stub waiting for a name.
        reply: Option<oneshot::Sender<bool>>,
    },
}

/// What a connect's answer means for the held packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connected {
    /// The coordinator introduced the node: the peer admits it now.
    pub introduced: bool,
    /// The peer's endpoints, when the coordinator knew them.
    pub endpoints: Vec<std::net::SocketAddr>,
}

impl Connected {
    /// Reads a connect's result; a request that was not answered counts as
    /// not introduced, so the held packets go anyway.
    #[must_use]
    pub fn from_result(peer: DeviceId, result: Result<ConnectReply, RequestError>) -> Self {
        match result {
            Ok(reply) => {
                tracing::debug!(%peer, outcome = ?reply.outcome, "connect answered");
                Self {
                    introduced: reply.outcome == ConnectOutcome::Delivered,
                    endpoints: reply.endpoints,
                }
            }
            Err(error) => {
                tracing::debug!(%peer, %error, "connect not answered");
                Self {
                    introduced: false,
                    endpoints: Vec::new(),
                }
            }
        }
    }
}

/// Connects and lookups waiting for the coordinator.
#[derive(Debug, Default)]
pub struct PeerRequests {
    tasks: JoinSet<Answer>,
}

impl PeerRequests {
    /// Asks the coordinator to introduce the node to `peer`.
    pub fn connect(&mut self, session: Arc<Session>, peer: DeviceId) {
        self.tasks.spawn(async move {
            let result = session.connect(peer).await;
            Answer::Connect { peer, result }
        });
    }

    /// Looks `key` up; `reply` is the DNS stub waiting for a name.
    pub fn lookup(
        &mut self,
        session: Arc<Session>,
        key: LookupKey,
        reply: Option<oneshot::Sender<bool>>,
    ) {
        self.tasks.spawn(async move {
            let result = session
                .lookup(key.clone())
                .await
                .map(|found| found.map(Box::new));
            Answer::Lookup { key, result, reply }
        });
    }

    /// Whether nothing is waiting.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    /// The next answer; waits forever when nothing is waiting, so it can
    /// sit in a `select!` unguarded. Cancellation-safe.
    pub async fn next(&mut self) -> Answer {
        loop {
            match self.tasks.join_next().await {
                Some(Ok(answer)) => return answer,
                // An aborted request has no answer to apply.
                Some(Err(_)) => {}
                None => std::future::pending::<()>().await,
            }
        }
    }

    /// Abandons every request (the session ended).
    pub async fn abort_all(&mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}
