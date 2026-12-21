//! In-memory data plane, without encryption, for tests and benchmarks of
//! the engine. Nodes attached with [`LoopbackHub::attach`] accept packets
//! from anyone; nodes the daemon attaches ([`LoopbackHub::attach_restricted`],
//! what [`super::DataPlane::attach`] does) only from the peers it allowed,
//! like zudp's key allowlist.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use acequia_core::DeviceId;
use tokio::sync::mpsc;

use super::{PacketIo, PacketIoError};
use crate::packet::PeerBatch;

/// Packets queued per node before new ones are dropped.
const QUEUE: usize = 4096;

type Queue = mpsc::Sender<(DeviceId, Vec<u8>)>;

/// One attached node.
#[derive(Debug)]
struct Attached {
    queue: Queue,
    /// Senders it accepts; `None` accepts everyone.
    allowed: Option<HashSet<DeviceId>>,
}

/// Switch connecting [`LoopbackIo`] endpoints by `DeviceId`.
#[derive(Debug, Clone, Default)]
pub struct LoopbackHub {
    nodes: Arc<Mutex<HashMap<DeviceId, Attached>>>,
}

/// One node's end of a [`LoopbackHub`].
#[derive(Debug)]
pub struct LoopbackIo {
    node: DeviceId,
    hub: LoopbackHub,
    inbox: tokio::sync::Mutex<mpsc::Receiver<(DeviceId, Vec<u8>)>>,
}

impl LoopbackHub {
    /// Attaches `node`, accepting packets from every node; packets other
    /// nodes send to it arrive at the returned endpoint. Attaching the same
    /// node again replaces it.
    #[must_use]
    pub fn attach(&self, node: DeviceId) -> LoopbackIo {
        self.attach_with(node, None)
    }

    /// Attaches `node` accepting packets only from the peers allowed with
    /// [`LoopbackHub::set_allowed`] (none at first).
    #[must_use]
    pub fn attach_restricted(&self, node: DeviceId) -> LoopbackIo {
        self.attach_with(node, Some(HashSet::new()))
    }

    fn attach_with(&self, node: DeviceId, allowed: Option<HashSet<DeviceId>>) -> LoopbackIo {
        let (queue, rx) = mpsc::channel(QUEUE);
        self.lock().insert(node, Attached { queue, allowed });
        LoopbackIo {
            node,
            hub: self.clone(),
            inbox: tokio::sync::Mutex::new(rx),
        }
    }

    /// Lets `peer` reach the restricted `node`, or stops it.
    pub fn set_allowed(&self, node: DeviceId, peer: DeviceId, allowed: bool) {
        if let Some(Attached {
            allowed: Some(set), ..
        }) = self.lock().get_mut(&node)
        {
            if allowed {
                set.insert(peer);
            } else {
                set.remove(&peer);
            }
        }
    }

    /// The peers the restricted `node` accepts, sorted; `None` when it is
    /// not attached or accepts everyone.
    #[must_use]
    pub fn allowed(&self, node: DeviceId) -> Option<Vec<DeviceId>> {
        let nodes = self.lock();
        let mut allowed: Vec<DeviceId> = nodes
            .get(&node)?
            .allowed
            .as_ref()?
            .iter()
            .copied()
            .collect();
        allowed.sort_unstable();
        Some(allowed)
    }

    /// Where `from` may send to `node`.
    fn queue(&self, from: DeviceId, node: DeviceId) -> Option<Queue> {
        let nodes = self.lock();
        let attached = nodes.get(&node)?;
        match &attached.allowed {
            Some(allowed) if !allowed.contains(&from) => None,
            _ => Some(attached.queue.clone()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<DeviceId, Attached>> {
        self.nodes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl LoopbackIo {
    /// The node this end belongs to.
    #[must_use]
    pub const fn node(&self) -> DeviceId {
        self.node
    }
}

impl Drop for LoopbackIo {
    fn drop(&mut self) {
        self.hub.lock().remove(&self.node);
    }
}

impl super::PeerPaths for LoopbackIo {
    /// In memory: direct to every attached node, never measured.
    fn path(&self, peer: DeviceId) -> super::PathInfo {
        let path = if self.hub.lock().contains_key(&peer) {
            acequia_ipc::PeerPath::Direct
        } else {
            acequia_ipc::PeerPath::None
        };
        super::PathInfo { path, rtt: None }
    }
}

impl PacketIo for LoopbackIo {
    async fn recv_many(&self, batch: &mut PeerBatch) -> Result<(), PacketIoError> {
        let mut inbox = self.inbox.lock().await;
        let (from, packet) = inbox.recv().await.ok_or(PacketIoError::Closed)?;
        if batch.push(from, &packet).is_err() {
            tracing::debug!("loopback packet larger than the batch; dropped");
        }
        while batch.has_slot() {
            let Ok((from, packet)) = inbox.try_recv() else {
                break;
            };
            if batch.push(from, &packet).is_err() {
                break;
            }
        }
        Ok(())
    }

    fn send_many(
        &self,
        batch: &PeerBatch,
    ) -> impl Future<Output = Result<(), PacketIoError>> + Send {
        let mut last: Option<(DeviceId, Option<Queue>)> = None;
        for (peer, packet) in batch.iter() {
            let queue = match &last {
                Some((cached, queue)) if *cached == peer => queue.clone(),
                _ => {
                    let queue = self.hub.queue(self.node, peer);
                    last = Some((peer, queue.clone()));
                    queue
                }
            };
            // Best effort, like the network: unknown or refusing peers and
            // full queues drop.
            if let Some(queue) = queue {
                let _ = queue.try_send((self.node, packet.to_vec()));
            }
        }
        // Sending never waits: queues drop when full.
        std::future::ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::{LocalId, OrgId};

    use super::*;

    fn device(n: u8) -> DeviceId {
        DeviceId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
    }

    #[tokio::test]
    async fn delivers_by_device_and_tags_the_sender() {
        let hub = LoopbackHub::default();
        let a = hub.attach(device(1));
        let b = hub.attach(device(2));
        let mut out = PeerBatch::new(1024, 8);
        out.push(device(2), b"to b").unwrap();
        out.push(device(9), b"nobody").unwrap();
        out.push(device(2), b"again").unwrap();
        a.send_many(&out).await.unwrap();

        let mut inbound = PeerBatch::new(1024, 8);
        b.recv_many(&mut inbound).await.unwrap();
        let got: Vec<_> = inbound.iter().map(|(p, b)| (p, b.to_vec())).collect();
        assert_eq!(
            got,
            vec![
                (device(1), b"to b".to_vec()),
                (device(1), b"again".to_vec())
            ]
        );
    }

    #[tokio::test]
    async fn restricted_nodes_hear_only_allowed_peers() {
        let hub = LoopbackHub::default();
        let a = hub.attach(device(1));
        let b = hub.attach_restricted(device(2));
        let mut out = PeerBatch::new(1024, 8);
        out.push(device(2), b"refused").unwrap();
        a.send_many(&out).await.unwrap();
        hub.set_allowed(device(2), device(1), true);
        assert_eq!(hub.allowed(device(2)), Some(vec![device(1)]));
        let mut out = PeerBatch::new(1024, 8);
        out.push(device(2), b"allowed").unwrap();
        a.send_many(&out).await.unwrap();

        let mut inbound = PeerBatch::new(1024, 8);
        b.recv_many(&mut inbound).await.unwrap();
        let got: Vec<_> = inbound.iter().map(|(_, b)| b.to_vec()).collect();
        assert_eq!(got, vec![b"allowed".to_vec()]);
        assert_eq!(hub.allowed(device(1)), None, "unrestricted");
    }
}
