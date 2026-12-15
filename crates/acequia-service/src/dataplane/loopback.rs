//! In-memory data plane: every attached node can send to every other one,
//! without encryption. For tests and benchmarks of the engine.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};

use acequia_core::DeviceId;
use tokio::sync::mpsc;

use super::{PacketIo, PacketIoError};
use crate::packet::PeerBatch;

/// Packets queued per node before new ones are dropped.
const QUEUE: usize = 4096;

type Queue = mpsc::Sender<(DeviceId, Vec<u8>)>;

/// Switch connecting [`LoopbackIo`] endpoints by `DeviceId`.
#[derive(Debug, Clone, Default)]
pub struct LoopbackHub {
    nodes: Arc<Mutex<HashMap<DeviceId, Queue>>>,
}

/// One node's end of a [`LoopbackHub`].
#[derive(Debug)]
pub struct LoopbackIo {
    node: DeviceId,
    hub: LoopbackHub,
    inbox: tokio::sync::Mutex<mpsc::Receiver<(DeviceId, Vec<u8>)>>,
}

impl LoopbackHub {
    /// Attaches `node`; packets other nodes send to it arrive at the
    /// returned endpoint. Attaching the same node again replaces it.
    #[must_use]
    pub fn attach(&self, node: DeviceId) -> LoopbackIo {
        let (tx, rx) = mpsc::channel(QUEUE);
        self.nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(node, tx);
        LoopbackIo {
            node,
            hub: self.clone(),
            inbox: tokio::sync::Mutex::new(rx),
        }
    }

    fn queue(&self, node: DeviceId) -> Option<Queue> {
        self.nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&node)
            .cloned()
    }
}

impl Drop for LoopbackIo {
    fn drop(&mut self) {
        self.hub
            .nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.node);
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
        let mut last: Option<(DeviceId, Queue)> = None;
        for (peer, packet) in batch.iter() {
            let queue = match &last {
                Some((cached, queue)) if *cached == peer => queue.clone(),
                _ => {
                    let Some(queue) = self.hub.queue(peer) else {
                        continue;
                    };
                    last = Some((peer, queue.clone()));
                    queue
                }
            };
            // Best effort, like the network: a full queue drops.
            let _ = queue.try_send((self.node, packet.to_vec()));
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
}
