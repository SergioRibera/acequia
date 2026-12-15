//! An in-memory packet flow standing in for the OS tunnel of a mobile
//! node: the test injects the packets apps would send into the tunnel and
//! reads what the node writes back.

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

use crate::engine::{FrameFormat, QueueReader, QueueWriter};
use crate::node::{InterfacePlan, TunnelHost};
use crate::packet::CoalesceConfig;

/// Bare IP packets both ways, like Android's tunnel descriptor.
#[derive(Debug, Default)]
pub struct PacketFlow {
    to_read: Mutex<VecDeque<Vec<u8>>>,
    readable: Notify,
    written: Mutex<VecDeque<Vec<u8>>>,
    wrote: Notify,
    plans: Mutex<Vec<InterfacePlan>>,
    events: Mutex<Vec<Vec<u8>>>,
}

impl PacketFlow {
    /// A packet an app sends into the tunnel.
    pub fn inject(&self, packet: Vec<u8>) {
        self.to_read.lock().unwrap().push_back(packet);
        self.readable.notify_one();
    }

    /// The next packet the node writes to the tunnel matching `wanted`
    /// (others are skipped), within `patience`.
    pub async fn next_written(
        &self,
        patience: Duration,
        wanted: impl Fn(&[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        tokio::time::timeout(patience, async {
            loop {
                let notified = self.wrote.notified();
                {
                    let mut written = self.written.lock().unwrap();
                    while let Some(packet) = written.pop_front() {
                        if wanted(&packet) {
                            return packet;
                        }
                    }
                }
                notified.await;
            }
        })
        .await
        .ok()
    }

    /// Every plan the node asked the OS to apply.
    pub fn plans(&self) -> Vec<InterfacePlan> {
        self.plans.lock().unwrap().clone()
    }

    /// Every event the node sent to the app.
    pub fn events(&self) -> Vec<Vec<u8>> {
        self.events.lock().unwrap().clone()
    }

    fn pop(&self, buf: &mut [u8]) -> Option<usize> {
        let packet = self.to_read.lock().unwrap().pop_front()?;
        let len = packet.len().min(buf.len());
        buf[..len].copy_from_slice(&packet[..len]);
        Some(len)
    }
}

/// [`PacketFlow`] as a node's host.
#[derive(Debug, Clone, Default)]
pub struct MemoryHost(pub Arc<PacketFlow>);

impl TunnelHost for MemoryHost {
    type Reader = FlowReader;
    type Writer = FlowWriter;

    fn name(&self) -> &'static str {
        "memory"
    }

    fn open(
        &self,
        plan: &InterfacePlan,
    ) -> impl std::future::Future<Output = Result<(FlowReader, FlowWriter), String>> + Send {
        self.0.plans.lock().unwrap().push(plan.clone());
        std::future::ready(Ok((
            FlowReader(Arc::clone(&self.0)),
            FlowWriter(Arc::clone(&self.0)),
        )))
    }

    fn send_to_app(&self, event: Vec<u8>) {
        self.0.events.lock().unwrap().push(event);
    }
}

/// The reading half of a [`PacketFlow`].
#[derive(Debug)]
pub struct FlowReader(Arc<PacketFlow>);

impl QueueReader for FlowReader {
    fn frame_format(&self) -> FrameFormat {
        FrameFormat::Ip
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let notified = self.0.readable.notified();
            if let Some(len) = self.0.pop(buf) {
                return Ok(len);
            }
            notified.await;
        }
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(self.0.pop(buf))
    }
}

/// The writing half of a [`PacketFlow`].
#[derive(Debug)]
pub struct FlowWriter(Arc<PacketFlow>);

impl QueueWriter for FlowWriter {
    fn frame_format(&self) -> FrameFormat {
        FrameFormat::Ip
    }

    fn coalesce(&self) -> CoalesceConfig {
        CoalesceConfig::default()
    }

    fn send_vectored(
        &self,
        frame: &[IoSlice<'_>],
    ) -> impl std::future::Future<Output = io::Result<()>> + Send {
        let packet = frame
            .iter()
            .flat_map(|slice| slice.iter().copied())
            .collect();
        self.0.written.lock().unwrap().push_back(packet);
        self.0.wrote.notify_one();
        std::future::ready(Ok(()))
    }
}
