//! The DNS stub's address, and the stub inside the tunnel for hosts that
//! give the node no socket on the tunnel interface.
//!
//! On desktop the stub is an `acequia-dns` server bound to [`STUB_ADDR`] on
//! the tunnel interface, so the kernel delivers queries to it. On Android
//! and iOS the tunnel's addresses belong to the OS and queries to
//! [`STUB_ADDR`] arrive as packets read from the tunnel: the engine takes
//! UDP packets to port 53 of the stub out of the outbound path
//! ([`Engine::with_local_dns`](crate::engine::Engine::with_local_dns)),
//! [`LocalDns`] answers them with the same [`Resolver`] and writes the
//! answers back into the tunnel as packets from the stub.
//!
//! Only UDP: a client that gets a truncated answer and retries over TCP
//! gets no answer from the stub inside the tunnel. Mesh answers are small,
//! and forwarded ones are truncated to the client's advertised size.

use std::io::IoSlice;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use acequia_dns::{Resolver, Transport};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::engine::{FrameFormat, QueueWriter};
use crate::packet::checksum::Checksum;
use crate::packet::gso::VNET_HDR_LEN;
use crate::packet::{IpHeader, Ports, VirtioNetHdr, ip};

/// Address of the DNS stub: inside the alias range (reserved in the alias
/// table) so it needs no route of its own, and the same on every node.
pub const STUB_ADDR: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// The stub on [`STUB_ADDR`], port 53 (Windows' NRPT and resolv.conf take
/// no other port).
#[must_use]
pub const fn stub_socket() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(STUB_ADDR), 53)
}

/// Queries the engine may hand over before it drops them (the client
/// retries).
pub const LOCAL_QUERY_QUEUE: usize = 64;
/// Queries answered at once; more wait in the queue.
const IN_FLIGHT: usize = 32;
/// Largest answer written back: the IPv4 limit minus the headers.
const MAX_ANSWER: usize = 65_535 - 20 - 8;
const IPV4_HEADER: usize = 20;
const UDP_HEADER: usize = 8;

/// A DNS query to the stub taken out of the tunnel: the client's address
/// and port and the DNS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalQuery {
    /// Who asked.
    pub client: SocketAddr,
    /// The DNS message.
    pub message: Vec<u8>,
}

impl LocalQuery {
    /// The query in an IP packet read from the tunnel, when it is UDP to
    /// port 53 of the stub. Fragments and other packets are not queries.
    #[must_use]
    pub fn from_packet(header: &IpHeader, packet: &[u8]) -> Option<Self> {
        if header.dst != IpAddr::V4(STUB_ADDR) || header.protocol != ip::proto::UDP {
            return None;
        }
        let Ports::Ports { src, dst: 53 } = header.ports(packet) else {
            return None;
        };
        let message = header.l4(packet).get(UDP_HEADER..)?.to_vec();
        Some(Self {
            client: SocketAddr::new(header.src, src),
            message,
        })
    }
}

/// Counters of the stub inside the tunnel.
#[derive(Debug, Default)]
pub struct LocalDnsStats {
    answered: AtomicU64,
    unanswered: AtomicU64,
}

impl LocalDnsStats {
    /// Answers written back into the tunnel.
    #[must_use]
    pub fn answered(&self) -> u64 {
        self.answered.load(Ordering::Relaxed)
    }

    /// Queries dropped: no answer (malformed, refused upstream), an IPv6
    /// client or a failed write.
    #[must_use]
    pub fn unanswered(&self) -> u64 {
        self.unanswered.load(Ordering::Relaxed)
    }
}

/// Answers the queries the engine takes out of the tunnel and writes the
/// answers back into it.
#[derive(Debug)]
pub struct LocalDns {
    resolver: Arc<Resolver>,
    stats: Arc<LocalDnsStats>,
}

impl LocalDns {
    /// A stub answering with `resolver`.
    #[must_use]
    pub fn new(resolver: Arc<Resolver>) -> Self {
        Self {
            resolver,
            stats: Arc::default(),
        }
    }

    /// Its counters.
    #[must_use]
    pub fn stats(&self) -> Arc<LocalDnsStats> {
        Arc::clone(&self.stats)
    }

    /// Answers `queries` until the engine drops its sender, writing each
    /// answer to `tun` as a packet from the stub to the client. Queries
    /// resolve concurrently (forwarded ones wait for upstream servers).
    pub async fn serve<W: QueueWriter + 'static>(
        self,
        mut queries: mpsc::Receiver<LocalQuery>,
        tun: Arc<W>,
    ) {
        let mut pending = JoinSet::new();
        loop {
            tokio::select! {
                query = queries.recv(), if pending.len() < IN_FLIGHT => {
                    let Some(query) = query else { break };
                    let resolver = Arc::clone(&self.resolver);
                    pending.spawn(async move {
                        let answer = resolver.handle(&query.message, Transport::Udp).await;
                        (query.client, answer)
                    });
                }
                Some(done) = pending.join_next(), if !pending.is_empty() => {
                    if let Ok((client, answer)) = done {
                        self.reply(&*tun, client, answer).await;
                    }
                }
            }
        }
        while let Some(done) = pending.join_next().await {
            if let Ok((client, answer)) = done {
                self.reply(&*tun, client, answer).await;
            }
        }
    }

    async fn reply<W: QueueWriter>(&self, tun: &W, client: SocketAddr, answer: Option<Vec<u8>>) {
        let packet = answer.and_then(|answer| answer_packet(client, &answer));
        let Some(packet) = packet else {
            self.stats.unanswered.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let header = VirtioNetHdr::PLAIN.encode();
        let written = match tun.frame_format() {
            FrameFormat::Ip => tun.send_vectored(&[IoSlice::new(&packet)]).await,
            FrameFormat::VirtioNet => {
                tun.send_vectored(&[IoSlice::new(&header[..VNET_HDR_LEN]), IoSlice::new(&packet)])
                    .await
            }
        };
        let counter = match written {
            Ok(()) => &self.stats.answered,
            Err(error) => {
                tracing::debug!(%error, "DNS answer not written to the tunnel");
                &self.stats.unanswered
            }
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// An IPv4/UDP packet from the stub's port 53 to `client` carrying
/// `answer`, with both checksums; `None` for IPv6 clients (the stub has no
/// IPv6 address) and oversized answers.
#[must_use]
pub fn answer_packet(client: SocketAddr, answer: &[u8]) -> Option<Vec<u8>> {
    let SocketAddr::V4(client) = client else {
        return None;
    };
    if answer.len() > MAX_ANSWER {
        return None;
    }
    let udp_len = UDP_HEADER + answer.len();
    let total = IPV4_HEADER + udp_len;
    let mut packet = Vec::with_capacity(total);
    let total_field = u16::try_from(total).ok()?;
    let udp_field = u16::try_from(udp_len).ok()?;
    packet.extend_from_slice(&[0x45, 0]);
    packet.extend_from_slice(&total_field.to_be_bytes());
    // Identification 0 and Don't Fragment: the answer fits the tunnel MTU
    // or the client's buffer, never both fragments.
    packet.extend_from_slice(&[0, 0, 0x40, 0, 64, ip::proto::UDP, 0, 0]);
    packet.extend_from_slice(&STUB_ADDR.octets());
    packet.extend_from_slice(&client.ip().octets());
    let header_sum = Checksum::default().add_bytes(&packet).finish();
    packet[10..12].copy_from_slice(&header_sum.to_be_bytes());
    packet.extend_from_slice(&53u16.to_be_bytes());
    packet.extend_from_slice(&client.port().to_be_bytes());
    packet.extend_from_slice(&udp_field.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(answer);
    let udp_sum = Checksum::default()
        .pseudo_header(
            IpAddr::V4(STUB_ADDR),
            IpAddr::V4(*client.ip()),
            ip::proto::UDP,
            u32::from(udp_field),
        )
        .add_bytes(&packet[IPV4_HEADER..])
        .finish();
    // A computed zero is sent as all ones (RFC 768).
    let udp_sum = if udp_sum == 0 { 0xffff } else { udp_sum };
    packet[IPV4_HEADER + 6..IPV4_HEADER + 8].copy_from_slice(&udp_sum.to_be_bytes());
    Some(packet)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::testing::packets::{checksums_valid, ipv4, udp};

    #[test]
    fn queries_to_the_stub_are_taken_and_answered_from_it() {
        let client = Ipv4Addr::new(100, 64, 0, 7);
        let query = ipv4(client, STUB_ADDR, ip::proto::UDP, &udp(40000, 53, b"query"));
        let header = IpHeader::parse(&query).unwrap();
        let taken = LocalQuery::from_packet(&header, &query).unwrap();
        assert_eq!(taken.client, SocketAddr::new(IpAddr::V4(client), 40000));
        assert_eq!(taken.message, b"query");

        let answer = answer_packet(taken.client, b"answer").unwrap();
        assert!(checksums_valid(&answer));
        let header = IpHeader::parse(&answer).unwrap();
        assert_eq!(header.src, IpAddr::V4(STUB_ADDR));
        assert_eq!(header.dst, IpAddr::V4(client));
        assert_eq!(
            header.ports(&answer),
            Ports::Ports {
                src: 53,
                dst: 40000
            }
        );
        assert_eq!(&header.l4(&answer)[UDP_HEADER..], b"answer");
    }

    #[test]
    fn other_packets_are_not_queries() {
        let client = Ipv4Addr::new(100, 64, 0, 7);
        for packet in [
            ipv4(client, STUB_ADDR, ip::proto::UDP, &udp(40000, 54, b"q")),
            ipv4(
                client,
                Ipv4Addr::new(100, 64, 0, 9),
                ip::proto::UDP,
                &udp(40000, 53, b"q"),
            ),
        ] {
            let header = IpHeader::parse(&packet).unwrap();
            assert_eq!(LocalQuery::from_packet(&header, &packet), None);
        }
        assert_eq!(
            answer_packet("[fd00::1]:5353".parse().unwrap(), b"answer"),
            None
        );
    }
}
