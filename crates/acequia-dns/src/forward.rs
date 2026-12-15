//! Forwarding to upstream resolvers: UDP first, TCP when the answer is
//! truncated, per-attempt timeouts, retries and failover across upstreams.
//!
//! Anti-spoofing: every attempt uses a fresh socket on a random ephemeral
//! port and a random transaction id, and a UDP answer is accepted only from
//! the upstream address with the same id and question. Anything else is
//! counted, ignored, and the attempt keeps waiting for the real answer.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU8;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use acequia_core::NodeDns;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::LowerName;
use hickory_proto::rr::rdata::opt::EdnsCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout_at};

use crate::stats::Counters;

/// Upstream behavior.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ForwardConfig {
    /// Wait for one attempt (UDP plus a TCP retry if truncated).
    pub timeout: Duration,
    /// Attempts per upstream before failing over to the next one.
    pub attempts: NonZeroU8,
    /// EDNS UDP payload size advertised upstream. 1232 avoids IP
    /// fragmentation on any path (DNS Flag Day 2020). A UDP answer larger
    /// than this is treated as truncated and asked again over TCP.
    pub udp_payload: u16,
    /// Largest answer accepted over TCP, bytes; a longer one fails the
    /// query.
    pub max_tcp_answer: u16,
    /// Most records (all sections) an answer may carry; checked in the
    /// header before the answer is parsed, so parsed answers in flight
    /// stay bounded. A larger one fails the query.
    pub max_answer_records: u16,
}

impl Default for ForwardConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
            attempts: NonZeroU8::MIN.saturating_add(1),
            udp_payload: 1232,
            max_tcp_answer: 16_384,
            max_answer_records: 256,
        }
    }
}

impl ForwardConfig {
    /// Limits for memory-constrained resolvers (phones, exit nodes).
    #[must_use]
    pub fn compact() -> Self {
        Self {
            max_tcp_answer: 8_192,
            max_answer_records: 128,
            ..Self::default()
        }
    }

    /// Whether an answer's header announces more records than allowed.
    fn too_many_records(self, answer: &[u8]) -> bool {
        let count = |at: usize| {
            answer
                .get(at..at + 2)
                .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
                .map_or(0, |bytes| u32::from(u16::from_be_bytes(bytes)))
        };
        count(6) + count(8) + count(10) > u32::from(self.max_answer_records)
    }
}

/// Standard DNS port.
const DNS_PORT: u16 = 53;

/// Resolvers for names outside the mesh, tried in order.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Upstreams(Arc<[SocketAddr]>);

impl Upstreams {
    /// The node's configured upstreams ([`NodeDns::upstream`], port 53),
    /// or `system` (the resolvers the OS had before the stub took over)
    /// when the coordinator configured none. `system` must be captured
    /// before the OS is pointed at the stub: an upstream that is the stub
    /// itself would loop.
    #[must_use]
    pub fn from_node(dns: &NodeDns, system: &[SocketAddr]) -> Self {
        if dns.upstream.is_empty() {
            Self(system.into())
        } else {
            dns.upstream
                .iter()
                .map(|&ip| SocketAddr::new(ip, DNS_PORT))
                .collect()
        }
    }

    /// The upstream addresses.
    #[must_use]
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.0
    }
}

impl From<Vec<SocketAddr>> for Upstreams {
    fn from(addresses: Vec<SocketAddr>) -> Self {
        Self(addresses.into())
    }
}

impl FromIterator<SocketAddr> for Upstreams {
    fn from_iter<I: IntoIterator<Item = SocketAddr>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

/// Why a query could not be forwarded.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ForwardError {
    #[error("no upstream resolver configured")]
    NoUpstreams,
    #[error("no upstream resolver answered")]
    AllFailed,
    #[error("the upstream answer exceeds the configured size")]
    TooLarge,
}

/// Why one exchange with one upstream failed.
#[derive(Debug, thiserror::Error)]
enum ExchangeError {
    #[error("timed out")]
    Timeout,
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("cannot encode the query: {0}")]
    Encode(#[from] hickory_proto::ProtoError),
    #[error("no randomness for the transaction id: {0}")]
    Random(getrandom::Error),
    #[error("TCP answer does not match the query")]
    Mismatch,
    #[error("answer larger than the configured limits")]
    TooLarge,
}

/// EDNS options that only concern one hop and are never relayed.
fn is_hop_by_hop(code: EdnsCode) -> bool {
    matches!(
        code,
        EdnsCode::Cookie | EdnsCode::Keepalive | EdnsCode::Padding
    )
}

#[derive(Debug)]
pub(crate) struct Forwarder {
    config: ForwardConfig,
    upstreams: RwLock<Upstreams>,
    /// Upstream that answered last; tried first.
    preferred: AtomicUsize,
}

impl Forwarder {
    pub(crate) fn new(config: ForwardConfig, upstreams: Upstreams) -> Self {
        Self {
            config,
            upstreams: RwLock::new(upstreams),
            preferred: AtomicUsize::new(0),
        }
    }

    pub(crate) fn set_upstreams(&self, upstreams: Upstreams) {
        *self
            .upstreams
            .write()
            .unwrap_or_else(PoisonError::into_inner) = upstreams;
        self.preferred.store(0, Ordering::Relaxed);
    }

    /// Resolves `query` upstream. Answers with SERVFAIL, REFUSED, NOTIMP or
    /// FORMERR make the next upstream be tried; if every upstream fails that
    /// way, the last such answer is returned.
    pub(crate) async fn forward(
        &self,
        query: &Query,
        client_edns: Option<&Edns>,
        checking_disabled: bool,
        counters: &Counters,
    ) -> Result<Message, ForwardError> {
        let upstreams = self
            .upstreams
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let addresses = upstreams.addresses();
        if addresses.is_empty() {
            return Err(ForwardError::NoUpstreams);
        }
        let start = self.preferred.load(Ordering::Relaxed) % addresses.len();
        let mut last_error_answer = None;
        for index in (0..addresses.len()).map(|i| (start + i) % addresses.len()) {
            let Some(&upstream) = addresses.get(index) else {
                continue;
            };
            for attempt in 1..=self.config.attempts.get() {
                match self
                    .exchange(upstream, query, client_edns, checking_disabled, counters)
                    .await
                {
                    Ok(answer) => {
                        if matches!(
                            answer.metadata.response_code,
                            ResponseCode::ServFail
                                | ResponseCode::Refused
                                | ResponseCode::NotImp
                                | ResponseCode::FormErr
                        ) {
                            tracing::debug!(
                                %upstream,
                                rcode = %answer.metadata.response_code,
                                "upstream answered with an error; trying the next one"
                            );
                            last_error_answer = Some(answer);
                            break;
                        }
                        self.preferred.store(index, Ordering::Relaxed);
                        return Ok(answer);
                    }
                    Err(ExchangeError::TooLarge) => {
                        tracing::debug!(%upstream, "upstream answer too large");
                        return Err(ForwardError::TooLarge);
                    }
                    Err(error) => {
                        tracing::debug!(%upstream, attempt, %error, "upstream attempt failed");
                    }
                }
            }
        }
        last_error_answer.ok_or(ForwardError::AllFailed)
    }

    /// One attempt: UDP, then TCP if the UDP answer is truncated.
    async fn exchange(
        &self,
        upstream: SocketAddr,
        query: &Query,
        client_edns: Option<&Edns>,
        checking_disabled: bool,
        counters: &Counters,
    ) -> Result<Message, ExchangeError> {
        let deadline = Instant::now() + self.config.timeout;
        let request = self.request(query, client_edns, checking_disabled)?;
        if let Some(answer) =
            udp_exchange(upstream, &request, deadline, self.config, counters).await?
            && !answer.metadata.truncation
        {
            return Ok(answer);
        }
        Counters::bump(&counters.tcp_fallbacks);
        let request = self.request(query, client_edns, checking_disabled)?;
        tcp_exchange(upstream, &request, deadline, self.config).await
    }

    /// Upstream query with a fresh random id. EDNS is always sent so large
    /// answers fit in UDP; the client's DO bit and end-to-end options are
    /// relayed.
    fn request(
        &self,
        query: &Query,
        client_edns: Option<&Edns>,
        checking_disabled: bool,
    ) -> Result<Message, ExchangeError> {
        let mut id = [0u8; 2];
        getrandom::fill(&mut id).map_err(ExchangeError::Random)?;
        let mut request = Message::new(u16::from_be_bytes(id), MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.metadata.checking_disabled = checking_disabled;
        request.add_query(query.clone());
        let mut edns = Edns::new();
        edns.set_max_payload(self.config.udp_payload);
        if let Some(client) = client_edns {
            edns.set_dnssec_ok(client.flags().dnssec_ok);
            for (_, option) in client
                .options()
                .options
                .iter()
                .filter(|(code, _)| !is_hop_by_hop(*code))
            {
                edns.options_mut().insert(option.clone());
            }
        }
        request.set_edns(edns);
        Ok(request)
    }
}

/// Whether `answer` is the answer to `request`: same id, a response to a
/// standard query, and the same single question.
fn answers(request: &Message, answer: &Message) -> bool {
    let same_question = match (request.queries.as_slice(), answer.queries.as_slice()) {
        ([asked], [answered]) => {
            LowerName::from(asked.name()) == LowerName::from(answered.name())
                && asked.query_type() == answered.query_type()
                && asked.query_class() == answered.query_class()
        }
        _ => false,
    };
    answer.metadata.id == request.metadata.id
        && answer.metadata.message_type == MessageType::Response
        && answer.metadata.op_code == OpCode::Query
        && same_question
}

/// The UDP answer, or `None` when it is larger than the advertised
/// payload (to be asked again over TCP).
async fn udp_exchange(
    upstream: SocketAddr,
    request: &Message,
    deadline: Instant,
    config: ForwardConfig,
    counters: &Counters,
) -> Result<Option<Message>, ExchangeError> {
    let local: SocketAddr = if upstream.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    // Port 0: the OS picks a random ephemeral port for every attempt.
    let socket = UdpSocket::bind(local).await?;
    socket.send_to(&request.to_vec()?, upstream).await?;

    // One spare byte tells an answer larger than the advertised payload
    // (cut by the kernel) from one of exactly that size.
    let payload = usize::from(config.udp_payload.max(512));
    let mut buffer = vec![0u8; payload + 1];
    loop {
        let (len, from) = timeout_at(deadline, socket.recv_from(&mut buffer))
            .await
            .map_err(|_| ExchangeError::Timeout)??;
        let received = buffer.get(..len).unwrap_or_default();
        if from == upstream && len > payload {
            return Ok(None);
        }
        if from == upstream && config.too_many_records(received) {
            return Err(ExchangeError::TooLarge);
        }
        let parsed = Message::from_vec(received).ok();
        match parsed {
            Some(answer) if from == upstream && answers(request, &answer) => {
                return Ok(Some(answer));
            }
            _ => {
                Counters::bump(&counters.rejected_responses);
                tracing::debug!(%upstream, %from, "ignored a UDP packet that does not answer the query");
            }
        }
    }
}

async fn tcp_exchange(
    upstream: SocketAddr,
    request: &Message,
    deadline: Instant,
    config: ForwardConfig,
) -> Result<Message, ExchangeError> {
    let bytes = request.to_vec()?;
    let len = u16::try_from(bytes.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "query longer than 65535 bytes")
    })?;
    let exchange = async {
        let mut stream = TcpStream::connect(upstream).await?;
        let mut framed = Vec::with_capacity(bytes.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(&bytes);
        stream.write_all(&framed).await?;
        let answer_len = stream.read_u16().await?;
        if answer_len > config.max_tcp_answer {
            return Ok(None);
        }
        let mut answer = vec![0u8; usize::from(answer_len)];
        stream.read_exact(&mut answer).await?;
        Ok::<_, io::Error>(Some(answer))
    };
    let answer = timeout_at(deadline, exchange)
        .await
        .map_err(|_| ExchangeError::Timeout)??
        .ok_or(ExchangeError::TooLarge)?;
    if config.too_many_records(&answer) {
        return Err(ExchangeError::TooLarge);
    }
    let answer = Message::from_vec(&answer).map_err(|_| ExchangeError::Mismatch)?;
    if answers(request, &answer) {
        Ok(answer)
    } else {
        Err(ExchangeError::Mismatch)
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use hickory_proto::rr::{Name, RecordType};

    use super::*;

    fn query() -> Query {
        Query::query(Name::from_ascii("example.com.").unwrap(), RecordType::A)
    }

    #[test]
    fn upstreams_fall_back_to_the_system() {
        let system = [SocketAddr::from(([192, 0, 2, 1], 53))];
        let empty = Upstreams::from_node(&NodeDns::default(), &system);
        assert_eq!(empty.addresses(), &system);

        let configured = NodeDns {
            upstream: vec![IpAddr::from([9, 9, 9, 9])],
            ..NodeDns::default()
        };
        assert_eq!(
            Upstreams::from_node(&configured, &system).addresses(),
            &[SocketAddr::from(([9, 9, 9, 9], 53))]
        );
    }

    #[test]
    fn request_relays_end_to_end_edns_only() {
        use hickory_proto::rr::rdata::opt::EdnsOption;

        let forwarder = Forwarder::new(ForwardConfig::default(), Upstreams::default());
        let mut client = Edns::new();
        client.set_dnssec_ok(true);
        client
            .options_mut()
            .insert(EdnsOption::Unknown(10, vec![1; 8]));
        client
            .options_mut()
            .insert(EdnsOption::Unknown(65001, vec![7]));
        let request = forwarder.request(&query(), Some(&client), true).unwrap();
        let edns = request.edns.as_ref().unwrap();
        assert!(edns.flags().dnssec_ok);
        assert_eq!(edns.max_payload(), 1232);
        assert!(edns.option(EdnsCode::Cookie).is_none());
        assert!(edns.option(EdnsCode::Unknown(65001)).is_some());
        assert!(request.metadata.checking_disabled);
        assert!(request.metadata.recursion_desired);
    }

    #[test]
    fn request_ids_are_random() {
        let forwarder = Forwarder::new(ForwardConfig::default(), Upstreams::default());
        let ids: std::collections::HashSet<u16> = (0..64)
            .map(|_| {
                forwarder
                    .request(&query(), None, false)
                    .unwrap()
                    .metadata
                    .id
            })
            .collect();
        assert!(ids.len() > 48);
    }

    #[test]
    fn answer_matching() {
        let forwarder = Forwarder::new(ForwardConfig::default(), Upstreams::default());
        let request = forwarder.request(&query(), None, false).unwrap();
        let mut answer = request.clone().into_response();
        assert!(answers(&request, &answer));

        answer.queries[0].set_name(Name::from_ascii("EXAMPLE.com.").unwrap());
        assert!(answers(&request, &answer));

        let mut wrong_id = answer.clone();
        wrong_id.metadata.id = request.metadata.id.wrapping_add(1);
        assert!(!answers(&request, &wrong_id));

        let mut wrong_name = answer.clone();
        wrong_name.queries[0].set_name(Name::from_ascii("evil.com.").unwrap());
        assert!(!answers(&request, &wrong_name));

        let mut wrong_type = answer.clone();
        wrong_type.queries[0].set_query_type(RecordType::AAAA);
        assert!(!answers(&request, &wrong_type));

        assert!(!answers(&request, &request));
    }

    #[test]
    fn record_counts_are_read_from_the_header() {
        let config = ForwardConfig::default();
        let mut header = [0u8; 12];
        header[6..8].copy_from_slice(&200u16.to_be_bytes());
        header[10..12].copy_from_slice(&56u16.to_be_bytes());
        assert!(!config.too_many_records(&header));
        header[8..10].copy_from_slice(&1u16.to_be_bytes());
        assert!(config.too_many_records(&header));
        assert!(!config.too_many_records(&header[..4]));
    }
}
