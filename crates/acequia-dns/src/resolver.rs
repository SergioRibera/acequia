//! The query pipeline: mesh zones, then the filter, then the cache, then
//! upstream. Zones, filter and upstreams are replaced atomically while
//! queries keep flowing; each query sees one consistent version of each.
//!
//! A node that does not hold every device it may reach (peers on demand)
//! sets a [`MeshLookup`]: a name under a mesh domain that no record holds
//! is handed to it before the stub answers NXDOMAIN.

use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Instant, SystemTime};

use acequia_core::{DeviceName, OrgId};

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{DNSClass, LowerName, RData, Record, RecordType};

use crate::cache::{Cache, CacheConfig, CacheKey, Cached};
use crate::filter::{BlockResponse, Decision, Filter, TIMED_TTL, Verdict};
use crate::forward::{ForwardConfig, Forwarder, Upstreams};
use crate::history::{BlockEvent, BlockSink};
use crate::stats::{Counters, Stats};
use crate::zone::MeshZones;

/// Resolver settings.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ResolverConfig {
    /// TTL of mesh answers, and of their negative answers, seconds. Short,
    /// so netmap changes reach clients quickly.
    pub mesh_ttl: u32,
    /// EDNS UDP payload size the stub accepts from clients.
    pub udp_payload: u16,
    /// Response cache.
    pub cache: CacheConfig,
    /// Upstream forwarding.
    pub forward: ForwardConfig,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            mesh_ttl: 60,
            udp_payload: 1232,
            cache: CacheConfig::default(),
            forward: ForwardConfig::default(),
        }
    }
}

impl ResolverConfig {
    /// Small cache and tight answer limits, for phones and for the
    /// forwarder an exit node runs for its users.
    #[must_use]
    pub fn compact() -> Self {
        Self {
            cache: CacheConfig::compact(),
            forward: ForwardConfig::compact(),
            ..Self::default()
        }
    }
}

/// How a request reached the stub; decides the response size limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Transport {
    /// UDP: responses are truncated to the client's payload size.
    Udp,
    /// TCP (or any stream): responses up to 65535 bytes.
    Tcp,
}

/// Resolves mesh names the records do not hold, for nodes that look peers
/// up on demand.
pub trait MeshLookup: Send + Sync + fmt::Debug {
    /// Called for a name `<name>.<domain of org>` that no record holds,
    /// before the stub answers NXDOMAIN. Resolves `true` when the device
    /// was found and the records now hold it (the query is answered from
    /// them again), `false` otherwise. The implementation bounds how long
    /// it takes and remembers negative answers.
    fn lookup(
        &self,
        org: OrgId,
        name: DeviceName,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>>;
}

/// Smallest payload every DNS client accepts over UDP.
const MIN_UDP_PAYLOAD: u16 = 512;

/// The stub resolver. Share it behind an [`Arc`] between the
/// [`Server`](crate::Server) and the code that applies netmap updates.
#[derive(Debug)]
pub struct Resolver {
    config: ResolverConfig,
    zones: RwLock<Arc<MeshZones>>,
    mesh_lookup: RwLock<Option<Arc<dyn MeshLookup>>>,
    filter: RwLock<Arc<Filter>>,
    block_sink: RwLock<Option<Arc<dyn BlockSink>>>,
    cache: Cache,
    forwarder: Forwarder,
    counters: Counters,
}

impl Resolver {
    /// Resolver with no mesh names, the default filter (Firefox canary
    /// only) and `upstreams`.
    #[must_use]
    pub fn new(config: ResolverConfig, upstreams: Upstreams) -> Self {
        Self {
            config,
            zones: RwLock::default(),
            mesh_lookup: RwLock::new(None),
            filter: RwLock::default(),
            block_sink: RwLock::new(None),
            cache: Cache::new(config.cache),
            forwarder: Forwarder::new(config.forward, upstreams),
            counters: Counters::default(),
        }
    }

    /// Replaces the mesh records (after each netmap change).
    pub fn set_zones(&self, zones: MeshZones) {
        tracing::debug!(names = zones.len(), "mesh records updated");
        *self.zones.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(zones);
    }

    /// Changes the mesh records in place: without copying them when no
    /// query holds the current version, otherwise on a copy swapped in
    /// once `change` returns. For per-peer changes, so their cost stays
    /// proportional to the change.
    pub fn update_zones(&self, change: impl FnOnce(&mut MeshZones)) {
        let mut zones = self.zones.write().unwrap_or_else(PoisonError::into_inner);
        change(Arc::make_mut(&mut zones));
        tracing::debug!(names = zones.len(), "mesh records updated");
    }

    /// Sets (or clears) what resolves mesh names the records do not hold.
    pub fn set_mesh_lookup(&self, lookup: Option<Arc<dyn MeshLookup>>) {
        *self
            .mesh_lookup
            .write()
            .unwrap_or_else(PoisonError::into_inner) = lookup;
    }

    /// The filter in force.
    #[must_use]
    pub fn filter(&self) -> Arc<Filter> {
        Arc::clone(&self.filter.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Replaces the filter (after blocklists or filter settings change).
    pub fn set_filter(&self, filter: Filter) {
        tracing::info!(rules = filter.block_rules(), "DNS filter updated");
        *self.filter.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(filter);
    }

    /// Sets (or clears) what receives every blocked lookup: the local
    /// history, plus any other consumer through a
    /// [`BlockSinks`](crate::BlockSinks).
    pub fn set_block_sink(&self, sink: Option<Arc<dyn BlockSink>>) {
        *self
            .block_sink
            .write()
            .unwrap_or_else(PoisonError::into_inner) = sink;
    }

    /// Replaces the upstream resolvers and empties the cache, whose answers
    /// may not hold for the new upstreams (split-horizon networks).
    pub fn set_upstreams(&self, upstreams: Upstreams) {
        tracing::info!(count = upstreams.addresses().len(), "DNS upstreams updated");
        self.forwarder.set_upstreams(upstreams);
        self.cache.clear();
    }

    /// Counters since start.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.counters.snapshot()
    }

    pub(crate) fn counters(&self) -> &Counters {
        &self.counters
    }

    /// Answers one wire-format request. `None` means "send nothing" (the
    /// packet was a response or too broken to address a reply to). This is
    /// also the entry point for embedders that intercept DNS packets
    /// themselves, e.g. a mobile packet tunnel.
    pub async fn handle(&self, request: &[u8], transport: Transport) -> Option<Vec<u8>> {
        let message = match Message::from_vec(request) {
            Ok(message) => message,
            Err(error) => {
                tracing::debug!(%error, "malformed DNS request");
                Counters::bump(&self.counters.dropped);
                return format_error(request);
            }
        };
        if message.metadata.message_type != MessageType::Query {
            Counters::bump(&self.counters.dropped);
            return None;
        }
        Counters::bump(&self.counters.queries);
        let response = self.respond(&message).await;
        self.encode(&response, &message, transport)
    }

    async fn respond(&self, request: &Message) -> Message {
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.metadata.recursion_desired = request.metadata.recursion_desired;
        response.metadata.recursion_available = true;
        response.metadata.checking_disabled = request.metadata.checking_disabled;
        response.queries.clone_from(&request.queries);
        if let Some(edns) = &request.edns {
            let mut reply = Edns::new();
            reply.set_max_payload(self.config.udp_payload);
            reply.set_dnssec_ok(edns.flags().dnssec_ok);
            response.set_edns(reply);
            if edns.version() > 0 {
                response.metadata.response_code = ResponseCode::BADVERS;
                return response;
            }
        }
        if request.metadata.op_code != OpCode::Query {
            response.metadata.response_code = ResponseCode::NotImp;
            return response;
        }
        let [query] = request.queries.as_slice() else {
            response.metadata.response_code = ResponseCode::FormErr;
            return response;
        };

        if let Some(answer) = self.mesh_answer(query).await {
            Counters::bump(&self.counters.mesh);
            tracing::debug!(name = %query.name(), qtype = %query.query_type(), rcode = %answer.rcode, "mesh answer");
            if !matches!(query.query_class(), DNSClass::IN | DNSClass::ANY) {
                response.metadata.response_code = ResponseCode::Refused;
                return response;
            }
            response.metadata.authoritative = true;
            response.metadata.response_code = answer.rcode;
            response.answers = answer.answers;
            response.authorities.extend(answer.soa);
            return response;
        }

        let filter = self.filter();
        let normalized = query.name().to_lowercase().to_ascii();
        let normalized = normalized.strip_suffix('.').unwrap_or(&normalized);
        let at = SystemTime::now();
        let Decision { verdict, timed } = filter.check(normalized, unix_seconds(at));
        match verdict {
            Verdict::Canary => {
                Counters::bump(&self.counters.canary);
                tracing::debug!("answered the Firefox DoH canary");
                response.metadata.response_code = ResponseCode::NXDomain;
                return response;
            }
            Verdict::Block(by) => {
                Counters::bump(&self.counters.blocked);
                self.counters
                    .blocked_hourly
                    .bump(crate::stats::current_hour());
                tracing::debug!(name = %query.name(), qtype = %query.query_type(), "blocked");
                let sink = self
                    .block_sink
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if let Some(sink) = sink {
                    sink.blocked(&BlockEvent {
                        name: normalized,
                        source: by.source,
                        pin: by.pin,
                        tell: by.tell,
                        at,
                    });
                }
                blocked(&mut response, query, &filter);
                return response;
            }
            Verdict::Overridden(entry) => {
                let sink = self
                    .block_sink
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if let (Some(sink), Some(entry)) = (sink, entry) {
                    sink.overridden(entry);
                }
            }
            Verdict::Pass => {}
        }

        let mut answer = self.recurse(request, query, response).await;
        if timed {
            shorten(&mut answer);
        }
        answer
    }

    /// The mesh records' answer, after asking the [`MeshLookup`] for a
    /// name no record holds.
    async fn mesh_answer(&self, query: &Query) -> Option<crate::zone::Authoritative> {
        let (qname, qtype, ttl) = (query.name(), query.query_type(), self.config.mesh_ttl);
        let (answer, unknown) = {
            let zones = self.zones.read().unwrap_or_else(PoisonError::into_inner);
            let answer = zones.lookup(qname, qtype, ttl)?;
            let unknown = if answer.rcode == ResponseCode::NXDomain {
                zones.unknown_host(qname)
            } else {
                None
            };
            (answer, unknown)
        };
        let Some((org, name)) = unknown else {
            return Some(answer);
        };
        let lookup = self
            .mesh_lookup
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(lookup) = lookup else {
            return Some(answer);
        };
        if !lookup.lookup(org, name).await {
            return Some(answer);
        }
        let zones = Arc::clone(&self.zones.read().unwrap_or_else(PoisonError::into_inner));
        zones.lookup(qname, qtype, ttl).or(Some(answer))
    }

    /// Cache, then upstream.
    async fn recurse(&self, request: &Message, query: &Query, mut response: Message) -> Message {
        let dnssec_ok = request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        let key = CacheKey {
            name: LowerName::from(query.name()),
            qtype: query.query_type(),
            qclass: query.query_class(),
            dnssec_ok,
            checking_disabled: request.metadata.checking_disabled,
        };
        if let Some(cached) = self.cache.get(&key, Instant::now()) {
            Counters::bump(&self.counters.cache_hits);
            tracing::debug!(name = %query.name(), qtype = %query.query_type(), "cache hit");
            fill_forwarded(&mut response, request, cached);
            return response;
        }

        Counters::bump(&self.counters.forwarded);
        tracing::debug!(name = %query.name(), qtype = %query.query_type(), "forwarding");
        match self
            .forwarder
            .forward(
                query,
                request.edns.as_ref(),
                request.metadata.checking_disabled,
                &self.counters,
            )
            .await
        {
            Ok(answer) => {
                let answer = answer.maybe_strip_dnssec_records(dnssec_ok);
                let cached = self.cache.store(key, &answer, Instant::now());
                fill_forwarded(&mut response, request, cached);
            }
            Err(error) => {
                Counters::bump(&self.counters.upstream_failures);
                tracing::info!(%error, "upstream resolution failed");
                response.metadata.response_code = ResponseCode::ServFail;
            }
        }
        response
    }

    /// Encodes `response` within the size the client accepts: additional
    /// records go first, then everything but the question (with TC set).
    fn encode(
        &self,
        response: &Message,
        request: &Message,
        transport: Transport,
    ) -> Option<Vec<u8>> {
        let limit = match transport {
            Transport::Tcp => usize::from(u16::MAX),
            Transport::Udp => {
                let client = request
                    .edns
                    .as_ref()
                    .map_or(MIN_UDP_PAYLOAD, Edns::max_payload);
                usize::from(client.min(self.config.udp_payload).max(MIN_UDP_PAYLOAD))
            }
        };
        match response.to_vec() {
            Ok(bytes) if bytes.len() <= limit => return Some(bytes),
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(%error, "cannot encode a DNS response");
                let mut failure = response.truncate();
                failure.metadata.truncation = false;
                failure.metadata.response_code = ResponseCode::ServFail;
                return failure.to_vec().ok();
            }
        }
        let mut trimmed = response.clone();
        trimmed.additionals.clear();
        if let Ok(bytes) = trimmed.to_vec()
            && bytes.len() <= limit
        {
            return Some(bytes);
        }
        response.truncate().to_vec().ok()
    }
}

/// FORMERR for a request that does not parse but has a query header.
fn format_error(request: &[u8]) -> Option<Vec<u8>> {
    let [id_high, id_low, flags, ..] = request else {
        return None;
    };
    if request.len() < 12 || flags & 0x80 != 0 {
        return None;
    }
    let id = u16::from_be_bytes([*id_high, *id_low]);
    Message::error_msg(id, OpCode::Query, ResponseCode::FormErr)
        .to_vec()
        .ok()
}

/// Keeps clients from holding on to an answer a rule may soon change.
fn shorten(answer: &mut Message) {
    for record in answer
        .answers
        .iter_mut()
        .chain(&mut answer.authorities)
        .chain(&mut answer.additionals)
    {
        record.ttl = record.ttl.min(TIMED_TTL);
    }
}

fn unix_seconds(at: SystemTime) -> i64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or_default()
}

fn blocked(response: &mut Message, query: &Query, filter: &Filter) {
    match filter.response() {
        BlockResponse::NxDomain => response.metadata.response_code = ResponseCode::NXDomain,
        BlockResponse::NullAddress => {
            let data = match query.query_type() {
                RecordType::A => Some(RData::A(A(Ipv4Addr::UNSPECIFIED))),
                RecordType::AAAA => Some(RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED))),
                _ => None,
            };
            response.answers.extend(
                data.map(|data| Record::from_rdata(query.name().clone(), filter.ttl(), data)),
            );
        }
    }
}

fn fill_forwarded(response: &mut Message, request: &Message, cached: Cached) {
    response.metadata.response_code = cached.rcode;
    // RFC 6840 §5.8: AD only for clients that asked for DNSSEC data.
    let wants_ad = request.metadata.authentic_data
        || request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
    response.metadata.authentic_data = cached.authentic_data && wants_ad;
    response.answers = cached.answers;
    response.authorities = cached.authorities;
    response.additionals = cached.additionals;
}
