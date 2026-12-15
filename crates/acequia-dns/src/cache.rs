//! Response cache for forwarded queries. TTLs are honored and clamped,
//! negative answers are cached per RFC 2308 (only with an SOA, for
//! `min(SOA TTL, SOA minimum)`), and the cache holds at most a configured
//! number of bytes, evicting the oldest insertion first. Large answers
//! (many records or a large wire size) are served but never cached, so
//! clients asking for names with huge record sets cannot fill memory.

use std::collections::{HashMap, VecDeque};
use std::mem::size_of;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{DNSClass, LowerName, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinEncodable;

/// Cache limits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CacheConfig {
    /// Most bytes the entries may hold, estimated from the records they
    /// keep (in-memory structs plus their wire size); 0 disables caching.
    pub max_bytes: usize,
    /// Answers whose records take more wire bytes than this are not
    /// cached.
    pub max_entry_bytes: usize,
    /// Answers with more records than this (all sections) are not cached.
    pub max_entry_records: usize,
    /// Positive TTLs below this are raised to it, seconds.
    pub min_ttl: u32,
    /// Positive TTLs above this are lowered to it, seconds.
    pub max_ttl: u32,
    /// Negative answers are cached at most this long, seconds.
    pub max_negative_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_bytes: 32 << 20,
            max_entry_bytes: 4_096,
            max_entry_records: 64,
            min_ttl: 0,
            max_ttl: 86_400,
            max_negative_ttl: 3_600,
        }
    }
}

impl CacheConfig {
    /// Limits for memory-constrained resolvers: phones (the iOS packet
    /// tunnel extension) and the forwarder an exit node runs for its users.
    #[must_use]
    pub fn compact() -> Self {
        Self {
            max_bytes: 2 << 20,
            ..Self::default()
        }
    }
}

/// What a cached answer depends on besides the name: the DO and CD bits
/// change which records upstream returns.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub(crate) struct CacheKey {
    pub(crate) name: LowerName,
    pub(crate) qtype: RecordType,
    pub(crate) qclass: DNSClass,
    pub(crate) dnssec_ok: bool,
    pub(crate) checking_disabled: bool,
}

/// A cache hit, TTLs already counted down.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cached {
    pub(crate) rcode: ResponseCode,
    pub(crate) authentic_data: bool,
    pub(crate) answers: Vec<Record>,
    pub(crate) authorities: Vec<Record>,
    pub(crate) additionals: Vec<Record>,
}

#[derive(Debug)]
struct Entry {
    cached: Cached,
    stored: Instant,
    expires: Instant,
    generation: u64,
    /// What the entry counts against [`CacheConfig::max_bytes`].
    cost: usize,
}

#[derive(Debug, Default)]
struct Inner {
    map: HashMap<CacheKey, Entry>,
    /// Sum of the entries' costs.
    bytes: usize,
    /// Insertion order; stale entries (replaced or removed keys) are skipped
    /// by comparing generations.
    order: VecDeque<(CacheKey, u64)>,
    next_generation: u64,
}

#[derive(Debug)]
pub(crate) struct Cache {
    config: CacheConfig,
    inner: Mutex<Inner>,
}

impl Cache {
    pub(crate) fn new(config: CacheConfig) -> Self {
        Self {
            config,
            inner: Mutex::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // The map stays consistent even if a holder panicked: every
        // mutation is a single insert/remove.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn get(&self, key: &CacheKey, now: Instant) -> Option<Cached> {
        let mut inner = self.lock();
        let entry = inner.map.get(key)?;
        if entry.expires <= now {
            inner.remove(key);
            return None;
        }
        let elapsed = u32::try_from(now.saturating_duration_since(entry.stored).as_secs())
            .unwrap_or(u32::MAX);
        let mut cached = entry.cached.clone();
        for record in cached
            .answers
            .iter_mut()
            .chain(&mut cached.authorities)
            .chain(&mut cached.additionals)
        {
            record.ttl = record.ttl.saturating_sub(elapsed);
        }
        Some(cached)
    }

    /// Stores `response` if it is cacheable. Returns whether it was stored.
    /// Stores `response` if it is cacheable and returns what to serve: the
    /// TTL-clamped copy for cacheable answers, the answer as is otherwise.
    pub(crate) fn store(&self, key: CacheKey, response: &Message, now: Instant) -> Cached {
        match self.prepare(response) {
            Some((cached, ttl, wire)) => {
                self.put(key, cached.clone(), ttl, wire, now);
                cached
            }
            None => Cached {
                rcode: response.metadata.response_code,
                authentic_data: response.metadata.authentic_data,
                answers: response.answers.clone(),
                authorities: response.authorities.clone(),
                additionals: response.additionals.clone(),
            },
        }
    }

    /// Stores `response` if it is cacheable. Returns whether it was stored.
    #[cfg(test)]
    fn insert(&self, key: CacheKey, response: &Message, now: Instant) -> bool {
        self.prepare(response)
            .is_some_and(|(cached, ttl, wire)| self.put(key, cached, ttl, wire, now))
    }

    fn put(&self, key: CacheKey, cached: Cached, ttl: u32, wire: usize, now: Instant) -> bool {
        if ttl == 0 {
            return false;
        }
        let Some(expires) = now.checked_add(Duration::from_secs(u64::from(ttl))) else {
            return false;
        };
        let cost = Entry::cost(&key, &cached, wire);
        if cost > self.config.max_bytes {
            return false;
        }

        let mut inner = self.lock();
        inner.remove(&key);
        while inner.bytes.saturating_add(cost) > self.config.max_bytes {
            let Some((old, old_generation)) = inner.order.pop_front() else {
                break;
            };
            if inner
                .map
                .get(&old)
                .is_some_and(|entry| entry.generation == old_generation)
            {
                inner.remove(&old);
            }
        }
        let generation = inner.next_generation;
        inner.next_generation += 1;
        inner.order.push_back((key.clone(), generation));
        inner.bytes = inner.bytes.saturating_add(cost);
        inner.map.insert(
            key,
            Entry {
                cached,
                stored: now,
                expires,
                generation,
                cost,
            },
        );
        // Replaced and expired keys leave stale positions behind; drop them
        // once they outnumber the live ones.
        if inner.order.len() > inner.map.len().saturating_mul(2).saturating_add(64) {
            let Inner { map, order, .. } = &mut *inner;
            order.retain(|(key, generation)| {
                map.get(key)
                    .is_some_and(|entry| entry.generation == *generation)
            });
        }
        true
    }

    pub(crate) fn clear(&self) {
        let mut inner = self.lock();
        inner.map.clear();
        inner.order.clear();
        inner.bytes = 0;
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().map.len()
    }

    /// Bytes the entries count against the budget.
    #[cfg(test)]
    fn bytes(&self) -> usize {
        self.lock().bytes
    }

    /// Clamped copy of a response, how long it may be cached and the wire
    /// size of its records, or `None` when it must not be cached.
    fn prepare(&self, response: &Message) -> Option<(Cached, u32, usize)> {
        if response.metadata.truncation || self.config.max_bytes == 0 {
            return None;
        }
        let records =
            response.answers.len() + response.authorities.len() + response.additionals.len();
        if records > self.config.max_entry_records {
            return None;
        }
        let mut wire = 0usize;
        for record in response
            .answers
            .iter()
            .chain(&response.authorities)
            .chain(&response.additionals)
        {
            wire = wire.saturating_add(record.to_bytes().ok()?.len());
            if wire > self.config.max_entry_bytes {
                return None;
            }
        }
        let rcode = response.metadata.response_code;
        let negative = match rcode {
            ResponseCode::NXDomain => true,
            ResponseCode::NoError => response.answers.is_empty(),
            _ => return None,
        };
        let mut cached = Cached {
            rcode,
            authentic_data: response.metadata.authentic_data,
            answers: response.answers.clone(),
            authorities: response.authorities.clone(),
            additionals: response.additionals.clone(),
        };
        let ttl = if negative {
            let soa_ttl = response
                .authorities
                .iter()
                .find_map(|record| match &record.data {
                    RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
                    _ => None,
                })?;
            soa_ttl.min(self.config.max_negative_ttl)
        } else {
            let ceiling = self.config.max_ttl.max(self.config.min_ttl);
            for record in &mut cached.answers {
                record.ttl = record.ttl.clamp(self.config.min_ttl, ceiling);
            }
            cached.answers.iter().map(|record| record.ttl).min()?
        };
        // Negative answers live as long as their SOA allows; other
        // auxiliary records only get the general ceiling.
        let authority_ceiling = if negative { ttl } else { self.config.max_ttl };
        for record in &mut cached.authorities {
            record.ttl = record.ttl.min(authority_ceiling);
        }
        for record in &mut cached.additionals {
            record.ttl = record.ttl.min(self.config.max_ttl);
        }
        Some((cached, ttl, wire))
    }
}

impl Inner {
    fn remove(&mut self, key: &CacheKey) {
        if let Some(entry) = self.map.remove(key) {
            self.bytes = self.bytes.saturating_sub(entry.cost);
        }
    }
}

impl Entry {
    /// Estimated bytes of an entry: the key twice (map and order queue)
    /// with its name, the entry, table overhead, and per record its struct
    /// plus twice its wire size (owned names and record data on the heap,
    /// with allocator slack).
    fn cost(key: &CacheKey, cached: &Cached, wire: usize) -> usize {
        /// Hash table control bytes and spare capacity per entry.
        const TABLE_OVERHEAD: usize = 32;
        let records = cached.answers.len() + cached.authorities.len() + cached.additionals.len();
        2 * (size_of::<CacheKey>() + key.name.len())
            + size_of::<Entry>()
            + TABLE_OVERHEAD
            + records * size_of::<Record>()
            + 2 * wire
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hickory_proto::op::{MessageType, OpCode};
    use hickory_proto::rr::Name;
    use hickory_proto::rr::rdata::{A, SOA};

    use super::*;

    fn key(name: &str) -> CacheKey {
        CacheKey {
            name: LowerName::from(&Name::from_ascii(name).unwrap()),
            qtype: RecordType::A,
            qclass: DNSClass::IN,
            dnssec_ok: false,
            checking_disabled: false,
        }
    }

    fn response(rcode: ResponseCode) -> Message {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.metadata.response_code = rcode;
        message
    }

    fn a(ttl: u32) -> Record {
        Record::from_rdata(
            Name::from_ascii("a.example.").unwrap(),
            ttl,
            RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
        )
    }

    fn soa(ttl: u32, minimum: u32) -> Record {
        let apex = Name::from_ascii("example.").unwrap();
        Record::from_rdata(
            apex.clone(),
            ttl,
            RData::SOA(SOA::new(apex.clone(), apex, 1, 1, 1, 1, minimum)),
        )
    }

    #[test]
    fn ttl_counts_down_and_expires() {
        let cache = Cache::new(CacheConfig::default());
        let now = Instant::now();
        let mut message = response(ResponseCode::NoError);
        message.add_answer(a(100));
        assert!(cache.insert(key("a.example."), &message, now));

        let hit = cache
            .get(&key("A.Example."), now + Duration::from_secs(40))
            .unwrap();
        assert_eq!(hit.answers[0].ttl, 60);
        assert!(
            cache
                .get(&key("a.example."), now + Duration::from_secs(100))
                .is_none()
        );
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn ttls_are_clamped() {
        let config = CacheConfig {
            min_ttl: 30,
            max_ttl: 300,
            ..CacheConfig::default()
        };
        let cache = Cache::new(config);
        let now = Instant::now();
        let mut low = response(ResponseCode::NoError);
        low.add_answer(a(5));
        cache.insert(key("low.example."), &low, now);
        assert_eq!(
            cache.get(&key("low.example."), now).unwrap().answers[0].ttl,
            30
        );

        let mut high = response(ResponseCode::NoError);
        high.add_answer(a(100_000));
        cache.insert(key("high.example."), &high, now);
        assert_eq!(
            cache.get(&key("high.example."), now).unwrap().answers[0].ttl,
            300
        );
        assert!(
            cache
                .get(&key("high.example."), now + Duration::from_secs(300))
                .is_none()
        );
    }

    #[test]
    fn negative_answers_follow_rfc_2308() {
        let cache = Cache::new(CacheConfig::default());
        let now = Instant::now();

        let mut nx = response(ResponseCode::NXDomain);
        nx.add_authority(soa(900, 120));
        assert!(cache.insert(key("nx.example."), &nx, now));
        let hit = cache.get(&key("nx.example."), now).unwrap();
        assert_eq!(hit.rcode, ResponseCode::NXDomain);
        assert_eq!(hit.authorities[0].ttl, 120);
        assert!(
            cache
                .get(&key("nx.example."), now + Duration::from_secs(120))
                .is_none()
        );

        // NODATA is negative too.
        let mut nodata = response(ResponseCode::NoError);
        nodata.add_authority(soa(50, 600));
        assert!(cache.insert(key("nodata.example."), &nodata, now));
        assert!(
            cache
                .get(&key("nodata.example."), now + Duration::from_secs(49))
                .is_some()
        );
        assert!(
            cache
                .get(&key("nodata.example."), now + Duration::from_secs(50))
                .is_none()
        );

        // Without an SOA a negative answer is not cached.
        assert!(!cache.insert(key("bare.example."), &response(ResponseCode::NXDomain), now));
        // Server failures and truncated answers are never cached.
        assert!(!cache.insert(key("fail.example."), &response(ResponseCode::ServFail), now));
        let mut truncated = response(ResponseCode::NoError);
        truncated.add_answer(a(100));
        truncated.metadata.truncation = true;
        assert!(!cache.insert(key("tc.example."), &truncated, now));
    }

    #[test]
    fn negative_ttl_is_capped() {
        let config = CacheConfig {
            max_negative_ttl: 10,
            ..CacheConfig::default()
        };
        let cache = Cache::new(config);
        let now = Instant::now();
        let mut nx = response(ResponseCode::NXDomain);
        nx.add_authority(soa(900, 900));
        cache.insert(key("nx.example."), &nx, now);
        assert!(
            cache
                .get(&key("nx.example."), now + Duration::from_secs(10))
                .is_none()
        );
    }

    #[test]
    fn size_is_bounded_oldest_first() {
        let mut message = response(ResponseCode::NoError);
        message.add_answer(a(100));
        let one = Cache::new(CacheConfig::default());
        let now = Instant::now();
        assert!(one.insert(key("three.example."), &message, now));
        let config = CacheConfig {
            max_bytes: one.bytes() * 2,
            ..CacheConfig::default()
        };
        let cache = Cache::new(config);
        for name in ["one.example.", "two.example.", "three.example."] {
            cache.insert(key(name), &message, now);
        }
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&key("one.example."), now).is_none());
        assert!(cache.get(&key("three.example."), now).is_some());

        // Re-inserting an existing key does not evict another one.
        cache.insert(key("three.example."), &message, now);
        assert_eq!(cache.len(), 2);
        cache.clear();
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn zero_ttl_and_disabled_cache_store_nothing() {
        let now = Instant::now();
        let mut message = response(ResponseCode::NoError);
        message.add_answer(a(0));
        assert!(!Cache::new(CacheConfig::default()).insert(key("z.example."), &message, now));
        let mut message = response(ResponseCode::NoError);
        message.add_answer(a(10));
        let disabled = Cache::new(CacheConfig {
            max_bytes: 0,
            ..CacheConfig::default()
        });
        assert!(!disabled.insert(key("z.example."), &message, now));
    }

    fn many(count: u32) -> Message {
        let mut message = response(ResponseCode::NoError);
        for i in 0..count {
            message.add_answer(Record::from_rdata(
                Name::from_ascii("big.example.").unwrap(),
                300,
                RData::A(A(Ipv4Addr::from(0xC000_0200 + i))),
            ));
        }
        message
    }

    #[test]
    fn large_answers_are_not_cached() {
        let cache = Cache::new(CacheConfig::default());
        let now = Instant::now();
        assert!(cache.insert(key("small.example."), &many(64), now));
        assert!(!cache.insert(key("many.example."), &many(65), now));
        assert!(!cache.insert(key("huge.example."), &many(2_000), now));
        let wide = Cache::new(CacheConfig {
            max_entry_records: usize::MAX,
            max_entry_bytes: 1_000,
            ..CacheConfig::default()
        });
        assert!(!wide.insert(key("wide.example."), &many(64), now));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn bytes_stay_within_the_budget() {
        let config = CacheConfig {
            max_bytes: 256 << 10,
            ..CacheConfig::default()
        };
        let cache = Cache::new(config);
        let now = Instant::now();
        let message = many(64);
        for i in 0..2_000 {
            assert!(cache.insert(key(&format!("n{i}.example.")), &message, now));
            assert!(cache.bytes() <= config.max_bytes);
        }
        assert!(cache.len() > 10, "{} entries", cache.len());
        let live = cache.len();
        assert!(cache.lock().order.len() <= live * 2 + 64);
        cache.clear();
        assert_eq!(cache.bytes(), 0);
    }
}
