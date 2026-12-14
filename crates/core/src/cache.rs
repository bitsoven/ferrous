use std::num::NonZeroUsize;
use std::time::Instant;

use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::RecordType;
use lru::LruCache;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    name: String,
    qtype: u16,
    dnssec_ok: bool,
    checking_disabled: bool,
}

impl Key {
    /// Canonical cache key. `name` is the query name (any case, optional
    /// trailing dot); key stores it lowercase without the trailing dot.
    /// `qtype` is RecordType's u16 value. Include the DNSSEC-OK and CD bits
    /// because they change upstream responses.
    pub fn from_request_parts(
        name: &str,
        qtype: u16,
        dnssec_ok: bool,
        checking_disabled: bool,
    ) -> Self {
        Self {
            name: name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase(),
            qtype,
            dnssec_ok,
            checking_disabled,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub hits: u64,
    pub misses: u64,
    pub inserts: u64,
    pub evictions: u64, // LRU capacity evictions
    pub expired: u64,   // served-as-miss because TTL ran out
    pub rejected: u64,  // insert refused because response not cacheable
}

#[derive(Debug)]
struct Entry {
    message: Message,
    min_ttl: u32,
    inserted: Instant,
}

#[derive(Debug)]
pub struct Cache {
    entries: Option<LruCache<Key, Entry>>,
    capacity: usize,
    stats: Stats,
}

impl Cache {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: NonZeroUsize::new(capacity).map(LruCache::new),
            capacity,
            stats: Stats::default(),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn len(&self) -> usize {
        self.entries.as_ref().map_or(0, |cache| cache.len())
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns a clone of the cached response with every record TTL reduced by
    /// the whole seconds elapsed since insertion. Returns None on miss,
    /// TTL expiry (evicts) or when disabled. The caller fixes the DNS id.
    pub fn get(&mut self, key: &Key, now: Instant) -> Option<Message> {
        let entries = self.entries.as_mut()?;
        let Some(entry) = entries.get(key) else {
            self.stats.misses += 1;
            return None;
        };
        let elapsed = now.saturating_duration_since(entry.inserted).as_secs();
        if elapsed >= u64::from(entry.min_ttl) {
            entries.pop(key);
            self.stats.expired += 1;
            return None;
        }
        let offset = u32::try_from(elapsed).unwrap_or(u32::MAX);
        let mut message = entry.message.clone();
        message
            .answers
            .iter_mut()
            .chain(message.authorities.iter_mut())
            .chain(message.additionals.iter_mut())
            .filter(|record| record.record_type() != RecordType::OPT)
            .for_each(|record| {
                record.decrement_ttl(offset);
            });
        self.stats.hits += 1;
        Some(message)
    }

    /// Stores a copy. Returns true if stored. Never stores: truncated responses,
    /// non-Response messages, rcodes other than NoError/NXDomain, responses with
    /// no records in any section, or any response whose minimum record TTL
    /// (answers+authorities+additionals) is 0. Ignores OPT pseudo-records.
    pub fn insert(&mut self, key: Key, message: &Message, now: Instant) -> bool {
        let Some(entries) = self.entries.as_mut() else {
            return false;
        };
        let Some(min_ttl) = cacheable_min_ttl(message) else {
            self.stats.rejected += 1;
            return false;
        };
        let replacing = entries.contains(&key);
        let entry = Entry {
            message: message.clone(),
            min_ttl,
            inserted: now,
        };
        let evicted = entries.push(key, entry).is_some() && !replacing;
        if evicted {
            self.stats.evictions += 1;
        }
        self.stats.inserts += 1;
        true
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }
}

fn cacheable_min_ttl(message: &Message) -> Option<u32> {
    let cacheable = message.metadata.message_type == MessageType::Response
        && !message.metadata.truncation
        && matches!(
            message.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        );
    if !cacheable {
        return None;
    }
    min_ttl(message).filter(|ttl| *ttl > 0)
}

fn min_ttl(message: &Message) -> Option<u32> {
    message
        .answers
        .iter()
        .chain(message.authorities.iter())
        .chain(message.additionals.iter())
        .filter(|record| record.record_type() != RecordType::OPT)
        .map(|record| record.ttl)
        .min()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use hickory_proto::op::OpCode;
    use hickory_proto::rr::rdata::{A, AAAA, SOA};
    use hickory_proto::rr::{Name, RData, Record};

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    fn key(s: &str) -> Key {
        Key::from_request_parts(s, 1, false, false)
    }

    fn a_response(ttl: u32) -> Message {
        let mut msg = Message::response(42, OpCode::Query);
        msg.add_answer(Record::from_rdata(
            name("example.com."),
            ttl,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        msg
    }

    #[test]
    fn hit_reduces_ttl_across_sections() {
        let t0 = Instant::now();
        let mut cache = Cache::new(4);
        let k = key("example.com");
        let mut msg = a_response(60);
        msg.add_authority(Record::from_rdata(
            name("example.com."),
            120,
            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
        ));
        assert!(cache.insert(k.clone(), &msg, t0));

        let got = cache
            .get(&k, t0 + std::time::Duration::from_secs(10))
            .unwrap();
        assert_eq!(got.answers[0].ttl, 50);
        assert_eq!(got.authorities[0].ttl, 110);
        assert_eq!(got.answers.len(), 1);
        assert_eq!(got.authorities.len(), 1);
        let stats = cache.stats();
        assert_eq!(stats.hits, 1);
        assert_eq!(stats.misses, 0);
        assert_eq!(stats.inserts, 1);
    }

    #[test]
    fn expiry_evicts_and_counts_expired() {
        let t0 = Instant::now();
        let mut cache = Cache::new(4);
        let k = key("example.com");
        assert!(cache.insert(k.clone(), &a_response(60), t0));

        let got = cache.get(&k, t0 + std::time::Duration::from_secs(60));
        assert!(got.is_none());
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());
        let stats = cache.stats();
        assert_eq!(stats.expired, 1);
        assert_eq!(stats.hits, 0);
        assert_eq!(stats.evictions, 0);
    }

    #[test]
    fn servfail_is_rejected() {
        let t0 = Instant::now();
        let mut cache = Cache::new(4);
        let k = key("example.com");
        let mut msg = a_response(60);
        msg.metadata.response_code = ResponseCode::ServFail;

        assert!(!cache.insert(k, &msg, t0));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.stats().rejected, 1);
        assert_eq!(cache.stats().inserts, 0);
    }

    #[test]
    fn truncated_is_rejected() {
        let t0 = Instant::now();
        let mut cache = Cache::new(4);
        let k = key("example.com");
        let mut msg = a_response(60);
        msg.metadata.truncation = true;

        assert!(!cache.insert(k, &msg, t0));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.stats().rejected, 1);
    }

    #[test]
    fn zero_ttl_is_rejected() {
        let t0 = Instant::now();
        let mut cache = Cache::new(4);
        let k = key("example.com");

        assert!(!cache.insert(k.clone(), &a_response(0), t0));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.stats().rejected, 1);

        let mut mixed = a_response(60);
        mixed.add_additional(Record::from_rdata(
            name("ns.example.com."),
            0,
            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
        ));
        assert!(!cache.insert(k, &mixed, t0));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.stats().rejected, 2);
    }

    #[test]
    fn empty_response_is_rejected() {
        let t0 = Instant::now();
        let mut cache = Cache::new(4);
        let msg = Message::response(7, OpCode::Query);

        assert!(!cache.insert(key("example.com"), &msg, t0));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.stats().rejected, 1);
    }

    #[test]
    fn non_response_is_rejected() {
        let t0 = Instant::now();
        let mut cache = Cache::new(4);
        let mut msg = a_response(60);
        msg.metadata.message_type = MessageType::Query;

        assert!(!cache.insert(key("example.com"), &msg, t0));
        assert_eq!(cache.stats().rejected, 1);
    }

    #[test]
    fn nxdomain_with_soa_authority_is_cached() {
        let t0 = Instant::now();
        let mut cache = Cache::new(4);
        let k = key("missing.example.com");
        let mut msg = Message::response(9, OpCode::Query);
        msg.metadata.response_code = ResponseCode::NXDomain;
        msg.add_authority(Record::from_rdata(
            name("example.com."),
            300,
            RData::SOA(SOA::new(
                name("ns.example.com."),
                name("admin.example.com."),
                1,
                3600,
                600,
                86_400,
                60,
            )),
        ));

        assert!(cache.insert(k.clone(), &msg, t0));
        let got = cache
            .get(&k, t0 + std::time::Duration::from_secs(5))
            .unwrap();
        assert_eq!(got.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(got.authorities[0].ttl, 295);
        assert_eq!(cache.stats().hits, 1);
    }

    #[test]
    fn lru_evicts_oldest_and_counts_evictions() {
        let t0 = Instant::now();
        let mut cache = Cache::new(2);
        let ka = key("a.example.com");
        let kb = key("b.example.com");
        let kc = key("c.example.com");
        assert!(cache.insert(ka.clone(), &a_response(60), t0));
        assert!(cache.insert(kb.clone(), &a_response(60), t0));
        assert!(cache.insert(kc.clone(), &a_response(60), t0));

        assert_eq!(cache.len(), 2);
        assert_eq!(cache.capacity(), 2);
        assert_eq!(cache.stats().evictions, 1);
        assert_eq!(cache.stats().inserts, 3);
        assert!(cache.get(&ka, t0).is_none());
        assert!(cache.get(&kb, t0).is_some());
        assert!(cache.get(&kc, t0).is_some());
        assert_eq!(cache.stats().hits, 2);
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn get_refreshes_lru_recency() {
        let t0 = Instant::now();
        let mut cache = Cache::new(2);
        let ka = key("a.example.com");
        let kb = key("b.example.com");
        let kc = key("c.example.com");
        cache.insert(ka.clone(), &a_response(60), t0);
        cache.insert(kb.clone(), &a_response(60), t0);
        assert!(cache.get(&ka, t0).is_some());
        cache.insert(kc.clone(), &a_response(60), t0);

        assert!(cache.get(&kb, t0).is_none());
        assert!(cache.get(&ka, t0).is_some());
        assert_eq!(cache.stats().evictions, 1);
    }

    #[test]
    fn replacing_key_does_not_count_eviction() {
        let t0 = Instant::now();
        let mut cache = Cache::new(1);
        let ka = key("a.example.com");
        assert!(cache.insert(ka.clone(), &a_response(60), t0));
        assert!(cache.insert(ka.clone(), &a_response(30), t0));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.stats().evictions, 0);
        assert_eq!(cache.stats().inserts, 2);
        let got = cache.get(&ka, t0).unwrap();
        assert_eq!(got.answers[0].ttl, 30);
    }

    #[test]
    fn zero_capacity_is_disabled() {
        let t0 = Instant::now();
        let mut cache = Cache::new(0);
        let k = key("example.com");

        assert!(!cache.insert(k.clone(), &a_response(60), t0));
        assert!(cache.get(&k, t0).is_none());
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());
        assert_eq!(cache.capacity(), 0);
        assert_eq!(cache.stats(), Stats::default());
    }

    #[test]
    fn key_normalization_and_bits() {
        assert_eq!(
            Key::from_request_parts("Example.COM.", 1, false, false),
            Key::from_request_parts("example.com", 1, false, false)
        );
        assert_ne!(
            Key::from_request_parts("example.com", 1, true, false),
            Key::from_request_parts("example.com", 1, false, false)
        );
        assert_ne!(
            Key::from_request_parts("example.com", 1, false, true),
            Key::from_request_parts("example.com", 1, false, false)
        );
        assert_ne!(
            Key::from_request_parts("example.com", 28, false, false),
            Key::from_request_parts("example.com", 1, false, false)
        );
    }
}
