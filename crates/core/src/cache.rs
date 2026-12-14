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
mod tests;
