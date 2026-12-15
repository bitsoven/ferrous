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
    recursion_desired: bool,
    edns_options: Vec<(u16, Vec<u8>)>,
}

impl Key {
    /// Canonical cache key. `name` is the query name (any case, optional
    /// trailing dot); key stores it lowercase without the trailing dot.
    /// `qtype` is RecordType's u16 value. Include the DNSSEC-OK, CD and RD
    /// bits because they change upstream responses, and the client's EDNS
    /// options (cookies, ECS, ...) so scoped answers never cross clients.
    pub fn from_request_parts(
        name: &str,
        qtype: u16,
        dnssec_ok: bool,
        checking_disabled: bool,
        recursion_desired: bool,
        edns_options: &[(u16, Vec<u8>)],
    ) -> Self {
        let mut options = edns_options.to_vec();
        options.sort();
        Self {
            name: name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase(),
            qtype,
            dnssec_ok,
            checking_disabled,
            recursion_desired,
            edns_options: options,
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
    min_ttl: u32,
    max_ttl: u32,
    stats: Stats,
}

impl Cache {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: NonZeroUsize::new(capacity).map(LruCache::new),
            capacity,
            min_ttl: 0,
            max_ttl: 0,
            stats: Stats::default(),
        }
    }

    /// Builds a cache already configured with the persisted settings.
    pub(crate) fn with_policy(enabled: bool, capacity: usize, min_ttl: u32, max_ttl: u32) -> Self {
        let mut cache = Self::new(0);
        cache.apply(enabled, capacity, min_ttl, max_ttl);
        cache
    }

    /// Applies live changes: `enabled = false` or capacity 0 empties and
    /// disables the cache; a new capacity resizes while keeping entries (LRU
    /// entries beyond the new capacity are evicted); TTL bounds apply on the
    /// next insert.
    pub(crate) fn apply(&mut self, enabled: bool, capacity: usize, min_ttl: u32, max_ttl: u32) {
        self.min_ttl = min_ttl;
        self.max_ttl = max_ttl;
        let effective = if enabled { capacity } else { 0 };
        self.capacity = effective;
        if effective == 0 {
            self.entries = None;
            return;
        }
        let Some(capacity) = NonZeroUsize::new(effective) else {
            self.entries = None;
            return;
        };
        match &mut self.entries {
            Some(entries) => {
                let before = entries.len();
                entries.resize(capacity);
                self.stats.evictions += before.saturating_sub(entries.len()) as u64;
            }
            None => self.entries = Some(LruCache::new(capacity)),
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
    /// (answers+authorities+additionals) is 0 unless `min_ttl` overrides it.
    /// Non-OPT record TTLs are clamped to `min_ttl..=max_ttl` when non-zero.
    /// Ignores OPT pseudo-records.
    pub fn insert(&mut self, key: Key, message: &Message, now: Instant) -> bool {
        if self.entries.is_none() {
            return false;
        }
        let Some(raw_min_ttl) = cacheable_min_ttl(message) else {
            self.stats.rejected += 1;
            return false;
        };
        if raw_min_ttl == 0 && self.min_ttl == 0 {
            self.stats.rejected += 1;
            return false;
        }
        let mut stored = message.clone();
        clamp_ttls(&mut stored, self.min_ttl, self.max_ttl);
        let Some(min_ttl) = min_ttl(&stored).filter(|ttl| *ttl > 0) else {
            self.stats.rejected += 1;
            return false;
        };
        let Some(entries) = self.entries.as_mut() else {
            return false;
        };
        let replacing = entries.contains(&key);
        let entry = Entry {
            message: stored,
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

    /// Applies the configured TTL bounds to a response before it is sent to the
    /// client, while caching is enabled. No-op when both bounds are 0.
    pub(crate) fn clamp_message_ttls(&self, message: &mut Message) {
        if self.entries.is_some() {
            clamp_ttls(message, self.min_ttl, self.max_ttl);
        }
    }
}

fn cacheable_shape(message: &Message) -> bool {
    message.metadata.message_type == MessageType::Response
        && !message.metadata.truncation
        && matches!(
            message.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        )
}

/// Returns the minimum record TTL for a cacheable response shape, including 0
/// so the caller can let a configured `min_ttl` override it.
fn cacheable_min_ttl(message: &Message) -> Option<u32> {
    if !cacheable_shape(message) {
        return None;
    }
    min_ttl(message)
}

fn clamp_ttls(message: &mut Message, min_ttl: u32, max_ttl: u32) {
    if min_ttl == 0 && max_ttl == 0 {
        return;
    }
    for record in message
        .answers
        .iter_mut()
        .chain(message.authorities.iter_mut())
        .chain(message.additionals.iter_mut())
        .filter(|record| record.record_type() != RecordType::OPT)
    {
        let mut ttl = record.ttl;
        if max_ttl > 0 {
            ttl = ttl.min(max_ttl);
        }
        if min_ttl > 0 {
            ttl = ttl.max(min_ttl);
        }
        record.ttl = ttl;
    }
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
