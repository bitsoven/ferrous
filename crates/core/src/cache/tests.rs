//! Tests for the parent module, split out to keep files under ~400 lines.

use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

use hickory_proto::op::OpCode;
use hickory_proto::rr::rdata::{A, AAAA, SOA};
use hickory_proto::rr::{Name, RData, Record};

fn name(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn key(s: &str) -> Key {
    Key::from_request_parts(s, 1, false, false, true, &[])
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
        Key::from_request_parts("Example.COM.", 1, false, false, true, &[]),
        Key::from_request_parts("example.com", 1, false, false, true, &[])
    );
    assert_ne!(
        Key::from_request_parts("example.com", 1, true, false, true, &[]),
        Key::from_request_parts("example.com", 1, false, false, true, &[])
    );
    assert_ne!(
        Key::from_request_parts("example.com", 1, false, true, true, &[]),
        Key::from_request_parts("example.com", 1, false, false, true, &[])
    );
    assert_ne!(
        Key::from_request_parts("example.com", 1, false, false, false, &[]),
        Key::from_request_parts("example.com", 1, false, false, true, &[])
    );
    assert_ne!(
        Key::from_request_parts("example.com", 28, false, false, true, &[]),
        Key::from_request_parts("example.com", 1, false, false, true, &[])
    );
    let cookie_a = vec![(10u16, b"client-a".to_vec())];
    let cookie_b = vec![(10u16, b"client-b".to_vec())];
    assert_ne!(
        Key::from_request_parts("example.com", 1, false, false, true, &cookie_a),
        Key::from_request_parts("example.com", 1, false, false, true, &cookie_b)
    );
    assert_eq!(
        Key::from_request_parts("example.com", 1, false, false, true, &[(10, b"x".to_vec())]),
        Key::from_request_parts("example.com", 1, false, false, true, &[(10, b"x".to_vec())])
    );
}
