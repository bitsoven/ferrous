//! Runtime matcher and rate-limiter unit tests (split from `tests.rs`).

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};

use super::runtime::RuntimeDns;
use super::*;

fn sample() -> DnsSettings {
    DnsSettings {
        upstreams: vec!["1.1.1.1:53".into()],
        ..DnsSettings::default()
    }
}

fn answer_message(name: &str, data: RData) -> Message {
    let mut message = Message::new(1, MessageType::Response, OpCode::Query);
    message.metadata.response_code = ResponseCode::NoError;
    let name = name.parse().expect("name");
    message.add_answer(Record::from_rdata(name, 60, data));
    message
}

#[test]
fn runtime_matches_clients_and_domains() {
    let settings = DnsSettings {
        upstreams: vec!["1.1.1.1:53".into()],
        allowed_clients: vec!["192.168.1.0/24".into()],
        disallowed_clients: vec!["192.168.1.50".into()],
        disallowed_domains: vec!["blocked.example".into()],
        ..sample()
    }
    .normalized()
    .expect("settings");
    let runtime = RuntimeDns::compile(&settings).expect("compile");

    assert!(runtime.permits_client("192.168.1.4".parse().expect("ip")));
    assert!(!runtime.permits_client("192.168.1.50".parse().expect("ip")));
    assert!(!runtime.permits_client("10.0.0.1".parse().expect("ip")));
    assert!(runtime.disallows_domain("blocked.example"));
    assert!(runtime.disallows_domain("a.blocked.example"));
    assert!(!runtime.disallows_domain("notblocked.example"));

    let open = RuntimeDns::compile(&sample().normalized().expect("settings")).expect("compile");
    assert!(open.permits_client("203.0.113.9".parse().expect("ip")));
    assert!(!open.disallows_domain("anything.example"));
}

#[test]
fn runtime_routes_upstreams_by_longest_suffix_and_private_ptr() {
    let settings = DnsSettings {
        upstreams: vec!["1.1.1.1:53".into()],
        fallback_upstreams: vec!["9.9.9.9:53".into()],
        per_domain_upstreams: vec![
            DomainUpstreams {
                domain: "example.com".into(),
                upstreams: vec!["8.8.8.8:53".into()],
            },
            DomainUpstreams {
                domain: "corp.example.com".into(),
                upstreams: vec!["4.2.2.1:53".into()],
            },
        ],
        private_reverse_servers: vec!["192.168.1.1:53".into()],
        ..sample()
    }
    .normalized()
    .expect("settings");
    let runtime = RuntimeDns::compile(&settings).expect("compile");

    let (primary, fallback) = runtime.upstreams_for("www.example.com", RecordType::A);
    assert_eq!(primary, [Upstream::parse("8.8.8.8:53").expect("u")]);
    assert_eq!(fallback, [Upstream::parse("9.9.9.9:53").expect("f")]);

    let (primary, _) = runtime.upstreams_for("x.corp.example.com", RecordType::A);
    assert_eq!(primary, [Upstream::parse("4.2.2.1:53").expect("u")]);

    let (primary, _) = runtime.upstreams_for("example.com", RecordType::A);
    assert_eq!(primary, [Upstream::parse("8.8.8.8:53").expect("u")]);

    let (primary, _) = runtime.upstreams_for("notexample.com", RecordType::A);
    assert_eq!(primary, [Upstream::parse("1.1.1.1:53").expect("u")]);

    // Private PTR goes to privateReverseServers; a public PTR stays global.
    let (primary, _) = runtime.upstreams_for("5.1.168.192.in-addr.arpa", RecordType::PTR);
    assert_eq!(primary, [Upstream::parse("192.168.1.1:53").expect("u")]);
    let (primary, _) = runtime.upstreams_for("5.113.0.203.in-addr.arpa", RecordType::PTR);
    assert_eq!(primary, [Upstream::parse("1.1.1.1:53").expect("u")]);
    // Non-PTR queries for private reverse names are not redirected.
    let (primary, _) = runtime.upstreams_for("5.1.168.192.in-addr.arpa", RecordType::A);
    assert_eq!(primary, [Upstream::parse("1.1.1.1:53").expect("u")]);
}

#[test]
fn runtime_rebinding_flags_private_answers_except_allowed() {
    let settings = DnsSettings {
        upstreams: vec!["1.1.1.1:53".into()],
        rebinding_protection: RebindingSettings {
            enabled: true,
            allowed_domains: vec!["home.example".into()],
        },
        ..sample()
    }
    .normalized()
    .expect("settings");
    let runtime = RuntimeDns::compile(&settings).expect("compile");

    let private_a = answer_message("evil.example", RData::A(A(Ipv4Addr::new(192, 168, 1, 5))));
    let private_v6 = answer_message(
        "evil.example",
        RData::AAAA(AAAA("fd00::1".parse().expect("v6"))),
    );
    let public_a = answer_message("evil.example", RData::A(A(Ipv4Addr::new(203, 0, 113, 5))));
    let cname_only = answer_message("evil.example", RData::A(A(Ipv4Addr::new(93, 184, 216, 34))));

    assert!(runtime.rebinding_blocks("evil.example", &private_a));
    assert!(runtime.rebinding_blocks("sub.evil.example", &private_v6));
    assert!(!runtime.rebinding_blocks("evil.example", &public_a));
    assert!(!runtime.rebinding_blocks("evil.example", &cname_only));
    assert!(!runtime.rebinding_blocks("home.example", &private_a));
    assert!(!runtime.rebinding_blocks("a.home.example", &private_a));

    let disabled = RuntimeDns::compile(&sample().normalized().expect("settings")).expect("compile");
    assert!(!disabled.rebinding_blocks("evil.example", &private_a));
}

#[test]
fn rate_limiter_burst_and_refill() {
    let settings = DnsSettings {
        upstreams: vec!["1.1.1.1:53".into()],
        rate_limit: RateLimitSettings {
            enabled: true,
            requests_per_second: 2,
            burst: 2,
        },
        ..sample()
    }
    .normalized()
    .expect("settings");
    let runtime = RuntimeDns::compile(&settings).expect("compile");
    let client: IpAddr = "127.0.0.1".parse().expect("ip");
    let other: IpAddr = "127.0.0.2".parse().expect("ip");
    let base = Instant::now();

    assert!(runtime.allows_rate(client, base));
    assert!(runtime.allows_rate(client, base));
    assert!(!runtime.allows_rate(client, base));
    // Other clients have independent buckets.
    assert!(runtime.allows_rate(other, base));
    // Half a second at 2 rps refills one token.
    let later = base + Duration::from_millis(500);
    assert!(runtime.allows_rate(client, later));
    assert!(!runtime.allows_rate(client, later));
    // Long idle clamps to burst, not an unbounded accumulation.
    let much_later = base + Duration::from_secs(100);
    assert!(runtime.allows_rate(client, much_later));
    assert!(runtime.allows_rate(client, much_later));
    assert!(!runtime.allows_rate(client, much_later));
}
