use std::net::{IpAddr, Ipv4Addr};

use hickory_server::proto::rr::RecordType;

use super::*;

#[test]
fn safe_search_maps_supported_services() {
    let cases = [
        ("google.com", "forcesafesearch.google.com"),
        ("www.google.com", "forcesafesearch.google.com"),
        ("google.de", "forcesafesearch.google.com"),
        ("www.google.co.uk", "forcesafesearch.google.com"),
        ("bing.com", "strict.bing.com"),
        ("www.bing.com", "strict.bing.com"),
        ("duckduckgo.com", "safe.duckduckgo.com"),
        ("www.duckduckgo.com", "safe.duckduckgo.com"),
        ("yandex.ru", "family.yandex.com.tr"),
        ("www.yandex.com", "family.yandex.com.tr"),
        ("yandex.com.tr", "family.yandex.com.tr"),
        ("youtube.com", "restrict.youtube.com"),
        ("www.youtube.com", "restrict.youtube.com"),
        ("m.youtube.com", "restrict.youtube.com"),
        ("youtubei.googleapis.com", "restrict.youtube.com"),
        ("ecosia.org", "safe.ecosia.org"),
        ("www.ecosia.org", "safe.ecosia.org"),
        ("pixabay.com", "safe.pixabay.com"),
        ("www.pixabay.com", "safe.pixabay.com"),
    ];
    for (name, expected) in cases {
        assert_eq!(
            safe_search_target(name),
            Some(expected),
            "unexpected mapping for {name}"
        );
    }
    for name in [
        "example.com",
        "google",
        "notgoogle.com",
        "google.com.evil.example",
        "google.a.b.c",
        "yandex",
        "bing.com.evil.example",
        "www.google.com.",
    ] {
        assert_eq!(safe_search_target(name), None, "{name} must not match");
    }
}

#[test]
fn runtime_applies_rewrite_precedence_and_safe_search_gate() {
    let runtime = Runtime::default();
    {
        let mut snapshot = runtime.write();
        snapshot.safe_search = true;
        snapshot.rewrites.push(Rewrite {
            domain: "www.google.com".into(),
            kind: RewriteKind::A,
            answer: "10.0.0.9".into(),
        });
        snapshot.rewrites.push(Rewrite {
            domain: "v4only.lan".into(),
            kind: RewriteKind::A,
            answer: "10.0.0.1".into(),
        });
    }

    // Explicit user rewrite wins over Safe Search.
    let decision = runtime
        .decide("www.google.com", RecordType::A)
        .expect("rewrite decision");
    assert_eq!(decision.reason, REWRITE_REASON);
    match decision.plan {
        Plan::Address { ip } => assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
        Plan::Alias { .. } => panic!("expected address plan"),
    }

    // Safe Search catches a supported name with no rewrite.
    let decision = runtime
        .decide("www.bing.com", RecordType::A)
        .expect("safe search decision");
    assert_eq!(decision.reason, SAFESEARCH_REASON);
    match decision.plan {
        Plan::Alias { target } => assert_eq!(target, "strict.bing.com"),
        Plan::Address { .. } => panic!("expected alias plan"),
    }

    // A rewrite domain with only an A record does not trigger Safe Search for
    // AAAA (it falls through to normal filtering/forwarding).
    assert!(runtime.decide("v4only.lan", RecordType::AAAA).is_none());

    // Non-address query types bypass Safe Search.
    assert!(runtime.decide("www.bing.com", RecordType::TXT).is_none());

    // Disabling Safe Search leaves normal names alone.
    runtime.write().safe_search = false;
    assert!(runtime.decide("www.bing.com", RecordType::A).is_none());
}
