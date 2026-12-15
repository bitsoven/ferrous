use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::net::{IpNet, is_private_ip, reverse_lookup_name};
use super::*;
use crate::config::Config;
use crate::endpoint::Upstream;

fn sample() -> DnsSettings {
    DnsSettings {
        upstreams: vec!["1.1.1.1:53".into()],
        ..DnsSettings::default()
    }
}

#[test]
fn normalization_canonicalizes_strings() {
    let settings = DnsSettings {
        upstreams: vec!["1.1.1.1:53".into(), "tls://1.1.1.1:853#DNS.Example.".into()],
        load_balance: LoadBalance::Parallel,
        fallback_upstreams: vec!["udp://9.9.9.9:53".into()],
        per_domain_upstreams: vec![DomainUpstreams {
            domain: "Corp.Example.".into(),
            upstreams: vec!["8.8.8.8:53".into()],
        }],
        private_reverse_servers: vec!["192.168.1.1:53".into()],
        cache: CacheSettings {
            enabled: true,
            capacity: 10,
            min_ttl: 30,
            max_ttl: 300,
        },
        enable_ipv6: false,
        allowed_clients: vec!["192.168.1.9/24".into(), "::1".into()],
        disallowed_clients: vec!["10.0.0.1/8".into()],
        disallowed_domains: vec!["Bad.Example.".into(), "bad.example".into()],
        rate_limit: RateLimitSettings {
            enabled: true,
            requests_per_second: 5,
            burst: 10,
        },
        rebinding_protection: RebindingSettings {
            enabled: true,
            allowed_domains: vec!["Trusted.Example.".into()],
        },
    }
    .normalized()
    .expect("valid");

    assert_eq!(
        settings.upstreams,
        ["udp://1.1.1.1:53", "tls://1.1.1.1:853#dns.example"]
    );
    assert_eq!(settings.fallback_upstreams, ["udp://9.9.9.9:53"]);
    assert_eq!(settings.per_domain_upstreams[0].domain, "corp.example");
    assert_eq!(
        settings.per_domain_upstreams[0].upstreams,
        ["udp://8.8.8.8:53"]
    );
    assert_eq!(settings.private_reverse_servers, ["udp://192.168.1.1:53"]);
    assert_eq!(settings.allowed_clients, ["192.168.1.0/24", "::1"]);
    assert_eq!(settings.disallowed_clients, ["10.0.0.0/8"]);
    assert_eq!(settings.disallowed_domains, ["bad.example"]);
    assert_eq!(
        settings.rebinding_protection.allowed_domains,
        ["trusted.example"]
    );
}

#[test]
fn rejects_invalid_settings() {
    let cases: Vec<(&str, DnsSettings)> = vec![
        (
            "empty upstreams",
            DnsSettings {
                upstreams: vec![],
                ..sample()
            },
        ),
        (
            "bad upstream",
            DnsSettings {
                upstreams: vec!["not-an-addr".into()],
                ..sample()
            },
        ),
        (
            "bad fallback",
            DnsSettings {
                fallback_upstreams: vec!["tls://1.1.1.1:853".into()],
                ..sample()
            },
        ),
        (
            "bad reverse",
            DnsSettings {
                private_reverse_servers: vec!["http://x".into()],
                ..sample()
            },
        ),
        (
            "per-domain wildcard",
            DnsSettings {
                per_domain_upstreams: vec![DomainUpstreams {
                    domain: "*.example.com".into(),
                    upstreams: vec!["1.1.1.1:53".into()],
                }],
                ..sample()
            },
        ),
        (
            "per-domain empty upstreams",
            DnsSettings {
                per_domain_upstreams: vec![DomainUpstreams {
                    domain: "example.com".into(),
                    upstreams: vec![],
                }],
                ..sample()
            },
        ),
        (
            "per-domain duplicate",
            DnsSettings {
                per_domain_upstreams: vec![
                    DomainUpstreams {
                        domain: "example.com".into(),
                        upstreams: vec!["1.1.1.1:53".into()],
                    },
                    DomainUpstreams {
                        domain: "EXAMPLE.com".into(),
                        upstreams: vec!["9.9.9.9:53".into()],
                    },
                ],
                ..sample()
            },
        ),
        (
            "bad client cidr",
            DnsSettings {
                allowed_clients: vec!["192.168.1.0/33".into()],
                ..sample()
            },
        ),
        (
            "bad disallowed domain",
            DnsSettings {
                disallowed_domains: vec!["https://example.com".into()],
                ..sample()
            },
        ),
        (
            "bad rebinding domain",
            DnsSettings {
                rebinding_protection: RebindingSettings {
                    enabled: true,
                    allowed_domains: vec!["bad domain".into()],
                },
                ..sample()
            },
        ),
        (
            "min ttl over max",
            DnsSettings {
                cache: CacheSettings {
                    min_ttl: 100,
                    max_ttl: 50,
                    ..CacheSettings::default()
                },
                ..sample()
            },
        ),
        (
            "ttl too large",
            DnsSettings {
                cache: CacheSettings {
                    max_ttl: MAX_TTL_SECS + 1,
                    ..CacheSettings::default()
                },
                ..sample()
            },
        ),
        (
            "capacity too large",
            DnsSettings {
                cache: CacheSettings {
                    capacity: MAX_CACHE_CAPACITY + 1,
                    ..CacheSettings::default()
                },
                ..sample()
            },
        ),
        (
            "zero rps",
            DnsSettings {
                rate_limit: RateLimitSettings {
                    enabled: true,
                    requests_per_second: 0,
                    burst: 1,
                },
                ..sample()
            },
        ),
        (
            "zero burst",
            DnsSettings {
                rate_limit: RateLimitSettings {
                    enabled: false,
                    requests_per_second: 1,
                    burst: 0,
                },
                ..sample()
            },
        ),
    ];
    for (label, settings) in cases {
        assert!(settings.normalized().is_err(), "{label} should be rejected");
    }
}

#[test]
fn seeding_preserves_config_behavior() {
    let config = Config {
        upstream: vec![
            Upstream::parse("1.1.1.1:53").expect("udp"),
            Upstream::parse("https://dns.example/dns-query").expect("doh"),
        ],
        cache_capacity: 0,
        ..Config::default()
    };
    let seeded = DnsSettings::seeded(&config).expect("seed");
    assert_eq!(
        seeded.upstreams,
        ["udp://1.1.1.1:53", "https://dns.example/dns-query"]
    );
    assert!(!seeded.cache.enabled);
    assert_eq!(seeded.cache.capacity, 0);
    assert!(seeded.enable_ipv6);
    assert_eq!(seeded.load_balance, LoadBalance::Sequential);

    let config = Config {
        upstream: vec![Upstream::parse("9.9.9.9:53").expect("udp")],
        ..Config::default()
    };
    let seeded = DnsSettings::seeded(&config).expect("seed");
    assert!(seeded.cache.enabled);
    assert_eq!(seeded.cache.capacity, crate::config::DEFAULT_CACHE_CAPACITY);
}

#[test]
fn ip_net_parsing_and_matching() {
    let net = IpNet::parse("192.168.1.77/24").expect("cidr");
    assert_eq!(net.normalized(), "192.168.1.0/24");
    assert!(net.contains("192.168.1.200".parse().expect("ip")));
    assert!(!net.contains("192.168.2.1".parse().expect("ip")));
    assert!(!net.contains("::1".parse().expect("ip")));

    let single = IpNet::parse("10.0.0.5").expect("ip");
    assert_eq!(single.normalized(), "10.0.0.5");
    assert!(single.contains("10.0.0.5".parse().expect("ip")));
    assert!(!single.contains("10.0.0.6".parse().expect("ip")));

    let v6 = IpNet::parse("fd00::1/8").expect("v6 cidr");
    assert_eq!(v6.normalized(), "fd00::/8");
    assert!(v6.contains("fd12::1".parse().expect("ip")));

    let mapped = IpNet::parse("192.168.1.0/24").expect("cidr");
    assert!(mapped.contains("::ffff:192.168.1.4".parse().expect("mapped")));

    for bad in [
        "",
        "1.2.3.4/33",
        "::1/129",
        "x/24",
        "1.2.3.4/-1",
        "1.2.3.4/24/1",
    ] {
        assert!(IpNet::parse(bad).is_none(), "should reject {bad:?}");
    }
}

#[test]
fn private_ip_classification() {
    let private = [
        "0.0.0.0",
        "10.1.2.3",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "192.0.0.1",
        "198.18.0.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "ff02::1",
        "::ffff:10.0.0.1",
    ];
    for ip in private {
        assert!(
            is_private_ip(ip.parse().expect("ip")),
            "{ip} should be private/reserved"
        );
    }
    let public = [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.216.34",
        "172.32.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.5",
        "2606:4700:4700::1111",
        "2001:db8::1",
    ];
    for ip in public {
        assert!(
            !is_private_ip(ip.parse().expect("ip")),
            "{ip} should be public"
        );
    }
}

#[test]
fn reverse_lookup_names_parse() {
    assert_eq!(
        reverse_lookup_name("5.1.168.192.in-addr.arpa."),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)))
    );
    assert_eq!(
        reverse_lookup_name(
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        ),
        Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("v6")))
    );
    assert_eq!(reverse_lookup_name("example.com"), None);
    assert_eq!(reverse_lookup_name("999.1.168.192.in-addr.arpa"), None);
    assert_eq!(reverse_lookup_name("1.168.192.in-addr.arpa"), None);
    assert_eq!(reverse_lookup_name("zz.1.168.192.in-addr.arpa"), None);
    assert_eq!(reverse_lookup_name("1.0.0.0.ip6.arpa"), None);
}
