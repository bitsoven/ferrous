//! Shared fixtures for backup unit tests.

use std::collections::HashMap;

use ferrous_api::{BackupDocument, RestoreCounts};
use serde_json::json;

use super::{export, restore};
use crate::blocking::BlockingSettings;
use crate::dhcp::DhcpSettings;
use crate::dns_settings::{DnsSettings, LoadBalance};
use crate::error::{Error, Result};
use crate::querylog_settings::QueryLogSettings;
use crate::state::ServiceBlockRow;
use crate::state::Store;
use crate::wg_settings::{self, WireguardSettings};

const WEBHOOK_SECRET: &str = "https://hooks.example/ferrous-secret-webhook";
const ADMIN_PASSWORD: &str = "admin-password-secret";

fn populated_store() -> Store {
    let store = Store::open(None).expect("store");
    let ads = store
        .insert_list("https://lists.example/ads.txt", "hosts", 12, "ads", "block")
        .expect("list");
    let tracking = store
        .insert_list(
            "https://lists.example/track.txt",
            "auto",
            24,
            "tracking",
            "track",
        )
        .expect("list");
    let kid = store
        .insert_client(
            "Kid tablet",
            "192.168.1.20".parse().expect("ip"),
            &[ads.id, tracking.id],
        )
        .expect("client");
    store.insert_quota(kid.id, "gaming", 45, 31).expect("quota");
    store
        .insert_quota(kid.id, "social", 30, 127)
        .expect("quota");
    store
        .set_client_services(kid.id, true, &["youtube".to_string(), "tiktok".to_string()])
        .expect("services");
    store
        .pause_client_until(kid.id, 9_999_999_999)
        .expect("pause");
    store
        .insert_client("Laptop", "192.168.1.10".parse().expect("ip"), &[])
        .expect("client");
    store
        .set_household_paused_until(9_999_999_999)
        .expect("pause");

    store
        .replace_service_blocks(&[
            ServiceBlockRow {
                service_id: "youtube".into(),
                schedule: None,
            },
            ServiceBlockRow {
                service_id: "discord".into(),
                schedule: Some(ferrous_api::ServiceSchedule {
                    days_mask: 31,
                    start_minute: 60,
                    end_minute: 120,
                }),
            },
        ])
        .expect("services");
    store.insert_rule("||ads.example^", true).expect("rule");
    store.insert_rule("@@||ok.example^", false).expect("rule");
    store
        .set_blocking_settings(
            &BlockingSettings::from_parts("custom", Some("192.0.2.7"), Some("2001:db8::7"))
                .expect("blocking"),
        )
        .expect("blocking");
    store
        .insert_rewrite("nas.home.lan", "A", "192.168.1.10")
        .expect("rewrite");
    store
        .insert_rewrite("*.home.lan", "CNAME", "gateway.home.lan")
        .expect("rewrite");
    store.set_safe_search_enabled(true).expect("safety");

    let dns = DnsSettings {
        upstreams: vec!["1.1.1.1:53".into()],
        load_balance: LoadBalance::Parallel,
        fallback_upstreams: vec!["udp://9.9.9.9:53".into()],
        per_domain_upstreams: vec![crate::dns_settings::DomainUpstreams {
            domain: "Corp.Example.".into(),
            upstreams: vec!["8.8.8.8:53".into()],
        }],
        private_reverse_servers: vec!["192.168.1.1:53".into()],
        cache: crate::dns_settings::CacheSettings {
            enabled: true,
            capacity: 64,
            min_ttl: 30,
            max_ttl: 300,
        },
        enable_ipv6: false,
        allowed_clients: vec!["192.168.1.0/24".into()],
        disallowed_clients: vec!["10.0.0.1/8".into()],
        disallowed_domains: vec!["Bad.Example.".into()],
        rate_limit: crate::dns_settings::RateLimitSettings {
            enabled: true,
            requests_per_second: 5,
            burst: 10,
        },
        rebinding_protection: crate::dns_settings::RebindingSettings {
            enabled: true,
            allowed_domains: vec!["Trusted.Example.".into()],
        },
    }
    .normalized()
    .expect("dns");
    store
        .set_dns_settings(&dns.to_db_json().expect("dns json"))
        .expect("dns save");

    let dhcp = DhcpSettings::from_input(&ferrous_api::DhcpSettingsInput {
        enabled: false,
        listen: "0.0.0.0:6767".into(),
        range_start: "192.168.1.100".into(),
        range_end: "192.168.1.200".into(),
        subnet_mask: "255.255.255.0".into(),
        gateway: "192.168.1.1".into(),
        lease_time_secs: 3600,
        dns_servers: vec!["192.168.1.2".into(), "1.1.1.1".into()],
    })
    .expect("dhcp");
    store
        .save_dhcp_settings_row(&dhcp.to_row())
        .expect("dhcp save");
    store
        .insert_dhcp_static_lease(
            "aa:bb:cc:dd:ee:01",
            "192.168.1.20".parse().expect("ip"),
            Some("printer"),
        )
        .expect("static lease");
    store
        .set_querylog_settings(&QueryLogSettings {
            retention_days: 30,
            anonymize_clients: true,
        })
        .expect("query log");
    store
        .set_device_meta("mac:aa:bb:cc:dd:ee:01", Some("Printer"), Some("printer"))
        .expect("device");
    store
        .set_device_meta("ip:192.168.1.50", Some("Mystery"), None)
        .expect("device");

    let hash = crate::hash_password(ADMIN_PASSWORD).expect("hash");
    let user = store.create_user("admin", &hash).expect("user");
    store
        .create_session(user.id, "session-hash-secret", 9_999_999_999)
        .expect("session");
    store
        .insert_wireguard_peer(
            "phone",
            "10.64.0.2".parse().expect("ip"),
            "wg-public-key-secret",
            Some(25),
        )
        .expect("peer");
    wg_settings::save(
        &store,
        &WireguardSettings {
            enabled: true,
            listen: Some("0.0.0.0:51820".parse().expect("addr")),
            dns_ip: Some("10.64.0.1".parse().expect("ip")),
            private_key: Some([7u8; 32]),
        },
    )
    .expect("wg settings");
    store
}

fn source_doc() -> BackupDocument {
    export(
        &populated_store(),
        vec!["adult".into(), "gambling".into()],
        7,
    )
    .expect("export")
}

fn add_target_secrets(store: &Store) -> (String, String, String) {
    let hash = crate::hash_password("target-password").expect("hash");
    let user = store.create_user("target-admin", &hash).expect("user");
    let session = "target-session-hash".to_string();
    store
        .create_session(user.id, &session, 9_999_999_999)
        .expect("session");
    let public_key = "target-wg-public".to_string();
    store
        .insert_wireguard_peer(
            "target-peer",
            "10.64.0.3".parse().expect("ip"),
            &public_key,
            None,
        )
        .expect("peer");
    wg_settings::save(
        store,
        &WireguardSettings {
            enabled: true,
            listen: Some("0.0.0.0:51821".parse().expect("addr")),
            dns_ip: Some("10.64.0.1".parse().expect("ip")),
            private_key: Some([9u8; 32]),
        },
    )
    .expect("wg settings");
    (hash, session, public_key)
}

mod cases;
