//! AdGuard importer tests for extended mappings, warnings and hostile YAML.

use std::fs;
use std::path::PathBuf;

use crate::blocking::{BlockingMode, BlockingSettings};
use crate::migrate::{import_adguard, tests::fixture};
use crate::state::Store;

use super::super::tests::TempDir;

fn write_yaml(tag: &str, body: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new(tag);
    let path = dir.join("AdGuardHome.yaml");
    fs::write(&path, body).expect("write yaml");
    (dir, path)
}

fn import_full_fixture() -> (Store, crate::migrate::ImportReport) {
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &fixture("AdGuardHome.full.yaml")).expect("import");
    (store, report)
}

#[test]
// One import pass checks counts and client/list/service rows together for consistency.
fn full_fixture_reports_counts_lists_clients_and_services() {
    let (store, report) = import_full_fixture();
    assert_eq!(report.lists_added, 2);
    assert_eq!(report.lists_skipped, 0);
    assert_eq!(report.clients_added, 3);
    assert_eq!(report.clients_skipped, 0);
    assert_eq!(report.client_overrides_added, 2);
    assert_eq!(report.client_services_added, 1);
    assert_eq!(report.services_added, 2);
    assert_eq!(report.services_skipped, 0);
    assert_eq!(report.rules_added, 3);
    assert_eq!(report.rules_skipped, 1);
    assert_eq!(report.rewrites_added, 5);
    assert_eq!(report.rewrites_skipped, 1);
    assert_eq!(report.static_leases_added, 1);
    assert_eq!(report.static_leases_skipped, 1);

    let lists = store.lists().expect("lists");
    assert_eq!(lists.len(), 2);
    assert!(lists.iter().any(|list| list.url.contains("adguard-full")));
    assert!(
        lists
            .iter()
            .any(|list| list.url.contains("adguard-disabled") && !list.enabled)
    );

    let clients = store.clients().expect("clients");
    let laptop = clients
        .iter()
        .find(|client| client.name == "Laptop")
        .expect("laptop");
    assert_eq!(laptop.ip.to_string(), "192.0.2.60");
    assert!(laptop.services_override);
    assert_eq!(laptop.service_ids, vec!["youtube".to_string()]);
    let phone = clients
        .iter()
        .find(|client| client.name == "Phone")
        .expect("phone");
    assert_eq!(phone.ip.to_string(), "192.0.2.61");
    assert!(phone.enabled);
    let disabled = clients
        .iter()
        .find(|client| client.name == "Disabled")
        .expect("disabled");
    assert_eq!(disabled.ip.to_string(), "192.0.2.63");
    assert!(!disabled.enabled);
    assert!(disabled.services_override);
    assert!(disabled.service_ids.is_empty());
    assert!(
        clients
            .iter()
            .all(|client| client.ip.to_string() != "192.0.2.62")
    );
    assert!(
        clients
            .iter()
            .all(|client| client.ip.to_string() != "client-id-phone")
    );

    let blocks = store.service_blocks().expect("service blocks");
    let ids: Vec<&str> = blocks.iter().map(|row| row.service_id.as_str()).collect();
    assert_eq!(ids, vec!["tiktok", "youtube"]);
    assert!(blocks.iter().all(|row| row.schedule.is_none()));
}

#[test]
fn full_fixture_maps_rules_and_rewrites() {
    let (store, _report) = import_full_fixture();
    let rules = store.rules().expect("rules");
    assert_eq!(rules.len(), 3);
    assert!(rules.iter().all(|rule| rule.enabled));
    assert!(
        rules
            .iter()
            .any(|rule| rule.text == "||track.example.test^$important")
    );

    let rewrites = store.rewrites().expect("rewrites");
    assert_eq!(rewrites.len(), 5);
    assert!(
        rewrites
            .iter()
            .any(|r| r.domain == "*.wild.example.test" && r.kind == "A")
    );
    assert!(
        rewrites
            .iter()
            .any(|r| r.domain == "v6.example.test" && r.kind == "AAAA")
    );
    assert!(
        rewrites
            .iter()
            .any(|r| r.domain == "alias.example.test" && r.kind == "CNAME")
    );
}

#[test]
// One import pass checks every mapped settings row against the same report.
fn full_fixture_maps_safe_search_blocking_and_settings_rows() {
    let (store, report) = import_full_fixture();
    assert!(report.safe_search_imported);
    assert!(report.blocking_imported);
    assert!(report.dns_settings_imported);
    assert!(report.dhcp_settings_imported);
    assert!(report.querylog_settings_imported);
    assert!(store.safe_search_enabled().expect("safe search"));

    let blocking = store.blocking_settings().expect("blocking");
    assert_eq!(
        blocking,
        BlockingSettings {
            mode: BlockingMode::Custom,
            ipv4: Some("192.0.2.99".parse().expect("v4")),
            ipv6: Some("2001:db8::99".parse().expect("v6")),
        }
    );

    let dns_text = store.dns_settings().expect("dns").expect("dns row");
    let dns: serde_json::Value = serde_json::from_str(&dns_text).expect("json");
    assert_eq!(dns["upstreams"][0], "udp://9.9.9.10:53");
    assert_eq!(dns["upstreams"][1], "tls://1.1.1.1:853#one.one.one.one");
    assert_eq!(dns["upstreams"][2], "https://dns.example.test/dns-query");
    assert_eq!(dns["upstreams"].as_array().expect("array").len(), 3);
    assert_eq!(dns["fallbackUpstreams"][0], "udp://1.0.0.1:53");
    assert_eq!(dns["loadBalance"], "parallel");
    assert_eq!(dns["cache"]["capacity"], 4096);
    assert_eq!(dns["cache"]["minTtl"], 30);
    assert_eq!(dns["cache"]["maxTtl"], 3600);
    assert_eq!(dns["rebindingProtection"]["enabled"], true);
    assert_eq!(
        dns["rebindingProtection"]["allowedDomains"][0],
        "router.lan"
    );
    assert_eq!(dns["allowedClients"][0], "192.168.1.0/24");
    assert_eq!(dns["allowedClients"][1], "192.0.2.77");
    assert_eq!(dns["disallowedClients"][0], "192.0.2.78");
    assert_eq!(dns["disallowedDomains"][0], "tracker.example.test");
    assert_eq!(dns["rateLimit"]["enabled"], true);
    assert_eq!(dns["rateLimit"]["requestsPerSecond"], 25);
    assert_eq!(dns["rateLimit"]["burst"], 200);

    let dhcp = store.dhcp_settings_row().expect("dhcp");
    assert!(dhcp.enabled);
    assert_eq!(dhcp.range_start, "192.168.1.100");
    assert_eq!(dhcp.range_end, "192.168.1.150");
    assert_eq!(dhcp.subnet_mask, "255.255.255.0");
    assert_eq!(dhcp.gateway, "192.168.1.1");
    assert_eq!(dhcp.lease_time_secs, 3600);
    assert_eq!(dhcp.dns_servers, "1.1.1.1,9.9.9.9");
    let leases = store.dhcp_static_leases().expect("leases");
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].mac, "aa:bb:cc:dd:ee:01");
    assert_eq!(leases[0].hostname.as_deref(), Some("printer"));

    let querylog = store.querylog_settings(14).expect("querylog");
    assert_eq!(querylog.retention_days, 7);
    assert!(querylog.anonymize_clients);
}

#[test]
// Re-import assertions check every merge/idempotency category in one place.
fn full_fixture_reimport_skips_duplicates_and_preserves_rows() {
    let store = Store::open(None).expect("store");
    // Pre-existing rows not present in the YAML must survive the import.
    store
        .insert_list(
            "https://lists.example.test/existing.txt",
            "auto",
            24,
            "ads",
            "block",
        )
        .expect("existing list");
    store
        .insert_client("Existing", "192.0.2.200".parse().expect("ip"), &[])
        .expect("existing client");
    store
        .insert_rule("||existing.example.test^", true)
        .expect("rule");
    store
        .insert_rewrite("existing.example.test", "A", "192.0.2.201")
        .expect("rewrite");
    store
        .add_service_block("discord", None)
        .expect("service block");
    store
        .insert_dhcp_static_lease(
            "aa:bb:cc:dd:ee:99",
            "192.168.1.99".parse().expect("ip"),
            None,
        )
        .expect("lease");

    let first = import_adguard(&store, &fixture("AdGuardHome.full.yaml")).expect("first");
    assert!(first.lists_added > 0);
    let second = import_adguard(&store, &fixture("AdGuardHome.full.yaml")).expect("second");
    assert_eq!(second.lists_added, 0);
    assert_eq!(second.lists_skipped, 2);
    assert_eq!(second.clients_added, 0);
    assert_eq!(second.clients_skipped, 3);
    assert_eq!(second.client_overrides_added, 0);
    assert_eq!(second.client_services_added, 0);
    assert_eq!(second.services_added, 0);
    assert_eq!(second.services_skipped, 2);
    assert_eq!(second.rules_added, 0);
    assert_eq!(second.rules_skipped, 4);
    assert_eq!(second.rewrites_added, 0);
    assert_eq!(second.rewrites_skipped, 6);
    assert_eq!(second.static_leases_added, 0);
    assert_eq!(second.static_leases_skipped, 2);

    assert_eq!(store.lists().expect("lists").len(), 3);
    assert_eq!(store.clients().expect("clients").len(), 4);
    assert_eq!(store.rules().expect("rules").len(), 4);
    assert_eq!(store.rewrites().expect("rewrites").len(), 6);
    let blocks = store.service_blocks().expect("blocks");
    assert_eq!(blocks.len(), 3);
    assert!(blocks.iter().any(|row| row.service_id == "discord"));
    let leases = store.dhcp_static_leases().expect("leases");
    assert_eq!(leases.len(), 2);
    assert!(leases.iter().any(|lease| lease.mac == "aa:bb:cc:dd:ee:99"));
}

#[test]
fn empty_and_minimal_yaml_import_nothing() {
    for (tag, body) in [
        ("empty-adguard", ""),
        (
            "minimal-adguard",
            "filters: []\nclients:\n  persistent: []\n",
        ),
        ("null-adguard", "null\n"),
    ] {
        let (_dir, path) = write_yaml(tag, body);
        let store = Store::open(None).expect("store");
        let report = import_adguard(&store, &path).expect("import");
        assert_eq!(report, crate::migrate::ImportReport::default(), "{tag}");
        assert!(store.lists().expect("lists").is_empty());
        assert!(store.clients().expect("clients").is_empty());
        assert!(store.rules().expect("rules").is_empty());
        assert!(store.rewrites().expect("rewrites").is_empty());
        assert!(store.dns_settings().expect("dns").is_none());
    }
}

#[test]
fn malformed_yaml_and_bad_shape_return_typed_errors() {
    let store = Store::open(None).expect("store");
    for (tag, body) in [
        ("bad-adguard-syntax", "filters:\n  - [unclosed\n"),
        ("bad-adguard-root", "- just\n- a list\n"),
    ] {
        let (_dir, path) = write_yaml(tag, body);
        assert!(matches!(
            import_adguard(&store, &path),
            Err(crate::error::Error::Config(_))
        ));
    }
    let dir = TempDir::new("oversized-adguard");
    let path = dir.join("AdGuardHome.yaml");
    let file = fs::File::create(&path).expect("create");
    file.set_len(16 * 1024 * 1024 + 1).expect("sparse");
    assert!(matches!(
        import_adguard(&store, &path),
        Err(crate::error::Error::Config(_))
    ));
}

#[test]
// One hostile document exercises every field type guard in a single parse.
fn hostile_field_types_warn_without_panicking_or_writing() {
    let (_dir, path) = write_yaml(
        "hostile-adguard",
        r#"
filters: "nope"
clients: 42
filtering:
  rewrites: "nope"
  user_rules: { not: a-list }
  safe_search: 123
  blocking_mode: 456
  blocked_services: 789
dns:
  bind_hosts: nope
  upstream_dns: { a: b }
  fallback_dns: 7
  upstream_mode: []
  cache_size: -5
  cache_ttl_min: huge
  enable_dns_rebinding_protection: "yes"
  allowed_hostnames: 5
  allowed_clients: { a: b }
  disallowed_domains: 3
  ratelimit: "fast"
  edns_client_subnet: 9
dhcp:
  enabled: "yes"
  dhcpv4: []
  static_leases: "no"
  dhcpv6: { range_start: okay }
querylog:
  interval: 5
  anonymize_client_ip: "yes"
users: "not-a-list"
tls: 5
"#,
    );
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &path).expect("import");
    assert!(report.warnings.len() > 5);
    assert_eq!(report.lists_added, 0);
    assert_eq!(report.clients_added, 0);
    assert!(!report.safe_search_imported);
    assert!(!report.blocking_imported);
    assert!(!report.dns_settings_imported);
    assert!(!report.dhcp_settings_imported);
    assert!(!report.querylog_settings_imported);
    assert!(store.lists().expect("lists").is_empty());
    assert!(store.clients().expect("clients").is_empty());
    assert!(store.dns_settings().expect("dns").is_none());
}
