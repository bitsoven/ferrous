//! Additional AdGuard importer tests for legacy aliases and partial failures.

use std::fs;

use crate::blocking::BlockingMode;
use crate::migrate::import_adguard;
use crate::migrate::tests::fixture;
use crate::state::Store;

use super::super::tests::TempDir;

fn write_yaml(tag: &str, body: &str) -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new(tag);
    let path = dir.join("AdGuardHome.yaml");
    fs::write(&path, body).expect("write yaml");
    (dir, path)
}

#[test]
// One legacy-shaped config verifies the aliases and every mapped store in one import.
fn legacy_aliases_blocking_mode_and_client_service_array() {
    let (_dir, path) = write_yaml(
        "adguard-legacy-shapes",
        r#"
dhcp:
  enabled: true
  ipv4_conf:
    gateway_ip: 192.168.5.1
    subnet_mask: 255.255.255.0
    range_start: 192.168.5.10
    range_end: 192.168.5.20
    lease_duration: 7200
  dns_servers:
    - 192.168.5.2
filtering:
  blocking_mode: nxdomain
  safesearch_enabled: true
clients:
  persistent:
    - name: TV
      ids:
        - 192.0.2.80
      blocked_services:
        - youtube
        - id: tiktok
"#,
    );
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &path).expect("import");
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(report.dhcp_settings_imported);
    assert!(report.blocking_imported);
    assert!(report.safe_search_imported);
    assert_eq!(report.services_added, 0);
    assert_eq!(report.client_overrides_added, 1);
    assert_eq!(report.client_services_added, 2);

    let dhcp = store.dhcp_settings_row().expect("dhcp");
    assert!(dhcp.enabled);
    assert_eq!(dhcp.range_start, "192.168.5.10");
    assert_eq!(dhcp.range_end, "192.168.5.20");
    assert_eq!(dhcp.gateway, "192.168.5.1");
    assert_eq!(dhcp.lease_time_secs, 7200);
    assert_eq!(dhcp.dns_servers, "192.168.5.2");

    assert_eq!(
        store.blocking_settings().expect("blocking").mode,
        BlockingMode::NxDomain
    );
    assert!(store.safe_search_enabled().expect("safe search"));
    let tv = store
        .clients()
        .expect("clients")
        .into_iter()
        .find(|client| client.name == "TV")
        .expect("tv");
    assert!(tv.services_override);
    assert_eq!(
        tv.service_ids,
        vec!["tiktok".to_string(), "youtube".to_string()]
    );
    assert!(store.service_blocks().expect("blocks").is_empty());
}

#[test]
// Partial failures are asserted together to prove each section fails independently.
fn invalid_dhcp_and_blocking_are_skipped_but_leases_and_dns_still_import() {
    let (_dir, path) = write_yaml(
        "adguard-partial-failures",
        r#"
dns:
  upstream_dns:
    - 9.9.9.10
  upstream_mode: load_balance
  cache_ttl_min: 100
  cache_ttl_max: 50
filtering:
  blocking_mode: drop
dhcp:
  enabled: true
  dhcpv4:
    subnet_mask: 255.255.255.0
    range_start: 192.168.6.10
    range_end: 192.168.6.20
  static_leases:
    - mac: "aa:bb:cc:dd:ee:10"
      ip: 192.168.6.30
      hostname: nas
"#,
    );
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &path).expect("import");
    assert!(!report.blocking_imported);
    assert!(!report.dhcp_settings_imported);
    assert!(report.dns_settings_imported);
    assert_eq!(report.static_leases_added, 1);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("blocking_mode") && w.contains("unknown"))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("dhcp") && w.contains("gateway"))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("upstream_mode") && w.contains("sequential"))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("cache_ttl_min") && w.contains("exceeds"))
    );

    assert_eq!(
        store.blocking_settings().expect("blocking").mode,
        BlockingMode::Default
    );
    assert!(!store.dhcp_settings_row().expect("dhcp").enabled);
    assert_eq!(store.dhcp_static_leases().expect("leases").len(), 1);
    let dns_text = store.dns_settings().expect("dns").expect("row");
    let dns: serde_json::Value = serde_json::from_str(&dns_text).expect("json");
    assert_eq!(dns["loadBalance"], "sequential");
    assert_eq!(dns["cache"]["minTtl"], 0);
    assert_eq!(dns["cache"]["maxTtl"], 0);
}

#[test]
fn minimal_client_shapes_and_querylog_invalid_values_are_handled() {
    let (_dir, path) = write_yaml(
        "adguard-minimal-shapes",
        r#"
querylog:
  interval: banana
clients:
  persistent:
    - ids:
        - "192.0.2.90"
        - "192.0.2.90"
    - name: NoIds
      ids: []
"#,
    );
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &path).expect("import");
    assert_eq!(report.clients_added, 1);
    assert!(!report.querylog_settings_imported);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("querylog") && w.contains("interval"))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("NoIds") && w.contains("no IP identifier"))
    );
    assert!(
        report
            .warnings
            .iter()
            .all(|w| !w.contains("banana") || w.contains("querylog"))
    );
    assert_eq!(store.clients().expect("clients").len(), 1);
}

fn adguard_warning<'a>(warnings: &'a [String], needle: &str) -> &'a str {
    warnings
        .iter()
        .find(|warning| warning.contains(needle))
        .map(String::as_str)
        .unwrap_or_else(|| panic!("missing warning containing `{needle}`: {warnings:?}"))
}

#[test]
// All warning categories are checked against one report, including redaction.
fn full_fixture_warnings_cover_unsupported_constructs_without_secrets() {
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &fixture("AdGuardHome.full.yaml")).expect("import");
    let w = &report.warnings;
    assert!(adguard_warning(w, "bind_hosts").contains("not imported"));
    assert!(adguard_warning(w, "port").contains("not imported"));
    assert!(adguard_warning(w, "upstream_dns").contains("quic://"));
    assert!(adguard_warning(w, "upstream_dns").contains("per-domain"));
    assert!(adguard_warning(w, "fallback_dns").contains("quic://"));
    assert!(adguard_warning(w, "allowed_hostnames").contains("not a domain"));
    assert!(adguard_warning(w, "allowed_clients").contains("bogus-client"));
    assert!(adguard_warning(w, "disallowed_domains").contains("bad domain"));
    assert!(adguard_warning(w, "ratelimit_subnet_len_ipv4").contains("not imported"));
    assert!(adguard_warning(w, "enable_dnssec").contains("not supported"));
    assert!(adguard_warning(w, "cache_optimistic").contains("not supported"));
    assert!(adguard_warning(w, "bootstrap_dns").contains("not imported"));
    assert!(adguard_warning(w, "edns_client_subnet").contains("not imported"));
    assert!(adguard_warning(w, "rewrites").contains("bad..example.test"));
    assert!(adguard_warning(w, "user_rules").contains("removeparam"));
    assert!(adguard_warning(w, "per-engine").contains("safe_search"));
    assert!(
        w.iter()
            .any(|x| x.contains("AdGuard Home blocked_services") && x.contains("schedules"))
    );
    assert!(
        w.iter()
            .any(|x| x.contains("AdGuard Home blocked_services") && x.contains("not-a-service"))
    );
    assert!(adguard_warning(w, "non-IP").contains("aa:bb:cc:dd:ee:ff"));
    assert!(adguard_warning(w, "non-IP").contains("client-id-phone"));
    assert!(adguard_warning(w, "only one IP per client").contains("192.0.2.62"));
    assert!(adguard_warning(w, "tags").contains("Phone"));
    assert!(adguard_warning(w, "per-client upstreams").contains("Phone"));
    assert!(adguard_warning(w, "parental/safebrowsing").contains("Phone"));
    assert!(adguard_warning(w, "per-client safe_search").contains("Phone"));
    assert!(adguard_warning(w, "use_global_settings=false").contains("Phone"));
    assert!(adguard_warning(w, "filtering_enabled=false").contains("Disabled"));
    assert!(adguard_warning(w, "not-a-client-service").contains("unknown"));
    assert!(w.iter().any(|x| x.contains("client blocked_services")
        && x.contains("not imported; services enabled always-on")));
    assert!(adguard_warning(w, "interface_name").contains("not imported"));
    assert!(adguard_warning(w, "local_domain_name").contains("not imported"));
    assert!(adguard_warning(w, "IPv6 DHCP").contains("not imported"));
    assert!(adguard_warning(w, "static_leases").contains("zz:zz"));
    assert!(adguard_warning(w, "querylog").contains("dir_path"));
    assert!(adguard_warning(w, "users").contains("not imported"));
    assert!(adguard_warning(w, "tls").contains("not imported"));
    assert!(adguard_warning(w, "whitelist_filters").contains("not imported"));
    let all = w.join("\n");
    assert!(!all.contains("fakehash"));
    assert!(!all.contains("SECRET"));
}
