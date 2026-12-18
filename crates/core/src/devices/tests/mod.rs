//! Unit tests for device discovery: parsers, OUI, heuristics, merge and store.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ferrous_api::DeviceView;

use super::*;
use crate::state::{DeviceMeta, DhcpLeaseRow, Store};

mod merge_tests;

fn find<'a>(views: &'a [DeviceView], key: &str) -> &'a DeviceView {
    views
        .iter()
        .find(|view| view.key == key)
        .unwrap_or_else(|| panic!("device {key} missing"))
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("valid ip")
}

fn temp_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "ferrous-devices-{tag}-{}-{nanos}",
        std::process::id()
    ))
}

fn empty_observations() -> Observations {
    Observations::default()
}

struct FakeResolver {
    calls: Mutex<Vec<IpAddr>>,
    answer: Option<String>,
}

#[async_trait::async_trait]
impl HostnameResolver for FakeResolver {
    async fn lookup_hostname(&self, ip: IpAddr) -> Option<String> {
        self.calls.lock().expect("calls").push(ip);
        self.answer.clone()
    }
}

#[tokio::test]
async fn resolves_private_hostnames_and_caches_lookups() {
    let store = Arc::new(Store::open(None).expect("store"));
    let lease_path = temp_path("ptr-leases");
    std::fs::write(&lease_path, "0 * 192.168.1.20 * *\n").expect("write lease");
    let resolver = Arc::new(FakeResolver {
        calls: Mutex::new(Vec::new()),
        answer: Some("kids-iphone.lan".into()),
    });
    let devices = Devices::with_resolver(
        Arc::clone(&store),
        vec![lease_path.clone()],
        None,
        Some(resolver.clone()),
    );
    devices.refresh().expect("refresh");
    devices.resolve_hostnames().await;
    let views = devices.list().await.expect("list");
    let device = find(&views, "ip:192.168.1.20");
    assert_eq!(device.hostname.as_deref(), Some("kids-iphone.lan"));
    assert!(
        resolver
            .calls
            .lock()
            .expect("calls")
            .contains(&ip("192.168.1.20"))
    );
    let calls = resolver.calls.lock().expect("calls").len();
    devices.resolve_hostnames().await;
    assert_eq!(
        resolver.calls.lock().expect("calls").len(),
        calls,
        "fresh PTR cache entries must not be re-queried"
    );

    let names = devices.names_by_ip().expect("names");
    assert_eq!(
        names.get(&ip("192.168.1.20")).map(String::as_str),
        Some("kids-iphone.lan")
    );
    let _ = std::fs::remove_file(&lease_path);
}

#[test]
fn normalizes_macs_and_keys() {
    assert_eq!(
        types::normalize_mac("AA-BB-CC-DD-EE-FF").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        types::normalize_mac("aabbccddeeff").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(types::normalize_mac("aa:bb:cc"), None);
    assert_eq!(types::normalize_mac("zz:bb:cc:dd:ee:ff"), None);
    assert_eq!(types::mac_key("aa:bb:cc:dd:ee:ff"), "mac:aa:bb:cc:dd:ee:ff");
    assert_eq!(types::ip_key(ip("10.0.0.2")), "ip:10.0.0.2");
}

#[test]
fn oui_lookup_known_and_unknown_prefixes() {
    assert_eq!(oui::lookup("00:1b:63:84:45:e6"), Some("Apple, Inc."));
    assert_eq!(
        oui::lookup("b8:27:eb:01:02:03"),
        Some("Raspberry Pi Foundation")
    );
    assert_eq!(oui::lookup("e4:c7:67:00:00:01"), Some("Intel Corporate"));
    assert_eq!(
        oui::lookup("64:1b:2f:00:00:01"),
        Some("Samsung Electronics Co.,Ltd")
    );
    assert_eq!(oui::lookup("24:6f:28:00:00:01"), Some("Espressif Inc."));
    assert_eq!(oui::lookup("02:00:00:00:00:01"), None);
    assert_eq!(oui::lookup("not-a-mac"), None);
}

#[test]
fn classifies_device_type_keywords() {
    let cases = [
        (Some("Kids-iPhone"), None, None, "phone"),
        (Some("living-room-tv"), None, None, "tv"),
        (Some("iPad"), None, None, "tablet"),
        (Some("work-macbook"), None, None, "laptop"),
        (Some("office-imac"), None, None, "desktop"),
        (None, Some("Nintendo Co.,Ltd"), None, "console"),
        (None, Some("Sonos, Inc."), None, "speaker"),
        (None, Some("Espressif Inc."), None, "iot"),
        (Some("hp-printer"), None, None, "printer"),
        (Some("fritzbox-7590"), None, None, "router"),
        (Some("home-nas"), None, None, "server"),
        (None, None, Some("Pixel 8"), "phone"),
        (Some("mystery-box"), None, None, "other"),
    ];
    for (hostname, vendor, peer, expected) in cases {
        assert_eq!(
            types::classify(hostname, vendor, peer),
            expected,
            "{hostname:?} {vendor:?} {peer:?}"
        );
    }
}

#[test]
fn parses_dnsmasq_leases_tolerantly() {
    let content = "\
1700003600 aa:bb:cc:dd:ee:ff 192.168.1.10 phone *
0 11:22:33:44:55:66 192.168.1.11 * *
garbage line
1700003600 * 192.168.1.12 unknown *
1700003600 11:22:33:44:55:66 not-an-ip host *
";
    let leases = leases::parse_dnsmasq(content);
    assert_eq!(leases.len(), 3);
    assert_eq!(leases[0].ip, ip("192.168.1.10"));
    assert_eq!(leases[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(leases[0].hostname.as_deref(), Some("phone"));
    assert_eq!(leases[0].expires_unix, Some(1_700_003_600));
    assert_eq!(leases[1].hostname, None);
    assert_eq!(leases[1].expires_unix, None);
    assert_eq!(leases[2].mac, None);
    assert_eq!(leases[2].hostname.as_deref(), Some("unknown"));
    assert!(leases::parse_dnsmasq("").is_empty());
}

const ISC_FIXTURE: &str = "\
# The format of this file is documented in the dhcpd.leases(5) manual page.
lease 192.168.1.30 {
  starts 2 2024/01/02 03:04:05;
  ends 3 2024/01/03 10:00:00;
  binding state active;
  hardware ethernet AA:BB:CC:DD:EE:01;
  client-hostname \"kid-laptop\";
}
lease 192.168.1.31 {
  ends never;
  binding state free;
  hardware ethernet aa:bb:cc:dd:ee:02;
}
lease 192.168.1.32 {
  ends 3 2024/01/03 10:00:00;
  binding state active;
  client-hostname \"no-mac\";
}
";

#[test]
fn parses_isc_leases_tolerantly() {
    let leases = leases::parse_file(ISC_FIXTURE, 1_700_000_000);
    assert_eq!(leases.len(), 2, "free lease is skipped");
    assert_eq!(leases[0].ip, ip("192.168.1.30"));
    assert_eq!(leases[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:01"));
    assert_eq!(leases[0].hostname.as_deref(), Some("kid-laptop"));
    // 2024-01-03 10:00:00 UTC
    assert_eq!(leases[0].expires_unix, Some(1_704_276_000));
    assert_eq!(leases[1].ip, ip("192.168.1.32"));
    assert_eq!(leases[1].mac, None);
    assert!(leases::parse_isc("").is_empty());
    assert!(leases::parse_isc("lease broken {\n ends nope;\n}\n").is_empty());
}

const KEA_FIXTURE: &str = "\
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.168.1.40,aa:bb:cc:dd:ee:03,,3600,1700003600,1,1,1,\"living-room-tv\",0,,0
192.168.1.41,aa:bb:cc:dd:ee:04,,3600,1700003600,1,1,1,\"declined\",1,,0
192.168.1.42,aa:bb:cc:dd:ee:05,,3600,1700003600,1,1,1,\"expired\",2,,0
broken,row
192.168.1.43,aa:bb:cc:dd:ee:06,,3600,not-a-time,1,1,1,\"bad-expiry\",0,,0
";

#[test]
fn parses_kea_csv_leases_tolerantly() {
    let leases = leases::parse_file(KEA_FIXTURE, 1_700_000_000);
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].ip, ip("192.168.1.40"));
    assert_eq!(leases[0].mac.as_deref(), Some("aa:bb:cc:dd:ee:03"));
    assert_eq!(leases[0].hostname.as_deref(), Some("living-room-tv"));
    assert_eq!(leases[0].expires_unix, Some(1_700_003_600));
    assert!(leases::parse_kea("").is_empty());
    assert!(leases::parse_kea("not,a,lease,header\n1,2,3,4\n").is_empty());
}

#[test]
fn lease_file_filter_drops_expired_leases() {
    let content = "\
100 11:22:33:44:55:66 192.168.1.50 old *
1700003600 11:22:33:44:55:67 192.168.1.51 fresh *
";
    let leases = leases::parse_file(content, 1000);
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].ip, ip("192.168.1.51"));
}

#[test]
fn store_device_meta_roundtrips_and_persists() {
    let path = temp_path("state.db");
    {
        let store = Store::open(Some(&path)).expect("open store");
        store
            .set_device_meta("ip:10.0.0.2", Some("Lab"), Some("server"))
            .expect("set");
        let meta = store.device_meta("ip:10.0.0.2").expect("get").expect("row");
        assert_eq!(meta.label.as_deref(), Some("Lab"));
        assert_eq!(meta.device_type.as_deref(), Some("server"));
        assert_eq!(store.device_metas().expect("all").len(), 1);
    }
    {
        let store = Store::open(Some(&path)).expect("reopen store");
        let meta = store.device_meta("ip:10.0.0.2").expect("get").expect("row");
        assert_eq!(meta.label.as_deref(), Some("Lab"));
        store
            .set_device_meta("ip:10.0.0.2", None, Some("router"))
            .expect("upsert");
        let meta = store.device_meta("ip:10.0.0.2").expect("get").expect("row");
        assert_eq!(meta.label, None);
        assert_eq!(meta.device_type.as_deref(), Some("router"));
        store
            .set_device_meta("ip:10.0.0.2", None, None)
            .expect("clear");
        assert_eq!(store.device_meta("ip:10.0.0.2").expect("get"), None);
        assert!(store.device_metas().expect("all").is_empty());
    }
    let _ = std::fs::remove_file(&path);
}

fn write_dns_log(now: i64) -> PathBuf {
    let log_path = temp_path("queries.db");
    let log = crate::querylog::QueryLog::start(&log_path, 7).expect("start log");
    log.log(crate::querylog::Entry {
        ts_unix: now,
        client: "192.168.1.99".into(),
        name: "example.com".into(),
        qtype: 1,
        rcode: 0,
        blocked: false,
        latency_us: 1,
        category: None,
        reason: None,
    });
    log.shutdown();
    log_path
}

#[tokio::test]
async fn manager_collects_leases_clients_and_dns_sources() {
    let now = crate::state::unix_now();
    let store = Arc::new(Store::open(None).expect("store"));
    let client = store
        .insert_client("Kid", ip("192.168.1.20"), &[])
        .expect("insert client");
    let lease_path = temp_path("leases");
    let leases = format!(
        "{} 00:1B:63:84:45:E6 192.168.1.20 kids-iphone *\n",
        now + 3600
    );
    std::fs::write(&lease_path, leases).expect("write leases");
    let log_path = write_dns_log(now);

    let devices = Devices::new(
        Arc::clone(&store),
        vec![lease_path.clone()],
        Some(log_path.clone()),
    );
    let views = devices.list().await.expect("list");
    let phone = find(&views, "mac:00:1b:63:84:45:e6");
    assert_eq!(phone.hostname.as_deref(), Some("kids-iphone"));
    assert_eq!(phone.vendor.as_deref(), Some("Apple, Inc."));
    assert_eq!(phone.sources, vec!["client", "dhcp"]);
    assert_eq!(phone.client_id, Some(client.id));
    assert_eq!(phone.client_name.as_deref(), Some("Kid"));
    assert!(phone.online);
    assert_eq!(phone.device_type, "phone");

    let dns_only = find(&views, "ip:192.168.1.99");
    assert_eq!(dns_only.sources, vec!["dns"]);
    assert_eq!(dns_only.queries_24h, 1);
    assert!(dns_only.online);

    let _ = std::fs::remove_file(&lease_path);
    for suffix in ["", "-wal", "-shm"] {
        let mut name = log_path.as_os_str().to_os_string();
        name.push(suffix);
        let _ = std::fs::remove_file(name);
    }
}

#[tokio::test]
async fn manager_merges_builtin_dhcp_leases_and_reservations() {
    let now = crate::state::unix_now();
    let store = Arc::new(Store::open(None).expect("store"));
    for (mac, address, hostname, expires) in [
        (
            "aa:bb:cc:dd:ee:31",
            "192.168.1.31",
            Some("kid-laptop"),
            Some(now + 3600),
        ),
        (
            "aa:bb:cc:dd:ee:32",
            "192.168.1.32",
            Some("expired"),
            Some(now - 1),
        ),
    ] {
        store
            .upsert_dhcp_lease(&DhcpLeaseRow {
                mac: mac.into(),
                ip: address.parse::<std::net::Ipv4Addr>().expect("ipv4"),
                hostname: hostname.map(str::to_string),
                expires_unix: expires,
                is_static: false,
                updated_unix: now,
            })
            .expect("lease");
    }
    store
        .insert_dhcp_static_lease(
            "aa:bb:cc:dd:ee:33",
            "192.168.1.33".parse().expect("ipv4"),
            Some("nas"),
        )
        .expect("static");

    let devices = Devices::new(store, Vec::new(), None);
    let views = devices.list().await.expect("list");
    let active = find(&views, "mac:aa:bb:cc:dd:ee:31");
    assert_eq!(active.hostname.as_deref(), Some("kid-laptop"));
    assert_eq!(active.sources, vec!["dhcp"]);
    assert_eq!(active.lease_expires_unix, Some(now + 3600));
    assert!(active.online);
    assert!(
        views.iter().all(|view| view.key != "mac:aa:bb:cc:dd:ee:32"),
        "expired dynamic leases are hidden"
    );
    let reserved = find(&views, "mac:aa:bb:cc:dd:ee:33");
    assert_eq!(reserved.hostname.as_deref(), Some("nas"));
    assert_eq!(reserved.sources, vec!["dhcp"]);
    assert_eq!(reserved.lease_expires_unix, None);
    assert!(reserved.online);
}

#[tokio::test]
async fn manager_tolerates_missing_lease_and_query_log() {
    let store = Arc::new(Store::open(None).expect("store"));
    let missing = temp_path("missing");
    let devices = Devices::new(store, vec![missing.clone()], Some(missing));
    let views = devices.list().await.expect("list");
    // Linux hosts have a real kernel neighbor table, so only neighbor-sourced
    // entries may exist; the missing lease/query-log paths must add nothing.
    assert!(
        views
            .iter()
            .all(|view| view.sources == vec!["neighbor".to_string()]),
        "missing lease/query-log paths contributed devices: {views:?}"
    );
}
