//! Tests for the migration importers, split out to keep files under ~400 lines.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::state::{ClientRow, ListRow};

use super::*;

pub(crate) struct TempDir(PathBuf);

impl TempDir {
    pub(crate) fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferrous-migrate-{tag}-{}-{unique}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    pub(crate) fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/migration")
        .join(name)
}

fn build_gravity_db(path: &Path) {
    let conn = Connection::open(path).expect("create gravity db");
    conn.execute_batch(
        "CREATE TABLE adlist (id INTEGER PRIMARY KEY, address TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, comment TEXT);
         CREATE TABLE client (id INTEGER PRIMARY KEY, ip TEXT NOT NULL, name TEXT);
         CREATE TABLE domainlist (id INTEGER PRIMARY KEY, domain TEXT NOT NULL, type INTEGER NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
         CREATE TABLE gravity (domain TEXT NOT NULL, adlist_id INTEGER NOT NULL);
         INSERT INTO adlist (address, enabled, comment) VALUES ('https://lists.example.test/enabled.txt', 1, 'main list');
         INSERT INTO adlist (address, enabled, comment) VALUES ('https://lists.example.test/disabled.txt', 0, NULL);
         INSERT INTO adlist (address, enabled, comment) VALUES ('https://lists.example.test/enabled.txt', 1, 'duplicate');
         INSERT INTO client (ip, name) VALUES ('192.0.2.10', 'Laptop');
         INSERT INTO client (ip, name) VALUES ('aa:bb:cc:dd:ee:ff', 'Phone');
         INSERT INTO domainlist (domain, type, enabled) VALUES ('allowed.example.test', 0, 1);
         INSERT INTO domainlist (domain, type, enabled) VALUES ('ads.example.test', 1, 1);
         INSERT INTO gravity (domain, adlist_id) VALUES ('ads.example.test', 1);
         INSERT INTO gravity (domain, adlist_id) VALUES ('track.example.test', 1);
         INSERT INTO gravity (domain, adlist_id) VALUES ('allowed.example.test', 2);",
    )
    .expect("gravity schema and rows");
}

fn find_list(store: &Store, url_part: &str) -> ListRow {
    store
        .lists()
        .expect("lists")
        .into_iter()
        .find(|list| list.url.contains(url_part))
        .expect("list")
}

fn find_client(store: &Store, ip: &str) -> ClientRow {
    let ip: IpAddr = ip.parse().expect("ip");
    store
        .clients()
        .expect("clients")
        .into_iter()
        .find(|client| client.ip == ip)
        .expect("client")
}

fn warning<'a>(warnings: &'a [String], needle: &str) -> &'a str {
    warnings
        .iter()
        .find(|warning| warning.contains(needle))
        .map(String::as_str)
        .expect("warning")
}

#[test]
fn pihole_imports_lists_and_clients() {
    let dir = TempDir::new("pihole");
    let db = dir.join("gravity.db");
    build_gravity_db(&db);
    let store = Store::open(None).expect("store");

    let first = import_pihole(&store, &db).expect("first import");
    assert_eq!(first.lists_added, 2);
    assert_eq!(first.lists_skipped, 1);
    assert_eq!(first.clients_added, 1);
    assert_eq!(first.clients_skipped, 0);

    let lists = store.lists().expect("lists");
    assert_eq!(lists.len(), 2);
    assert!(find_list(&store, "enabled.txt").enabled);
    assert!(!find_list(&store, "disabled.txt").enabled);
    for list in &lists {
        assert_eq!(list.format, "auto");
        assert_eq!(list.interval_hours, 24);
        assert_eq!(list.category, "ads");
        assert_eq!(list.action, "block");
    }
    let client = find_client(&store, "192.0.2.10");
    assert_eq!(client.name, "Laptop");
    assert!(client.list_ids.is_empty());

    let second = import_pihole(&store, &db).expect("second import");
    assert_eq!(second.lists_added, 0);
    assert_eq!(second.lists_skipped, 3);
    assert_eq!(second.clients_added, 0);
    assert_eq!(second.clients_skipped, 1);
    assert_eq!(store.lists().expect("lists").len(), 2);
    assert_eq!(store.clients().expect("clients").len(), 1);
}

#[test]
fn pihole_warns_about_skipped_categories_and_non_ip_clients() {
    let dir = TempDir::new("pihole-warnings");
    let db = dir.join("gravity.db");
    build_gravity_db(&db);
    let store = Store::open(None).expect("store");

    let report = import_pihole(&store, &db).expect("import");
    assert_eq!(report.warnings.len(), 3);
    let domainlist = warning(&report.warnings, "domainlist");
    assert!(
        domainlist.contains("2") && domainlist.contains("custom allow/deny rules not imported")
    );
    let gravity = warning(&report.warnings, "gravity");
    assert!(gravity.contains("3") && gravity.contains("not imported"));
    let mac = warning(&report.warnings, "aa:bb:cc:dd:ee:ff");
    assert!(mac.contains("MAC") && mac.contains('1') && mac.contains("not imported"));

    let second = import_pihole(&store, &db).expect("second import");
    assert!(warning(&second.warnings, "domainlist").contains("not imported"));
    assert!(warning(&second.warnings, "aa:bb:cc:dd:ee:ff").contains("MAC"));
}

#[test]
fn pihole_introspects_adlist_without_comment_column() {
    let dir = TempDir::new("pihole-minimal");
    let db = dir.join("gravity.db");
    let conn = Connection::open(&db).expect("db");
    conn.execute_batch(
        "CREATE TABLE adlist (id INTEGER PRIMARY KEY, address TEXT NOT NULL, enabled INTEGER NOT NULL);
         INSERT INTO adlist (address, enabled) VALUES ('https://lists.example.test/bare.txt', 1);",
    )
    .expect("seed");
    drop(conn);
    let store = Store::open(None).expect("store");
    let report = import_pihole(&store, &db).expect("import");
    assert_eq!(report.lists_added, 1);
    assert_eq!(report.lists_skipped, 0);
    assert_eq!(report.clients_added, 0);
    assert!(report.warnings.is_empty());
    assert_eq!(
        find_list(&store, "bare.txt").url,
        "https://lists.example.test/bare.txt"
    );
}

#[test]
fn adguard_fixture_imports_filters_clients_rules_and_settings() {
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &fixture("AdGuardHome.yaml")).expect("import");
    assert_eq!(report.lists_added, 2);
    assert_eq!(report.lists_skipped, 0);
    assert_eq!(report.clients_added, 2);
    assert_eq!(report.clients_skipped, 0);
    assert_eq!(report.rules_added, 2);
    assert_eq!(report.rules_skipped, 0);
    assert_eq!(report.rewrites_added, 0);
    assert!(report.safe_search_imported);
    assert!(report.blocking_imported);
    assert!(report.dns_settings_imported);
    assert!(report.dhcp_settings_imported);
    assert!(!report.querylog_settings_imported);

    assert_eq!(store.lists().expect("lists").len(), 2);
    assert!(find_list(&store, "AdGuardSDNSFilter").enabled);
    assert!(!find_list(&store, "adaway.org/hosts.txt").enabled);
    assert_eq!(store.clients().expect("clients").len(), 2);
    let laptop = find_client(&store, "192.0.2.20");
    assert_eq!(laptop.name, "Laptop");
    assert!(laptop.list_ids.is_empty());
    let phone = find_client(&store, "192.0.2.21");
    assert_eq!(phone.name, "Phone");
    assert!(phone.list_ids.is_empty());
    assert_eq!(store.rules().expect("rules").len(), 2);
    assert!(!store.safe_search_enabled().expect("safe search"));
    assert_eq!(
        store.dns_settings().expect("dns"),
        Some(
            r#"{"upstreams":["udp://9.9.9.10:53"],"loadBalance":"sequential","fallbackUpstreams":[],"perDomainUpstreams":[],"privateReverseServers":[],"cache":{"enabled":true,"capacity":10000,"minTtl":0,"maxTtl":0},"enableIpv6":true,"allowedClients":[],"disallowedClients":[],"disallowedDomains":[],"rateLimit":{"enabled":false,"requestsPerSecond":100,"burst":200},"rebindingProtection":{"enabled":false,"allowedDomains":[]}}"#
                .to_owned()
        )
    );

    let second = import_adguard(&store, &fixture("AdGuardHome.yaml")).expect("second import");
    assert_eq!(second.lists_added, 0);
    assert_eq!(second.lists_skipped, 2);
    assert_eq!(second.clients_added, 0);
    assert_eq!(second.clients_skipped, 2);
    assert_eq!(second.rules_added, 0);
    assert_eq!(second.rules_skipped, 2);
    assert_eq!(store.lists().expect("lists").len(), 2);
    assert_eq!(store.clients().expect("clients").len(), 2);
    assert_eq!(store.rules().expect("rules").len(), 2);
}

#[test]
fn adguard_fixture_warns_about_non_ip_identifiers_and_listeners() {
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &fixture("AdGuardHome.yaml")).expect("import");
    assert_eq!(report.warnings.len(), 3);
    let non_ip = warning(&report.warnings, "non-IP");
    assert!(non_ip.contains("aa:bb:cc:dd:ee:ff") && non_ip.contains('1'));
    assert!(warning(&report.warnings, "bind_hosts").contains("not imported"));
    assert!(warning(&report.warnings, "port").contains("not imported"));
}

#[test]
fn adguard_maps_rewrites_safe_search_and_warns_for_unrepresentable_settings() {
    let dir = TempDir::new("adguard-extras");
    let yaml = dir.join("AdGuardHome.yaml");
    fs::write(&yaml, ADGUARD_EXTRAS_YAML).expect("write yaml");
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &yaml).expect("import");
    assert_eq!(report.lists_added, 1);
    assert_eq!(report.clients_added, 1);
    assert_eq!(report.clients_skipped, 0);
    assert_eq!(report.rewrites_added, 2);
    assert_eq!(report.rewrites_skipped, 0);
    assert!(report.safe_search_imported);
    assert!(store.safe_search_enabled().expect("safe search"));
    let client = find_client(&store, "192.0.2.30");
    assert_eq!(client.name, "192.0.2.30");
    assert!(client.list_ids.is_empty());
    assert_eq!(store.rewrites().expect("rewrites").len(), 2);
    assert!(warning(&report.warnings, "whitelist_filters").contains('1'));
    let non_ip = warning(&report.warnings, "non-IP");
    assert!(
        non_ip.contains('2')
            && non_ip.contains("10.0.0.0/24")
            && non_ip.contains("aa:bb:cc:dd:ee:ff")
    );
    assert!(!report.warnings.iter().any(|w| w.contains("user_rules")));
    assert!(!report.warnings.iter().any(|w| w.contains("safe_search")));
    assert!(!report.warnings.iter().any(|w| w.contains("rewrites")));
}

const ADGUARD_EXTRAS_YAML: &str = r#"
filters:
  - enabled: true
    url: https://lists.example.test/filter.txt
user_rules: []
whitelist_filters:
  - enabled: true
    url: https://lists.example.test/allow.txt
    name: Allow list
rewrites:
  - domain: legacy.example.test
    answer: 192.0.2.1
filtering:
  rewrites:
    - domain: new.example.test
      answer: 192.0.2.2
  safe_search:
    enabled: true
clients:
  persistent:
    - ids:
        - 192.0.2.30
        - 10.0.0.0/24
        - "aa:bb:cc:dd:ee:ff"
"#;

#[test]
fn adguard_tolerates_legacy_top_level_client_list() {
    let dir = TempDir::new("adguard-legacy");
    let yaml = dir.join("AdGuardHome.yaml");
    fs::write(
        &yaml,
        "clients:\n  - name: Nas\n    ids:\n      - 192.0.2.40\n",
    )
    .expect("write yaml");
    let store = Store::open(None).expect("store");
    let report = import_adguard(&store, &yaml).expect("import");
    assert_eq!(report.clients_added, 1);
    assert_eq!(find_client(&store, "192.0.2.40").name, "Nas");
}

#[test]
fn adlists_fixture_dedupes_and_warns_on_non_http() {
    let store = Store::open(None).expect("store");
    let report = import_adlists_file(&store, &fixture("adlists.list")).expect("import");
    assert_eq!(report.lists_added, 2);
    assert_eq!(report.lists_skipped, 1);
    assert_eq!(report.warnings.len(), 1);
    let warning = &report.warnings[0];
    assert!(
        warning.contains('1')
            && warning.contains("not http/https")
            && warning.contains("ftp://lists.example.test/not-http.txt")
    );
    let urls: Vec<String> = store
        .lists()
        .expect("lists")
        .into_iter()
        .map(|list| list.url)
        .collect();
    assert_eq!(
        urls,
        vec![
            "https://lists.example.test/alpha.txt",
            "https://lists.example.test/beta.txt"
        ]
    );
    let second = import_adlists_file(&store, &fixture("adlists.list")).expect("second import");
    assert_eq!(second.lists_added, 0);
    assert_eq!(second.lists_skipped, 3);
}

#[test]
fn missing_paths_return_io_errors() {
    let dir = TempDir::new("missing");
    let missing = dir.join("does-not-exist");
    let store = Store::open(None).expect("store");
    assert!(matches!(
        import_adlists_file(&store, &missing),
        Err(Error::Io(_))
    ));
    assert!(matches!(import_pihole(&store, &missing), Err(Error::Io(_))));
    assert!(matches!(
        import_adguard(&store, &missing),
        Err(Error::Io(_))
    ));
}
