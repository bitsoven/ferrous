use std::net::Ipv4Addr;

use super::*;
use crate::error::Error;
use crate::state::Store;

fn store() -> Store {
    Store::open(None).expect("in-memory store")
}

fn ip(text: &str) -> Ipv4Addr {
    text.parse().expect("ipv4")
}

fn lease(mac: &str, ip_text: &str, expires: Option<i64>, at: i64) -> DhcpLeaseRow {
    DhcpLeaseRow {
        mac: mac.into(),
        ip: ip(ip_text),
        hostname: Some("host".into()),
        expires_unix: expires,
        is_static: false,
        updated_unix: at,
    }
}

#[test]
fn settings_default_and_round_trip() {
    let store = store();
    let defaults = store.dhcp_settings_row().expect("defaults");
    assert!(!defaults.enabled);
    assert_eq!(defaults.listen, "0.0.0.0:67");
    assert_eq!(defaults.subnet_mask, "255.255.255.0");
    assert_eq!(defaults.lease_time_secs, 86_400);
    assert!(defaults.range_start.is_empty());
    assert!(defaults.gateway.is_empty());

    let saved = DhcpSettingsRow {
        enabled: true,
        listen: "127.0.0.1:6767".into(),
        range_start: "192.168.1.100".into(),
        range_end: "192.168.1.200".into(),
        subnet_mask: "255.255.255.0".into(),
        gateway: "192.168.1.1".into(),
        lease_time_secs: 3600,
        dns_servers: "192.168.1.2,192.168.1.3".into(),
    };
    store.save_dhcp_settings_row(&saved).expect("save");
    assert_eq!(store.dhcp_settings_row().expect("load"), saved);
    let disabled = DhcpSettingsRow {
        enabled: false,
        ..saved
    };
    store.save_dhcp_settings_row(&disabled).expect("update");
    assert!(!store.dhcp_settings_row().expect("load").enabled);
}

#[test]
fn migration_adds_tables_to_an_existing_database() {
    let path = std::env::temp_dir().join(format!(
        "ferrous-dhcp-migrate-{}-{}.db",
        std::process::id(),
        crate::state::unix_now()
    ));
    let _ = std::fs::remove_file(&path);
    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        conn.execute_batch(
            "CREATE TABLE lists (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL UNIQUE);",
        )
        .expect("legacy schema");
    }
    {
        let store = Store::open(Some(&path)).expect("migrate");
        store
            .save_dhcp_settings_row(&DhcpSettingsRow {
                enabled: false,
                listen: "0.0.0.0:6767".into(),
                ..DhcpSettingsRow::default()
            })
            .expect("save");
        store
            .insert_dhcp_static_lease("aa:bb:cc:dd:ee:ff", ip("192.168.1.20"), Some("nas"))
            .expect("static");
    }
    {
        let store = Store::open(Some(&path)).expect("reopen");
        assert_eq!(
            store.dhcp_settings_row().expect("load").listen,
            "0.0.0.0:6767"
        );
        assert_eq!(store.dhcp_static_leases().expect("statics").len(), 1);
    }
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[test]
fn static_lease_crud_and_conflicts() {
    let store = store();
    let first = store
        .insert_dhcp_static_lease("aa:bb:cc:dd:ee:01", ip("192.168.1.20"), Some("printer"))
        .expect("insert");
    assert_eq!(first.hostname.as_deref(), Some("printer"));
    let second = store
        .insert_dhcp_static_lease("aa:bb:cc:dd:ee:02", ip("192.168.1.21"), None)
        .expect("insert");

    let dup_mac = store.insert_dhcp_static_lease("aa:bb:cc:dd:ee:01", ip("192.168.1.30"), None);
    assert!(matches!(dup_mac, Err(Error::Conflict(_))));
    let dup_ip = store.insert_dhcp_static_lease("aa:bb:cc:dd:ee:03", ip("192.168.1.20"), None);
    assert!(matches!(dup_ip, Err(Error::Conflict(_))));

    assert_eq!(
        store.dhcp_static_lease(first.id).expect("get"),
        Some(first.clone())
    );
    let updated = store
        .update_dhcp_static_lease(
            first.id,
            "aa:bb:cc:dd:ee:01",
            ip("192.168.1.40"),
            Some("nas"),
        )
        .expect("update");
    assert_eq!(updated.ip, ip("192.168.1.40"));
    assert_eq!(updated.hostname.as_deref(), Some("nas"));
    let moving =
        store.update_dhcp_static_lease(first.id, "aa:bb:cc:dd:ee:01", ip("192.168.1.21"), None);
    assert!(matches!(moving, Err(Error::Conflict(_))));
    assert!(matches!(
        store.update_dhcp_static_lease(999, "aa:bb:cc:dd:ee:09", ip("192.168.1.99"), None),
        Err(Error::NotFound)
    ));

    store.delete_dhcp_static_lease(second.id).expect("delete");
    assert!(matches!(
        store.delete_dhcp_static_lease(second.id),
        Err(Error::NotFound)
    ));
    assert_eq!(store.dhcp_static_leases().expect("list").len(), 1);
}

#[test]
fn static_changes_drop_superseded_active_leases() {
    let store = store();
    store
        .upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:01", "192.168.1.50", Some(5000), 1))
        .expect("lease");
    store
        .upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:02", "192.168.1.51", Some(5000), 1))
        .expect("lease");
    let first = store
        .insert_dhcp_static_lease("aa:bb:cc:dd:ee:01", ip("192.168.1.20"), None)
        .expect("static");
    let remaining = store.dhcp_leases().expect("leases");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].mac, "aa:bb:cc:dd:ee:02");

    // Moving the reservation to another MAC/IP frees any lease on either side.
    store
        .upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:03", "192.168.1.60", Some(5000), 1))
        .expect("lease");
    store
        .update_dhcp_static_lease(first.id, "aa:bb:cc:dd:ee:04", ip("192.168.1.61"), None)
        .expect("move");
    let remaining = store.dhcp_leases().expect("leases");
    assert_eq!(remaining.len(), 2);
    assert!(
        remaining
            .iter()
            .all(|row| row.mac.starts_with("aa:bb:cc:dd:ee:0"))
    );

    store
        .upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:04", "192.168.1.61", None, 1))
        .expect("static active");
    store.delete_dhcp_static_lease(first.id).expect("delete");
    let remaining = store.dhcp_leases().expect("leases");
    assert_eq!(
        remaining.len(),
        2,
        "unrelated leases survive static changes"
    );
}

#[test]
fn leases_filter_expiry_prune_and_conflict() {
    let store = store();
    store
        .upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:01", "192.168.1.50", Some(1000), 10))
        .expect("lease");
    store
        .upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:02", "192.168.1.51", Some(2000), 10))
        .expect("lease");
    store
        .upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:03", "192.168.1.52", None, 10))
        .expect("lease");

    assert_eq!(store.dhcp_active_leases(999).expect("active").len(), 3);
    let active = store.dhcp_active_leases(1000).expect("active");
    assert_eq!(active.len(), 2);
    assert!(active.iter().all(|row| row.expires_unix != Some(1000)));

    // Renewing the same MAC updates its IP in place.
    store
        .upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:01", "192.168.1.60", Some(3000), 20))
        .expect("renew");
    let mac_lease = store
        .dhcp_leases()
        .expect("leases")
        .into_iter()
        .find(|row| row.mac == "aa:bb:cc:dd:ee:01")
        .expect("row");
    assert_eq!(mac_lease.ip, ip("192.168.1.60"));
    assert_eq!(mac_lease.expires_unix, Some(3000));

    let conflict =
        store.upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:09", "192.168.1.60", Some(3000), 20));
    assert!(matches!(conflict, Err(Error::Conflict(_))));

    assert_eq!(store.prune_dhcp_leases(2000).expect("prune"), 1);
    assert_eq!(store.dhcp_leases().expect("leases").len(), 2);
    store
        .delete_dhcp_lease("aa:bb:cc:dd:ee:01")
        .expect("release");
    store
        .delete_dhcp_lease("aa:bb:cc:dd:ee:03")
        .expect("release");
    assert!(store.dhcp_leases().expect("leases").is_empty());
    store
        .delete_dhcp_lease("aa:bb:cc:dd:ee:01")
        .expect("idempotent");
}

#[test]
fn decline_frees_address_and_expires() {
    let store = store();
    store
        .upsert_dhcp_lease(&lease("aa:bb:cc:dd:ee:01", "192.168.1.50", Some(5000), 1))
        .expect("lease");
    store
        .decline_dhcp_ip(ip("192.168.1.50"), 100)
        .expect("decline");
    assert!(store.dhcp_leases().expect("leases").is_empty());
    assert_eq!(
        store.dhcp_declined_ips(0).expect("declined"),
        vec![ip("192.168.1.50")]
    );
    assert!(store.dhcp_declined_ips(100).expect("declined").is_empty());
    assert_eq!(store.prune_dhcp_declined(100).expect("prune"), 1);
    assert!(store.dhcp_declined_ips(0).expect("declined").is_empty());
}

#[test]
fn corrupt_stored_ip_is_a_state_error_not_a_panic() {
    let store = store();
    {
        let conn = store.conn();
        conn.execute(
            "INSERT INTO dhcp_static_leases (mac, ip, hostname) VALUES ('aa:bb:cc:dd:ee:01', 'nope', NULL)",
            [],
        )
        .expect("raw insert");
    }
    assert!(matches!(store.dhcp_static_leases(), Err(Error::State(_))));
}
