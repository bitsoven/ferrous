//! Merge and view tests over synthetic discovery records (no netlink needed).

use std::collections::HashMap;

use ferrous_api::DeviceView;

use super::*;

fn merge_views(
    records: &mut HashMap<String, DeviceRecord>,
    obs: &Observations,
    now: i64,
) -> Vec<DeviceView> {
    merge::apply(records, obs, now);
    views::views(records, &HashMap::new())
}

#[test]
fn merges_neighbor_lease_dns_and_client_by_mac_and_ip() {
    let now = 1_700_000_000;
    let mut obs = empty_observations();
    obs.neighbors.push(types::Neighbor {
        ip: ip("192.168.1.20"),
        mac: Some("AA:BB:CC:DD:EE:FF".into()),
        interface: Some("eth0".into()),
        online: true,
    });
    obs.leases.push(types::Lease {
        ip: ip("192.168.1.10"),
        mac: Some("aa:bb:cc:dd:ee:ff".into()),
        hostname: Some("kids-iphone".into()),
        expires_unix: Some(now + 3600),
    });
    obs.clients.push(types::ClientRecord {
        id: 7,
        name: "Kid".into(),
        ip: ip("192.168.1.20"),
    });
    obs.dns.push(types::DnsActivity {
        ip: ip("192.168.1.20"),
        queries_24h: 55,
        last_seen_unix: now - 30,
    });
    let mut records = HashMap::new();
    let views = merge_views(&mut records, &obs, now);
    assert_eq!(views.len(), 1, "MAC sources fold into one device");
    let device = &views[0];
    assert_eq!(device.key, "mac:aa:bb:cc:dd:ee:ff");
    assert_eq!(
        device.ip.as_deref(),
        Some("192.168.1.20"),
        "neighbor IP wins"
    );
    assert_eq!(device.mac.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(device.hostname.as_deref(), Some("kids-iphone"));
    assert_eq!(device.interface.as_deref(), Some("eth0"));
    assert!(device.online);
    assert_eq!(device.connection, "lan");
    assert_eq!(device.sources, vec!["client", "dhcp", "dns", "neighbor"]);
    assert_eq!(device.queries_24h, 55);
    assert_eq!(device.lease_expires_unix, Some(now + 3600));
    assert_eq!(device.client_id, Some(7));
    assert_eq!(device.client_name.as_deref(), Some("Kid"));
    assert_eq!(device.device_type, "phone");
    assert_eq!(device.type_source, "auto");
    assert_eq!(device.first_seen_unix, Some(now));
    assert_eq!(device.last_seen_unix, Some(now));
    assert_eq!(device.vendor, None, "aa:bb:cc is not a registered prefix");
}

#[test]
fn dns_only_device_online_only_within_window() {
    let now = 1_700_000_000;
    let mut obs = empty_observations();
    obs.dns.push(types::DnsActivity {
        ip: ip("192.168.1.99"),
        queries_24h: 4,
        last_seen_unix: now - 60,
    });
    let mut records = HashMap::new();
    let views = merge_views(&mut records, &obs, now);
    let device = find(&views, "ip:192.168.1.99");
    assert_eq!(device.sources, vec!["dns"]);
    assert!(device.online);
    assert_eq!(device.queries_24h, 4);
    assert_eq!(device.last_seen_unix, Some(now - 60));

    let mut obs = empty_observations();
    obs.dns.push(types::DnsActivity {
        ip: ip("192.168.1.99"),
        queries_24h: 4,
        last_seen_unix: now - 301,
    });
    merge::apply(&mut records, &obs, now);
    let views = views::views(&records, &HashMap::new());
    assert!(!find(&views, "ip:192.168.1.99").online);
}

#[test]
fn wireguard_peer_merges_client_and_stays_wireguard() {
    let now = 1_700_000_000;
    let mut obs = empty_observations();
    obs.wg_peers.push(types::WgPeer {
        name: "Phone".into(),
        ip: ip("10.64.0.2"),
    });
    obs.clients.push(types::ClientRecord {
        id: 1,
        name: "Kid".into(),
        ip: ip("10.64.0.2"),
    });
    let mut records = HashMap::new();
    let views = merge_views(&mut records, &obs, now);
    let device = find(&views, "ip:10.64.0.2");
    assert_eq!(device.connection, "wireguard");
    assert_eq!(device.sources, vec!["client", "wireguard"]);
    assert_eq!(device.wireguard_peer_name.as_deref(), Some("Phone"));
    assert_eq!(device.client_id, Some(1));
    assert!(device.online);
    assert_eq!(device.device_type, "phone");

    // Peer removed: record persists, offline, connection stays wireguard.
    let views = merge_views(&mut records, &empty_observations(), now + 10);
    let device = find(&views, "ip:10.64.0.2");
    assert!(!device.online);
    assert_eq!(device.connection, "wireguard");
    assert_eq!(device.queries_24h, 0);
    assert_eq!(device.first_seen_unix, Some(now));
    assert_eq!(device.last_seen_unix, Some(now));
}

#[test]
fn offline_devices_persist_and_ip_only_devices_get_ip_key() {
    let now = 1_700_000_000;
    let mut obs = empty_observations();
    obs.neighbors.push(types::Neighbor {
        ip: ip("192.168.1.60"),
        mac: None,
        interface: Some("wlan0".into()),
        online: true,
    });
    let mut records = HashMap::new();
    let views = merge_views(&mut records, &obs, now);
    let device = find(&views, "ip:192.168.1.60");
    assert_eq!(device.mac, None);
    assert!(device.online);

    let views = merge_views(&mut records, &empty_observations(), now + 15);
    let device = find(&views, "ip:192.168.1.60");
    assert!(!device.online);
    assert_eq!(device.interface.as_deref(), Some("wlan0"));
    assert_eq!(device.last_seen_unix, Some(now));
}

#[test]
fn neighbor_state_and_valid_lease_drive_online() {
    let now = 1_700_000_000;
    let mut obs = empty_observations();
    obs.neighbors.push(types::Neighbor {
        ip: ip("192.168.1.70"),
        mac: Some("00:1b:63:84:45:e6".into()),
        interface: None,
        online: false,
    });
    let mut records = HashMap::new();
    let views = merge_views(&mut records, &obs, now);
    let device = find(&views, "mac:00:1b:63:84:45:e6");
    assert!(!device.online);
    assert_eq!(device.vendor.as_deref(), Some("Apple, Inc."));

    obs.leases.push(types::Lease {
        ip: ip("192.168.1.70"),
        mac: Some("00:1b:63:84:45:e6".into()),
        hostname: None,
        expires_unix: Some(now + 60),
    });
    let views = merge_views(&mut records, &obs, now);
    assert!(
        find(&views, "mac:00:1b:63:84:45:e6").online,
        "valid unexpired lease counts as online"
    );

    // Expired lease alone never creates a device.
    let mut expired = empty_observations();
    expired.leases.push(types::Lease {
        ip: ip("192.168.1.71"),
        mac: Some("00:1b:63:84:45:e7".into()),
        hostname: None,
        expires_unix: Some(now - 1),
    });
    let mut other = HashMap::new();
    assert!(merge_views(&mut other, &expired, now).is_empty());
}

#[test]
fn user_overrides_win_over_auto_type() {
    let now = 1_700_000_000;
    let mut obs = empty_observations();
    obs.neighbors.push(types::Neighbor {
        ip: ip("192.168.1.20"),
        mac: Some("00:1b:63:84:45:e6".into()),
        interface: None,
        online: true,
    });
    let mut records = HashMap::new();
    merge::apply(&mut records, &obs, now);
    let mut overrides = HashMap::new();
    overrides.insert(
        "mac:00:1b:63:84:45:e6".to_string(),
        DeviceMeta {
            label: Some("Kitchen".into()),
            device_type: Some("tablet".into()),
        },
    );
    let views = views::views(&records, &overrides);
    assert_eq!(views[0].label.as_deref(), Some("Kitchen"));
    assert_eq!(views[0].device_type, "tablet");
    assert_eq!(views[0].type_source, "user");

    // Invalid stored type falls back to auto.
    overrides.insert(
        "mac:00:1b:63:84:45:e6".to_string(),
        DeviceMeta {
            label: None,
            device_type: Some("toaster".into()),
        },
    );
    let views = views::views(&records, &overrides);
    assert_eq!(views[0].device_type, "other");
    assert_eq!(views[0].type_source, "auto");
}
