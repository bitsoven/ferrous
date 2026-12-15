use super::*;
use crate::dhcp::settings::{DEFAULT_LEASE_TIME_SECS, validate_static_lease};
use crate::error::Error;

#[test]
fn defaults_are_disabled_and_valid() {
    let settings =
        DhcpSettings::from_row(&crate::state::DhcpSettingsRow::default()).expect("defaults parse");
    assert!(!settings.enabled);
    assert_eq!(settings.listen, "0.0.0.0:67".parse().expect("addr"));
    assert_eq!(settings.subnet_mask, ip("255.255.255.0"));
    assert_eq!(settings.lease_time_secs, DEFAULT_LEASE_TIME_SECS);
    assert_eq!(settings.range_start, None);
    assert_eq!(settings.gateway, None);
    assert!(settings.dns_servers.is_empty());
    assert_eq!(settings.advertised_dns(SERVER), vec![SERVER]);
}

#[test]
fn valid_input_normalizes_and_round_trips_through_the_row() {
    let input = DhcpSettingsInput {
        enabled: true,
        listen: " 127.0.0.1:6767 ".into(),
        range_start: "192.168.1.100".into(),
        range_end: "192.168.1.110".into(),
        subnet_mask: "255.255.255.0".into(),
        gateway: "192.168.1.1".into(),
        lease_time_secs: 120,
        dns_servers: vec!["1.1.1.1".into(), " 9.9.9.9 ".into(), "1.1.1.1".into()],
    };
    let settings = DhcpSettings::from_input(&input).expect("valid");
    assert_eq!(settings.dns_servers, vec![ip("1.1.1.1"), ip("9.9.9.9")]);
    assert!(settings.in_range(ip("192.168.1.100")));
    assert!(settings.in_range(ip("192.168.1.110")));
    assert!(!settings.in_range(ip("192.168.1.111")));
    let row = settings.to_row();
    assert_eq!(DhcpSettings::from_row(&row).expect("row"), settings);
    assert_eq!(row.dns_servers, "1.1.1.1,9.9.9.9");
}

#[test]
fn disabled_settings_allow_an_empty_range() {
    let input = DhcpSettingsInput {
        enabled: false,
        listen: "0.0.0.0:6767".into(),
        range_start: String::new(),
        range_end: String::new(),
        subnet_mask: "255.255.0.0".into(),
        gateway: String::new(),
        lease_time_secs: 3600,
        dns_servers: Vec::new(),
    };
    let settings = DhcpSettings::from_input(&input).expect("valid disabled");
    assert_eq!(settings.range_start, None);
    assert_eq!(settings.gateway, None);
}

#[test]
fn invalid_settings_are_rejected() {
    let cases: Vec<(&str, DhcpSettingsInput)> = vec![
        (
            "listen missing",
            DhcpSettingsInput {
                listen: String::new(),
                ..input()
            },
        ),
        (
            "listen garbage",
            DhcpSettingsInput {
                listen: "nope".into(),
                ..input()
            },
        ),
        (
            "listen ipv6",
            DhcpSettingsInput {
                listen: "[::1]:67".into(),
                ..input()
            },
        ),
        (
            "listen port zero",
            DhcpSettingsInput {
                listen: "0.0.0.0:0".into(),
                ..input()
            },
        ),
        (
            "lease too small",
            DhcpSettingsInput {
                lease_time_secs: 59,
                ..input()
            },
        ),
        (
            "lease too large",
            DhcpSettingsInput {
                lease_time_secs: 604_801,
                ..input()
            },
        ),
        (
            "mask non-contiguous",
            DhcpSettingsInput {
                subnet_mask: "255.0.255.0".into(),
                ..input()
            },
        ),
        (
            "mask zero",
            DhcpSettingsInput {
                subnet_mask: "0.0.0.0".into(),
                ..input()
            },
        ),
        (
            "mask /31",
            DhcpSettingsInput {
                subnet_mask: "255.255.255.254".into(),
                ..input()
            },
        ),
        (
            "mask garbage",
            DhcpSettingsInput {
                subnet_mask: "255.255.255".into(),
                ..input()
            },
        ),
        (
            "range reversed",
            DhcpSettingsInput {
                range_start: "192.168.1.200".into(),
                range_end: "192.168.1.100".into(),
                ..input()
            },
        ),
        (
            "range other subnet",
            DhcpSettingsInput {
                range_start: "10.0.0.10".into(),
                range_end: "10.0.0.20".into(),
                ..input()
            },
        ),
        (
            "range network address",
            DhcpSettingsInput {
                range_start: "192.168.1.0".into(),
                ..input()
            },
        ),
        (
            "range broadcast address",
            DhcpSettingsInput {
                range_end: "192.168.1.255".into(),
                ..input()
            },
        ),
        (
            "partial range",
            DhcpSettingsInput {
                range_end: String::new(),
                ..input()
            },
        ),
        (
            "gateway outside subnet",
            DhcpSettingsInput {
                gateway: "10.0.0.1".into(),
                ..input()
            },
        ),
        (
            "gateway in range",
            DhcpSettingsInput {
                gateway: "192.168.1.105".into(),
                ..input()
            },
        ),
        (
            "gateway network",
            DhcpSettingsInput {
                gateway: "192.168.1.0".into(),
                ..input()
            },
        ),
        (
            "enabled without range",
            DhcpSettingsInput {
                enabled: true,
                range_start: String::new(),
                range_end: String::new(),
                gateway: String::new(),
                ..input()
            },
        ),
        (
            "enabled without gateway",
            DhcpSettingsInput {
                gateway: String::new(),
                ..input()
            },
        ),
        (
            "dns garbage",
            DhcpSettingsInput {
                dns_servers: vec!["dns".into()],
                ..input()
            },
        ),
        (
            "dns unspecified",
            DhcpSettingsInput {
                dns_servers: vec!["0.0.0.0".into()],
                ..input()
            },
        ),
        (
            "dns multicast",
            DhcpSettingsInput {
                dns_servers: vec!["224.0.0.1".into()],
                ..input()
            },
        ),
        (
            "dns too many",
            DhcpSettingsInput {
                dns_servers: (1..=9).map(|last| format!("1.1.1.{last}")).collect(),
                ..input()
            },
        ),
        (
            "pool too large",
            DhcpSettingsInput {
                subnet_mask: "255.0.0.0".into(),
                range_start: "10.0.0.1".into(),
                range_end: "10.1.0.1".into(),
                gateway: "10.255.255.254".into(),
                ..input()
            },
        ),
    ];
    for (name, input) in cases {
        assert!(
            DhcpSettings::from_input(&input).is_err(),
            "case {name} should fail"
        );
    }
}

#[test]
fn stored_corruption_is_a_state_error() {
    let row = crate::state::DhcpSettingsRow {
        listen: "not an address".into(),
        ..crate::state::DhcpSettingsRow::default()
    };
    assert!(matches!(DhcpSettings::from_row(&row), Err(Error::State(_))));
}

#[test]
fn static_lease_validation_normalizes_mac_hostname_and_ip() {
    let (mac, ipv4, hostname) =
        validate_static_lease("AA-BB-CC-DD-EE-0F", "192.168.1.20", Some("  printer  "))
            .expect("valid");
    assert_eq!(mac, "aa:bb:cc:dd:ee:0f");
    assert_eq!(ipv4, ip("192.168.1.20"));
    assert_eq!(hostname.as_deref(), Some("printer"));

    let (_, _, empty) = validate_static_lease("aa:bb:cc:dd:ee:0f", "192.168.1.20", Some("   "))
        .expect("empty hostname");
    assert_eq!(empty, None);
}

#[test]
fn static_ip_is_checked_against_configured_dhcp_network() {
    let configured = settings();
    assert!(configured.validate_static_ip(ip("192.168.1.20")).is_ok());
    assert!(configured.validate_static_ip(ip("192.168.1.105")).is_ok());
    for (address, case) in [
        ("192.168.1.1", "gateway"),
        ("192.168.1.0", "network"),
        ("192.168.1.255", "broadcast"),
        ("10.0.0.20", "outside subnet"),
    ] {
        assert!(
            configured.validate_static_ip(ip(address)).is_err(),
            "case {case}"
        );
    }

    // Defaults with no range/gateway keep accepting any unicast address.
    let defaults =
        DhcpSettings::from_row(&crate::state::DhcpSettingsRow::default()).expect("defaults");
    assert!(defaults.validate_static_ip(ip("10.0.0.20")).is_ok());
}

#[test]
fn static_lease_validation_rejects_bad_values() {
    let cases = [
        ("aabbcc", "192.168.1.20"),
        ("zz:bb:cc:dd:ee:0f", "192.168.1.20"),
        ("01:bb:cc:dd:ee:0f", "192.168.1.20"),
        ("00:00:00:00:00:00", "192.168.1.20"),
        ("aa:bb:cc:dd:ee:0f", "not-an-ip"),
        ("aa:bb:cc:dd:ee:0f", "0.0.0.0"),
        ("aa:bb:cc:dd:ee:0f", "224.0.0.1"),
        ("aa:bb:cc:dd:ee:0f", "255.255.255.255"),
    ];
    for (mac, address) in cases {
        assert!(
            validate_static_lease(mac, address, None).is_err(),
            "{mac} {address}"
        );
    }
    assert!(validate_static_lease("aa:bb:cc:dd:ee:0f", "192.168.1.20", Some("bad name")).is_err());
    assert!(
        validate_static_lease("aa:bb:cc:dd:ee:0f", "192.168.1.20", Some(&"x".repeat(64))).is_err()
    );
}
