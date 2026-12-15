//! End-to-end DHCPv4: settings API drives a live UDP server, clients discover
//! and request addresses, leases appear in the API and device inventory, and
//! static reservations override dynamic allocation.

mod common;
mod dhcp_support;

use std::net::Ipv4Addr;
use std::time::Duration;

use dhcproto::v4::{DhcpOption, MessageType, OptionCode};
use serde_json::{Value, json};
use tokio::net::UdpSocket;

use dhcp_support::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dhcp_server_leases_static_leases_and_persistence() {
    let db = temp_path("state");
    let api_addr = common::free_tcp_port();
    let http = reqwest::Client::new();
    let base = format!("http://{api_addr}");
    let shutdown = start(&db, api_addr).await;

    let initial = wait_for_api(&http, &base).await;
    assert_eq!(initial["enabled"], false);
    assert_eq!(initial["running"], false);
    assert_eq!(initial["listen"], "0.0.0.0:67");
    assert_eq!(initial["activeLeases"], 0);

    let dhcp_addr = common::free_port();
    let response = http
        .put(format!("{base}/api/dhcp"))
        .json(&settings_body(dhcp_addr))
        .send()
        .await
        .expect("put dhcp");
    let view = json_of(response).await;
    assert_eq!(view["enabled"], true);
    assert_eq!(view["running"], true);
    assert_eq!(view["listen"], dhcp_addr.to_string());
    assert_eq!(view["dnsServers"], json!([]));

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("client");
    let offer = exchange(
        &client,
        dhcp_addr,
        &discover(MAC_CLIENT, 0x1001, "kid-phone", true),
    )
    .await;
    assert_eq!(offer.opts().msg_type(), Some(MessageType::Offer));
    let offered = offer.yiaddr();
    assert!(
        ("10.0.0.100".parse::<Ipv4Addr>().expect("start")
            ..="10.0.0.110".parse::<Ipv4Addr>().expect("end"))
            .contains(&offered)
    );
    let server_id = option_address(&offer, OptionCode::ServerIdentifier).expect("server id");
    assert_eq!(server_id, dhcp_addr.ip());
    assert_eq!(
        option_address(&offer, OptionCode::SubnetMask),
        Some(Ipv4Addr::new(255, 255, 255, 0))
    );
    match offer.opts().get(OptionCode::DomainNameServer) {
        Some(DhcpOption::DomainNameServer(ips)) => assert_eq!(ips, &vec![dhcp_addr.ip()]),
        other => panic!("unexpected dns option {other:?}"),
    }
    match offer.opts().get(OptionCode::AddressLeaseTime) {
        Some(DhcpOption::AddressLeaseTime(seconds)) => assert_eq!(*seconds, 3600),
        other => panic!("unexpected lease time {other:?}"),
    }

    let ack = exchange(
        &client,
        dhcp_addr,
        &request(MAC_CLIENT, 0x1002, offered, server_id, "kid-phone"),
    )
    .await;
    assert_eq!(ack.opts().msg_type(), Some(MessageType::Ack));
    assert_eq!(ack.yiaddr(), offered);

    let leases = json_of(
        http.get(format!("{base}/api/dhcp/leases"))
            .send()
            .await
            .expect("leases"),
    )
    .await;
    let leases = leases.as_array().expect("array");
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0]["mac"], mac_text(MAC_CLIENT));
    assert_eq!(leases[0]["ip"], offered.to_string());
    assert_eq!(leases[0]["hostname"], "kid-phone");
    assert_eq!(leases[0]["static"], false);
    assert!(leases[0]["expiresUnix"].as_i64().expect("expiry") > 0);

    let view = json_of(
        http.get(format!("{base}/api/dhcp"))
            .send()
            .await
            .expect("dhcp view"),
    )
    .await;
    assert_eq!(view["activeLeases"], 1);

    let key = format!("mac:{}", mac_text(MAC_CLIENT));
    let device = wait_for_device(&http, &base, &key).await;
    assert_eq!(device["hostname"], "kid-phone");
    assert_eq!(device["ip"], offered.to_string());
    assert_eq!(device["sources"], json!(["dhcp"]));
    assert!(device["online"].as_bool().unwrap_or(false));

    // Invalid settings are rejected and do not disturb the live server.
    let bad = http
        .put(format!("{base}/api/dhcp"))
        .json(&json!({
            "enabled": true,
            "listen": dhcp_addr.to_string(),
            "rangeStart": "10.0.0.100",
            "rangeEnd": "10.0.0.110",
            "subnetMask": "255.255.255.0",
            "gateway": "10.0.0.105",
            "leaseTimeSecs": 3600,
            "dnsServers": [],
        }))
        .send()
        .await
        .expect("bad put");
    assert_eq!(bad.status(), 400);
    let offer = exchange(
        &client,
        dhcp_addr,
        &discover(MAC_CLIENT, 0x1003, "kid-phone", true),
    )
    .await;
    assert_eq!(offer.yiaddr(), offered);

    // Malformed packets never stop the endpoint.
    client
        .send_to(&[0u8; 12], dhcp_addr)
        .await
        .expect("garbage send");
    let mut hostile = discover(MAC_CLIENT, 0x1004, "kid-phone", true);
    hostile.pop();
    hostile.extend_from_slice(&[81, 0, 255]);
    client
        .send_to(&hostile, dhcp_addr)
        .await
        .expect("hostile send");
    let offer = exchange(
        &client,
        dhcp_addr,
        &discover(MAC_CLIENT, 0x1005, "kid-phone", true),
    )
    .await;
    assert_eq!(offer.yiaddr(), offered);

    // Static reservation via API, then a request for that MAC gets the fixed IP.
    let created = json_of(
        http.post(format!("{base}/api/dhcp/static-leases"))
            .json(&json!({
                "mac": mac_text(MAC_STATIC),
                "ip": "10.0.0.105",
                "hostname": "nas",
            }))
            .send()
            .await
            .expect("static create"),
    )
    .await;
    assert_eq!(created["hostname"], "nas");
    let static_id = created["id"].as_i64().expect("id");
    let invalid_static = http
        .post(format!("{base}/api/dhcp/static-leases"))
        .json(&json!({ "mac": "nope", "ip": "10.0.0.104" }))
        .send()
        .await
        .expect("invalid static");
    assert_eq!(invalid_static.status(), 400);
    let duplicate_static = http
        .post(format!("{base}/api/dhcp/static-leases"))
        .json(&json!({ "mac": mac_text(MAC_STATIC), "ip": "10.0.0.104" }))
        .send()
        .await
        .expect("duplicate static");
    assert_eq!(duplicate_static.status(), 409);
    // Static reservations are checked against the configured DHCP network.
    for bad_ip in ["10.0.0.1", "10.0.0.0", "10.0.0.255", "10.0.1.50"] {
        let rejected = http
            .post(format!("{base}/api/dhcp/static-leases"))
            .json(&json!({ "mac": "02:00:00:00:00:98", "ip": bad_ip }))
            .send()
            .await
            .expect("bad static ip");
        assert_eq!(rejected.status(), 400, "{bad_ip}");
    }
    let bad_patch = http
        .patch(format!("{base}/api/dhcp/static-leases/{static_id}"))
        .json(&json!({ "mac": mac_text(MAC_STATIC), "ip": "10.0.0.1" }))
        .send()
        .await
        .expect("bad static patch");
    assert_eq!(bad_patch.status(), 400);
    let missing_static = http
        .patch(format!("{base}/api/dhcp/static-leases/9999"))
        .json(&json!({ "mac": "02:00:00:00:00:99", "ip": "10.0.0.104" }))
        .send()
        .await
        .expect("missing static");
    assert_eq!(missing_static.status(), 404);

    let ack = exchange(
        &client,
        dhcp_addr,
        &request(
            MAC_STATIC,
            0x1006,
            Ipv4Addr::new(10, 0, 0, 105),
            server_id,
            "nas",
        ),
    )
    .await;
    assert_eq!(ack.opts().msg_type(), Some(MessageType::Ack));
    assert_eq!(ack.yiaddr(), Ipv4Addr::new(10, 0, 0, 105));
    let leases = json_of(
        http.get(format!("{base}/api/dhcp/leases"))
            .send()
            .await
            .expect("leases"),
    )
    .await;
    let static_lease = leases
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["mac"] == mac_text(MAC_STATIC)))
        .expect("static lease");
    assert_eq!(static_lease["static"], true);
    assert_eq!(static_lease["expiresUnix"], Value::Null);

    // A static client asking for a different address is NAKed.
    let nak = exchange(
        &client,
        dhcp_addr,
        &request(
            MAC_STATIC,
            0x1007,
            Ipv4Addr::new(10, 0, 0, 106),
            server_id,
            "nas",
        ),
    )
    .await;
    assert_eq!(nak.opts().msg_type(), Some(MessageType::Nak));

    // RELEASE removes the active static lease but not the reservation.
    client
        .send_to(
            &release(MAC_STATIC, 0x1008, Ipv4Addr::new(10, 0, 0, 105), server_id),
            dhcp_addr,
        )
        .await
        .expect("release");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let leases = json_of(
        http.get(format!("{base}/api/dhcp/leases"))
            .send()
            .await
            .expect("leases"),
    )
    .await;
    assert!(
        leases
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["mac"] != mac_text(MAC_STATIC)))
    );
    let statics = json_of(
        http.get(format!("{base}/api/dhcp/static-leases"))
            .send()
            .await
            .expect("statics"),
    )
    .await;
    assert_eq!(statics.as_array().expect("array").len(), 1);

    // Restart: settings and the dynamic lease persist, the server rebinds.
    drop(shutdown);
    for _ in 0..80 {
        if let Ok(probe) = UdpSocket::bind(dhcp_addr).await {
            drop(probe);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let api_addr = common::free_tcp_port();
    let base = format!("http://{api_addr}");
    let shutdown = start(&db, api_addr).await;
    let view = wait_for_api(&http, &base).await;
    assert_eq!(view["enabled"], true);
    assert_eq!(view["running"], true);
    assert_eq!(view["listen"], dhcp_addr.to_string());
    let leases = json_of(
        http.get(format!("{base}/api/dhcp/leases"))
            .send()
            .await
            .expect("leases"),
    )
    .await;
    assert!(
        leases
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["mac"] == mac_text(MAC_CLIENT))),
        "dynamic lease survives restart"
    );

    // Disabling stops the socket and the port becomes available again.
    let disabled = json_of(
        http.put(format!("{base}/api/dhcp"))
            .json(&json!({
                "enabled": false,
                "listen": dhcp_addr.to_string(),
                "rangeStart": "",
                "rangeEnd": "",
                "subnetMask": "255.255.255.0",
                "gateway": "",
                "leaseTimeSecs": 3600,
                "dnsServers": [],
            }))
            .send()
            .await
            .expect("disable"),
    )
    .await;
    assert_eq!(disabled["running"], false);
    UdpSocket::bind(dhcp_addr)
        .await
        .expect("disabled DHCP no longer holds its port");

    // Cleanup: remove the reservation through the API, then the state files.
    let deleted = http
        .delete(format!("{base}/api/dhcp/static-leases/{static_id}"))
        .send()
        .await
        .expect("static delete");
    assert!(deleted.status().is_success());
    drop(shutdown);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
}
