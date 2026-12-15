use super::*;

#[test]
fn discover_offers_first_free_address_with_expected_options() {
    let mut core = core();
    let outcome = core.handle(&discover(MAC_A, 1), client_addr(), 1000);
    let bytes = reply_bytes(&outcome);
    assert!(bytes.len() >= v4::MIN_PACKET_SIZE);
    assert!(
        outcome.change.is_none(),
        "an offer must not reserve a lease"
    );
    assert!(core.leases.is_empty());

    let reply = decode(&bytes);
    assert_eq!(reply.opcode(), Opcode::BootReply);
    assert_eq!(reply.xid(), 1);
    assert_eq!(reply.yiaddr(), ip("192.168.1.100"));
    assert_eq!(reply.htype(), HType::Eth);
    assert_eq!(
        reply.opts().msg_type(),
        Some(MessageType::Offer),
        "message type"
    );
    assert_eq!(
        option_address(&reply, v4::OptionCode::ServerIdentifier),
        Some(SERVER)
    );
    assert_eq!(
        option_address(&reply, v4::OptionCode::SubnetMask),
        Some(ip("255.255.255.0"))
    );
    assert_eq!(
        option_ips(&reply, v4::OptionCode::Router),
        vec![ip("192.168.1.1")]
    );
    assert_eq!(
        option_ips(&reply, v4::OptionCode::DomainNameServer),
        vec![ip("1.1.1.1")]
    );
    assert_eq!(
        option_u32(&reply, v4::OptionCode::AddressLeaseTime),
        Some(60)
    );
    assert_eq!(option_u32(&reply, v4::OptionCode::Renewal), Some(30));
    assert_eq!(option_u32(&reply, v4::OptionCode::Rebinding), Some(52));
    assert_eq!(
        outcome.reply.expect("reply").target,
        ReplyTarget::Unicast(ip("192.168.1.100"))
    );
}

#[test]
fn broadcast_flag_and_relay_change_the_reply_target() {
    let mut core = core();
    let outcome = core.handle(&discover_with(MAC_A, 2, None, true), client_addr(), 1000);
    assert_eq!(outcome.reply.expect("reply").target, ReplyTarget::Broadcast);

    let mut relayed = base(MAC_A, 3, MessageType::Discover);
    relayed.set_giaddr(ip("10.0.0.1"));
    let outcome = core.handle(&encode(&relayed), client_addr(), 1000);
    assert_eq!(
        outcome.reply.expect("reply").target,
        ReplyTarget::Relay(ip("10.0.0.1"))
    );
}

#[test]
fn request_acks_and_persists_a_lease_then_renews_it() {
    let mut core = core();
    let outcome = core.handle(
        &request(MAC_A, 4, ip("192.168.1.100"), Some(SERVER)),
        client_addr(),
        1000,
    );
    let reply = decode(&reply_bytes(&outcome));
    assert_eq!(reply.opts().msg_type(), Some(MessageType::Ack));
    assert_eq!(reply.yiaddr(), ip("192.168.1.100"));
    let LeaseChange::Upsert(lease) = upsert(outcome) else {
        panic!("expected upsert");
    };
    assert_eq!(lease.mac, mac_hex(MAC_A));
    assert_eq!(lease.ip, ip("192.168.1.100"));
    assert_eq!(lease.expires_unix, Some(1060));
    assert!(!lease.is_static);
    assert_eq!(core.leases.len(), 1);

    // A duplicate request is idempotent and refreshes the expiry.
    let outcome = core.handle(
        &request(MAC_A, 5, ip("192.168.1.100"), Some(SERVER)),
        client_addr(),
        1030,
    );
    let LeaseChange::Upsert(lease) = upsert(outcome) else {
        panic!("expected upsert");
    };
    assert_eq!(lease.expires_unix, Some(1090));
    assert_eq!(core.leases.len(), 1);

    // A renewal without option 50 uses ciaddr.
    let outcome = core.handle(&renew(MAC_A, 6, ip("192.168.1.100")), client_addr(), 1040);
    let reply = decode(&reply_bytes(&outcome));
    assert_eq!(reply.opts().msg_type(), Some(MessageType::Ack));
    assert_eq!(reply.yiaddr(), ip("192.168.1.100"));
}

#[test]
fn request_for_another_server_is_silently_ignored() {
    let mut core = core();
    let outcome = core.handle(
        &request(MAC_A, 7, ip("192.168.1.100"), Some(ip("192.168.1.99"))),
        client_addr(),
        1000,
    );
    assert!(outcome.reply.is_none());
    assert!(outcome.change.is_none());
    assert!(core.leases.is_empty());
}

#[test]
fn invalid_or_unavailable_requests_are_naked() {
    let mut core = core();
    for (now, requested) in [
        (1000, ip("192.168.1.250")), // outside the pool
        (1000, ip("192.168.1.1")),   // the gateway
        (1000, ip("10.0.0.5")),      // another subnet
    ] {
        let outcome = core.handle(
            &request(MAC_A, 8, requested, Some(SERVER)),
            client_addr(),
            now,
        );
        let reply = decode(&reply_bytes(&outcome));
        assert_eq!(
            reply.opts().msg_type(),
            Some(MessageType::Nak),
            "{requested}"
        );
        assert_eq!(reply.yiaddr(), Ipv4Addr::UNSPECIFIED);
        assert_eq!(outcome.reply.expect("reply").target, ReplyTarget::Broadcast);
        assert!(outcome.change.is_none());
    }

    // Address leased to another client: NAK for the second MAC.
    let _ = core.handle(
        &request(MAC_A, 9, ip("192.168.1.100"), Some(SERVER)),
        client_addr(),
        1000,
    );
    let outcome = core.handle(
        &request(MAC_B, 10, ip("192.168.1.100"), Some(SERVER)),
        client_addr(),
        1010,
    );
    let reply = decode(&reply_bytes(&outcome));
    assert_eq!(reply.opts().msg_type(), Some(MessageType::Nak));
    assert_eq!(core.leases.len(), 1);
}

#[test]
fn requested_ip_outside_pool_falls_back_to_an_offer_from_the_pool() {
    let mut core = core();
    let outcome = core.handle(
        &discover_with(MAC_A, 11, Some(ip("10.0.0.5")), false),
        client_addr(),
        1000,
    );
    let reply = decode(&reply_bytes(&outcome));
    assert_eq!(reply.yiaddr(), ip("192.168.1.100"));

    let outcome = core.handle(
        &discover_with(MAC_A, 12, Some(ip("192.168.1.105")), false),
        client_addr(),
        1000,
    );
    assert_eq!(decode(&reply_bytes(&outcome)).yiaddr(), ip("192.168.1.105"));
}

#[test]
fn expired_leases_are_reused_after_pruning() {
    let mut core = core();
    let _ = core.handle(
        &request(MAC_A, 13, ip("192.168.1.100"), Some(SERVER)),
        client_addr(),
        1000,
    );
    // Lease expired at 1060; the next client may take the address.
    let outcome = core.handle(&discover(MAC_B, 14), client_addr(), 2000);
    assert_eq!(decode(&reply_bytes(&outcome)).yiaddr(), ip("192.168.1.100"));
    let outcome = core.handle(
        &request(MAC_B, 15, ip("192.168.1.100"), Some(SERVER)),
        client_addr(),
        2000,
    );
    let reply = decode(&reply_bytes(&outcome));
    assert_eq!(reply.opts().msg_type(), Some(MessageType::Ack));
    let LeaseChange::Upsert(lease) = upsert(outcome) else {
        panic!("expected upsert");
    };
    assert_eq!(lease.mac, mac_hex(MAC_B));
    assert_eq!(core.leases.len(), 1);
}

#[test]
fn static_reservations_win_and_reject_other_addresses() {
    let mut core = DhcpCore::new(
        settings(),
        SERVER,
        Vec::new(),
        vec![static_lease(
            "aa:bb:cc:dd:ee:0a",
            "192.168.1.105",
            Some("nas"),
        )],
        Vec::new(),
    );
    let outcome = core.handle(&discover(MAC_A, 16), client_addr(), 1000);
    assert_eq!(decode(&reply_bytes(&outcome)).yiaddr(), ip("192.168.1.105"));

    let outcome = core.handle(
        &request(MAC_A, 17, ip("192.168.1.105"), Some(SERVER)),
        client_addr(),
        1000,
    );
    let reply = decode(&reply_bytes(&outcome));
    assert_eq!(reply.opts().msg_type(), Some(MessageType::Ack));
    let LeaseChange::Upsert(lease) = upsert(outcome) else {
        panic!("expected upsert");
    };
    assert!(lease.is_static);
    assert_eq!(lease.expires_unix, None);
    assert_eq!(lease.hostname.as_deref(), Some("nas"));

    let outcome = core.handle(
        &request(MAC_A, 18, ip("192.168.1.106"), Some(SERVER)),
        client_addr(),
        1000,
    );
    assert_eq!(
        decode(&reply_bytes(&outcome)).opts().msg_type(),
        Some(MessageType::Nak)
    );

    // Another client is never offered the reservation.
    let outcome = core.handle(&discover(MAC_B, 19), client_addr(), 1000);
    assert_eq!(decode(&reply_bytes(&outcome)).yiaddr(), ip("192.168.1.100"));
    let outcome = core.handle(
        &request(MAC_B, 20, ip("192.168.1.105"), Some(SERVER)),
        client_addr(),
        1000,
    );
    assert_eq!(
        decode(&reply_bytes(&outcome)).opts().msg_type(),
        Some(MessageType::Nak)
    );
}

#[test]
fn static_reservation_hostname_yields_to_configured_name_only() {
    let mut core = DhcpCore::new(
        settings(),
        SERVER,
        Vec::new(),
        vec![static_lease("aa:bb:cc:dd:ee:0a", "192.168.1.105", None)],
        Vec::new(),
    );
    let mut message = base(MAC_A, 21, MessageType::Request);
    message
        .opts_mut()
        .insert(DhcpOption::RequestedIpAddress(ip("192.168.1.105")));
    message
        .opts_mut()
        .insert(DhcpOption::ServerIdentifier(SERVER));
    message
        .opts_mut()
        .insert(DhcpOption::Hostname("  nintendo-switch \u{7}".into()));
    let outcome = core.handle(&encode(&message), client_addr(), 1000);
    let LeaseChange::Upsert(lease) = upsert(outcome) else {
        panic!("expected upsert");
    };
    assert_eq!(lease.hostname.as_deref(), Some("nintendo-switch"));
}

#[test]
fn release_deletes_the_lease_without_a_reply() {
    let mut core = core();
    let _ = core.handle(
        &request(MAC_A, 22, ip("192.168.1.100"), Some(SERVER)),
        client_addr(),
        1000,
    );
    let outcome = core.handle(
        &release(MAC_A, 23, ip("192.168.1.100"), SERVER),
        client_addr(),
        1010,
    );
    assert!(outcome.reply.is_none());
    assert_eq!(outcome.change, Some(LeaseChange::DeleteMac(mac_hex(MAC_A))));
    assert!(core.leases.is_empty());

    // Unknown lease and wrong server id are silent no-ops.
    let outcome = core.handle(
        &release(MAC_B, 24, ip("192.168.1.101"), SERVER),
        client_addr(),
        1020,
    );
    assert!(outcome.change.is_none());
}

#[test]
fn decline_marks_the_address_and_avoids_it() {
    let mut core = core();
    let outcome = core.handle(&discover(MAC_A, 25), client_addr(), 1000);
    assert_eq!(decode(&reply_bytes(&outcome)).yiaddr(), ip("192.168.1.100"));
    let outcome = core.handle(
        &request(MAC_A, 251, ip("192.168.1.100"), Some(SERVER)),
        client_addr(),
        1000,
    );
    assert_eq!(
        decode(&reply_bytes(&outcome)).opts().msg_type(),
        Some(MessageType::Ack)
    );

    let outcome = core.handle(
        &decline(MAC_A, 26, ip("192.168.1.100")),
        client_addr(),
        1000,
    );
    assert!(outcome.reply.is_none());
    assert_eq!(
        outcome.change,
        Some(LeaseChange::Decline {
            ip: ip("192.168.1.100"),
            at: 1000
        })
    );

    let outcome = core.handle(&discover(MAC_A, 27), client_addr(), 1001);
    assert_eq!(decode(&reply_bytes(&outcome)).yiaddr(), ip("192.168.1.101"));

    // After the cooldown the address is offered again.
    let outcome = core.handle(&discover(MAC_A, 28), client_addr(), 5000);
    assert_eq!(decode(&reply_bytes(&outcome)).yiaddr(), ip("192.168.1.100"));
}

#[test]
fn decline_requires_the_same_client_mac_lease_or_static() {
    let mut core = core();
    let outcome = core.handle(
        &request(MAC_A, 260, ip("192.168.1.100"), Some(SERVER)),
        client_addr(),
        1000,
    );
    assert_eq!(
        decode(&reply_bytes(&outcome)).opts().msg_type(),
        Some(MessageType::Ack)
    );

    // Another client cannot decline A's lease, nor an unleased pool address.
    for (mac, address) in [
        (MAC_B, "192.168.1.100"),
        (MAC_B, "192.168.1.101"),
        (MAC_A, "192.168.1.102"),
    ] {
        let outcome = core.handle(&decline(mac, 261, ip(address)), client_addr(), 1000);
        assert!(outcome.reply.is_none());
        assert!(outcome.change.is_none(), "{address} must not be declined");
    }
    assert!(core.declined.is_empty());
    assert!(
        core.leases
            .iter()
            .any(|lease| lease.mac == mac_hex(MAC_A) && lease.ip == ip("192.168.1.100"))
    );

    // Static reservations can only be declined by their matching MAC/IP.
    let mut core = DhcpCore::new(
        settings(),
        SERVER,
        Vec::new(),
        vec![static_lease(
            "aa:bb:cc:dd:ee:0a",
            "192.168.1.105",
            Some("nas"),
        )],
        Vec::new(),
    );
    let outcome = core.handle(
        &decline(MAC_B, 262, ip("192.168.1.105")),
        client_addr(),
        1000,
    );
    assert!(outcome.change.is_none());
    let outcome = core.handle(
        &decline(MAC_A, 263, ip("192.168.1.105")),
        client_addr(),
        1000,
    );
    assert_eq!(
        outcome.change,
        Some(LeaseChange::Decline {
            ip: ip("192.168.1.105"),
            at: 1000
        })
    );
}

#[test]
fn inform_acks_options_without_a_lease() {
    let mut core = core();
    let outcome = core.handle(
        &inform(MAC_A, 29, ip("192.168.1.50")),
        SocketAddr::from((ip("192.168.1.50"), 68)),
        1000,
    );
    let reply = decode(&reply_bytes(&outcome));
    assert_eq!(reply.opts().msg_type(), Some(MessageType::Ack));
    assert_eq!(reply.yiaddr(), Ipv4Addr::UNSPECIFIED);
    assert_eq!(option_u32(&reply, v4::OptionCode::AddressLeaseTime), None);
    assert_eq!(option_u32(&reply, v4::OptionCode::Renewal), None);
    assert_eq!(
        option_address(&reply, v4::OptionCode::SubnetMask),
        Some(ip("255.255.255.0"))
    );
    assert!(outcome.change.is_none());
    assert_eq!(
        outcome.reply.expect("reply").target,
        ReplyTarget::Unicast(ip("192.168.1.50"))
    );

    // No ciaddr: the source address is used for the reply.
    let outcome = core.handle(
        &inform(MAC_A, 30, Ipv4Addr::UNSPECIFIED),
        SocketAddr::from((ip("192.168.1.60"), 68)),
        1000,
    );
    assert_eq!(
        outcome.reply.expect("reply").target,
        ReplyTarget::Unicast(ip("192.168.1.60"))
    );
}

#[test]
fn empty_dns_list_advertises_the_server_identifier() {
    let mut input = input();
    input.dns_servers.clear();
    let mut core = DhcpCore::new(
        DhcpSettings::from_input(&input).expect("settings"),
        SERVER,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let outcome = core.handle(&discover(MAC_A, 31), client_addr(), 1000);
    let reply = decode(&reply_bytes(&outcome));
    assert_eq!(
        option_ips(&reply, v4::OptionCode::DomainNameServer),
        vec![SERVER]
    );
}
