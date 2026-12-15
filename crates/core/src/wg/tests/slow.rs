//! Concurrency test for the WireGuard DNS resolver fan-out.

use super::*;

struct SlowResolver;

#[async_trait::async_trait]
impl DnsResolver for SlowResolver {
    async fn resolve(&self, query: &[u8], _client: Ipv4Addr) -> Option<Vec<u8>> {
        let parsed = Message::from_vec(query).ok()?;
        let name = parsed.queries.first()?.name().to_string();
        let slow = name.starts_with("slow.");
        if slow {
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        let mut response = Message::response(parsed.metadata.id, OpCode::Query);
        for query in &parsed.queries {
            response.add_query(query.clone());
        }
        let ip = if slow {
            Ipv4Addr::new(203, 0, 113, 77)
        } else {
            ANSWER_IP
        };
        response.add_answer(Record::from_rdata(
            Name::from_ascii(&name).unwrap(),
            60,
            RData::A(A(ip)),
        ));
        response.to_vec().ok()
    }
}

#[tokio::test]
async fn slow_resolution_does_not_block_other_queries() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (peers_tx, peers_rx) = watch::channel(vec![WgPeer {
        public_key: public_key(CLIENT_KEY),
        tunnel_ip: CLIENT_TUNNEL_IP,
        keepalive_secs: Some(25),
    }]);
    let (shutdown, rx) = oneshot::channel::<()>();
    let resolver: Arc<dyn DnsResolver> = Arc::new(SlowResolver);
    let config = WgConfig {
        dns_ip: DNS_IP,
        private_key: SERVER_KEY,
    };
    let task = tokio::spawn(async move {
        serve(socket, resolver, config, peers_rx, async move {
            let _ = rx.await;
        })
        .await
    });

    let mut client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client_tun = Tunn::new(
        StaticSecret::from(CLIENT_KEY),
        PublicKey::from(public_key(SERVER_KEY)),
        None,
        None,
        7,
        None,
    );
    handshake(&mut client_socket, &mut client_tun, addr).await;

    let slow = dns_query_packet_named(0x1001, "slow.example.test.");
    let fast = dns_query_packet_named(0x1002, "fast.example.test.");
    send_inner(&client_socket, &mut client_tun, addr, &slow).await;
    let started = Instant::now();
    send_inner(&client_socket, &mut client_tun, addr, &fast).await;

    let mut out = vec![0u8; 4096];
    let mut input = vec![0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(2);
    let (mut fast_at, mut slow_at) = (None, None);
    while (fast_at.is_none() || slow_at.is_none()) && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let Ok(Ok((len, from))) = timeout(remaining, client_socket.recv_from(&mut input)).await
        else {
            break;
        };
        if from != addr {
            continue;
        }
        match client_tun.decapsulate(None, &input[..len], &mut out) {
            TunnResult::WriteToTunnelV4(packet, _) => {
                let sliced = SlicedPacket::from_ip(packet).expect("reply is not IP");
                let Some(TransportSlice::Udp(udp)) = sliced.transport else {
                    panic!("reply is not UDP");
                };
                let message = Message::from_vec(udp.payload()).expect("reply is not DNS");
                match message.metadata.id {
                    0x1001 => slow_at = Some(started.elapsed()),
                    0x1002 => fast_at = Some(started.elapsed()),
                    _ => {}
                }
            }
            TunnResult::WriteToNetwork(packet) => {
                client_socket.send_to(packet, addr).await.unwrap();
            }
            _ => {}
        }
    }
    let fast_at = fast_at.expect("fast query must be answered");
    let slow_at = slow_at.expect("slow query must finish");
    assert!(
        fast_at < Duration::from_millis(300),
        "fast query was blocked by slow resolution: {fast_at:?}"
    );
    assert!(
        slow_at >= Duration::from_millis(500),
        "slow query returned before its resolver finished: {slow_at:?}"
    );

    let _ = peers_tx;
    let _ = shutdown.send(());
    let result = timeout(Duration::from_secs(2), task)
        .await
        .expect("serve did not stop")
        .expect("serve panicked");
    result.expect("serve returned an error");
}
