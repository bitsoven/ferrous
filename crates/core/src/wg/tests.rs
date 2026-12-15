use super::*;

use std::sync::Mutex;
use std::time::Instant;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;

const SERVER_KEY: [u8; 32] = [7u8; 32];
const CLIENT_KEY: [u8; 32] = [9u8; 32];
const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);
const CLIENT_TUNNEL_IP: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 2);
const ANSWER_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

fn public_key(private: [u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(private)).to_bytes()
}

struct FakeResolver {
    calls: Mutex<Vec<(Vec<u8>, Ipv4Addr)>>,
}

impl FakeResolver {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<(Vec<u8>, Ipv4Addr)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl DnsResolver for FakeResolver {
    async fn resolve(&self, query: &[u8], client: Ipv4Addr) -> Option<Vec<u8>> {
        self.calls.lock().unwrap().push((query.to_vec(), client));
        let parsed = Message::from_vec(query).ok()?;
        let mut response = Message::response(parsed.metadata.id, OpCode::Query);
        for query in &parsed.queries {
            response.add_query(query.clone());
        }
        response.add_answer(Record::from_rdata(
            Name::from_ascii("example.test.").unwrap(),
            60,
            RData::A(A(ANSWER_IP)),
        ));
        response.to_vec().ok()
    }
}

struct TestServer {
    addr: SocketAddr,
    handler: Arc<FakeResolver>,
    _peers: watch::Sender<Vec<WgPeer>>,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), String>>,
}

async fn start_server(peer_public: [u8; 32]) -> TestServer {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let handler = FakeResolver::new();
    let config = WgConfig {
        dns_ip: DNS_IP,
        private_key: SERVER_KEY,
    };
    let (peers_tx, peers_rx) = watch::channel(vec![WgPeer {
        public_key: peer_public,
        tunnel_ip: CLIENT_TUNNEL_IP,
        keepalive_secs: Some(25),
    }]);
    let (shutdown, rx) = oneshot::channel::<()>();
    let resolver: Arc<dyn DnsResolver> = handler.clone();
    let task = tokio::spawn(serve(socket, resolver, config, peers_rx, async move {
        let _ = rx.await;
    }));
    TestServer {
        addr,
        handler,
        _peers: peers_tx,
        shutdown: Some(shutdown),
        task,
    }
}

impl TestServer {
    async fn stop(mut self) {
        let _ = self.shutdown.take().unwrap().send(());
        let result = timeout(Duration::from_secs(2), self.task)
            .await
            .expect("serve did not stop after shutdown")
            .expect("serve task panicked");
        result.expect("serve returned an error");
    }
}

/// Drives the client Tunn through init -> response -> keepalive, resending the init while
/// the server may still be binding its socket.
async fn handshake(client: &mut UdpSocket, tun: &mut Tunn, server: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut out = vec![0u8; 2048];
    let mut input = vec![0u8; 2048];
    let mut force_resend = false;
    loop {
        assert!(Instant::now() < deadline, "handshake timed out");
        match tun.format_handshake_initiation(&mut out, force_resend) {
            TunnResult::WriteToNetwork(packet) => {
                client.send_to(packet, server).await.unwrap();
            }
            TunnResult::Done => {}
            other => panic!("unexpected handshake initiation result: {other:?}"),
        }
        force_resend = true;
        let wait_until = (Instant::now() + Duration::from_millis(50)).min(deadline);
        loop {
            let remaining = wait_until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let Ok(Ok((len, from))) = timeout(remaining, client.recv_from(&mut input)).await else {
                break;
            };
            assert_eq!(from, server);
            match tun.decapsulate(None, &input[..len], &mut out) {
                TunnResult::WriteToNetwork(keepalive) => {
                    client.send_to(keepalive, server).await.unwrap();
                    loop {
                        match tun.decapsulate(None, &[], &mut out) {
                            TunnResult::WriteToNetwork(packet) => {
                                client.send_to(packet, server).await.unwrap();
                            }
                            TunnResult::Err(e) => panic!("client queue flush failed: {e:?}"),
                            _ => break,
                        }
                    }
                    return;
                }
                TunnResult::Err(_) | TunnResult::Done => continue,
                other => panic!("unexpected handshake response result: {other:?}"),
            }
        }
    }
}

fn dns_query_packet(id: u16) -> Vec<u8> {
    dns_query_packet_named(id, "example.test.")
}

fn dns_query_packet_named(id: u16, name: &str) -> Vec<u8> {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let query = message.to_vec().unwrap();
    let builder =
        PacketBuilder::ipv4(CLIENT_TUNNEL_IP.octets(), DNS_IP.octets(), 64).udp(53_000, 53);
    let mut packet = Vec::with_capacity(builder.size(query.len()));
    builder.write(&mut packet, &query).unwrap();
    packet
}

async fn send_inner(client: &UdpSocket, tun: &mut Tunn, server: SocketAddr, inner: &[u8]) {
    let mut out = vec![0u8; 2048];
    match tun.encapsulate(inner, &mut out) {
        TunnResult::WriteToNetwork(packet) => {
            client.send_to(packet, server).await.unwrap();
        }
        other => panic!("unexpected encapsulate result: {other:?}"),
    }
}

fn ipv4_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let builder = PacketBuilder::ipv4(src.octets(), dst.octets(), 64).udp(src_port, dst_port);
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, payload).unwrap();
    packet
}

async fn send_query(
    client: &mut UdpSocket,
    tun: &mut Tunn,
    server: SocketAddr,
    inner: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; 2048];
    let mut input = vec![0u8; 2048];
    match tun.encapsulate(inner, &mut out) {
        TunnResult::WriteToNetwork(packet) => {
            client.send_to(packet, server).await.unwrap();
        }
        other => panic!("unexpected encapsulate result: {other:?}"),
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "timed out waiting for DNS reply");
        let (len, from) = timeout(remaining, client.recv_from(&mut input))
            .await
            .expect("timed out waiting for DNS reply")
            .unwrap();
        assert_eq!(from, server);
        match tun.decapsulate(None, &input[..len], &mut out) {
            TunnResult::WriteToTunnelV4(packet, _) => return packet.to_vec(),
            TunnResult::WriteToNetwork(packet) => {
                client.send_to(packet, server).await.unwrap();
            }
            TunnResult::Err(_) | TunnResult::Done => {}
            other => panic!("unexpected decapsulate result: {other:?}"),
        }
    }
}

fn assert_dns_reply(inner: &[u8], expected_id: u16, expected_port: u16) {
    let sliced = SlicedPacket::from_ip(inner).expect("reply is not IP");
    let Some(NetSlice::Ipv4(ip)) = sliced.net else {
        panic!("reply is not IPv4");
    };
    assert_eq!(ip.header().source_addr(), DNS_IP);
    assert_eq!(ip.header().destination_addr(), CLIENT_TUNNEL_IP);
    let Some(TransportSlice::Udp(udp)) = sliced.transport else {
        panic!("reply is not UDP");
    };
    assert_eq!(udp.source_port(), 53);
    assert_eq!(udp.destination_port(), expected_port);
    let message = Message::from_vec(udp.payload()).expect("reply is not a DNS message");
    assert_eq!(message.metadata.id, expected_id);
    assert_eq!(message.metadata.message_type, MessageType::Response);
    assert!(
        message
            .answers
            .iter()
            .any(|record| matches!(&record.data, RData::A(ip) if ip.0 == ANSWER_IP)),
        "answer IP {ANSWER_IP} missing from {:?}",
        message.answers
    );
}

#[tokio::test]
async fn handshake_and_dns_round_trip() {
    let server = start_server(public_key(CLIENT_KEY)).await;
    let mut client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client_tun = Tunn::new(
        StaticSecret::from(CLIENT_KEY),
        PublicKey::from(public_key(SERVER_KEY)),
        None,
        None,
        42,
        None,
    );
    handshake(&mut client_socket, &mut client_tun, server.addr).await;

    let query = dns_query_packet(0x1234);
    let reply = send_query(&mut client_socket, &mut client_tun, server.addr, &query).await;
    assert_dns_reply(&reply, 0x1234, 53_000);

    // Non-DNS traffic to the tunnel is dropped silently.
    for dropped in [
        ipv4_udp_packet(CLIENT_TUNNEL_IP, DNS_IP, 53_001, 53_535, b"not dns"),
        ipv4_udp_packet(
            CLIENT_TUNNEL_IP,
            Ipv4Addr::new(10, 64, 0, 99),
            53_001,
            53,
            b"wrong dst",
        ),
    ] {
        let mut out = vec![0u8; 2048];
        let mut input = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(packet) = client_tun.encapsulate(&dropped, &mut out) else {
            panic!("client could not encapsulate dropped packet");
        };
        client_socket.send_to(packet, server.addr).await.unwrap();
        assert!(
            timeout(
                Duration::from_millis(100),
                client_socket.recv_from(&mut input)
            )
            .await
            .is_err(),
            "server answered a non-DNS packet"
        );
    }
    assert_eq!(server.handler.calls().len(), 1);

    // A second query still works after the drops.
    let query = dns_query_packet(0x5678);
    let reply = send_query(&mut client_socket, &mut client_tun, server.addr, &query).await;
    assert_dns_reply(&reply, 0x5678, 53_000);

    let calls = server.handler.calls();
    assert_eq!(calls.len(), 2);
    for (query, client) in &calls {
        assert_eq!(*client, CLIENT_TUNNEL_IP);
        let message = Message::from_vec(query).expect("handler received malformed DNS query");
        assert_eq!(message.queries.len(), 1);
        assert_eq!(message.queries[0].query_type(), RecordType::A);
    }
    assert_eq!(Message::from_vec(&calls[0].0).unwrap().metadata.id, 0x1234);
    assert_eq!(Message::from_vec(&calls[1].0).unwrap().metadata.id, 0x5678);

    server.stop().await;
}

#[tokio::test]
async fn unknown_peer_is_ignored() {
    let server = start_server(public_key(CLIENT_KEY)).await;
    let mut good_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut good_tun = Tunn::new(
        StaticSecret::from(CLIENT_KEY),
        PublicKey::from(public_key(SERVER_KEY)),
        None,
        None,
        1,
        None,
    );
    handshake(&mut good_socket, &mut good_tun, server.addr).await;

    let rogue_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rogue_tun = Tunn::new(
        StaticSecret::from([0x55u8; 32]),
        PublicKey::from(public_key(SERVER_KEY)),
        None,
        None,
        2,
        None,
    );
    let mut out = vec![0u8; 2048];
    let mut input = vec![0u8; 2048];

    // A handshake initiation from a key the server does not know gets no reply.
    let TunnResult::WriteToNetwork(init) = rogue_tun.format_handshake_initiation(&mut out, false)
    else {
        panic!("rogue client could not build a handshake initiation");
    };
    rogue_socket.send_to(init, server.addr).await.unwrap();
    assert!(
        timeout(
            Duration::from_millis(150),
            rogue_socket.recv_from(&mut input)
        )
        .await
        .is_err(),
        "server answered an unknown peer"
    );

    // A queued data packet is sent as another handshake init; it is ignored too.
    let query = dns_query_packet(0x2222);
    match rogue_tun.encapsulate(&query, &mut out) {
        TunnResult::WriteToNetwork(queued) => {
            rogue_socket.send_to(queued, server.addr).await.unwrap();
        }
        TunnResult::Done => {
            let TunnResult::WriteToNetwork(queued) =
                rogue_tun.format_handshake_initiation(&mut out, true)
            else {
                panic!("rogue client could not resend its handshake initiation");
            };
            rogue_socket.send_to(queued, server.addr).await.unwrap();
        }
        other => panic!("unexpected rogue encapsulate result: {other:?}"),
    }
    // Empty and short datagrams must be ignored without panicking.
    for junk in [&[][..], &[0u8, 1, 2][..], &[4u8, 0, 0, 0][..]] {
        rogue_socket.send_to(junk, server.addr).await.unwrap();
    }
    assert!(
        timeout(
            Duration::from_millis(150),
            rogue_socket.recv_from(&mut input)
        )
        .await
        .is_err(),
        "server answered an unknown peer"
    );
    assert!(
        server.handler.calls().is_empty(),
        "rogue peer reached the resolver"
    );

    // The valid peer still works on the same server instance.
    let query = dns_query_packet(0x4321);
    let reply = send_query(&mut good_socket, &mut good_tun, server.addr, &query).await;
    assert_dns_reply(&reply, 0x4321, 53_000);
    let calls = server.handler.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, CLIENT_TUNNEL_IP);

    server.stop().await;
}

mod slow;

#[test]
fn parse_key_accepts_base64_and_hex_and_rejects_junk() {
    let key: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3));
    let base64 = base64::engine::general_purpose::STANDARD.encode(key);
    assert_eq!(base64.len(), 44);
    assert_eq!(parse_key(&base64).unwrap(), key);
    assert_eq!(parse_key(&format!("  {base64}\n")).unwrap(), key);

    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex.len(), 64);
    assert_eq!(parse_key(&hex).unwrap(), key);
    assert_eq!(parse_key(&hex.to_uppercase()).unwrap(), key);

    let bad = vec![
        String::new(),
        "   ".to_string(),
        "not a key".to_string(),
        "abcd".to_string(),
        "zz".repeat(32),
        hex[..62].to_string(),
        format!("{hex}00"),
        base64[..43].to_string(),
        base64.trim_end_matches('=').to_string(),
        base64::engine::general_purpose::STANDARD.encode([0u8; 31]),
        base64::engine::general_purpose::STANDARD.encode([0u8; 33]),
    ];
    for junk in bad {
        assert!(parse_key(&junk).is_err(), "accepted junk key: {junk:?}");
    }
}
