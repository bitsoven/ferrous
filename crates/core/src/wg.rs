//! Userspace WireGuard endpoint that only serves DNS over the tunnel.

use std::collections::HashMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use etherparse::{NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval};

const MAX_DATAGRAM: usize = 65_536;
/// WireGuard data packet header (16 bytes) plus Poly1305 tag (16 bytes).
const WG_DATA_OVERHEAD: usize = 32;
/// Largest IPv4 UDP payload (65_507) minus WireGuard and inner IPv4/UDP headers, so the
/// encapsulated reply still fits in one UDP datagram.
const MAX_DNS_REPLY: usize = 65_507 - WG_DATA_OVERHEAD - 20 - 8;
const TIMER_TICK: Duration = Duration::from_millis(250);
/// Upper bound on in-flight upstream resolutions spawned by the tunnel.
const MAX_RESOLVE_TASKS: usize = 32;
/// Bounded reply queue between resolver tasks and the endpoint loop.
const REPLY_QUEUE: usize = 64;

/// One authenticated peer (a phone with the WireGuard app).
#[derive(Debug, Clone)]
pub(crate) struct WgPeer {
    pub public_key: [u8; 32],
    /// Virtual IP inside the tunnel; DNS queries are answered for this identity.
    pub tunnel_ip: Ipv4Addr,
    pub keepalive_secs: Option<u16>,
}

#[derive(Debug, Clone)]
pub(crate) struct WgConfig {
    /// Virtual DNS address clients send queries to (e.g. 10.64.0.1).
    pub dns_ip: Ipv4Addr,
    pub private_key: [u8; 32],
}

/// Public key for a private key (both raw 32-byte x25519 values).
pub(crate) fn public_key(private: [u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(private)).to_bytes()
}

/// WireGuard presentation form (standard base64 with padding).
pub(crate) fn encode_key(key: [u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(key)
}

/// Fresh client key pair: (private, public).
pub(crate) fn generate_keypair() -> Result<([u8; 32], [u8; 32]), String> {
    let mut private = [0u8; 32];
    getrandom::fill(&mut private).map_err(|err| format!("random key: {err}"))?;
    Ok((private, public_key(private)))
}

/// Base64 (standard, with padding) or 64-char hex WireGuard key.
pub(crate) fn parse_key(text: &str) -> Result<[u8; 32], String> {
    let text = text.trim();
    if text.len() == 64
        && let Some(key) = decode_hex(text)
    {
        return Ok(key);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| "invalid WireGuard key: expected padded base64 or 64-char hex".to_owned())?;
    decoded
        .try_into()
        .map_err(|_| "invalid WireGuard key: expected 32 bytes".to_owned())
}

fn decode_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut key = [0u8; 32];
    for (index, dst) in key.iter_mut().enumerate() {
        let hi = (bytes[2 * index] as char).to_digit(16)?;
        let lo = (bytes[2 * index + 1] as char).to_digit(16)?;
        *dst = ((hi << 4) | lo) as u8;
    }
    Some(key)
}

/// Answers one DNS query for `client`; None means drop (malformed/denied).
#[async_trait::async_trait]
pub(crate) trait DnsResolver: Send + Sync + 'static {
    async fn resolve(&self, query: &[u8], client: Ipv4Addr) -> Option<Vec<u8>>;
}

struct Peer {
    tun: Tunn,
    tunnel_ip: Ipv4Addr,
    addr: Option<SocketAddr>,
}

enum Decapped {
    Done,
    Err,
    Network(Vec<u8>),
    TunnelV4(Vec<u8>),
    TunnelV6,
}

fn build_peers(private_key: [u8; 32], peers: &[WgPeer]) -> Vec<Peer> {
    peers
        .iter()
        .enumerate()
        .map(|(idx, peer)| Peer {
            tun: Tunn::new(
                StaticSecret::from(private_key),
                PublicKey::from(peer.public_key),
                None,
                peer.keepalive_secs,
                idx as u32 + 1,
                None,
            ),
            tunnel_ip: peer.tunnel_ip,
            addr: None,
        })
        .collect()
}

fn decapsulate(peer: &mut Peer, src: SocketAddr, datagram: &[u8], buf: &mut [u8]) -> Decapped {
    match peer.tun.decapsulate(Some(src.ip()), datagram, buf) {
        TunnResult::Done => Decapped::Done,
        TunnResult::Err(e) => {
            tracing::debug!(error = ?e, %src, "wireguard: decapsulate failed");
            Decapped::Err
        }
        TunnResult::WriteToNetwork(packet) => Decapped::Network(packet.to_vec()),
        TunnResult::WriteToTunnelV4(packet, _) => Decapped::TunnelV4(packet.to_vec()),
        TunnResult::WriteToTunnelV6(..) => Decapped::TunnelV6,
    }
}

fn bind_peer(addrs: &mut HashMap<SocketAddr, usize>, peer: &mut Peer, idx: usize, src: SocketAddr) {
    if let Some(old) = peer.addr.replace(src)
        && old != src
        && addrs.get(&old) == Some(&idx)
    {
        addrs.remove(&old);
    }
    addrs.insert(src, idx);
}

/// Returns the DNS payload, source IP and source port of an IPv4/UDP packet to `dns_ip:53`.
fn dns_query(packet: &[u8], dns_ip: Ipv4Addr) -> Option<(&[u8], Ipv4Addr, u16)> {
    let sliced = SlicedPacket::from_ip(packet).ok()?;
    let NetSlice::Ipv4(ip) = sliced.net? else {
        return None;
    };
    if ip.is_payload_fragmented() {
        return None;
    }
    let TransportSlice::Udp(udp) = sliced.transport? else {
        return None;
    };
    let header = ip.header();
    if header.destination_addr() != dns_ip || udp.destination_port() != 53 {
        return None;
    }
    Some((udp.payload(), header.source_addr(), udp.source_port()))
}

fn dns_reply(
    dns_ip: Ipv4Addr,
    client_ip: Ipv4Addr,
    client_port: u16,
    dns: &[u8],
) -> Option<Vec<u8>> {
    if dns.len() > MAX_DNS_REPLY {
        return None;
    }
    let builder = PacketBuilder::ipv4(dns_ip.octets(), client_ip.octets(), 64).udp(53, client_port);
    let mut packet = Vec::with_capacity(builder.size(dns.len()));
    builder.write(&mut packet, dns).ok()?;
    Some(packet)
}

async fn send_to(socket: &UdpSocket, packet: &[u8], addr: SocketAddr) {
    if let Err(e) = socket.send_to(packet, addr).await {
        tracing::debug!(error = %e, %addr, "wireguard: send failed");
    }
}

struct DnsReply {
    generation: u64,
    peer_idx: usize,
    tunnel_ip: Ipv4Addr,
    src: SocketAddr,
    client_ip: Ipv4Addr,
    client_port: u16,
    answer: Vec<u8>,
}

/// Runs until `shutdown` resolves, using the already-bound `socket`.
pub(crate) async fn serve<F>(
    socket: UdpSocket,
    handler: Arc<dyn DnsResolver>,
    config: WgConfig,
    mut peers_rx: watch::Receiver<Vec<WgPeer>>,
    shutdown: F,
) -> Result<(), String>
where
    F: Future<Output = ()> + Send,
{
    let mut peers = build_peers(config.private_key, &peers_rx.borrow());
    let mut addrs: HashMap<SocketAddr, usize> = HashMap::new();
    let mut recv_buf = vec![0u8; MAX_DATAGRAM];
    let mut decap_buf = vec![0u8; MAX_DATAGRAM];
    let mut encap_buf = vec![0u8; MAX_DATAGRAM];

    let mut peers_reloadable = true;
    let mut generation = 0u64;
    let mut ticker = interval(TIMER_TICK);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    tokio::pin!(shutdown);

    let permits = Arc::new(Semaphore::new(MAX_RESOLVE_TASKS));
    let (reply_tx, mut reply_rx) = mpsc::channel::<DnsReply>(REPLY_QUEUE);
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            changed = peers_rx.changed(), if peers_reloadable => {
                if changed.is_err() {
                    // The registry is gone (shutdown in progress); stop watching.
                    peers_reloadable = false;
                } else {
                    peers = build_peers(config.private_key, &peers_rx.borrow());
                    addrs.clear();
                    generation = generation.wrapping_add(1);
                    tracing::info!(peers = peers.len(), "wireguard peers reloaded");
                }
            }
            _ = ticker.tick() => {
                for peer in &mut peers {
                    let Some(addr) = peer.addr else { continue };
                    match peer.tun.update_timers(&mut decap_buf) {
                        TunnResult::WriteToNetwork(packet) => send_to(&socket, packet, addr).await,
                        TunnResult::Err(e) => {
                            tracing::debug!(error = ?e, %addr, "wireguard: timer error");
                        }
                        _ => {}
                    }
                }
            }
            Some(reply) = reply_rx.recv() => {
                if reply.generation != generation {
                    continue;
                }
                let Some(peer) = peers.get_mut(reply.peer_idx) else { continue };
                if peer.tunnel_ip != reply.tunnel_ip {
                    continue;
                }
                let Some(inner) = dns_reply(config.dns_ip, reply.client_ip, reply.client_port, &reply.answer) else {
                    continue;
                };
                match peer.tun.encapsulate(&inner, &mut encap_buf) {
                    TunnResult::WriteToNetwork(packet) => send_to(&socket, packet, reply.src).await,
                    TunnResult::Err(e) => {
                        tracing::debug!(error = ?e, src = %reply.src, "wireguard: encapsulate failed");
                    }
                    _ => {}
                }
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
            received = socket.recv_from(&mut recv_buf) => {
                let (len, src) = match received {
                    Ok(value) => value,
                    Err(e) => {
                        tracing::debug!(error = %e, "wireguard: receive failed");
                        continue;
                    }
                };
                // boringtun treats an empty datagram as "flush queued packets"; short packets are never valid.
                if len < 4 {
                    tracing::debug!(%src, len, "wireguard: ignoring short packet");
                    continue;
                }
                let datagram = &recv_buf[..len];

                let mut outcome = None;
                if let Some(&idx) = addrs.get(&src) {
                    let d = decapsulate(&mut peers[idx], src, datagram, &mut decap_buf);
                    if !matches!(d, Decapped::Err) {
                        outcome = Some((idx, d));
                    }
                } else {
                    // Peer lookup: the first Tunn that authenticates the datagram owns this source address.
                    for (idx, peer) in peers.iter_mut().enumerate() {
                        let d = decapsulate(peer, src, datagram, &mut decap_buf);
                        if !matches!(d, Decapped::Err) {
                            outcome = Some((idx, d));
                            break;
                        }
                    }
                }
                let Some((idx, d)) = outcome else {
                    tracing::debug!(%src, len, "wireguard: ignoring packet from unknown source");
                    continue;
                };
                bind_peer(&mut addrs, &mut peers[idx], idx, src);

                match d {
                    Decapped::Done | Decapped::Err | Decapped::TunnelV6 => {}
                    Decapped::Network(packet) => {
                        send_to(&socket, &packet, src).await;
                        // Drain packets queued while no session was established.
                        loop {
                            match peers[idx].tun.decapsulate(None, &[], &mut decap_buf) {
                                TunnResult::WriteToNetwork(packet) => send_to(&socket, packet, src).await,
                                TunnResult::Err(e) => {
                                    tracing::debug!(error = ?e, %src, "wireguard: queued packet failed");
                                    break;
                                }
                                _ => break,
                            }
                        }
                    }
                    Decapped::TunnelV4(inner) => {
                        let Some((query, client_ip, client_port)) = dns_query(&inner, config.dns_ip) else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            tracing::debug!(%src, "wireguard: resolver busy, dropping dns query");
                            continue;
                        };
                        let query = query.to_vec();
                        let tunnel_ip = peers[idx].tunnel_ip;
                        let handler = Arc::clone(&handler);
                        let tx = reply_tx.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            let Some(answer) = handler.resolve(&query, tunnel_ip).await else {
                                return;
                            };
                            let _ = tx.send(DnsReply {
                                generation,
                                peer_idx: idx,
                                tunnel_ip,
                                src,
                                client_ip,
                                client_port,
                                answer,
                            }).await;
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
