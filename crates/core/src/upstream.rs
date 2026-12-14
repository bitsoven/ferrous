//! Upstream exchange: plain DNS over UDP, with a TCP retry for truncated
//! answers.
//!
//! The client's query bytes are relayed unchanged rather than re-encoded, so
//! EDNS options and DNSSEC bits survive the hop untouched. One socket per query
//! means the kernel picks a fresh source port and a reply can only arrive on the
//! port it was sent from, so there is no shared id state to get wrong.

use std::net::{Ipv6Addr, SocketAddr};

use hickory_proto::op::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tracing::debug;

use crate::config::UPSTREAM_TIMEOUT;
use crate::error::{Error, Result};

/// 4096 is the largest UDP payload EDNS(0) clients commonly advertise; a reply
/// bigger than this is truncated by the upstream and retried over TCP.
const UDP_BUFFER: usize = 4096;

/// Sends `query` to `upstream` and returns the decoded answer.
pub(crate) async fn exchange(upstream: SocketAddr, query: &[u8]) -> Result<Message> {
    let response = udp(upstream, query).await?;
    let decoded = decode(upstream, &response)?;

    if decoded.metadata.truncation {
        debug!(%upstream, "truncated answer, retrying over tcp");
        return tcp(upstream, query).await;
    }

    Ok(decoded)
}

fn decode(upstream: SocketAddr, bytes: &[u8]) -> Result<Message> {
    Message::from_vec(bytes).map_err(|_| Error::UpstreamBadReply {
        upstream,
        reason: "response did not decode",
    })
}

async fn udp(upstream: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let socket = UdpSocket::bind(unspecified(upstream)).await?;
    socket.connect(upstream).await?;
    socket.send(query).await?;

    let mut buffer = vec![0u8; UDP_BUFFER];
    let read = with_deadline(upstream, socket.recv(&mut buffer)).await?;

    buffer.truncate(read);
    Ok(buffer)
}

async fn tcp(upstream: SocketAddr, query: &[u8]) -> Result<Message> {
    let query_len = u16::try_from(query.len()).map_err(|_| Error::UpstreamBadReply {
        upstream,
        reason: "query too large for tcp framing",
    })?;

    let mut stream = with_deadline(upstream, TcpStream::connect(upstream)).await?;

    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&query_len.to_be_bytes());
    framed.extend_from_slice(query);

    with_deadline(upstream, stream.write_all(&framed)).await?;
    let response = with_deadline(upstream, read_frame(&mut stream)).await?;

    decode(upstream, &response)
}

/// Reads one length-prefixed DNS message (RFC 1035 §4.2.2).
async fn read_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;

    let mut frame = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut frame).await?;
    Ok(frame)
}

async fn with_deadline<F, T>(upstream: SocketAddr, fut: F) -> Result<T>
where
    F: Future<Output = std::io::Result<T>>,
{
    match timeout(UPSTREAM_TIMEOUT, fut).await {
        Ok(result) => result.map_err(Error::Io),
        Err(_) => Err(Error::UpstreamTimeout {
            upstream,
            timeout: UPSTREAM_TIMEOUT,
        }),
    }
}

/// A wildcard address in the same family as `peer`, so the socket can talk to it.
fn unspecified(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use hickory_proto::op::{MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::RecordType;
    use tokio::net::TcpListener;

    fn query_bytes() -> Vec<u8> {
        let mut message = Message::new(0x1234, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(
            "example.com.".parse().expect("valid name"),
            RecordType::A,
        ));
        message.to_vec().expect("test query encodes")
    }

    fn reply_to(query: &[u8], truncated: bool) -> Vec<u8> {
        let request = Message::from_vec(query).expect("test query decodes");
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.metadata.recursion_available = true;
        response.metadata.response_code = ResponseCode::NoError;
        response.metadata.truncation = truncated;
        response.to_vec().expect("test response encodes")
    }

    /// Upstream that serves UDP and TCP on the same port. `truncating` makes the
    /// UDP side answer with the TC bit set, forcing the client to TCP.
    async fn spawn_upstream(truncating: bool) -> SocketAddr {
        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
        let addr = udp.local_addr().expect("local addr");
        // Same port, different protocol: allowed, and it is what real upstreams do.
        let tcp = TcpListener::bind(addr).await.expect("bind tcp");

        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((read, peer)) = udp.recv_from(&mut buffer).await {
                let reply = reply_to(&buffer[..read], truncating);
                let _ = udp.send_to(&reply, peer).await;
            }
        });

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let mut len = [0u8; 2];
                if stream.read_exact(&mut len).await.is_err() {
                    continue;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
                if stream.read_exact(&mut query).await.is_err() {
                    continue;
                }
                let reply = reply_to(&query, false);
                let mut framed = Vec::with_capacity(reply.len() + 2);
                framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                framed.extend_from_slice(&reply);
                let _ = stream.write_all(&framed).await;
            }
        });

        addr
    }

    #[tokio::test]
    async fn forwards_over_udp() {
        let upstream = spawn_upstream(false).await;
        let message = exchange(upstream, &query_bytes()).await.expect("exchange");

        assert_eq!(message.metadata.id, 0x1234);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert!(!message.metadata.truncation);
    }

    #[tokio::test]
    async fn retries_over_tcp_when_udp_answer_is_truncated() {
        let upstream = spawn_upstream(true).await;
        let message = exchange(upstream, &query_bytes()).await.expect("exchange");

        assert!(!message.metadata.truncation, "tcp answer must be complete");
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
    }

    #[tokio::test]
    async fn reports_timeout_when_upstream_is_silent() {
        // Bind then drop: the port stays unbound, so nothing answers.
        let dead = {
            let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            socket.local_addr().expect("addr")
        };

        let err = exchange(dead, &query_bytes()).await.expect_err("no reply");
        assert!(
            matches!(err, Error::UpstreamTimeout { .. } | Error::Io(_)),
            "unexpected error: {err}"
        );
    }
}
