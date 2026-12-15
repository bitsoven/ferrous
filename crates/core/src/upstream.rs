//! Upstream exchange: plain DNS over UDP, with a TCP retry for truncated
//! answers and undecodable UDP datagrams.
//!
//! The client's query bytes are relayed unchanged rather than re-encoded, so
//! EDNS options and DNSSEC bits survive the hop untouched. One socket per query
//! means the kernel picks a fresh source port and a reply can only arrive on the
//! port it was sent from, so there is no shared id state to get wrong. Every
//! reply is checked against the expected id, opcode and question before use.

use std::net::{Ipv6Addr, SocketAddr};

use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout, timeout_at};
use tracing::debug;

use crate::config::UPSTREAM_TIMEOUT;
use crate::error::{Error, Result};

/// Largest UDP payload the protocol can carry, so a large EDNS answer is not
/// silently truncated by our own receive buffer.
const UDP_BUFFER: usize = 65_535;

/// The request a reply must echo: header id/opcode and exact question list.
#[derive(Debug, Clone)]
pub(crate) struct ExpectedQuery {
    id: u16,
    op_code: OpCode,
    questions: Vec<(Name, RecordType, DNSClass)>,
}

impl ExpectedQuery {
    pub(crate) fn from_parts(
        id: u16,
        op_code: OpCode,
        questions: impl IntoIterator<Item = (Name, RecordType, DNSClass)>,
    ) -> Self {
        Self {
            id,
            op_code,
            questions: questions.into_iter().collect(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_message(message: &Message) -> Self {
        Self::from_parts(
            message.metadata.id,
            message.metadata.op_code,
            message.queries.iter().map(|query| {
                (
                    query.name().clone(),
                    query.query_type(),
                    query.query_class(),
                )
            }),
        )
    }
}

/// Validates that `response` answers `expected`: response bit set, matching id
/// and opcode, and an identical question section (name case/root agnostic).
pub(crate) fn validate_response(
    expected: &ExpectedQuery,
    response: &Message,
) -> std::result::Result<(), &'static str> {
    if response.metadata.message_type != MessageType::Response {
        return Err("response has wrong message type");
    }
    if response.metadata.id != expected.id {
        return Err("response id does not match query");
    }
    if response.metadata.op_code != expected.op_code {
        return Err("response opcode does not match query");
    }
    if response.queries.len() != expected.questions.len() {
        return Err("response question section does not match query");
    }
    for (got, (want_name, want_type, want_class)) in
        response.queries.iter().zip(&expected.questions)
    {
        if !got.name().eq_ignore_root(want_name)
            || got.query_type() != *want_type
            || got.query_class() != *want_class
        {
            return Err("response question section does not match query");
        }
    }
    Ok(())
}

/// Decodes bytes and validates the DNS reply against `expected`.
pub(crate) fn decode_expected(
    bytes: &[u8],
    expected: &ExpectedQuery,
) -> std::result::Result<Message, &'static str> {
    let message = Message::from_vec(bytes).map_err(|_| "response did not decode")?;
    validate_response(expected, &message)?;
    Ok(message)
}

/// Sends `query` to `upstream` and returns the validated answer.
pub(crate) async fn exchange(
    upstream: SocketAddr,
    query: &[u8],
    expected: &ExpectedQuery,
) -> Result<Message> {
    let response = udp(upstream, query, expected).await?;

    if response.metadata.truncation {
        debug!(%upstream, "truncated answer, retrying over tcp");
        return tcp(upstream, query, expected).await;
    }

    Ok(response)
}

async fn udp(upstream: SocketAddr, query: &[u8], expected: &ExpectedQuery) -> Result<Message> {
    let socket = UdpSocket::bind(unspecified(upstream)).await?;
    socket.connect(upstream).await?;
    socket.send(query).await?;

    let deadline = Instant::now() + UPSTREAM_TIMEOUT;
    let mut buffer = vec![0u8; UDP_BUFFER];
    let mut decode_retry_error = None;
    loop {
        let read = match timeout_at(deadline, socket.recv(&mut buffer)).await {
            Ok(Ok(read)) => read,
            Ok(Err(err)) => return Err(Error::Io(err)),
            Err(_) => {
                return Err(decode_retry_error.unwrap_or(Error::UpstreamTimeout {
                    upstream,
                    timeout: UPSTREAM_TIMEOUT,
                }));
            }
        };
        let decoded = match Message::from_vec(&buffer[..read]) {
            Ok(message) => message,
            Err(_) => {
                debug!(%upstream, "udp answer did not decode, retrying over tcp");
                if decode_retry_error.is_none() {
                    match tcp(upstream, query, expected).await {
                        Ok(message) => return Ok(message),
                        Err(err) => {
                            debug!(%upstream, error = %err, "tcp retry after decode failure failed");
                            decode_retry_error = Some(err);
                        }
                    }
                }
                continue;
            }
        };
        match validate_response(expected, &decoded) {
            Ok(()) => return Ok(decoded),
            Err(reason) => {
                debug!(%upstream, reason, "ignoring invalid udp answer");
            }
        }
    }
}

async fn tcp(upstream: SocketAddr, query: &[u8], expected: &ExpectedQuery) -> Result<Message> {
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

    decode_expected(&response, expected)
        .map_err(|reason| Error::UpstreamBadReply { upstream, reason })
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
mod tests;
