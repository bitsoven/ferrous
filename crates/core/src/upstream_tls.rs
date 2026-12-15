//! Upstream exchange over DNS-over-TLS (RFC 7858).
//!
//! One fresh TLS connection per query, with the query bytes relayed unchanged
//! behind a two-byte big-endian length prefix (RFC 1035 §4.2.2) in both
//! directions, as RFC 7858 §3.3 requires.
//!
//! shortcut: a full handshake per query costs ~5 ms on loopback and more on a
//! Pi; connection reuse (a small pool with idle timeouts) is needed before DoT
//! upstreams are used as the only upstream.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::Message;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::error::{Error, Result};
use crate::upstream::{ExpectedQuery, decode_expected};

/// 5-second deadline for each connect, handshake, write and read phase.
#[cfg(not(test))]
const TIMEOUT: Duration = Duration::from_secs(5);
/// Shorter deadline in tests so the silent-server case finishes quickly.
#[cfg(test)]
const TIMEOUT: Duration = Duration::from_millis(500);

/// DNS-over-TLS client (RFC 7858), one fresh TLS connection per query.
#[derive(Clone)]
pub(crate) struct DotClient {
    /// Built once in `system()`; the error arm only trips if the bundled ring
    /// provider has no usable TLS 1.2/1.3 suites.
    connector: std::result::Result<TlsConnector, String>,
}

impl DotClient {
    /// Roots from webpki-roots plus any extra trusted roots (a private CA or a
    /// test certificate), ALPN "dot".
    pub(crate) fn with_extra_roots(extra: Vec<CertificateDer<'static>>) -> Self {
        let mut store = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        for cert in extra {
            if let Err(err) = store.add(cert) {
                return Self {
                    connector: Err(format!("extra CA certificate rejected: {err}")),
                };
            }
        }
        Self::from_roots(store)
    }

    #[cfg(test)]
    fn with_roots(roots: RootCertStore) -> Self {
        Self::from_roots(roots)
    }

    fn from_roots(roots: RootCertStore) -> Self {
        let connector = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| err.to_string())
            .map(|builder| {
                let mut config = builder.with_root_certificates(roots).with_no_client_auth();
                config.alpn_protocols = vec![b"dot".to_vec()];
                Arc::new(config)
            })
            .map(TlsConnector::from);
        Self { connector }
    }

    /// Exchange over TLS with SNI = server_name. Sends `query` bytes as the
    /// length-prefixed DNS message and returns the decoded response.
    pub(crate) async fn exchange(
        &self,
        addr: SocketAddr,
        server_name: &str,
        query: &[u8],
        expected: &ExpectedQuery,
    ) -> Result<Message> {
        let connector = self
            .connector
            .as_ref()
            .map_err(|reason| Error::Tls(reason.clone()))?;
        let query_len = u16::try_from(query.len()).map_err(|_| Error::UpstreamBadReply {
            upstream: addr,
            reason: "query too large for tcp framing",
        })?;
        let server_name = ServerName::try_from(server_name.to_string())
            .map_err(|err| Error::Tls(format!("invalid server name: {err}")))?;

        let tcp = with_deadline(addr, TcpStream::connect(addr)).await?;
        let mut stream = with_deadline(addr, connector.connect(server_name, tcp)).await?;

        let mut framed = Vec::with_capacity(query.len() + 2);
        framed.extend_from_slice(&query_len.to_be_bytes());
        framed.extend_from_slice(query);
        with_deadline(addr, stream.write_all(&framed)).await?;

        let response = with_deadline(addr, read_frame(&mut stream)).await?;
        decode_expected(&response, expected).map_err(|reason| Error::UpstreamBadReply {
            upstream: addr,
            reason,
        })
    }
}

/// The ring-backed provider also used by the crate's TLS listeners. The
/// constructor is deprecated because ring lacks post-quantum key exchange;
/// ring is still what the workspace enables and what hickory uses, so both
/// sides of the connection share one provider.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Reads one length-prefixed DNS message (RFC 1035 §4.2.2).
async fn read_frame(stream: &mut TlsStream<TcpStream>) -> std::io::Result<Vec<u8>> {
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
    match timeout(TIMEOUT, fut).await {
        Ok(result) => result.map_err(io_error),
        Err(_) => Err(Error::UpstreamTimeout {
            upstream,
            timeout: TIMEOUT,
        }),
    }
}

/// rustls reports certificate and protocol failures as an `io::Error` wrapping
/// a `rustls::Error`; surface those as `Error::Tls` and socket errors as `Error::Io`.
fn io_error(err: std::io::Error) -> Error {
    if err
        .get_ref()
        .is_some_and(|inner| inner.is::<rustls::Error>())
    {
        Error::Tls(err.to_string())
    } else {
        Error::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;

    use hickory_proto::op::{MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use rustls::ServerConfig;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::server::TlsStream as ServerStream;

    const ANSWER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

    #[derive(Clone, Copy)]
    enum Behaviour {
        Reply,
        Silent,
        Truncated,
    }

    fn test_query() -> Vec<u8> {
        let mut message = Message::new(0x4321, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(
            "example.com.".parse().expect("valid name"),
            RecordType::A,
        ));
        message.to_vec().expect("query encodes")
    }

    fn expected(query: &[u8]) -> ExpectedQuery {
        ExpectedQuery::from_message(&Message::from_vec(query).expect("query decodes"))
    }

    fn reply_to(query: &[u8]) -> Vec<u8> {
        let request = Message::from_vec(query).expect("query decodes");
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.metadata.recursion_available = true;
        response.metadata.response_code = ResponseCode::NoError;
        for query in &request.queries {
            response.add_query(query.clone());
        }
        let name = request.queries[0].name().clone();
        response.add_answer(Record::from_rdata(name, 60, RData::A(A(ANSWER))));
        response.to_vec().expect("response encodes")
    }

    fn test_server_config() -> (Arc<ServerConfig>, RootCertStore) {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("generate cert");
        let cert = generated.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());

        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key.into())
            .expect("server cert");
        config.alpn_protocols = vec![b"dot".to_vec()];

        let mut roots = RootCertStore::empty();
        roots.add(cert).expect("trust test cert");
        (Arc::new(config), roots)
    }

    async fn write_frame(
        stream: &mut ServerStream<TcpStream>,
        payload: &[u8],
    ) -> std::io::Result<()> {
        let len = u16::try_from(payload.len()).expect("fits in u16");
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(payload).await
    }

    async fn serve(stream: &mut ServerStream<TcpStream>, behaviour: Behaviour) {
        let mut len = [0u8; 2];
        if stream.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if stream.read_exact(&mut query).await.is_err() {
            return;
        }

        match behaviour {
            Behaviour::Reply => {
                let reply = reply_to(&query);
                let _ = write_frame(stream, &reply).await;
            }
            Behaviour::Silent => tokio::time::sleep(TIMEOUT * 4).await,
            Behaviour::Truncated => {
                let reply = reply_to(&query);
                let len = u16::try_from(reply.len()).expect("fits in u16");
                let _ = stream.write_all(&len.to_be_bytes()).await;
                let _ = stream.write_all(&reply[..3]).await;
            }
        }
    }

    async fn spawn_server(behaviour: Behaviour) -> (SocketAddr, RootCertStore) {
        let (config, roots) = test_server_config();
        let acceptor = TlsAcceptor::from(config);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut stream) = acceptor.accept(tcp).await {
                        serve(&mut stream, behaviour).await;
                    }
                });
            }
        });

        (addr, roots)
    }

    #[tokio::test]
    async fn exchanges_query_and_returns_answer() {
        let (addr, roots) = spawn_server(Behaviour::Reply).await;
        let client = DotClient::with_roots(roots);

        let query = test_query();
        let message = client
            .exchange(addr, "localhost", &query, &expected(&query))
            .await
            .expect("exchange");

        assert_eq!(message.metadata.id, 0x4321);
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].data, RData::A(A(ANSWER)));
    }

    #[tokio::test]
    async fn rejects_server_name_mismatch() {
        let (addr, roots) = spawn_server(Behaviour::Reply).await;
        let client = DotClient::with_roots(roots);

        let query = test_query();
        let err = client
            .exchange(addr, "wrong.example", &query, &expected(&query))
            .await
            .expect_err("name mismatch must fail");

        assert!(matches!(err, Error::Tls(_)), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn times_out_when_server_never_replies() {
        let (addr, roots) = spawn_server(Behaviour::Silent).await;
        let client = DotClient::with_roots(roots);

        let started = std::time::Instant::now();
        let query = test_query();
        let err = client
            .exchange(addr, "localhost", &query, &expected(&query))
            .await
            .expect_err("silent server must time out");

        assert!(
            matches!(
                err,
                Error::UpstreamTimeout { upstream, timeout }
                    if upstream == addr && timeout == TIMEOUT
            ),
            "unexpected error: {err}"
        );
        assert!(started.elapsed() >= TIMEOUT);
    }

    #[tokio::test]
    async fn errors_when_server_closes_mid_frame() {
        let (addr, roots) = spawn_server(Behaviour::Truncated).await;
        let client = DotClient::with_roots(roots);

        let query = test_query();
        let result = client
            .exchange(addr, "localhost", &query, &expected(&query))
            .await;

        assert!(result.is_err(), "partial frame must not decode");
    }

    #[tokio::test]
    async fn rejects_query_larger_than_tcp_framing() {
        let client = DotClient::with_roots(RootCertStore::empty());
        let addr: SocketAddr = "127.0.0.1:1".parse().expect("addr");
        let oversized = vec![0u8; usize::from(u16::MAX) + 1];

        let err = client
            .exchange(addr, "localhost", &oversized, &expected(&test_query()))
            .await
            .expect_err("oversized query must fail");

        assert!(
            matches!(
                err,
                Error::UpstreamBadReply { upstream, reason: "query too large for tcp framing" }
                    if upstream == addr
            ),
            "unexpected error: {err}"
        );
    }
}
